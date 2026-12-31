//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Sharing between networks whose storage is on their own devices, on bridge_share_invite_test.go's world (§8.11, §17.9;
// owner decision 1593): it works in each place the storage can be, and it ends while the storage's device is offline.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testBridgeShareStorageName = "attic"

// The world's log on a device of its own, another one than the world's: reached or offline.
type testBridgeShareStorage struct {
	testBridgeFileConfig
	holder  *storageCurrentRemoteTestHolder
	sidecar *Sidecar
	offline bool
}

func (self *testBridgeShareStorage) CatchUp(ctx context.Context) error {
	if self.offline {
		return &EvsHolderOfflineError{Holder: testBridgeShareStorageName, Err: ErrStorageHolderOffline}
	}
	return nil
}

// The device goes offline, or is back and answers, as the config's own look finds it by the same link.
func (self *testBridgeShareStorage) goes(t *testing.T, offline bool) {
	t.Helper()
	self.offline = offline
	self.holder.stateLock.Lock()
	self.holder.away = offline
	self.holder.stateLock.Unlock()
	self.holder.restart()
	if offline {
		return
	}
	if err := self.sidecar.RetryStoreHolder(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Puts the world's storage on a device of its network, as its limits and its holder say it: what the world's own device
// signs from then on goes to that device's log over its stream.
func (self *testBridgeShareWorld) ownStorage() *testBridgeShareStorage {
	self.t.Helper()
	holder := newStorageCurrentRemoteTestHolder(self.t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		response, err := self.api.RoundTrip(request)
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		defer response.Body.Close()
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(response.StatusCode)
		_, _ = io.Copy(writer, response.Body)
	}))
	self.sidecar.setStorageRemoteDial(holder.remoteDial)
	storageCurrentTestCloseRemotes(self.t, self.sidecar)
	own := false
	func() {
		self.sidecar.storage.stateLock.Lock()
		defer self.sidecar.storage.stateLock.Unlock()
		self.sidecar.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity, StorageHosted: &own}
		self.sidecar.storage.limits.holderSource = func() (*Id, string, bool) {
			return &holder.holderId, testBridgeShareStorageName, true
		}
	}()
	if ref, err := self.sidecar.CompleteStoreJoin(holder.genesis); err != nil || ref.Mode != StorageModeNetwork {
		self.t.Fatalf("the storage at home: %+v, %v", ref, err)
	}
	storage := &testBridgeShareStorage{testBridgeFileConfig: testBridgeFileConfig{net: self.net}, holder: holder, sidecar: self.sidecar}
	self.filer.args.Config = storage
	return storage
}

// The devices a side's statement names, and the end of each.
func testBridgeShareStated(statement *bridge.BridgeShareStatement) map[Id]int64 {
	devices := map[Id]int64{}
	for _, device := range statement.GetDevices() {
		if sidecarId, err := IdFromBytes(device.GetSidecarId()); err == nil {
			devices[sidecarId] = device.GetEndsMs()
		}
	}
	return devices
}

// A share is given, taken, turned on, used, renewed and ended wherever either network's storage is: with URnetwork or on
// its own devices, on the free plan too. api holds what each side signed, and the taking side goes by the other's word.
func TestAShareGoesBetweenNetworksWhereverTheirStorageIs(t *testing.T) {
	ctx := t.Context()
	const given, taken = bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN, bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_TAKEN
	for name, own := range map[string][2]bool{
		"both with URnetwork": {}, "the giver at home": {true, false}, "the taker at home": {false, true}, "both at home": {true, true},
	} {
		t.Log(name)
		{
			sharing := newTestBridgeShareWorldOf(t, true, "the sharing network")
			accepting := newTestBridgeShareWorldOf(t, true, "the accepting network")
			sharing.other, accepting.other = accepting.net.networkId, sharing.net.networkId
			routes := newTestBridgeShareServer(Id{})
			sharing.filer.args.Share.Api = &testBridgeShareSide{server: routes, caller: sharing.net.networkId}
			accepting.filer.args.Share.Api = &testBridgeShareSide{server: routes, caller: accepting.net.networkId}
			for at, world := range []*testBridgeShareWorld{sharing, accepting} {
				if own[at] {
					world.ownStorage()
				}
			}
			sharing.withSharesRule()
			accepting.withSharingNetworkReach()
			invite, err := sharing.filer.Invite(ctx, sharing.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
				{Host: sharing.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
			}})
			if err != nil {
				t.Fatalf("the invite: %v", err)
			}
			if accepted, err := testBridgeShareAccept(ctx, accepting.filer, accepting.confirmed(), invite.Code); err != nil || accepted.Status != BridgeShareAcceptStatusActive {
				t.Fatalf("the accept: %+v, %v", accepted, err)
			}
			if _, err := accepting.filer.shareRenewable(ctx, invite.ShareId); !errors.Is(err, ErrBridgeShareNotRenewable) {
				t.Errorf("a share nobody turned on is renewed: %v", err)
			}
			preview, err := sharing.filer.PreviewShare(ctx, sharing.confirmed(), invite.ShareId)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sharing.filer.ActivateShare(ctx, sharing.confirmed(), preview, 24*time.Hour); err != nil {
				t.Fatalf("the activation: %v", err)
			}
			sharing.install()
			endsMs := sharing.clock.Now().Add(24 * time.Hour).UnixMilli()
			accepting.install()
			for _, world := range []*testBridgeShareWorld{sharing, accepting} {
				if err := world.filer.stateShares(ctx, false); err != nil {
					t.Fatalf("what a side says: %v", err)
				}
			}

			said := testBridgeShareStated(routes.statement(invite.ShareId, given))
			if until := said[sharing.hostId]; len(said) != 1 || until == 0 || endsMs < until {
				t.Fatalf("the sharing network says %v, its host's end is %d", said, endsMs)
			}
			if said := testBridgeShareStated(routes.statement(invite.ShareId, taken)); said[accepting.hostId] == 0 {
				t.Fatalf("the accepting network says %v", said)
			}
			if until, err := accepting.filer.shareRenewable(ctx, invite.ShareId); err != nil || until != said[sharing.hostId] {
				t.Errorf("the share is renewed until %d: %v", until, err)
			}
			if share := accepting.listed(accepting.filer, invite.ShareId); share == nil || share.State != BridgeShareStateOn {
				t.Errorf("the accepting network's list: %+v", share)
			}
			listing, err := sharing.filer.args.Share.Api.ListBridgeShares(ctx)
			if err != nil || len(listing.Shares) != 1 || listing.Shares[0].TakenStatement != nil {
				t.Errorf("the sharing network is told which of the other's devices use the share: %+v, %v", listing, err)
			}
			for _, world := range []*testBridgeShareWorld{sharing, accepting} {
				if list, err := world.filer.ListShares(ctx); err != nil || list.Blocked != "" {
					t.Errorf("a side's list: %+v, %v", list, err)
				}
			}
			// a pass that finds nothing new files nothing
			before := slices.Clone(routes.given[invite.ShareId])
			if err := sharing.filer.stateShares(ctx, true); err != nil || !slices.Equal(before, routes.given[invite.ShareId]) {
				t.Errorf("a pass over the same log says something else: %v", err)
			}

			ended, err := sharing.filer.EndShare(ctx, sharing.confirmed(), invite.ShareId)
			sharing.install()
			if err != nil || ended.Waiting || sharing.letsIn() || routes.row(invite.ShareId) != nil {
				t.Errorf("the end: %+v, %v", ended, err)
			}
			if share := accepting.listed(accepting.filer, invite.ShareId); share == nil || share.State != BridgeShareStateEnded || share.Reason != BridgeShareReasonEndedThere {
				t.Errorf("the accepting network's list after the end: %+v", share)
			}
		}
	}
}

// While the device that holds the network's log is offline nothing new is shared, and a share ends all the same, from
// either side: at the server at once, and in the log once that device is back, also after this device started again.
func TestAShareEndsWhileTheStorageIsOffline(t *testing.T) {
	ctx := t.Context()
	for _, given := range []bool{true, false} {
		world := newTestBridgeShareWorld(t, true)
		world.withSharesRule()
		storage := world.ownStorage()
		shareId := Id{}
		if given {
			invite, _ := world.turnedOn(24 * time.Hour)
			shareId = invite.ShareId
		} else {
			shareId, _, _, _ = world.acceptedShare()
		}
		code, _, _ := world.invited(testBridgeShareTargets(32))

		storage.goes(t, true)
		refused := func(what string, err error) {
			t.Helper()
			if !errors.Is(err, ErrBridgeFileRefused) || BridgeShareRefusalReason(err) != BridgeShareRefusedStorageAway {
				t.Errorf("given %t, %s: %v, reason %q", given, what, err, BridgeShareRefusalReason(err))
			}
		}
		posts, invites, claims := world.api.postCount(), len(world.server.rows), world.server.claims
		_, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
			{Host: world.hostId, Prefix: netip.MustParsePrefix("192.168.9.9/32")},
		}})
		refused("an invite", err)
		_, err = world.filer.AcceptInvite(ctx, world.confirmed(), code, []byte("a look's digest"))
		refused("an accept", err)
		_, err = world.filer.UseShare(ctx, world.confirmed(), shareId, time.Hour)
		refused("a use", err)
		if world.api.postCount() != posts || len(world.server.rows) != invites || world.server.claims != claims {
			t.Errorf("given %t: a refused act did something", given)
		}

		// neither the log nor the server: the person is told, and the share goes on
		world.server.unreachable = true
		if ended, err := world.filer.EndShare(ctx, world.confirmed(), shareId); !errors.Is(err, ErrBridgeFileRefused) || ended.Waiting {
			t.Errorf("given %t: an end that reached nobody: %+v, %v", given, ended, err)
		}
		if share := world.listed(world.filer, shareId); share == nil || share.Reason == BridgeShareReasonEndedHere {
			t.Errorf("given %t: a share that didn't end: %+v", given, share)
		}
		world.server.unreachable = false

		ended, err := world.filer.EndShare(ctx, world.confirmed(), shareId)
		if err != nil || !ended.Waiting || world.server.row(shareId) != nil {
			t.Fatalf("given %t: the end while the storage is offline: %+v, %v", given, ended, err)
		}
		again := testBridgeShareFilerAgain(t, world.filer)
		again.args.Config = storage
		share := world.listed(again, shareId)
		if share == nil || share.State != BridgeShareStateEnded || share.Reason != BridgeShareReasonEndedHere || share.StorageDeviceName != testBridgeShareStorageName || share.NeedsPerson {
			t.Fatalf("given %t: the share in the list: %+v", given, share)
		}
		if waiting, err := again.finishShareEnds(ctx); err != nil || !waiting {
			t.Errorf("given %t: a pass while the storage is offline: %t, %v", given, waiting, err)
		}

		storage.goes(t, false)
		waiting, err := again.finishShareEnds(ctx)
		if errors.Is(err, io.ErrClosedPipe) {
			// the post met the connection from before, just as that ended: the next pass sends it again
			waiting, err = again.finishShareEnds(ctx)
		}
		if err != nil || waiting {
			t.Fatalf("given %t: the pass once the storage is back: %t, %v", given, waiting, err)
		}
		world.install()
		head, _ := world.testBridgeFileWorld.heads.savedHead()
		if given && (world.letsIn() || len(ReadBridgeShareGrants(head)) != 0) || !given && (len(world.aliases(shareId)) != 0 || head.File(ConfigHeadBridgeSharePath(shareId)) != nil) {
			t.Errorf("given %t: the log still holds the share", given)
		}
		if share := world.listed(again, shareId); share != nil {
			t.Errorf("given %t: the ended share stays in the list: %+v", given, share)
		}
		if waiting, err := again.finishShareEnds(ctx); err != nil || waiting {
			t.Errorf("given %t: a pass with nothing left: %t, %v", given, waiting, err)
		}
	}
}

// The other network believes a device its invite named, and one that such a device's word names since; a device that
// nobody named, or that signs for another network, is believed by nobody.
func TestAShareIsVouchedForFromItsInvite(t *testing.T) {
	ctx := t.Context()
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	world.ownStorage()
	invite, _ := world.turnedOn(30 * 24 * time.Hour)
	if err := world.filer.stateShares(ctx, true); err != nil {
		t.Fatal(err)
	}
	pin := ReadBridgeShareGrants(func() *ConfigHead { head, _ := world.testBridgeFileWorld.heads.savedHead(); return head }())[0]
	named := world.filer.openPinnedShare(ctx, world.server, world.net.networkId, invite.ShareId, pin).Targets.GetVouchers()
	about := &bridge.ShareStatementAbout{
		ShareId: invite.ShareId.Bytes(), Side: bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN,
		NetworkId: world.net.networkId.Bytes(), OtherNetworkId: world.other.Bytes(),
	}
	if _, err := bridge.VerifyGivenShareStatement(world.server.given[invite.ShareId], named, about, nil); err != nil {
		t.Fatalf("the first word: %v", err)
	}
	// a second admin's device: the first one's next word names it, and from then on its own holds
	other, otherDevice := world.net.consentedMember("another owner")
	world.administered(world.net.owner, []Id{world.net.ownerMemberId, other})
	filer, engine := world.filerOf("another owner's laptop", other, otherDevice)
	world.installIn(world.engine, engine)
	first := slices.Clone(world.server.given[invite.ShareId])
	if err := filer.stateShares(ctx, true); err != nil || !slices.Equal(first, world.server.given[invite.ShareId]) {
		t.Fatalf("a device the other network never heard of speaks: %v", err)
	}
	if err := world.filer.stateShares(ctx, true); err != nil {
		t.Fatal(err)
	}
	// the first device goes: its word is no longer its network's, and the second one's takes its place
	revoke := &bridge.SidecarRevoke{Header: world.net.header(), SidecarId: world.sidecar.currentIdentity().SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST}
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)
	world.installIn(world.engine, engine)
	if err := filer.stateShares(ctx, true); err != nil {
		t.Fatal(err)
	}
	signed, statement, err := bridge.ReadShareStatement(world.server.given[invite.ShareId], nil)
	if err != nil {
		t.Fatal(err)
	}
	if signerId, _ := IdFromBytes(signed.GetSignerId()); signerId != testConfigId("another owner's laptop") || len(statement.GetVouchedBy()) == 0 {
		t.Fatalf("the word of a device that is gone still stands, signed by %s", signerId)
	}
	if _, err := bridge.VerifyGivenShareStatement(world.server.given[invite.ShareId], named, about, nil); err != nil {
		t.Fatalf("the second device's word: %v", err)
	}
}

// A host drops a share within its next look at the list, and keeps what it serves where the list can't be read whole.
func TestAServedShareIsDroppedOnceItIsListedNoMore(t *testing.T) {
	ctx := t.Context()
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	invite, _ := world.turnedOn(24 * time.Hour)
	view, err := NewBridgeShareTableView(world.server, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := view.Refresh(ctx, []Id{invite.ShareId}); err != nil {
		t.Fatal(err)
	}
	if view.dropEnded(ctx, world.server) || view.Row(invite.ShareId) == nil {
		t.Fatal("a share that stands was dropped")
	}
	if err := world.server.DeleteBridgeShare(ctx, invite.ShareId); err != nil {
		t.Fatal(err)
	}
	world.server.unreachable = true
	if view.dropEnded(ctx, world.server) || view.Row(invite.ShareId) == nil {
		t.Fatal("a server out of reach ended a share")
	}
	world.server.unreachable = false
	if view.dropEnded(ctx, testBridgeShareCutList{testBridgeShareServer: world.server}) || view.Row(invite.ShareId) == nil {
		t.Fatal("a list cut short ended a share")
	}
	if !view.dropEnded(ctx, world.server) || view.Row(invite.ShareId) != nil {
		t.Fatal("an ended share is served on")
	}
}

type testBridgeShareCutList struct {
	*testBridgeShareServer
}

func (self testBridgeShareCutList) ListBridgeShares(ctx context.Context) (*BridgeShareListing, error) {
	return &BridgeShareListing{Cut: true}, nil
}
