//go:build !ios_extension && !sidecar_http

// A share's look, its end from both sides, and who answers for it (§17.9; decision 1434), on bridge_share_invite_test.go's
// world: a network's log, its config head and the share routes' fake. A share's end at api goes beside its end in the log
// (§8.11, §17.16): the row goes with the act from either side, a row api could not be asked to drop is told and dropped
// when the act is asked again, and an invite nobody took up is its row alone.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	mathrand "math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A new device of member's, let in by admitter, with a filer over the world's log, head, api and share routes.
func (self *testBridgeShareWorld) filerOf(label string, member Id, admitter testConfigDevice) (*BridgeFiler, *AclEngine) {
	self.t.Helper()
	sidecarId := testConfigId(label)
	sidecar := newTestBridgeFileSidecar(self.t, self.net.networkId, sidecarId)
	admit := self.net.admission(testConfigDevice{sidecarId: sidecarId, memberId: member, key: testConfigDeviceKey(label)}, nil, false, 0, 0)
	admit.IdentityPublicKey = bytes.Clone(sidecar.currentIdentity().IdentityPublicKey)
	self.net.mustPost(admitter, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	sidecar.clock = self.clock
	sidecarApi, err := newSidecarApi(sidecar.settings, self.api, self.clock.Now)
	if err != nil {
		self.t.Fatal(err)
	}
	sidecarApi.SetByJwt("a-synthetic-client-token-for-the-share-tests")
	sidecarApi.setDpopSigner(func(method string, url string, ath string) (string, error) { return "a-synthetic-proof", nil })
	sidecar.sidecarApi = sidecarApi
	self.t.Cleanup(sidecar.InstallAuthority(&testBridgeFileAuthority{testActAuthority: newTestActAuthority(), net: self.net}))
	self.t.Cleanup(sidecar.InstallConfigKeys(&testConfigKeys{key: testConfigSealKey(1)}))
	self.t.Cleanup(sidecar.InstallGate(self.gate))
	engine := NewAclEngine(sidecarId, nil, nil, nil)
	self.installIn(engine)
	filer, err := NewBridgeFiler(&BridgeFilerArgs{
		Sidecar: sidecar, Config: testBridgeFileConfig{net: self.net}, Heads: self.heads, Grants: NewAclGrantFiler(sidecar, engine),
		HeadWriter: func() BridgeHeadWriter { return self.testBridgeFileWorld.heads },
		Records:    func() (RecordWriter, error) { return self.records, nil },
		Store:      newTestBridgeFileStore(), Random: mathrand.NewChaCha8([32]byte{0x29}), Clock: self.clock, Log: NewNoopLogger(),
		Share: &BridgeShareFilerArgs{Api: self.server, Keys: newTestBridgeShareKeys(self.t).keyring},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return filer, engine
}

// Has engines hold the log's policy as it stands, as their hosts' followers do after an entry.
func (self *testBridgeShareWorld) installIn(engines ...*AclEngine) {
	self.t.Helper()
	acl, err := self.net.log.State().Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	for _, engine := range engines {
		if err := engine.Install(acl, nil); err != nil {
			self.t.Fatal(err)
		}
	}
}

// The network's Owners and Admins from now on, as signer says.
func (self *testBridgeShareWorld) administered(signer testConfigDevice, owners []Id, admins ...Id) {
	self.t.Helper()
	set := &protocol.AdminSet{Header: self.net.header()}
	for _, owner := range owners {
		set.Owners = append(set.Owners, owner.Bytes())
	}
	for _, admin := range admins {
		set.Admins = append(set.Admins, admin.Bytes())
	}
	self.net.mustPost(signer, bridge.SignedType_SIGNED_ADMIN_SET, set)
}

// A share of the world's that is on: invited, completed by the other network and turned on for lifetime.
func (self *testBridgeShareWorld) turnedOn(lifetime time.Duration) (*BridgeShareInvite, []byte) {
	self.t.Helper()
	ctx := context.Background()
	invite, err := self.filer.Invite(ctx, self.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
		{Host: self.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
	}})
	if err != nil {
		self.t.Fatal(err)
	}
	self.completed(invite, 0x8100)
	preview, err := self.filer.PreviewShare(ctx, self.confirmed(), invite.ShareId)
	if err != nil {
		self.t.Fatal(err)
	}
	filing, err := self.filer.ActivateShare(ctx, self.confirmed(), preview, lifetime)
	if err != nil {
		self.t.Fatal(err)
	}
	self.install()
	return invite, filing.GrantId
}

// The share as filer's list has it, nil for none.
func (self *testBridgeShareWorld) listed(filer *BridgeFiler, shareId Id) *BridgeShareStanding {
	self.t.Helper()
	list, err := filer.ListShares(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	for _, share := range list.Shares {
		if share.ShareId == shareId {
			return share
		}
	}
	return nil
}

// Whether the world's hosts let the other network in now.
func (self *testBridgeShareWorld) letsIn() bool {
	return self.engine.State().Reach(AclSubject{Kind: AclSubjectRemote, Id: self.other}, AclSubject{Kind: AclSubjectSidecar, Id: self.hostId}, self.clock.Now()).Allowed
}

// A share stands on the admin who turned it on (decision 1434). While that person is no admin it is paused, and the list
// says why; made an admin again, it goes on by itself, as DESIGN.md §17.9 says. Another admin can end it in between, and
// then it never comes back, whatever that person is made later.
func TestAShareWaitsWhileItsMakerIsNoAdminAndCanBeEnded(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	owner := world.net.ownerMemberId
	other, otherDevice := world.net.consentedMember("another owner")
	world.administered(world.net.owner, []Id{owner, other})
	world.withSharesRule()
	invite, grantId := world.turnedOn(7 * 24 * time.Hour)
	if share := world.listed(world.filer, invite.ShareId); share == nil || !share.Given || share.State != BridgeShareStateOn || !world.letsIn() {
		t.Fatalf("the share once it was turned on: %+v", share)
	}

	world.administered(otherDevice, []Id{other})
	world.install()
	share := world.listed(world.filer, invite.ShareId)
	if share == nil || share.State != BridgeShareStatePaused || share.Reason != BridgeShareReasonMakerLeft || share.EndsMs == 0 || share.Device != world.hostId {
		t.Fatalf("the share while its maker is no admin: %+v", share)
	}
	if world.letsIn() {
		t.Fatal("the other network is let in while the share's maker is no admin")
	}
	if _, err := world.filer.EndShare(context.Background(), world.confirmed(), invite.ShareId); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("an end by who is no admin: %v", err)
	}

	world.administered(otherDevice, []Id{other}, owner)
	world.install()
	if share := world.listed(world.filer, invite.ShareId); share == nil || share.State != BridgeShareStateOn || !world.letsIn() {
		t.Fatalf("the share once its maker is an admin again: %+v", share)
	}

	// ended by another admin's device while its maker is none
	world.administered(otherDevice, []Id{other})
	filer, engine := world.filerOf("another owner's laptop", other, otherDevice)
	world.installIn(world.engine, engine)
	if share := world.listed(filer, invite.ShareId); share == nil || share.State != BridgeShareStatePaused || share.Reason != BridgeShareReasonMakerLeft {
		t.Fatalf("the share on another admin's device: %+v", share)
	}
	ended, err := filer.EndShare(context.Background(), world.confirmed(), invite.ShareId)
	if err != nil || !ended.Given || ended.GrantCount != 1 {
		t.Fatalf("the end: %+v, %v", ended, err)
	}
	world.administered(otherDevice, []Id{other}, owner)
	world.installIn(world.engine, engine)
	if rule := world.engine.State().grantRule(grantId); world.letsIn() || rule != nil && rule.standsAt(world.clock.Now().UnixMilli()) {
		t.Fatal("an ended share came back with its maker's role")
	}
	if head, _ := world.testBridgeFileWorld.heads.savedHead(); len(ReadBridgeShareGrants(head)) != 0 || world.server.row(invite.ShareId) != nil {
		t.Error("the ended share's file or row stayed")
	}
	if share := world.listed(filer, invite.ShareId); share != nil {
		t.Errorf("the ended share is still listed: %+v", share)
	}
}

// A share taken stands on the device that took it: paused while its person is no admin, and any admin can end it then,
// which releases its addresses and takes its signer out of the config.
func TestATakenShareWaitsWhileItsHolderIsNoAdminAndCanBeEnded(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	ctx := context.Background()
	other, otherDevice := world.net.consentedMember("another owner")
	world.administered(world.net.owner, []Id{world.net.ownerMemberId, other})
	world.install()
	code, _, shareId := world.invited(testBridgeShareTargets(32, 28))
	if _, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code); err != nil {
		t.Fatal(err)
	}
	if share := world.listed(world.filer, shareId); share == nil || share.Given || share.State != BridgeShareStateWaiting {
		t.Fatalf("the share once it was accepted: %+v", share)
	}
	world.administered(otherDevice, []Id{other})
	filer, engine := world.filerOf("another owner's laptop", other, otherDevice)
	world.installIn(world.engine, engine)
	if share := world.listed(filer, shareId); share == nil || share.State != BridgeShareStatePaused || share.Reason != BridgeShareReasonMakerLeft || share.Device != world.hostId {
		t.Fatalf("the share while its holder is no admin: %+v", share)
	}
	ended, err := filer.EndShare(ctx, world.confirmed(), shareId)
	if err != nil || ended.Given || ended.AliasCount != 2 || len(world.aliases(shareId)) != 0 {
		t.Fatalf("the end: %+v, %v", ended, err)
	}
	if head, _ := world.testBridgeFileWorld.heads.savedHead(); head.File(ConfigHeadBridgeSharePath(shareId)) != nil || world.server.row(shareId) != nil {
		t.Error("the ended share's signer or row stayed")
	}
}

// An end holds here at once, whether the server or the other side can be reached or not: the grant is revoked, the pin
// is gone and nobody is let in; the caller is told what is left, and the same act again finishes it.
func TestAShareEndsHereWithTheServerOutOfReach(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	invite, _ := world.turnedOn(24 * time.Hour)
	world.server.unreachable = true
	if _, err := world.filer.EndShare(context.Background(), world.confirmed(), invite.ShareId); !errors.Is(err, ErrBridgeFileUncertain) {
		t.Fatalf("an end the server didn't hear: %v", err)
	}
	world.install()
	if head, _ := world.testBridgeFileWorld.heads.savedHead(); world.letsIn() || len(ReadBridgeShareGrants(head)) != 0 {
		t.Fatal("the share goes on here until the server is reached")
	}
	world.server.unreachable = false
	if _, err := world.filer.EndShare(context.Background(), world.confirmed(), invite.ShareId); err != nil || world.server.row(invite.ShareId) != nil {
		t.Fatalf("the end once the server is reached: %v", err)
	}
	if _, err := world.filer.EndShare(context.Background(), world.confirmed(), invite.ShareId); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("an end of a share that is gone: %v", err)
	}
	if _, err := world.filer.EndShare(context.Background(), world.mcp(), invite.ShareId); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("an agent's end: %v", err)
	}
}

// The other network ended a share this one took, or the server says so: the list says it, and the lasting time says it
// for one that was given.
func TestAShareEndedElsewhereSaysSo(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	ctx := context.Background()
	invite, _ := world.turnedOn(24 * time.Hour)
	world.clock.advance(25 * time.Hour)
	if share := world.listed(world.filer, invite.ShareId); share == nil || share.State != BridgeShareStateEnded || share.Reason != BridgeShareReasonTime || world.letsIn() {
		t.Fatalf("a share past the time its person chose: %+v", share)
	}
	taker := newTestBridgeShareWorld(t, true)
	code, _, shareId := taker.invited(testBridgeShareTargets(32))
	if _, err := testBridgeShareAccept(ctx, taker.filer, taker.confirmed(), code); err != nil {
		t.Fatal(err)
	}
	func() {
		taker.server.stateLock.Lock()
		defer taker.server.stateLock.Unlock()
		delete(taker.server.rows, shareId)
	}()
	if share := taker.listed(taker.filer, shareId); share == nil || share.State != BridgeShareStateEnded || share.Reason != BridgeShareReasonEndedThere {
		t.Fatalf("a share the other network ended: %+v", share)
	}
}

// The yes is to the invite as it was shown: a table swapped by the other network, or by the server, between the look and
// the yes, before the accept's own look or after it, claims nothing and files nothing, and nor does a code that was
// spent, withdrawn or never made, which all answer the same.
func TestAnAcceptIsHeldToWhatWasShown(t *testing.T) {
	ctx := context.Background()
	code := bytes.Repeat([]byte{0xc0}, bridgeShareCodeByteCount)
	wider := func(world *testBridgeShareWorld) []byte {
		seal, err := NewBridgeShareSeal(code, world.other, nil)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := seal.Seal(BridgeShareLabelTargets, Id{}, 1, testBridgeShareInviteTargets(24, 24), mathrand.NewChaCha8([32]byte{0x2a}))
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	swap := func(world *testBridgeShareWorld, shareId Id) {
		sealed := wider(world)
		world.server.stateLock.Lock()
		defer world.server.stateLock.Unlock()
		world.server.rows[shareId].TargetTable = sealed
	}
	for name, change := range map[string]func(world *testBridgeShareWorld, shareId Id){
		"swapped before the yes": swap,
		"swapped as the yes is given": func(world *testBridgeShareWorld, shareId Id) {
			world.server.onLook = func() { swap(world, shareId) }
		},
		"another version": func(world *testBridgeShareWorld, shareId Id) {
			world.server.stateLock.Lock()
			defer world.server.stateLock.Unlock()
			world.server.rows[shareId].TargetTableVersion = 2
		},
		"another network's": func(world *testBridgeShareWorld, shareId Id) {
			world.server.stateLock.Lock()
			defer world.server.stateLock.Unlock()
			world.server.rows[shareId].SharingNetworkId = testConfigId("a third network")
		},
		"withdrawn": func(world *testBridgeShareWorld, shareId Id) {
			world.server.stateLock.Lock()
			defer world.server.stateLock.Unlock()
			delete(world.server.rows, shareId)
		},
		"spent by another network": func(world *testBridgeShareWorld, shareId Id) {
			world.server.stateLock.Lock()
			defer world.server.stateLock.Unlock()
			world.server.rows[shareId].AcceptingNetworkId = testConfigId("a third network")
		},
	} {
		world := newTestBridgeShareWorld(t, true)
		made, _, shareId := world.invited(testBridgeShareTargets(32))
		if !bytes.Equal(made, code) {
			t.Fatal("the world's invite has another code")
		}
		look, err := world.filer.LookInvite(ctx, world.confirmed(), code)
		if err != nil {
			t.Fatal(err)
		}
		if world.server.claims != 0 || world.api.postCount() != 0 || len(look.Targets) != 1 {
			t.Fatalf("the look claimed or filed: %+v", look)
		}
		change(world, shareId)
		if _, err := world.filer.AcceptInvite(ctx, world.confirmed(), code, look.Digest); !errors.Is(err, ErrBridgeFileRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if world.server.claims != 0 || world.api.postCount() != 0 || len(world.server.completions) != 0 {
			t.Errorf("%s: a refused accept claimed or filed", name)
		}
	}

	// a server that claims one table and answers another: the claim is given back
	world := newTestBridgeShareWorld(t, true)
	_, _, shareId := world.invited(testBridgeShareTargets(32))
	world.filer.args.Share.Api = &testBridgeShareLyingClaim{testBridgeShareServer: world.server, table: wider(world)}
	look, err := world.filer.LookInvite(ctx, world.confirmed(), code)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.filer.AcceptInvite(ctx, world.confirmed(), code, look.Digest); !errors.Is(err, ErrBridgeShareTableMismatch) {
		t.Errorf("a claim that answers another table: %v", err)
	}
	if world.server.row(shareId) != nil || world.api.postCount() != 0 {
		t.Error("the claim of another table stayed, or filed")
	}
	// no yes at all is none
	again := newTestBridgeShareWorld(t, true)
	again.invited(testBridgeShareTargets(32))
	for _, shown := range [][]byte{nil, make([]byte, sha256.Size)} {
		if _, err := again.filer.AcceptInvite(ctx, again.confirmed(), code, shown); !errors.Is(err, ErrBridgeFileRefused) || again.server.claims != 0 {
			t.Errorf("an accept that shows it saw %x: %v", shown, err)
		}
	}
}

// A server whose claim answers another table than the one it was given the hash of.
type testBridgeShareLyingClaim struct {
	*testBridgeShareServer
	table []byte
}

func (self *testBridgeShareLyingClaim) ClaimBridgeShare(ctx context.Context, codeHash []byte, targetTableSha256 []byte) (*BridgeShareRow, error) {
	row, err := self.testBridgeShareServer.ClaimBridgeShare(ctx, codeHash, targetTableSha256)
	if err == nil {
		row.TargetTable = bytes.Clone(self.table)
	}
	return row, err
}

// A share's way in is in the list of what was allowed for good (1277) of every admin, under the other network's id, and
// Take back there ends the share as the share's own list does.
func TestAShareIsAmongTheLastingApprovals(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	invite, grantId := world.turnedOn(7 * 24 * time.Hour)
	approvals := &StandingApprovals{
		settings: DefaultStandingApprovalsSettings(), clock: world.clock,
		standing: func() (Id, error) { return world.net.ownerMemberId, nil },
		names:    func() map[Id]string { return map[Id]string{} },
	}
	var taken []byte
	source := approvals.grants(world.hostId, func() (*AclEngine, error) { return world.engine, nil },
		func(ctx context.Context, grantId []byte, check SidecarPresenceCheck) error {
			taken = grantId
			return nil
		})
	rows, err := source.read(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var share *StandingApproval
	for _, row := range rows {
		if row.Kind == StandingApprovalNetwork {
			share = row
		}
	}
	if share == nil || share.NetworkId == nil || *share.NetworkId != world.other || share.SidecarId != world.hostId || share.AdminEnds || share.ExpiresMs == 0 {
		t.Fatalf("the share among the lasting approvals: %+v", share)
	}
	if shareId, given := world.filer.shareOfGrant(context.Background(), grantId); !given || shareId != invite.ShareId {
		t.Fatalf("the share of its grant: %v, %t", shareId, given)
	}
	if _, given := world.filer.shareOfGrant(context.Background(), bytes.Repeat([]byte{0x07}, sha256.Size)); given {
		t.Error("another grant is a share's")
	}
	_ = taken
}

// A share ends with the addresses it named: once the network draws another address block, a target inside the old one is
// served only until that block has drained, since the address may be anybody's by then, a subnet of the same host's among
// them. A target outside the block, on the host's own LAN, goes on. The list says of each target that it is gone, and of a
// share with none left why it ended.
func TestAShareEndsWithTheAddressBlockItNamed(t *testing.T) {
	inside, outside := netip.MustParsePrefix("100.80.9.0/24"), netip.MustParsePrefix("192.168.7.0/24")
	for name, prefixes := range map[string][]netip.Prefix{"one target in the block": {inside, outside}, "every target in the block": {inside}} {
		ctx := context.Background()
		world := newTestBridgeShareWorld(t, true)
		world.withSharesRule()
		request := &BridgeShareInviteRequest{}
		aliases := []uint32{0x8100, 0x8200}[:len(prefixes)]
		for _, prefix := range prefixes {
			request.Targets = append(request.Targets, &BridgeShareTargetRequest{Host: world.hostId, Prefix: prefix})
		}
		invite, err := world.filer.Invite(ctx, world.confirmed(), request)
		if err != nil {
			t.Fatal(err)
		}
		world.completed(invite, aliases...)
		preview, err := world.filer.PreviewShare(ctx, world.confirmed(), invite.ShareId)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.filer.ActivateShare(ctx, world.confirmed(), preview, 30*24*time.Hour); err != nil {
			t.Fatal(err)
		}
		world.install()
		served := func() (targets []netip.Prefix) {
			_, rules := testBridgeCompile(t, world.compileView(), &BridgeCompileLocal{SidecarId: world.hostId, ShareTables: []*BridgeShareRow{world.server.row(invite.ShareId)}})
			for _, share := range rules.GetShares() {
				for _, target := range share.GetTargets() {
					prefix, err := bridgePrefixOf(target.GetTarget())
					if err != nil {
						t.Fatal(err)
					}
					targets = append(targets, prefix.netip())
				}
			}
			return
		}
		if got := served(); !slices.Equal(got, prefixes) {
			t.Fatalf("%s: before the change the host serves %v", name, got)
		}

		drained := world.clock.Now().Add(24 * time.Hour)
		next := world.net.sign(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK, &bridge.BridgeBlock{
			Ipv4Prefix: testBridgePrefix(100, 91, 0, 0, 16), PreviousPrefix: testBridgePrefix(100, 80, 0, 0, 16), DrainUntil: drained.UnixMilli(),
		})
		if _, err := world.heads.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
			return head.WithFile(ConfigHeadBridgeBlockPath, next)
		}); err != nil {
			t.Fatal(err)
		}
		if got := served(); !slices.Equal(got, prefixes) {
			t.Errorf("%s: while the old block drains the host serves %v", name, got)
		}
		if share := world.listed(world.filer, invite.ShareId); share == nil || share.State != BridgeShareStateOn {
			t.Errorf("%s: while the old block drains the list says %+v", name, share)
		}

		// the log's time is what the host judges the drain by
		world.advance(25 * time.Hour)
		world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: world.net.header(), Owners: [][]byte{world.net.ownerMemberId.Bytes()}})
		world.install()
		if got := served(); !slices.Equal(got, prefixes[1:]) {
			t.Errorf("%s: after the old block drained the host serves %v", name, got)
		}
		share := world.listed(world.filer, invite.ShareId)
		if share == nil || len(share.Targets) != len(prefixes) || !share.Targets[0].Gone || len(prefixes) == 2 && share.Targets[1].Gone {
			t.Fatalf("%s: the list after the drain: %+v", name, share)
		}
		if ended := share.State == BridgeShareStateEnded && share.Reason == BridgeShareReasonAddressesChanged; ended != (len(prefixes) == 1) {
			t.Errorf("%s: the list says %s, %s", name, share.State, share.Reason)
		}
	}
}

// Each side's end takes the share's row from api, and a second end of a share this network no longer has is refused.
func TestEndShareTakesItsRowFromApi(t *testing.T) {
	ctx := context.Background()
	sharing := newTestBridgeShareWorld(t, true)
	invite, _, _ := sharing.activatedShare()
	ended, err := sharing.filer.EndShare(ctx, sharing.confirmed(), invite.ShareId)
	if err != nil || !ended.Given || ended.GrantCount != 1 {
		t.Fatalf("the sharing network's end: %+v, %v", ended, err)
	}
	if sharing.server.row(invite.ShareId) != nil {
		t.Fatal("the sharing network's end left the share's row at api")
	}

	accepting := newTestBridgeShareWorld(t, true)
	code, _, shareId := accepting.invited(testBridgeShareTargets(32, 28))
	if _, err := testBridgeShareAccept(ctx, accepting.filer, accepting.confirmed(), code); err != nil {
		t.Fatal(err)
	}
	ended, err = accepting.filer.EndShare(ctx, accepting.confirmed(), shareId)
	if err != nil || ended.Given || ended.AliasCount != 2 {
		t.Fatalf("the accepting network's end: %+v, %v", ended, err)
	}
	if accepting.server.row(shareId) != nil {
		t.Fatal("the accepting network's end left the share's row at api")
	}
	if _, err := accepting.filer.EndShare(ctx, accepting.confirmed(), shareId); !errors.Is(err, ErrBridgeFileRefused) {
		t.Fatalf("an end of a share this network no longer has: %v", err)
	}
}

// Where api cannot be asked, the share ends in the log all the same and the error says why its row stands; the act
// asked again takes the row. A row the other network took first is no failure.
func TestEndShareSaysThatItsRowStands(t *testing.T) {
	ctx := context.Background()
	unreachable := errors.New("api is unreachable")
	sharing := newTestBridgeShareWorld(t, true)
	invite, _, _ := sharing.activatedShare()
	posted := sharing.api.postCount()
	sharing.server.endErr = unreachable
	ended, err := sharing.filer.EndShare(ctx, sharing.confirmed(), invite.ShareId)
	if !errors.Is(err, ErrBridgeFileUncertain) || !errors.Is(err, unreachable) || ended == nil || ended.GrantCount != 1 {
		t.Fatalf("an end api did not take: %+v, %v", ended, err)
	}
	if types := sharing.api.postedTypes(t); len(types) != posted+1 || types[posted] != bridge.SignedType_SIGNED_GRANT_REVOKE {
		t.Fatalf("an end api did not take posted %v", types)
	}
	sharing.install()
	if ended, err = sharing.filer.EndShare(ctx, sharing.confirmed(), invite.ShareId); err != nil || ended.GrantCount != 0 || sharing.server.row(invite.ShareId) != nil {
		t.Fatalf("the end asked again: %+v, %v", ended, err)
	}

	// the accepting side holds no alias the second time, and still takes the row
	accepting := newTestBridgeShareWorld(t, true)
	code, _, shareId := accepting.invited(testBridgeShareTargets(32, 28))
	if _, err := testBridgeShareAccept(ctx, accepting.filer, accepting.confirmed(), code); err != nil {
		t.Fatal(err)
	}
	accepting.server.endErr = unreachable
	if ended, err := accepting.filer.EndShare(ctx, accepting.confirmed(), shareId); !errors.Is(err, unreachable) || ended == nil || ended.AliasCount != 2 {
		t.Fatalf("the accepting network's end api did not take: %+v, %v", ended, err)
	}
	accepting.server.endErr = unreachable
	if _, err := accepting.filer.EndShare(ctx, accepting.confirmed(), shareId); !errors.Is(err, ErrBridgeFileUncertain) || !errors.Is(err, unreachable) {
		t.Fatalf("asked again while api is still unreachable: %v", err)
	}
	if ended, err := accepting.filer.EndShare(ctx, accepting.confirmed(), shareId); err != nil || ended.AliasCount != 0 || accepting.server.row(shareId) != nil {
		t.Fatalf("the accepting network's end asked again: %+v, %v", ended, err)
	}

	first := newTestBridgeShareWorld(t, true)
	gone, _, _ := first.activatedShare()
	first.server.endErr = &SidecarApiError{Status: http.StatusNotFound}
	if ended, err := first.filer.EndShare(ctx, first.confirmed(), gone.ShareId); err != nil || ended.GrantCount != 1 {
		t.Fatalf("an end after the other network's: %+v, %v", ended, err)
	}
}

// An invite nobody took up yet, or whose share no admin activated, ends by its row alone: nothing is filed, and its code
// binds nobody after. Another network's share is not this network's to end.
func TestEndShareWithdrawsAnInvite(t *testing.T) {
	ctx := context.Background()
	for _, accepted := range []bool{false, true} {
		world := newTestBridgeShareWorld(t, true)
		world.withSharesRule()
		invite, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
			{Host: world.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if accepted {
			world.completed(invite, 0x8100)
		}
		if _, err := world.filer.EndShare(ctx, world.mcp(), invite.ShareId); !errors.Is(err, ErrBridgeFileRefused) || world.server.row(invite.ShareId) == nil {
			t.Fatalf("accepted %t: an agent's end: %v", accepted, err)
		}
		ended, err := world.filer.EndShare(ctx, world.confirmed(), invite.ShareId)
		if err != nil || !ended.Given || ended.GrantCount != 0 || ended.AliasCount != 0 {
			t.Fatalf("accepted %t: the invite's end: %+v, %v", accepted, ended, err)
		}
		if world.server.row(invite.ShareId) != nil || world.api.postCount() != 0 {
			t.Fatalf("accepted %t: the invite's end left its row or filed a statement", accepted)
		}
	}

	stranger := newTestBridgeShareWorld(t, true)
	_, _, foreign := stranger.invited(testBridgeShareTargets(32))
	if _, err := stranger.filer.EndShare(ctx, stranger.confirmed(), foreign); !errors.Is(err, ErrBridgeFileRefused) || stranger.server.row(foreign) == nil {
		t.Fatalf("an end of two other networks' share: %v", err)
	}
}

// DELETE /network/bridge/share/<share_id>: the request, a refusal's status kept for the caller, and an answer about
// another share refused.
func TestSidecarApiEndsABridgeShare(t *testing.T) {
	shareId := NewId()
	transport := answerWith(http.StatusOK, `{"share_id":"`+shareId.String()+`"}`)
	if err := newTestSidecarApi(t, transport).DeleteBridgeShare(t.Context(), shareId); err != nil {
		t.Fatal(err)
	}
	request, body := transport.onlyRequest(t)
	if request.Method != http.MethodDelete || request.URL.String() != validSidecarSettings().ApiUrl+"/network/bridge/share/"+shareId.String() || len(body) != 0 ||
		request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Errorf("request %s %s with %d bytes", request.Method, request.URL, len(body))
	}
	refusal := (*SidecarApiError)(nil)
	if err := newTestSidecarApi(t, answerWith(http.StatusNotFound, `{}`)).DeleteBridgeShare(t.Context(), shareId); !errors.As(err, &refusal) || refusal.Status != http.StatusNotFound {
		t.Errorf("a share api does not hold: %v", err)
	}
	if err := newTestSidecarApi(t, answerWith(http.StatusOK, `{"share_id":"`+NewId().String()+`"}`)).DeleteBridgeShare(t.Context(), shareId); !errors.Is(err, ErrSidecarApiReply) {
		t.Errorf("another share's answer: %v", err)
	}
	if err := newTestSidecarApi(t, transport).DeleteBridgeShare(t.Context(), Id{}); !errors.Is(err, ErrSidecarApiArgs) {
		t.Errorf("no share: %v", err)
	}
}
