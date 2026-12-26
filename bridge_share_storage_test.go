//go:build !ios_extension

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// An api that refuses every invite, look and claim with err.
type testBridgeShareRefusingApi struct {
	*testBridgeShareServer
	err error
}

func (self *testBridgeShareRefusingApi) InviteBridgeShare(ctx context.Context, args *BridgeShareInviteArgs) (*BridgeShareInviteReply, error) {
	return nil, self.err
}

func (self *testBridgeShareRefusingApi) LookBridgeShare(ctx context.Context, codeHash []byte) (*BridgeShareInviteLook, error) {
	return nil, self.err
}

// While this network's own devices hold its log, on Pro as on Community, no share is given, taken, turned on or used:
// each is refused with that reason, before api is asked, and the list says why nothing is offered. A share that stands
// can still be ended. A device that hasn't heard yet is refused by api, with the same reason.
func TestAShareNeedsTheStorageWithUs(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	ctx := t.Context()
	code, _, shareId := world.invited(testBridgeShareTargets(32))
	request := &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{{Host: world.hostId, Prefix: netip.MustParsePrefix("100.64.0.1/32")}}}
	preview := &BridgeSharePreview{ShareId: shareId, AcceptingNetworkId: world.other}
	stores := func(limits *QuotaLimits) {
		world.sidecar.storage.stateLock.Lock()
		defer world.sidecar.storage.stateLock.Unlock()
		world.sidecar.storage.limits.limits = limits
	}
	refused := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, ErrBridgeFileRefused) || !errors.Is(err, ErrBridgeShareOwnStorage) || BridgeShareRefusalReason(err) != BridgeShareRefusedOwnStorage {
			t.Errorf("%s: %v, reason %q", name, err, BridgeShareRefusalReason(err))
		}
	}
	own, hosted := false, true
	for name, limits := range map[string]*QuotaLimits{
		"Community": {Tier: storageTierCommunity, StorageHosted: &own},
		"Pro":       {Tier: storageTierPro, StorageHosted: &own},
	} {
		stores(limits)
		looks := world.server.looks
		_, err := world.filer.Invite(ctx, world.confirmed(), request)
		refused(name+"'s invite", err)
		_, err = world.filer.LookInvite(ctx, world.confirmed(), code)
		refused(name+"'s look", err)
		_, err = world.filer.AcceptInvite(ctx, world.confirmed(), code, []byte("a look's digest"))
		refused(name+"'s accept", err)
		_, err = world.filer.ActivateShare(ctx, world.confirmed(), preview, time.Hour)
		refused(name+"'s activation", err)
		_, err = world.filer.UseShare(ctx, world.confirmed(), shareId, time.Hour)
		refused(name+"'s use", err)
		if world.server.looks != looks {
			t.Errorf("%s: api was asked", name)
		}
		list, err := world.filer.ListShares(ctx)
		if err != nil || list.Blocked != BridgeSharesBlockedOwnStorage {
			t.Errorf("%s's list: %+v, %v", name, list, err)
		}
	}
	// a free network whose log our servers have held all along
	for _, limits := range []*QuotaLimits{nil, {Tier: storageTierCommunity, StorageHosted: &hosted, StorageRule: QuotaStorageRuleStays}} {
		stores(limits)
		if _, err := world.filer.LookInvite(ctx, world.confirmed(), code); err != nil {
			t.Errorf("a look with the storage with us: %v", err)
		}
		if list, err := world.filer.ListShares(ctx); err != nil || list.Blocked != "" {
			t.Errorf("the list with the storage with us: %+v, %v", list, err)
		}
	}
	accepted, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code)
	if err != nil {
		t.Fatal(err)
	}
	stores(&QuotaLimits{Tier: storageTierPro, StorageHosted: &own})
	if _, err := world.filer.EndShare(ctx, world.confirmed(), accepted.ShareId); err != nil || len(world.aliases(accepted.ShareId)) != 0 {
		t.Errorf("the end of a share that stood: %v", err)
	}

	stores(nil)
	world.filer.args.Share.Api = &testBridgeShareRefusingApi{testBridgeShareServer: world.server, err: &SidecarApiError{
		Route: bridgeShareAcceptRoute, Status: http.StatusForbidden, Code: bridgeShareApiCodeOwnStorage,
	}}
	_, err = world.filer.Invite(ctx, world.confirmed(), request)
	refused("api's refusal of an invite", err)
	_, err = world.filer.LookInvite(ctx, world.confirmed(), code)
	refused("api's refusal of a look", err)
}
