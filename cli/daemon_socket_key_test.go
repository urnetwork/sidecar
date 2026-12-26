package cli

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// On the real engines and ur daemon's own head reader over evs, with no file put in by hand: the first device's
// bootstrap makes the network's K_sock, which the second device reads. Before the second device's RevokeDevice of the
// first returns, its own flow has saved a head whose key is another, the one the first device held kept beside it for
// the overlap; and another save right after changes nothing, since the push that brought the key was signed past the
// removal. On the code before, no network had a key, and nothing rotated one.
func TestUrDaemonsRevocationRotatesTheSocketKeyAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	first, _, result := bootstrapTestDaemonOwner(t, ctx, net, engines)
	if startUrConfigFollower(first, sidecar.NewNoopLogger()) == nil {
		t.Fatal("no follower started on the first device")
	}
	if _, err := first.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	second, client := testUrJoinSecondOwnerDevice(t, ctx, net, engines, first, result)
	fileOf := func() *protocol.SocketKeyFile {
		t.Helper()
		base := client.State().Base()
		head, err := second.ConfigFollower().Heads().ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
		if err != nil {
			t.Fatalf("the head of the base at %d: %v", base.GetVersion(), err)
		}
		file, err := sidecar.ParseSocketKeyFile(head.File(sidecar.ConfigHeadSocketKeyPath))
		if err != nil {
			t.Fatalf("the network's K_sock at %d: %v", base.GetVersion(), err)
		}
		return file
	}
	made := fileOf()
	if len(made.GetPreviousKey()) != 0 {
		t.Fatal("a new network's key came with a rotation")
	}

	// the gates load each statement a device posts before its post answers, as in
	// TestUrDaemonsRevocationReSignsTheBridgeBlockAtOnce
	api := engines.Api()
	networkId := first.Identity().NetworkId
	api.RouteConfigDelta(networkId, func(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error) {
		pin, err := api.AppendStatement(ctx, networkId, signedBytes)
		if err != nil {
			return nil, err
		}
		if err := engines.Sync(ctx, networkId); err != nil {
			return nil, err
		}
		return pin, nil
	})
	t.Cleanup(func() { api.RouteConfigDelta(networkId, nil) })
	revokeCtx, revokeCancel := context.WithTimeout(ctx, urTestTimeout)
	defer revokeCancel()
	plan, err := second.PreviewDeviceRevoke(revokeCtx, first.Identity().SidecarId, sidecar.DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if entry, _, err := second.RevokeDevice(revokeCtx, plan.PlanId, nil, nil); err != nil || entry == nil {
		t.Fatalf("the revocation: %v %v", entry, err)
	}
	rotated := fileOf()
	if bytes.Equal(rotated.GetCurrentKey(), made.GetCurrentKey()) || !bytes.Equal(rotated.GetPreviousKey(), made.GetCurrentKey()) ||
		rotated.GetRotatedAtMs() <= 0 {
		t.Fatalf("the key the revoked device held still stands alone after its removal, rotated at %d", rotated.GetRotatedAtMs())
	}

	if err := engines.Sync(ctx, networkId); err != nil {
		t.Fatal(err)
	}
	if pin, err := client.ConfirmedWriter().SaveBridgeBlock(ctx); err != nil || pin != nil {
		t.Fatalf("a save with nothing left to rotate published a base: %v, %v", pin, err)
	}
	if still := fileOf(); !bytes.Equal(still.GetCurrentKey(), rotated.GetCurrentKey()) {
		t.Fatal("the key was rotated twice for one removal")
	}
}
