package main

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A daemon's target whose one network is in reason, recording each erase.
type testUrEraseTarget struct {
	*testUrDaemonTarget
	reason sidecar.SidecarStateReason
	// the network and the deleted network of each erase
	erased [][2]sidecar.Id
}

func (self *testUrEraseTarget) reasonOf(networkId sidecar.Id) sidecar.SidecarStateReason {
	return self.reason
}

func (self *testUrEraseTarget) erase(ctx context.Context, networkId sidecar.Id, deletedNetworkId sidecar.Id, peerPid int) error {
	self.erased = append(self.erased, [2]sidecar.Id{networkId, deletedNetworkId})
	return nil
}

// ur erase asks on the terminal first, and erases only what this computer heard was deleted. An app that deleted the
// account names the network the server's answer named, which goes on to the core's own check.
func TestEraseNeedsAPersonAndADeletedAccount(t *testing.T) {
	target := &testUrEraseTarget{testUrDaemonTarget: &testUrDaemonTarget{}}
	daemon := startTestControlDaemon(t, target, nil)
	networkId := sidecar.NewId()
	if err := daemon.daemon.AddSidecar(networkId, &sidecar.Sidecar{}); err != nil {
		t.Fatal(err)
	}
	cli, _, _ := newTestUrCli(daemon.socketPath)
	erase := func(answer string) int {
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{answer}}, nil }
		return cli.main(t.Context(), []string{"ur", "erase"})
	}
	target.reason = sidecar.SidecarReasonNetworkDeleted
	if code := erase("n"); code != urExitOk || len(target.erased) != 0 {
		t.Fatalf("a no erased: exit %d, %v", code, target.erased)
	}
	for _, reason := range []sidecar.SidecarStateReason{"", sidecar.SidecarReasonParentLost, sidecar.SidecarReasonSessionEnded} {
		target.reason = reason
		if code := erase("yes"); code != urExitFailed || len(target.erased) != 0 {
			t.Fatalf("a network in %q was erased: exit %d, %v", reason, code, target.erased)
		}
	}
	target.reason = sidecar.SidecarReasonNetworkDeleted
	if code := erase("yes"); code != urExitOk || len(target.erased) != 1 || target.erased[0] != [2]sidecar.Id{networkId, networkId} {
		t.Fatalf("a yes: exit %d, %v", code, target.erased)
	}

	// as the app that deleted the account calls it, before this computer's own token is refused
	target.reason = ""
	deletedId := sidecar.NewId()
	if err := cli.callDaemon(t.Context(), urMethodErase, &urEraseParams{DeletedNetworkId: &deletedId}, false, nil); err == nil || len(target.erased) != 1 {
		t.Fatalf("an unconfirmed call erased: %v, %v", err, target.erased)
	}
	if err := cli.callDaemon(t.Context(), urMethodErase, &urEraseParams{DeletedNetworkId: &deletedId}, true, nil); err != nil {
		t.Fatal(err)
	}
	if len(target.erased) != 2 || target.erased[1] != [2]sidecar.Id{networkId, deletedId} {
		t.Fatalf("the app's call: %v", target.erased)
	}
}

// A running daemon's network: another id changes nothing; its own ends it, and a Sidecar waits for the next login.
func TestEraseEndsTheDaemonsNetwork(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	world.invite()
	network := world.start()
	if enrolled, err := world.boot(network, cloudBootGcp); err != nil || !enrolled {
		t.Fatalf("no enrollment: %v", err)
	}
	networkId := world.net.DefaultNetworkId()
	running := network.hosted()[0].Sidecar
	if err := network.erase(world.ctx, networkId, sidecar.NewId(), os.Getpid()); !errors.Is(err, sidecar.ErrSidecarEraseOtherNetwork) {
		t.Fatalf("an erase for another network: %v", err)
	}
	if len(network.hosted()) != 1 || len(network.instance.Networks()) != 1 {
		t.Fatal("a refused erase stopped the network")
	}
	if err := running.EraseDeletedNetwork(world.ctx, networkId, sidecar.SidecarActMcp, false); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("an agent's erase: %v", err)
	}
	if err := network.erase(world.ctx, networkId, networkId, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	if len(network.hosted()) != 0 || len(network.instance.Networks()) != 0 {
		t.Fatalf("hosts %d, records %v", len(network.hosted()), network.instance.Networks())
	}
	if further, err := network.furtherSidecar(); err != nil || further == nil || further.NetworkId() != nil {
		t.Fatalf("no unenrolled Sidecar waits for the next login: %v", err)
	}
}
