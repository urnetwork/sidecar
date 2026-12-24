package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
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
	// the network of each erase of what a login that was cut off left
	leftovers []sidecar.Id
}

func (self *testUrEraseTarget) reasonOf(networkId sidecar.Id) sidecar.SidecarStateReason {
	return self.reason
}

func (self *testUrEraseTarget) erase(ctx context.Context, networkId sidecar.Id, deletedNetworkId sidecar.Id, peerPid int) error {
	self.erased = append(self.erased, [2]sidecar.Id{networkId, deletedNetworkId})
	return nil
}

func (self *testUrEraseTarget) eraseUnenrolled(ctx context.Context, deletedNetworkId sidecar.Id, peerPid int) error {
	self.leftovers = append(self.leftovers, deletedNetworkId)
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
	for _, confirmed := range []bool{false, true} {
		err := cli.callDaemon(t.Context(), urMethodEraseUnenrolled, &urEraseUnenrolledParams{DeletedNetworkId: deletedId}, confirmed, nil)
		if (err == nil) != confirmed || (len(target.leftovers) != 0) != confirmed {
			t.Fatalf("a cut-off login's leftovers, confirmed %t: %v, %v", confirmed, err, target.leftovers)
		}
	}
	if len(target.erased) != 2 || target.leftovers[0] != deletedId {
		t.Fatalf("the leftovers' call: %v, %v", target.erased, target.leftovers)
	}
}

// A running daemon's network: another id changes nothing, least of all the one of another network of this computer; its
// own ends it, and a Sidecar waits for the next login.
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
	other := sidecar.SidecarNetworkRecord{NetworkId: sidecar.NewId(), ClientId: sidecar.NewId(), SidecarId: sidecar.NewId(), ConnectInstanceId: sidecar.NewId()}
	if err := network.instance.RecordNetwork(other); err != nil {
		t.Fatal(err)
	}
	// a mark and the record's end are one write, so a network whose record stands has none
	unmarked := func() {
		t.Helper()
		if len(network.hosted()) != 1 || len(network.instance.Networks()) != 2 {
			t.Fatalf("a refused erase left %d networks running and the records %v", len(network.hosted()), network.instance.Networks())
		}
	}
	unmarked()
	call := func(method string, networkId sidecar.Id, params any) error {
		t.Helper()
		methods := urEraseMethods(network)
		index := slices.IndexFunc(methods, func(candidate *sidecar.DaemonMethod) bool { return candidate.Name == method })
		encoded, err := json.Marshal(params)
		if index < 0 || err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		_, err = methods[index].Handler(world.ctx, &sidecar.DaemonCall{
			Hello: &sidecar.DaemonHello{PeerPid: int64(os.Getpid())}, NetworkId: networkId, Params: encoded, Confirmed: true,
		})
		return err
	}
	if err := call(urMethodErase, networkId, &urEraseParams{DeletedNetworkId: &other.NetworkId}); !errors.Is(err, sidecar.ErrSidecarEraseOtherNetwork) {
		t.Fatalf("an erase for the computer's other network: %v", err)
	}
	unmarked()
	for _, enrolled := range []sidecar.Id{networkId, other.NetworkId} {
		if err := call(urMethodEraseUnenrolled, sidecar.Id{}, &urEraseUnenrolledParams{DeletedNetworkId: enrolled}); !errors.Is(err, sidecar.ErrSidecarEraseOtherNetwork) {
			t.Fatalf("a network of this computer erased as a cut-off login: %v", err)
		}
	}
	unmarked()
	// the Sidecar that waits for a login has no runs: the hosted networks' decide who asks
	process, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil || process == nil || !process.Identity.Known() {
		t.Fatalf("this process can't be read: %v", err)
	}
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	run := &sidecar.RunFile{RunId: sidecar.NewId(), Harness: "fixture", ProcessId: process.Identity.Pid, ProcessStartMillis: process.Identity.StartMillis}
	if err := runs.Create(world.ctx, run); err != nil {
		t.Fatal(err)
	}
	if err := call(urMethodEraseUnenrolled, sidecar.Id{}, &urEraseUnenrolledParams{DeletedNetworkId: sidecar.NewId()}); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("a call from under an agent: %v", err)
	}
	if err := runs.SetProcess(world.ctx, run.RunId, sidecar.ProcessIdentity{}); err != nil {
		t.Fatal(err)
	}
	if err := call(urMethodEraseUnenrolled, sidecar.Id{}, &urEraseUnenrolledParams{DeletedNetworkId: sidecar.NewId()}); err != nil {
		t.Fatalf("a network with nothing here: %v", err)
	}
	unmarked()
	if err := running.EraseDeletedNetwork(world.ctx, networkId, sidecar.SidecarActMcp, false); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("an agent's erase: %v", err)
	}
	if err := network.erase(world.ctx, networkId, networkId, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	if records := network.instance.Networks(); len(network.hosted()) != 0 || len(records) != 1 || records[0].NetworkId != other.NetworkId {
		t.Fatalf("hosts %d, records %v", len(network.hosted()), network.instance.Networks())
	}
	if further, err := network.furtherSidecar(); err != nil || further == nil || further.NetworkId() != nil {
		t.Fatalf("no unenrolled Sidecar waits for the next login: %v", err)
	}
}
