// Who may confirm what only a person does (caller_harness.go): a caller a harness runs is refused whichever hosted
// network the harness runs under, and where a network's runs cannot be read, as a lost one's cannot, the process names
// decide, so the person starts a lost network over and an agent's shell does not.

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A process table that holds one chain: the caller first, then each ancestor by name.
type testCallerProcesses struct {
	pid   int
	names []string
}

func (self *testCallerProcesses) Process(pid int) (*sidecar.ProcessInfo, error) {
	i := pid - self.pid
	if i < 0 || len(self.names) <= i {
		return nil, sidecar.ErrProcessUnknown
	}
	return &sidecar.ProcessInfo{Identity: sidecar.ProcessIdentity{Pid: pid, StartMillis: int64(1000 - i)}, ParentPid: pid + 1, Name: self.names[i]}, nil
}

// A running Sidecar whose network's keychain is lost, by the state the instance finds after its wrap was removed.
func newTestLostSidecar(ctx context.Context, t *testing.T, net *sidecartest.Net) (sidecar.Id, *sidecar.Sidecar) {
	t.Helper()
	prepared, err := net.StartSidecar("lost", nil)
	if err != nil {
		t.Fatal(err)
	}
	prepared.Close()
	// a store that keeps a lost network's files aside, which the memory one does not
	backend, err := sidecar.NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keyStore := sidecar.NewSidecarMemoryKeyStore()
	open := func(networkId *sidecar.Id) (*sidecar.Sidecar, func()) {
		instance, err := sidecar.NewSidecarInstance(ctx, &sidecar.SidecarInstanceArgs{Backend: backend, KeyStore: keyStore, Settings: prepared.Settings})
		if err != nil {
			t.Fatal(err)
		}
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		running, err := sidecar.NewSidecar(ctx, &memberFillHost{store: instance.Store(networkId), keyStore: keyStore}, nil, prepared.Settings)
		if err != nil {
			t.Fatal(err)
		}
		return running, func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), urTestTimeout)
			defer cancel()
			if err := running.CloseAndWait(closeCtx); err != nil {
				t.Error(err)
			}
			instance.Close()
		}
	}
	networkId := sidecar.NewId()
	enrolling, end := open(nil)
	if err := sidecartest.AwaitSidecarState(ctx, enrolling, sidecar.SidecarStateUnenrolled); err != nil {
		t.Fatal(err)
	}
	if err := enrolling.Enroll(ctx, &sidecar.SidecarEnrollCredential{AuthKey: prepared.Api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})}); err != nil {
		t.Fatal(err)
	}
	end()
	entries, err := backend.List("")
	if err != nil {
		t.Fatal(err)
	}
	removed := 0
	for _, entry := range entries {
		if strings.Contains(entry.Name, networkId.String()) && strings.HasSuffix(entry.Name, "/keychain.wrap") {
			if err := backend.Remove(entry.Name); err != nil {
				t.Fatal(err)
			}
			removed += 1
		}
	}
	if removed != 1 {
		t.Fatalf("%d wraps of the network's keychain were removed", removed)
	}
	lost, end := open(&networkId)
	t.Cleanup(end)
	if err := sidecartest.AwaitSidecarState(ctx, lost, sidecar.SidecarStateUnenrolled); err != nil {
		t.Fatal(err)
	}
	if status := lost.Status(); status.Reason != sidecar.SidecarReasonKeystoreLost {
		t.Fatalf("the fixture's network is not lost: %+v", status)
	}
	return networkId, lost
}

// A confirmed start over is refused to an agent's shell and leaves the network lost; the person's own terminal gets it.
func TestStartOverRefusesACallerAHarnessRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	networkId, lost := newTestLostSidecar(ctx, t, net)
	other, err := net.AddSidecarIn("harness", sidecar.NewId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	daemon := &sidecar.Daemon{}
	if err := daemon.AddSidecar(networkId, lost); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(other.NetworkId(), other.Sidecar()); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	process, err := sidecar.SystemProcessTable().Process(pid)
	if err != nil || !process.Identity.Known() {
		t.Fatalf("this process cannot be read: %v", err)
	}
	person := &testCallerProcesses{pid: pid, names: []string{"ur", "zsh", "terminal"}}
	target := &urDaemonNetwork{daemon: daemon, processes: person}
	refused := func(name string, pid int) {
		t.Helper()
		if result, err := target.startOver(ctx, networkId.String(), pid); result != nil || !errors.Is(err, errUrCallerUnderHarness) {
			t.Fatalf("%s started the network over: %+v, %v", name, result, err)
		}
		if status := lost.Status(); status.Reason != sidecar.SidecarReasonKeystoreLost {
			t.Fatalf("%s changed the lost network: %+v", name, status)
		}
	}
	refused("a caller the socket does not name", 0)
	target.processes = &testCallerProcesses{pid: pid, names: []string{"ur", "sh", "claude", "zsh"}}
	refused("an agent's shell", pid)
	target.processes = &testCallerProcesses{pid: pid, names: []string{"ur", "sh", "node", "zsh"}}
	refused("a shell a harness's runtime may run", pid)
	target.processes = person
	runs, err := other.Sidecar().Runs()
	if err != nil {
		t.Fatal(err)
	}
	run := &sidecar.RunFile{RunId: sidecar.NewId(), Harness: "fixture", ProcessId: pid, ProcessStartMillis: process.Identity.StartMillis}
	if err := runs.Create(ctx, run); err != nil {
		t.Fatal(err)
	}
	refused("a harness under another hosted network", pid)
	if daemon.RemoveSidecar(other.NetworkId()) == nil {
		t.Fatal("the harness's network was not hosted")
	}

	// ur update's caller is judged by the names too where the network's runs are lost
	call := &sidecar.DaemonCall{Sidecar: lost, Hello: &sidecar.DaemonHello{PeerPid: int64(pid)}}
	if result, err := urUpdateCallerMethods(target)[0].Handler(ctx, call); !errors.Is(err, sidecar.ErrSidecarKeystoreLost) {
		t.Errorf("a daemon whose runs are lost answers ur update %+v, %v", result, err)
	}

	if result, err := target.startOver(ctx, networkId.String(), pid); err != nil || result.NetworkId != networkId {
		t.Fatalf("the person's own terminal did not start the network over: %+v, %v", result, err)
	}
}

// With every hosted network's runs read, a runtime other programs run on too is no harness, and a harness ur is not set
// up in, which reports no run, is one by its name.
func TestCallerUnderHarnessByName(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	home, err := net.AddSidecarIn("home", sidecar.NewId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	read := []sidecar.DaemonNetwork{{NetworkId: home.NetworkId(), Sidecar: home.Sidecar()}}
	unread := append([]sidecar.DaemonNetwork{{NetworkId: sidecar.NewId(), Sidecar: &sidecar.Sidecar{}}}, read...)
	pid := os.Getpid()
	for _, row := range []struct {
		hosted []sidecar.DaemonNetwork
		names  []string
		under  bool
	}{
		{read, []string{"ur", "zsh"}, false},
		{read, []string{"ur", "bash", "node"}, false},
		{read, []string{"ur", "bash", "codex"}, true},
		{read, nil, true},
		{unread, []string{"ur", "zsh"}, false},
		{unread, []string{"ur", "bash", "node"}, true},
	} {
		table := &testCallerProcesses{pid: pid, names: row.names}
		if under := urCallerUnderHarness(ctx, row.hosted, table, defaultUrUpdateSettings(), pid); under != row.under {
			t.Errorf("%q with %d networks: under a harness %t", row.names, len(row.hosted), under)
		}
	}
}
