//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A caller's ancestry where a daemon hosts several networks (daemon_hosted_beside.go): a harness of any hosted network
// is found among the caller's ancestors, a read taints and marks its runs whichever network the call names, and another
// network whose keychain is locked is passed over while the named one's own refuses.

package sidecar

import (
	"errors"
	"os"
	"slices"
	"testing"
)

// A Sidecar with a run store of its own on an instance of its own, and a run of a harness that is this process.
func newHostedBesideTestSidecar(t *testing.T, name string) (*Sidecar, *SidecarInstance, *RunStore) {
	t.Helper()
	networkId := testConfigId(name)
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, networkId)
	settings := validSidecarSettings()
	settings.Enclave = nil
	running := &Sidecar{instance: instance, networkId: &networkId, settings: settings, clock: RealClock{}}
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	return running, instance, runs
}

// Files in runs a run whose harness process this test is, so the test's own pid is a caller the harness runs.
func createHostedBesideTestRun(t *testing.T, runs *RunStore) Id {
	t.Helper()
	process, err := SystemProcessTable().Process(os.Getpid())
	if err != nil || !process.Identity.Known() {
		t.Fatalf("this process cannot be read: %v", err)
	}
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{
		RunId: runId, Harness: "fixture", ProcessId: process.Identity.Pid, ProcessStartMillis: process.Identity.StartMillis,
	}); err != nil {
		t.Fatal(err)
	}
	return runId
}

func TestHarnessAncestorAsksEveryHostedNetwork(t *testing.T) {
	pid := os.Getpid()
	named, namedInstance, _ := newHostedBesideTestSidecar(t, "named network")
	other, _, otherRuns := newHostedBesideTestSidecar(t, "other network")
	locked, lockedInstance, _ := newHostedBesideTestSidecar(t, "locked network")
	createHostedBesideTestRun(t, otherRuns)
	lockedInstance.Lock()
	if named.HarnessAncestor(t.Context(), pid) {
		t.Fatal("a network no daemon hosts asked another one")
	}
	daemon := &Daemon{}
	for _, running := range []*Sidecar{named, locked} {
		if err := daemon.AddSidecar(*running.networkId, running); err != nil {
			t.Fatal(err)
		}
	}
	if named.HarnessAncestor(t.Context(), pid) {
		t.Fatal("a locked network holds the person from every other one")
	}
	if !locked.HarnessAncestor(t.Context(), pid) {
		t.Fatal("a caller is let through to a network whose own runs cannot be read")
	}
	if err := daemon.AddSidecar(*other.networkId, other); err != nil {
		t.Fatal(err)
	}
	if !named.HarnessAncestor(t.Context(), pid) {
		t.Fatal("a harness of another hosted network confirms as the person")
	}
	if under, err := named.HarnessAncestorKnown(t.Context(), pid); err != nil || under {
		t.Fatalf("the network's own runs read as another's: %t, %v", under, err)
	}
	if daemon.RemoveSidecar(*other.networkId) != other {
		t.Fatal("the other network was not hosted")
	}
	if named.HarnessAncestor(t.Context(), pid) {
		t.Fatal("a network the daemon no longer hosts is still asked")
	}
	namedInstance.Lock()
	if !named.HarnessAncestor(t.Context(), pid) {
		t.Fatal("a caller is let through while the named network's runs are locked")
	}
}

func TestAncestorRunsOfEveryHostedNetworkAreTaintedAndMarked(t *testing.T) {
	pid := os.Getpid()
	named, namedInstance, namedRuns := newHostedBesideTestSidecar(t, "named network")
	other, _, otherRuns := newHostedBesideTestSidecar(t, "other network")
	locked, lockedInstance, _ := newHostedBesideTestSidecar(t, "locked network")
	lockedInstance.Lock()
	daemon := &Daemon{}
	for _, running := range []*Sidecar{named, other, locked} {
		if err := daemon.AddSidecar(*running.networkId, running); err != nil {
			t.Fatal(err)
		}
	}
	ownId, otherId := createHostedBesideTestRun(t, namedRuns), createHostedBesideTestRun(t, otherRuns)
	unrelated := NewId()
	if err := otherRuns.Create(t.Context(), &RunFile{RunId: unrelated, Harness: "fixture", ProcessId: pid, ProcessStartMillis: 1}); err != nil {
		t.Fatal(err)
	}
	if err := named.TaintAncestorRuns(t.Context(), pid); err != nil {
		t.Fatal(err)
	}
	if !namedRuns.TaintRecorded(ownId) || !otherRuns.TaintRecorded(otherId) {
		t.Fatalf("the caller's runs after the read: own tainted %t, the other network's %t", namedRuns.TaintRecorded(ownId), otherRuns.TaintRecorded(otherId))
	}
	if otherRuns.TaintRecorded(unrelated) {
		t.Fatal("a run of another process was tainted")
	}
	if err := named.MarkAncestorRuns(t.Context(), pid, RunMarkLimitedUse); err != nil {
		t.Fatal(err)
	}
	for runId, runs := range map[Id]*RunStore{ownId: namedRuns, otherId: otherRuns} {
		if run, err := runs.Get(runId); err != nil || !slices.Contains(run.Marks, RunMarkLimitedUse) {
			t.Fatalf("a run of the caller's carries no mark: %+v, %v", run, err)
		}
	}
	// the named network's own runs still fail the read they cannot be tainted for
	namedInstance.Lock()
	if err := named.TaintAncestorRuns(t.Context(), pid); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("a read of a locked network taints: %v", err)
	}
}
