//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecartest

import (
	"errors"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The test's own process stands in its table as the system has it, so a daemon that kept its start finds the same one,
// and the walk above it reaches the harness, also once a second harness has the process.
func TestFakeProcessTableOfThisProcess(t *testing.T) {
	own, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	table, err := NewFakeProcessTableOfThisProcess()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := table.Process(os.Getpid()); !errors.Is(err, sidecar.ErrProcessUnknown) {
		t.Fatalf("this process before it was put there: %v", err)
	}
	for range 2 {
		harness := NewFakeHarness(table, 1, FakeHarnessClaudeCode, "/tmp/sidecartest", nil)
		shell := table.Spawn(harness.Process().Identity.Pid, "bash")
		if spawned := table.SpawnPid(os.Getpid(), shell.Identity.Pid, "ur"); spawned.Identity != own.Identity {
			t.Fatalf("this process is %+v there, and %+v to the system", spawned.Identity, own.Identity)
		}
		ancestors, err := sidecar.ProcessAncestors(table, os.Getpid(), 8)
		if err != nil {
			t.Fatal(err)
		}
		if len(ancestors) != 3 || ancestors[0].Identity != own.Identity || ancestors[1].Identity != shell.Identity || ancestors[2].Identity != harness.Process().Identity {
			t.Fatalf("the walk from this process: %+v", ancestors)
		}
	}
}
