// The record of an install being written: what it says of a grant, and what a write that failed leaves.

package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func testInstallRead(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// A grant is named before the daemon makes it, and until it is revoked or its install stands.
func TestHarnessGatewayGrantRecorded(t *testing.T) {
	state := t.TempDir()
	ingest := sidecar.DefaultSidecarSettings().Ingest
	standing := sidecar.NewId()
	gateway := &HarnessUnfinishedGateway{Network: "home", Harness: codexHookHarness, Agent: "builder", Standing: []sidecar.Id{standing}}
	if err := RecordHarnessGatewayGrant(state, gateway, ingest); err != nil {
		t.Fatal(err)
	}
	read := func() []*HarnessUnfinishedInstall {
		t.Helper()
		installs, err := UnfinishedHarnessInstalls(state, ingest)
		if err != nil {
			t.Fatal(err)
		}
		return installs
	}
	installs := read()
	if len(installs) != 1 || installs[0].Gateway == nil || installs[0].Gateway.Network != "home" || installs[0].Gateway.Agent != "builder" ||
		len(installs[0].Gateway.Standing) != 1 || installs[0].Gateway.Standing[0] != standing {
		t.Fatalf("the grant's record: %+v", installs)
	}
	// not revoked: still named
	if err := installs[0].Undo(false); err != nil {
		t.Fatal(err)
	}
	if installs = read(); len(installs) != 1 || installs[0].Gateway == nil {
		t.Fatalf("a grant that stands is forgotten: %+v", installs)
	}
	if err := installs[0].Undo(true); err != nil {
		t.Fatal(err)
	}
	if installs = read(); len(installs) != 0 {
		t.Fatalf("a revoked grant is still named: %+v", installs[0])
	}

	if err := RecordHarnessGatewayGrant(state, gateway, ingest); err != nil {
		t.Fatal(err)
	}
	if err := ForgetHarnessGatewayGrant(state, codexHookHarness, ingest); err != nil {
		t.Fatal(err)
	}
	if installs = read(); len(installs) != 0 {
		t.Fatalf("a forgotten grant is still named: %+v", installs[0])
	}
	if err := ForgetHarnessGatewayGrant(state, codexHookHarness, ingest); err != nil {
		t.Errorf("nothing to forget: %v", err)
	}
}

// An install without the gateway that finishes one with it does not take over the grant's name: it still has to go.
func TestHarnessGatewayGrantOutlivesAPlainInstall(t *testing.T) {
	home, state := testHarnessHome(t, codexHookHarness), t.TempDir()
	args := testHarnessArgs(codexHookHarness, home, state)
	if err := RecordHarnessGatewayGrant(state, &HarnessUnfinishedGateway{Harness: codexHookHarness, Agent: codexHookHarness}, args.Ingest); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, args)
	installs, err := UnfinishedHarnessInstalls(state, args.Ingest)
	if err != nil || len(installs) != 1 || installs[0].Gateway == nil || 0 < len(installs[0].Restored)+len(installs[0].Removed) {
		t.Fatalf("the grant after a plain install: %+v %v", installs, err)
	}
	gateway := args
	gateway.Gateway = testHarnessGateway()
	testInstallHarness(t, gateway)
	if installs, err = UnfinishedHarnessInstalls(state, args.Ingest); err != nil || len(installs) != 0 {
		t.Fatalf("the grant after its own install: %+v %v", installs, err)
	}
}

// A write that failed before any file leaves no record. One that failed after some leaves it, and says what puts them
// back.
func TestHarnessInstallFailureSaysWhatPutsItBack(t *testing.T) {
	home, state := testHarnessHome(t, claudeHookHarness), t.TempDir()
	plan, err := PlanHarnessInstall(testHarnessArgs(claudeHookHarness, home, state))
	if err != nil {
		t.Fatal(err)
	}
	broken := errors.New("synthetic failure")
	before := testInstallRead(t, filepath.Join(home, ".claude", "settings.json"))
	if err := plan.recorded(func() error { return broken }); !errors.Is(err, broken) || strings.Contains(err.Error(), "ur uninstall") {
		t.Errorf("nothing written: %v", err)
	}
	if installs, err := UnfinishedHarnessInstalls(state, plan.args.Ingest); err != nil || len(installs) != 0 {
		t.Errorf("nothing written, and unfinished: %+v %v", installs, err)
	}
	err = plan.recorded(func() error {
		for _, file := range plan.Files {
			if file.Path == filepath.Join(home, ".claude", "settings.json") {
				if err := plan.writeFile(file); err != nil {
					t.Fatal(err)
				}
			}
		}
		return broken
	})
	if !errors.Is(err, broken) || !strings.Contains(err.Error(), "ur uninstall claude puts back what was written") {
		t.Errorf("one file written: %v", err)
	}
	installs, err := UnfinishedHarnessInstalls(state, plan.args.Ingest)
	if err != nil || len(installs) != 1 || len(installs[0].Restored) != 1 {
		t.Fatalf("one file written: %+v %v", installs, err)
	}
	if err := installs[0].Undo(true); err != nil {
		t.Fatal(err)
	}
	if after := testInstallRead(t, filepath.Join(home, ".claude", "settings.json")); after != before {
		t.Errorf("put back:\n%s", after)
	}
}

// A record that does not read stops an install before its first write, naming the file and nothing in it.
func TestHarnessInstallRecordUnreadable(t *testing.T) {
	home, state := testHarnessHome(t, claudeHookHarness), t.TempDir()
	args := testHarnessArgs(claudeHookHarness, home, state)
	path := harnessInstallRecordPath(state, claudeHookHarness, "")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"fixture-secret\": "), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	before := testInstallRead(t, filepath.Join(home, ".claude", "settings.json"))
	if err := plan.Write(); err == nil || !strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "fixture-secret") {
		t.Errorf("over an unreadable record: %v", err)
	}
	if after := testInstallRead(t, filepath.Join(home, ".claude", "settings.json")); after != before {
		t.Error("it wrote")
	}
}
