//go:build !js && !ios && !android && !sdk_mobile_bind

// Whole removals against each recorded configuration, the approved bytes, and private metadata.
package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The new executable need not have the original person's path.
func testSealRemoval(t *testing.T, args *HarnessInstallArgs) *HarnessRemoval {
	t.Helper()
	plan, err := PlanHarnessRemoval(&HarnessUninstallArgs{Home: args.Home, StateDirectory: args.StateDirectory, Instance: args.Instance, Harness: args.Harness, UrPath: filepath.Join(args.Home, "new", "ur"), Ingest: args.Ingest}, args.ProjectDirectory, nil)
	if err != nil || plan == nil {
		t.Fatalf("%s removal: %v", args.Harness, err)
	}
	t.Cleanup(plan.Close)
	return plan
}

// Every user's line and every unrelated file from the six recorded harnesses must survive
// two installs, preview, and removal, including the second Antigravity skill directory.
func TestUninstallSealedAdapters(t *testing.T) {
	names := []string{"claude", "codex", "grok", "agy", "gemini", "copilot"}
	for _, name := range names {
		home, state := testHarnessHome(t, name), t.TempDir()
		args := testHarnessArgs(name, home, state)
		args.Ingest.InstallHarnesses = names
		original := testAgyTree(t, home)
		testInstallHarness(t, args)
		testInstallHarness(t, args)
		installed := testAgyTree(t, home)
		plan := testSealRemoval(t, args)
		if plan.Diff() == "" {
			t.Fatalf("%s missing preview", name)
		}
		if changed := testAgyChangedPaths(installed, testAgyTree(t, home)); len(changed) > 0 {
			t.Fatalf("%s preview wrote %v", name, changed)
		}
		if err := plan.Write(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if changed := testAgyChangedPaths(original, testAgyTree(t, home)); len(changed) > 0 {
			t.Errorf("%s changed %v", name, changed)
		}
	}
}

// A first install with a gateway must also be reversible without an earlier plain install.
func TestUninstallSealedDefault(t *testing.T) {
	gateway := testHarnessGateway()
	gateway.Default = true
	args := testGatewayInstallArgs(t.TempDir(), t.TempDir(), gateway)
	path := filepath.Join(args.Home, ".codex", "config.toml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# keep\nmodel = \"other\"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	original := testAgyTree(t, args.Home)
	testInstallHarness(t, args)
	plan := testSealRemoval(t, args)
	if err := plan.Write(); err != nil || !plan.GatewayRemoved {
		t.Fatalf("whole gateway removal: %v", err)
	}
	if changed := testAgyChangedPaths(original, testAgyTree(t, args.Home)); len(changed) > 0 {
		t.Fatalf("not restored: %v", changed)
	}
}

// A newer ur installs over its own gateway default. What the first install replaced is still what a removal restores.
func TestUninstallSealedDefaultAfterUpgrade(t *testing.T) {
	codex, claude := testHarnessGateway(), testClaudeGatewayTemplate().gateway
	codex.Default, claude.Default = true, true
	for _, row := range []struct {
		harness  string
		gateway  *HarnessGateway
		path     string
		settings string
	}{
		{harness: codexHookHarness, gateway: codex, path: ".codex/config.toml", settings: "# keep\nmodel = \"other\"\n"},
		{harness: claudeHookHarness, gateway: claude, path: ".claude/settings.json", settings: "{\n  \"apiKeyHelper\": \"mine\",\n  \"theme\": \"dark\"\n}\n"},
	} {
		args := testHarnessArgs(row.harness, t.TempDir(), t.TempDir())
		args.Gateway = row.gateway
		if err := harnessWriteFile(filepath.Join(args.Home, row.path), []byte(row.settings), 0o600, true); err != nil {
			t.Fatal(err)
		}
		original := testAgyTree(t, args.Home)
		// Claude Code's overlay is replaced only by the ur that sealed it, so its install changes by its record's form
		testInstallHarness(t, args)
		upgraded := *args
		if row.harness == claudeHookHarness {
			upgraded.RecordRequired = true
		} else {
			upgraded.UrPath = "/opt/newer/ur"
		}
		testInstallHarness(t, &upgraded)
		plan := testSealRemoval(t, &upgraded)
		if err := plan.Write(); err != nil || !plan.GatewayRemoved {
			t.Fatalf("%s: remove the upgraded install: %v", row.harness, err)
		}
		if changed := testAgyChangedPaths(original, testAgyTree(t, args.Home)); 0 < len(changed) {
			t.Errorf("%s: not restored, %v:\n%s", row.harness, changed, testGatewayRead(t, filepath.Join(args.Home, row.path)))
		}
	}
}

// Neither the new record nor the removal preview may contain a bearer.
func TestUninstallSealedTelemetry(t *testing.T) {
	pair := testTelemetryPair(testTelemetryPort, "synthetic removal fixture")
	args := testTelemetryArgs(t, "claude", pair)
	original := testAgyTree(t, args.Home)
	install := testInstallHarness(t, args)
	plan := testSealRemoval(t, args)
	edits, err := os.ReadFile(harnessInstallEditsPath(install.Seal, args.StateDirectory))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(edits), pair.Token) || strings.Contains(plan.Diff(), pair.Token) {
		t.Fatal("telemetry token in metadata or preview")
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	if changed := testAgyChangedPaths(original, testAgyTree(t, args.Home)); len(changed) > 0 {
		t.Fatalf("not restored: %v", changed)
	}
}

// Changing a file or redirecting a linked config between preview and approval must stop
// every write, including removal of skills and metadata.
func TestUninstallSealedDrift(t *testing.T) {
	args := testHarnessArgs("claude", t.TempDir(), t.TempDir())
	testInstallHarness(t, args)
	plan := testSealRemoval(t, args)
	path := filepath.Join(args.Home, ".claude", "settings.json")
	if err := os.WriteFile(path, []byte("{\"user\":true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	home, state := testAgyTree(t, args.Home), testAgyTree(t, args.StateDirectory)
	if err := plan.Write(); err == nil {
		t.Fatal("changed settings accepted")
	}
	if changed := testAgyChangedPaths(home, testAgyTree(t, args.Home)); len(changed) > 0 {
		t.Errorf("home changed: %v", changed)
	}
	if changed := testAgyChangedPaths(state, testAgyTree(t, args.StateDirectory)); len(changed) > 0 {
		t.Errorf("state changed: %v", changed)
	}
}
