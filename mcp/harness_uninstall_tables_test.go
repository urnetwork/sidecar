//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What Codex appends to its settings once the person trusts ur's hooks in its /hooks.
const testCodexTrust = "\n[hooks.state.\"/home/dana/.codex/hooks.json\"]\ntrusted_hash = \"sha256:5f2b\"\n"

// Appends text to the file at path, as another program does.
func testAppend(t *testing.T, path string, text string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(content, text...), 0o600); err != nil {
		t.Fatal(err)
	}
	return string(content) + text
}

// Codex keeps the person's trust of ur's hooks in a table after ur's own: the uninstall takes ur's out and keeps it.
func TestUninstallKeepsTheTrustCodexSaved(t *testing.T) {
	for _, own := range []string{"", "model = \"gpt-5.6\"\n", "[mcp_servers.mine]\ncommand = 'mine'"} {
		install, uninstall := testCodexUninstallArgs(t)
		config := filepath.Join(install.Home, ".codex", "config.toml")
		if own != "" {
			testWriteCodexUninstallFixture(t, config, own)
		}
		testInstallHarness(t, install)
		testAppend(t, config, testCodexTrust)
		// an install with nothing to change leaves the record as it is
		testInstallHarness(t, install)
		if err := testCodexUninstallPlan(t, uninstall).Write(); err != nil {
			t.Fatalf("uninstall beside %q: %v", own, err)
		}
		if got, err := os.ReadFile(config); err != nil || string(got) != own+testCodexTrust {
			t.Errorf("the uninstall left %q, %v, not %q", got, err, own+testCodexTrust)
		}
		if _, err := os.Stat(filepath.Join(install.Home, ".codex", "hooks.json")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("ur's hooks stay: %v", err)
		}
	}
}

// A key added under ur's last table would move to another table without it, so nothing is removed.
func TestUninstallRefusesAKeyUnderItsTable(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	testInstallHarness(t, install)
	config := filepath.Join(install.Home, ".codex", "config.toml")
	held := testAppend(t, config, "enabled = true\n"+testCodexTrust)
	if plan, err := PlanHarnessUninstall(uninstall); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("uninstall over a changed table = %v, %v", plan, err)
	}
	if got, err := os.ReadFile(config); err != nil || string(got) != held {
		t.Fatalf("the refused uninstall wrote %q, %v", got, err)
	}
}

// An install that failed after Codex's settings and hooks were written is finished by the next one, though Codex saved
// the person's trust of those hooks meanwhile, and stays removable.
func TestInstallFinishesAfterCodexSavedItsTrust(t *testing.T) {
	const own = "model = \"gpt-5.6\"\n"
	for _, trust := range []string{"", testCodexTrust} {
		install, uninstall, _ := testCodexRelease(t)
		config, hooks := filepath.Join(install.Home, ".codex", "config.toml"), filepath.Join(install.Home, ".codex", "hooks.json")
		testWriteCodexUninstallFixture(t, config, own)
		unlock := testInterruptCodexInstall(t, install)
		testAppend(t, config, trust)
		unlock()
		testInstallHarness(t, install)
		if testHarnessChanged(t, testHarnessCheck(install.StateDirectory), codexHookHarness, "") {
			t.Errorf("with %q the finished install reads as changed", trust)
		}
		if err := testCodexUninstallPlan(t, uninstall).Write(); err != nil {
			t.Fatalf("uninstall with %q: %v", trust, err)
		}
		if got, err := os.ReadFile(config); err != nil || string(got) != own+trust {
			t.Errorf("the uninstall left %q, %v, not %q", got, err, own+trust)
		}
		if _, err := os.Stat(hooks); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("with %q ur's hooks stay: %v", trust, err)
		}
	}
}

// Runs an install that fails once Codex's settings and hooks are written, at a skills folder it may not write to, and
// answers what lets the next one write there.
func testInterruptCodexInstall(t *testing.T, install *HarnessInstallArgs) func() {
	t.Helper()
	skills := filepath.Join(install.Home, harnessAgentsDirectoryName, harnessSkillsDirectoryName)
	if err := os.MkdirAll(skills, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(skills, 0o555); err != nil {
		t.Fatal(err)
	}
	unlock := func() {
		if err := os.Chmod(skills, 0o755); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(unlock)
	plan, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err == nil {
		t.Skip("this account writes to a folder it may not write to")
	}
	for _, name := range []string{"config.toml", "hooks.json"} {
		if written, err := os.ReadFile(filepath.Join(install.Home, ".codex", name)); err != nil || !strings.Contains(string(written), "ur") {
			t.Fatalf("%s was not written before the failure: %q, %v", name, written, err)
		}
	}
	if _, err := os.Stat(plan.Seal.path(install.StateDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed install is sealed: %v", err)
	}
	return unlock
}

// What ur wrote and someone changed since is never taken over by finishing the install.
func TestInstallDoesNotFinishOverChangedEntries(t *testing.T) {
	install, _, _ := testCodexRelease(t)
	unlock := testInterruptCodexInstall(t, install)
	config := filepath.Join(install.Home, ".codex", "config.toml")
	held := testAppend(t, config, "enabled = true\n")
	unlock()
	plan, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("the install finished over changed entries: %v", err)
	}
	if got, err := os.ReadFile(config); err != nil || string(got) != held {
		t.Fatalf("the refused install wrote %q, %v", got, err)
	}
}
