//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testCodexUninstallArgs(t *testing.T) (*HarnessInstallArgs, *HarnessUninstallArgs) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fixtures name POSIX paths")
	}
	install := testHarnessArgs(codexHookHarness, t.TempDir(), t.TempDir())
	return install, &HarnessUninstallArgs{
		Harness: install.Harness, Home: install.Home, StateDirectory: install.StateDirectory,
		UrPath: install.UrPath, Ingest: install.Ingest,
	}
}

func testCodexUninstallPlan(t *testing.T, args *HarnessUninstallArgs) *HarnessUninstallPlan {
	t.Helper()
	plan, err := PlanHarnessUninstall(args)
	if err != nil || plan == nil {
		t.Fatalf("uninstall plan = %v, %v", plan, err)
	}
	return plan
}

func testWriteCodexUninstallFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestCodexWholeUninstallRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name    string
		existed bool
		toml    string
		hooks   string
	}{
		{name: "absent"},
		{name: "empty", existed: true},
		{name: "containers", existed: true,
			toml:  "# keep old formatting\r\n[mcp_servers]\r\n\r\n[mcp_servers.mine]\r\ncommand='mine'",
			hooks: "{\n  \"hooks\": {\n    \"SessionStart\": [\n      {\"hooks\":[{\"type\":\"command\",\"command\":\"echo mine\"}]}, // keep\n    ],\n    \"SessionEnd\": [ \t\n    ],\n  },\n}\n",
		},
	} {
		t.Logf("case %s", tc.name)
		func() {
			install, uninstall := testCodexUninstallArgs(t)
			configPath := filepath.Join(install.Home, ".codex", "config.toml")
			hooksPath := filepath.Join(install.Home, ".codex", "hooks.json")
			skillDir := filepath.Join(install.Home, ".agents", "skills", "sidecar")
			if tc.existed {
				testWriteCodexUninstallFixture(t, configPath, tc.toml)
				testWriteCodexUninstallFixture(t, hooksPath, tc.hooks)
			}
			initial, err := PlanHarnessUninstall(uninstall)
			if err != nil || initial != nil {
				t.Fatalf("absent install = %v, %v", initial, err)
			}
			first := testInstallHarness(t, install)
			second := testInstallHarness(t, install)
			if !first.Seal.equal(second.Seal) {
				t.Fatal("an ordinary reinstall changed the strict config seal")
			}
			plan := testCodexUninstallPlan(t, uninstall)
			if diff := plan.Diff(); !strings.Contains(diff, "config.toml") || !strings.Contains(diff, "hooks.json") || !strings.Contains(diff, "SKILL.md") {
				t.Fatalf("uninstall preview omitted part of the install: %s", diff)
			}
			if testHarnessChanged(t, testHarnessCheck(install.StateDirectory), codexHookHarness, "") {
				t.Fatal("preview changed the installed configuration")
			}
			if err := plan.Write(); err != nil {
				t.Fatal(err)
			}
			for path, original := range map[string]string{configPath: tc.toml, hooksPath: tc.hooks} {
				got, err := os.ReadFile(path)
				if tc.existed && (err != nil || string(got) != original) || !tc.existed && !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("round trip %s = %q, %v, want %q (existed %v)", path, got, err, original, tc.existed)
				}
				if tc.existed {
					info, err := os.Stat(path)
					if err != nil || info.Mode().Perm() != 0o640 {
						t.Fatalf("round trip mode for %s = %v, %v", path, info, err)
					}
				}
			}
			for _, path := range []string{
				filepath.Join(skillDir, "SKILL.md"), first.Seal.path(install.StateDirectory),
				filepath.Join(install.StateDirectory, harnessSealDirectoryName, codexInstallOwnershipName),
			} {
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s remains after uninstall: %v", path, err)
				}
			}
		}()
	}
}

func TestCodexWholeUninstallKeepsUnownedChanges(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	config := filepath.Join(install.Home, ".codex", "config.toml")
	hooks := filepath.Join(install.Home, ".codex", "hooks.json")
	seed := testInstallHarness(t, install)
	// The next install observes an identical, pre-existing MCP entry. Its hooks and skill are new.
	for _, file := range seed.Files {
		if file.Path != config {
			if err := os.Remove(file.Path); err != nil {
				t.Fatal(err)
			}
		}
	}
	install.StateDirectory = t.TempDir()
	uninstall.StateDirectory = install.StateDirectory
	configBefore, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	skill := filepath.Join(install.Home, ".agents", "skills", "sidecar", "SKILL.md")
	initialHooks := "{\n  \"other\": \"old\"\n}\n"
	testWriteCodexUninstallFixture(t, hooks, initialHooks)
	testInstallHarness(t, install)
	testWriteCodexUninstallFixture(t, skill, "# Edited by the person\n")
	plan := testCodexUninstallPlan(t, uninstall)
	if len(plan.RetainedSkills) != 1 || plan.RetainedSkills[0] != skill || strings.Contains(plan.Diff(), "SKILL.md") {
		t.Fatalf("edited skill is not retained: %v\n%s", plan.RetainedSkills, plan.Diff())
	}
	// A user's unrelated edit between the diff and write moves the recorded hook insertion.
	testHarnessEdit(t, hooks, "\"old\"", "\"new value\"")
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		config: string(configBefore),
		hooks:  strings.Replace(initialHooks, "\"old\"", "\"new value\"", 1),
		skill:  "# Edited by the person\n",
	} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v, want %q", path, got, err, want)
		}
	}
}

func TestCodexWholeUninstallRefusesUnknownOwnership(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	installed := testInstallHarness(t, install)
	record := filepath.Join(install.StateDirectory, harnessSealDirectoryName, codexInstallOwnershipName)
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, install)
	if plan, err := PlanHarnessUninstall(uninstall); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("uninstall without ownership = %v, %v", plan, err)
	}
	for _, file := range installed.Files {
		if got, err := os.ReadFile(file.Path); err != nil || string(got) != string(file.After) {
			t.Fatalf("%s changed: %v", file.Path, err)
		}
	}
	sealPath := installed.Seal.path(install.StateDirectory)
	testWriteCodexUninstallFixture(t, sealPath, "{} trailing text")
	if plan, err := PlanHarnessUninstall(uninstall); plan != nil || !errors.Is(err, ErrHarnessConfig) || !strings.Contains(err.Error(), sealPath) {
		t.Fatalf("uninstall with unreadable seal = %v, %v", plan, err)
	}
}

func TestCodexWholeUninstallResumesAfterConfigRemoval(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	testInstallHarness(t, install)
	plan := testCodexUninstallPlan(t, uninstall)
	// Simulate an interruption after one removal, before the seal goes.
	if err := os.Remove(filepath.Join(install.Home, ".codex", "config.toml")); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, testHarnessCheck(install.StateDirectory), codexHookHarness, "") {
		t.Fatal("a partial uninstall still reads as intact")
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	if again, err := PlanHarnessUninstall(uninstall); err != nil || again != nil {
		t.Fatalf("uninstall after resume = %v, %v", again, err)
	}
}

func TestCodexWholeUninstallRefusesChangedOwnedBytes(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	installed := testInstallHarness(t, install)
	plan := testCodexUninstallPlan(t, uninstall)
	hooks := filepath.Join(install.Home, ".codex", "hooks.json")
	testHarnessEdit(t, hooks, "\"SessionEnd\"", "\"NewEvent\"")
	if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("uninstall after a hook changed: %v", err)
	}
	for _, file := range installed.Files {
		if file.Path != hooks {
			if got, err := os.ReadFile(file.Path); err != nil || string(got) != string(file.After) {
				t.Fatalf("%s changed before stale preview was refused: %v", file.Path, err)
			}
		}
	}
	if _, err := os.Stat(installed.Seal.path(install.StateDirectory)); err != nil {
		t.Fatal(err)
	}
}

func TestCodexWholeUninstallKeepsUserEmptiedFile(t *testing.T) {
	for _, name := range []string{"direct", "after reinstall"} {
		t.Logf("case %s", name)
		func() {
			install, uninstall := testCodexUninstallArgs(t)
			testInstallHarness(t, install)
			config := filepath.Join(install.Home, ".codex", "config.toml")
			testWriteCodexUninstallFixture(t, config, "")
			if name == "after reinstall" {
				testInstallHarness(t, install)
			}
			plan := testCodexUninstallPlan(t, uninstall)
			diff := plan.Diff()
			if name == "direct" && strings.Contains(diff, "config.toml") {
				t.Fatal("the plan touches a file the person emptied")
			}
			if name == "after reinstall" && !strings.Contains(diff, "+++ b"+filepath.ToSlash(config)) {
				t.Fatal("the plan does not restore the emptied file in place")
			}
			if err := plan.Write(); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(config); err != nil || len(got) != 0 {
				t.Fatalf("the person's empty file = %q, %v", got, err)
			}
		}()
	}
}

func TestCodexWholeUninstallRefusesAmbiguousReinstall(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	first := testInstallHarness(t, install)
	config := filepath.Join(install.Home, ".codex", "config.toml")
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	testWriteCodexUninstallFixture(t, config, "[mcp_servers.ur]\ncommand = '/person/ur'\n")
	second := testInstallHarness(t, install)
	if !first.Seal.equal(second.Seal) || string(first.Files[0].After) != string(second.Files[0].After) {
		t.Fatal("the stock repair did not restore the original seal and config bytes")
	}
	if plan, err := PlanHarnessUninstall(uninstall); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("uninstall accepted old ownership after a stock repair: %v, %v", plan, err)
	}
	if got, err := os.ReadFile(config); err != nil || string(got) != string(second.Files[0].After) {
		t.Fatalf("the person's repaired config = %q, %v", got, err)
	}
}

func TestCodexWholeUninstallKeepsRecreatedSkillPaths(t *testing.T) {
	for _, name := range []string{"install-created directory", "user-recreated directory", "user-recreated skill"} {
		t.Logf("case %s", name)
		func() {
			install, uninstall := testCodexUninstallArgs(t)
			testInstallHarness(t, install)
			skillDir := filepath.Join(install.Home, ".agents", "skills", "sidecar")
			skill := filepath.Join(skillDir, "SKILL.md")
			if name != "install-created directory" {
				for _, path := range []string{skill, skillDir} {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Mkdir(skillDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if name == "user-recreated skill" {
					testWriteCodexUninstallFixture(t, skill, "The person's replacement skill.\n")
				}
				testInstallHarness(t, install)
			}
			before, err := os.ReadFile(skill)
			if err != nil || len(before) == 0 || string(before) == "The person's replacement skill.\n" {
				t.Fatalf("confirmed install did not publish the skill: %v", err)
			}
			witness := testCodexCanWitnessDirectory(t, skillDir)
			plan := testCodexUninstallPlan(t, uninstall)
			if err := plan.Write(); err != nil {
				t.Fatal(err)
			}
			if name == "install-created directory" {
				testCodexCheckDirectory(t, skillDir, witness)
				return
			}
			if _, err := os.Stat(skillDir); err != nil {
				t.Fatalf("user-recreated directory was removed: %v", err)
			}
			after, err := os.ReadFile(skill)
			if name == "user-recreated skill" {
				if err != nil || string(before) != string(after) {
					t.Fatalf("user-recreated skill changed during uninstall: %v", err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("newly installed skill was not removed: %v", err)
			}
		}()
	}
}

func testCodexRecoveryRoot(t *testing.T, path string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// An install whose ownership record cannot be published writes none of its files.
func TestCodexInstallRefusesUnpublishableOwnership(t *testing.T) {
	install, _ := testCodexUninstallArgs(t)
	path := filepath.Join(install.StateDirectory, harnessSealDirectoryName, codexInstallOwnershipName)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("install with unavailable ownership = %v", err)
	}
	for _, file := range plan.Files {
		if _, err := os.Lstat(file.Path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was written before ownership could be published: %v", file.Path, err)
		}
	}
}

func TestCodexInstallRecovery(t *testing.T) {
	for _, test := range []struct {
		name        string
		applied     int
		sealWritten bool
		unexpected  bool
	}{
		{name: "before any files"},
		{name: "after the first file", applied: 1},
		{name: "before the seal", applied: 3},
		{name: "after the seal", applied: 3, sealWritten: true},
		{name: "third state refuses", applied: 1, unexpected: true},
	} {
		t.Logf("case %s", test.name)
		func() {
			install, uninstall := testCodexUninstallArgs(t)
			initial, err := PlanHarnessInstall(install)
			if err != nil {
				t.Fatal(err)
			}
			state := testCodexRecoveryRoot(t, install.StateDirectory)
			home := testCodexRecoveryRoot(t, install.Home)
			record, err := initial.prepareOwnedInstall(state, home, nil, nil)
			if err != nil || record == nil || record.Installing == nil {
				t.Fatalf("prepare install = %v, %v", record, err)
			}
			for _, file := range initial.Files[:test.applied] {
				testWriteCodexUninstallFixture(t, file.Path, string(file.After))
			}
			if test.sealWritten {
				if err := writeHarnessSeal(install.StateDirectory, initial.Seal); err != nil {
					t.Fatal(err)
				}
			}
			if plan, err := PlanHarnessUninstall(uninstall); plan != nil || !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("pending install should block uninstall: %v, %v", plan, err)
			}
			if test.unexpected {
				testWriteCodexUninstallFixture(t, initial.Files[0].Path, "user_setting = true\n")
			}
			retry, err := PlanHarnessInstall(install)
			if err != nil {
				t.Fatal(err)
			}
			if changed, err := retry.Changed(); err != nil || !changed {
				t.Fatalf("pending install has no recovery work: %v, %v", changed, err)
			}
			if err := retry.Write(); test.unexpected {
				if !errors.Is(err, ErrHarnessConfig) {
					t.Fatalf("install accepted a third file state: %v", err)
				}
				if got, err := os.ReadFile(initial.Files[0].Path); err != nil || string(got) != "user_setting = true\n" {
					t.Fatalf("third file state was overwritten: %q, %v", got, err)
				}
				if _, err := os.Lstat(initial.Files[1].Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("another file was changed after drift: %v", err)
				}
				return
			} else if err != nil {
				t.Fatal(err)
			}
			plan := testCodexUninstallPlan(t, uninstall)
			if err := plan.Write(); err != nil {
				t.Fatal(err)
			}
			for _, file := range initial.Files {
				if _, err := os.Lstat(file.Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s was misclassified as preexisting: %v", file.Path, err)
				}
			}
		}()
	}
}

func TestCodexWholeUninstallRecovery(t *testing.T) {
	for _, name := range []string{"after a rebased edit", "third state refuses", "seal already removed"} {
		t.Logf("case %s", name)
		func() {
			install, uninstall := testCodexUninstallArgs(t)
			configPath := filepath.Join(install.Home, ".codex", "config.toml")
			hookPath := filepath.Join(install.Home, ".codex", "hooks.json")
			testWriteCodexUninstallFixture(t, configPath, "person = 'old'\n")
			installed := testInstallHarness(t, install)
			testHarnessEdit(t, configPath, "'old'", "'a newer setting'")
			plan := testCodexUninstallPlan(t, uninstall)
			state := testCodexRecoveryRoot(t, install.StateDirectory)
			if err := plan.prepareUninstall(state); err != nil {
				t.Fatal(err)
			}
			const kept = "person = 'a newer setting'\n"
			if name == "seal already removed" {
				if err := plan.writeChanges(); err != nil {
					t.Fatal(err)
				}
				plan.ownership.Uninstalling.Complete = true
				if err := plan.ownership.write(state, install.Ingest); err != nil {
					t.Fatal(err)
				}
				// A stop after the seal retires normally follows all directory cleanup.
				if err := plan.checkUninstallResult(state); err != nil {
					t.Fatal(err)
				}
				if err := plan.removeEmptySkillDirectories(); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(installed.Seal.path(install.StateDirectory)); err != nil {
					t.Fatal(err)
				}
				reinstall, err := PlanHarnessInstall(install)
				if err != nil {
					t.Fatal(err)
				}
				if err := reinstall.Write(); !errors.Is(err, ErrHarnessConfig) {
					t.Fatalf("install ignored pending uninstall cleanup: %v", err)
				}
			} else {
				// The first replacement reached disk before hooks were removed or the seal was deleted.
				if len(plan.changes) < 2 || filepath.Join(install.Home, plan.changes[0].path) != configPath ||
					string(plan.changes[0].after) != kept {
					t.Fatal("the fixture did not plan the rebased config restoration first")
				}
				testWriteCodexUninstallFixture(t, configPath, kept)
			}
			if name == "third state refuses" {
				testWriteCodexUninstallFixture(t, hookPath, "{}\n")
				if again, err := PlanHarnessUninstall(uninstall); again != nil || !errors.Is(err, ErrHarnessConfig) {
					t.Fatalf("uninstall accepted a third file state: %v, %v", again, err)
				}
				if _, err := os.Stat(installed.Seal.path(install.StateDirectory)); err != nil {
					t.Fatal(err)
				}
				return
			}
			retry := testCodexUninstallPlan(t, uninstall)
			if strings.Contains(retry.Diff(), "config.toml") {
				t.Fatal("the recovered plan tried to restore the original config again")
			}
			if name == "seal already removed" && retry.Diff() != "" {
				t.Fatal("metadata-only cleanup includes file edits")
			}
			if err := retry.Write(); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(configPath); err != nil || string(got) != kept {
				t.Fatalf("rebased user config = %q, %v", got, err)
			}
			if again, err := PlanHarnessUninstall(uninstall); again != nil || err != nil {
				t.Fatalf("cleanup left uninstall work: %v, %v", again, err)
			}
		}()
	}
}

// A completed removal can still need its ownership record retired after the seal is gone.
// Neither that final step nor its retry may borrow authority from another instance.
func TestCodexWholeUninstallBindsPendingInstance(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	install.Instance, uninstall.Instance = "writer", "writer"
	installed := testInstallHarness(t, install)
	plan := testCodexUninstallPlan(t, uninstall)
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	if err := plan.prepareUninstall(state); err != nil {
		t.Fatal(err)
	}
	if err := plan.writeChanges(); err != nil {
		t.Fatal(err)
	}
	plan.ownership.Uninstalling.Complete = true
	if err := plan.ownership.write(state, install.Ingest); err != nil {
		t.Fatal(err)
	}
	// A stop after the seal retires normally follows all directory cleanup.
	if err := plan.checkUninstallResult(state); err != nil {
		t.Fatal(err)
	}
	if err := plan.removeEmptySkillDirectories(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(installed.Seal.path(install.StateDirectory)); err != nil {
		t.Fatal(err)
	}
	uninstall.Instance = "other"
	if wrong, err := PlanHarnessUninstall(uninstall); wrong != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("another instance could retire a pending removal: %v, %v", wrong, err)
	}
	uninstall.Instance = "writer"
	retry := testCodexUninstallPlan(t, uninstall)
	if retry.Diff() != "" {
		t.Fatal("retry plans edits after removal")
	}
	uninstall.Instance = "other"
	if err := retry.Write(); err != nil {
		t.Fatal(err)
	}
	if again, err := PlanHarnessUninstall(uninstall); err != nil || again != nil {
		t.Fatalf("the original instance did not finish cleanup: %v, %v", again, err)
	}
}
