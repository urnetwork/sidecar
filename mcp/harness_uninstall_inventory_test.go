//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func testCodexRelease(t *testing.T) (*HarnessInstallArgs, *HarnessUninstallArgs, string) {
	t.Helper()
	install, uninstall := testCodexUninstallArgs(t)
	install.SetSkills(nil)
	path := filepath.Join(install.Home, harnessAgentsDirectoryName, harnessSkillsDirectoryName, sidecar.SkillGitName, harnessSkillFileName)
	return install, uninstall, path
}

// Ordinary Codex is the sole stock consumer of first-write evidence.
func TestUninstallReleaseInventoryRoundTrip(t *testing.T) {
	for _, instance := range []string{"default", "named"} {
		install, remove, _ := testCodexRelease(t)
		install.Instance, remove.Instance = instance, instance
		settings := sidecar.DefaultSidecarSettings()
		settings.Support.ServiceEnabled = true
		settings.Skill.Installed = []string{sidecar.SkillName, sidecar.SkillGitName, sidecar.SupportSkillName}
		install.SetSkills(settings)
		before := "# personal settings\r\n[mcp_servers.mine]\r\ncommand='mine'\r\n"
		config := filepath.Join(install.Home, ".codex", "config.toml")
		testWriteCodexUninstallFixture(t, config, before)
		installed := testInstallHarness(t, install)
		if len(install.Skills) < 3 {
			t.Fatal(install.Skills)
		}
		plan := testCodexUninstallPlan(t, remove)
		for _, name := range install.Skills {
			if !strings.Contains(plan.Diff(), "/"+name+"/SKILL.md") {
				t.Fatalf("missing %s", name)
			}
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(config); err != nil || string(got) != before {
			t.Fatalf("settings after removal: %q %v", got, err)
		}
		if info, err := os.Stat(config); err != nil || info.Mode().Perm() != 0o640 {
			t.Fatal("personal mode changed")
		}
		for _, path := range []string{installed.Seal.path(install.StateDirectory), installed.skillRecord.path,
			filepath.Join(install.StateDirectory, harnessSealDirectoryName, codexInstallOwnershipName),
			filepath.Join(install.StateDirectory, harnessSealDirectoryName, codexOwnershipProofName)} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s remains: %v", path, err)
			}
		}
		for _, file := range installed.Files {
			if file.Path != config {
				if _, err := os.Lstat(file.Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("file %s remains: %v", file.Path, err)
				}
			}
		}
		if retry, err := PlanHarnessUninstall(remove); err != nil || retry != nil {
			t.Fatalf("second removal: %v %v", retry, err)
		}
	}
}

// Neither an identical first file nor a later human edit can grant permission to remove that path.
func TestUninstallReleaseKeepsPersonalGit(t *testing.T) {
	for _, preexisting := range []bool{false, true} {
		install, remove, git := testCodexRelease(t)
		expected := []byte("personal Git notes\n")
		if preexisting {
			preview, err := PlanHarnessInstall(install)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range preview.Files {
				if file.Path == git {
					expected = file.After
				}
			}
			testWriteCodexUninstallFixture(t, git, string(expected))
		}
		testInstallHarness(t, install)
		testInstallHarness(t, install)
		if !preexisting {
			testWriteCodexUninstallFixture(t, git, string(expected))
		}
		plan := testCodexUninstallPlan(t, remove)
		if !preexisting && !slices.Contains(plan.RetainedSkills, git) {
			t.Fatal("missing retained Git name")
		}
		if strings.Contains(plan.Diff(), git) {
			t.Fatal("personal file in deletion preview")
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(git); err != nil || !bytes.Equal(got, expected) {
			t.Fatalf("personal file changed: %v", err)
		}
	}
}

func TestUninstallReleaseInventoryChangeAfterPreview(t *testing.T) {
	for _, missing := range []bool{false, true} {
		install, remove, git := testCodexRelease(t)
		installed := testInstallHarness(t, install)
		plan := testCodexUninstallPlan(t, remove)
		path := installed.skillRecord.path
		if missing {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
			t.Fatal(err)
		}
		if fresh, err := PlanHarnessUninstall(remove); fresh != nil || !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("lost provenance %v %v", fresh, err)
		}
		if _, err := os.Stat(git); err != nil {
			t.Fatal(err)
		}
		for _, file := range installed.Files {
			if got, err := os.ReadFile(file.Path); err != nil || !bytes.Equal(got, file.After) {
				t.Fatalf("modified %s", file.Path)
			}
		}
	}
}

func TestUninstallReleaseKeepsSharedGit(t *testing.T) {
	install, remove, path := testCodexRelease(t)
	testInstallHarness(t, install)
	preview := testCodexUninstallPlan(t, remove)
	peer := testHarnessArgs(claudeHookHarness, install.Home, install.StateDirectory)
	peer.SetSkills(nil)
	other := testInstallHarness(t, peer)
	// Claude Code's adapter has its own skills directory. Simulate a later shared file.
	shared := filepath.Join(install.Home, ".claude", harnessSkillsDirectoryName, sidecar.SkillGitName, harnessSkillFileName)
	if err := os.Remove(shared); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, shared); err != nil {
		t.Fatal(err)
	}
	plan := testCodexUninstallPlan(t, remove)
	if !slices.Contains(plan.SharedSkills, path) {
		t.Fatalf("Git lost: %v", plan.SharedSkills)
	}
	if err := preview.Write(); err != nil {
		t.Fatal(err)
	}
	for _, file := range other.Files {
		if got, err := os.ReadFile(file.Path); err != nil || !bytes.Equal(got, file.After) {
			t.Fatalf("changed %s", file.Path)
		}
	}
	if got, err := os.ReadFile(other.skillRecord.path); err != nil || !bytes.Equal(got, other.skillRecord.after) {
		t.Fatal("peer inventory changed")
	}
}

func TestUninstallReleasePendingRecovery(t *testing.T) {
	install, remove, git := testCodexRelease(t)
	installed := testInstallHarness(t, install)
	plan := testCodexUninstallPlan(t, remove)
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	if err := plan.prepareUninstall(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(git); err != nil {
		t.Fatal(err)
	}
	unchanged := testCodexAuthoritySnapshot(t, install.Home, install.StateDirectory)
	retry := testCodexUninstallPlan(t, remove)
	dir := filepath.Dir(git)
	witness := testCodexCanWitnessDirectory(t, dir)
	if strings.Contains(retry.Diff(), git) || witness != strings.Contains(retry.Diff(), "remove empty skill directory "+strconv.Quote(dir)+"\n") {
		t.Fatalf("expected only directory cleanup for Git after unlink: %s", retry.Diff())
	}
	unchanged()
	if err := retry.Write(); err != nil {
		t.Fatal(err)
	}
	testCodexCheckDirectory(t, dir, witness)
	if _, err := os.Stat(installed.skillRecord.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestUninstallReleaseInstallRecovery(t *testing.T) {
	install, remove, git := testCodexRelease(t)
	preview, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	home := testCodexRecoveryRoot(t, install.Home)
	if _, err := preview.prepareOwnedInstall(state, home, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, file := range preview.Files {
		if file.Path == git {
			if err := preview.writeSkill(file); err != nil {
				t.Fatal(err)
			}
		}
	}
	if plan, err := PlanHarnessUninstall(remove); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("unfinished install: %v %v", plan, err)
	}
	other := *install
	if err := testReleaseWithoutGit(t, &other).Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatal("pending install accepted different skills")
	}
	testInstallHarness(t, install)
	if err := testCodexUninstallPlan(t, remove).Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(git); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

// Missing ordinary inventory and an absent seal cannot turn remaining ownership evidence into a fresh install.
func TestUninstallReleaseRefusesOrphanedWitness(t *testing.T) {
	install, remove, _ := testCodexRelease(t)
	first := testInstallHarness(t, install)
	for _, path := range []string{first.skillRecord.path, first.Seal.path(install.StateDirectory)} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	unchanged := testCodexAuthoritySnapshot(t, install.Home, install.StateDirectory)
	seals := filepath.Join(install.StateDirectory, harnessSealDirectoryName)
	before, err := os.Stat(seals)
	if err != nil {
		t.Fatal(err)
	}
	reinstall, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	if err := reinstall.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("overwrote orphaned witness: %v", err)
	}
	// the refused install's record came and went, which leaves nothing but a new date on the folder it was in
	if err := os.Chtimes(seals, time.Time{}, before.ModTime()); err != nil {
		t.Fatal(err)
	}
	unchanged()
	if plan, err := PlanHarnessUninstall(remove); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("orphaned witness accepted: %v %v", plan, err)
	}
	unchanged()
}
