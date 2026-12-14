//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Probe the fixture filesystem independently of the recorded ownership.
func testCodexCanWitnessDirectory(t *testing.T, dir string) bool {
	t.Helper()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	id, err := localSkillDirectoryIdentity(f, info)
	if err != nil {
		t.Fatal(err)
	}
	available := id.Inode != 0 && id.BirthUnixNano != 0
	t.Logf("ordinary directory has a creation witness: %t", available)
	return available
}

func testCodexCheckDirectory(t *testing.T, dir string, removed bool) {
	t.Helper()
	info, err := os.Lstat(dir)
	if removed {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unfinished directory cleanup at %s: %v", dir, err)
		}
	} else if err != nil || !info.IsDir() {
		t.Fatalf("unwitnessed directory removed at %s: %v", dir, err)
	}
}

// The two ordinary Codex writers publish their skills on different paths
// through the install journal. Neither can rely on a fixture registration.
func testOrdinaryCodexDirectory(t *testing.T, writer string) (*HarnessInstallArgs, *HarnessUninstallArgs, string, string) {
	t.Helper()
	install, remove := testCodexUninstallArgs(t)
	if writer == "inventory" {
		install.SetSkills(nil)
	}
	path := filepath.Join(".agents", "skills", "sidecar", "SKILL.md")
	return install, remove, path, filepath.Dir(filepath.Join(install.Home, path))
}

func TestCodexOrdinarySkillDirectoryRecovery(t *testing.T) {
	for _, writer := range []string{"legacy", "inventory"} {
		for _, stage := range []string{"unlink", "completed", "seal-retired", "directory-removed"} {
			t.Logf("case %s", writer+"/"+stage)
			func() {
				install, remove, path, dir := testOrdinaryCodexDirectory(t, writer)
				installed := testInstallHarness(t, install)
				testInstallHarness(t, install)
				state := testCodexRecoveryRoot(t, install.StateDirectory)
				plan := testCodexUninstallPlan(t, remove)
				witness := testCodexCanWitnessDirectory(t, dir)
				owner := plan.ownership.Skills[path]
				if plan.scope != nil || owner.Directory != nil || (owner.LocalDirectory != nil) != witness || !owner.Created || owner.CreatedDir != witness {
					t.Fatalf("expected ordinary first-writer evidence: %+v", owner)
				}
				if err := plan.prepareUninstall(state); err != nil {
					t.Fatal(err)
				}
				if err := plan.writeChanges(); err != nil {
					t.Fatal(err)
				}
				if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
					t.Fatalf("missed empty directory immediately after unlink: %v %v", files, err)
				}
				if stage == "completed" || stage == "seal-retired" {
					if err := plan.checkUninstallResult(state); err != nil {
						t.Fatal(err)
					}
					plan.ownership.Uninstalling.Complete = true
					if err := plan.ownership.write(state, install.Ingest); err != nil {
						t.Fatal(err)
					}
				}
				if stage == "seal-retired" {
					if err := os.Remove(installed.Seal.path(install.StateDirectory)); err != nil {
						t.Fatal(err)
					}
				}
				if stage == "directory-removed" {
					if err := os.Remove(dir); err != nil {
						t.Fatal(err)
					}
				}
				unchanged := testCodexAuthoritySnapshot(t, install.Home, install.StateDirectory)
				retry := testCodexUninstallPlan(t, remove)
				line := "remove empty skill directory " + strconv.Quote(dir) + "\n"
				if strings.Contains(retry.Diff(), line) != (witness && stage != "directory-removed") || strings.Contains(retry.Diff(), "SKILL.md") {
					t.Fatalf("wrong recovery preview: %s", retry.Diff())
				}
				unchanged()
				if err := retry.Write(); err != nil {
					t.Fatal(err)
				}
				testCodexCheckDirectory(t, dir, witness || stage == "directory-removed")
				if again, err := PlanHarnessUninstall(remove); again != nil || err != nil {
					t.Fatalf("retirement incomplete: %v %v", again, err)
				}
			}()
		}
	}
}

func TestCodexOrdinarySkillDirectoryAuthority(t *testing.T) {
	for _, writer := range []string{"legacy", "inventory"} {
		for _, kind := range []string{"missing", "preexisting", "interrupted-creation", "bare-record", "replaced", "nonempty", "edited", "same-bytes-replacement", "returned"} {
			t.Logf("case %s", writer+"/"+kind)
			func() {
				install, remove, path, dir := testOrdinaryCodexDirectory(t, writer)
				file := filepath.Join(install.Home, path)
				home := testCodexRecoveryRoot(t, install.Home)
				state := testCodexRecoveryRoot(t, install.StateDirectory)
				if kind == "interrupted-creation" {
					plan, err := PlanHarnessInstall(install)
					if err != nil {
						t.Fatal(err)
					}
					defer plan.Close()
					if _, err := plan.prepareOwnedInstall(state, home, nil, nil); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "preexisting" || kind == "interrupted-creation" {
					if err := os.MkdirAll(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				testInstallHarness(t, install)
				witness := testCodexCanWitnessDirectory(t, dir)
				body := testCodexAuthorityBytes(t, file)
				replace := func() {
					if err := os.Rename(dir, dir+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(dir, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				switch kind {
				case "missing":
					if err := os.Remove(file); err != nil {
						t.Fatal(err)
					}
				case "edited":
					testWriteCodexUninstallFixture(t, file, "personal skill")
				case "same-bytes-replacement":
					replace()
					testWriteCodexUninstallFixture(t, file, string(body))
				case "bare-record":
					record, err := codexOwnershipDomain.readOwnership(state, install.Ingest)
					if err != nil {
						t.Fatal(err)
					}
					skill := record.Skills[path]
					skill.LocalDirectory = nil // Historical created_dir alone grants no cleanup.
					record.Skills[path] = skill
					if err := record.write(state, install.Ingest); err != nil {
						t.Fatal(err)
					}
				}
				first := testCodexUninstallPlan(t, remove)
				if kind == "missing" && witness && !strings.Contains(first.Diff(), "remove empty skill directory "+strconv.Quote(dir)+"\n") {
					t.Fatal("missing directory-only preview")
				}
				protected := kind == "edited" || witness && kind == "same-bytes-replacement"
				if protected && (!slices.Contains(first.RetainedSkills, file) || strings.Contains(first.Diff(), file)) {
					t.Fatalf("replacement in preview: %s", first.Diff())
				}
				if err := first.prepareUninstall(state); err != nil {
					t.Fatal(err)
				}
				if err := first.writeChanges(); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "replaced":
					replace()
				case "nonempty":
					testWriteCodexUninstallFixture(t, filepath.Join(dir, ".personal"), "keep")
				case "returned":
					testWriteCodexUninstallFixture(t, file, "mine")
					unchanged := testCodexAuthoritySnapshot(t, install.Home, install.StateDirectory)
					if plan, err := PlanHarnessUninstall(remove); plan != nil || !errors.Is(err, ErrHarnessConfig) {
						t.Fatalf("accepted a new file at the pending deletion: %v %v", plan, err)
					}
					unchanged()
					return
				}
				unchanged := testCodexAuthoritySnapshot(t, install.Home, install.StateDirectory)
				retry := testCodexUninstallPlan(t, remove)
				if strings.Contains(retry.Diff(), strconv.Quote(dir)) != (kind == "missing" && witness) {
					t.Fatalf("wrong retry directory: %s", retry.Diff())
				}
				unchanged()
				preserved := testCodexAuthoritySnapshot(t, dir)
				if err := retry.Write(); err != nil {
					t.Fatal(err)
				}
				if kind == "missing" && witness {
					if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("directory-only cleanup incomplete")
					}
				} else {
					preserved()
				}
			}()
		}
	}
}

func TestCodexOrdinaryAlreadyUnlinkedSharedDirectory(t *testing.T) {
	install, remove, git := testCodexRelease(t)
	testInstallHarness(t, install)
	peer := testHarnessArgs(cursorHookHarness, install.Home, install.StateDirectory)
	peer.SetSkills(nil)
	testInstallHarness(t, peer)
	dir := filepath.Dir(git)
	if err := os.Remove(git); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(install.Home, ".cursor", harnessSkillsDirectoryName, filepath.Base(dir))
	if err := os.Rename(alias, alias+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	keep := testCodexAuthoritySnapshot(t, dir)
	plan := testCodexUninstallPlan(t, remove)
	if !slices.Contains(plan.SharedSkills, git) || strings.Contains(plan.Diff(), strconv.Quote(dir)) {
		t.Fatalf("shared directory in preview: %s", plan.Diff())
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	keep()
}
