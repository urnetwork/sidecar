//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Observe the ordinary output files and both private artifacts, including absence.
func testCodexUnchanged(t *testing.T, install *HarnessInstallPlan) func() {
	t.Helper()
	state := install.args.StateDirectory
	paths := []string{
		install.Seal.path(state),
		filepath.Join(state, harnessSealDirectoryName, codexInstallOwnershipName),
		filepath.Join(state, harnessSealDirectoryName, codexOwnershipProofName),
	}
	for _, file := range install.Files {
		paths = append(paths, file.Path)
	}
	files := map[string][]byte{}
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err == nil {
			files[path] = content
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	return func() {
		t.Helper()
		for _, path := range paths {
			want, present := files[path]
			got, err := os.ReadFile(path)
			if present && (err != nil || !bytes.Equal(got, want)) || !present && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refusal changed %s: %v", path, err)
			}
		}
	}
}

// Even a witnessed completion cannot authorize retirement while a file is at Before or a third state.
// Use the internal publisher to simulate an erroneous completion independently of the CLI tamper test.
func TestCodexWholeUninstallChecksCompletion(t *testing.T) {
	for _, removeSeal := range []bool{false, true} {
		for _, scenario := range []string{"before", "third state", "unknown path", "changed after preview"} {
			install, uninstall := testCodexUninstallArgs(t)
			installed := testInstallHarness(t, install)
			state := testCodexRecoveryRoot(t, install.StateDirectory)
			plan := testCodexUninstallPlan(t, uninstall)
			if err := plan.prepareUninstall(state); err != nil {
				t.Fatal(err)
			}
			if scenario != "before" {
				if err := plan.writeChanges(); err != nil {
					t.Fatal(err)
				}
			}
			pending := plan.ownership.Uninstalling
			if scenario == "unknown path" {
				pending.Files["outside"] = pending.Files[plan.changes[0].path]
			}
			pending.Complete = true
			if scenario == "unknown path" {
				// The publisher refuses a changed transition set. Bypass it to check the reader too.
				if err := plan.ownership.write(state, install.Ingest); !errors.Is(err, ErrHarnessConfig) {
					t.Fatalf("published a changed transition set: %v", err)
				}
				content, err := json.Marshal(plan.ownership)
				if err != nil {
					t.Fatal(err)
				}
				content = append(content, '\n')
				proof := harnessOwnershipProof{Current: sha256.Sum256(content)}
				testWriteCodexUninstallFixture(t, filepath.Join(install.StateDirectory, harnessSealDirectoryName, codexInstallOwnershipName), string(content))
				testWriteCodexUninstallFixture(t, filepath.Join(install.StateDirectory, harnessSealDirectoryName, codexOwnershipProofName), string(proof.bytes()))
			} else if err := plan.ownership.write(state, install.Ingest); err != nil {
				t.Fatal(err)
			}
			if removeSeal {
				if err := os.Remove(installed.Seal.path(install.StateDirectory)); err != nil {
					t.Fatal(err)
				}
			}
			var preview *HarnessUninstallPlan
			if scenario == "changed after preview" {
				preview = testCodexUninstallPlan(t, uninstall)
			}
			if scenario == "third state" || preview != nil {
				testWriteCodexUninstallFixture(t, installed.Files[0].Path, "person = 'new'\n")
			}
			unchanged := testCodexUnchanged(t, installed)
			if retry, err := PlanHarnessUninstall(uninstall); retry != nil || !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("accepted %s with seal removed %v: %v, %v", scenario, removeSeal, retry, err)
			}
			if preview != nil {
				if err := preview.Write(); !errors.Is(err, ErrHarnessConfig) {
					t.Fatalf("stale completion preview authorized retirement: %v", err)
				}
			}
			unchanged()
		}
	}
}

// Simulate the durable states just before and after the ownership name is published, after the
// uninstall intent is published, and on either side of removing the ownership name.
func TestCodexWholeUninstallProofRecovery(t *testing.T) {
	for _, point := range []string{"initial proof", "first record", "removal proof", "removal record", "retiring", "retired record"} {
		install, uninstall := testCodexUninstallArgs(t)
		state := testCodexRecoveryRoot(t, install.StateDirectory)
		home := testCodexRecoveryRoot(t, install.Home)
		record := filepath.Join(harnessSealDirectoryName, codexInstallOwnershipName)
		proof := filepath.Join(harnessSealDirectoryName, codexOwnershipProofName)
		write := func(path string, content []byte) {
			t.Helper()
			if err := harnessReplaceFile(state, path, content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		initial, err := PlanHarnessInstall(install)
		if err != nil {
			t.Fatal(err)
		}
		owner, err := initial.prepareOwnedInstall(state, home, nil, nil)
		if err != nil || owner == nil {
			t.Fatalf("initial ownership: %v", err)
		}
		write(proof, harnessOwnershipProof{Next: owner.digest}.bytes())
		if point == "initial proof" {
			if err := state.Remove(record); err != nil {
				t.Fatal(err)
			}
		}
		installed := testInstallHarness(t, install)
		plan := testCodexUninstallPlan(t, uninstall)
		if point == "removal proof" || point == "removal record" {
			original, err := state.ReadFile(record)
			if err != nil {
				t.Fatal(err)
			}
			before := plan.ownership.digest
			if err := plan.prepareUninstall(state); err != nil {
				t.Fatal(err)
			}
			write(proof, harnessOwnershipProof{Current: before, Next: plan.ownership.digest}.bytes())
			if point == "removal proof" {
				write(record, original)
			}
		}
		if point == "retiring" || point == "retired record" {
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
			if err := os.Remove(installed.Seal.path(install.StateDirectory)); err != nil {
				t.Fatal(err)
			}
			write(proof, codexOwnershipDomain.retirementProof(plan.ownership.digest, install.Instance, install.Home, install.UrPath).bytes())
			if point == "retired record" {
				if err := state.Remove(record); err != nil {
					t.Fatal(err)
				}
			}
			wrong := *uninstall
			wrong.Instance = "other"
			if p, err := PlanHarnessUninstall(&wrong); p != nil || !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("another instance could retire %s: %v, %v", point, p, err)
			}
		}
		retry := testCodexUninstallPlan(t, uninstall)
		if err := retry.Write(); err != nil {
			t.Fatalf("retry at %s: %v", point, err)
		}
		for _, path := range []string{record, proof} {
			if _, err := state.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s retained %s: %v", point, path, err)
			}
		}
		for _, file := range installed.Files {
			if _, err := os.Lstat(file.Path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s retained %s: %v", point, file.Path, err)
			}
		}
	}
}

func TestCodexWholeUninstallForeignProof(t *testing.T) {
	for _, kind := range []string{"regular", "directory", "link"} {
		install, _ := testCodexUninstallArgs(t)
		directory := filepath.Join(install.StateDirectory, harnessSealDirectoryName)
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, codexOwnershipProofName)
		target := filepath.Join(directory, "foreign")
		testWriteCodexUninstallFixture(t, target, "unrelated\n")
		switch kind {
		case "regular":
			testWriteCodexUninstallFixture(t, path, "owned by the person\n")
		case "directory":
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		case "link":
			if err := os.Symlink("foreign", path); err != nil {
				t.Fatal(err)
			}
		}
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := PlanHarnessInstall(install)
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("foreign proof %s: %v", kind, err)
		}
		after, err := os.Lstat(path)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("replaced foreign %s: %v", kind, err)
		}
		if kind == "regular" {
			if got, err := os.ReadFile(path); err != nil || string(got) != "owned by the person\n" {
				t.Fatalf("changed foreign proof: %v", err)
			}
		}
		if got, err := os.ReadFile(target); err != nil || string(got) != "unrelated\n" {
			t.Fatalf("changed unrelated file: %v", err)
		}
		for _, file := range plan.Files {
			if _, err := os.Lstat(file.Path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("published %s: %v", file.Path, err)
			}
		}
		for _, file := range []string{plan.Seal.path(install.StateDirectory), filepath.Join(directory, codexInstallOwnershipName)} {
			if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("published %s: %v", file, err)
			}
		}
	}
}

// A second same-instance reference can appear after preview or while a removal is interrupted.
func TestCodexWholeUninstallRechecksSharedSkill(t *testing.T) {
	for _, pending := range []bool{false, true} {
		install, uninstall := testCodexUninstallArgs(t)
		installed := testInstallHarness(t, install)
		plan := testCodexUninstallPlan(t, uninstall)
		if pending {
			if err := plan.prepareUninstall(testCodexRecoveryRoot(t, install.StateDirectory)); err != nil {
				t.Fatal(err)
			}
		}
		skill := filepath.Join(install.Home, ".agents", "skills", "sidecar", "SKILL.md")
		before, err := os.ReadFile(skill)
		if err != nil {
			t.Fatal(err)
		}
		// Specify a historical Agent Skills claim for an unregistered peer.
		other := &HarnessSeal{
			Version: harnessSealVersion, Harness: "historical-agents", Home: install.Home, UrPath: install.UrPath,
			Files: []*HarnessSealFile{{Path: skill}},
		}
		if err := writeHarnessSeal(install.StateDirectory, other); err != nil {
			t.Fatal(err)
		}
		unchanged := testCodexUnchanged(t, installed)
		if pending {
			if retry, err := PlanHarnessUninstall(uninstall); retry != nil || !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("pending removal can still delete the shared file: %v, %v", retry, err)
			}
			unchanged()
		} else if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(skill); err != nil || !bytes.Equal(got, before) {
			t.Fatalf("changed another install's skill: %v", err)
		}
	}
}

// A project installed through an alternate name of the user home has a distinct, genuine seal.
// It still uses the same Codex files. An independent project must not block ordinary removal.
func TestCodexWholeUninstallProjectIdentity(t *testing.T) {
	for _, kind := range []string{"scope", "config directory", "config file", "independent"} {
		install, uninstall := testCodexUninstallArgs(t)
		installed := testInstallHarness(t, install)
		preview := testCodexUninstallPlan(t, uninstall)
		project := *install
		project.ProjectDirectory = t.TempDir()
		switch kind {
		case "scope":
			project.ProjectDirectory = filepath.Join(project.ProjectDirectory, "same-home")
			if err := os.Symlink(install.Home, project.ProjectDirectory); err != nil {
				t.Fatal(err)
			}
		case "config file":
			target := filepath.Join(project.ProjectDirectory, ".codex")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(filepath.Join(install.Home, ".codex", "config.toml"), filepath.Join(target, "config.toml")); err != nil {
				t.Fatal(err)
			}
		}
		peer := testInstallHarness(t, &project)
		// Seal a genuine project first. A project installer never follows an external config directory.
		// A later alias must still stop both a fresh uninstall and the outstanding preview.
		var collision error
		if kind == "config directory" {
			testCodexUninstallPlan(t, uninstall)
			external := filepath.Join(install.Home, ".codex")
			target := filepath.Join(project.ProjectDirectory, ".codex")
			if err := os.Rename(target, target+".original"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(external, target); err != nil {
				t.Fatal(err)
			}
			homeInfo, err := os.Stat(external)
			if err != nil {
				t.Fatal(err)
			}
			if info, err := os.Stat(target); err != nil || !os.SameFile(homeInfo, info) {
				t.Fatalf("project config does not alias the installed directory: %v", err)
			}
			collision = harnessConfigError("harness config %s is also used by another install", filepath.Join(external, "config.toml"))
		}
		paths := []string{peer.Seal.path(project.StateDirectory)}
		for _, file := range peer.Files {
			paths = append(paths, file.Path)
		}
		saved := map[string][]byte{}
		for _, path := range paths {
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			saved[path] = content
		}
		if kind != "independent" {
			unchanged := testCodexUnchanged(t, installed)
			if collision != nil {
				// The installed files include the external config and hooks that the project now aliases.
				if plan, err := PlanHarnessInstall(&project); plan != nil || err == nil {
					t.Fatalf("project preview followed an external config directory: %v, %v", plan, err)
				}
				unchanged()
			}
			if plan, err := PlanHarnessUninstall(uninstall); plan != nil || !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("aliased project did not prevent preview: %v, %v", plan, err)
			} else if collision != nil && err.Error() != collision.Error() {
				t.Fatalf("unexpected refusal %v, want %v", err, collision)
			}
			if err := preview.Write(); !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("aliased project did not prevent a stale write: %v", err)
			} else if collision != nil && err.Error() != collision.Error() {
				t.Fatalf("unexpected refusal %v, want %v", err, collision)
			}
			unchanged()
		} else if err := preview.Write(); err != nil {
			t.Fatal(err)
		}
		for path, expected := range saved {
			if content, err := os.ReadFile(path); err != nil || !bytes.Equal(content, expected) {
				t.Fatalf("changed project path %s: %v", path, err)
			}
		}
	}
}

func TestCodexWholeUninstallAliasedSkill(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	testInstallHarness(t, install)
	alias := filepath.Join(t.TempDir(), "same-home")
	if err := os.Symlink(install.Home, alias); err != nil {
		t.Fatal(err)
	}
	relative := filepath.Join(".agents", "skills", "sidecar", "SKILL.md")
	skill := filepath.Join(install.Home, relative)
	other := &HarnessSeal{
		Version: harnessSealVersion, Harness: "historical-agents", Home: alias, UrPath: install.UrPath,
		Files: []*HarnessSealFile{{Path: filepath.Join(alias, relative)}},
	}
	if err := writeHarnessSeal(install.StateDirectory, other); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(skill)
	if err != nil {
		t.Fatal(err)
	}
	plan := testCodexUninstallPlan(t, uninstall)
	if len(plan.SharedSkills) != 1 || plan.SharedSkills[0] != skill {
		t.Fatal("the equivalent skill path was omitted")
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(skill); err != nil || !bytes.Equal(before, got) {
		t.Fatalf("changed the equivalent skill path: %v", err)
	}
}

func TestCodexWholeUninstallRepairRetirement(t *testing.T) {
	install, uninstall := testCodexUninstallArgs(t)
	installed := testInstallHarness(t, install)
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	owner, err := codexOwnershipDomain.readOwnership(state, install.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	tombstone := codexOwnershipDomain.retirementProof(owner.digest, install.Instance, install.Home, install.UrPath)
	proof := filepath.Join(harnessSealDirectoryName, codexOwnershipProofName)
	if err := harnessReplaceFile(state, proof, tombstone.bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(harnessSealDirectoryName, codexInstallOwnershipName)
	if err := state.Remove(record); err != nil {
		t.Fatal(err)
	}
	repair, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := repair.Changed(); err != nil || !changed {
		t.Fatalf("missed pending retirement: %v, %v", changed, err)
	}
	if err := repair.Write(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{proof, record} {
		if _, err := state.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remaining ownership artifact %s: %v", path, err)
		}
	}
	for _, file := range installed.Files {
		if got, err := os.ReadFile(file.Path); err != nil || !bytes.Equal(got, file.After) {
			t.Fatalf("repair changed %s: %v", file.Path, err)
		}
	}
	if plan, err := PlanHarnessUninstall(uninstall); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("repair adopted the legacy seal: %v, %v", plan, err)
	}
}

// A current registered adapter implies its skill from its own directory and profile. Its file list
// contains only config paths. Both a linked directory and a single shared file must retain the skill.
func TestCodexWholeUninstallInferredPeerSkill(t *testing.T) {
	for _, directory := range []bool{true, false} {
		install, uninstall := testCodexUninstallArgs(t)
		testInstallHarness(t, install)
		source := filepath.Join(install.Home, ".agents", "skills")
		skill := filepath.Join(source, "sidecar", "SKILL.md")
		peerHome := t.TempDir()
		peer := testInstallHarness(t, testHarnessArgs(cursorHookHarness, peerHome, install.StateDirectory))
		target := filepath.Join(peerHome, ".cursor", "skills")
		// The current installer refuses links. Simulate a later directory or file alias after a normal install.
		if err := os.Remove(filepath.Join(target, "sidecar", "SKILL.md")); err != nil {
			t.Fatal(err)
		}
		if directory {
			if err := os.Remove(filepath.Join(target, "sidecar")); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(source, target); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.MkdirAll(filepath.Join(target, "sidecar"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(skill, filepath.Join(target, "sidecar", "SKILL.md")); err != nil {
				t.Fatal(err)
			}
		}
		for _, file := range peer.Seal.Files {
			if filepath.Base(file.Path) == "SKILL.md" {
				t.Fatal("the peer must imply its skill, without an explicit entry")
			}
		}
		before, err := os.ReadFile(skill)
		if err != nil {
			t.Fatal(err)
		}
		plan := testCodexUninstallPlan(t, uninstall)
		if len(plan.SharedSkills) != 1 || plan.SharedSkills[0] != skill {
			t.Fatal("missed an inferred peer skill")
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(skill); err != nil || !bytes.Equal(got, before) {
			t.Fatalf("changed an inferred shared skill: %v", err)
		}
	}
}
