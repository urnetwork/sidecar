//go:build sidecar_testhooks && (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind

// Interrupt the ordinary user transactions at actual on-disk boundaries
// in a private design home. No installed harness or live profile is read.
package mcp

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The release's Copilot CLI installer under test-only registration.
func testCopilotUninstallArgs(t *testing.T) (*HarnessInstallArgs, *HarnessUninstallArgs) {
	t.Helper()
	home, state := RegisterTestCopilotHarness(t)
	install := testHarnessArgs(copilotHookHarness, home, state)
	// a registered install outside the release's list is refused as not in this release (QD-1589): this private
	// registration joins the list for the test alone
	install.Ingest.InstallHarnesses = append(slices.Clone(install.Ingest.InstallHarnesses), copilotHookHarness)
	install.UrPath = filepath.Join(home, "fixture bin", "ur")
	return install, &HarnessUninstallArgs{
		Harness: install.Harness, Home: home, StateDirectory: install.StateDirectory, Instance: install.Instance,
		Ingest: install.Ingest, UrPath: install.UrPath,
	}
}

// A crash after the first file can finish only its own install. An interruption
// after metadata removal leaves a retirement proof for one harness alone.
func TestCopilotUninstallRecoveryAndDomain(t *testing.T) {
	install, uninstall := testCopilotUninstallArgs(t)
	initial, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Close()
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	home := testCodexRecoveryRoot(t, install.Home)
	record, err := initial.prepareOwnedInstall(state, home, nil, nil)
	if err != nil || record == nil || record.Domain != copilotOwnershipDomain || record.Installing == nil {
		t.Fatalf("unexpected install intent: %v", err)
	}
	testWriteCodexUninstallFixture(t, initial.Files[0].Path, string(initial.Files[0].After))
	if plan, err := PlanHarnessUninstall(uninstall); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("uninstall during a pending install: %v", err)
	}
	testInstallHarness(t, install)
	plan, err := PlanHarnessUninstall(uninstall)
	if err != nil || plan == nil {
		t.Fatalf("uninstall after recovering the install: %v", err)
	}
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
	if err := plan.checkUninstallResult(state); err != nil {
		t.Fatal(err)
	}
	if err := plan.removeEmptySkillDirectories(); err != nil {
		t.Fatal(err)
	}
	if err := state.Remove(filepath.Join(harnessSealDirectoryName, "copilot.json")); err != nil {
		t.Fatal(err)
	}
	other := *uninstall
	other.Instance = "another"
	if retry, err := PlanHarnessUninstall(&other); retry != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("another instance accepted pending removal: %v", err)
	}
	// Recreate the exact final interruption after unlinking the record.
	proof := copilotOwnershipDomain.retirementProof(plan.ownership.digest, install.Instance, install.Home, install.UrPath)
	foreign := codexOwnershipDomain.retirementProof(plan.ownership.digest, install.Instance, install.Home, install.UrPath)
	if proof == foreign {
		t.Fatal("the two adapters share a retirement marker")
	}
	proofPath := filepath.Join(harnessSealDirectoryName, "copilot.install.proof")
	if err := harnessReplaceFile(state, proofPath, foreign.bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := state.Remove(filepath.Join(harnessSealDirectoryName, "copilot.install")); err != nil {
		t.Fatal(err)
	}
	if retry, err := PlanHarnessUninstall(uninstall); retry != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("a Codex marker retired Copilot ownership: %v", err)
	}
	if err := harnessReplaceFile(state, proofPath, proof.bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	retry, err := PlanHarnessUninstall(uninstall)
	if err != nil || retry == nil || retry.Diff() != "" {
		t.Fatalf("unexpected retirement: %v", err)
	}
	if err := retry.Write(); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(filepath.Join(install.StateDirectory, harnessSealDirectoryName)); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected ownership metadata after recovery: %v %v", entries, err)
	}
	for _, file := range initial.Files {
		if _, err := os.Lstat(file.Path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected residue at %s: %v", file.Path, err)
		}
	}
}

// A pending removal cannot claim an unrelated home or erase a changed skill.
func TestCopilotUninstallRetainsEditedSkill(t *testing.T) {
	install, uninstall := testCopilotUninstallArgs(t)
	testInstallHarness(t, install)
	other := *uninstall
	other.Home = t.TempDir()
	if plan, err := PlanHarnessUninstall(&other); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("unexpected foreign home plan: %v", err)
	}
	skill := filepath.Join(install.Home, ".agents", "skills", "sidecar", "SKILL.md")
	const edited = "the person's own skill\n"
	testWriteCodexUninstallFixture(t, skill, edited)
	plan, err := PlanHarnessUninstall(uninstall)
	if err != nil || plan == nil || !slices.Equal(plan.RetainedSkills, []string{skill}) {
		t.Fatalf("edited skill missing from preview: %v", err)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(skill); err != nil || string(got) != edited {
		t.Fatalf("changed the edited skill: %v", err)
	}
}

// A different directory at the same spelling cannot apply a prior preview.
// Keep the original state under the test root and restore it before retrying.
func TestCopilotUninstallRefusesReplacedState(t *testing.T) {
	install, uninstall := testCopilotUninstallArgs(t)
	installed := testInstallHarness(t, install)
	plan, err := PlanHarnessUninstall(uninstall)
	if err != nil || plan == nil {
		t.Fatalf("missing original preview: %v", err)
	}
	state := install.StateDirectory
	original := state + ".original"
	if err := os.Rename(state, original); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("old preview accepted a replacement directory: %v", err)
	}
	if second, err := PlanHarnessUninstall(uninstall); second != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("new preview accepted a replacement directory: %v", err)
	}
	if second, err := PlanHarnessInstall(install); second != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("installer accepted a replacement directory: %v", err)
	}
	for _, file := range installed.Files {
		if got, err := os.ReadFile(file.Path); err != nil || string(got) != string(file.After) {
			t.Fatalf("file changed during a refused removal: %s %v", file.Path, err)
		}
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(original, state); err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err != nil {
		t.Fatal(err)
	}
}

// The joining install has to acquire the creation proof while both records
// exist. Persist an interrupted join and then an interrupted creator removal.
// Until each completes the peer cannot change its own record or shared file.
func TestCopilotUninstallSharedRecovery(t *testing.T) {
	install, leave := testCopilotUninstallArgs(t)
	creator, first := *install, *leave
	creator.Harness, first.Harness = codexHookHarness, codexHookHarness
	testInstallHarness(t, &creator)
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	home := testCodexRecoveryRoot(t, install.Home)
	source, err := codexOwnershipDomain.readOwnership(state, install.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Close()

	// A matching seal or identical bytes cannot substitute for a proof.
	proof := filepath.Join(harnessSealDirectoryName, codexOwnershipProofName)
	content, err := state.ReadFile(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.Remove(proof); err != nil {
		t.Fatal(err)
	}
	if err := initial.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("accepted an unproved first writer: %v", err)
	}
	if _, err := os.Lstat(initial.Files[0].Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("edited before proof: %v", err)
	}
	if err := state.WriteFile(proof, content, 0o600); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(".agents", "skills", "sidecar", "SKILL.md")
	skill, err := home.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edited := []byte("edited before joining")
	if err := home.WriteFile(path, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := initial.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("adopted an edited peer skill: %v", err)
	}
	if got, err := home.ReadFile(path); err != nil || !slices.Equal(got, edited) {
		t.Fatalf("changed the edited peer skill: %v", err)
	}
	if err := home.WriteFile(path, skill, 0o600); err != nil {
		t.Fatal(err)
	}

	prior, err := PlanHarnessUninstall(&first)
	if err != nil || prior == nil {
		t.Fatalf("missing creator preview: %v", err)
	}
	record, err := initial.prepareOwnedInstall(state, home, nil, nil)
	if err != nil || record == nil || record.Installing == nil {
		t.Fatalf("missing join transaction: %v", err)
	}
	owner := record.Skills[path]
	if owner.Created || owner.CreatedDir || owner.Shared == nil || owner.Shared.Harness != creator.Harness ||
		owner.Shared.Record != source.digest || owner.Written != source.Skills[path].Written {
		t.Fatal("joining skill did not retain the exact first-write proof")
	}
	if err := prior.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("removed the creator during a pending join: %v", err)
	}
	testInstallHarness(t, install)
	joined, err := copilotOwnershipDomain.readOwnership(state, install.Ingest)
	if err != nil || joined.Skills[path].Shared == nil || *joined.Skills[path].Shared != *owner.Shared {
		t.Fatalf("join changed the first-write proof: %v", err)
	}
	last, err := PlanHarnessUninstall(leave)
	if err != nil || last == nil {
		t.Fatalf("missing second preview: %v", err)
	}
	plan, err := PlanHarnessUninstall(&first)
	if err != nil || plan == nil {
		t.Fatalf("missing creator uninstall: %v", err)
	}
	if err := plan.prepareUninstall(state); err != nil {
		t.Fatal(err)
	}
	if err := plan.writeChanges(); err != nil {
		t.Fatal(err)
	}
	if err := last.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("crossed an interrupted uninstall: %v", err)
	}
	retry, err := PlanHarnessUninstall(&first)
	if err != nil || retry == nil {
		t.Fatalf("could not resume creator uninstall: %v", err)
	}
	if err := retry.Write(); err != nil {
		t.Fatal(err)
	}
	if err := last.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("stale preview gained skill removal: %v", err)
	}
	if _, err := home.Stat(path); err != nil {
		t.Fatalf("lost shared skill: %v", err)
	}
	last, err = PlanHarnessUninstall(leave)
	if err != nil || last == nil {
		t.Fatalf("missing final uninstall: %v", err)
	}
	if err := last.Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := home.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("generated skill survived: %v", err)
	}
}

// Reusing a caller-owned argument object cannot retarget a verified plan.
// A direct no-op write must leave the committed proof and record unchanged.
func TestCopilotInstallImmutableScopeAndNoOp(t *testing.T) {
	install, _ := testCopilotUninstallArgs(t)
	testInstallHarness(t, install)
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	before, err := copilotOwnershipDomain.readOwnership(state, install.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	unchanged, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	defer unchanged.Close()
	foreign := t.TempDir()
	install.Home, install.StateDirectory, install.Harness = foreign, foreign, codexHookHarness
	if changed, err := unchanged.Changed(); err != nil || changed {
		t.Fatalf("argument mutation changed the preview: %v", err)
	}
	if err := unchanged.Write(); err != nil {
		t.Fatalf("direct no-op write: %v", err)
	}
	after, err := copilotOwnershipDomain.readOwnership(state, install.Ingest)
	if err != nil || after.digest != before.digest {
		t.Fatalf("no-op changed the ownership record: %v", err)
	}
	unchanged.Files[0].Path = filepath.Join(foreign, "redirected")
	if err := unchanged.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("accepted a retargeted preview: %v", err)
	}
	if files, err := os.ReadDir(foreign); err != nil || len(files) != 0 {
		t.Fatalf("foreign writes %v: %v", files, err)
	}
}

// All replacement directories and valid-looking file targets are private
// siblings in this test. Neither preview nor commit may follow them.
func TestCopilotInstallConfinesReads(t *testing.T) {
	install, _ := testCopilotUninstallArgs(t)
	private := t.TempDir()
	config := filepath.Join(install.Home, ".copilot")
	target := filepath.Join(private, "mcp-config.json")
	testWriteCodexUninstallFixture(t, target, "{}")
	refuse := func() {
		t.Helper()
		if plan, err := PlanHarnessInstall(install); err == nil || plan != nil {
			t.Fatalf("accepted a redirected file: %v", err)
		}
	}
	if err := os.Symlink(private, config); err != nil {
		t.Fatal(err)
	}
	refuse()
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(config, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(config, "mcp-config.json")
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	refuse()
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}

	testInstallHarness(t, install)
	preview, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	defer preview.Close()
	for _, root := range []string{install.Home, install.StateDirectory} {
		original := root + ".original"
		if err := os.Rename(root, original); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(private, root); err != nil {
			t.Fatal(err)
		}
		if opened, err := preview.scope.open(root); err == nil || opened != nil {
			t.Fatal("accepted a substituted directory handle")
		}
		if _, err := preview.Changed(); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("checked a substituted directory: %v", err)
		}
		if err := preview.Write(); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("wrote to a substituted directory: %v", err)
		}
		if err := os.Remove(root); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(original, root); err != nil {
			t.Fatal(err)
		}
	}

	seal := filepath.Join(install.StateDirectory, harnessSealDirectoryName, "copilot.json")
	copied := filepath.Join(private, "copilot.json")
	if err := os.Rename(seal, copied); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(copied, seal); err != nil {
		t.Fatal(err)
	}
	refuse()
	if _, err := preview.Changed(); err == nil {
		t.Fatal("Changed followed a redirected seal")
	}
	if err := preview.Write(); err == nil {
		t.Fatal("wrote through a redirected seal")
	}
	if content, err := os.ReadFile(target); err != nil || string(content) != "{}" {
		t.Fatalf("redirected config was changed: %v", err)
	}
}

// A private test installer cannot replace a user's independently authored
// skill on a first install.
func TestCopilotInstallPreservesIndependentSkill(t *testing.T) {
	install, _ := testCopilotUninstallArgs(t)
	path := filepath.Join(install.Home, ".agents", "skills", "sidecar", "SKILL.md")
	const content = "existing private skill\n"
	testWriteCodexUninstallFixture(t, path, content)
	for _, name := range []string{copilotHookHarness, codexHookHarness} {
		install.Harness = name
		plan, err := PlanHarnessInstall(install)
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("overwrote an independent skill: %v", err)
		}
		plan.Close()
		if got, err := os.ReadFile(path); err != nil || string(got) != content {
			t.Fatalf("lost independent skill: %v", err)
		}
		if files, err := os.ReadDir(install.StateDirectory); err != nil || len(files) != 0 {
			t.Fatalf("published state %v: %v", files, err)
		}
	}
}

// The serial registration is exclusive for both installers, including
// when the argument spelling could select an ordinary Codex installation.
func TestCopilotInstallRejectsRootAliases(t *testing.T) {
	install, leave := testCopilotUninstallArgs(t)
	testInstallHarness(t, install)
	other := *install
	other.Harness = codexHookHarness
	testInstallHarness(t, &other)
	aliases := t.TempDir()
	homeLink, stateLink := filepath.Join(aliases, "home"), filepath.Join(aliases, "state")
	if err := os.Symlink(install.Home, homeLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(install.StateDirectory, stateLink); err != nil {
		t.Fatal(err)
	}
	for _, harness := range []string{codexHookHarness, copilotHookHarness} {
		for _, paths := range [][2]string{
			{install.Home + "/.", install.StateDirectory + "/."},
			{homeLink, stateLink},
			{install.Home + "/.", stateLink},
			{homeLink, install.StateDirectory},
		} {
			in, out := *install, *leave
			in.Harness, in.Home, in.StateDirectory = harness, paths[0], paths[1]
			out.Harness, out.Home, out.StateDirectory = harness, paths[0], paths[1]
			if plan, err := PlanHarnessInstall(&in); plan != nil || !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("%s accepted an installer alias: %v", harness, err)
			}
			if plan, err := PlanHarnessUninstall(&out); plan != nil || !errors.Is(err, ErrHarnessConfig) {
				t.Fatalf("%s accepted an uninstaller alias: %v", harness, err)
			}
		}
	}
	for _, name := range []string{copilotHookHarness, codexHookHarness} {
		leave.Harness = name
		plan, err := PlanHarnessUninstall(leave)
		if err != nil || plan == nil {
			t.Fatalf("lost the canonical scope: %v", err)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(filepath.Join(install.Home, ".agents", "skills", "sidecar")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the canonical last removal left a skill directory: %v", err)
	}
}

// A regular file linked into the private home can belong to a different
// directory. Reject the link before reading its contents or preparing edits.
func TestCopilotInstallRejectsLinkedHomeFiles(t *testing.T) {
	install, leave := testCopilotUninstallArgs(t)
	outside := t.TempDir()
	config := filepath.Join(install.Home, ".copilot", "mcp-config.json")
	target := filepath.Join(outside, "independent.json")
	testWriteCodexUninstallFixture(t, target, "{}")
	if err := os.Mkdir(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, config); err != nil {
		t.Fatal(err)
	}
	if plan, err := PlanHarnessInstall(install); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("preview accepted a linked config: %v", err)
	}
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, install)
	alias := filepath.Join(outside, "seal.json")
	seal := filepath.Join(install.StateDirectory, harnessSealDirectoryName, "copilot.json")
	if err := os.Link(seal, alias); err != nil {
		t.Fatal(err)
	}
	if plan, err := PlanHarnessUninstall(leave); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("accepted linked seal: %v", err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessUninstall(leave)
	if err != nil || plan == nil {
		t.Fatalf("missing uninstall preview: %v", err)
	}
	skill := filepath.Join(install.Home, ".agents", "skills", "sidecar", "SKILL.md")
	if err := os.Link(skill, filepath.Join(outside, "other.md")); err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("removed a linked skill: %v", err)
	}
	if _, err := os.Stat(config); err != nil {
		t.Fatalf("removed config before rejecting linked skill: %v", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "{}" {
		t.Fatalf("changed independent config: %v", err)
	}
}

// Stop immediately after unlinking the last skill. The final journal is
// the only list of removed files after restart. A recorded identity lets
// recovery remove the same empty directory without claiming a replacement.
func testCopilotUninstallSkillDirectoryRecovery(t *testing.T, scenario string) {
	install, leave := testCopilotUninstallArgs(t)
	directory := filepath.Join(install.Home, ".agents", "skills", "sidecar")
	path := filepath.Join(directory, "SKILL.md")
	relative := filepath.Join(".agents", "skills", "sidecar", "SKILL.md")
	if scenario == "preexisting" {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	testInstallHarness(t, install)
	peer, last := *install, *leave
	peer.Harness, last.Harness = codexHookHarness, codexHookHarness
	testInstallHarness(t, &peer)
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	creator, err := copilotOwnershipDomain.readOwnership(state, install.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := codexOwnershipDomain.readOwnership(state, install.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	firstID, lastID := creator.Skills[relative].Directory, joined.Skills[relative].Directory
	if scenario == "preexisting" {
		if firstID != nil || lastID != nil {
			t.Fatal("claimed an existing directory")
		}
	} else if firstID == nil || lastID == nil || *firstID != *lastID {
		t.Fatal("lost the creator's directory identity")
	}

	first, err := PlanHarnessUninstall(leave)
	if err != nil || first == nil {
		t.Fatalf("missing creator uninstall: %v", err)
	}
	if err := first.Write(); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessUninstall(&last)
	if err != nil || plan == nil {
		t.Fatalf("missing final uninstall: %v", err)
	}
	if err := plan.prepareUninstall(state); err != nil {
		t.Fatal(err)
	}
	if err := plan.writeChanges(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("skill still exists: %v", err)
	}
	before, err := os.Lstat(directory)
	if err != nil || !before.IsDir() {
		t.Fatalf("missed the unlink boundary: %v", err)
	}
	switch scenario {
	case "completed":
		if err := plan.checkUninstallResult(state); err != nil {
			t.Fatal(err)
		}
		plan.ownership.Uninstalling.Complete = true
		if err := plan.ownership.write(state, install.Ingest); err != nil {
			t.Fatal(err)
		}
	case "replaced":
		if err := os.Rename(directory, directory+".original"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		before, err = os.Lstat(directory)
		if err != nil {
			t.Fatal(err)
		}
	case "nonempty":
		testWriteCodexUninstallFixture(t, filepath.Join(directory, "mine"), "keep")
	}
	retry, err := PlanHarnessUninstall(&last)
	if err != nil || retry == nil || retry.Diff() != "" {
		t.Fatalf("unexpected retry preview: %v", err)
	}
	if err := retry.Write(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(directory)
	if scenario == "unlinked" || scenario == "completed" {
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("left an owned empty directory: %v", err)
		}
	} else if err != nil || !os.SameFile(before, after) {
		t.Fatalf("removed an unowned or nonempty directory: %v", err)
	}
	if scenario == "nonempty" {
		if got, err := os.ReadFile(filepath.Join(directory, "mine")); err != nil || string(got) != "keep" {
			t.Fatalf("changed another file: %v", err)
		}
	}
	if entries, err := os.ReadDir(filepath.Join(install.StateDirectory, harnessSealDirectoryName)); err != nil || len(entries) != 0 {
		t.Fatalf("retirement residue %v: %v", entries, err)
	}
}

// The unlinked scenario.
func TestCopilotUninstallSkillDirectoryRecoveryUnlinked(t *testing.T) {
	testCopilotUninstallSkillDirectoryRecovery(t, "unlinked")
}

// The completed scenario.
func TestCopilotUninstallSkillDirectoryRecoveryCompleted(t *testing.T) {
	testCopilotUninstallSkillDirectoryRecovery(t, "completed")
}

// The replaced scenario.
func TestCopilotUninstallSkillDirectoryRecoveryReplaced(t *testing.T) {
	testCopilotUninstallSkillDirectoryRecovery(t, "replaced")
}

// The nonempty scenario.
func TestCopilotUninstallSkillDirectoryRecoveryNonempty(t *testing.T) {
	testCopilotUninstallSkillDirectoryRecovery(t, "nonempty")
}

// The preexisting scenario.
func TestCopilotUninstallSkillDirectoryRecoveryPreexisting(t *testing.T) {
	testCopilotUninstallSkillDirectoryRecovery(t, "preexisting")
}

// Exercise a real missing-file preview, distinct from recovering a file
// unlink. A completed transaction can also resume after its seal is gone.
func testCopilotUninstallMissingSkillDirectory(t *testing.T, scenario string) {
	install, leave := testCopilotUninstallArgs(t)
	home := testCodexRecoveryRoot(t, install.Home)
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	path := filepath.Join(".agents", "skills", "sidecar", "SKILL.md")
	dir := filepath.Dir(path)
	if scenario == "interrupted-creation" {
		plan, err := PlanHarnessInstall(install)
		if err != nil {
			t.Fatal(err)
		}
		defer plan.Close()
		if _, err := plan.prepareOwnedInstall(state, home, nil, nil); err != nil {
			t.Fatal(err)
		}
		// Simulate a stop after creation, before its physical id was
		// durably witnessed. The retry cannot claim this directory.
		if err := home.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	testInstallHarness(t, install)
	if err := home.Remove(path); err != nil {
		t.Fatal(err)
	}
	initial, err := home.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessUninstall(leave)
	if err != nil || plan == nil {
		t.Fatalf("missing preview: %v", err)
	}
	if scenario == "interrupted-creation" {
		if len(plan.emptySkills) != 0 {
			t.Fatal("claimed a directory without witnessed creation")
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
		if after, err := home.Lstat(dir); err != nil || !os.SameFile(initial, after) {
			t.Fatal("removed an unproved directory")
		}
		return
	}
	id := plan.ownership.Skills[path].Directory
	if id == nil || len(plan.emptySkills) != 1 || plan.emptySkills[path] != *id {
		t.Fatal("missing witnessed directory preview")
	}
	if err := plan.prepareUninstall(state); err != nil {
		t.Fatal(err)
	}
	pending := plan.ownership.Uninstalling
	if _, ok := pending.Files[path]; ok || pending.EmptySkills[path] != *id {
		t.Fatal("unexpected missing-file transition")
	}
	if scenario == "unproved-id" || scenario == "unknown-key" {
		// Test the scope validator independently of its outer proof.
		if scenario == "unknown-key" {
			pending.EmptySkills["unrelated/SKILL.md"] = *id
		} else {
			changed := *id
			changed.Inode++
			pending.EmptySkills[path] = changed
		}
		adapter := harnessInstallAdapters[install.Harness]
		skills := harnessSkillFiles(adapter.skillDirectory(install.Home, ""), "", &harnessTemplate{supportSkill: true})
		if err := plan.previewEmptySkills(home, nil, skills); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("accepted unrelated pending authority: %v", err)
		}
		if after, err := home.Lstat(dir); err != nil || !os.SameFile(initial, after) {
			t.Fatal("changed an unproved directory")
		}
		return
	}
	if scenario != "before-files" {
		if err := plan.writeChanges(); err != nil {
			t.Fatal(err)
		}
	}
	if scenario == "completed" || scenario == "retired-seal" {
		if err := plan.checkUninstallResult(state); err != nil {
			t.Fatal(err)
		}
		pending.Complete = true
		if err := plan.ownership.write(state, install.Ingest); err != nil {
			t.Fatal(err)
		}
		if scenario == "retired-seal" {
			if err := state.Remove(filepath.Join(harnessSealDirectoryName, "copilot.json")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if scenario == "replaced" {
		if err := home.Rename(dir, dir+".original"); err != nil {
			t.Fatal(err)
		}
		if err := home.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		initial, err = home.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
	}
	if scenario == "nonempty" {
		if err := home.WriteFile(filepath.Join(dir, "mine"), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	retry, err := PlanHarnessUninstall(leave)
	if err != nil || retry == nil {
		t.Fatalf("missing retry: %v", err)
	}
	retain := scenario == "replaced" || scenario == "nonempty"
	if (len(retry.emptySkills) == 0) != retain {
		t.Fatal("wrong retry scope")
	}
	if err := retry.Write(); err != nil {
		t.Fatal(err)
	}
	after, err := home.Lstat(dir)
	if retain {
		if err != nil || !os.SameFile(initial, after) {
			t.Fatal("changed a replacement or nonempty directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("left a witnessed empty directory: %v", err)
	}
}

// The before-files scenario.
func TestCopilotUninstallMissingSkillDirectoryBeforeFiles(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "before-files")
}

// The after-files scenario.
func TestCopilotUninstallMissingSkillDirectoryAfterFiles(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "after-files")
}

// The completed scenario.
func TestCopilotUninstallMissingSkillDirectoryCompleted(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "completed")
}

// The retired-seal scenario.
func TestCopilotUninstallMissingSkillDirectoryRetiredSeal(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "retired-seal")
}

// The replaced scenario.
func TestCopilotUninstallMissingSkillDirectoryReplaced(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "replaced")
}

// The nonempty scenario.
func TestCopilotUninstallMissingSkillDirectoryNonempty(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "nonempty")
}

// The interrupted-creation scenario.
func TestCopilotUninstallMissingSkillDirectoryInterruptedCreation(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "interrupted-creation")
}

// The unproved-id scenario.
func TestCopilotUninstallMissingSkillDirectoryUnprovedId(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "unproved-id")
}

// The unknown-key scenario.
func TestCopilotUninstallMissingSkillDirectoryUnknownKey(t *testing.T) {
	testCopilotUninstallMissingSkillDirectory(t, "unknown-key")
}

// A Codex record created in the paired design fixture must never be
// treated as an ordinary Codex install when the registration disappears,
// whether the release's Copilot CLI registration takes its place or none does.
// Neither sharing nor the generated directory's identity survives that
// boundary. The same live registration can still finish normally.
func TestCopilotUninstallRegistrationBoundary(t *testing.T) {
	install, remove := testCopilotUninstallArgs(t)
	install.Harness, remove.Harness = codexHookHarness, codexHookHarness
	installed := testInstallHarness(t, install)
	unchanged := testCodexUnchanged(t, installed)
	state := testCodexRecoveryRoot(t, install.StateDirectory)
	owner, err := codexOwnershipDomain.readOwnership(state, install.Ingest)
	if err != nil || owner.Registration == "" {
		t.Fatalf("missing scoped ownership: %v", err)
	}
	retirement := owner.Domain.retirementProof(owner.digest, install.Instance, install.Home, install.UrPath)
	active := testCodexUninstallPlan(t, remove)
	adapter := harnessInstallAdapters[copilotHookHarness]
	registration := mcpHarnesses[copilotHookHarness]
	release := registration
	release.install = &copilotInstallAdapter{}
	for _, without := range []*mcpHarness{&release, nil} {
		if without == nil {
			delete(mcpHarnesses, copilotHookHarness)
			delete(harnessInstallAdapters, copilotHookHarness)
		} else {
			mcpHarnesses[copilotHookHarness] = *without
			harnessInstallAdapters[copilotHookHarness] = without.install
		}
		testCopilotWithoutRegistration(t, install, remove, active, owner, retirement)
		harnessInstallAdapters[copilotHookHarness] = adapter
		mcpHarnesses[copilotHookHarness] = registration
	}
	unchanged()
	if err := active.Write(); err != nil {
		t.Fatal(err)
	}
}

// With the private registration gone, nothing ordinary Codex does reaches the private install.
func testCopilotWithoutRegistration(t *testing.T, install *HarnessInstallArgs, remove *HarnessUninstallArgs, active *HarnessUninstallPlan, owner *harnessInstallOwnership, retirement harnessOwnershipProof) {
	t.Helper()
	if retirement == owner.Domain.retirementProof(owner.digest, install.Instance, install.Home, install.UrPath) {
		t.Fatal("ordinary Codex can consume a private retirement marker")
	}
	if err := active.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("a retained plan outlived its registration: %v", err)
	}
	if plan, err := PlanHarnessUninstall(remove); plan != nil || !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("ordinary Codex adopted scoped ownership: %v", err)
	}
	reinstall, err := PlanHarnessInstall(install)
	if err != nil {
		t.Fatal(err)
	}
	defer reinstall.Close()
	if changed, err := reinstall.Changed(); !errors.Is(err, ErrHarnessConfig) || changed {
		t.Fatalf("ordinary Codex acknowledged a private install: %v, %v", changed, err)
	}
	if err := reinstall.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("ordinary Codex repaired a private install: %v", err)
	}
}
