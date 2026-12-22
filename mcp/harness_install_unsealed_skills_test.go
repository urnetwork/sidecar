//go:build !js && !ios && !android && !sdk_mobile_bind

// Plain installed skills and compatibility with config seals that included them (QD-1643).

package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Constructs the older ordered seal from the same installed files and rendering used by the old writer.
func testLegacyHarnessSkillSeal(t *testing.T, plan *HarnessInstallPlan) *HarnessSeal {
	t.Helper()
	seal := *plan.Seal
	adapter := harnessInstallAdapters[seal.Harness]
	skills := harnessSkillFiles(adapter.skillDirectory(seal.Home, seal.ProjectDirectory), seal.ProjectDirectory, plan.template)
	files := harnessInstallFiles(adapter, seal.Home, seal.ProjectDirectory, plan.template, skills...)
	hashes, err := harnessTemplateHashes(files, plan.template)
	if err != nil {
		t.Fatal(err)
	}
	seal.Files = make([]*HarnessSealFile, 0, len(files))
	for i, file := range files {
		seal.Files = append(seal.Files, &HarnessSealFile{Path: file.path, Sha256: hex.EncodeToString(hashes[i][:])})
	}
	sum := harnessConfigSha256(hashes)
	seal.ConfigSha256 = hex.EncodeToString(sum[:])
	return &seal
}

// Refreshes a fixture's aggregate after one of its entries or their order changed.
func testRehashHarnessSeal(t *testing.T, seal *HarnessSeal) {
	t.Helper()
	hashes := make([][sha256.Size]byte, len(seal.Files))
	for i, entry := range seal.Files {
		decoded, err := hex.DecodeString(entry.Sha256)
		if err != nil || len(decoded) != sha256.Size {
			t.Fatalf("invalid fixture hash for %s: %v", entry.Path, err)
		}
		copy(hashes[i][:], decoded)
	}
	sum := harnessConfigSha256(hashes)
	seal.ConfigSha256 = hex.EncodeToString(sum[:])
}

// An older Codex seal can protect its real MCP entry and hooks without reading or hashing the skill file.
func TestLegacyCodexSkillSealKeepsProtectedConfig(t *testing.T) {
	home, state := testHarnessHome(t, codexHookHarness), t.TempDir()
	args := testHarnessArgs(codexHookHarness, home, state)
	plan := testInstallHarness(t, args)
	legacy := testLegacyHarnessSkillSeal(t, plan)
	skillPath := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	skillEntry := legacy.Files[len(legacy.Files)-1]
	if skillEntry.Path != skillPath {
		t.Fatalf("legacy skill path = %s, want %s", skillEntry.Path, skillPath)
	}
	previous, err := harnessEntriesSha256(harnessSkillEntries([]byte("a previous release's skill\n")))
	if err != nil {
		t.Fatal(err)
	}
	skillEntry.Sha256 = hex.EncodeToString(previous[:])
	testRehashHarnessSeal(t, legacy)
	if err := writeHarnessSeal(state, legacy); err != nil {
		t.Fatal(err)
	}
	check := testHarnessCheck(state)
	if got, err := check.ConfigSha256(codexHookHarness, home); err != nil || hex.EncodeToString(got) != plan.Seal.ConfigSha256 {
		t.Fatalf("effective config hash = %x, want %s: %v", got, plan.Seal.ConfigSha256, err)
	}
	if testHarnessChanged(t, check, codexHookHarness, home) {
		t.Fatal("an older skill's hash changed the config")
	}
	if err := os.Remove(skillPath); err != nil {
		t.Fatal(err)
	}
	if testHarnessChanged(t, check, codexHookHarness, home) {
		t.Fatal("a missing skill changed the config")
	}

	// A coherent aggregate does not authorize moving a protected entry into a legacy skill's slot.
	misordered := *legacy
	misordered.Files = append([]*HarnessSealFile{}, legacy.Files...)
	misordered.Files[0], misordered.Files[len(misordered.Files)-1] = skillEntry, legacy.Files[0]
	testRehashHarnessSeal(t, &misordered)
	if err := writeHarnessSeal(state, &misordered); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, check, codexHookHarness, home) {
		t.Error("a misplaced legacy skill entry preserved config approval")
	}
	if _, err := check.ConfigSha256(codexHookHarness, home); !errors.Is(err, ErrHarnessConfig) {
		t.Errorf("a misplaced legacy skill yielded a config hash: %v", err)
	}
	if err := writeHarnessSeal(state, legacy); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(home, ".codex", "hooks.json")); err != nil {
		t.Fatal(err)
	}
	if !testHarnessChanged(t, check, codexHookHarness, home) {
		t.Error("a missing protected hook read unchanged under a valid older seal")
	}
}

// A real model refresh writes the protected gateway files while leaving the person's plain skill edit in place.
func TestGatewayRefreshKeepsPlainSkillEdit(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		home, state := testHarnessHome(t, codexHookHarness), t.TempDir()
		plan := testInstallHarness(t, testGatewayInstallArgs(home, state, testHarnessGateway()))
		if legacy {
			if err := writeHarnessSeal(state, testLegacyHarnessSkillSeal(t, plan)); err != nil {
				t.Fatal(err)
			}
		}
		skillPath := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
		personEdit := "a person changed this plain skill\n"
		if err := os.WriteFile(skillPath, []byte(personEdit), 0o600); err != nil {
			t.Fatal(err)
		}
		next := testHarnessGateway()
		model := "local-gemma-4-e4b-off"
		next.Tiers = map[string]string{sidecar.HarnessModelsTierModel: model}
		if wrote, err := testGatewayRefresh(state, &testGatewayRender{next: next}); err != nil || !wrote {
			t.Fatalf("legacy %t: refreshing the gateway: %t %v", legacy, wrote, err)
		}
		if content, err := os.ReadFile(skillPath); err != nil || string(content) != personEdit {
			t.Errorf("legacy %t: refreshing the gateway changed the person's skill: %v", legacy, err)
		}
		profile := testGatewayRead(t, filepath.Join(home, ".codex", codexGatewayProfileFileName))
		if !strings.Contains(profile, `model = "`+model+`"`) {
			t.Errorf("legacy %t: the refreshed protected profile did not select %s", legacy, model)
		}
		seal, err := readHarnessSeal(plan.Seal.path(state), plan.args.Ingest.HarnessConfigByteCount)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range seal.Files {
			if file.Path == skillPath {
				t.Errorf("legacy %t: the refreshed seal covers the skill", legacy)
			}
		}
		if testHarnessChanged(t, testHarnessCheck(state), codexHookHarness, home) {
			t.Errorf("legacy %t: the refreshed gateway reads changed", legacy)
		}
	}
}

// Both scopes of every current adapter render exactly the same selection the Core text advertises.
func TestInstallReleaseSkillsPerHarness(t *testing.T) {
	settings := sidecar.DefaultSidecarSettings()
	settings.Skill.Installed = []string{sidecar.SupportSkillName, "sidecar-mail", "sidecar-approvals", sidecar.SkillGitName, sidecar.SkillModelsName, sidecar.SkillName}
	settings.Support.ServiceEnabled = true
	// The release can gain additional area guides independently. Exercise every embedded row offered above.
	set := sidecar.SkillSet(settings)
	var want []string
	for _, skill := range set {
		want = append(want, skill.Name)
	}
	if !slices.Contains(want, sidecar.SkillModelsName) || len(want) < 3 || want[0] != sidecar.SkillName || want[1] != sidecar.SkillGitName || want[len(want)-1] != sidecar.SupportSkillName {
		t.Fatalf("missing required fixture rows: %v", want)
	}
	for _, harness := range HarnessNames() {
		for _, project := range []bool{false, true} {
			for _, enclave := range []bool{false, true} {
				home, state := testHarnessHome(t, harness), t.TempDir()
				args := testHarnessArgs(harness, home, state)
				base, profile := home, sidecar.SkillProfileInstalled
				if project {
					args.ProjectDirectory = t.TempDir()
					base = args.ProjectDirectory
				}
				if enclave {
					args.Enclave = true
					profile = sidecar.SkillProfileInstalledEnclave
				}
				args.SetSkills(settings)
				if !slices.Equal(args.Skills, want) {
					t.Fatalf("ordered release names %v", args.Skills)
				}
				plan := testInstallHarness(t, args)
				record, _, err := readHarnessSkillRecord(args, plan.Seal)
				if err != nil || record == nil || record.Enclave != enclave || len(record.Skills) != len(want) {
					t.Fatalf("record %+v, %v", record, err)
				}
				for i, skill := range set {
					path := filepath.Join(base, testHarnessSkillDirectories[harness], "skills", skill.Name, "SKILL.md")
					text, err := skill.Text(profile, set)
					if err != nil {
						t.Fatal(err)
					}
					content, err := os.ReadFile(path)
					if err != nil || string(content) != text || !strings.Contains(plan.Diff(), "+++ b"+filepath.ToSlash(path)) {
						t.Fatalf("wrong rendering or preview at %s, %v", path, err)
					}
					entry := record.Skills[i]
					if entry.Name != skill.Name || entry.WrittenSha256 != harnessWrittenSkill(content) {
						t.Fatalf("missing ownership of %s", path)
					}
				}
				for _, file := range plan.Seal.Files {
					if filepath.Base(file.Path) == "SKILL.md" {
						t.Fatal("plain file in config seal")
					}
				}
				again, err := PlanHarnessInstall(args)
				if err != nil {
					t.Fatal(err)
				}
				again.Close()
				if changed, err := again.Changed(); err != nil || changed || again.Diff() != "" {
					t.Fatalf("repeat writes %v: %s", err, again.Diff())
				}
				check := testHarnessCheck(state)
				for _, name := range want {
					path := filepath.Join(base, testHarnessSkillDirectories[harness], "skills", name, "SKILL.md")
					if err := os.WriteFile(path, []byte("edited\n"), 0o600); err != nil {
						t.Fatal(err)
					}
					if testHarnessChanged(t, check, harness, base) {
						t.Fatalf("editing %s changed the config", name)
					}
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
					if testHarnessChanged(t, check, harness, base) {
						t.Fatalf("removing %s changed the config", name)
					}
				}
				sum, err := check.ConfigSha256(harness, base)
				if err != nil || hex.EncodeToString(sum) != plan.Seal.ConfigSha256 {
					t.Fatalf("plain edits changed config hash: %x %v", sum, err)
				}
				if err := os.Remove(plan.Seal.Files[1].Path); err != nil {
					t.Fatal(err)
				}
				if !testHarnessChanged(t, check, harness, base) {
					t.Fatal("missing protected entry went undetected")
				}
			}
		}
	}
}

// The release's settings with the core and Git alone selected, the set these tests retire Git from; the release's own
// set carries every built area (QD-1869), which retiring Git would leave in place.
func testCoreAndGitSettings() *sidecar.SidecarSettings {
	settings := sidecar.DefaultSidecarSettings()
	settings.Skill.Installed = []string{sidecar.SkillName, sidecar.SkillGitName}
	return settings
}

// A complete Core and Git user install under disposable home and state directories.
func testReleaseInstall(t *testing.T) (*HarnessInstallArgs, string, *HarnessInstallPlan) {
	t.Helper()
	return testReleaseInstallWithSettings(t, testCoreAndGitSettings())
}

// The selected Codex install and the path shared with other Git skill readers.
func testReleaseInstallWithSettings(t *testing.T, settings *sidecar.SidecarSettings) (*HarnessInstallArgs, string, *HarnessInstallPlan) {
	t.Helper()
	home := testHarnessHome(t, codexHookHarness)
	args := testHarnessArgs(codexHookHarness, home, t.TempDir())
	args.SetSkills(settings)
	return args, testRefreshSkillPath(home, sidecar.SkillGitName), testInstallHarness(t, args)
}

// A tier change withholding Git, with no file changes yet.
func testReleaseWithoutGit(t *testing.T, args *HarnessInstallArgs) *HarnessInstallPlan {
	t.Helper()
	settings := testCoreAndGitSettings()
	settings.Skill.Tiers[sidecar.SkillGitName] = []string{"team"}
	settings.Skill.NetworkTiers = []string{"free"}
	args.SetSkills(settings)
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(args.Skills, []string{sidecar.SkillName}) {
		t.Fatal(args.Skills)
	}
	return plan
}

// The preview includes a real removal only for the unchanged previous rendering.
func TestInstallRemovesStaleSkill(t *testing.T) {
	args, path, original := testReleaseInstall(t)
	next := testReleaseWithoutGit(t, args)
	if !strings.Contains(next.Diff(), "--- a"+filepath.ToSlash(path)+"\n+++ /dev/null") || next.Seal.ConfigSha256 != original.Seal.ConfigSha256 {
		t.Fatalf("no separate deletion preview: %s", next.Diff())
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if err := next.Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale Git file: %v", err)
	}
	record, _, err := readHarnessSkillRecord(args, next.Seal)
	if err != nil || len(record.Skills) != 1 || record.Skills[0].Name != sidecar.SkillName {
		t.Fatalf("record %v %v", record, err)
	}
	if testHarnessChanged(t, testHarnessCheck(args.StateDirectory), args.Harness, args.Home) {
		t.Fatal("stale skill removal tainted config")
	}
}

// A person's edits stay and are named in the plan.
func TestInstallLeavesChangedStaleSkill(t *testing.T) {
	args, path, _ := testReleaseInstall(t)
	change := []byte("a person's skill\n")
	if err := os.WriteFile(path, change, 0o600); err != nil {
		t.Fatal(err)
	}
	next := testReleaseWithoutGit(t, args)
	if !slices.Equal(next.KeptSkills, []string{path}) || strings.Contains(next.Diff(), filepath.ToSlash(path)) {
		t.Fatal("edited skill missing from kept paths")
	}
	if err := next.Write(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, change) {
		t.Fatalf("lost personal edits: %v", err)
	}
}

// A user and project at the same directory share a skill, even before a second .agents adapter is available.
func TestInstallLeavesSharedSkill(t *testing.T) {
	args, path, _ := testReleaseInstall(t)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	project := *args
	project.ProjectDirectory = args.Home
	shared := testInstallHarness(t, &project)
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || strings.Contains(shared.Diff(), filepath.ToSlash(path)) {
		t.Fatalf("second install replaced a shared file: %v", err)
	}
	next := testReleaseWithoutGit(t, args)
	if !slices.Contains(next.KeptSkills, path) {
		t.Fatal("no shared skill reported")
	}
	if err := next.Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if err := testReleaseWithoutGit(t, &project).Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("last install did not remove the stale file: %v", err)
	}
}

// Missing metadata never grants ownership of an existing identical skill.
func TestInstallDoesNotClaimMatchingPersonalSkill(t *testing.T) {
	args, path, initial := testReleaseInstall(t)
	if err := os.Remove(harnessSkillRecordPath(initial.Seal, args.StateDirectory)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(initial.Seal.path(args.StateDirectory)); err != nil {
		t.Fatal(err)
	}
	// Simulate a home with no installation metadata at all. An orphaned
	// first-write record is a separate refusal, covered by the uninstall tests.
	for _, name := range []string{codexInstallOwnershipName, codexOwnershipProofName} {
		if err := os.Remove(filepath.Join(args.StateDirectory, harnessSealDirectoryName, name)); err != nil {
			t.Fatal(err)
		}
	}
	reinstalled := testInstallHarness(t, args)
	if strings.Contains(reinstalled.Diff(), filepath.ToSlash(path)) {
		t.Fatal("identical existing file was rewritten")
	}
	if err := testReleaseWithoutGit(t, args).Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

// A confirmed install may neither replace nor remove an edit it did not show.
func TestInstallRejectsSkillDriftAfterConfirmation(t *testing.T) {
	for _, stale := range []bool{false, true} {
		args, path, initial := testReleaseInstall(t)
		var plan *HarnessInstallPlan
		if stale {
			plan = testReleaseWithoutGit(t, args)
		} else {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			var err error
			plan, err = PlanHarnessInstall(args)
			if err != nil {
				t.Fatal(err)
			}
		}
		change := []byte("changed since the preview\n")
		if err := os.WriteFile(path, change, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err == nil {
			t.Fatal("unexpectedly accepted a different edit")
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, change) {
			t.Fatalf("lost edit: %v", err)
		}
		if got, err := os.ReadFile(initial.skillRecord.path); err != nil || !bytes.Equal(got, initial.skillRecord.after) {
			t.Fatal("inventory changed")
		}
	}
}

// No caller, link or malformed inventory can turn an embedded name into another path.
func TestInstallReleaseRefusesInventedPaths(t *testing.T) {
	args, path, initial := testReleaseInstall(t)
	args.Skills[1] = "../elsewhere"
	if _, err := PlanHarnessInstall(args); err == nil {
		t.Fatal("accepted an injected name")
	}
	args.SetSkills(nil)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "personal")
	if err := os.WriteFile(target, []byte("personal"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := PlanHarnessInstall(args); err == nil {
		t.Fatal("accepted a skill link")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Replace(initial.skillRecord.after, []byte(sidecar.SkillGitName), []byte("../elsewhere"), 1)
	if err := os.WriteFile(initial.skillRecord.path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := PlanHarnessInstall(args); err == nil {
		t.Fatal("accepted a record's injected path")
	}
	if testHarnessChanged(t, testHarnessCheck(args.StateDirectory), args.Harness, args.Home) {
		t.Fatal("inventory drift tainted config")
	}
}

// An intentionally empty selection is distinct from historical callers.
func TestInstallReleaseEmptyMeansNoSkills(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	args := testHarnessArgs(codexHookHarness, home, t.TempDir())
	settings := sidecar.DefaultSidecarSettings()
	settings.Skill.Installed = []string{}
	args.SetSkills(settings)
	plan := testInstallHarness(t, args)
	if strings.Contains(plan.Diff(), "SKILL.md") || len(args.Skills) != 0 || args.Skills == nil {
		t.Fatal("empty release fell back to historical skills")
	}
	if _, err := os.Stat(filepath.Join(home, ".agents")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created skills directory")
	}
}

// No unknown install state can authorize retirement. Unrelated bad state does not block an additive install or repair.
func TestInstallUnreadablePeerProtectsOnlyRetirement(t *testing.T) {
	home, state := testHarnessHome(t, codexHookHarness), t.TempDir()
	args := testHarnessArgs(codexHookHarness, home, state)
	args.SetSkills(nil)
	bad := filepath.Join(state, harnessSealDirectoryName, "unreadable.json")
	if err := os.MkdirAll(filepath.Dir(bad), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	initial := testInstallHarness(t, args)
	path := filepath.Join(home, ".agents", "skills", sidecar.SkillGitName, "SKILL.md")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, args)
	settings := sidecar.DefaultSidecarSettings()
	settings.Skill.Installed = []string{sidecar.SkillName}
	args.SetSkills(settings)
	if _, err := PlanHarnessInstall(args); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("retirement with unreadable peer: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(initial.skillRecord.path); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, args)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("missing inventory authorized removing Git: %v", err)
	}
}

// Strict decoding refuses an invalid local record without turning its damage into a run taint.
func TestInstallRefusesMalformedInventory(t *testing.T) {
	args, path, initial := testReleaseInstall(t)
	record := initial.skillRecord
	digest := harnessWrittenSkill(initial.Files[2].After)
	for _, bad := range [][]byte{
		bytes.Replace(record.after, []byte(digest), []byte("short"), 1),
		bytes.Replace(record.after, []byte("{"), []byte("{\n  \"harness\": \"codex\","), 1),
		bytes.Replace(record.after, []byte("{"), []byte("{\n  \"extra\": \"value\","), 1),
		[]byte("{"),
	} {
		if bytes.Equal(bad, record.after) {
			t.Fatal("fixture did not change the record")
		}
		if err := os.WriteFile(record.path, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := PlanHarnessInstall(args); !errors.Is(err, ErrHarnessConfig) {
			t.Fatalf("malformed record allowed planning: %v", err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		if testHarnessChanged(t, testHarnessCheck(args.StateDirectory), args.Harness, args.Home) {
			t.Fatal("plain metadata tainted config")
		}
	}
}

// Simulate a stop immediately after one real, journaled rename, before publication of the final inventory or seal.
func TestInstallRecoversConfirmedSkillRename(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	args := testHarnessArgs(codexHookHarness, home, t.TempDir())
	args.SetSkills(nil)
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	var gitFile *HarnessFilePlan
	for _, file := range plan.Files {
		if filepath.Base(filepath.Dir(file.Path)) == sidecar.SkillGitName {
			gitFile = file
		}
	}
	if gitFile == nil {
		t.Fatal("no Git fixture")
	}
	if err := plan.writeFile(gitFile); err != nil {
		t.Fatal(err)
	}
	record, _, err := readHarnessSkillRecord(args, plan.Seal)
	if err != nil || record == nil || record.Pending == nil {
		t.Fatalf("missing intent: %+v %v", record, err)
	}
	if _, err := os.Stat(plan.Seal.path(args.StateDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("premature config seal: %v", err)
	}
	retry := testInstallHarness(t, args)
	if strings.Contains(retry.Diff(), filepath.ToSlash(gitFile.Path)) {
		t.Fatal("retry rewrote the already installed file")
	}
	if err := testReleaseWithoutGit(t, args).Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(gitFile.Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lost ownership after interruption: %v", err)
	}
}

// A stage still at its hidden name was never installed, even if a person has since written the same bytes.
func TestInstallNeverClaimsUnconsumedStage(t *testing.T) {
	args, path, initial := testReleaseInstall(t)
	record, _, err := readHarnessSkillRecord(args, initial.Seal)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := record.find(sidecar.SkillGitName)
	if !ok {
		t.Fatal("missing Git entry")
	}
	record.Skills = record.Skills[:1]
	record.Pending = &harnessSkillStage{Entry: entry, Base: ".SKILL.md.ur-install-0123456789abcdef"}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(filepath.Dir(path), record.Pending.Base)
	if err := os.WriteFile(stage, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := record.publish(initial.skillRecord.path); err != nil {
		t.Fatal(err)
	}
	preview, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stage); err != nil {
		t.Fatal("preview modified stage")
	}
	if changed, err := preview.Changed(); err != nil || !changed || preview.Diff() != "" {
		t.Fatalf("recovery must ask about metadata alone: %v", err)
	}
	if err := preview.Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("confirmed recovery failed to clear the unconsumed stage")
	}
	if err := testReleaseWithoutGit(t, args).Write(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("claimed a file that was never installed: %v", err)
	}
}

// A retry must be based on a fresh preview if a file's permissions or install ownership changed.
func TestInstallSkillLockAndModeDrift(t *testing.T) {
	args, path, initial := testReleaseInstall(t)
	if err := os.WriteFile(path, []byte("personal"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := initial.lockSkillInstall()
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Errorf("simultaneous inventory writers allowed: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := plan.Write(); err == nil {
		t.Fatal("unpreviewed mode change was lost")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "personal" {
		t.Fatalf("contents changed: %v", err)
	}
}

// A new shared owner or a missing sibling record between preview and write invalidates stale removal.
func TestInstallRechecksSharedOwnership(t *testing.T) {
	for _, missing := range []bool{false, true} {
		args, path, _ := testReleaseInstall(t)
		project := *args
		project.ProjectDirectory = args.Home
		preview := testReleaseWithoutGit(t, args)
		other := testInstallHarness(t, &project)
		if missing {
			if err := os.Remove(other.skillRecord.path); err != nil {
				t.Fatal(err)
			}
		}
		if err := preview.Write(); err == nil {
			t.Fatal("stale ownership was reused")
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
}

// An interrupted writer can consume the stage between the next writer's preview and lock without changing the
// pending record bytes. The second writer must ask again before dropping a newly recoverable ownership claim.
func TestInstallRechecksPendingRenameUnderLock(t *testing.T) {
	args, path, initial := testReleaseInstall(t)
	record, _, err := readHarnessSkillRecord(args, initial.Seal)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := record.find(sidecar.SkillGitName)
	if !ok {
		t.Fatal("missing Git fixture")
	}
	record.Skills = record.Skills[:1]
	record.Pending = &harnessSkillStage{Entry: entry, Base: ".SKILL.md.ur-install-0123456789abcdef"}
	stage := filepath.Join(filepath.Dir(path), record.Pending.Base)
	if err := os.Rename(path, stage); err != nil {
		t.Fatal(err)
	}
	if err := record.publish(initial.skillRecord.path); err != nil {
		t.Fatal(err)
	}
	preview := testReleaseWithoutGit(t, args)
	if strings.Contains(preview.Diff(), filepath.ToSlash(path)) {
		t.Fatal("uninstalled stage appeared as an owned file")
	}
	if err := os.Rename(stage, path); err != nil {
		t.Fatal(err)
	}
	if err := preview.Write(); err == nil || !strings.Contains(err.Error(), "recovery changed") {
		t.Fatalf("stale recovery accepted: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(initial.skillRecord.path); err != nil || !bytes.Equal(got, preview.skillRecord.before) {
		t.Fatal("lost pending ownership")
	}
	retry := testReleaseWithoutGit(t, args)
	if !strings.Contains(retry.Diff(), "--- a"+filepath.ToSlash(path)+"\n+++ /dev/null") {
		t.Fatal("fresh preview did not recover the completed rename")
	}
	if err := retry.Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("confirmed retirement failed: %v", err)
	}
}

// A short stage suffix or a linked peer cannot create an ownership claim.
func TestInstallRejectsMalformedStageAndLinkedPeer(t *testing.T) {
	args, path, initial := testReleaseInstall(t)
	record, _, err := readHarnessSkillRecord(args, initial.Seal)
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := record.find(sidecar.SkillGitName)
	record.Pending = &harnessSkillStage{Entry: entry, Base: ".SKILL.md.ur-install-00"}
	if err := record.publish(initial.skillRecord.path); err != nil {
		t.Fatal(err)
	}
	if _, err := PlanHarnessInstall(args); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("accepted truncated stage: %v", err)
	}
	if err := os.WriteFile(initial.skillRecord.path, initial.skillRecord.after, 0o600); err != nil {
		t.Fatal(err)
	}
	peer := filepath.Join(args.StateDirectory, harnessSealDirectoryName, "peer.json")
	if err := os.Symlink(initial.Seal.path(args.StateDirectory), peer); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, args)
	settings := sidecar.DefaultSidecarSettings()
	settings.Skill.Installed = []string{sidecar.SkillName}
	args.SetSkills(settings)
	if _, err := PlanHarnessInstall(args); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("accepted peer link for retirement: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

// A disposable project install with a published Git skill.
func testInstalledProjectSkill(t *testing.T) (*HarnessInstallArgs, string, *HarnessInstallPlan) {
	t.Helper()
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	args.ProjectDirectory = t.TempDir()
	args.SetSkills(testCoreAndGitSettings())
	return args, filepath.Join(args.ProjectDirectory, ".agents", "skills", sidecar.SkillGitName, "SKILL.md"), testInstallHarness(t, args)
}

// A confirmed retirement must still have the same parent, even if the file bytes have not changed.
func TestProjectSkillRetirementChecksParent(t *testing.T) {
	args, path, initial := testInstalledProjectSkill(t)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	preview := testReleaseWithoutGit(t, args)
	before, err := os.ReadFile(initial.skillRecord.path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := os.Rename(dir, dir+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := preview.Write(); !errors.Is(err, ErrHarnessConfig) {
		t.Fatalf("changed parent accepted for retirement: %v", err)
	}
	for _, name := range []string{path, filepath.Join(dir+".saved", "SKILL.md")} {
		if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("project file changed: %v", err)
		}
	}
	if got, err := os.ReadFile(initial.skillRecord.path); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("inventory changed: %v", err)
	}
}

// Both consumed and unconsumed project stages require fresh confirmation under the inventory lock.
func TestProjectSkillRecoveryUnderLock(t *testing.T) {
	for _, consumed := range []bool{false, true} {
		args, path, initial := testInstalledProjectSkill(t)
		record, _, err := readHarnessSkillRecord(args, initial.Seal)
		if err != nil || record == nil {
			t.Fatalf("reading inventory: %v", err)
		}
		entry, ok := record.find(sidecar.SkillGitName)
		if !ok {
			t.Fatal("missing Git entry")
		}
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		record.Skills = record.Skills[:1]
		record.Pending = &harnessSkillStage{Entry: entry, Base: ".SKILL.md.ur-install-0123456789abcdef"}
		stage := filepath.Join(filepath.Dir(path), record.Pending.Base)
		if !consumed {
			if err := os.WriteFile(stage, content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := record.publish(initial.skillRecord.path); err != nil {
			t.Fatal(err)
		}
		preview := testReleaseWithoutGit(t, args)
		lock, err := preview.lockSkillInstall()
		if err != nil {
			t.Fatal(err)
		}
		if err := preview.Write(); !errors.Is(err, sidecar.ErrStorageHeld) {
			t.Errorf("project recovery while held: %v", err)
		}
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("unconfirmed edit: %v", err)
		}
		if !consumed {
			if got, err := os.ReadFile(stage); err != nil || !bytes.Equal(got, content) {
				t.Fatalf("unconfirmed cancellation: %v", err)
			}
		}
		retry := testReleaseWithoutGit(t, args)
		if strings.Contains(retry.Diff(), "--- a"+filepath.ToSlash(path)+"\n+++ /dev/null") != consumed {
			t.Fatal("incorrect removal preview")
		}
		if err := retry.Write(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected stage after recovery: %v", err)
		}
		got, err := os.ReadFile(path)
		if consumed && !errors.Is(err, os.ErrNotExist) || !consumed && (err != nil || !bytes.Equal(got, content)) {
			t.Fatalf("wrong recovered ownership for consumed=%t: %v", consumed, err)
		}
	}
}

// After publication the staged bytes must survive a failed scope check. Nothing reaches the final name.
func TestProjectSkillKeepsPublishedStage(t *testing.T) {
	dir := t.TempDir()
	parent, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	content := []byte("private fixture")
	var staged string
	stopped := errors.New("scope changed")
	err = harnessWriteStagedFileIn(parent, "SKILL.md", content, 0o644, false,
		func() error { return stopped },
		func(name string) (bool, error) {
			staged = name
			return true, nil
		})
	if !errors.Is(err, stopped) || staged == "" {
		t.Fatalf("stage not retained: %v", err)
	}
	if got, err := parent.ReadFile(staged); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("missing published bytes: %v", err)
	}
	if _, err := parent.Stat("SKILL.md"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destination already published: %v", err)
	}
}

// Antigravity writes each skill twice, under ~/.agents/skills and its IDE's ~/.gemini/config/skills. The record names
// each skill once, for the ~/.agents/skills copy it can prove it wrote, so a second install reads it back. Retiring a
// skill removes that copy; the IDE's copy has no record of its own, so it stays and is named.
func TestInstallMirroredSkillsKeepOneRecordEntry(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	args := testAgyArgs(home, state)
	args.SetSkills(testCoreAndGitSettings())
	first := testInstallHarness(t, args)
	for _, name := range args.Skills {
		for _, path := range testAgySkills(home, name) {
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
		}
	}
	record, _, err := readHarnessSkillRecord(args, first.Seal)
	if err != nil || record == nil {
		t.Fatalf("record after the first install: %v", err)
	}
	if names := testHarnessSkillRecordNames(record); !slices.Equal(names, args.Skills) {
		t.Fatalf("record names %v, want %v", names, args.Skills)
	}
	again, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatalf("second install: %v", err)
	}
	if changed, err := again.Changed(); err != nil || changed {
		t.Fatalf("second install changes files: %t %v", changed, err)
	}
	settings := testCoreAndGitSettings()
	settings.Skill.Tiers[sidecar.SkillGitName] = []string{"team"}
	settings.Skill.NetworkTiers = []string{"free"}
	args.SetSkills(settings)
	next, err := PlanHarnessInstall(args)
	if err != nil {
		t.Fatal(err)
	}
	git := testAgySkills(home, sidecar.SkillGitName)
	if !strings.Contains(next.Diff(), "--- a"+filepath.ToSlash(git[0])+"\n+++ /dev/null") || strings.Contains(next.Diff(), filepath.ToSlash(git[1])) {
		t.Fatalf("retirement preview: %s", next.Diff())
	}
	if !slices.Equal(next.KeptSkills, []string{git[1]}) {
		t.Fatalf("kept %v, want the IDE's copy", next.KeptSkills)
	}
	if err := next.Write(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(git[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired copy: %v", err)
	}
	if _, err := os.Stat(git[1]); err != nil {
		t.Fatalf("the IDE's copy: %v", err)
	}
	record, _, err = readHarnessSkillRecord(args, next.Seal)
	if err != nil || record == nil || !slices.Equal(testHarnessSkillRecordNames(record), []string{sidecar.SkillName}) {
		t.Fatalf("record after retirement: %v %v", record, err)
	}
}

// The names a skill record holds, in its order.
func testHarnessSkillRecordNames(record *harnessSkillRecord) []string {
	names := []string{}
	for _, entry := range record.Skills {
		names = append(names, entry.Name)
	}
	return names
}

// `ur status` reads an install of the release's set by its record: each recorded skill installed while its bytes are
// the set's rendering, a person's edit as different, a removed file as missing. A record that is not exactly the
// writer's reads as the former sidecar and support layout, so nothing it claims is trusted.
func TestStatusReadsTheRecordedSkillSet(t *testing.T) {
	args, git, plan := testReleaseInstall(t)
	status := func() HarnessSkillStatus {
		t.Helper()
		rows := InspectHarnessSkills(t.Context(), args.Home, args.UrPath, args.StateDirectory, args.Ingest)
		if len(rows) != 1 || rows[0].Harness != codexHookHarness {
			t.Fatalf("rows %+v", rows)
		}
		return rows[0]
	}
	if row := status(); !slices.Equal(row.Installed, args.Skills) || len(row.Different)+len(row.Missing)+len(row.Changed) != 0 {
		t.Fatalf("after the install: %+v", row)
	}
	if err := os.WriteFile(git, []byte("a person's note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	core := filepath.Join(filepath.Dir(filepath.Dir(git)), sidecar.SkillName, harnessSkillFileName)
	if err := os.Remove(core); err != nil {
		t.Fatal(err)
	}
	if row := status(); len(row.Installed) != 0 || !slices.Equal(row.Different, []string{sidecar.SkillGitName}) ||
		!slices.Equal(row.Missing, []string{sidecar.SkillName}) {
		t.Fatalf("after an edit and a removal: %+v", row)
	}
	path := harnessSkillRecordPath(plan.Seal, args.StateDirectory)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(content, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if row := status(); slices.Contains(row.Different, sidecar.SkillGitName) || !slices.Equal(row.Missing, []string{sidecar.SkillName}) {
		t.Fatalf("with a record not the writer's: %+v", row)
	}
}
