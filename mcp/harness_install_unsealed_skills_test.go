//go:build !js && !ios && !android && !sdk_mobile_bind

// Plain installed skills and compatibility with config seals that included them (QD-1643).

package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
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
