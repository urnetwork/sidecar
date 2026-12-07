//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestHarnessInstalledSkillStatusUsesSeal(t *testing.T) {
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	args.SupportSkill = true
	testInstallHarness(t, args)
	seal := testHarnessSkillStatusSeal(t, args)
	wantInstalled := []string{sidecar.SkillName, sidecar.SupportSkillName}
	status := InspectHarnessSkills(seal, args.Home, args.UrPath, args.Ingest)
	if status == nil || status.Project != "" || !slices.Equal(status.Installed, wantInstalled) || len(status.Changed) != 0 || len(status.Unsealed) != 0 {
		t.Fatalf("fresh install: %+v", status)
	}

	path := filepath.Join(args.Home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	edit := []byte("edited by the owner\n")
	if err := os.WriteFile(path, edit, 0o600); err != nil {
		t.Fatal(err)
	}
	status = InspectHarnessSkills(seal, args.Home, args.UrPath, args.Ingest)
	if status == nil || !slices.Equal(status.Installed, wantInstalled) || !slices.Equal(status.Changed, []string{sidecar.SkillName}) || len(status.Unsealed) != 0 {
		t.Fatalf("edited install: %+v", status)
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != string(edit) {
		t.Fatalf("status changed the edited skill: got %q, %v", content, err)
	}
	if after := testHarnessSkillStatusSeal(t, args); after.ConfigSha256 != seal.ConfigSha256 {
		t.Fatalf("status changed the install seal: %s -> %s", seal.ConfigSha256, after.ConfigSha256)
	}
}

func TestHarnessInstalledSkillStatusProjectDrift(t *testing.T) {
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	args.ProjectDirectory = filepath.Join(args.Home, "projects", "example")
	args.Enclave = true
	if err := os.MkdirAll(args.ProjectDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	testInstallHarness(t, args)
	seal := testHarnessSkillStatusSeal(t, args)
	status := InspectHarnessSkills(seal, args.Home, args.UrPath, args.Ingest)
	wantProject := filepath.Join("projects", "example")
	if status == nil || status.Project != wantProject || !slices.Equal(status.Installed, []string{sidecar.SkillName}) || len(status.Changed) != 0 || len(status.Unsealed) != 0 {
		t.Fatalf("fresh project: %+v", status)
	}

	path := filepath.Join(args.ProjectDirectory, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	// Model a previous rendering whose bytes still match its seal.
	previous := []byte("previous release's skill\n")
	if err := os.WriteFile(path, previous, 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := harnessEntriesSha256(harnessSkillEntries(previous))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	var hashes [][sha256.Size]byte
	for _, file := range seal.Files {
		if file.Path == path {
			found = true
			file.Sha256 = hex.EncodeToString(digest[:])
		}
		var hash [sha256.Size]byte
		if n, err := hex.Decode(hash[:], []byte(file.Sha256)); n != len(hash) || err != nil {
			t.Fatalf("invalid seal hash for %q: %v", file.Path, err)
		}
		hashes = append(hashes, hash)
	}
	if !found {
		t.Fatal("project install did not seal its skill")
	}
	config := harnessConfigSha256(hashes)
	seal.ConfigSha256 = hex.EncodeToString(config[:])
	if err := writeHarnessSeal(args.StateDirectory, seal); err != nil {
		t.Fatal(err)
	}
	seal = testHarnessSkillStatusSeal(t, args)
	status = InspectHarnessSkills(seal, args.Home, args.UrPath, args.Ingest)
	if status == nil || status.Project != wantProject || !slices.Equal(status.Installed, []string{sidecar.SkillName}) || !slices.Equal(status.Changed, []string{sidecar.SkillName}) || len(status.Unsealed) != 0 {
		t.Fatalf("outdated project: %+v", status)
	}

	seal.Files = slices.DeleteFunc(seal.Files, func(file *HarnessSealFile) bool { return file.Path == path })
	status = InspectHarnessSkills(seal, args.Home, args.UrPath, args.Ingest)
	if status == nil || status.Project != wantProject || len(status.Installed) != 0 || len(status.Changed) != 0 || !slices.Equal(status.Unsealed, []string{sidecar.SkillName}) {
		t.Fatalf("unsealed project skill: %+v", status)
	}
}

func TestHarnessInstalledSkillStatusRefusesUnrelatedOrUnsafeFiles(t *testing.T) {
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	testInstallHarness(t, args)
	seal := testHarnessSkillStatusSeal(t, args)
	outside := t.TempDir()
	if status := InspectHarnessSkills(seal, outside, args.UrPath, args.Ingest); status != nil {
		t.Errorf("another home: %+v", status)
	}
	if status := InspectHarnessSkills(seal, args.Home, args.UrPath+"-other", args.Ingest); status != nil {
		t.Errorf("another executable: %+v", status)
	}
	projectSeal := *seal
	projectSeal.Home = ""
	projectSeal.ProjectDirectory = outside
	if status := InspectHarnessSkills(&projectSeal, args.Home, args.UrPath, args.Ingest); status != nil {
		t.Errorf("project outside home: %+v", status)
	}
	projectSeal.ProjectDirectory = filepath.Join(args.Home, "project-link")
	if err := os.Symlink(outside, projectSeal.ProjectDirectory); err != nil {
		t.Fatal(err)
	}
	if status := InspectHarnessSkills(&projectSeal, args.Home, args.UrPath, args.Ingest); status != nil {
		t.Errorf("project link outside home: %+v", status)
	}

	path := filepath.Join(args.Home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	limited := *args.Ingest
	limited.HarnessConfigByteCount = info.Size()
	if status := InspectHarnessSkills(seal, args.Home, args.UrPath, &limited); status == nil || !slices.Equal(status.Installed, []string{sidecar.SkillName}) || len(status.Changed) != 0 {
		t.Fatalf("at the read limit: %+v", status)
	}
	assertUnavailable := func(description string, ingest *sidecar.SidecarIngestSettings) {
		t.Helper()
		status := InspectHarnessSkills(seal, args.Home, args.UrPath, ingest)
		if status == nil || len(status.Installed) != 0 || !slices.Equal(status.Changed, []string{sidecar.SkillName}) || len(status.Unsealed) != 0 {
			t.Errorf("%s: %+v", description, status)
		}
	}
	limited.HarnessConfigByteCount--
	assertUnavailable("above the read limit", &limited)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	assertUnavailable("missing file", args.Ingest)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	assertUnavailable("directory in place of a file", args.Ingest)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(outside, "SKILL.md")
	if err := os.WriteFile(target, []byte("outside home\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	assertUnavailable("link outside home", args.Ingest)
}

func testHarnessSkillStatusSeal(t *testing.T, args *HarnessInstallArgs) *HarnessSeal {
	t.Helper()
	seals, unreadable, err := ReadHarnessSeals(args.StateDirectory, args.Ingest.HarnessConfigByteCount)
	if err != nil || unreadable != 0 || len(seals) != 1 {
		t.Fatalf("want one readable install seal, got %d (%d unreadable): %v", len(seals), unreadable, err)
	}
	return seals[0]
}
