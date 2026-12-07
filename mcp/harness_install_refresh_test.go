//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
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
	status := testHarnessSkillStatus(t, args, seal)
	if status.Harness != args.Harness || status.Project != "" || !slices.Equal(status.Installed, wantInstalled) || len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("fresh install: %+v", status)
	}

	path := filepath.Join(args.Home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	edit := []byte("edited by the owner\n")
	if err := os.WriteFile(path, edit, 0o600); err != nil {
		t.Fatal(err)
	}
	status = testHarnessSkillStatus(t, args, seal)
	if !slices.Equal(status.Installed, wantInstalled) || !slices.Equal(status.Changed, []string{sidecar.SkillName}) || len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("edited install: %+v", status)
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != string(edit) {
		t.Fatalf("status changed the edited skill: got %q, %v", content, err)
	}
	if after := testHarnessSkillStatusSeal(t, args); after.ConfigSha256 != seal.ConfigSha256 {
		t.Fatalf("status changed the install seal: %s -> %s", seal.ConfigSha256, after.ConfigSha256)
	}
}

func TestHarnessInstalledSkillStatusReadsPlainFiles(t *testing.T) {
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	args.SupportSkill = true
	testInstallHarness(t, args)
	seal := testHarnessSkillStatusSeal(t, args)
	if err := os.Remove(seal.path(args.StateDirectory)); err != nil {
		t.Fatal(err)
	}
	wantInstalled := []string{sidecar.SkillName, sidecar.SupportSkillName}
	status := testHarnessSkillStatus(t, args)
	if status.Harness != args.Harness || status.Project != "" || !slices.Equal(status.Installed, wantInstalled) || len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("home with no seal: %+v", status)
	}

	paths := func(skill string) string { return filepath.Join(args.Home, ".agents", "skills", skill, "SKILL.md") }
	other := paths("other-skill")
	if err := os.MkdirAll(filepath.Dir(other), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("unrelated skill\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths(sidecar.SkillName), []byte("unfamiliar bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status = testHarnessSkillStatus(t, args)
	if !slices.Equal(status.Installed, []string{sidecar.SupportSkillName}) || !slices.Equal(status.Different, []string{sidecar.SkillName}) || len(status.Changed)+len(status.Missing) != 0 {
		t.Fatalf("plain skill with unfamiliar bytes: %+v", status)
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
	status := testHarnessSkillStatus(t, args, seal)
	wantProject := filepath.Join("projects", "example")
	if status.Project != wantProject || !slices.Equal(status.Installed, []string{sidecar.SkillName}) || len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("fresh project: %+v", status)
	}

	path := filepath.Join(args.ProjectDirectory, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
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
	status = testHarnessSkillStatus(t, args, seal)
	if status.Project != wantProject || !slices.Equal(status.Installed, []string{sidecar.SkillName}) || !slices.Equal(status.Changed, []string{sidecar.SkillName}) || len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("outdated project: %+v", status)
	}

	seal.Files = slices.DeleteFunc(seal.Files, func(file *HarnessSealFile) bool { return file.Path == path })
	status = testHarnessSkillStatus(t, args, seal)
	if status.Project != wantProject || len(status.Installed)+len(status.Changed)+len(status.Missing) != 0 || !slices.Equal(status.Different, []string{sidecar.SkillName}) {
		t.Fatalf("different plain project skill: %+v", status)
	}
	if err := os.WriteFile(path, current, 0o644); err != nil {
		t.Fatal(err)
	}
	status = testHarnessSkillStatus(t, args, seal)
	if status.Project != wantProject || !slices.Equal(status.Installed, []string{sidecar.SkillName}) || len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("installed plain project skill: %+v", status)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	status = testHarnessSkillStatus(t, args, seal)
	if status.Project != wantProject || len(status.Installed)+len(status.Changed)+len(status.Different) != 0 || !slices.Equal(status.Missing, []string{sidecar.SkillName}) {
		t.Fatalf("missing plain project skill: %+v", status)
	}
}

func TestHarnessInstalledSkillStatusRefusesUnrelatedOrUnsafeFiles(t *testing.T) {
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	testInstallHarness(t, args)
	seal := testHarnessSkillStatusSeal(t, args)
	ctx := context.Background()
	outside := t.TempDir()
	if status := InspectHarnessSkills(ctx, outside, args.UrPath, []*HarnessSeal{seal}, args.Ingest); len(status) != 0 {
		t.Errorf("another home: %+v", status)
	}
	if status := InspectHarnessSkills(ctx, args.Home, args.UrPath+"-other", []*HarnessSeal{seal}, args.Ingest); len(status) != 1 || len(status[0].Changed) != 0 || !slices.Equal(status[0].Installed, []string{sidecar.SkillName}) {
		t.Errorf("plain file with metadata for another executable: %+v", status)
	}
	projectSeal := *seal
	projectSeal.Home = ""
	projectSeal.ProjectDirectory = outside
	if status := InspectHarnessSkills(ctx, args.Home, args.UrPath, []*HarnessSeal{&projectSeal}, args.Ingest); len(status) != 1 || status[0].Project != "" {
		t.Errorf("project outside home: %+v", status)
	}
	projectSeal.ProjectDirectory = filepath.Join(args.Home, "project-link")
	if err := os.Symlink(outside, projectSeal.ProjectDirectory); err != nil {
		t.Fatal(err)
	}
	if status := InspectHarnessSkills(ctx, args.Home, args.UrPath, []*HarnessSeal{&projectSeal}, args.Ingest); len(status) != 1 || status[0].Project != "" {
		t.Errorf("project link outside home: %+v", status)
	}

	path := filepath.Join(args.Home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	limited := *args.Ingest
	limited.HarnessConfigByteCount = info.Size()
	if status := InspectHarnessSkills(ctx, args.Home, args.UrPath, []*HarnessSeal{seal}, &limited); len(status) != 1 || !slices.Equal(status[0].Installed, []string{sidecar.SkillName}) || len(status[0].Changed) != 0 {
		t.Fatalf("at the read limit: %+v", status)
	}
	assertUnavailable := func(description string, ingest *sidecar.SidecarIngestSettings) {
		t.Helper()
		status := InspectHarnessSkills(ctx, args.Home, args.UrPath, []*HarnessSeal{seal}, ingest)
		if len(status) != 1 || len(status[0].Installed)+len(status[0].Different)+len(status[0].Missing) != 0 || !slices.Equal(status[0].Changed, []string{sidecar.SkillName}) {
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

func TestHarnessInstalledSkillStatusRefusesReplacedFile(t *testing.T) {
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	const name = "SKILL.md"
	const content = "bounded test file\n"
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	before := harnessSkillStatusFile(root, name)
	if before == nil {
		t.Fatal("the fixture cannot be statted")
	}
	if got, ok := readCheckedHarnessSkillFile(root, name, before, 64); !ok || string(got) != content {
		t.Fatalf("unchanged fixture: %q, %v", got, ok)
	}
	if err := os.Rename(path, filepath.Join(directory, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := readCheckedHarnessSkillFile(root, name, before, 64); ok || got != nil {
		t.Fatalf("replaced fixture: %q, %v", got, ok)
	}
}

func testHarnessSkillStatus(t *testing.T, args *HarnessInstallArgs, seals ...*HarnessSeal) HarnessSkillStatus {
	t.Helper()
	rows := InspectHarnessSkills(context.Background(), args.Home, args.UrPath, seals, args.Ingest)
	if len(rows) != 1 {
		t.Fatalf("want one skill status row: %+v", rows)
	}
	return rows[0]
}

func testHarnessSkillStatusSeal(t *testing.T, args *HarnessInstallArgs) *HarnessSeal {
	t.Helper()
	seals, unreadable, err := ReadHarnessSeals(args.StateDirectory, args.Ingest.HarnessConfigByteCount)
	if err != nil || unreadable != 0 || len(seals) != 1 {
		t.Fatalf("want one readable install seal, got %d (%d unreadable): %v", len(seals), unreadable, err)
	}
	return seals[0]
}
