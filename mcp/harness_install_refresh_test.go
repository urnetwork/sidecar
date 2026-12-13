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
	plan := testInstallHarness(t, args)
	seal := testLegacyHarnessSkillSeal(t, plan)
	if err := writeHarnessSeal(args.StateDirectory, seal); err != nil {
		t.Fatal(err)
	}
	wantInstalled := []string{sidecar.SkillName, sidecar.SupportSkillName}
	status := testHarnessSkillStatus(t, args)
	if status.Harness != args.Harness || status.Project != "" || !slices.Equal(status.Installed, wantInstalled) || len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("fresh install: %+v", status)
	}

	path := filepath.Join(args.Home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	edit := []byte("edited by the owner\n")
	if err := os.WriteFile(path, edit, 0o600); err != nil {
		t.Fatal(err)
	}
	status = testHarnessSkillStatus(t, args)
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

func TestHarnessInstalledSkillStatusNeedsCoherentHistory(t *testing.T) {
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	plan := testInstallHarness(t, args)
	seal := testLegacyHarnessSkillSeal(t, plan)
	path := filepath.Join(args.Home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("unknown replacement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeHarnessSeal(args.StateDirectory, seal); err != nil {
		t.Fatal(err)
	}
	if status := testHarnessSkillStatus(t, args); !slices.Equal(status.Installed, []string{sidecar.SkillName}) || !slices.Equal(status.Changed, []string{sidecar.SkillName}) || len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("coherent historical metadata: %+v", status)
	}
	for _, inconsistent := range []string{"", hex.EncodeToString(make([]byte, sha256.Size))} {
		seal.ConfigSha256 = inconsistent
		if err := writeHarnessSeal(args.StateDirectory, seal); err != nil {
			t.Fatal(err)
		}
		status := testHarnessSkillStatus(t, args)
		if len(status.Installed)+len(status.Changed)+len(status.Missing) != 0 || !slices.Equal(status.Different, []string{sidecar.SkillName}) {
			t.Fatalf("inconsistent historical metadata: %+v", status)
		}
	}
	if err := os.WriteFile(path, current, 0o600); err != nil {
		t.Fatal(err)
	}
	status := testHarnessSkillStatus(t, args)
	if !slices.Equal(status.Installed, []string{sidecar.SkillName}) || len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("recognized bytes with inconsistent metadata: %+v", status)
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
	// codex shares ~/.agents with another harness's install, so the row with no seal names no harness
	if status.Harness != "" || status.Project != "" || !slices.Equal(status.Installed, wantInstalled) || len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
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
	plan := testInstallHarness(t, args)
	status := testHarnessSkillStatus(t, args)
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
	seal := testLegacyHarnessSkillSeal(t, plan)
	previous := []byte("previous release's skill\n")
	if err := os.WriteFile(path, previous, 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := harnessEntriesSha256(harnessSkillEntries(previous))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, file := range seal.Files {
		if file.Path == path {
			found = true
			file.Sha256 = hex.EncodeToString(digest[:])
		}
	}
	if !found {
		t.Fatal("historical project receipt has no skill entry")
	}
	writeCoherentHarnessSkillStatusSeal(t, args.StateDirectory, seal)
	status = testHarnessSkillStatus(t, args)
	if status.Project != wantProject || !slices.Equal(status.Installed, []string{sidecar.SkillName}) || !slices.Equal(status.Changed, []string{sidecar.SkillName}) || len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("outdated project: %+v", status)
	}

	if err := writeHarnessSeal(args.StateDirectory, plan.Seal); err != nil {
		t.Fatal(err)
	}
	status = testHarnessSkillStatus(t, args)
	if status.Project != wantProject || len(status.Installed)+len(status.Changed)+len(status.Missing) != 0 || !slices.Equal(status.Different, []string{sidecar.SkillName}) {
		t.Fatalf("different plain project skill: %+v", status)
	}
	if err := os.WriteFile(path, current, 0o644); err != nil {
		t.Fatal(err)
	}
	status = testHarnessSkillStatus(t, args)
	if status.Project != wantProject || !slices.Equal(status.Installed, []string{sidecar.SkillName}) || len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("installed plain project skill: %+v", status)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	status = testHarnessSkillStatus(t, args)
	if status.Project != wantProject || len(status.Installed)+len(status.Changed)+len(status.Different) != 0 || !slices.Equal(status.Missing, []string{sidecar.SkillName}) {
		t.Fatalf("missing plain project skill: %+v", status)
	}
}

func TestHarnessInstalledSkillStatusBindsSealFilename(t *testing.T) {
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	user := testInstallHarness(t, args)
	userPath := user.Seal.path(args.StateDirectory)
	if err := os.Remove(userPath); err != nil {
		t.Fatal(err)
	}
	args.ProjectDirectory = filepath.Join(args.Home, "example")
	args.RecordRequired = true
	if err := os.Mkdir(args.ProjectDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	project := testInstallHarness(t, args)
	canonical := project.Seal.path(args.StateDirectory)
	otherName := harnessProjectSealName(args.Harness, filepath.Join(args.Home, "other-project"))
	otherPath := filepath.Join(filepath.Dir(canonical), otherName)

	assertRows := func(projectCount int) {
		t.Helper()
		rows := InspectHarnessSkills(context.Background(), args.Home, args.UrPath, args.StateDirectory, args.Ingest)
		var projects, homes int
		for _, row := range rows {
			// the home's row has no seal, and codex shares ~/.agents with another harness's install, so it names none
			wantHarness := args.Harness
			if row.Project == "" {
				wantHarness = ""
			}
			if row.Harness != wantHarness || !slices.Equal(row.Installed, []string{sidecar.SkillName}) || len(row.Changed)+len(row.Different)+len(row.Missing) != 0 {
				t.Fatalf("unexpected skill status: %+v", row)
			}
			switch row.Project {
			case "":
				homes++
			case "example":
				projects++
			default:
				t.Fatalf("unexpected project: %+v", row)
			}
		}
		if homes != 1 || projects != projectCount {
			t.Fatalf("want one plain home row and %d project rows: %+v", projectCount, rows)
		}
	}
	assertRows(1)
	if err := os.Rename(canonical, otherPath); err != nil {
		t.Fatal(err)
	}
	assertRows(0)
	if warning := HarnessFailClosedNote(testHarnessSkillStatusSeal(t, args)); warning == "" {
		t.Fatal("the historical warning should still read the renamed fixture")
	}
	if err := os.Symlink(otherName, canonical); err != nil {
		t.Fatal(err)
	}
	assertRows(0)
	if err := os.Remove(canonical); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(otherPath, userPath); err != nil {
		t.Fatal(err)
	}
	assertRows(0)
	if err := os.Rename(userPath, otherPath); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(otherPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonical, content, 0o600); err != nil {
		t.Fatal(err)
	}
	assertRows(1)
	if err := os.Remove(otherPath); err != nil {
		t.Fatal(err)
	}
	assertRows(1)
	info, err := os.Stat(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if seals := readHarnessSkillStatusSeals(context.Background(), args.StateDirectory, info.Size()); len(seals) != 1 {
		t.Fatalf("seal exactly at the read limit: %+v", seals)
	}
	if seals := readHarnessSkillStatusSeals(context.Background(), args.StateDirectory, info.Size()-1); len(seals) != 0 {
		t.Fatalf("seal above the read limit: %+v", seals)
	}
}

func TestHarnessInstalledSkillStatusRefusesUnrelatedOrUnsafeFiles(t *testing.T) {
	args := testHarnessArgs(codexHookHarness, testHarnessHome(t, codexHookHarness), t.TempDir())
	plan := testInstallHarness(t, args)
	seal := testLegacyHarnessSkillSeal(t, plan)
	if err := writeHarnessSeal(args.StateDirectory, seal); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	outside := t.TempDir()
	if status := InspectHarnessSkills(ctx, outside, args.UrPath, args.StateDirectory, args.Ingest); len(status) != 0 {
		t.Errorf("another home: %+v", status)
	}
	if status := InspectHarnessSkills(ctx, args.Home, args.UrPath+"-other", args.StateDirectory, args.Ingest); len(status) != 1 || len(status[0].Changed) != 0 || !slices.Equal(status[0].Installed, []string{sidecar.SkillName}) {
		t.Errorf("plain file with metadata for another executable: %+v", status)
	}
	projectSeal := *seal
	projectSeal.Home = ""
	projectSeal.ProjectDirectory = outside
	if err := writeHarnessSeal(args.StateDirectory, &projectSeal); err != nil {
		t.Fatal(err)
	}
	if status := InspectHarnessSkills(ctx, args.Home, args.UrPath, args.StateDirectory, args.Ingest); len(status) != 1 || status[0].Project != "" {
		t.Errorf("project outside home: %+v", status)
	}
	projectSeal.ProjectDirectory = filepath.Join(args.Home, "project-link")
	if err := os.Symlink(outside, projectSeal.ProjectDirectory); err != nil {
		t.Fatal(err)
	}
	if err := writeHarnessSeal(args.StateDirectory, &projectSeal); err != nil {
		t.Fatal(err)
	}
	if status := InspectHarnessSkills(ctx, args.Home, args.UrPath, args.StateDirectory, args.Ingest); len(status) != 1 || status[0].Project != "" {
		t.Errorf("project link outside home: %+v", status)
	}

	relative := filepath.Join(".agents", "skills", sidecar.SkillName, "SKILL.md")
	path := filepath.Join(args.Home, relative)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(args.Home)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if body, ok := harnessSkillStatusRead(root, relative, info.Size()); !ok || int64(len(body)) != info.Size() {
		t.Fatalf("skill exactly at the read limit: %d bytes, %v", len(body), ok)
	}
	if body, ok := harnessSkillStatusRead(root, relative, info.Size()-1); ok || body != nil {
		t.Fatalf("skill above the read limit: %d bytes, %v", len(body), ok)
	}
	assertUnavailable := func(description string) {
		t.Helper()
		status := InspectHarnessSkills(ctx, args.Home, args.UrPath, args.StateDirectory, args.Ingest)
		if len(status) != 1 || len(status[0].Installed)+len(status[0].Different)+len(status[0].Missing) != 0 || !slices.Equal(status[0].Changed, []string{sidecar.SkillName}) {
			t.Errorf("%s: %+v", description, status)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	assertUnavailable("missing file")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	assertUnavailable("directory in place of a file")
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
	assertUnavailable("link outside home")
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

func testHarnessSkillStatus(t *testing.T, args *HarnessInstallArgs) HarnessSkillStatus {
	t.Helper()
	rows := InspectHarnessSkills(context.Background(), args.Home, args.UrPath, args.StateDirectory, args.Ingest)
	if len(rows) != 1 {
		t.Fatalf("want one skill status row: %+v", rows)
	}
	return rows[0]
}

func writeCoherentHarnessSkillStatusSeal(t *testing.T, stateDirectory string, seal *HarnessSeal) {
	t.Helper()
	var hashes [][sha256.Size]byte
	for _, file := range seal.Files {
		var hash [sha256.Size]byte
		if n, err := hex.Decode(hash[:], []byte(file.Sha256)); n != len(hash) || err != nil {
			t.Fatalf("invalid seal hash for %q: %v", file.Path, err)
		}
		hashes = append(hashes, hash)
	}
	config := harnessConfigSha256(hashes)
	seal.ConfigSha256 = hex.EncodeToString(config[:])
	if err := writeHarnessSeal(stateDirectory, seal); err != nil {
		t.Fatal(err)
	}
}

func testHarnessSkillStatusSeal(t *testing.T, args *HarnessInstallArgs) *HarnessSeal {
	t.Helper()
	seals, unreadable, err := ReadHarnessSeals(args.StateDirectory, args.Ingest.HarnessConfigByteCount)
	if err != nil || unreadable != 0 || len(seals) != 1 {
		t.Fatalf("want one readable install seal, got %d (%d unreadable): %v", len(seals), unreadable, err)
	}
	return seals[0]
}
