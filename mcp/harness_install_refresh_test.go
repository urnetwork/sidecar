//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"context"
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

// Only the project's own seal can supply its skills and fail-closed warning. Count every
// misplaced or linked seal as unreadable even when a valid copy is present.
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

	assertRows := func(projectCount, unreadableCount int) {
		t.Helper()
		seals, unreadable, err := ReadHarnessSeals(args.StateDirectory, args.Ingest.HarnessConfigByteCount)
		if err != nil || len(seals) != projectCount || unreadable != unreadableCount {
			t.Fatalf("got %d seals and %d unreadable, want %d and %d: %v", len(seals), unreadable, projectCount, unreadableCount, err)
		}
		for _, seal := range seals {
			if seal.Harness != args.Harness || seal.ProjectDirectory != args.ProjectDirectory || HarnessFailClosedNote(seal) == "" {
				t.Fatalf("expected a fail-closed warning for %s in %s", args.Harness, args.ProjectDirectory)
			}
		}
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
	assertRows(1, 0)
	if err := os.Rename(canonical, otherPath); err != nil {
		t.Fatal(err)
	}
	assertRows(0, 1)
	if err := os.Symlink(otherName, canonical); err != nil {
		t.Fatal(err)
	}
	assertRows(0, 2)
	if err := os.Remove(canonical); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(otherPath, userPath); err != nil {
		t.Fatal(err)
	}
	assertRows(0, 1)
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
	assertRows(1, 1)
	if err := os.Remove(otherPath); err != nil {
		t.Fatal(err)
	}
	assertRows(1, 0)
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

// The release's set with the Support service switched on (§28.21), its skill installed beside the others.
func testRefreshSupportOn() *sidecar.SidecarSettings {
	settings := sidecar.DefaultSidecarSettings()
	settings.Support.ServiceEnabled = true
	return settings
}

// The release's set with the Support service switched off, which the release has on (36af8ca5fa).
func testRefreshSupportOff() *sidecar.SidecarSettings {
	settings := sidecar.DefaultSidecarSettings()
	settings.Support.ServiceEnabled = false
	return settings
}

// A user install of the set without Support, before the feature switch or file change under test.
func testRefreshInstall(t *testing.T) (*HarnessInstallArgs, string, *HarnessInstallPlan) {
	t.Helper()
	return testReleaseInstallWithSettings(t, testRefreshSupportOff())
}

// Refreshes the user installs under args' state, as the daemon of args' person and ur does, to the set settings select.
func testRefreshHarnessSkills(t *testing.T, args *HarnessInstallArgs, settings *sidecar.SidecarSettings) []*HarnessSkillRefresh {
	t.Helper()
	return RefreshHarnessSkills(context.Background(), &HarnessSkillRefreshArgs{
		StateDirectory: args.StateDirectory,
		Home:           args.Home,
		UrPath:         args.UrPath,
		Skills:         sidecar.SkillSet(settings),
		Ingest:         args.Ingest,
	})
}

// The one refresh row a single user install gives, which must not be refused.
func testRefreshedHarness(t *testing.T, refreshes []*HarnessSkillRefresh) *HarnessSkillRefresh {
	t.Helper()
	if len(refreshes) != 1 || refreshes[0].Refused != nil {
		t.Fatalf("want one refreshed install: %+v", refreshes)
	}
	return refreshes[0]
}

// A skill's file in a user install of Codex or Grok Build under home.
func testRefreshSkillPath(home string, skill string) string {
	return filepath.Join(home, ".agents", "skills", skill, "SKILL.md")
}

// The bytes the release renders skill's file as within the set settings select, the installed profile's.
func testRefreshRendering(t *testing.T, skill string, settings *sidecar.SidecarSettings) []byte {
	t.Helper()
	rendering, err := (&harnessSkillFile{skill: skill}).render(&harnessTemplate{skills: sidecar.SkillSet(settings)})
	if err != nil {
		t.Fatal(err)
	}
	return rendering
}

// Fails unless path holds want.
func testRefreshHolds(t *testing.T, path string, want []byte) {
	t.Helper()
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s holds %q, %v", path, got, err)
	}
}

// The record ur install wrote for args' install, which must read.
func testRefreshRecord(t *testing.T, args *HarnessInstallArgs, seal *HarnessSeal) *harnessSkillRecord {
	t.Helper()
	record, _, err := readHarnessSkillRecord(args, seal)
	if err != nil || record == nil {
		t.Fatalf("no skill record: %v", err)
	}
	return record
}

// A previous release installed only the core and Git. Updating to this release adds the new areas and lists them
// in the core, preserving the unchanged Git file and recording each new rendering for the next refresh.
func TestRefreshAddsDefaultAreaSkills(t *testing.T) {
	args, _, plan := testReleaseInstall(t)
	settings := sidecar.DefaultSidecarSettings()
	refresh := testRefreshedHarness(t, testRefreshHarnessSkills(t, args, settings))
	want := harnessSkillNames(sidecar.SkillSet(settings))
	record := testRefreshRecord(t, args, plan.Seal)
	if len(want) <= 2 || !slices.Equal(testHarnessSkillRecordNames(record), want) {
		t.Fatalf("updated record: %+v, want %v", record, want)
	}
	written := []string{}
	for _, name := range want {
		if name != sidecar.SkillGitName {
			written = append(written, name)
		}
		rendered := testRefreshRendering(t, name, settings)
		testRefreshHolds(t, testRefreshSkillPath(args.Home, name), rendered)
		if entry, _ := record.find(name); entry.WrittenSha256 != harnessWrittenSkill(rendered) {
			t.Errorf("wrong digest for %s", name)
		}
	}
	if !slices.Equal(refresh.Written, written) || len(refresh.Removed)+len(refresh.Left) != 0 {
		t.Fatalf("migration: %+v, want writes %v", refresh, written)
	}
	if again := testRefreshedHarness(t, testRefreshHarnessSkills(t, args, settings)); again.Wrote() || len(again.Left) != 0 {
		t.Fatalf("second refresh: %+v", again)
	}
}

// A release whose rendering of a skill changed: the file an older ur wrote, as its record says, is rewritten to this
// release's rendering and claimed anew; a file already holding its rendering is left as it is; the config check reads
// unchanged throughout; and a second refresh writes nothing.
func TestRefreshRewritesOnUpdate(t *testing.T) {
	args, gitPath, plan := testReleaseInstallWithSettings(t, sidecar.DefaultSidecarSettings())
	corePath := testRefreshSkillPath(args.Home, sidecar.SkillName)
	older := []byte("the sidecar skill as an older release rendered it\n")
	if err := os.WriteFile(corePath, older, 0o600); err != nil {
		t.Fatal(err)
	}
	record := testRefreshRecord(t, args, plan.Seal)
	record.installed(harnessSkillEntry{Name: sidecar.SkillName, WrittenSha256: harnessWrittenSkill(older)})
	if err := record.publish(plan.skillRecord.path); err != nil {
		t.Fatal(err)
	}
	gitBefore, err := os.Stat(gitPath)
	if err != nil {
		t.Fatal(err)
	}

	settings := sidecar.DefaultSidecarSettings()
	refresh := testRefreshedHarness(t, testRefreshHarnessSkills(t, args, settings))
	if refresh.Harness != args.Harness || !slices.Equal(refresh.Written, []string{sidecar.SkillName}) || len(refresh.Removed)+len(refresh.Left) != 0 {
		t.Fatalf("the update's refresh: %+v", refresh)
	}
	rendering := testRefreshRendering(t, sidecar.SkillName, settings)
	testRefreshHolds(t, corePath, rendering)
	if gitAfter, err := os.Stat(gitPath); err != nil || !os.SameFile(gitBefore, gitAfter) {
		t.Fatalf("a skill already at its rendering was written again: %v", err)
	}
	if entry, _ := testRefreshRecord(t, args, plan.Seal).find(sidecar.SkillName); entry.WrittenSha256 != harnessWrittenSkill(rendering) {
		t.Fatalf("the rewritten skill is not claimed: %+v", entry)
	}
	if testHarnessChanged(t, testHarnessCheck(args.StateDirectory), args.Harness, args.Home) {
		t.Fatal("the refresh tainted the config")
	}
	if again := testRefreshedHarness(t, testRefreshHarnessSkills(t, args, settings)); again.Wrote() || len(again.Left) != 0 {
		t.Fatalf("a second refresh: %+v", again)
	}
}

// A feature switched on and then off: Support's skill is written and the core, which lists the set, rewritten; then
// Support's leaves and the core is rewritten back. ur status reads each set as installed.
func TestRefreshFollowsSwitch(t *testing.T) {
	args, _, _ := testRefreshInstall(t)
	corePath := testRefreshSkillPath(args.Home, sidecar.SkillName)
	supportPath := testRefreshSkillPath(args.Home, sidecar.SupportSkillName)

	on := testRefreshSupportOn()
	refresh := testRefreshedHarness(t, testRefreshHarnessSkills(t, args, on))
	if !slices.Equal(refresh.Written, []string{sidecar.SkillName, sidecar.SupportSkillName}) || len(refresh.Removed)+len(refresh.Left) != 0 {
		t.Fatalf("switched on: %+v", refresh)
	}
	testRefreshHolds(t, corePath, testRefreshRendering(t, sidecar.SkillName, on))
	testRefreshHolds(t, supportPath, testRefreshRendering(t, sidecar.SupportSkillName, on))
	if status := testHarnessSkillStatus(t, args); !slices.Equal(status.Installed, harnessSkillNames(sidecar.SkillSet(on))) ||
		len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("status with the switch on: %+v", status)
	}

	off := testRefreshSupportOff()
	refresh = testRefreshedHarness(t, testRefreshHarnessSkills(t, args, off))
	if !slices.Equal(refresh.Written, []string{sidecar.SkillName}) || !slices.Equal(refresh.Removed, []string{sidecar.SupportSkillName}) || len(refresh.Left) != 0 {
		t.Fatalf("switched off: %+v", refresh)
	}
	testRefreshHolds(t, corePath, testRefreshRendering(t, sidecar.SkillName, off))
	if _, err := os.Stat(supportPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Support's skill stayed: %v", err)
	}
	if status := testHarnessSkillStatus(t, args); !slices.Equal(status.Installed, harnessSkillNames(sidecar.SkillSet(off))) ||
		len(status.Changed)+len(status.Different)+len(status.Missing) != 0 {
		t.Fatalf("status with the switch off: %+v", status)
	}
}

// A person's edit is never written over: the edited core is left, its record entry carried as it was, so it still
// reads as differing, and a file ur did not write where the set now puts Support's skill is left and not claimed; the
// config check reads unchanged, since skills taint nothing (QD-1643).
func TestRefreshLeavesEdited(t *testing.T) {
	args, _, plan := testRefreshInstall(t)
	corePath := testRefreshSkillPath(args.Home, sidecar.SkillName)
	supportPath := testRefreshSkillPath(args.Home, sidecar.SupportSkillName)
	edit := []byte("a person's own sidecar skill\n")
	if err := os.WriteFile(corePath, edit, 0o600); err != nil {
		t.Fatal(err)
	}
	foreign := []byte("a support skill ur did not write\n")
	if err := os.MkdirAll(filepath.Dir(supportPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(supportPath, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	prior, _ := testRefreshRecord(t, args, plan.Seal).find(sidecar.SkillName)

	for range 2 {
		refresh := testRefreshedHarness(t, testRefreshHarnessSkills(t, args, testRefreshSupportOn()))
		if refresh.Wrote() || !slices.Equal(refresh.Left, []string{sidecar.SkillName, sidecar.SupportSkillName}) {
			t.Fatalf("edited and foreign files: %+v", refresh)
		}
		testRefreshHolds(t, corePath, edit)
		testRefreshHolds(t, supportPath, foreign)
	}
	record := testRefreshRecord(t, args, plan.Seal)
	if entry, _ := record.find(sidecar.SkillName); entry != prior {
		t.Fatalf("the edited skill's entry changed: %+v, was %+v", entry, prior)
	}
	if _, claimed := record.find(sidecar.SupportSkillName); claimed {
		t.Fatal("a file ur did not write was recorded")
	}
	if status := testHarnessSkillStatus(t, args); !slices.Equal(status.Different, []string{sidecar.SkillName}) {
		t.Fatalf("status of the edited skill: %+v", status)
	}
	if testHarnessChanged(t, testHarnessCheck(args.StateDirectory), args.Harness, args.Home) {
		t.Fatal("an edited skill tainted the config")
	}
}

// Codex and Grok Build share ~/.agents/skills: when Git leaves the set, Codex's refresh leaves the file Grok Build's
// record still names, and Grok Build's, which comes after it, removes it; the core both name is rewritten once, and
// both records claim its new bytes.
func TestRefreshKeepsSharedFiles(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	grokHome := testHarnessHome(t, grokHookHarness)
	if err := os.CopyFS(filepath.Join(home, ".cursor"), os.DirFS(filepath.Join(grokHome, ".cursor"))); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	var seals []*HarnessSeal
	var codexArgs *HarnessInstallArgs
	for _, harness := range []string{codexHookHarness, grokHookHarness} {
		args := testHarnessArgs(harness, home, state)
		args.SetSkills(sidecar.DefaultSidecarSettings())
		seals = append(seals, testInstallHarness(t, args).Seal)
		if codexArgs == nil {
			codexArgs = args
		}
	}
	gitPath := testRefreshSkillPath(home, sidecar.SkillGitName)

	withoutGit := sidecar.DefaultSidecarSettings()
	withoutGit.Skill.Tiers[sidecar.SkillGitName] = []string{"team"}
	withoutGit.Skill.NetworkTiers = []string{"free"}
	refreshes := testRefreshHarnessSkills(t, codexArgs, withoutGit)
	if len(refreshes) != 2 || refreshes[0].Harness != codexHookHarness || refreshes[1].Harness != grokHookHarness {
		t.Fatalf("want Codex's and Grok Build's rows: %+v", refreshes)
	}
	codex, grok := refreshes[0], refreshes[1]
	if codex.Refused != nil || !slices.Equal(codex.Written, []string{sidecar.SkillName}) || len(codex.Removed) != 0 || !slices.Equal(codex.Left, []string{sidecar.SkillGitName}) {
		t.Fatalf("Codex's refresh: %+v", codex)
	}
	if grok.Refused != nil || len(grok.Written)+len(grok.Left) != 0 || !slices.Equal(grok.Removed, []string{sidecar.SkillGitName}) {
		t.Fatalf("Grok Build's refresh: %+v", grok)
	}
	if _, err := os.Stat(gitPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the shared Git skill stayed once no install named it: %v", err)
	}
	rendering := testRefreshRendering(t, sidecar.SkillName, withoutGit)
	testRefreshHolds(t, testRefreshSkillPath(home, sidecar.SkillName), rendering)
	for i, seal := range seals {
		args := testHarnessArgs(seal.Harness, home, state)
		record := testRefreshRecord(t, args, seal)
		if entry, _ := record.find(sidecar.SkillName); entry.WrittenSha256 != harnessWrittenSkill(rendering) ||
			!slices.Equal(testHarnessSkillRecordNames(record), harnessSkillNames(sidecar.SkillSet(withoutGit))) {
			t.Fatalf("install %d's record: %+v", i, record)
		}
	}
}

// A project's install is committed files: the daemon's refresh gives it no row and writes nothing into the project,
// whatever the set now holds.
func TestRefreshNotProject(t *testing.T) {
	home := testHarnessHome(t, codexHookHarness)
	project := filepath.Join(home, "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	args := testHarnessArgs(codexHookHarness, home, t.TempDir())
	args.ProjectDirectory = project
	args.SetSkills(testRefreshSupportOff())
	testInstallHarness(t, args)
	corePath := testRefreshSkillPath(project, sidecar.SkillName)
	core, err := os.ReadFile(corePath)
	if err != nil {
		t.Fatal(err)
	}
	if refreshes := testRefreshHarnessSkills(t, args, testRefreshSupportOn()); len(refreshes) != 0 {
		t.Fatalf("a project's install was refreshed: %+v", refreshes)
	}
	testRefreshHolds(t, corePath, core)
	if _, err := os.Stat(testRefreshSkillPath(project, sidecar.SupportSkillName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Support's skill was written into the project: %v", err)
	}
}

// A refresh stopped between a skill's rename and its record: a consumed stage is settled by the next refresh, which
// claims the file it finds, so a later switch removes it; a stage never renamed is cancelled and the skill written
// anew.
func TestRefreshAfterCrash(t *testing.T) {
	for _, consumed := range []bool{true, false} {
		args, _, plan := testRefreshInstall(t)
		on := testRefreshSupportOn()
		supportPath := testRefreshSkillPath(args.Home, sidecar.SupportSkillName)
		rendering := testRefreshRendering(t, sidecar.SupportSkillName, on)
		record := testRefreshRecord(t, args, plan.Seal)
		record.Pending = &harnessSkillStage{
			Entry: harnessSkillEntry{Name: sidecar.SupportSkillName, WrittenSha256: harnessWrittenSkill(rendering)},
			Base:  ".SKILL.md.ur-install-0123456789abcdef",
		}
		stage := filepath.Join(filepath.Dir(supportPath), record.Pending.Base)
		written := supportPath
		if !consumed {
			written = stage
		}
		if err := os.MkdirAll(filepath.Dir(supportPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(written, rendering, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := record.publish(plan.skillRecord.path); err != nil {
			t.Fatal(err)
		}

		refresh := testRefreshedHarness(t, testRefreshHarnessSkills(t, args, on))
		wantWritten := []string{sidecar.SkillName}
		if !consumed {
			wantWritten = append(wantWritten, sidecar.SupportSkillName)
		}
		if !slices.Equal(refresh.Written, wantWritten) || len(refresh.Removed)+len(refresh.Left) != 0 {
			t.Fatalf("consumed %t: the settling refresh: %+v", consumed, refresh)
		}
		if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("consumed %t: the stage stayed: %v", consumed, err)
		}
		testRefreshHolds(t, supportPath, rendering)
		settled := testRefreshRecord(t, args, plan.Seal)
		if entry, _ := settled.find(sidecar.SupportSkillName); settled.Pending != nil || entry.WrittenSha256 != harnessWrittenSkill(rendering) {
			t.Fatalf("consumed %t: the settled record: %+v", consumed, settled)
		}
		refresh = testRefreshedHarness(t, testRefreshHarnessSkills(t, args, testRefreshSupportOff()))
		if !slices.Equal(refresh.Removed, []string{sidecar.SupportSkillName}) {
			t.Fatalf("consumed %t: switched off after settling: %+v", consumed, refresh)
		}
	}
}

// A link at a skill's path, as at the Git skill's directory: nothing is written for the install, not even the skills
// whose paths are plain, and its record stays as it was.
func TestRefreshRefusesLinkedPath(t *testing.T) {
	args, gitPath, plan := testRefreshInstall(t)
	elsewhere := t.TempDir()
	if err := os.WriteFile(filepath.Join(elsewhere, "SKILL.md"), []byte("elsewhere\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Dir(gitPath)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Dir(gitPath)); err != nil {
		t.Fatal(err)
	}
	corePath := testRefreshSkillPath(args.Home, sidecar.SkillName)
	core, err := os.ReadFile(corePath)
	if err != nil {
		t.Fatal(err)
	}
	recordBefore, err := os.ReadFile(plan.skillRecord.path)
	if err != nil {
		t.Fatal(err)
	}
	refreshes := testRefreshHarnessSkills(t, args, testRefreshSupportOn())
	if len(refreshes) != 1 || refreshes[0].Refused == nil || refreshes[0].Wrote() {
		t.Fatalf("a linked path: %+v", refreshes)
	}
	testRefreshHolds(t, corePath, core)
	testRefreshHolds(t, plan.skillRecord.path, recordBefore)
	testRefreshHolds(t, filepath.Join(elsewhere, "SKILL.md"), []byte("elsewhere\n"))
	if _, err := os.Lstat(testRefreshSkillPath(args.Home, sidecar.SupportSkillName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Support's skill was written beside a link: %v", err)
	}
}

// Installs the daemon is not the one to refresh: one another ur wrote, one under another home, and one from before
// the release's set with no skill record, each a row naming why, with nothing written; while ur install holds the skill
// lock, the refresh says so and writes nothing, and once it lets go the refresh runs.
func TestRefreshLeavesInstallsNotItsOwn(t *testing.T) {
	args, _, plan := testRefreshInstall(t)
	corePath := testRefreshSkillPath(args.Home, sidecar.SkillName)
	core, err := os.ReadFile(corePath)
	if err != nil {
		t.Fatal(err)
	}
	on := testRefreshSupportOn()
	refuse := func(when string, refreshArgs *HarnessSkillRefreshArgs, reason string) {
		t.Helper()
		refreshes := RefreshHarnessSkills(context.Background(), refreshArgs)
		if len(refreshes) != 1 || refreshes[0].Refused == nil || !strings.Contains(refreshes[0].Refused.Error(), reason) || refreshes[0].Wrote() {
			t.Fatalf("%s: %+v", when, refreshes)
		}
		testRefreshHolds(t, corePath, core)
	}
	refreshArgs := func() *HarnessSkillRefreshArgs {
		return &HarnessSkillRefreshArgs{StateDirectory: args.StateDirectory, Home: args.Home, UrPath: args.UrPath,
			Skills: sidecar.SkillSet(on), Ingest: args.Ingest}
	}
	other := refreshArgs()
	other.UrPath = filepath.Join(filepath.Dir(args.UrPath), "another", "ur")
	refuse("another ur", other, "another ur")
	other = refreshArgs()
	other.Home = t.TempDir()
	refuse("another home", other, "another home")

	lock, err := plan.lockSkillInstall()
	if err != nil {
		t.Fatal(err)
	}
	refreshes := RefreshHarnessSkills(context.Background(), refreshArgs())
	if len(refreshes) != 1 || !errors.Is(refreshes[0].Refused, sidecar.ErrStorageHeld) || refreshes[0].Wrote() {
		t.Fatalf("while ur install writes: %+v", refreshes)
	}
	testRefreshHolds(t, corePath, core)
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}

	recordPath := plan.skillRecord.path
	record, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(recordPath); err != nil {
		t.Fatal(err)
	}
	refuse("no skill record", refreshArgs(), "no record")
	if err := os.WriteFile(recordPath, record, 0o600); err != nil {
		t.Fatal(err)
	}
	if refresh := testRefreshedHarness(t, RefreshHarnessSkills(context.Background(), refreshArgs())); !refresh.Wrote() {
		t.Fatalf("once ur install let go: %+v", refresh)
	}
}
