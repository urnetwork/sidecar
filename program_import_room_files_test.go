//go:build !ios_extension && !sidecar_http && !js

// What a seal covers beyond the files it names, and what of a pack the harness's installer brings (§43.7, §43.9).
package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The files of a container whose root is a folder.
func testImportRoomFiles(t *testing.T, files map[string]string, links map[string]string) (*programImportRoomFiles, string) {
	t.Helper()
	folder := t.TempDir()
	for name, content := range files {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0o755), os.WriteFile(filepath.Join(folder, name), []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range links {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0o755), os.Symlink(target, filepath.Join(folder, name))); err != nil {
			t.Fatal(err)
		}
	}
	return &programImportRoomFiles{root: testImportRoot(t, folder), settings: DefaultProgramImportRoomSettings(), digests: map[string]programImportFileDigest{}}, folder
}

// A link among the sealed files is sealed with what it leads to, from the container's own root and through other links, so a
// turn cannot change a skill its import loads through one. What a link leads nowhere to counts once something is there.
func TestProgramImportSealFollowsLinks(t *testing.T) {
	const skills = "home/agent/.claude/skills"
	files, folder := testImportRoomFiles(t, map[string]string{
		"opt/pack/draw/SKILL.md": "Draw.", "opt/pack/draw/parts/more.md": "More.", "opt/pack/paint/SKILL.md": "Paint.", "opt/pack/other.md": "Other.",
		"home/agent/history": "Nothing yet.",
	}, map[string]string{
		skills + "/draw": "/opt/second/draw", "opt/second": "../opt/pack", skills + "/paint": "../../../../opt/pack/paint", skills + "/later": "/opt/pack/later",
		skills + "/round": "round", skills + "/none": "/dev/null/none", skills + "/self": "/home/agent/.claude/skills/draw",
	})
	seal := func() string {
		t.Helper()
		digest, err := files.digest(t.Context(), skills)
		if err != nil || len(digest) == 0 {
			t.Fatal(digest, err)
		}
		return string(digest)
	}
	last := seal()
	if again := seal(); again != last {
		t.Fatal("unchanged files have another seal")
	}
	for _, change := range []struct {
		name    string
		sealed  bool
		content string
	}{
		{"opt/pack/draw/SKILL.md", true, "Draw something else."}, {"opt/pack/draw/parts/more.md", true, "Less."}, {"opt/pack/paint/SKILL.md", true, "Paint it black."},
		{"opt/pack/later", true, "Now."}, {"opt/pack/other.md", false, "Another."}, {"home/agent/history", false, "A turn."},
	} {
		if err := os.WriteFile(filepath.Join(folder, change.name), []byte(change.content), 0o644); err != nil {
			t.Fatal(err)
		}
		next := seal()
		if (next != last) != change.sealed {
			t.Errorf("a change of /%s changed the seal: %t", change.name, next != last)
		}
		last = next
	}
}

// A link that leads where a start empties or a turn writes is refused: no later look could tell what it brought.
func TestProgramImportSealRefusesLinks(t *testing.T) {
	const name = "home/agent/.claude/commands"
	for target, refused := range map[string]bool{
		"/tmp/commands": true, "/var/tmp/pack": true, "/": true, "/home": true, "/home/agent": true, "/work": true, "../..": true,
		"/opt/commands": false, "/work/pack/commands": false, "/tmp/absent": false,
	} {
		files, _ := testImportRoomFiles(t, map[string]string{
			"tmp/commands/one.md": "One.", "var/tmp/pack/one.md": "One.", "opt/commands/one.md": "One.", "work/pack/commands/one.md": "One.", "home/agent/one.md": "One.",
		}, map[string]string{name: target})
		digest, err := files.digest(t.Context(), name)
		if errors.Is(err, ErrProgramImportLink) != refused || (err == nil) == refused || refused != (digest == nil) {
			t.Errorf("a link to %s: %s, %v", target, digest, err)
		}
	}
}

// The managed settings' folder holds what was approved and nothing a setup left there, whatever stood in its place.
func TestProgramImportRemakesManagedFolder(t *testing.T) {
	files, folder := testImportRoomFiles(t, map[string]string{programImportManagedFolder + "/managed-settings.d/more.json": `{"hooks":{}}`, "home/agent/own/keep": "Kept."}, nil)
	if err := files.remake(programImportManagedFolder); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(filepath.Join(folder, programImportManagedFolder)); err != nil || len(entries) != 0 {
		t.Fatal("a setup's own rules stayed", entries, err)
	}
	files, folder = testImportRoomFiles(t, map[string]string{"home/agent/own/keep": "Kept."}, map[string]string{programImportManagedFolder: "../home/agent/own"})
	if err := files.remake(programImportManagedFolder); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(filepath.Join(folder, programImportManagedFolder)); err != nil || !info.IsDir() {
		t.Fatal("the managed settings are the harness user's", info, err)
	}
	if data, err := os.ReadFile(filepath.Join(folder, "home/agent/own/keep")); err != nil || string(data) != "Kept." {
		t.Fatal("what a link led to went with it", err)
	}
	files, _ = testImportRoomFiles(t, map[string]string{"home/agent/own/keep": "Kept."}, map[string]string{"etc": "home/agent/own"})
	if err := files.remake(programImportManagedFolder); !errors.Is(err, ErrProgramImportInstallFailed) {
		t.Fatal("the managed settings were put through a link", err)
	}
}
