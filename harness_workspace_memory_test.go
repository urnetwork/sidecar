//go:build !ios_extension && !sidecar_http

// Exercise the browser workspace on native and page targets.
package sidecar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"slices"
	"testing"
)

// The browser's workspace holds its 64 MiB cap (§7.5), counting each file's bytes and each entry's path, checked before
// a write lands: a write that fits lands, one byte more is refused and leaves the workspace as it was, and a rewrite
// counts what its path held as freed.
func TestPageWorkspaceCapsAt64MiB(t *testing.T) {
	settings := DefaultHarnessSettings()
	if settings.WorkspaceBrowserByteCount != 64*1024*1024 {
		t.Fatalf("the browser's cap is %d bytes, not 64 MiB", settings.WorkspaceBrowserByteCount)
	}
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: settings.WorkspaceBrowserByteCount})
	first := "notes/a.bin"
	// notes/ and notes/a.bin's paths count beside its bytes
	firstByteCount := settings.WorkspaceBrowserByteCount/2 - int64(len("notes")) - int64(len(first))
	if _, err := workspace.WriteFile(first, make([]byte, firstByteCount)); err != nil {
		t.Fatal(err)
	}
	second := "b.bin"
	remaining := settings.WorkspaceBrowserByteCount - settings.WorkspaceBrowserByteCount/2 - int64(len(second))
	if _, err := workspace.WriteFile(second, make([]byte, remaining+1)); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Fatalf("one byte past the cap: %v", err)
	}
	if _, _, err := workspace.Stat(second); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused write left %s: %v", second, err)
	}
	if _, err := workspace.WriteFile(second, make([]byte, remaining)); err != nil {
		t.Fatalf("a write to the cap: %v", err)
	}
	usage, err := workspace.Usage()
	if err != nil || usage != settings.WorkspaceBrowserByteCount {
		t.Fatalf("usage %d, %v", usage, err)
	}
	if _, err := workspace.WriteFile("c", nil); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Fatalf("an empty file's path past the cap: %v", err)
	}
	// a rewrite frees what its path held: half the first file's bytes, then the same again, then one byte more
	if _, err := workspace.WriteFile(first, make([]byte, firstByteCount/2)); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile(first, make([]byte, firstByteCount)); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile(first, make([]byte, firstByteCount+1)); !errors.Is(err, ErrHarnessWorkspaceFull) {
		t.Fatalf("a rewrite one byte past the cap: %v", err)
	}
	data, _, err := workspace.ReadFile(first, settings.WorkspaceBrowserByteCount)
	if err != nil || int64(len(data)) != firstByteCount {
		t.Fatalf("the refused rewrite changed the file: %d bytes, %v", len(data), err)
	}
}

// The browser's workspace refuses what the desktop's refuses, by the same rules (harness_workspace_path.go): `..`,
// absolute and Windows paths, a colon and every .git spelling, for reads, writes, listings and stats alike.
func TestPageWorkspaceRefusesAsOtherLegs(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: 1024 * 1024})
	for _, name := range []string{"..", "../outside.txt", "a/../../outside.txt", "/etc/passwd", `C:\x`, `\\server\share`, "~/x",
		"a:b", ".git/config", ".GIT/hooks/pre-commit", "repo/.git/config", "git~1/config", ".git./x", ".g\u200cit/config",
		"\uff0e\uff47\uff49\uff54/config", "x\x00y"} {
		if _, err := workspace.WriteFile(name, []byte("x")); !errors.Is(err, ErrHarnessWorkspacePath) {
			t.Errorf("write %q: %v", name, err)
		}
		if _, _, err := workspace.ReadFile(name, 1024); !errors.Is(err, ErrHarnessWorkspacePath) {
			t.Errorf("read %q: %v", name, err)
		}
		if _, _, err := workspace.Stat(name); !errors.Is(err, ErrHarnessWorkspacePath) {
			t.Errorf("stat %q: %v", name, err)
		}
		if _, _, err := workspace.ReadDir(name); !errors.Is(err, ErrHarnessWorkspacePath) {
			t.Errorf("list %q: %v", name, err)
		}
	}
	held, err := workspace.WriteFile("./notes//today.md", []byte("x"))
	if err != nil || held != "notes/today.md" {
		t.Fatalf("a folded path: %q, %v", held, err)
	}
	if _, err := workspace.WriteFile(".", []byte("x")); !errors.Is(err, ErrHarnessWorkspacePath) {
		t.Fatalf("the root as a file: %v", err)
	}
	if _, err := workspace.WriteFile("notes", []byte("x")); err == nil {
		t.Fatal("a directory written as a file")
	}
	if _, err := workspace.WriteFile("notes/today.md/inner", []byte("x")); err == nil {
		t.Fatal("a file used as a directory")
	}
}

// Files and directories read back as written: a file's bytes through Open as an fs.File, an opened file keeping the
// version it opened, listings sorted with directories marked, and the workspace walked as an fs.FS, as grep and find
// walk it.
func TestPageWorkspaceReadsWritesAndWalks(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: 1024 * 1024})
	for name, content := range map[string]string{"b.txt": "bee", "a/one.txt": "one", "a/deep/two.txt": "two"} {
		if _, err := workspace.WriteFile(name, []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	file, held, err := workspace.Open("a/one.txt")
	if err != nil || held != "a/one.txt" {
		t.Fatalf("open: %q, %v", held, err)
	}
	if _, err := workspace.WriteFile("a/one.txt", []byte("changed")); err != nil {
		t.Fatal(err)
	}
	opened, err := io.ReadAll(file)
	if err != nil || string(opened) != "one" {
		t.Fatalf("an opened file read %q, %v", opened, err)
	}
	file.Close()
	info, _, err := workspace.Stat("a")
	if err != nil || !info.IsDir() || info.Name() != "a" {
		t.Fatalf("a directory's stat: %v, %v", info, err)
	}
	directory, _, err := workspace.Open("a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.Read(make([]byte, 1)); err == nil {
		t.Fatal("a directory read as a file")
	}
	entries, _, err := workspace.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, []string{"a", "b.txt"}) || !entries[0].IsDir() || entries[1].IsDir() {
		t.Fatalf("the root lists %v", names)
	}
	walked := []string{}
	if err := fs.WalkDir(workspace.walkFS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		walked = append(walked, name)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{".", "a", "a/deep", "a/deep/two.txt", "a/one.txt", "b.txt"}; !slices.Equal(walked, want) {
		t.Fatalf("walked %v, want %v", walked, want)
	}
	read, err := fs.ReadFile(workspace.walkFS(), "a/deep/two.txt")
	if err != nil || !bytes.Equal(read, []byte("two")) {
		t.Fatalf("read through the walk: %q, %v", read, err)
	}
	if _, _, err := workspace.ReadFile("b.txt", 2); err == nil {
		t.Fatal("a file past the read limit")
	}
	if _, _, err := workspace.ReadFile("missing", 1024); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
}

// DUE-9. The undo of a file a later child created takes it out of the browser's workspace and out of what a search
// finds, as on every other leg, and gives its bytes back. The file beside it stays.
func TestPageWorkspaceUndoesCreatedFile(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: 1024})
	if _, err := workspace.WriteFile("notes/kept.txt", []byte("kept")); err != nil {
		t.Fatal(err)
	}
	before, err := workspace.Usage()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile("notes/.gitignore", []byte("*.txt")); err != nil {
		t.Fatal(err)
	}
	if err := workspace.undoCreatedFile("notes/.gitignore"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := workspace.Stat("notes/.gitignore"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the undone file: %v", err)
	}
	if after, err := workspace.Usage(); err != nil || after != before {
		t.Fatalf("usage %d after the undo, %d before the file, %v", after, before, err)
	}
	found := workspace.names.snapshot()
	if found.paths["notes/.gitignore"] != nil || found.ignores["notes/.gitignore"] != nil || found.paths["notes/kept.txt"] == nil {
		t.Fatalf("a search finds %v and ignores by %v", found.paths, found.ignores)
	}
}

// A removed workspace holds nothing and refuses every use, as the desktop's does once its run ends.
func TestPageWorkspaceRemovedAtRunEnd(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: 1024 * 1024})
	if _, err := workspace.WriteFile("kept.txt", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := workspace.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile("after.txt", []byte("x")); !errors.Is(err, ErrHarnessWorkspaceRemoved) {
		t.Fatalf("a write after removal: %v", err)
	}
	if _, _, err := workspace.ReadFile("kept.txt", 1024); !errors.Is(err, ErrHarnessWorkspaceRemoved) {
		t.Fatalf("a read after removal: %v", err)
	}
	if usage, err := workspace.Usage(); !errors.Is(err, ErrHarnessWorkspaceRemoved) || usage != 0 {
		t.Fatalf("usage after removal: %d, %v", usage, err)
	}
}
