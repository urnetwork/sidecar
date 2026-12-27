//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// How far a folder's scan says it is, and the names its files had.
package sidecar

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The first scan says how far it is of what the folder holds, as its person writes the folder. A later scan that
// repairs nothing leaves the find alone.
func TestFileFolderSaysHowFarItsScanIs(t *testing.T) {
	folder := &fileFolder{root: "/home/dana/notes", label: "~/notes", warning: "Indexing folder", indexing: true, passed: -1}
	says := func(want string) {
		t.Helper()
		if _, got := folder.coverage(); got != want {
			t.Errorf("the folder says %q, want %q", got, want)
		}
	}
	says("Indexing folder")
	folder.expect(0, 0)
	says("Indexing ~/notes: 0%")
	folder.expect(2500, 2000)
	folder.advance(1000)
	says("Indexing ~/notes: 40% (2,000 files)")
	// files can appear while the scan runs
	folder.advance(4000)
	says("Indexing ~/notes: 99% (2,000 files)")
	folder.status(true, "")
	says("")
	folder.indexing = true
	folder.advance(10)
	says("")
}

// The count that a first scan is told by leaves out what the scan does, and a later one takes what is held.
func TestFileFolderTotals(t *testing.T) {
	folder := t.TempDir()
	for _, name := range []string{"a.md", "2026/b.md", "2026/c.md", ".git/config"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), []byte("note"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	workspace := &harnessWorkspace{root: root}
	if total, files := folderTotals(t.Context(), root, workspace.names.snapshot(), nil); total != 4 || files != 3 {
		t.Errorf("the first count is %d names and %d files", total, files)
	}
	passed := 0
	if err := workspace.rescanNamesWith(".", func(count int) { passed = count }); err != nil {
		t.Fatal(err)
	}
	if passed != 4 {
		t.Errorf("the scan says it passed %d names of 4", passed)
	}
	if total, files := folderTotals(t.Context(), root, workspace.names.snapshot(), nil); total != 4 || files != 3 {
		t.Errorf("a later count is %d names and %d files", total, files)
	}
}

// Only events the system dropped make a gap, once.
func TestFileFolderBatchKnowsAGap(t *testing.T) {
	batch := &fileFolderBatch{pending: make(chan struct{}, 1)}
	batch.changed("a/one.md")
	if batch.missed() {
		t.Error("an event counts as a gap")
	}
	batch.changed("")
	if !batch.missed() || batch.missed() {
		t.Error("dropped events are not one gap")
	}
}

// A file moved on disk keeps its id and is known by the name it had, also when it moved while nothing watched.
func TestFileFolderKeepsFormerNames(t *testing.T) {
	folder := t.TempDir()
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	move := func(from, to string) {
		t.Helper()
		if err := os.Rename(filepath.Join(folder, from), filepath.Join(folder, to)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(folder, "q3-budget.md"), []byte("notes"), 0600); err != nil {
		t.Fatal(err)
	}
	workspace := &harnessWorkspace{root: root}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	first := workspace.names.snapshot().paths["q3-budget.md"]
	move("q3-budget.md", "q3-budget-final.md")
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	moved := workspace.names.snapshot().paths["q3-budget-final.md"]
	if moved == nil || moved.file.FileId != first.file.FileId || !slices.Equal(moved.file.Former, []string{"q3-budget.md"}) {
		t.Fatalf("the moved file is %+v", moved)
	}
	hint := folderHint(root, moved)
	if hint == nil {
		t.Skip("this file system gives no id that outlives a process")
	}
	move("q3-budget-final.md", "q3.md")
	after := &harnessWorkspace{root: root}
	if err := after.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	current := after.names.snapshot()
	restoreFolderIds(root, current, []*fileFolderHint{hint})
	if row := current.paths["q3.md"]; row.file.FileId != first.file.FileId || !slices.Equal(row.file.Former, []string{"q3-budget-final.md", "q3-budget.md"}) {
		t.Errorf("after a restart the file is %+v", row.file)
	}
}
