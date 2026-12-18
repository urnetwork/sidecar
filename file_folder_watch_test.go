//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Event batches, offline snapshots, stable identities and folder scope.
package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Overflows and unrelated directories widen one coalesced repair to the
// whole root. A second batch starts independently.
func TestFileFindFolderOverflow(t *testing.T) {
	batch := &fileFolderBatch{pending: make(chan struct{}, 1)}
	batch.changed("a/b/one")
	batch.changed("a/c/two")
	if dir := batch.take(); dir != "a" {
		t.Fatalf("common ancestor %q", dir)
	}
	batch.changed("a/c/three")
	batch.changed("")
	if dir := batch.take(); dir != "." {
		t.Fatalf("overflow covered %q", dir)
	}
	batch.changed("a/c/four")
	if dir := batch.take(); dir != "a/c" {
		t.Fatalf("next event covered %q", dir)
	}
}

// A certified directory cannot be the entire home, a parent of it, an
// internal directory, or a link out of the mounted worktree.
func TestFileFindFolderBoundary(t *testing.T) {
	parent := t.TempDir()
	home := filepath.Join(parent, "home")
	work := filepath.Join(home, "work")
	if err := os.MkdirAll(filepath.Join(work, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, denied := range []string{home, parent, filepath.Join(work, ".git"), "relative"} {
		if _, err := fileFolderPath(denied, home); err == nil {
			t.Fatalf("accepted %q", denied)
		}
	}
	if _, err := fileFolderPath(work, home); err != nil {
		t.Fatal(err)
	}
	if link := filepath.Join(work, "outside"); os.Symlink(home, link) == nil {
		if _, err := fileFolderPath(link, home); err == nil {
			t.Fatal("accepted a link")
		}
	}
}

// A post-restart repair keeps an identity only after verifying the
// current inode and metadata. An old path reused by a new file remains
// distinct and a second enrollment never sees either path.
func TestFileFindFolderRestart(t *testing.T) {
	folder := t.TempDir()
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("old.md", "notes")
	workspace := &harnessWorkspace{root: root}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	before := workspace.names.snapshot().paths["old.md"]
	hint := folderHint(root, before)
	if err := os.Rename(filepath.Join(folder, "old.md"), filepath.Join(folder, "moved.md")); err != nil {
		t.Fatal(err)
	}
	write("old.md", "other file")
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	now := workspace.names.snapshot()
	if now.paths["moved.md"].file.FileId != before.file.FileId || now.paths["old.md"].file.FileId == before.file.FileId {
		t.Fatal("move lost an id or a replacement inherited it")
	}
	if hint != nil {
		after := &harnessWorkspace{root: root}
		if err := after.rescanNames("."); err != nil {
			t.Fatal(err)
		}
		current := after.names.snapshot()
		restoreFolderIds(root, current, []*fileFolderHint{hint})
		if current.paths["moved.md"].file.FileId != before.file.FileId || current.paths["old.md"].file.FileId == before.file.FileId {
			t.Fatal("restart lost an id or a replacement inherited it")
		}
	}
	device := NewId()
	sc := &Sidecar{identity: &SidecarIdentity{SidecarId: device}}
	index := &fileFolder{root: filepath.ToSlash(folder), deviceId: device, names: &workspace.names, ready: true}
	sc.folderSet().folders[index.root] = index
	if err := os.Remove(filepath.Join(folder, "moved.md")); err != nil {
		t.Fatal(err)
	}
	rows, _, err := sc.folderCandidates(context.Background(), FileFindArgs{Path: index.root})
	if err != nil || len(rows) != 2 || rows[0].scope.where != 3 {
		t.Fatalf("held snapshot looked at the tree: %d %v", len(rows), err)
	}
	sc.identity.SidecarId = NewId()
	rows, _, err = sc.folderCandidates(context.Background(), FileFindArgs{Everywhere: true})
	if err != nil || len(rows) != 0 {
		t.Fatalf("other enrollment: %d %v", len(rows), err)
	}
}
