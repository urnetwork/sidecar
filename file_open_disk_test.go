//go:build !js && !ios_extension && !sidecar_http

// File replacement, races, links and a failed save leave originals intact.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Two editors hold the same hash. The later save cannot overwrite the
// first and neither an explicit copy nor a link can replace another file.
func TestFileEditorDiskCompareAndSwap(t *testing.T) {
	folder := t.TempDir()
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx := context.Background()
	target := &fileDiskTarget{root: root, settings: DefaultFileEditorSettings(), writeLock: &sync.Mutex{}, allowed: func(name string, create bool) bool { return name != "denied" }}
	if err := target.save(ctx, "notes.md", nil, []byte("opened")); err != nil {
		t.Fatal(err)
	}
	version := sha256.Sum256([]byte("opened"))
	if err := target.save(ctx, "notes.md", version[:], []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := target.save(ctx, "notes.md", version[:], []byte("second")); !errors.Is(err, ErrFileVersionChanged) {
		t.Fatalf("crossing saves %v", err)
	}
	if err := target.save(ctx, "notes.md", nil, []byte("copy")); !errors.Is(err, ErrFileVersionChanged) {
		t.Fatalf("overwrote existing copy %v", err)
	}
	if err := target.save(ctx, "denied", nil, []byte("no")); err == nil {
		t.Fatal("wrote outside scope")
	}
	if err := os.Symlink("notes.md", filepath.Join(folder, "alias")); err == nil {
		if _, _, err := target.read(ctx, "alias"); err == nil {
			t.Fatal("link opened")
		}
	}
	data, _, err := target.read(ctx, "notes.md")
	if err != nil || string(data) != "first" {
		t.Fatalf("original %q %v", data, err)
	}
}

// A file system without hard links, as a memory stick's often is, still takes a new file, and it replaces none.
func TestFileEditorDiskCreatesWithoutHardLinks(t *testing.T) {
	folder := t.TempDir()
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	links := 0
	target := &fileDiskTarget{root: root, settings: DefaultFileEditorSettings(), writeLock: &sync.Mutex{}, allowed: func(string, bool) bool { return true },
		link: func(staged, target string) error {
			if links++; links == 2 {
				// another program takes the name in the last moment
				if err := root.WriteFile(target, []byte("theirs"), 0o600); err != nil {
					t.Error(err)
				}
			}
			return &os.LinkError{Op: "link", Old: staged, New: target, Err: errors.ErrUnsupported}
		}}
	for _, c := range []struct {
		name  string
		holds string
		err   error
	}{{name: "notes (my copy).md", holds: "mine"}, {name: "taken.md", holds: "theirs", err: ErrFileVersionChanged}} {
		if err := target.save(t.Context(), c.name, nil, []byte("mine")); !errors.Is(err, c.err) {
			t.Errorf("%s: %v", c.name, err)
		}
		if data, err := root.ReadFile(c.name); err != nil || string(data) != c.holds {
			t.Errorf("%s holds %q, %v", c.name, data, err)
		}
	}
	if entries, err := os.ReadDir(folder); err != nil || len(entries) != 2 {
		t.Errorf("the folder holds %v, %v", entries, err)
	}
}
