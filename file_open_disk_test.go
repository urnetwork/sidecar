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
