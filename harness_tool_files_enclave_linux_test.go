//go:build linux && (ur_enclave || sidecar_testhooks) && !ios_extension && !sidecar_http && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Exercise the actual openat2 and descriptor-relative replace path,
// without privileged operations, nspawn, networking or a real guest.
func TestHarnessEnclaveFileToolsLinuxRootBound(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("held"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "planted")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	service := &enclaveHarnessService{ctx: t.Context(), check: func(context.Context) error { return nil }}
	role := &enclaveHarnessRole{active: service}
	files := &harnessEnclaveFiles{role: role, service: service, root: f, uid: uint32(os.Getuid()), gid: uint32(os.Getgid()), limit: 1024}
	defer files.Close()
	for _, name := range []string{"planted", "pipe", "../bad", ".git/config", "/etc/passwd"} {
		if file, err := files.openFile(name); err == nil {
			file.Close()
			t.Fatal(name)
		}
		if _, err := files.write(name, []byte("escaped"), nil, false); err == nil {
			t.Fatal(name)
		}
		if err := files.remove(name); err == nil {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"planted", "pipe"} {
		if _, err := os.Lstat(filepath.Join(root, name)); err != nil {
			t.Fatal("removed what is no file of the agent's", err)
		}
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "held" {
		t.Fatal("changed outside root")
	}
	if _, err := files.write("new/a.txt", []byte("one"), nil, true); err != nil {
		t.Fatal(err)
	}
	old := sha256.Sum256([]byte("one"))
	if _, err := files.write("new/a.txt", []byte("two"), old[:], false); err != nil {
		t.Fatal(err)
	}
	if _, err := files.write("new/a.txt", []byte("third"), old[:], false); !errors.Is(err, ErrFileVersionChanged) {
		t.Fatal("stale base", err)
	}
	if _, err := files.write("new/a.txt", []byte("third"), nil, true); !errors.Is(err, ErrFileVersionChanged) {
		t.Fatal("copy collision", err)
	}
	if _, err := files.write("new/b.txt", []byte("one"), nil, true); err != nil {
		t.Fatal(err)
	}
	if err := files.remove("new"); err == nil {
		t.Fatal("removed a folder")
	}
	if err := files.remove("new/a.txt"); err != nil {
		t.Fatal(err)
	}
	if err := files.remove("new/a.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("removed a file twice", err)
	}
	if entries, err := files.ReadDir("new"); err != nil || len(entries) != 1 || entries[0].Name() != "b.txt" {
		t.Fatalf("the folder lists %v, %v", entries, err)
	}
	role.active = nil
	if _, err := files.Stat("new/b.txt"); err == nil {
		t.Fatal("expired")
	}
	if err := files.remove("new/b.txt"); err == nil {
		t.Fatal("removed a file of an expired container")
	}
}

// DUE-28. File tools start where the agent's commands run. They started at the
// container's root, so an edit of a file the plan names was not found there,
// and one in a later item reached the person's own checkout, where no check of
// the item reads.
func TestHarnessEnclaveFileToolsFollowFolder(t *testing.T) {
	root := t.TempDir()
	const later = "/tmp/ur-later-0"
	for _, dir := range []string{"workspace/src", "tmp/ur-later-0/src"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "a.txt"), []byte("first"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "workspace"), filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	service := &enclaveHarnessService{ctx: t.Context(), check: func(context.Context) error { return nil }}
	role := &enclaveHarnessRole{active: service}
	files := &harnessEnclaveFiles{role: role, service: service, root: f, uid: uint32(os.Getuid()), gid: uint32(os.Getgid()), limit: 1024}
	defer files.Close()
	for _, folder := range []string{"/linked", "/tmp/ur-later-gone"} {
		files.follow(folder)
		if _, err := files.Stat("src/a.txt"); err == nil {
			t.Fatalf("read a file of %s", folder)
		}
	}
	first := sha256.Sum256([]byte("first"))
	files.follow(harnessAttemptSource)
	// a later item has files of its own in its copy, and whoever shares the repository's stays there
	held, err := files.again()
	if err != nil {
		t.Fatal(err)
	}
	item := held.(*harnessEnclaveFiles)
	item.follow(later)
	if _, err := item.write("src/a.txt", []byte("later"), first[:], false); err != nil {
		t.Fatal(err)
	}
	if _, err := item.write("new/b.txt", []byte("later"), nil, true); err != nil {
		t.Fatal(err)
	}
	if entries, err := item.ReadDir("."); err != nil || len(entries) != 2 {
		t.Fatalf("the later checkout lists %v, %v", entries, err)
	}
	if _, err := files.write("src/shared.txt", []byte("shared"), nil, true); err != nil {
		t.Fatal(err)
	}
	if err := files.remove("src/shared.txt"); err != nil {
		t.Fatalf("a file of the repository's was not there to remove: %v", err)
	}
	if err := item.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := files.Stat("new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the repository holds a later item's folder: %v", err)
	}
	for name, want := range map[string]string{"workspace/src/a.txt": "first", "tmp/ur-later-0/src/a.txt": "later", "tmp/ur-later-0/new/b.txt": "later"} {
		if held, err := os.ReadFile(filepath.Join(root, name)); err != nil || string(held) != want {
			t.Fatalf("%s holds %q, %v", name, held, err)
		}
	}
}
