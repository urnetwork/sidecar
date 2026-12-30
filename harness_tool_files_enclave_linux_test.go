//go:build linux && (ur_enclave || sidecar_testhooks) && !ios_extension && !sidecar_http && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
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

// FILE-9. Writes to two files run at once, also into a folder that isn't there
// yet, and both land. The one whose folder came second ended with "file
// exists", for a file that nobody had made, and its agent's text was in no file.
func TestHarnessEnclaveFileToolsShareNewFolder(t *testing.T) {
	root := t.TempDir()
	f, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	service := &enclaveHarnessService{ctx: t.Context(), check: func(context.Context) error { return nil }}
	role := &enclaveHarnessRole{active: service}
	files := &harnessEnclaveFiles{role: role, service: service, root: f, uid: uint32(os.Getuid()), gid: uint32(os.Getgid()), limit: 1024}
	defer files.Close()
	workspace := &harnessWorkspace{container: files, capByteCount: 1024, pathLocks: map[string]*sync.Mutex{}}
	workspace.names.enclave = true
	workspace.names.setDevice(NewId())

	// neither makes the folder before both have looked for it
	texts := map[string]string{"out/report.txt": "The heron pump holds pressure.\n", "out/heron-valves.txt": "The heron valve sticks.\n"}
	var looked, written sync.WaitGroup
	looked.Add(len(texts))
	files.folderMissing = func(string) {
		looked.Done()
		looked.Wait()
	}
	for name, text := range texts {
		written.Go(func() {
			if _, err := workspace.WriteFile(name, []byte(text)); err != nil {
				t.Errorf("%s was not written: %v", name, err)
			}
		})
	}
	written.Wait()
	for name, text := range texts {
		if held, err := os.ReadFile(filepath.Join(root, name)); err != nil || string(held) != text {
			t.Errorf("%s holds %q, %v", name, held, err)
		}
	}
	for folder, count := range map[string]int{".": 1, "out": len(texts)} {
		if entries, err := os.ReadDir(filepath.Join(root, folder)); err != nil || len(entries) != count {
			t.Errorf("%s lists %v, %v", folder, entries, err)
		}
	}

	// what took the name meanwhile and is no folder of the container's is refused, as one that stood there before is
	outside := t.TempDir()
	for name, plant := range map[string]func(at string) error{
		"linked": func(at string) error { return os.Symlink(outside, at) },
		"taken":  func(at string) error { return os.WriteFile(at, []byte("held"), 0o600) },
	} {
		files.folderMissing = func(held string) {
			if err := plant(filepath.Join(root, held)); err != nil {
				t.Error(err)
			}
		}
		if _, err := workspace.WriteFile(name+"/a.txt", []byte("escaped")); err == nil {
			t.Errorf("wrote through %s", name)
		}
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("outside the container stand %v, %v", entries, err)
	}
	if held, err := os.ReadFile(filepath.Join(root, "taken")); err != nil || string(held) != "held" {
		t.Errorf("the file in the folder's place holds %q, %v", held, err)
	}
}
