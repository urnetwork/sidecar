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
	role.active = nil
	if _, err := files.Stat("new/a.txt"); err == nil {
		t.Fatal("expired")
	}
}
