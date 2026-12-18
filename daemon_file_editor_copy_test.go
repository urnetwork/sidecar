//go:build (darwin || linux) && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Crash-copy markers are useless outside their device or while their
// terminal process is still live.
package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A stale marker neither imports nor deletes data under a newer root.
func TestFileEditorCopyRecoveryScope(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "ur-open-")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "notes.md")
	if err := os.WriteFile(file, []byte("mine"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	device, inode := folderDiskId(info)
	sidecar := &Sidecar{}
	vault := &filePersonDrafts{device: newFileIdentity(), vault: newFileIdentity(), settings: DefaultFileEditorSettings()}
	lease := &fileEditorLease{Id: newFileIdentity(), Device: vault.device, Vault: vault.vault, Directory: dir, DeviceNumber: device, Inode: inode, Target: "notes.md", Process: os.Getpid()}
	if err := sidecar.recoverFileLease(t.Context(), lease, vault); !errors.Is(err, ErrFileEditorBusy) {
		t.Fatalf("live editor %v", err)
	}
	lease.Device = newFileIdentity()
	if err := sidecar.recoverFileLease(t.Context(), lease, vault); !errors.Is(err, ErrFileEditorBusy) {
		t.Fatalf("other device %v", err)
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "mine" {
		t.Fatal("live copy was touched")
	}
	for _, target := range []string{"..", ".", "a/b\\c", "a/b:c"} {
		if _, err := fileLeaseName(target); err == nil {
			t.Fatalf("unsafe name %q", target)
		}
	}
}
