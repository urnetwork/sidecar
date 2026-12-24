//go:build !js && !ios && !android && !windows && !ios_extension

package sidecar

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// A command without XDG_RUNTIME_DIR looks for the daemon where the login's unit put it, and never in a directory that is
// open to others, another user's, or no directory.
func TestDaemonLoginRuntimeDirectory(t *testing.T) {
	base, uid := t.TempDir(), os.Getuid()
	directory := filepath.Join(base, strconv.Itoa(uid))
	if found := daemonLoginRuntimeDirectory(base, uid); found != "" {
		t.Errorf("without a login: %q", found)
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if found := daemonLoginRuntimeDirectory(base, uid); found != directory {
		t.Errorf("the login's directory: %q", found)
	}
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if found := daemonLoginRuntimeDirectory(base, uid); found != "" {
		t.Errorf("one that others can open: %q", found)
	}
	other := filepath.Join(base, strconv.Itoa(uid+1))
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if found := daemonLoginRuntimeDirectory(base, uid+1); found != "" {
		t.Errorf("one under another user's name that isn't theirs: %q", found)
	}
	if err := os.Symlink(directory, filepath.Join(base, "0")); err == nil && uid != 0 {
		if found := daemonLoginRuntimeDirectory(base, 0); found != "" {
			t.Errorf("a link: %q", found)
		}
	}
	t.Setenv("XDG_RUNTIME_DIR", "/synthetic/own")
	if value := daemonSocketEnvironment("XDG_RUNTIME_DIR"); value != "/synthetic/own" {
		t.Errorf("a directory that is set: %q", value)
	}
}
