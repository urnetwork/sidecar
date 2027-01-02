//go:build !windows && !ios_extension && !sidecar_http

package sidecar

// What tests ask of this system's disk that Windows does its own way (os_disk_windows_test.go): here, file modes.

import (
	"os"
	"testing"
)

// Keeps the directory at path from being read until allow. Root reads it all the same.
func denyTestDirectory(t *testing.T, path string) (allow func()) {
	t.Helper()
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	allow = func() {
		if err := os.Chmod(path, 0o700); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { os.Chmod(path, 0o700) })
	return allow
}

// The file's content, read while it may be removed.
func ReadRemovableTestFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// A directory for what its file's own mode keeps private.
func privateTestDirectory(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// Checks that the file at path is its user's alone.
func checkTestPrivateFile(t *testing.T, path string) {
	t.Helper()
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%s: %v, %v", path, info, err)
	}
}
