//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// What a file says reads, and is written, beside a lock on it: whoever asks who works in a session's folder reads that in
// the lock file that the session holds. Windows refuses both for the bytes that are locked.
func TestGitLockedFileReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	if err := os.WriteFile(path, []byte("whose it is"), 0o600); err != nil {
		t.Fatal(err)
	}
	open := func() *os.File {
		file, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { file.Close() })
		return file
	}
	holder, other := open(), open()
	locked, err := gitLockFile(holder, true)
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip("this system has no such lock")
	}
	if err != nil || !locked {
		t.Fatalf("the lock: %t, %v", locked, err)
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "whose it is" {
		t.Errorf("a locked file reads %q, %v", content, err)
	}
	if _, err := other.WriteAt([]byte("whose it was"), 0); err != nil {
		t.Errorf("a locked file isn't written: %v", err)
	}
	for _, exclusive := range []bool{false, true} {
		if locked, err := gitLockFile(other, exclusive); err != nil || locked {
			t.Errorf("a second lock, exclusive %t: %t, %v", exclusive, locked, err)
		}
	}
	gitUnlockFile(holder)
	if locked, err := gitLockFile(other, true); err != nil || !locked {
		t.Errorf("the lock once it was given up: %t, %v", locked, err)
	}
}
