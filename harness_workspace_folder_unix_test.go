//go:build (darwin || linux) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A workspace folder that was let go is free at once, though a program that this process was starting at that moment
// still has a copy of the lock file, as every program has until its own image runs. The copy here stands for that
// program's.
func TestAFolderIsFreeWhileAStartingProgramHasItsLockFile(t *testing.T) {
	directory := t.TempDir()
	path, held, err := makeHarnessFolder(directory, harnessWorkspaceOwner{})
	if err != nil {
		t.Fatal(err)
	}
	copied, err := unix.Dup(int(held.file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(copied)
	parent, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if _, err := lockHarnessFolder(parent, filepath.Base(path)); !errors.Is(err, errHarnessFolderHeld) {
		t.Fatalf("a second lock beside the first: %v", err)
	}
	if err := held.release(); err != nil {
		t.Fatal(err)
	}
	again, err := lockHarnessFolder(parent, filepath.Base(path))
	if err != nil {
		t.Fatalf("the folder was let go, and a copy of its lock file still holds it: %v", err)
	}
	if err := again.release(); err != nil {
		t.Fatal(err)
	}
}
