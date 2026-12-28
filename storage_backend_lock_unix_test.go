//go:build (darwin || linux) && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// A lock that was given up is free at once, though a program that this process was starting at that moment still has a
// copy of the lock's open file, as every program has until its own image runs. The copy here stands for that program's.
func TestStorageLockIsFreeWhileAStartingProgramHasItsFile(t *testing.T) {
	disk, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := disk.OpenStorageRoot("store")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	held, err := root.Lock(storageLockName)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := unix.Dup(int(held.(*storageOsLock).file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(copied)
	if second, err := root.Lock(storageLockName); !errors.Is(err, ErrStorageHeld) {
		t.Fatalf("a second lock beside the first: %v, %v", second, err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := root.Lock(storageLockName)
	if err != nil {
		t.Fatalf("the lock was given up, and a copy of its file still holds it: %v", err)
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
}
