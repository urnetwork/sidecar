package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// START-3: an ephemeral daemon's git trees are in a directory of its own, which goes with it, and those a killed one left
// go when the next starts. What a lasting daemon of the instance keeps beside them stays.
func TestEphemeralDaemonGitDirectoryGoesWithTheDaemon(t *testing.T) {
	stateDirectory := t.TempDir()
	kept := filepath.Join(stateDirectory, "net", "synthetic")
	if err := os.MkdirAll(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	killed, _, err := openUrEphemeralGitDirectory(stateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(killed, "tree"), []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	directory, remove, err := openUrEphemeralGitDirectory(stateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if directory == killed || filepath.Dir(directory) != stateDirectory {
		t.Fatalf("the second daemon's directory is %s after %s", directory, killed)
	}
	if _, err := os.Stat(killed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a killed daemon's trees stayed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "tree"), []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(stateDirectory)
	if err != nil || len(entries) != 1 || entries[0].Name() != "net" {
		t.Errorf("the state directory holds %v at the daemon's end: %v", entries, err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the instance's lasting state went too: %v", err)
	}
}
