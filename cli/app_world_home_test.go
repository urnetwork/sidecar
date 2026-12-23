//go:build ur_app_world && sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The world takes a new folder, or its own of before, whose old state it clears. A home with anything else in it, a
// person's ur above all, is refused and left as it is.
func TestAppWorldTakesOnlyItsOwnHome(t *testing.T) {
	directory := t.TempDir()
	own := filepath.Join(directory, "own")
	left := filepath.Join(own, "state", "ur", "default", "sidecar.json")
	for range 2 {
		if err := takeTestAppWorldHome(own); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(left); !os.IsNotExist(err) {
			t.Fatalf("what an earlier world left is still there: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(left), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(left, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	person := filepath.Join(directory, "person")
	state := filepath.Join(person, ".local", "state", "ur", "default", "sidecar.json")
	if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte("the person's"), 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(directory, "linked")
	if err := os.Mkdir(linked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(state, filepath.Join(linked, testAppWorldMarkerName)); err != nil {
		t.Fatal(err)
	}
	for _, home := range []string{person, linked, "relative", person + "/../own", ""} {
		if err := takeTestAppWorldHome(home); err == nil {
			t.Errorf("%q was taken", home)
		}
	}
	if kept, err := os.ReadFile(state); err != nil || string(kept) != "the person's" {
		t.Fatalf("the person's state: %q, %v", kept, err)
	}
	if entries, err := os.ReadDir(person); err != nil || len(entries) != 1 {
		t.Fatalf("the person's home was written to: %v, %v", entries, err)
	}
}
