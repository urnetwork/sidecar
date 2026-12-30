package sidecar

import (
	"os"
	"testing"
)

// A short directory of its own, removed at the test's end.
func shortTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "ur")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return directory
}
