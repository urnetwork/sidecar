//go:build !js && !ios_extension && !sidecar_http

// Check the native and memory counters over the same layout the record writer persists.
package sidecar

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Even one entry per page must cover all logs, omit sibling prefixes and count journal-body separately.
func TestCommunitySessionCapJournalCounts(t *testing.T) {
	directory := t.TempDir()
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		t.Fatal(err)
	}
	memory := &memoryStoreBackend{pathContents: map[string][]byte{}}
	for _, prefix := range []string{recordJournalDirectory, recordJournalBodyDirectory, "journal-old"} {
		for log := range 3 {
			for seq := range 5 {
				name := fmt.Sprintf("%s/%032x/%020d", prefix, log, seq)
				content := make([]byte, seq+len(prefix))
				memory.pathContents[name] = content
				filename := filepath.Join(directory, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filename, content, 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, counter := range []sessionJournalCounter{backend.(sessionJournalCounter), memory} {
		for _, prefix := range []string{recordJournalDirectory, recordJournalBodyDirectory, "absent"} {
			got, err := counter.CountJournalBytes(prefix, 1)
			want := int64(3 * (10 + 5*len(prefix)))
			if prefix == "absent" {
				want = 0
			}
			if err != nil || got != want {
				t.Fatalf("%T %s: got %d, %v, want %d", counter, prefix, got, err, want)
			}
		}
	}
	if err := os.MkdirAll(filepath.Join(directory, recordJournalDirectory, "log", "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.(sessionJournalCounter).CountJournalBytes(recordJournalDirectory, 1); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("unexpected hierarchy: %v", err)
	}
}
