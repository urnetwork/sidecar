//go:build !ios_extension && !sidecar_http

// The fake store's bounded record journal count, which Community's session caps read (the root's session_cap_journal.go).

package sidecartest

import (
	"bytes"
	"testing"
)

// The count sums the bytes of every file under the directory's logs, in a directory taken from the root as well, and
// leaves out a sibling prefix and files outside it.
func TestFakeStoreCountsJournalBytes(t *testing.T) {
	store := NewFakeStore()
	root := store.Root()
	for name, size := range map[string]int{"journal/a/1": 3, "journal/a/2": 5, "journal/b/1": 7, "journal-body/a/1": 11,
		"other": 13} {
		writer, err := root.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(bytes.Repeat([]byte{1}, size)); err != nil {
			t.Fatal(err)
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	type journalCounter interface {
		CountJournalBytes(directory string, batch int) (int64, error)
	}
	counter, ok := root.(journalCounter)
	if !ok {
		t.Fatal("the fake store counts no journal")
	}
	if total, err := counter.CountJournalBytes("journal", 1); err != nil || total != 15 {
		t.Fatalf("journal: %d, %v", total, err)
	}
	if total, err := counter.CountJournalBytes("journal-body", 64); err != nil || total != 11 {
		t.Fatalf("journal-body: %d, %v", total, err)
	}
	if total, err := counter.CountJournalBytes("absent", 64); err != nil || total != 0 {
		t.Fatalf("an absent journal: %d, %v", total, err)
	}
	if _, err := counter.CountJournalBytes("", 64); err == nil {
		t.Fatal("an empty directory name was counted")
	}
	journal, err := root.Directory("journal", "")
	if err != nil {
		t.Fatal(err)
	}
	if total, err := journal.(journalCounter).CountJournalBytes("a", 1); err != nil || total != 8 {
		t.Fatalf("journal/a from its directory: %d, %v", total, err)
	}
}
