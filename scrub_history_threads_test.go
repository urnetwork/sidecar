//go:build !ios_extension && !sidecar_http

// Earlier words are shown with markers. A protected operational address
// must never participate in matching or be replaced by a caller's path.
package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Verify the same restriction over pending changes and an older held row.
func TestScrubThreadHistory(t *testing.T) {
	list := newTestRedactionList(t, nil, 63)
	store, log := newThreadTestStore(list.clock)
	allowed := true
	store.history = func() (*RedactionList, error) {
		if !allowed {
			return nil, ErrThreadVaultUnavailable
		}
		return list, nil
	}
	run := NewId()
	source := ThreadSource{Kind: ThreadSourceRun, RunId: &run, SidecarId: &log.writer}
	ask := &Thread{Kind: ThreadKindQuestion, What: ThreadWhatAsk, Source: source, Title: "review orchard", Why: "orchard review", Next: "save orchard", DefaultChoice: "hold orchard", Where: ThreadWhere{Message: "review orchard"}}
	first, err := store.File(t.Context(), &ThreadFileArgs{Thread: ask, Agent: true})
	if err != nil {
		t.Fatal(err)
	}
	id := first.Version.Thread.Id
	work := &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Source: source, Title: "private work", Where: ThreadWhere{Repository: "/local/fixture", Branch: "orchard"}}
	second, err := store.File(t.Context(), &ThreadFileArgs{Thread: work})
	if err != nil {
		t.Fatal(err)
	}
	hidden := second.Version.Thread.Id
	// Keep the latest version only in the pending overlay.
	delete(log.versions, second.Version.EntryId)
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	held, err := store.List(t.Context())
	if err != nil || len(held) != 1 || held[0].Thread.Id != id {
		t.Fatalf("thread list %d, %v", len(held), err)
	}
	for _, word := range []string{held[0].Thread.Title, held[0].Thread.Why, held[0].Thread.Next, held[0].Thread.DefaultChoice, held[0].Thread.Where.Message} {
		if strings.Contains(word, "orchard") || !strings.Contains(word, "[REDACTED:") {
			t.Fatal("unmasked older words")
		}
	}
	if _, err := store.Get(t.Context(), hidden); !errors.Is(err, ErrThreadNotFound) {
		t.Fatalf("disclosed protected id: %v", err)
	}
	if _, err := store.Change(t.Context(), hidden, RecordSourceApprover, func(*Thread) error {
		t.Fatal("action reached a withheld version")
		return nil
	}); !errors.Is(err, ErrThreadNotFound) {
		t.Fatal(err)
	}
	if _, err := store.File(t.Context(), &ThreadFileArgs{Thread: work}); !errors.Is(err, ErrThreadInvalid) {
		t.Fatal("filed an unsafe address")
	}
	impostor := first.Version.Thread.Clone()
	impostor.Id = hidden
	if _, err := store.File(t.Context(), &ThreadFileArgs{Thread: impostor}); !errors.Is(err, ErrThreadInvalid) {
		t.Fatal("substituted a hidden id")
	}
	if _, err := store.Put(t.Context(), &ThreadPutArgs{Thread: impostor}); !errors.Is(err, ErrThreadInvalid) {
		t.Fatal("put under a hidden id")
	}
	again, err := store.File(t.Context(), &ThreadFileArgs{Thread: ask, Agent: true})
	if err != nil || again.Opened || again.Version.Thread.Id != id {
		t.Fatal("repeated question did not match its projection")
	}
	if !bytes.Contains(log.bodies[0], []byte("orchard")) || store.written[second.Version.EntryId].Thread.Where.Branch != "orchard" {
		t.Fatal("modified an original body or pending version")
	}
	allowed = false
	if rows, err := store.List(t.Context()); rows != nil || !errors.Is(err, ErrThreadVaultUnavailable) {
		t.Fatal("held rows survived a lost grant")
	}
}

// A stash filed before its person hid a word of its message is listed with the word marked, and filed again as the same
// thread: its commit names it, so no address is put in place of another.
func TestScrubThreadHistoryShowsAStash(t *testing.T) {
	list := newTestRedactionList(t, nil, 65)
	store, log := newThreadTestStore(list.clock)
	store.history = func() (*RedactionList, error) { return list, nil }
	stash := &Thread{Kind: ThreadKindWork, What: ThreadWhatStash, Source: ThreadSource{Kind: ThreadSourceFolder, Folder: "/local/fixture", SidecarId: &log.writer},
		Title: "stash: On main: orchard", Where: ThreadWhere{Repository: "/local/fixture", Oid: &EvsGitOid{1}, Message: "On main: orchard"}}
	first, err := store.File(t.Context(), &ThreadFileArgs{Thread: stash})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	held, err := store.List(t.Context())
	if err != nil || len(held) != 1 {
		t.Fatalf("%d threads are listed, %v", len(held), err)
	}
	for _, words := range []string{held[0].Thread.Title, held[0].Thread.Where.Message} {
		if strings.Contains(words, "orchard") || !strings.Contains(words, "On main: [REDACTED:") {
			t.Errorf("the stash reads %q", words)
		}
	}
	again, err := store.File(t.Context(), &ThreadFileArgs{Thread: stash})
	if err != nil || again.Opened || again.Version.Thread.Id != first.Version.Thread.Id {
		t.Errorf("filed again: %+v, %v", again, err)
	}
}

// Projecting a filing must not swallow a mandatory first sighting. The
// ordinary redactor records it once before the thread enters the log.
func TestScrubThreadFirstSighting(t *testing.T) {
	list := newTestRedactionList(t, nil, 64)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	run := NewId()
	gaps := 0
	writer := &recordWriter{gap: func(id Id, code string) {
		if id == run && code == RecordCoverageGapRedaction {
			gaps++
		}
	}}
	log := &threadRecordLog{record: &SidecarRecord{writer: writer}, redactor: redactor}
	store := newThreadStoreOn(log, nil, list.clock)
	store.history = func() (*RedactionList, error) { return list, nil }
	secret := testScrubToken("urn_", testScrubUpper, 52, 67)
	item := &Thread{Kind: ThreadKindQuestion, What: ThreadWhatAsk, Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run}, Title: "Review " + secret}
	if err := store.prepareThread(item); err != nil {
		t.Fatal(err)
	}
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 || view.Entries[0].Class != ScrubClassAlways ||
		!strings.Contains(item.Title, "[REDACTED:") || strings.Contains(item.Title, secret) || gaps != 1 {
		t.Fatal("missed a first sighting or failed to redact")
	}
	if err := store.prepareThread(item); err != nil || gaps != 1 {
		t.Fatal("counted a marker as a new secret")
	}
}
