//go:build !ios_extension && !sidecar_http

// Exercise the thread body's actual vault encoding against a sealed-list
// fixture. All test values are generated locally.
package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// Joining, answering and dropping always affect the exact open ask.
// Reopening on the same tick and loading a fresh list keep the binding.
func TestScrubThreadLifecycle(t *testing.T) {
	sealed := &testRedactionListStore{}
	list := newTestRedactionList(t, sealed, 33)
	store, log := newThreadTestStore(list.clock)
	wake := make(chan struct{}, 1)
	list.askChanged = wake
	runId := NewId()
	current := func() bool { return true }
	review := func() {
		t.Helper()
		if err := store.reconcileRedactions(t.Context(), list, log.writer, current); err != nil {
			t.Fatal(err)
		}
	}
	value := func(seed uint64) string {
		return testScrubToken("ghp_", testScrubAlnum, 36, seed)
	}
	observe := func(seed uint64) {
		t.Helper()
		where := &RedactWhere{RunId: &runId, Place: "synthetic-local-place"}
		if _, _, err := list.redactText([]byte("private-context "+value(seed)), false, where, true, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	observe(1)
	select {
	case <-wake:
	default:
		t.Fatal("a durable question did not wake the monitor")
	}
	review()
	versions, err := store.List(t.Context())
	if err != nil || len(versions) != 1 {
		t.Fatal("expected one question")
	}
	first := versions[0].Thread
	if first.What != ThreadWhatRedacted || first.Kind != ThreadKindQuestion || first.Where.Count != 1 ||
		first.Source.RunId == nil || *first.Source.RunId != runId || first.WaitsOn != ThreadWaitsOnPerson {
		t.Fatal("wrong question, count, source or owner")
	}
	if _, err := store.File(t.Context(), &ThreadFileArgs{Thread: first, Agent: true}); !errors.Is(err, ErrThreadInvalid) {
		t.Fatal("an agent can file a redactor question")
	}
	if _, err := store.Close(t.Context(), first.Id, ThreadStateDropped, &ThreadClose{
		By: ThreadCloserPerson, AtMillis: list.clock.Now().UnixMilli(), Evidence: ThreadEvidenceDropped,
	}, RecordSourceApprover); !errors.Is(err, ErrThreadInvalid) {
		t.Fatal("a general thread change can decide a private question")
	}
	impostor := first.Clone()
	impostor.What = ThreadWhatProse
	if _, err := store.Put(t.Context(), &ThreadPutArgs{Thread: impostor}); !errors.Is(err, ErrThreadInvalid) {
		t.Fatal("substituted another question for the redactor")
	}
	observe(2)
	review()
	list = newTestRedactionList(t, sealed, 34)
	review()
	joined, err := store.Get(t.Context(), first.Id)
	if err != nil || joined.Thread.Where.Count != 2 || len(log.bodies) != 2 || joined.Replaces == nil ||
		*joined.Replaces != versions[0].EntryId {
		t.Fatal("failed to join new matches or duplicated a question on restart")
	}
	view, err := list.List()
	if err != nil || len(view.Asks) != 1 || view.Asks[0].ThreadId != nil {
		t.Fatal("unexpected public ask")
	}
	for _, body := range log.bodies {
		for _, entry := range view.Entries {
			for _, private := range []string{value(1), value(2), "private-context", "synthetic-local-place", entry.Id, entry.LastCharacters} {
				if private != "" && bytes.Contains(body, []byte(private)) {
					t.Fatal("private data escaped to a thread")
				}
			}
		}
	}
	if _, err := list.Decide([]*RedactionDecision{{EntryId: view.Entries[0].Id, Answer: RedactionAnswerRedact}}); err != nil {
		t.Fatal(err)
	}
	review()
	partial, err := store.Get(t.Context(), first.Id)
	if err != nil || partial.Thread.Where.Count != 1 || !partial.Thread.State.Counted() {
		t.Fatal("lost the undecided entry")
	}
	if _, err := list.Drop(view.Asks[0].Id); err != nil {
		t.Fatal(err)
	}
	observe(3)
	review()
	dropped, err := store.Get(t.Context(), first.Id)
	if err != nil || dropped.Thread.State != ThreadStateDropped || dropped.Thread.Close.Evidence != ThreadEvidenceDropped {
		t.Fatal("wrong question dropped")
	}
	all, err := store.List(t.Context())
	if err != nil || len(all) != 2 {
		t.Fatal("a new ask reused the closed thread")
	}
	view, err = list.List()
	if err != nil || len(view.Asks) != 2 || !view.Asks[0].Open() {
		t.Fatal("no second question")
	}
	if _, err := list.Decide([]*RedactionDecision{{EntryId: view.Asks[0].EntryIds[0], Answer: RedactionAnswerKeep}}); err != nil {
		t.Fatal(err)
	}
	review()
	all, err = store.List(t.Context())
	if err != nil || len(all) != 2 {
		t.Fatal("missing closed questions")
	}
	for _, version := range all {
		if version.Thread.Id != first.Id && (version.Thread.State != ThreadStateFinished || version.Thread.Close.Evidence != ThreadEvidenceAnswer) {
			t.Fatal("the person's answer did not close the second question")
		}
	}
}

// A list or owner changing under the monitor must never publish a question
// to a different device's review. An interrupted read leaves no write.
func TestScrubThreadUnavailable(t *testing.T) {
	sealed := &testRedactionListStore{fail: ErrSidecarStoreLocked}
	list := newTestRedactionList(t, sealed, 35)
	store, log := newThreadTestStore(list.clock)
	if err := store.reconcileRedactions(t.Context(), list, log.writer, func() bool { return true }); !errors.Is(err, ErrRedactionListUnavailable) {
		t.Fatal("read a locked list")
	}
	sealed.fail = nil
	runId := NewId()
	token := testScrubToken("ghp_", testScrubAlnum, 36, 12)
	if _, _, err := list.redactText([]byte(token), false, &RedactWhere{RunId: &runId}, true, nil, nil); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := store.reconcileRedactions(t.Context(), list, log.writer, func() bool {
		calls++
		return calls == 1
	}); !errors.Is(err, ErrThreadVaultUnavailable) || len(log.bodies) != 0 {
		t.Fatal("wrote after ownership changed")
	}
}
