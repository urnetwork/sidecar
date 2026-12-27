//go:build !ios_extension && !sidecar_http

// A test-only bridge to the scheduler's journal reader. It checks entry states
// in one verified vault without exposing the reader to production callers.
package sidecar

import (
	"errors"
	"testing"
)

// Exercise two independent local runs in the same vault. Reading one exact observed
// journal must leave the other deferred, even if both identify the same program.
func CheckScheduledJournalForTest(t *testing.T, record *SidecarRecord, journal *SessionJournal, store *ProgramStore) {
	t.Helper()
	ctx := t.Context()
	program, schedule, agent := NewId(), NewId(), NewId()
	write := func(run Id) Id {
		t.Helper()
		node := &SessionNode{Key: "root", Type: SessionNodeMessage, Item: []byte("{}"), ProgramId: &program, scheduleId: &schedule}
		batch, err := journal.Journal(ctx, &SessionRun{RunId: run, AgentId: &agent}, node)
		if err != nil || len(batch) != 1 || batch[0] == nil || batch[0].Entry == nil {
			t.Fatal("journal", err)
		}
		if err := record.Land(ctx, []*RecordEntryRef{batch[0].Entry}); err != nil {
			t.Fatal("land", err)
		}
		return batch[0].Entry.EntryId
	}
	run, other := NewId(), NewId()
	primary, unrelated := write(run), write(other)
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		t.Fatal("read", err)
	}
	require := func(entry Id, want RecordEntryState) {
		t.Helper()
		got, ok := record.Reader().Entry(view.vaultId, entry)
		if !ok || got.State != want || got.BodyInvalid {
			t.Fatal("unexpected entry state", want)
		}
	}
	require(primary, RecordEntryDeferred)
	require(unrelated, RecordEntryDeferred)
	if err := view.scheduledRoot(ctx, run, agent, program, schedule); !errors.Is(err, ErrProgramStandingHistoryUnproved) || errors.Is(err, errProgramScheduleMoved) {
		t.Fatal("unread root was sufficient", err)
	}
	view, err = view.openScheduledRuns(ctx, map[Id]Id{run: NewId()})
	if err != nil {
		t.Fatal("wrong agent read", err)
	}
	require(primary, RecordEntryDeferred)
	require(unrelated, RecordEntryDeferred)
	view, err = view.openScheduledRuns(ctx, map[Id]Id{run: agent})
	if err != nil {
		t.Fatal("selected read", err)
	}
	require(primary, RecordEntryLive)
	require(unrelated, RecordEntryDeferred)
	if err := view.scheduledRoot(ctx, run, agent, program, schedule); err != nil {
		t.Fatal("signed root", err)
	}
	if err := view.scheduledRoot(ctx, run, agent, program, NewId()); !errors.Is(err, ErrProgramStandingHistoryUnproved) || errors.Is(err, errProgramScheduleMoved) {
		t.Fatal("accepted a different schedule", err)
	}
	// A third run's entry says nothing about this root: the view is out of date, and the next one proves it.
	write(NewId())
	if err := record.Reader().Sync(ctx, view.vaultId); err != nil {
		t.Fatal("sync", err)
	}
	if err := view.scheduledRoot(ctx, run, agent, program, schedule); !errors.Is(err, errProgramScheduleMoved) {
		t.Fatal("another run's entry was not told apart from an unproved root", err)
	}
	view, err = readProgramScheduleView(ctx, record, store)
	if err != nil {
		t.Fatal("read again", err)
	}
	if err := view.scheduledRoot(ctx, run, agent, program, schedule); err != nil {
		t.Fatal("signed root beside another run", err)
	}
}

// A store that is read-only until the network pays takes no root. refuse has it take no push, and take them again.
// This writer's journal then proves a run's root: of its own run, agent, program and schedule, and as the only one.
func CheckScheduledUnpushedRootForTest(t *testing.T, record *SidecarRecord, journal *SessionJournal, store *ProgramStore, refuse func(bool)) {
	t.Helper()
	ctx := t.Context()
	program, schedule, agent, run := NewId(), NewId(), NewId(), NewId()
	write := func(run Id, node *SessionNode) *RecordEntryRef {
		t.Helper()
		node.Type, node.Item = SessionNodeMessage, []byte("{}")
		batch, err := journal.Journal(ctx, &SessionRun{RunId: run, AgentId: &agent}, node)
		if err != nil || len(batch) != 1 || batch[0] == nil || batch[0].Entry == nil {
			t.Fatal("journal", err)
		}
		return batch[0].Entry
	}
	// The vault as a review reads it: once whole, and again with the run's own bodies.
	read := func() *programScheduleView {
		t.Helper()
		view, err := readProgramScheduleView(ctx, record, store)
		if err != nil {
			t.Fatal("read", err)
		}
		if view, err = view.openScheduledRuns(ctx, map[Id]Id{run: agent}); err != nil {
			t.Fatal("selected read", err)
		}
		return view
	}
	unproved := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrProgramStandingHistoryUnproved) || errors.Is(err, errProgramScheduleMoved) {
			t.Fatal(what, err)
		}
	}
	if err := record.Land(ctx, []*RecordEntryRef{write(NewId(), &SessionNode{Key: "root", ProgramId: &program, scheduleId: &schedule})}); err != nil {
		t.Fatal("land", err)
	}
	refuse(true)
	unproved("another run's root was sufficient", read().scheduledRoot(ctx, run, agent, program, schedule))
	root := write(run, &SessionNode{Key: "root", ProgramId: &program, scheduleId: &schedule})
	write(run, &SessionNode{Key: "turn", ParentKey: "root"})
	other := NewId()
	write(other, &SessionNode{Key: "root", ProgramId: &program})
	if err := record.Land(ctx, []*RecordEntryRef{root}); !errors.Is(err, ErrRecordNotLanded) {
		t.Fatal("the store took the root", err)
	}
	view := read()
	if _, ok := record.Reader().Entry(view.vaultId, root.EntryId); ok {
		t.Fatal("the vault holds the root")
	}
	if err := view.scheduledRoot(ctx, run, agent, program, schedule); err != nil {
		t.Fatal("the journal's signed root", err)
	}
	unproved("accepted a different agent", view.scheduledRoot(ctx, run, NewId(), program, schedule))
	unproved("accepted a different program", view.scheduledRoot(ctx, run, agent, NewId(), schedule))
	unproved("accepted a different schedule", view.scheduledRoot(ctx, run, agent, program, NewId()))
	unproved("accepted a run of no schedule", view.scheduledRoot(ctx, other, agent, program, schedule))
	refuse(false)
	if err := record.Flush(ctx); err != nil {
		t.Fatal("flush", err)
	}
	if err := read().scheduledRoot(ctx, run, agent, program, schedule); err != nil {
		t.Fatal("the vault's signed root", err)
	}
	// One entry in the vault and one in the journal: a second root proves neither.
	refuse(true)
	write(run, &SessionNode{Key: "again"})
	unproved("accepted a second root", read().scheduledRoot(ctx, run, agent, program, schedule))
}

// An unreadable entry prevents a signed origin proof even if the surrounding
// snapshot was previously complete. No storage or network is consulted.
func TestProgramStandingMissingJournalHeaders(t *testing.T) {
	for _, entry := range []*RecordReadEntry{nil, {}, {Header: &StoredRecordHeader{}}} {
		if programScheduleHasHeader(entry) {
			t.Fatal("catalog assumed an unreadable kind")
		}
		reader := &RecordReader{logs: map[Id]*recordReadLog{}}
		vault := NewId()
		log := reader.readLog(vault)
		log.complete = true
		log.ordered = []*RecordReadEntry{entry}
		view := &programScheduleView{record: &SidecarRecord{reader: reader}, vaultId: vault, catalog: &programScheduleCatalog{revision: log.searchRevision}}
		if err := view.scheduledRoot(t.Context(), NewId(), NewId(), NewId(), NewId()); !errors.Is(err, ErrProgramStandingHistoryUnproved) || errors.Is(err, errProgramScheduleMoved) {
			t.Fatalf("missing header accepted or misclassified %v", err)
		}
	}
}
