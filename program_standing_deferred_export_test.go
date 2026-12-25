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
