//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// Observe entry to dropOverflow without touching the writer's held bodies.
type testSessionTotalsStore struct {
	SidecarStore
	lists int
}

func (self *testSessionTotalsStore) List(prefix string) ([]SidecarStoreEntry, error) {
	if strings.HasPrefix(prefix, recordHeldBodyDirectory+"/") {
		self.lists++
	}
	return self.SidecarStore.List(prefix)
}

type testSessionTotals struct {
	storage *SessionStorage
	store   *testSessionTotalsStore
	limit   int64
	calls   int
	fault   error
}

// Use the production tick on the supplied record. Only the external
// storage limit is supplied locally. Count every call, including failures.
func newTestSessionTotals(t *testing.T, record *SidecarRecord) *testSessionTotals {
	t.Helper()
	world := &testSessionTotals{limit: 100, store: &testSessionTotalsStore{SidecarStore: record.writer.store}}
	record.writer.store = world.store
	settings := DefaultSessionSettings()
	settings.LimitReadInterval = 0
	caps, err := NewSessionCaps(&SessionCapsArgs{
		Record: record, Settings: settings,
		Sources: &SessionCapSources{StorageLimit: func(context.Context) (int64, error) {
			world.calls++
			return world.limit, world.fault
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	world.storage, err = NewSessionStorage(&SessionStorageArgs{Record: record, Caps: caps})
	if err != nil {
		t.Fatal(err)
	}
	return world
}

func (self *testSessionTotals) tick(t *testing.T) *SessionCapState {
	t.Helper()
	before, calls := self.store.lists, self.calls
	state, err := self.storage.Tick(t.Context())
	if err != nil || state == nil || self.store.lists != before+1 || self.calls != calls+1 {
		t.Fatalf("cap tick: %+v, %v, lists %d, calls %d", state, err, self.store.lists-before, self.calls-calls)
	}
	return state
}

// An unavailable sample returns no decision. Even a failure after all
// callbacks preserves the writer hold and never opens the overflow list.
func (self *testSessionTotals) refused(t *testing.T, ctx context.Context, want error, calls int) error {
	t.Helper()
	caps := self.storage.caps
	before, lists, limits := caps.State(), self.store.lists, self.calls
	state, err := self.storage.Tick(ctx)
	if state != nil || !errors.Is(err, want) || self.store.lists != lists || self.calls != limits+calls {
		t.Fatalf("unexpected cap decision: %+v, %v, lists %d, calls %d", state, err, self.store.lists-lists, self.calls-limits)
	}
	after := caps.State()
	if (before == nil) != (after == nil) || before != nil && *before != *after ||
		caps.Capped() != before.Capped() || caps.record.writer.holdBodies(caps.vaultIdNow()) != before.Capped() {
		t.Fatal("failed sample changed the last state or hold")
	}
	return err
}

// The same enrolled reader keeps its real pins, signed aliases, deferred
// listings and fetched payloads. A second header location counts once.
func TestSessionVaultTotalsEnrolled(t *testing.T) {
	host, record, streams := testPinFetch(t, StorageModeIsland)
	reader, id := record.Reader(), streams.world.auth.logId
	world := newTestSessionTotals(t, record)
	if empty := world.tick(t); empty.MemberUsed != 0 || empty.NetworkUsed != 0 || empty.Capped() {
		t.Fatal("empty resident sample changed")
	}
	state, err := world.storage.caps.Check(t.Context())
	want := int64(len(streams.notes[0].Signed) + len(streams.notes[1].Signed) + 2*4096)
	if err != nil || state == nil || state.MemberUsed != want || state.NetworkUsed != want ||
		!state.NetworkUsedEstimated || !state.AtMemberCap || !state.AtNetworkCap || !record.writer.holdBodies(id) {
		t.Fatalf("wrong deferred totals: %+v, %v", state, err)
	}
	testPinFetchRows(t, reader, streams, 0, true)
	if n, err := reader.FetchBodies(t.Context(), id, nil); err != nil || n != 2 {
		t.Fatalf("fetch: %d, %v", n, err)
	}
	earlier := reader.Entries(id)
	world.limit = -1
	world.storage.caps.sources.NetworkStored = func(context.Context) (int64, bool, error) {
		if !reader.stateLock.TryLock() {
			t.Fatal("network callback under reader lock")
		}
		reader.stateLock.Unlock()
		return want + 77, true, nil
	}
	after := world.tick(t)
	if after.MemberUsed != want || after.NetworkUsedEstimated || after.NetworkUsed != want+77 || after.Capped() || record.writer.holdBodies(id) {
		t.Fatalf("reported network bytes or listing size changed: %+v", after)
	}
	world.fault = errors.New("limit unavailable")
	last, err := world.storage.Tick(t.Context())
	if !errors.Is(err, world.fault) || last == nil || *last != *after || world.store.lists != 3 {
		t.Fatalf("limit failure lost the previous check: %+v, %v", last, err)
	}
	testPinFetchRows(t, reader, streams, 2, true)
	log := reader.readLog(id)
	if reader.pinSession != host.records.pinSession || log.pinIndex == nil || log.payloadReserved ||
		len(earlier[0].Body) == 0 || !bytes.Equal(earlier[0].Body, reader.Entries(id)[0].Body) {
		t.Fatal("sampling changed enrolled ownership")
	}
}

// Real signed session header and inline or streamed context. Both the
// envelope store and the body store refuse reads throughout the sample.
func TestSessionVaultTotalsDetached(t *testing.T) {
	for _, streamed := range []bool{false, true} {
		args, streams := testPayloadSource(t)
		if streamed {
			args.Settings = defaultSidecarRecordSettings()
			args.Settings.ReadBodyByteCount = 1
		}
		id := streams.world.auth.logId
		ordinary := NewRecordReader(args)
		if err := ordinary.Sync(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		rows := ordinary.Entries(id)
		if len(rows) != 2 || !rows[0].BodyApart || len(rows[0].Copies) != 2 || rows[1].CommittedSource() == nil {
			t.Fatal("missing comparison rows")
		}
		history := int64(len(streams.notes[0].Signed))
		headers := history + int64(len(streams.notes[1].Signed))
		vault := headers + rows[1].CommittedSource().Size()
		if totals, err := sessionVaultTotals(ordinary, id); err != nil || totals.vault != vault || totals.history != history {
			t.Fatalf("ordinary byte counts: %d, %d, %v", totals.vault, totals.history, err)
		}
		ordinary.noteErased(id, []Id{rows[1].EntryId}, nil)
		g, err := newRecordPayloadGeneration(t.Context(), args, id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { g.close() })
		if len(g.rows) != 2 || g.rows[1].inline == streamed || g.rows[1].committed == nil || g.headers == nil {
			t.Fatal("missing detached body or headers")
		}
		world := newTestSessionTotals(t, testPrivateLiveHold(t, g).record)
		for _, blob := range []*Blob{g.headers, g.rows[1].committed} {
			blob.store = &testInlineStore{SidecarStore: blob.store, fault: errors.New("unexpected scratch read")}
		}
		state := world.tick(t)
		if state.MemberUsed != history || state.NetworkUsed != vault || !state.Capped() || !state.NetworkUsedEstimated {
			t.Fatalf("detached totals: %+v, want %d/%d", state, history, vault)
		}
		g.reader.noteErased(id, []Id{g.rows[1].entry.EntryId}, nil)
		if next := world.tick(t); next.MemberUsed != history || next.NetworkUsed != headers {
			t.Fatalf("erased bytes survived: %+v", next)
		}
		if state, err := world.storage.caps.Check(t.Context()); state != nil || err != errRecordPayloadMode {
			t.Fatalf("ordinary Sync bypassed reservation: %+v, %v", state, err)
		}
	}
}

// A failed archive retry can leave the same row count. Even a failure
// arising inside a source callback cannot turn an old hold off.
func TestSessionVaultTotalsPending(t *testing.T) {
	g, streams, _ := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096})
	world := newTestSessionTotals(t, testPrivateLiveHold(t, g).record)
	world.refused(t, t.Context(), errRecordPayloadBusy, 0)
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(g.rows) != 4 || g.rows[3].committed == nil || g.rows[2].entry.State != RecordEntryWithheld {
		t.Fatal("missing policy or withheld session header")
	}
	signed := int64(len(streams.more[1].Signed))
	if state := world.tick(t); state.MemberUsed != signed || !state.Capped() {
		t.Fatalf("wrong initial hold: %+v", state)
	}
	world.limit = -1
	blob := g.rows[3].committed
	store := &testInlineStore{SidecarStore: blob.store, fault: errors.New("policy scratch unavailable")}
	blob.store = store
	sources := world.storage.caps.sources
	sources.NetworkStored = func(ctx context.Context) (int64, bool, error) {
		if err := g.sync(ctx); !errors.Is(err, store.fault) || !g.archive.pending || g.visible != len(g.rows) {
			t.Fatalf("wrong unchanged retry: %v", err)
		}
		return 0, false, nil
	}
	world.refused(t, t.Context(), errRecordPayloadBusy, 1)
	sources.NetworkStored = nil
	world.refused(t, t.Context(), errRecordPayloadBusy, 0)
	blob.store = store.SidecarStore
	streams.version = 2
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	state := world.tick(t)
	if state.MemberUsed != signed+1024 || state.Capped() || g.rows[2].entry.State != RecordEntryDeferred {
		t.Fatalf("listing missing after retry: %+v", state)
	}
	ids := []Id{g.rows[2].entry.EntryId}
	g.reader.noteErased(g.logId, ids, nil)
	g.reader.noteExpired(g.logId, ids)
	after := world.tick(t)
	if g.rows[2].entry.State != RecordEntryExpired || after.MemberUsed != signed || after.NetworkUsed != state.NetworkUsed-1024 {
		t.Fatalf("expiry did not remove just the listed body: %+v", after)
	}
}

// The last source runs outside every admission. A fully drained erasure
// changes the revision even when no outstanding withdrawal remains.
func TestSessionVaultTotalsCurrency(t *testing.T) {
	args, streams := testPayloadSource(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	reader := g.reader
	world := newTestSessionTotals(t, testPrivateLiveHold(t, g).record)
	if !world.tick(t).Capped() || len(g.rows) != 2 || g.rows[1].committed == nil {
		t.Fatal("missing capped vault or detached context")
	}
	world.limit = -1
	var during func()
	world.storage.caps.sources.MemberShare = func(context.Context) (*SessionMemberShare, error) {
		if !reader.stateLock.TryLock() {
			t.Fatal("cap source under reader lock")
		}
		reader.stateLock.Unlock()
		if !g.lock.TryLock() {
			t.Fatal("cap source under owner lock")
		}
		refs := g.refs
		g.lock.Unlock()
		if refs != 1 {
			t.Fatal("payload lease across a cap source")
		}
		during()
		return nil, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	during = cancel
	world.refused(t, ctx, context.Canceled, 1)
	world.refused(t, ctx, context.Canceled, 0)
	during = func() {
		other := newTestRecordBodyWorld()
		other.auth.logId = NewId()
		world.storage.record.Bind(nil, func() RecordAuthView { return other.auth })
	}
	world.refused(t, t.Context(), errRecordPayloadMode, 1)
	world.storage.record.Bind(nil, args.Auth)
	during = func() { reader.noteErased(g.logId, []Id{g.rows[1].entry.EntryId}, nil) }
	world.refused(t, t.Context(), errRecordPayloadBusy, 1)
	if g.rows[1].committed != nil {
		t.Fatal("callback did not drain its withdrawal")
	}
	during = func() {
		if err := g.close(); err != nil {
			t.Fatal(err)
		}
	}
	world.refused(t, t.Context(), ErrBlobClosed, 1)
	world.refused(t, t.Context(), ErrBlobClosed, 0)
	testPayloadGone(t, args)
}

// No limit call on a rewound log or while the owner is refreshing.
func TestSessionVaultTotalsIncomplete(t *testing.T) {
	args, streams := testPayloadChanges(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	world := newTestSessionTotals(t, testPrivateLiveHold(t, g).record)
	if !world.tick(t).Capped() {
		t.Fatal("missing initial cap")
	}
	world.limit = -1
	busy := false
	streams.onErasures = func() error {
		busy = true
		world.refused(t, t.Context(), errRecordPayloadBusy, 0)
		return nil
	}
	if err := g.sync(t.Context()); err != nil || !busy {
		t.Fatalf("refresh: %t, %v", busy, err)
	}
	streams.onErasures = nil
	streams.version = 0
	if err := g.sync(t.Context()); err != nil || g.complete || !g.published {
		t.Fatalf("missing rewind: %v", err)
	}
	world.refused(t, t.Context(), errRecordPayloadBusy, 0)
}

// A failed withdrawal carries a private storage path. Preserve its cause
// for the caller without putting that path in the tick's warning.
func TestSessionVaultTotalsCleanup(t *testing.T) {
	args, streams := testPayloadWithdrawalSource(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	testPayloadWithdrawalBodies(t, g, true)
	world := newTestSessionTotals(t, testPrivateLiveHold(t, g).record)
	if !world.tick(t).Capped() {
		t.Fatal("missing initial cap")
	}
	world.limit = -1
	first := g.rows[0]
	fault := errors.New("unavailable private scratch path")
	first.committed.store = &testPayloadWithdrawalStore{SidecarStore: first.committed.store, remove: func() error { return fault }}
	g.reader.noteErased(g.logId, []Id{first.entry.EntryId}, nil)
	if err := world.refused(t, t.Context(), fault, 0); strings.Contains(err.Error(), fault.Error()) {
		t.Fatal("cap failure exposed private storage details")
	}
	if err := g.close(); !errors.Is(err, fault) {
		t.Fatalf("lost cleanup error: %v", err)
	}
	testPayloadGone(t, args)
}
