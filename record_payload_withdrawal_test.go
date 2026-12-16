//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A session entry files its body apart. Use a sealed note instead so
// the first row owns a body at both of its genuine slot locations.
func testPayloadWithdrawalSource(t *testing.T) (*RecordReaderArgs, *testPayloadStreams) {
	t.Helper()
	world := newTestRecordBodyWorld()
	store := evsTestDiskStore(t)
	streams := &testPayloadStreams{testInlineStreams: testInlineStreams{
		world: world, store: &testInlineStore{SidecarStore: scratchStoreOf(store)}, slot: RecordSlot{SlotId: NewEvsSlotId()},
	}}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	first := testRecordNoteArgs(world.auth.logId, "first body")
	second := testRecordNoteArgs(world.auth.logId, "")
	second.Kind = RecordKindContext
	second.Body = &protocol.ContextBody{Stage: 2, Project: "test", ContinuesRunId: bytes.Repeat([]byte{9}, 16)}
	for _, args := range []*RecordSealArgs{first, second} {
		entry, err := RecordSeal(env, args)
		if err != nil {
			t.Fatal(err)
		}
		streams.notes = append(streams.notes, entry)
	}
	streams.slot.Rows = []*RecordSlotRow{streams.notes[0].SlotRow(0), streams.notes[1].SlotRow(1), streams.notes[0].SlotRow(2)}
	return &RecordReaderArgs{
		SidecarId: world.writerId, Store: store,
		Streams: func() RecordStreams { return streams },
		Auth:    func() RecordAuthView { return world.auth },
	}, streams
}

func testPayloadWithdrawalBodies(t *testing.T, g *recordPayloadGeneration, inline bool) {
	t.Helper()
	if len(g.rows) != 2 || len(g.rows[0].entry.Copies) != 2 || g.rows[0].entry.Kind() != RecordKindNote ||
		g.rows[1].entry.Kind() != RecordKindContext || (g.rows[1].continues != nil) != inline {
		t.Fatal("expected a duplicate note and a context")
	}
	for i, ref := range g.rows {
		if ref.entry.BodyApart || ref.entry.BodyInvalid || ref.inline != inline || ref.committed == nil ||
			!ref.committed.stored || ref.inner == nil || ref.inner.Size() < 3 {
			t.Fatalf("withdrawal row %d has no usable scratch body", i)
		}
	}
}

// Stream the real opened bodies. The first entry has two copies.
func testPayloadWithdrawalStreams(t *testing.T) *recordPayloadGeneration {
	t.Helper()
	args, streams := testPayloadWithdrawalSource(t)
	args.Settings = defaultSidecarRecordSettings()
	args.Settings.ReadBodyByteCount = 1
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.close(); err != nil {
			t.Error(err)
		}
		testPayloadGone(t, args)
	})
	testPayloadWithdrawalBodies(t, g, false)
	return g
}

// Revocation can originate in the very visitor using a large source.
// The local ID and another entry's second copy both become unavailable.
func TestRecordPayloadWithdrawalLeased(t *testing.T) {
	g := testPayloadWithdrawalStreams(t)
	reader, logId := g.reader, g.logId
	first, second := g.rows[0], g.rows[1]
	other := first.entry.Copies[1]
	key := &RecordSlotKey{SlotId: other.SlotId, KeyIndex: other.KeyIndex}
	id := second.entry.EntryId
	calls := 0
	err := g.walk(t.Context(), &id, 1<<20, func(value *recordPayloadValue) (bool, error) {
		calls++
		if value.BodyBlob == nil || value.CommittedBlob == nil {
			t.Fatal("expected borrowed sources")
		}
		cached := NewBlobReader(value.BodyBlob)
		defer cached.Close()
		if n, err := cached.ReadAt(make([]byte, 1), 0); n != 1 || err != nil {
			t.Fatalf("first read: %d, %v", n, err)
		}
		reader.noteErased(logId, []Id{id}, []*RecordSlotKey{key})
		reader.noteExpired(logId, []Id{id})
		if !reader.Erased(logId, id) || !reader.Erased(logId, first.entry.EntryId) {
			t.Fatal("reader admitted an erased entry")
		}
		if _, _, err := g.holdInputs(); err != errRecordPayloadBusy {
			t.Fatalf("new hold entered a revoked generation: %v", err)
		}
		if err := g.sync(t.Context()); err != errRecordPayloadBusy {
			t.Fatalf("refresh entered a revoked generation: %v", err)
		}
		for _, source := range []BlobSource{value.BodyBlob, value.CommittedBlob, cached} {
			p := bytes.Repeat([]byte{9}, 3)
			if n, err := source.ReadAt(p, 0); n != 0 || err != ErrBlobClosed || !bytes.Equal(p, make([]byte, len(p))) {
				t.Fatalf("body survived local withdrawal: %d, %v", n, err)
			}
		}
		if first.committed.closed.Load() || second.committed.closed.Load() {
			t.Fatal("a borrowed source closed before its visitor returned")
		}
		return false, nil
	})
	if !errors.Is(err, errRecordPayloadBusy) || calls != 1 || !first.committed.closed.Load() || !second.committed.closed.Load() {
		t.Fatalf("visitor or physical drain: %d, %v", calls, err)
	}
	if first.entry.State != RecordEntryErased || second.entry.State != RecordEntryExpired {
		t.Fatalf("lost key or expiry: %s, %s", first.entry.State, second.entry.State)
	}
	for _, row := range g.rows {
		if row.committed != nil || row.inner != nil || row.continues != nil || row.entry.Salt != nil {
			t.Fatal("withdrawn payload remained reachable")
		}
	}
}

// An expiry annotation alone leaves a live body visible. The ID's
// eventual erasure upgrades to expired without reopening a prior lease.
func TestRecordPayloadWithdrawalExpiryFirst(t *testing.T) {
	g := testPayloadWithdrawalStreams(t)
	reader, logId := g.reader, g.logId
	first, second := g.rows[0], g.rows[1]
	id, state := second.entry.EntryId, second.entry.State
	reader.noteExpired(logId, []Id{id})
	if reader.Erased(logId, id) || second.entry.State != state || second.committed.closed.Load() {
		t.Fatal("expiry annotation erased a live entry")
	}
	var retained BlobSource
	err := g.walk(t.Context(), &id, 1<<20, func(value *recordPayloadValue) (bool, error) {
		retained = value.BodyBlob
		_, err := RecordStreamBytes(retained)
		return false, err
	})
	if err != nil || retained == nil {
		t.Fatalf("expiry annotation lost a live body: %v", err)
	}
	checkClosed := func() {
		t.Helper()
		p := bytes.Repeat([]byte{9}, 3)
		if n, err := retained.ReadAt(p, 0); n != 0 || err != ErrBlobClosed || !bytes.Equal(p, make([]byte, len(p))) {
			t.Fatalf("stale source returned payload: %d, %v", n, err)
		}
	}
	checkClosed()
	reader.noteErased(logId, []Id{id}, nil)
	if !reader.Erased(logId, id) || second.entry.State != RecordEntryExpired || !second.committed.closed.Load() ||
		g.rows[1].committed != nil || first.committed.closed.Load() || g.withdrawn || g.refreshing || g.refs != 1 {
		t.Fatal("expiry did not drain exactly the erased body")
	}
	checkClosed()
	var size int
	err = g.walk(t.Context(), &first.entry.EntryId, 1<<20, func(value *recordPayloadValue) (bool, error) {
		data, err := RecordStreamBytes(value.BodyBlob)
		size = len(data)
		return false, err
	})
	if err != nil || size == 0 {
		t.Fatalf("withdrawal lost the unaffected body: %v", err)
	}
}

// Two storage reads can outlive their visitor. Let both obtain bytes,
// then revoke, close and end the visit before either read returns.
func TestRecordPayloadWithdrawalParallel(t *testing.T) {
	g := testPayloadWithdrawalStreams(t)
	ref := &g.rows[1]
	id, blob := ref.entry.EntryId, ref.committed
	started := make(chan struct{}, 2)
	release := make(chan struct{}, 2)
	var calls atomic.Int32
	ref.inner = &testPayloadArchiveBody{BlobSource: ref.inner, after: func(n int) (int, error) {
		number := calls.Add(1)
		started <- struct{}{}
		<-release
		if number == 1 {
			return n - 1, errors.New("late short read")
		}
		return n, nil
	}}
	type result struct {
		p   []byte
		n   int
		err error
	}
	out := make(chan result, 2)
	err := g.walk(t.Context(), &id, 1<<20, func(value *recordPayloadValue) (bool, error) {
		for range 2 {
			go func(source BlobSource) {
				p := bytes.Repeat([]byte{7}, 3)
				n, err := source.ReadAt(p, 0)
				out <- result{p: p, n: n, err: err}
			}(value.BodyBlob)
		}
		<-started
		<-started
		g.reader.noteErased(g.logId, []Id{id}, nil)
		return false, g.close()
	})
	if !errors.Is(err, errRecordPayloadBusy) || blob.closed.Load() {
		t.Fatalf("retired with two outstanding reads: %v", err)
	}
	for i := range 2 {
		select {
		case <-g.done:
			t.Fatal("closed scratch before all reads drained")
		default:
		}
		release <- struct{}{}
		got := <-out
		if got.n != 0 || !errors.Is(got.err, ErrBlobClosed) || !bytes.Equal(got.p, make([]byte, len(got.p))) {
			t.Fatalf("revoked I/O returned payload: %d, %v", got.n, got.err)
		}
		if i == 0 && blob.closed.Load() {
			t.Fatal("the first read closed the second read's store")
		}
	}
	if err := g.wait(t.Context()); err != nil || !blob.closed.Load() {
		t.Fatalf("did not join physical retirement: %v", err)
	}
}

// Withdraw after the second policy's bytes arrive but before commit.
// The original mark and reversible body state survive, the context does
// not. A later withdrawal inside the committed observer cannot undo Sync.
func TestRecordPayloadWithdrawalArchive(t *testing.T) {
	g, streams, auth := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096})
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	reader, logId := g.reader, g.logId
	first, note := g.rows[0], g.rows[1]
	streams.version = 2
	var policy BlobSource
	streams.arm = func() {
		policy = g.rows[4].inner
		g.rows[4].inner = &testPayloadArchiveBody{BlobSource: policy, after: func(n int) (int, error) {
			reader.noteErased(logId, []Id{first.entry.EntryId}, nil)
			reader.noteExpired(logId, []Id{first.entry.EntryId})
			return n, nil
		}}
	}
	if err := g.sync(t.Context()); !errors.Is(err, errRecordPayloadBusy) || auth.decisions != 1 ||
		reader.readLog(logId).complete || !first.committed.closed.Load() || note.committed.closed.Load() {
		t.Fatalf("withdrawal did not stop publication: %v", err)
	}
	testPayloadArchiveStates(t, g, RecordEntryExpired, RecordEntryArchived, RecordEntryWithheld, RecordEntryLive)
	if _, continues, err := g.holdInputs(); err != nil || len(continues) != 0 {
		t.Fatalf("revoked context remained in the hold: %v", err)
	}
	streams.arm = nil
	g.rows[4].inner = policy
	auth.onPolicy = func() {
		auth.onPolicy = nil
		reader.noteErased(logId, []Id{note.entry.EntryId}, nil)
		if !reader.Erased(logId, note.entry.EntryId) {
			t.Fatal("withdrawal inside observer remained visible")
		}
	}
	if err := g.sync(t.Context()); err != nil || !note.committed.closed.Load() || auth.decisions != 3 ||
		!slices.Equal(streams.after, []uint64{0, 1}) {
		t.Fatalf("committed retry did not drain: %v", err)
	}
	if !reader.readLog(logId).complete || g.rows[1].entry.State != RecordEntryErased ||
		g.rows[2].entry.State != RecordEntryDeferred || g.visible != 5 {
		t.Fatal("retry restored a withdrawn body or lost the verified suffix")
	}
}

// A body can be revoked after the bytes arrive, before a pending
// projection returns them. No visit, lookup or partial result survives.
func TestRecordPayloadWithdrawalProjections(t *testing.T) {
	args, streams := testPayloadChanges(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	streams.version = 2
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	arm := func(g *recordPayloadGeneration, read, erase int) {
		g.rows[read].inner = &testPayloadArchiveBody{BlobSource: g.rows[read].inner, after: func(n int) (int, error) {
			g.reader.noteErased(g.logId, []Id{g.rows[erase].entry.EntryId}, nil)
			return n, nil
		}}
	}
	arm(g, 1, 1)
	auth := &testPayloadCostAuth{RecordAuthView: streams.world.auth}
	costs, err := g.costEntries(t.Context(), auth)
	if !errors.Is(err, errRecordPayloadBusy) || len(costs) != 0 || auth.calls != 0 || g.rows[1].committed != nil {
		t.Fatalf("cost leaked after withdrawal: %d, %v", len(costs), err)
	}
	arm(g, 0, 0)
	id := g.rows[0].entry.EntryId
	err = g.walk(t.Context(), &id, 1<<20, func(*recordPayloadValue) (bool, error) {
		t.Fatal("published a revoked inline body")
		return false, nil
	})
	if !errors.Is(err, errRecordPayloadBusy) {
		t.Fatalf("walk result after withdrawal: %v", err)
	}
	if _, continues, err := g.holdInputs(); err != nil || len(continues) != 0 {
		t.Fatalf("revoked continuation: %v", err)
	}
	archive, _, policyAuth := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 1, bytes: 4096})
	if err := archive.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	arm(archive, 3, 0)
	policies, err := archive.archive.observer.readGoverning(t.Context(), archive.logId)
	if !errors.Is(err, errRecordPayloadBusy) || policies != nil || policyAuth.decisions != 1 || archive.rows[0].committed != nil {
		t.Fatalf("policy judgment crossed withdrawal: %v", err)
	}
}

// The fake backend interrupts a chunk close and withdraws another body
// from the same stack. The normal owner retirement sweeps any remainder.
type testPayloadWithdrawalStore struct {
	SidecarStore
	remove func() error
}

func (self *testPayloadWithdrawalStore) Remove(string) error {
	return self.remove()
}

func TestRecordPayloadWithdrawalCleanup(t *testing.T) {
	args, streams := testPayloadWithdrawalSource(t)
	g, err := newRecordPayloadGeneration(t.Context(), args, streams.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.close() })
	testPayloadWithdrawalBodies(t, g, true)
	first, second := g.rows[0], g.rows[1]
	fault := errors.New("failed chunk close")
	first.committed.store = &testPayloadWithdrawalStore{SidecarStore: first.committed.store, remove: func() error {
		g.reader.noteErased(g.logId, []Id{second.entry.EntryId}, nil)
		if _, _, err := g.holdInputs(); err != errRecordPayloadBusy {
			t.Fatalf("admitted a reader during withdrawal cleanup: %v", err)
		}
		return fault
	}}
	g.reader.noteErased(g.logId, []Id{first.entry.EntryId}, nil)
	if !first.committed.closed.Load() || !second.committed.closed.Load() || g.rows[1].continues != nil {
		t.Fatal("failed close prevented the following withdrawal")
	}
	if _, _, err := g.holdInputs(); !errors.Is(err, fault) {
		t.Fatalf("lease missed cleanup failure: %v", err)
	}
	if err := g.sync(t.Context()); !errors.Is(err, fault) {
		t.Fatalf("sync missed cleanup failure: %v", err)
	}
	if err := g.close(); !errors.Is(err, fault) {
		t.Fatalf("close missed cleanup failure: %v", err)
	}
	if err := g.wait(t.Context()); !errors.Is(err, fault) {
		t.Fatalf("retirement missed cleanup failure: %v", err)
	}
	testPayloadGone(t, args)
}

// The public reader still returns detached inline bytes, and erasure
// clears the held row without modifying the earlier caller's copy.
func TestRecordPayloadWithdrawalLegacy(t *testing.T) {
	args, streams := testPayloadSource(t)
	reader := NewRecordReader(args)
	logId := streams.world.auth.logId
	if err := reader.Sync(t.Context(), logId); err != nil {
		t.Fatal(err)
	}
	id := streams.notes[1].EntryId
	before, ok := reader.Entry(logId, id)
	if !ok || len(before.Body) == 0 || reader.readLog(logId).withdrawWithLock != nil {
		t.Fatal("legacy reader had no inline body or acquired an owner")
	}
	original := bytes.Clone(before.Body)
	reader.noteErased(logId, []Id{id}, nil)
	reader.noteExpired(logId, []Id{id})
	after, ok := reader.Entry(logId, id)
	if !ok || after.State != RecordEntryExpired || after.Body != nil || after.Salt != nil ||
		!bytes.Equal(before.Body, original) || !bytes.Equal(before.SignedBytes, after.SignedBytes) {
		t.Fatal("changed the public reader's erasure or ownership")
	}
}
