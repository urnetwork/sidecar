//go:build !ios_extension && !sidecar_http

// record_reader.go's search revision (QD-1718; D-MCP-25, §16.10's pages row): a search view of a log opens on the log
// as its last sync left it and reads on while the revision stands, so the revision rises with each change a sync or a
// body fetch makes to what such a view reads (an entry read or read again, an ERASE or an erasure entry, a body fetched
// or found gone, a withheld body dropped or completed, a stream's ref, a stream wound back), and with each archive,
// erasure or expiry noted, and a sync that reads nothing new leaves it, even while it runs; and a view opening beside a sync or a body fetch waits for it to end, so a
// log read halfway is never taken for one unread, or gives up with its context. External, as record_reader_test.go.

package sidecar_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The vault's search revision now, failing the test for a vault the reader has not read.
func (self *testRecordReader) searchRevision(t *testing.T, world *testRecordWorld) uint64 {
	t.Helper()
	revision, ok := self.reader.SearchRevisionForTest(world.vaultId)
	if !ok {
		t.Fatal("the reader has not read the vault")
	}
	return revision
}

// The world's streams, a read of which a test can hold where it starts: a stream's read, an erasure read, a slot's or a
// body's, as held says, signalling entered and waiting for release.
type testRecordHeldStreams struct {
	sidecar.RecordStreams
	held    atomic.Value
	entered chan struct{}
	release chan struct{}
}

// The reads a test holds.
const (
	testRecordHoldStream  = "stream"
	testRecordHoldErasure = "erasure"
	testRecordHoldBody    = "body"
	testRecordHoldSlot    = "slot"
)

// streams, none of whose reads is held until hold.
func newTestRecordHeldStreams(streams sidecar.RecordStreams) *testRecordHeldStreams {
	held := &testRecordHeldStreams{RecordStreams: streams, entered: make(chan struct{}), release: make(chan struct{})}
	held.held.Store("")
	return held
}

// Holds the next read of kind once, until releaseHeld.
func (self *testRecordHeldStreams) hold(kind string) {
	self.held.Store(kind)
}

// Ends the hold.
func (self *testRecordHeldStreams) releaseHeld() {
	close(self.release)
}

// Waits at a held read of kind, the first only.
func (self *testRecordHeldStreams) wait(ctx context.Context, kind string) error {
	if !self.held.CompareAndSwap(kind, "") {
		return nil
	}
	close(self.entered)
	select {
	case <-self.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// The stream's versions, the read held first where held names a stream's read.
func (self *testRecordHeldStreams) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	if err := self.wait(ctx, testRecordHoldStream); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

// The log's ERASEs, the read held first where held names an erasure read.
func (self *testRecordHeldStreams) ReadErasures(ctx context.Context, repoId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamErasure, error) {
	if err := self.wait(ctx, testRecordHoldErasure); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadErasures(ctx, repoId, afterVersion)
}

// A slot object, the read held first where held names a slot's read.
func (self *testRecordHeldStreams) ReadSlot(ctx context.Context, repoId sidecar.Id, slotId sidecar.Id) (*sidecar.RecordSlot, error) {
	if err := self.wait(ctx, testRecordHoldSlot); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadSlot(ctx, repoId, slotId)
}

// A body file, the read held first where held names a body's read.
func (self *testRecordHeldStreams) ReadBody(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, version uint64, path string) (*sidecar.Blob, error) {
	if err := self.wait(ctx, testRecordHoldBody); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadBody(ctx, repoId, writerSidecarId, version, path)
}

// The world's streams with one writer's heads as a test sets them: wound back by one version, or naming another ref.
type testRecordRewrittenHeads struct {
	sidecar.RecordStreams
	writerId sidecar.Id

	stateLock sync.Mutex
	woundBack bool
	refId     *sidecar.Id
}

// Winds the writer's stream back by one version where woundBack says, and names refId as its ref where not nil.
func (self *testRecordRewrittenHeads) set(woundBack bool, refId *sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.woundBack = woundBack
	self.refId = refId
}

// The heads, the writer's as set.
func (self *testRecordRewrittenHeads) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	heads, err := self.RecordStreams.Streams(ctx, repoId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, head := range heads {
		if head.SidecarId != self.writerId {
			continue
		}
		if self.woundBack {
			head.Version -= 1
		}
		if self.refId != nil {
			head.RefId = *self.refId
		}
	}
	return heads, err
}

// The stream's versions, the writer's newest left out while it is wound back.
func (self *testRecordRewrittenHeads) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	versions, err := self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.woundBack && writerSidecarId == self.writerId && 0 < len(versions) {
		versions = versions[:len(versions)-1]
	}
	return versions, err
}

// A sync that reads nothing new leaves the revision, before, while and after it runs, so a search view opened before
// it outlasts it; the next push's entry raises it.
func TestRecordReaderSyncReadingNothingKeepsTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	testRecordAppend(t, record, testRecordNote(nil, "one"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	streams := newTestRecordHeldStreams(world.streams.For(world.readerId))
	reader := world.newReader(nil, streams)
	reader.sync(t, world)
	read := reader.searchRevision(t, world)
	// a sync that reads nothing new, held at its erasure read with the log marked incomplete
	streams.hold(testRecordHoldErasure)
	synced := make(chan error, 1)
	go func() { synced <- reader.reader.Sync(t.Context(), world.vaultId) }()
	<-streams.entered
	if during := reader.searchRevision(t, world); during != read {
		t.Fatalf("a sync reading nothing moved the revision from %d to %d as it ran", read, during)
	}
	streams.releaseHeld()
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	if after := reader.searchRevision(t, world); after != read {
		t.Fatalf("a sync that read nothing moved the revision from %d to %d", read, after)
	}
	testRecordAppend(t, record, testRecordNote(nil, "two"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entries := reader.sync(t, world); len(entries) != 2 {
		t.Fatalf("%d entries", len(entries))
	}
	if next := reader.searchRevision(t, world); next <= read {
		t.Fatalf("an entry read left the revision at %d, from %d", next, read)
	}
}

// An entry read raises the revision as it lands, under the lock it lands under, before the sync reads on: held at the
// slot read of the push's next entry, the revision has already risen for the body-apart entry read ahead of it.
func TestRecordReaderEntryReadRaisesTheSearchRevisionAsItLands(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	hand := device.handChain()
	first := hand.seal("read first")
	device.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{first}, nil)
	streams := newTestRecordHeldStreams(world.streams.For(world.readerId))
	reader := world.newReader(nil, streams)
	reader.sync(t, world)
	read := reader.searchRevision(t, world)
	session := hand.sealSession("a body apart, no slot read")
	note := hand.seal("its slot read held")
	device.pushSessionHand([]uint64{2, 3}, []*sidecar.RecordSealedEntry{session, note}, nil, nil, nil)
	streams.hold(testRecordHoldSlot)
	synced := make(chan error, 1)
	go func() { synced <- reader.reader.Sync(t.Context(), world.vaultId) }()
	<-streams.entered
	if during := reader.searchRevision(t, world); during <= read {
		t.Fatalf("an entry read left the revision at %d, from %d, until the push ended", during, read)
	}
	streams.releaseHeld()
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	if entries := reader.reader.Entries(world.vaultId); len(entries) != 3 {
		t.Fatalf("%d entries", len(entries))
	}
}

// An entry read again in a later push, a copy of one held, raises the revision as the copy lands: a view reads its
// copies. Held at the slot read of the push's new entry, which follows the copy, the revision has already risen.
func TestRecordReaderCopyOfAHeldEntryRaisesTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	hand := device.handChain()
	note := hand.seal("pushed twice")
	device.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{note}, nil)
	streams := newTestRecordHeldStreams(world.streams.For(world.readerId))
	reader := world.newReader(nil, streams)
	reader.sync(t, world)
	read := reader.searchRevision(t, world)
	later := hand.seal("new beside the copy")
	device.pushHand([]uint64{2, 3}, []*sidecar.RecordSealedEntry{note, later}, nil)
	streams.hold(testRecordHoldSlot)
	synced := make(chan error, 1)
	go func() { synced <- reader.reader.Sync(t.Context(), world.vaultId) }()
	<-streams.entered
	if during := reader.searchRevision(t, world); during <= read {
		t.Fatalf("a copy read left the revision at %d, from %d, until the push ended", during, read)
	}
	streams.releaseHeld()
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	entries := reader.reader.Entries(world.vaultId)
	if len(entries) != 2 || len(entries[0].Copies) != 2 {
		t.Fatalf("the entry read again: %d entries, %+v", len(entries), entries)
	}
}

// An ERASE read, with nothing new in any stream, raises the revision, its entry erased.
func TestRecordReaderEraseRaisesTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	for _, text := range []string{"one", "two"} {
		testRecordAppend(t, record, testRecordNote(nil, text))
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored := world.storedEntries(device.sidecarId)
	reader := world.newReader(nil, nil)
	reader.sync(t, world)
	read := reader.searchRevision(t, world)
	eraserId := sidecar.NewId()
	if err := world.streams.Grant(world.vaultId, eraserId, sidecartest.RecordStreamsScope{Admin: true}); err != nil {
		t.Fatal(err)
	}
	erase := &sidecar.RecordStreamErase{
		PushId:     sidecar.NewId(),
		Keys:       []*sidecar.RecordSlotKey{{SlotId: stored[1].slotId, KeyIndex: stored[1].keyIndex}},
		SealedNote: []byte("a sealed note"),
	}
	if _, err := world.streams.For(eraserId).Erase(t.Context(), world.vaultId, erase); err != nil {
		t.Fatal(err)
	}
	entries := reader.sync(t, world)
	if len(entries) != 2 || entries[1].State != sidecar.RecordEntryErased {
		t.Fatalf("after the ERASE: %+v", entries)
	}
	if raised := reader.searchRevision(t, world); raised <= read {
		t.Fatalf("an ERASE read left the revision at %d, from %d", raised, read)
	}
}

// An erasure entry naming an entry read before raises the revision, the entry it names erased.
func TestRecordReaderErasureEntryRaisesTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	hand := device.handChain()
	note := hand.seal("erased by an entry")
	device.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{note}, nil)
	reader := world.newReader(nil, nil)
	entries := reader.sync(t, world)
	if len(entries) != 1 {
		t.Fatalf("%d entries", len(entries))
	}
	read := reader.searchRevision(t, world)
	erasureId := sidecar.NewId()
	erasure := hand.sealMessage(sidecar.RecordKindErasure, &protocol.ErasureBody{
		ErasureId: erasureId.Bytes(), EntryIds: [][]byte{entries[0].EntryId.Bytes()}, Reason: uint32(sidecar.RecordErasureReasonPerson),
	})
	device.pushHand([]uint64{2}, []*sidecar.RecordSealedEntry{erasure}, nil)
	entries = reader.sync(t, world)
	if len(entries) != 2 || entries[0].State != sidecar.RecordEntryErased {
		t.Fatalf("after the erasure entry: %v", testSessionStates(entries))
	}
	if raised := reader.searchRevision(t, world); raised <= read {
		t.Fatalf("an erasure entry left the revision at %d, from %d", raised, read)
	}
}

// A body fetched raises the revision, the entry it completes reading live.
func TestRecordReaderFetchedBodyRaisesTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	runId := sidecar.NewId()
	ref := testRecordAppend(t, record, testSessionDraft(&runId, "opened later"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	reader := world.newReader(nil, nil)
	reader.sync(t, world)
	read := reader.searchRevision(t, world)
	if fetched, err := reader.reader.FetchBodies(t.Context(), world.vaultId, nil); err != nil || fetched != 1 {
		t.Fatalf("fetched %d: %v", fetched, err)
	}
	if entry, ok := reader.reader.Entry(world.vaultId, ref.EntryId); !ok || entry.State != sidecar.RecordEntryLive {
		t.Fatalf("the fetched entry: %+v", entry)
	}
	if raised := reader.searchRevision(t, world); raised <= read {
		t.Fatalf("a body fetched left the revision at %d, from %d", raised, read)
	}
}

// A body a fetch finds its key gone for raises the revision, its entry erased, with no sync between.
func TestRecordReaderBodyWithItsKeyGoneRaisesTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	runId := sidecar.NewId()
	ref := testRecordAppend(t, record, testSessionDraft(&runId, "its key erased before the fetch"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	reader := world.newReader(nil, nil)
	entries := reader.sync(t, world)
	if len(entries) != 1 || entries[0].State != sidecar.RecordEntryDeferred {
		t.Fatalf("before the fetch: %v", testSessionStates(entries))
	}
	read := reader.searchRevision(t, world)
	eraserId := sidecar.NewId()
	if err := world.streams.Grant(world.vaultId, eraserId, sidecartest.RecordStreamsScope{Admin: true}); err != nil {
		t.Fatal(err)
	}
	copy := entries[0].Copies[0]
	erase := &sidecar.RecordStreamErase{
		PushId: sidecar.NewId(), Keys: []*sidecar.RecordSlotKey{{SlotId: copy.SlotId, KeyIndex: copy.KeyIndex}}, SealedNote: []byte("a sealed note"),
	}
	if _, err := world.streams.For(eraserId).Erase(t.Context(), world.vaultId, erase); err != nil {
		t.Fatal(err)
	}
	if fetched, err := reader.reader.FetchBodies(t.Context(), world.vaultId, nil); err != nil || fetched != 0 {
		t.Fatalf("fetched %d: %v", fetched, err)
	}
	if entry, ok := reader.reader.Entry(world.vaultId, ref.EntryId); !ok || entry.State != sidecar.RecordEntryErased {
		t.Fatalf("the entry whose key went: %+v", entry)
	}
	if raised := reader.searchRevision(t, world); raised <= read {
		t.Fatalf("a body found gone left the revision at %d, from %d", raised, read)
	}
}

// A withheld body read dropped once its writer is removed, with nothing new in any stream, raises the revision.
func TestRecordReaderDroppedBodyRaisesTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	hand := device.handChain()
	withheld := hand.sealSession("withheld")
	device.pushSessionHand([]uint64{1}, []*sidecar.RecordSealedEntry{withheld}, nil, []int{0}, nil)
	reader := world.newReader(nil, nil)
	if entries := reader.sync(t, world); len(entries) != 1 || entries[0].State != sidecar.RecordEntryWithheld {
		t.Fatalf("before: %v", testSessionStates(entries))
	}
	read := reader.searchRevision(t, world)
	delete(world.fixture.Members, device.sidecarId)
	world.publish()
	if entries := reader.sync(t, world); entries[0].State != sidecar.RecordEntryDropped {
		t.Fatalf("once removed: %v", testSessionStates(entries))
	}
	if raised := reader.searchRevision(t, world); raised <= read {
		t.Fatalf("a body dropped left the revision at %d, from %d", raised, read)
	}
}

// A body file that comes in a later push and completes a withheld header raises the revision, its entry deferred.
func TestRecordReaderLateBodyRaisesTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	hand := device.handChain()
	held := hand.sealSession("its body later")
	device.pushSessionHand([]uint64{1}, []*sidecar.RecordSealedEntry{held}, nil, []int{0}, nil)
	reader := world.newReader(nil, nil)
	reader.sync(t, world)
	read := reader.searchRevision(t, world)
	after := hand.seal("after")
	device.pushSessionHand([]uint64{2}, []*sidecar.RecordSealedEntry{after}, nil, nil, map[uint64][]byte{1: held.BodyBytes()})
	if entries := reader.sync(t, world); entries[0].State != sidecar.RecordEntryDeferred {
		t.Fatalf("the late body: %v", testSessionStates(entries))
	}
	if raised := reader.searchRevision(t, world); raised <= read {
		t.Fatalf("a late body left the revision at %d, from %d", raised, read)
	}
}

// A stream evs winds back below what this reader read, a lost read, raises the revision as it alarms; a stream whose
// head names another ref raises it, and the same ref again leaves it.
func TestRecordReaderLostReadAndNewRefRaiseTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	for _, text := range []string{"one", "two"} {
		testRecordAppend(t, record, testRecordNote(nil, text))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	heads := &testRecordRewrittenHeads{RecordStreams: world.streams.For(world.readerId), writerId: device.sidecarId}
	reader := world.newReader(nil, heads)
	reader.sync(t, world)
	read := reader.searchRevision(t, world)
	refId := sidecar.NewId()
	heads.set(false, &refId)
	reader.sync(t, world)
	renamed := reader.searchRevision(t, world)
	if renamed <= read {
		t.Fatalf("a stream's new ref left the revision at %d, from %d", renamed, read)
	}
	reader.sync(t, world)
	if again := reader.searchRevision(t, world); again != renamed {
		t.Fatalf("the same ref again moved the revision from %d to %d", renamed, again)
	}
	heads.set(true, &refId)
	if err := reader.reader.Sync(t.Context(), world.vaultId); err != nil {
		t.Fatal(err)
	}
	if _, whole := reader.reader.Streams(world.vaultId); whole {
		t.Fatal("a stream wound back read whole")
	}
	if lost := reader.searchRevision(t, world); lost <= renamed {
		t.Fatalf("a stream wound back left the revision at %d, from %d", lost, renamed)
	}
}

// An entry the retention policies archive raises the revision, and lifting the archive raises it again. The same archive
// noted twice changes nothing the second time, and leaves it.
func TestRecordReaderArchiveNoteRaisesTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	reader, entries := testRecordReaderOfNotes(t, world, "archived", "kept")
	read := reader.searchRevision(t, world)
	archived := []sidecar.Id{entries[0].EntryId}
	reader.reader.SetArchivedForTest(world.vaultId, archived)
	noted := reader.searchRevision(t, world)
	if states := reader.reader.Entries(world.vaultId); states[0].State != sidecar.RecordEntryArchived || noted <= read {
		t.Fatalf("an archive left the revision at %d, from %d, the entry %s", noted, read, states[0].State)
	}
	reader.reader.SetArchivedForTest(world.vaultId, archived)
	if again := reader.searchRevision(t, world); again != noted {
		t.Fatalf("the same archive moved the revision from %d to %d", noted, again)
	}
	reader.reader.SetArchivedForTest(world.vaultId, nil)
	lifted := reader.searchRevision(t, world)
	if states := reader.reader.Entries(world.vaultId); states[0].State != sidecar.RecordEntryLive || lifted <= noted {
		t.Fatalf("a lifted archive left the revision at %d, from %d, the entry %s", lifted, noted, states[0].State)
	}
}

// An erasure this device runs raises the revision before evs holds it, the entry it names erased. An expiry noted for
// that entry raises it again, the entry reading expired.
func TestRecordReaderErasureAndExpiryNotesRaiseTheSearchRevision(t *testing.T) {
	world := newTestRecordWorld(t)
	reader, entries := testRecordReaderOfNotes(t, world, "expires", "kept")
	read := reader.searchRevision(t, world)
	named := []sidecar.Id{entries[0].EntryId}
	reader.reader.NoteErasedForTest(world.vaultId, named, nil)
	erased := reader.searchRevision(t, world)
	if states := reader.reader.Entries(world.vaultId); states[0].State != sidecar.RecordEntryErased || erased <= read {
		t.Fatalf("an erasure's note left the revision at %d, from %d, the entry %s", erased, read, states[0].State)
	}
	reader.reader.NoteExpiredForTest(world.vaultId, named)
	expired := reader.searchRevision(t, world)
	if states := reader.reader.Entries(world.vaultId); states[0].State != sidecar.RecordEntryExpired || expired <= erased {
		t.Fatalf("an expiry's note left the revision at %d, from %d, the entry %s", expired, erased, states[0].State)
	}
}

// A reader that has read a note of each text, each pushed on its own, and the notes as read.
func testRecordReaderOfNotes(t *testing.T, world *testRecordWorld, texts ...string) (*testRecordReader, []*sidecar.RecordReadEntry) {
	t.Helper()
	record := world.device(true).open()
	for _, text := range texts {
		testRecordAppend(t, record, testRecordNote(nil, text))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	reader := world.newReader(nil, nil)
	entries := reader.sync(t, world)
	if len(entries) != len(texts) {
		t.Fatalf("%d entries of %d notes", len(entries), len(texts))
	}
	return reader, entries
}

// A search view opening beside a sync waits for it to end and sees the log it left, read whole with its new entry,
// never the log halfway; one whose context ends first gives up with that context's error.
func TestRecordReaderSearchViewWaitsOutASync(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	testRecordAppend(t, record, testRecordNote(nil, "one"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	streams := newTestRecordHeldStreams(world.streams.For(world.readerId))
	reader := world.newReader(nil, streams)
	reader.sync(t, world)
	testRecordAppend(t, record, testRecordNote(nil, "two"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	streams.hold(testRecordHoldStream)
	synced := make(chan error, 1)
	go func() { synced <- reader.reader.Sync(t.Context(), world.vaultId) }()
	<-streams.entered
	ended, end := context.WithCancel(t.Context())
	end()
	if _, err := reader.reader.ViewSyncedForTest(ended, world.vaultId); !errors.Is(err, context.Canceled) {
		t.Fatalf("a view whose context ended beside the sync: %v", err)
	}
	type viewed struct {
		view *sidecar.RecordSearchViewForTest
		err  error
	}
	views := make(chan viewed, 1)
	go func() {
		view, err := reader.reader.ViewSyncedForTest(t.Context(), world.vaultId)
		views <- viewed{view: view, err: err}
	}()
	streams.releaseHeld()
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	got := <-views
	if got.err != nil || got.view == nil || !got.view.Complete || got.view.EntryCount != 2 {
		t.Fatalf("the view beside the sync: %+v, %v", got.view, got.err)
	}
}

// A search view opening beside a body fetch waits for it to end, and sees the body it fetched.
func TestRecordReaderSearchViewWaitsOutABodyFetch(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	runId := sidecar.NewId()
	ref := testRecordAppend(t, record, testSessionDraft(&runId, "fetched beside a view"))
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	streams := newTestRecordHeldStreams(world.streams.For(world.readerId))
	reader := world.newReader(nil, streams)
	reader.sync(t, world)
	read := reader.searchRevision(t, world)
	streams.hold(testRecordHoldBody)
	fetched := make(chan error, 1)
	go func() {
		_, err := reader.reader.FetchBodies(t.Context(), world.vaultId, nil)
		fetched <- err
	}()
	<-streams.entered
	type viewed struct {
		view *sidecar.RecordSearchViewForTest
		err  error
	}
	views := make(chan viewed, 1)
	go func() {
		view, err := reader.reader.ViewSyncedForTest(t.Context(), world.vaultId)
		views <- viewed{view: view, err: err}
	}()
	streams.releaseHeld()
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
	got := <-views
	if got.err != nil || got.view == nil || got.view.Revision <= read {
		t.Fatalf("the view beside the fetch: %+v, %v, from revision %d", got.view, got.err, read)
	}
	if entry, ok := reader.reader.Entry(world.vaultId, ref.EntryId); !ok || entry.State != sidecar.RecordEntryLive {
		t.Fatalf("the fetched entry: %+v", entry)
	}
}

// A log read whole stays so while another sync of it runs, with all that was read. That sync's end decides next: a
// failed one leaves the log not whole, and one that reads on makes it whole again.
func TestRecordReaderStreamsStayWholeWhileASyncRuns(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	second := newTestRecordHeldStreams(world.streams.For(world.readerId))
	first := newTestRecordHeldStreams(second)
	reader := world.newReader(nil, first)
	push := func(text string) {
		t.Helper()
		testRecordAppend(t, record, testRecordNote(nil, text))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(when string, pushCount int, whole bool) {
		t.Helper()
		streams, complete := reader.reader.Streams(world.vaultId)
		if len(streams) != 1 || len(streams[0].Pushes) != pushCount || complete != whole {
			t.Fatalf("%s: %d streams, whole %t: %+v", when, len(streams), complete, streams)
		}
	}
	syncHeld := func(streams *testRecordHeldStreams) (end context.CancelFunc, synced chan error) {
		ctx, cancel := context.WithCancel(t.Context())
		synced = make(chan error, 1)
		streams.hold(testRecordHoldStream)
		go func() { synced <- reader.reader.Sync(ctx, world.vaultId) }()
		<-streams.entered
		return cancel, synced
	}
	push("one")
	reader.sync(t, world)
	expect("read once", 1, true)
	push("two")

	end, synced := syncHeld(first)
	expect("while a sync runs", 1, true)
	end()
	if err := <-synced; !errors.Is(err, context.Canceled) {
		t.Fatalf("the ended sync answered %v", err)
	}
	expect("after a failed sync", 1, false)

	end, synced = syncHeld(second)
	defer end()
	expect("while the next sync runs", 1, false)
	second.releaseHeld()
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	expect("read again", 2, true)
}

// While a sync reads a log, a search that waits no more leaves the log out, though all the last sync found stands: what
// this one finds would be missing from an answer that calls itself whole (DESIGN 16.10's coverage; NOTICE-14). A body
// fetch adds no entry, so the search opens beside one.
func TestRecordReaderSearchPastItsWaitLeavesOutALogBeingRead(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	runId := sidecar.NewId()
	push := func(text string) {
		t.Helper()
		testRecordAppend(t, record, testSessionDraft(&runId, text))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	push("one")
	bodies := newTestRecordHeldStreams(world.streams.For(world.readerId))
	streams := newTestRecordHeldStreams(bodies)
	reader := world.newReader(nil, streams)
	expect := func(when string, searched bool) {
		t.Helper()
		if got := reader.reader.SearchedPastTheWaitForTest(t.Context(), world.vaultId); got != searched {
			t.Fatalf("%s: the search opens the log: %t", when, got)
		}
	}
	expect("never read", false)
	reader.sync(t, world)
	expect("read whole", true)

	push("two")
	streams.hold(testRecordHoldStream)
	synced := make(chan error, 1)
	go func() { synced <- reader.reader.Sync(t.Context(), world.vaultId) }()
	<-streams.entered
	if _, complete := reader.reader.Streams(world.vaultId); !complete {
		t.Fatal("a sync under way took back what the last one found")
	}
	expect("while a sync reads", false)
	streams.releaseHeld()
	if err := <-synced; err != nil {
		t.Fatal(err)
	}
	expect("once the sync ended", true)

	bodies.hold(testRecordHoldBody)
	fetched := make(chan error, 1)
	go func() {
		_, err := reader.reader.FetchBodies(t.Context(), world.vaultId, nil)
		fetched <- err
	}()
	<-bodies.entered
	expect("while bodies are fetched", true)
	bodies.releaseHeld()
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
}

// FIND-1. What agents and people write as they work ends no search that is open: a new entry, a body fetched for it, and
// another device's first entry. A new entry that takes an older one's words ends each.
func TestRecordReaderNewEntriesEndNoSearchView(t *testing.T) {
	world := newTestRecordWorld(t)
	device, _ := world.eraserDevice()
	hand := device.handChain()
	device.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{hand.seal("found by a search")}, nil)
	reader := world.newReader(nil, nil)
	entries := reader.sync(t, world)
	if len(entries) != 1 {
		t.Fatalf("%d entries", len(entries))
	}
	revisions := func() (uint64, uint64) {
		t.Helper()
		view, ok := reader.reader.SearchViewRevisionForTest(world.vaultId)
		if !ok {
			t.Fatal("the reader has not read the vault")
		}
		return view, reader.searchRevision(t, world)
	}
	opened, read := revisions()
	stands := func(after string) {
		t.Helper()
		view, grown := revisions()
		if view != opened || grown <= read {
			t.Fatalf("%s left the views at %d, from %d, and the log at %d, from %d", after, view, opened, grown, read)
		}
		read = grown
	}
	device.pushSessionHand([]uint64{2}, []*sidecar.RecordSealedEntry{hand.sealSession("an agent's next step")}, nil, nil, nil)
	if entries := reader.sync(t, world); len(entries) != 2 || entries[1].State != sidecar.RecordEntryDeferred {
		t.Fatalf("after the agent's next step: %v", testSessionStates(entries))
	}
	stands("a new entry")
	if fetched, err := reader.reader.FetchBodies(t.Context(), world.vaultId, nil); err != nil || fetched != 1 {
		t.Fatalf("fetched %d: %v", fetched, err)
	}
	stands("its body")
	other := world.device(true)
	other.pushHand([]uint64{1}, []*sidecar.RecordSealedEntry{other.handChain().seal("from the person's other device")}, nil)
	if entries := reader.sync(t, world); len(entries) != 3 {
		t.Fatalf("%d entries", len(entries))
	}
	stands("another device's first entry")

	erasureId := sidecar.NewId()
	erasure := hand.sealMessage(sidecar.RecordKindErasure, &protocol.ErasureBody{
		ErasureId: erasureId.Bytes(), EntryIds: [][]byte{entries[0].EntryId.Bytes()}, Reason: uint32(sidecar.RecordErasureReasonPerson),
	})
	device.pushHand([]uint64{3}, []*sidecar.RecordSealedEntry{erasure}, nil)
	if entries := reader.sync(t, world); entries[0].State != sidecar.RecordEntryErased {
		t.Fatalf("after the erasure entry: %v", testSessionStates(entries))
	}
	if view, _ := revisions(); view <= opened {
		t.Fatalf("an erasure entry left the views at %d, from %d", view, opened)
	}
}
