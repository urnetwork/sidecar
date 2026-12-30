//go:build !sidecar_http

// record_batch.go's push loop: a batch cut at 64 entries and the rest sent after PushCoalesce on the fake clock, a
// push's slot object holding each of its entries' key and salt at the entry's key_index, and a push refused 412
// GATE_CLOSED built again under new push and slot ids around the same signed bytes, and a path epoch that moves under a
// push costing its flush a new plan and no failure. External, as record_writer_test.go.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How long a test waits for a writer's loop, which does what it can at once on the fake clock.
var testRecordWaitTimeout = sidecar.ScaledForTest(30 * time.Second)

// Waits until the loop has done what it can and waits on the world's clock, whose only timer it then holds.
func (self *testRecordWorld) awaitLoop() {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), testRecordWaitTimeout)
	defer cancel()
	if err := self.clock.AwaitTimers(ctx, 1); err != nil {
		self.t.Fatalf("the writer's loop never waited on the clock: %v", err)
	}
}

// Waits for a commit's notice, failing the test when none comes in time.
func testRecordAwaitCommit(t *testing.T, commits chan struct{}) {
	t.Helper()
	select {
	case <-commits:
	case <-time.After(testRecordWaitTimeout):
		t.Fatal("no commit came")
	}
}

// §16.8's batch row on the loop itself: 64 entries go in one push as soon as they wait, and a 65th waits for
// PushCoalesce, a timer on the fake clock, then goes alone.
func TestRecordBatchCutsAt64EntriesAndAfterTheCoalesceWait(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	commits := make(chan struct{}, 64)
	unsubscribe := world.streams.For(world.readerId).Subscribe(world.vaultId, func(repoId sidecar.Id) {
		select {
		case commits <- struct{}{}:
		default:
		}
	})
	defer unsubscribe()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		record.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	for index := range 65 {
		testRecordAppend(t, record, testRecordNote(nil, fmt.Sprintf("note %d", index)))
	}
	testRecordAwaitCommit(t, commits)
	stored := world.storedEntries(device.sidecarId)
	if len(stored) != 64 || stored[63].version != 1 {
		t.Fatalf("the first push holds %d entries", len(stored))
	}
	world.awaitLoop()
	world.clock.Advance(device.settings.PushCoalesce)
	testRecordAwaitCommit(t, commits)
	stored = world.storedEntries(device.sidecarId)
	if len(stored) != 65 || stored[64].version != 2 || stored[64].header.GetSeq() != 65 {
		t.Fatalf("after the wait the stream holds %d entries", len(stored))
	}
}

// A person's device seals on while it sends, as an agent's run does. An entry sealed once its log was sent is not that
// flush's, which sent everything it was called for: it answers nil, the entry stays queued, and the next one sends it.
// The flush answered "still has entries to send" for it, and a program's finish or an erasure stopped for nothing
// (TestE2eUserBot13).
func TestRecordFlushLeavesWhatIsSealedWhileItSends(t *testing.T) {
	world := newTestTeamWorld(t)
	laptop := world.device(true)
	repo := world.fixture.Repos[world.teamRecordId]
	repo.Readers, repo.Writers = append(repo.Readers, laptop.sidecarId), append(repo.Writers, laptop.sidecarId)
	if err := world.streams.Grant(world.teamRecordId, laptop.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	world.publish()
	record := laptop.open()
	// her request goes to her vault and to the team record, so each waits in two logs
	file := func(address string) {
		request := testRecordParsedRequest(t, world.approvalRequest(laptop, testRecordDnsSet(t, address).Bytes, "set it", nil))
		if _, err := record.Approvals().FileRequest(request); err != nil {
			t.Error(err)
		}
	}
	// how many requests evs holds of the two logs
	held := func() int {
		count := 0
		for _, logId := range []sidecar.Id{world.vaultId, world.teamRecordId} {
			versions, err := world.streams.For(laptop.sidecarId).ReadStream(t.Context(), logId, laptop.sidecarId, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, version := range versions {
				count += len(version.Entries)
			}
		}
		return count
	}
	before := held()
	file("198.51.100.7")
	// the second log's push finds the first log sent already, and seals one more entry for each
	pushedRepoIds := map[sidecar.Id]bool{}
	laptop.tap.pushing = func(repoId sidecar.Id) {
		if pushedRepoIds[repoId] = true; len(pushedRepoIds) == 2 {
			laptop.tap.pushing = nil
			file("198.51.100.8")
		}
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatalf("a flush that sent all it was called for: %v", err)
	}
	if count := held() - before; count != 3 {
		t.Fatalf("evs holds %d entries after the flush, not the first request's two and the second log's one", count)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count := held() - before; count != 4 {
		t.Fatalf("evs holds %d entries after the next flush, not both requests in both logs", count)
	}
}

// A device's streams before the key of one repo came to it: a read of its own stream there is refused as gkm's client
// refuses it.
type testRecordUnkeyedStreams struct {
	sidecar.RecordStreams

	repoId sidecar.Id
	keyed  bool
}

func (self *testRecordUnkeyedStreams) refusal(repoId sidecar.Id) error {
	if repoId != self.repoId || self.keyed {
		return nil
	}
	return fmt.Errorf("%w: no generation of the repo is held", sidecar.ErrGkmUnavailable)
}

func (self *testRecordUnkeyedStreams) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if err := self.refusal(repoId); err != nil {
		return nil, err
	}
	return self.RecordStreams.Streams(ctx, repoId)
}

func (self *testRecordUnkeyedStreams) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	if err := self.refusal(repoId); err != nil {
		return nil, err
	}
	return self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

// A phone added to a Team a moment ago has its person's vault and waits for the directory's key. What it files in the
// vault is sent, and the flush says so: it answered "gkm unavailable" for the directory, where nothing waited, so an
// answer that had landed read as one that had not (TestE2eUserPar1). A note for the directory does wait, and is said.
func TestRecordFlushIsNotHeldByALogWhoseKeyIsAwaited(t *testing.T) {
	world := newTestRecordWorld(t)
	phone := world.device(true)
	directoryId, err := world.streams.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	world.fixture.Repos[directoryId] = &sidecartest.FakeRecordRepoAuth{Writers: []sidecar.Id{phone.sidecarId}}
	world.fixture.Logs = &sidecar.RecordLogIds{Team: true, DirectoryId: &directoryId}
	if err := world.streams.Grant(directoryId, phone.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	world.publish()
	record := phone.cold()
	streams := &testRecordUnkeyedStreams{RecordStreams: phone.tap, repoId: directoryId}
	record.Bind(streams, nil)
	if err := record.PrepareDirectWrites(t.Context()); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Fatalf("the directory's stream was read without its key: %v", err)
	}
	runId := sidecar.NewId()
	world.runs.StartRun(runId)
	if refs := testRecordAppendAll(t, record, testTeamRunDrafts(&runId)[0]); len(refs) != 1 || refs[0].Spooled || refs[0].LogId != world.vaultId {
		t.Fatalf("the vault did not take the run: %+v", refs)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatalf("a flush that sent all there was: %v", err)
	}
	if stored := world.storedEntries(phone.sidecarId); len(stored) != 1 {
		t.Fatalf("the vault holds %d entries of the phone's, want one", len(stored))
	}

	if refs := testRecordAppendAll(t, record, testRecordNote(&runId, "a note to the team")); len(refs) == 0 || !refs[0].Spooled {
		t.Fatalf("a note was sealed for a log whose stream was not read: %+v", refs)
	}
	if err := record.Flush(t.Context()); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Fatalf("a flush that left the note behind answered %v", err)
	}
	streams.keyed = true
	if err := record.Flush(t.Context()); err != nil {
		t.Fatalf("the flush once the key came: %v", err)
	}
	versions, err := world.streams.For(phone.sidecarId).ReadStream(t.Context(), directoryId, phone.sidecarId, 0)
	if err != nil || len(versions) != 1 || len(versions[0].Entries) != 1 {
		t.Fatalf("the directory holds %d versions of the phone's, want one of one note: %v", len(versions), err)
	}
}

// A push's one slot object holds 64 rows, each its entry's key || salt at the key_index the entry names, which opens
// that entry's body; wrapped at 104 B a row, the object stays inside 8 KiB.
func TestRecordBatchSlotObjectHoldsEachEntrysKey(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	for index := range 64 {
		testRecordAppend(t, record, testRecordNote(nil, fmt.Sprintf("note %d", index)))
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	stored := world.storedEntries(device.sidecarId)
	if len(stored) != 64 {
		t.Fatalf("%d entries", len(stored))
	}
	seen := map[uint32]bool{}
	for index, item := range stored {
		if item.version != 1 || item.slotId != stored[0].slotId || seen[item.keyIndex] || item.body == nil {
			t.Fatalf("entry %d: version %d, slot %s, key_index %d", index, item.version, item.slotId, item.keyIndex)
		}
		seen[item.keyIndex] = true
	}
	slot, err := world.streams.For(world.readerId).ReadSlot(t.Context(), world.vaultId, stored[0].slotId)
	if err != nil {
		t.Fatal(err)
	}
	if len(slot.Rows) != 64 {
		t.Fatalf("the slot object holds %d rows", len(slot.Rows))
	}
	for _, row := range slot.Rows {
		if len(row.Row) != sidecar.RecordSlotRowByteCount {
			t.Fatalf("a row of %d bytes", len(row.Row))
		}
	}
	// a row wrapped under fek_g: its nonce and tag besides
	if wrapped := len(slot.Rows) * (sidecar.RecordSlotRowByteCount + 24 + 16); 8*1024 < wrapped {
		t.Errorf("a full slot object wraps to %d bytes", wrapped)
	}
}

// A push refused 412 GATE_CLOSED spends its push id: the next attempt is a new push id and slot id, with new rows, and
// the very same signed headers and sealed bodies, since key_slot_id and key_index lie outside the signed header.
func TestRecordBatchRebuildAfterGateClosedDrawsNewIdsAndSignsNothing(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	testRecordAppend(t, record, testRecordNote(nil, "one"))
	testRecordAppend(t, record, testRecordNote(nil, "two"))
	world.streams.SetGateClosed(world.vaultId, true)
	err := record.Flush(t.Context())
	if code, ok := sidecar.RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED {
		t.Fatalf("a closed gate: %v", err)
	}
	world.streams.SetGateClosed(world.vaultId, false)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if count := device.tap.pushCount(); count != 2 {
		t.Fatalf("%d pushes", count)
	}
	refused, rebuilt := device.tap.pushes[0], device.tap.pushes[1]
	if refused.PushId == rebuilt.PushId || refused.SlotId == rebuilt.SlotId {
		t.Fatal("the rebuilt push kept a spent id")
	}
	for index := range refused.Entries {
		before := &protocol.RecordEntry{}
		after := &protocol.RecordEntry{}
		if err := proto.Unmarshal(recordEvsWorldEntryBytes(t, refused.Entries[index]), before); err != nil {
			t.Fatal(err)
		}
		if err := proto.Unmarshal(recordEvsWorldEntryBytes(t, rebuilt.Entries[index]), after); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(before.GetHeader(), after.GetHeader()) || !bytes.Equal(before.GetSealedBody(), after.GetSealedBody()) {
			t.Errorf("entry %d was sealed or signed again", index)
		}
		if !bytes.Equal(after.GetKeySlotId(), rebuilt.SlotId[:]) {
			t.Errorf("entry %d names slot %x, not the rebuilt push's", index, after.GetKeySlotId())
		}
	}
	if got := testRecordTexts(t, world.storedEntries(device.sidecarId)); len(got) != 2 {
		t.Fatalf("the stream holds %v", got)
	}
}

// A path epoch that moves under a push, or while its plan was read, refuses nothing of what the push carries: the same flush
// plans it again under new ids, so whoever waits for an entry to land is told of no failure. The removal of an import meets
// this, since it writes its entry while its enclave's removal maps the vault. A ref whose epoch moves at every try ends as
// an error, and the entry still goes later.
func TestRecordLandsPastAPathEpochThatMovesUnderItsPush(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	refused := &sidecar.RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH}
	land := func(text string) error {
		return record.Land(t.Context(), []*sidecar.RecordEntryRef{testRecordAppend(t, record, testRecordNote(nil, text))})
	}
	device.tap.refuseNext(refused)
	if err := land("one"); err != nil {
		t.Fatalf("a cut-over under a push: %v", err)
	}
	if count := device.tap.pushCount(); count != 2 || device.tap.pushes[0].PushId == device.tap.pushes[1].PushId ||
		device.tap.pushes[0].SlotId == device.tap.pushes[1].SlotId {
		t.Fatalf("%d pushes, or the second kept a spent id", count)
	}
	// a plan overtaken before anything of it was sent, and then its push
	device.tap.refuseNext(sidecar.ErrEvsPlanEpochMovedForTest, refused)
	if err := land("two"); err != nil {
		t.Fatalf("a cut-over while a plan was read: %v", err)
	}
	if count := device.tap.pushCount(); count != 5 || device.tap.pushes[2].PushId != device.tap.pushes[3].PushId ||
		device.tap.pushes[3].PushId == device.tap.pushes[4].PushId {
		t.Fatalf("%d pushes, or a plan that was never sent lost its id, or a refused one kept it", count)
	}
	device.tap.refuseNext(slices.Repeat([]error{refused}, 100)...)
	if err := land("three"); !errors.Is(err, sidecar.ErrRecordNotLanded) {
		t.Fatalf("a ref that moves at every try: %v", err)
	}
	if count := device.tap.pushCount(); count != 14 {
		t.Fatalf("%d pushes after a ref that moves at every try", count)
	}
	// a start sends what waits before it signs anything, and passes the same cut-over
	device.tap.refuseNext(refused)
	device.open()
	if count := device.tap.pushCount(); count != 16 {
		t.Fatalf("%d pushes after a start", count)
	}
	if got := testRecordTexts(t, world.storedEntries(device.sidecarId)); !slices.Equal(got, []string{"one", "two", "three"}) {
		t.Fatalf("the stream holds %v", got)
	}
}
