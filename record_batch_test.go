//go:build !sidecar_http

// record_batch.go's push loop: a batch cut at 64 entries and the rest sent after PushCoalesce on the fake clock, a
// push's slot object holding each of its entries' key and salt at the entry's key_index, and a push refused 412
// GATE_CLOSED built again under new push and slot ids around the same signed bytes. External, as
// record_writer_test.go.

package sidecar_test

import (
	"bytes"
	"context"
	"fmt"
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
