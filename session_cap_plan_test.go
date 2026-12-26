//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// A smaller budget can delay an exact plan after it has been saved. It must neither
// release an over-budget prefix nor edit or discard the original plan.
func TestCommunitySessionCapHeldPrefixAndRetry(t *testing.T) {
	world := newTestRecordBodyWorld()
	record := world.record(t, testRecordStore(t))
	record.SetBodyHold(func(Id) bool { return true })
	for _, size := range []int{2048, 1024} {
		if _, err := record.Writer().Append(testRecordBodyDraft(BlobOf(make([]byte, size)))); err != nil {
			t.Fatal(err)
		}
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	logId := world.auth.logId
	held, err := record.writer.heldBodies(logId)
	if err != nil || len(held) != 2 {
		t.Fatalf("held: %d, %v", len(held), err)
	}
	record.SetBodyHold(nil)
	room := held[0].byteCount() + held[1].byteCount()
	record.writer.historyRoom = func(Id) int64 { return room }
	noAnswer := errors.New("no answer")
	world.streams.fails = []error{noAnswer}
	if _, err := record.Writer().Append(testRecordBodyNote()); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); !errors.Is(err, noAnswer) {
		t.Fatalf("missing saved plan: %v", err)
	}
	plan := record.writer.currentPlan(logId)
	if plan == nil || len(plan.Bodies) != 1 || plan.Bodies[0].Counter != held[0].Counter {
		t.Fatalf("expected the oldest fitting body alone: %+v", plan)
	}
	id := plan.PushId
	before := len(world.streams.pushes)
	room = held[0].byteCount()
	if err := record.Flush(t.Context()); !errors.Is(err, errRecordHistoryHeld) {
		t.Fatalf("over-budget retry: %v", err)
	}
	if current := record.writer.currentPlan(logId); current != plan || current.PushId != id || len(world.streams.pushes) != before {
		t.Fatal("a capacity hold changed the outstanding plan")
	}
	room++
	// what a push carries takes its room, as SessionCaps' own count does
	record.writer.historyCommit = func(byteCount int64) { room = max(0, room-byteCount) }
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(world.streams.pushes) != before+1 || len(world.streams.pushes[before].bodies) != 1 {
		t.Fatal("the saved plan did not resume with its original body")
	}
	if left, err := record.HeldBodies(logId); err != nil || len(left) != 1 || left[0] != held[1].Seq {
		t.Fatalf("the rest must wait: %v, %v", left, err)
	}
	// and it goes by itself once there is room for it, with no entry after it
	room = held[1].byteCount() + 1
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if last := world.streams.pushes[len(world.streams.pushes)-1]; len(world.streams.pushes) != before+2 || len(last.entries) != 0 || len(last.bodies) != 1 {
		t.Fatal("the rest did not leave with the room it needs")
	}
}

// An uncertain deposit retries its saved bytes. Capacity can delay that POST across
// restart, but it cannot authorize a fresh signature or a different queue position.
func TestCommunitySessionCapQueuedDepositReplay(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	writer.holder.dropAfterApplying(1)
	refs, err := record.Writer().Append(testRecordBodyDraft(BlobOf([]byte("a queued session part"))))
	if err != nil || len(refs) != 1 || refs[0].Spooled {
		t.Fatalf("append: %+v, %v", refs, err)
	}
	if err := record.Flush(t.Context()); err == nil || len(seen.requests) != 1 {
		t.Fatalf("first POST: %v, %d requests", err, len(seen.requests))
	}
	plan := record.writer.currentPlan(refs[0].LogId)
	if plan == nil || plan.Order == nil || !plan.Deposit {
		t.Fatal("missing durable deposit")
	}
	writer.restart(t)
	writer.holder.comeBack()
	record = queuedRecordDepositor(t, writer, store)
	room := int64(0)
	record.writer.historyRoom = func(Id) int64 { return room }
	if err := writer.test.client.DeliverQueue(t.Context()); err == nil || len(seen.requests) != 1 {
		t.Fatalf("held retry sent a POST: %v, %d requests", err, len(seen.requests))
	}
	// Its own body is already charged in the journal. Even one byte of additional
	// headroom is enough, because this attempt carries no extra held bodies.
	room = 1
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry := writer.requireCommitted(t, plan.Order.QueueId)
	if entry.PushId == nil || *entry.PushId != plan.PushId || len(seen.requests) != 2 || !bytes.Equal(seen.requests[0], seen.requests[1]) {
		t.Fatal("resuming a held deposit changed its signed request")
	}
}

// A held body past one MiB is charged from its small document and released from
// its sealed file. The check and retry must not materialize the whole body.
func TestCommunitySessionCapHeldReleaseWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := newTestRecordBodyWorld()
	store := evsTestDiskStore(t)
	content := testRecordBodyContent(t, store, 6<<20)
	record := world.record(t, store)
	record.SetBodyHold(func(Id) bool { return true })
	if _, err := record.Writer().Append(testRecordBodyDraft(content)); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	record.SetBodyHold(nil)
	record.writer.historyRoom = func(Id) int64 { return 8 << 20 }
	if _, err := record.Writer().Append(testRecordBodyNote()); err != nil {
		t.Fatal(err)
	}
	var flushErr error
	growth := evsHeapGrowthWhile(t, func() { flushErr = record.Flush(t.Context()) })
	if flushErr != nil || len(world.streams.pushes) != 2 || growth > evsTestWorkingSetByteCount {
		t.Fatalf("flush %v, %d pushes, %d live bytes", flushErr, len(world.streams.pushes), growth)
	}
	world.checkBody(t, world.streams.pushes[1], content)
}
