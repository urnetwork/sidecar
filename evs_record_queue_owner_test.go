//go:build !js && !sidecar_page && !ios_extension && !sidecar_http

package sidecar

import "testing"

// Local bookkeeping only. Nothing is connected to a queue loop, store,
// provider, signer, identity, replica, stream transport or delivery.
func testRecordQueueSlot() (*evsQueue, *recordWriter, *RecordEvsStreams) {
	client := &EvsClient{}
	queue := &evsQueue{client: client, wake: make(chan struct{}, 1)}
	writer := &recordWriter{streams: RecordStreamsUnavailable{}, wake: make(chan struct{}, 1)}
	return queue, writer, &RecordEvsStreams{client: client}
}

func testRecordQueuePrepared(t *testing.T) (*evsQueue, *recordWriter, *RecordEvsStreams, *evsRecordQueueOwner) {
	t.Helper()
	queue, writer, streams := testRecordQueueSlot()
	owner, err := queue.reserveRecordWriter(writer)
	if err != nil {
		t.Fatal(err)
	}
	writer.bind(streams, nil)
	if err := owner.preparedFor(writer); err != nil {
		t.Fatal(err)
	}
	return queue, writer, streams, owner
}

func testRecordQueueDone(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func TestRecordQueueOwnerDormant(t *testing.T) {
	queue, writer, streams := testRecordQueueSlot()
	owner, err := queue.reserveRecordWriter(writer)
	if err != nil {
		t.Fatal(err)
	}
	writer.bind(streams, nil)
	captured := queue.recordWriter.Load()
	if captured != nil || writer.boundStreams() != streams || owner.enter(streams) ||
		owner.activate(writer, streams) != ErrRecordStreamsUnavailable {
		t.Fatal("published before preparation")
	}
	_, other, _ := testRecordQueueSlot()
	if owner.preparedFor(other) != ErrRecordStreamsUnavailable || owner.preparedFor(writer) != nil ||
		owner.activate(other, streams) != ErrRecordStreamsUnavailable ||
		owner.activate(writer, &RecordEvsStreams{client: queue.client}) != ErrRecordStreamsUnavailable ||
		queue.recordWriter.Load() != nil || len(queue.wake) != 0 || len(writer.wake) != 0 {
		t.Fatal("wrong owner, stream or preparation wake")
	}
	if err := owner.activate(writer, streams); err != nil || captured != nil || queue.recordWriter.Load() != writer ||
		len(queue.wake) != 1 || len(writer.wake) != 1 {
		t.Fatalf("missing activation, error %v", err)
	}
	<-queue.wake
	<-writer.wake
	if owner.activate(writer, streams) != ErrRecordStreamsUnavailable || len(queue.wake) != 0 || len(writer.wake) != 0 {
		t.Fatal("duplicate activation woke delivery")
	}
	if !testRecordQueueDone(owner.stop()) || queue.recordOwner != nil || queue.recordWriter.Load() != nil {
		t.Fatal("idle registration survived stop")
	}
}

func TestRecordQueueOwnerRollback(t *testing.T) {
	queue, writer, streams, owner := testRecordQueuePrepared(t)
	_, replacement, _ := testRecordQueueSlot()
	if other, err := queue.reserveRecordWriter(replacement); err != ErrRecordStreamsUnavailable || other != nil {
		t.Fatal("pending registration was replaced")
	}
	done := owner.stop()
	if !testRecordQueueDone(done) || queue.recordOwner != nil || queue.recordWriter.Load() != nil ||
		owner.activate(writer, streams) != ErrRecordStreamsUnavailable || len(queue.wake) != 0 || len(writer.wake) != 0 {
		t.Fatal("rollback published or woke a pending writer")
	}
	next, err := queue.reserveRecordWriter(replacement)
	if err != nil {
		t.Fatal(err)
	}
	replacement.bind(streams, nil)
	if next.preparedFor(replacement) != nil || next.activate(replacement, streams) != nil {
		t.Fatal("could not prepare the replacement")
	}
	<-queue.wake
	writer.bind(streams, nil)
	queue.installRecordWriter(writer)
	if owner.stop() != done || queue.recordOwner != next || queue.recordWriter.Load() != replacement ||
		len(queue.wake) != 0 || len(writer.wake) != 0 {
		t.Fatal("stale release or rebind affected the replacement")
	}
	next.stop()
}

func TestRecordQueueOwnerBind(t *testing.T) {
	first, loaded, initial := testRecordQueueSlot()
	loaded.loaded = true
	if token, err := first.reserveRecordWriter(loaded); token != nil || err != ErrRecordStreamsUnavailable ||
		loaded.privateQueue != nil || first.recordOwner != nil {
		t.Fatal("claimed a writer that had already loaded")
	}
	_, early, _ := testRecordQueueSlot()
	before, err := first.reserveRecordWriter(early)
	if err != nil {
		t.Fatal(err)
	}
	early.bind(initial, nil)
	early.bind(initial, nil)
	if before.preparedFor(early) != ErrRecordStreamsUnavailable || !testRecordQueueDone(before.done) ||
		first.recordWriter.Load() != nil || len(first.wake) != 0 || len(early.wake) != 0 {
		t.Fatal("an extra binding before preparation published a writer")
	}
	queue, writer, streams, owner := testRecordQueuePrepared(t)
	writer.bind(streams, nil)
	if !testRecordQueueDone(owner.done) || owner.activate(writer, streams) != ErrRecordStreamsUnavailable ||
		len(queue.wake) != 0 || queue.recordWriter.Load() != nil {
		t.Fatal("a repeated binding kept a stale reservation")
	}
	other, fresh, _ := testRecordQueueSlot()
	candidate, err := other.reserveRecordWriter(fresh)
	if err != nil {
		t.Fatal(err)
	}
	fresh.bind(streams, nil)
	if !testRecordQueueDone(candidate.done) || candidate.preparedFor(fresh) != ErrRecordStreamsUnavailable ||
		other.recordOwner != nil || other.recordWriter.Load() != nil || len(other.wake) != 0 {
		t.Fatal("a different client's streams remained eligible")
	}
}

func TestRecordQueueOwnerDrain(t *testing.T) {
	queue, writer, streams, owner := testRecordQueuePrepared(t)
	if err := owner.activate(writer, streams); err != nil {
		t.Fatal(err)
	}
	captured := queue.recordWriter.Load()
	if captured != writer || !owner.enter(streams) || !owner.enter(streams) {
		t.Fatal("missing admitted work")
	}
	// Stop inside an admission. The outer and nested calls own separate
	// releases. A writer observed before stop cannot re-enter afterward.
	done := owner.stop()
	if testRecordQueueDone(done) || queue.recordWriter.Load() != nil || captured.privateQueue.enter(streams) {
		t.Fatal("late admission or early completion")
	}
	_, replacement, _ := testRecordQueueSlot()
	if other, err := queue.reserveRecordWriter(replacement); err != ErrRecordStreamsUnavailable || other != nil {
		t.Fatal("reused an undrained registration")
	}
	owner.leave()
	if testRecordQueueDone(done) || owner.stop() != done {
		t.Fatal("lost the outer call or completion identity")
	}
	owner.leave()
	if !testRecordQueueDone(done) || queue.recordOwner != nil {
		t.Fatal("last admission did not complete retirement")
	}
}

func TestRecordQueueOwnerReplacement(t *testing.T) {
	for _, active := range []bool{false, true} {
		queue, writer, streams, owner := testRecordQueuePrepared(t)
		if active {
			if owner.activate(writer, streams) != nil || !owner.enter(streams) {
				t.Fatal("missing active call")
			}
			<-queue.wake
		}
		_, first, _ := testRecordQueueSlot()
		queue.installRecordWriter(first)
		done := owner.stop()
		if queue.recordWriter.Load() != first || len(queue.wake) != 1 || owner.enter(streams) ||
			testRecordQueueDone(done) == active || owner.activate(writer, streams) != ErrRecordStreamsUnavailable {
			t.Fatal("ordinary replacement lost ownership or drain state")
		}
		<-queue.wake
		_, second, _ := testRecordQueueSlot()
		queue.installRecordWriter(second)
		if active {
			owner.leave()
		}
		_, fresh, _ := testRecordQueueSlot()
		if token, err := queue.reserveRecordWriter(fresh); token != nil || err != ErrRecordStreamsUnavailable ||
			!testRecordQueueDone(done) || queue.recordWriter.Load() != second || len(queue.wake) != 1 {
			t.Fatal("late cleanup or reservation displaced an ordinary writer")
		}
	}
}

// Keep an independent synthetic generation reference so no scratch
// cleanup participates. Retirement stops the queue without using its
// completion as a signal that the generation has drained.
func TestRecordQueueOwnerGeneration(t *testing.T) {
	queue, writer, streams, owner := testRecordQueuePrepared(t)
	g := &recordPayloadGeneration{refs: 2, writerQueue: owner, done: make(chan struct{})}
	if owner.activate(writer, streams) != nil || !owner.enter(streams) {
		t.Fatal("missing synthetic admission")
	}
	if err := g.close(); err != nil || !g.retired || queue.recordWriter.Load() != nil ||
		testRecordQueueDone(owner.done) || g.refs != 1 {
		t.Fatalf("incumbent was not retired independently, error %v", err)
	}
	owner.leave()
	if !testRecordQueueDone(owner.done) || testRecordQueueDone(g.done) || g.close() != nil || g.refs != 1 {
		t.Fatal("queue and generation completion were conflated")
	}
}
