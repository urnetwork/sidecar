//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Joins to a waiting change (evs_queue_join.go; evs_queue.go's join row; QD-1885) on evs_queue_test.go's writer D,
// whose store the holder serves and leaves as a test says:
//
//	push     a new path joins a waiting change with its own base and a second write of it takes its place: one change,
//	         its paths read back from the queue as last joined, the replaced content out of the cache, and once the
//	         holder is back one push carries the change's paths, the change made behind it delivered after
//	when     a change a delivery round has picked, one with an attempt sent, one still filling and one a foreground
//	         caller owns take no join, nor does any change take a removal; let go, the picked change takes one
//	kill     a kill before the joined writes' content is kept, or after it and before the joined record is written,
//	         leaves the change as it was: the next load drops the joining content and clears the record, and the
//	         change delivers its own paths, a later join going in
//
// The holder is evs_queue_test.go's stand-in. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
)

// Joins a write of content at path to change queueId, held to base where the change does not write path.
func (self *evsQueueTestWriter) join(t *testing.T, queueId Id, path string, content []byte, base *uint64) (*EvsQueued, error) {
	t.Helper()
	self.server.know(path)
	write := &evsQueueWrite{Path: path, IfVersion: base}
	var source BlobSource
	if content == nil {
		write.Remove = true
	} else {
		source = bytes.NewReader(content)
	}
	queue := self.test.client.writeQueue()
	queue.lock.Lock()
	defer queue.lock.Unlock()
	if err := queue.loadWithLock(); err != nil {
		t.Fatal(err)
	}
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	target := self.waitingRecordWithLock(t, queue, store, queueId)
	return queue.joinWithLock(store, target, []*evsQueueWrite{write}, []BlobSource{source})
}

// Change queueId's waiting record as it is kept; the caller holds the queue's lock.
func (self *evsQueueTestWriter) waitingRecordWithLock(t *testing.T, queue *evsQueue, store SidecarStore, queueId Id) *evsQueueRecord {
	t.Helper()
	entries, err := store.List(evsQueueWaitingPrefix)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		record, err := queue.readRecord(store, entry.Name)
		if err != nil {
			t.Fatal(err)
		}
		if record.QueueId == queueId {
			return record
		}
	}
	t.Fatalf("change %s does not wait", queueId)
	return nil
}

// Change queueId's waiting record as it is kept.
func (self *evsQueueTestWriter) waitingRecord(t *testing.T, queueId Id) *evsQueueRecord {
	t.Helper()
	queue := self.test.client.writeQueue()
	queue.lock.Lock()
	defer queue.lock.Unlock()
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	return self.waitingRecordWithLock(t, queue, store, queueId)
}

// Fails t unless content's chunks are out of the cache.
func (self *evsQueueTestWriter) requireContentGone(t *testing.T, what string, queueId Id, content *evsQueueContent) {
	t.Helper()
	client := self.test.client
	if _, err := client.writeQueue().contentBlob(self.world.repoId, queueId, content, client.newBlobBudget()); !errors.Is(err, ErrEvsQueueContent) {
		t.Fatalf("%s reads back: %v", what, err)
	}
}

// The path's newest queued content, which must be change queueId's.
func (self *evsQueueTestWriter) requireQueuedRead(t *testing.T, path string, queueId Id, content []byte) {
	t.Helper()
	out := &bytes.Buffer{}
	info, err := self.repo.ReadQueued(context.Background(), &EvsReadArgs{Path: path, NoWait: true}, out)
	if err != nil || info.Queued == nil || info.Queued.QueueId != queueId || !bytes.Equal(out.Bytes(), content) {
		t.Fatalf("%s queued reads %q, %+v, %v; want %q of %s", path, out.Bytes(), info, err, content, queueId)
	}
}

// The push row (see the file header).
func TestEvsQueueJoinedWritesGoInTheWaitingChangesPush(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	writer.commit(t, "join/seed.txt", []byte("seed"))
	writer.holder.goAway()
	targetId := writer.queue(t, "join/entry.txt", []byte("entry"), 1, nil)
	behindId := writer.queue(t, "join/other.txt", []byte("other"), 2, nil)

	absent := uint64(0)
	first, err := writer.join(t, targetId, "join/record.txt", []byte("queued"), &absent)
	if err != nil || first.QueueId != targetId || first.Count != 2 {
		t.Fatalf("the first join %+v: %v", first, err)
	}
	writer.requireQueuedRead(t, "join/record.txt", targetId, []byte("queued"))
	replaced := writer.waitingRecord(t, targetId).Writes[1].Content
	// the second write of the path takes the first's place, under the base the first joined with
	second, err := writer.join(t, targetId, "join/record.txt", []byte("sent"), nil)
	if err != nil || second.QueueId != targetId || second.Count != 2 {
		t.Fatalf("the second join %+v: %v", second, err)
	}
	record := writer.waitingRecord(t, targetId)
	paths := []string{}
	for _, write := range record.Writes {
		paths = append(paths, write.Path)
	}
	if !slices.Equal(paths, []string{"join/entry.txt", "join/record.txt"}) || record.Writes[1].IfVersion == nil || *record.Writes[1].IfVersion != 0 {
		t.Fatalf("the joined change writes %v, the record's base %v", paths, record.Writes[1].IfVersion)
	}
	if len(record.Joining) != 0 || len(record.Released) != 0 {
		t.Fatalf("a join left %d joining and %d released", len(record.Joining), len(record.Released))
	}
	if entry := writer.entry(t, targetId); !slices.Equal(entry.Paths, paths) || client.QueueCount() != 2 {
		t.Fatalf("the change's entry %+v, %d waiting", entry, client.QueueCount())
	}
	writer.requireQueuedRead(t, "join/record.txt", targetId, []byte("sent"))
	writer.requireQueuedRead(t, "join/entry.txt", targetId, []byte("entry"))
	writer.requireContentGone(t, "the replaced content", targetId, replaced)

	writer.holder.comeBack()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, targetId, behindId)
	if entry := writer.requireCommitted(t, targetId); len(entry.PathVersions) != 2 {
		t.Fatalf("the joined change committed %+v", entry)
	}
	writer.requireRead(t, "join/entry.txt", []byte("entry"))
	writer.requireRead(t, "join/record.txt", []byte("sent"))
	writer.requireRead(t, "join/other.txt", []byte("other"))
}

// The when row (see the file header).
func TestEvsQueueJoinTakesOnlyAChangeNoDeliveryHolds(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.holder.goAway()
	targetId := writer.queue(t, "join/entry.txt", []byte("entry"), 1, nil)
	queue := client.writeQueue()
	source, err := client.queueSource(client.http.currentEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	absent := uint64(0)

	picked, err := queue.pick(&source)
	if err != nil || picked == nil || picked.QueueId != targetId {
		t.Fatalf("the round's pick %+v: %v", picked, err)
	}
	if _, err := writer.join(t, targetId, "join/record.txt", []byte("queued"), &absent); !errors.Is(err, ErrEvsQueueInvalid) {
		t.Fatalf("a join of a picked change: %v", err)
	}
	if entry := writer.entry(t, targetId); !slices.Equal(entry.Paths, []string{"join/entry.txt"}) {
		t.Fatalf("a refused join wrote %v", entry.Paths)
	}
	queue.release()

	record := writer.waitingRecord(t, targetId)
	func() {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		for what, change := range map[string]func(record *evsQueueRecord){
			"an attempt sent": func(record *evsQueueRecord) { record.Attempts = []*evsQueueAttempt{{PushId: evsTestId("sent")}} },
			"still filling":   func(record *evsQueueRecord) { record.Filling = true },
			"another kind":    func(record *evsQueueRecord) { record.Kind = EvsQueueKindDeposit },
			"ended":           func(record *evsQueueRecord) { record.State = EvsQueueCommitted },
		} {
			changed := *record
			change(&changed)
			if queue.joinableWithLock(&changed) {
				t.Fatalf("a change %s takes a join", what)
			}
		}
		foreground := queue.foreground
		queue.foreground = map[Id]bool{targetId: true}
		if queue.joinableWithLock(record) {
			t.Fatal("a change a foreground caller owns takes a join")
		}
		queue.foreground = foreground
		if !queue.joinableWithLock(record) {
			t.Fatal("a waiting change takes no join")
		}
	}()
	if _, err := writer.join(t, targetId, "join/entry.txt", nil, nil); !errors.Is(err, ErrEvsQueueInvalid) {
		t.Fatalf("a removal joined: %v", err)
	}
	if joined, err := writer.join(t, targetId, "join/record.txt", []byte("queued"), &absent); err != nil || joined.QueueId != targetId {
		t.Fatalf("a join once the round let go %+v: %v", joined, err)
	}
}

// The kill row (see the file header), at each of the join's kill points.
func TestEvsQueueJoinAKillCutShortLeavesTheChangeAsItWas(t *testing.T) {
	for _, point := range []string{"join", "joined"} {
		writer := newEvsQueueTestWriter(t)
		ctx := context.Background()
		writer.holder.goAway()
		targetId := writer.queue(t, "join/entry.txt", []byte("entry"), 1, nil)
		writer.test.client.writeQueue().killAt = func(got string) error {
			if got == point {
				return errors.New("killed")
			}
			return nil
		}
		absent := uint64(0)
		if _, err := writer.join(t, targetId, "join/record.txt", evsTestContent("lost", 4000), &absent); !errors.Is(err, errEvsQueueKilled) {
			t.Fatalf("%s: a join killed: %v", point, err)
		}
		staged := writer.waitingRecord(t, targetId)
		if len(staged.Joining) != 1 || staged.Joining[0].Path != "join/record.txt" || len(staged.Writes) != 1 {
			t.Fatalf("%s: the kill left %d joining, %d writes", point, len(staged.Joining), len(staged.Writes))
		}

		writer.restart(t)
		client := writer.test.client
		if entry := writer.entry(t, targetId); !slices.Equal(entry.Paths, []string{"join/entry.txt"}) || client.QueueCount() != 1 {
			t.Fatalf("%s: after the kill the change writes %v, %d waiting", point, entry.Paths, client.QueueCount())
		}
		if settled := writer.waitingRecord(t, targetId); len(settled.Joining) != 0 || len(settled.Released) != 0 {
			t.Fatalf("%s: the load left %d joining and %d released", point, len(settled.Joining), len(settled.Released))
		}
		writer.requireContentGone(t, point+": the joining content", targetId, staged.Joining[0].Content)
		writer.requireQueuedRead(t, "join/entry.txt", targetId, []byte("entry"))
		out := &bytes.Buffer{}
		if _, err := writer.repo.ReadQueued(ctx, &EvsReadArgs{Path: "join/record.txt", NoWait: true}, out); !errors.Is(err, ErrEvsHolderOffline) {
			t.Fatalf("%s: the lost join's path reads %v", point, err)
		}

		// the caller, who heard nothing, writes again, and it joins
		if joined, err := writer.join(t, targetId, "join/record.txt", []byte("kept"), &absent); err != nil || joined.QueueId != targetId {
			t.Fatalf("%s: the join again %+v: %v", point, joined, err)
		}
		writer.holder.comeBack()
		if err := client.DeliverQueue(ctx); err != nil {
			t.Fatal(err)
		}
		writer.requireCommittedOnceInOrder(t, targetId)
		writer.requireRead(t, "join/entry.txt", []byte("entry"))
		writer.requireRead(t, "join/record.txt", []byte("kept"))
	}
}
