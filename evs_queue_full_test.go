//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A queued change that meets a full store (evs_queue_deliver.go's outcomes row; §11.13.1's refusal row): it stays with
// its content, uncounted and with no attempt open, until the holder has room, across a restart; a removal behind it
// goes ahead where it touches no path a change before it names, since a full store takes removals.

package sidecar

import (
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Refuses the next count pushes as a held store does at limitKey.
func (self *evsQueueTestWriter) refuseForRoom(limitKey string, count int) {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	for range count {
		self.server.pushRefusals = append(self.server.pushRefusals, &evsTestRefusal{
			status: http.StatusForbidden,
			reply: &protocol.EvsRefusalReply{
				Code:  protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT,
				Quota: &protocol.EvsQuotaRefusal{LimitKey: limitKey, Limit: 10, Used: 10},
			},
		})
	}
}

// At the cap and within the disk's reserve alike, a change made while the holder was away waits past
// QueueFailureCount refusals and a restart, and lands once, with what follows it, when there is room.
func TestEvsQueueWaitsOutAFullStore(t *testing.T) {
	for _, limitKey := range []string{"store_cap", "store_disk"} {
		writer := newEvsQueueTestWriter(t)
		writer.test.client.settings.QueueFailureCount = 2
		writer.commit(t, "full/seed.txt", []byte("seed"))
		writer.holder.goAway()
		firstId := writer.queue(t, "full/a.txt", []byte("made while away"), 1, nil)
		secondId := writer.queue(t, "full/b.txt", []byte("made after it"), 2, nil)
		writer.holder.comeBack()
		for round := range 4 {
			writer.refuseForRoom(limitKey, 1)
			if err := writer.test.client.DeliverQueue(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
				t.Fatalf("%s, round %d: %v", limitKey, round, err)
			}
			if round == 1 {
				writer.restart(t)
				writer.test.client.settings.QueueFailureCount = 2
			}
		}
		waiting, err := writer.test.client.QueueWaiting(true)
		if err != nil || len(waiting) != 2 || waiting[0].QueueId != firstId || waiting[1].QueueId != secondId {
			t.Fatalf("%s: the changes kept while the store is full: %+v, %v", limitKey, waiting, err)
		}
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("%s: once there is room: %v", limitKey, err)
		}
		writer.requireCommittedOnceInOrder(t, firstId, secondId)
		writer.requireRead(t, "full/a.txt", []byte("made while away"))
		writer.requireRead(t, "full/b.txt", []byte("made after it"))
	}
}

// Another refusal under the same code, a plan's quota, still ends the change with its code.
func TestEvsQueueEndsAChangeRefusedByAPlansQuota(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "full/seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "full/a.txt", []byte("a"), 1, nil)
	writer.holder.comeBack()
	writer.refuseForRoom("evs_file_size", 1)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entry := writer.entry(t, queueId); entry.State != EvsQueueRefused || entry.Code != "QUOTA_LIMIT" {
		t.Fatalf("a change past another limit: %+v", entry)
	}
}

// The person frees room from the device whose own change waits for it: the removal of another path lands first, the
// removal of the waiting change's path stays behind it, and the change lands after.
func TestEvsQueueRemovalGoesPastAChangeWaitingForRoom(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "full/old.txt", []byte("large and old"))
	writer.holder.goAway()
	waitingId := writer.queue(t, "full/new.txt", []byte("waits for room"), 1, nil)
	removalId := writer.queue(t, "full/old.txt", nil, 2, nil)
	ownRemovalId := writer.queue(t, "full/new.txt", nil, 3, nil)
	writer.holder.comeBack()
	writer.refuseForRoom("store_cap", 1)
	if err := client.DeliverQueue(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
		t.Fatalf("the round at the cap: %v", err)
	}
	writer.requireCommitted(t, removalId)
	if _, _, err := writer.read(t, "full/old.txt"); !errors.Is(err, ErrEvsPathAbsent) {
		t.Fatalf("the removed path: %v", err)
	}
	waiting, err := client.QueueWaiting(true)
	if err != nil || len(waiting) != 2 || waiting[0].QueueId != waitingId || waiting[1].QueueId != ownRemovalId {
		t.Fatalf("what waits for room: %+v, %v", waiting, err)
	}
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, removalId, waitingId, ownRemovalId)
}

// The same where the store moved whole to another holder while both waited: the removal still goes ahead there.
func TestEvsQueueRemovalGoesPastInAStoreThatMovedWhole(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "full/old.txt", []byte("large and old"))
	writer.holder.goAway()
	waitingId := writer.queue(t, "full/new.txt", []byte("waits for room"), 1, nil)
	removalId := writer.queue(t, "full/old.txt", nil, 2, nil)
	writer.holder.holderId = evsTestId("the next holder")
	writer.hold(t)
	writer.holder.comeBack()
	writer.refuseForRoom("store_cap", 1)
	if err := client.DeliverQueue(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
		t.Fatalf("the round at the cap: %v", err)
	}
	writer.requireCommitted(t, removalId)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, removalId, waitingId)
}
