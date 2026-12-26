//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// evs's 409 to a push over a path that no write of the test names, a parent directory's or an index file's.
func evsQueueTestOvertakenRefusal() *evsTestRefusal {
	return &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{
		Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, Paths: []*protocol.EvsTokenPath{EvsTokenPath{EvsToken{1}}.Proto()},
	}}
}

// evs refuses the next pushes with refusals, in order.
func (self *evsQueueTestWriter) refuseNext(refusals ...*evsTestRefusal) {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.pushRefusals = append(self.server.pushRefusals, refusals...)
}

// Runs race as each of the next count pushes arrives, before the stand-in checks it.
func (self *evsQueueTestWriter) raceNextPushes(count int, race func(nth int)) {
	nth := 0
	var next func()
	next = func() {
		race(nth)
		if nth += 1; nth < count {
			self.server.raceNextPush(next)
		}
	}
	self.server.raceNextPush(next)
}

// Requires change queueId to wait as it was made, with nobody told of a conflict or a refusal.
func (self *evsQueueTestWriter) requireStillWaits(t *testing.T, queueId Id) {
	t.Helper()
	if entry := self.entry(t, queueId); entry.State != EvsQueueWaiting || entry.Code != "" {
		t.Fatalf("a change that only others' paths overtook is %s %s", entry.State, entry.Code)
	}
	status, err := self.test.client.QueueStatus()
	if err != nil || status.Count != 1 || status.Conflicts != 0 || status.Refused != 0 {
		t.Fatalf("the status of a change that waits: %+v, %v", status, err)
	}
	if events := self.test.eventsOf(SidecarEventEvsConflict); len(events) != 0 {
		t.Fatalf("%d evs_conflict events of a change that waits", len(events))
	}
	if record := self.waitingRecord(t, queueId); len(record.Attempts) != 0 || record.Failures != 0 {
		t.Fatalf("a change that evs answered waits with %d attempts and %d failures", len(record.Attempts), record.Failures)
	}
}

// Two other devices make the directories a queued file goes into, one under each plan its delivery makes. The 409s name
// the directories alone, so the change waits, a restart keeps it, and the next round writes it, whether another device
// holds the store or this one took it over. It ended as a conflict for good, its text never sent again.
func TestEvsQueuePlansAChangeAgainWhoseParentsMoved(t *testing.T) {
	for _, own := range []bool{false, true} {
		writer := newEvsQueueTestWriter(t)
		phone := writer.otherWriter(t, "phone")
		writer.commit(t, "seed.txt", []byte("seed"))
		writer.holder.goAway()
		queueId := writer.queue(t, "trip/day/mine.txt", []byte("mine"), 1, nil)
		writer.holder.comeBack()
		if own {
			writer.takeOver(t, writer.holder.genesis)
		}
		others := []string{"trip/theirs.txt", "trip/day/theirs.txt"}
		writer.raceNextPushes(len(others), func(nth int) {
			if _, err := phone.write(t, others[nth], []byte("theirs")); err != nil {
				t.Error(err)
			}
		})
		if err := writer.test.client.DeliverQueue(t.Context()); !evsQueueOvertaken(err) {
			t.Fatalf("own %t: a round overtaken at both its plans: %v", own, err)
		}
		writer.requireStillWaits(t, queueId)
		if !own {
			writer.restart(t)
		}
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("own %t: the next round: %v", own, err)
		}
		writer.requireCommittedOnceInOrder(t, queueId)
		writer.requireRead(t, "trip/day/mine.txt", []byte("mine"))
		for _, path := range others {
			writer.requireRead(t, path, []byte("theirs"))
		}
	}
}

// Another push of the index writer's replaces the slot under each push a delivery makes, of a change held to the version
// this device wrote. The change waits and the next round writes it, on that version still.
func TestEvsQueuePlansAChangeAgainWhoseIndexSlotMoved(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.server.format2 = true
	phone := writer.otherWriter(t, "phone")
	indexPath := indexFileModePrefix + "i1/b/20340/w/aa/" + strings.Repeat("aa", 16) + "/0"
	writer.server.know(indexPath)
	var plans atomic.Int64
	for _, client := range []*EvsClient{writer.test.client, phone.test.client} {
		// a holder's store, which SetFormat2Source never admits
		client.format2Source = func() (bool, bool) { return true, true }
		client.EnableFormat2Reader()
		client.SetWritePlanHook(func(ctx context.Context, plan *EvsWritePlan) error {
			// the index writer's stand-in: its slot in every push, over the version that stands
			writer.world.stateLock.Lock()
			version := uint64(0)
			if state := writer.world.paths[indexPath]; state != nil {
				version = state.newest
			}
			writer.world.stateLock.Unlock()
			plan.addIndexWrites(&EvsPathWrite{
				Path: indexPath, Content: strings.NewReader(fmt.Sprintf("slot %d", plans.Add(1))), IfVersion: &version,
				Options: &EvsWriteOptions{Reserved: EvsReservedIndex},
			})
			return nil
		})
	}
	read := func(path string, want string) {
		t.Helper()
		content := &bytes.Buffer{}
		if _, err := phone.repo.ReadHead(t.Context(), &EvsReadArgs{Path: path, Fresh: true}, content); err != nil || content.String() != want {
			t.Fatalf("%s reads %q, %v; want %q", path, content, err, want)
		}
	}
	first := writer.commit(t, "notes/mine.txt", []byte("first"))
	writer.holder.goAway()
	queueId := writer.queue(t, "notes/mine.txt", []byte("second"), 1, nil)
	writer.holder.comeBack()

	pushes := writer.test.client.settings.PushRebuildCount + 1
	raced := 0
	writer.raceNextPushes(pushes, func(nth int) {
		raced += 1
		if _, err := phone.write(t, fmt.Sprintf("notes/theirs-%d.txt", nth), []byte("theirs")); err != nil {
			t.Error(err)
		}
	})
	if err := writer.test.client.DeliverQueue(t.Context()); !evsQueueOvertaken(err) || raced < pushes {
		t.Fatalf("a round overtaken at %d of its %d pushes: %v", raced, pushes, err)
	}
	writer.requireStillWaits(t, queueId)
	read("notes/mine.txt", "first")
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the next round: %v", err)
	}
	if entry := writer.requireCommitted(t, queueId); entry.PathVersions[0] != first.PathVersion+1 {
		t.Fatalf("the change landed at %d on version %d", entry.PathVersions[0], first.PathVersion)
	}
	read("notes/mine.txt", "second")
}

// The index moves under every plan of more rounds than a failing change is given, after a push that evs refused. No round
// ends the change or takes the push for one that may still land: the first round that nothing overtakes writes it.
func TestEvsQueueNeverCountsAnOvertakenRound(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "mine.txt", []byte("mine"), 1, nil)
	writer.holder.comeBack()
	client := writer.test.client
	overtaken, planned := true, 0
	client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
		if planned += 1; overtaken && planned != 1 {
			return errEvsIndexMoved
		}
		return nil
	})
	writer.refuseNext(&evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE}})
	for round := range client.settings.QueueFailureCount + 2 {
		if err := client.DeliverQueue(t.Context()); !errors.Is(err, errEvsIndexMoved) {
			t.Fatalf("round %d: %v", round, err)
		}
		writer.requireStillWaits(t, queueId)
	}
	overtaken = false
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the round that nothing overtakes: %v", err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
	writer.requireRead(t, "mine.txt", []byte("mine"))
}

// The holder's other writers overtake a read under every plan of more rounds than a failing change is given, after a push
// that evs refused over the directory they made. No round ends the change, and none takes that push for one that may still
// land: the first round that nothing overtakes writes it, or finds the path theirs. The eighth ended it as
// EVS_QUEUE_FAILED, its text gone.
func TestEvsQueueNeverCountsAnOvertakenRead(t *testing.T) {
	for _, theirs := range []bool{false, true} {
		writer := newEvsQueueTestWriter(t)
		phone := writer.otherWriter(t, "phone")
		writer.commit(t, "seed.txt", []byte("seed"))
		writer.holder.goAway()
		queueId := writer.queue(t, "mine.txt", []byte("mine"), 1, nil)
		writer.holder.comeBack()
		client := writer.test.client
		overtaken, planned := true, 0
		client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
			if planned += 1; overtaken && planned != 1 {
				return []error{ErrEvsReadStale, errEvsReadRounds}[planned%2]
			}
			return nil
		})
		writer.refuseNext(evsQueueTestOvertakenRefusal())
		for round := range client.settings.QueueFailureCount + 2 {
			if err := client.DeliverQueue(t.Context()); !evsReadOvertaken(err) {
				t.Fatalf("theirs %t: round %d: %v", theirs, round, err)
			}
			writer.requireStillWaits(t, queueId)
		}
		if theirs {
			if _, err := phone.write(t, "mine.txt", []byte("theirs")); err != nil {
				t.Fatal(err)
			}
		}
		overtaken = false
		if err := client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("theirs %t: the round that nothing overtakes: %v", theirs, err)
		}
		if theirs {
			if entry := writer.entry(t, queueId); entry.State != EvsQueueConflict {
				t.Fatalf("a change whose path another device made ended %s %s", entry.State, entry.Code)
			}
			writer.requireRead(t, "mine.txt", []byte("theirs"))
			continue
		}
		writer.requireCommittedOnceInOrder(t, queueId)
		writer.requireRead(t, "mine.txt", []byte("mine"))
	}
}

// The index moves under more plans than one write makes, of a write that a person makes with the holder there. None of
// them came to a push, so the queue holds nothing of it yet: the write starts over by itself and lands, and its caller
// hears neither an error nor that it waits.
func TestEvsQueueOnlineWriteOutlastsTheIndexBeforeAnyPush(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.txt", []byte("seed"))
	client := writer.test.client
	left := 2*client.settings.PushRebuildCount + 3
	client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
		if left -= 1; 0 <= left {
			return errEvsIndexMoved
		}
		return nil
	})
	result, err := writer.write(t, "mine.txt", []byte("mine"))
	if err != nil || result.Queued != nil || 0 <= left {
		t.Fatalf("a write overtaken before any push, %d plans still to come: %+v, %v", left, result, err)
	}
	if status, err := client.QueueStatus(); err != nil || status.Count != 0 || status.Refused != 0 || status.Conflicts != 0 {
		t.Fatalf("the queue after it: %+v, %v", status, err)
	}
	writer.requireRead(t, "mine.txt", []byte("mine"))
}

// A conflict on the change's own path still ends it, whatever else moved with it: evs names the path beside its
// directory, or another device creates the path between the 409 that named the directory alone and the next plan. That
// device's content stands, and the person is told.
func TestEvsQueueEndsAChangeWhoseOwnPathMovedToo(t *testing.T) {
	for _, between := range []bool{false, true} {
		writer := newEvsQueueTestWriter(t)
		phone := writer.otherWriter(t, "phone")
		writer.commit(t, "seed.txt", []byte("seed"))
		writer.holder.goAway()
		queueId := writer.queue(t, "trip/plan.txt", []byte("mine"), 1, nil)
		writer.holder.comeBack()
		create := func(path string) {
			if _, err := phone.write(t, path, []byte("theirs")); err != nil {
				t.Error(err)
			}
		}
		if between {
			writer.server.raceNextPush(func() { create("trip/theirs.txt") })
			transport, posts := writer.holder.next, 0
			writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				push := request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push")
				response, err := transport.RoundTrip(request)
				if push {
					if posts += 1; posts == 1 {
						create("trip/plan.txt")
					}
				}
				return response, err
			})
			if err := writer.test.client.DeliverQueue(t.Context()); !evsQueueOvertaken(err) {
				t.Fatalf("a round whose 409 named the directory alone: %v", err)
			}
			writer.requireStillWaits(t, queueId)
		} else {
			writer.server.raceNextPush(func() { create("trip/plan.txt") })
		}
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("between %t: the round that ends the change: %v", between, err)
		}
		if entry := writer.entry(t, queueId); entry.State != EvsQueueConflict || entry.Code != "PATH_CONFLICT" {
			t.Fatalf("between %t: a change whose path another device made ended %s %s", between, entry.State, entry.Code)
		}
		if events := writer.test.eventsOf(SidecarEventEvsConflict); len(events) != 1 || events[0].Path != "trip/plan.txt" {
			t.Fatalf("between %t: the evs_conflict events %+v", between, events)
		}
		writer.requireRead(t, "trip/plan.txt", []byte("theirs"))
	}
}

// A write that a person makes with the holder there is overtaken at every plan it is given. Its queue record goes on to
// delivery, which writes it once, and the answer says that it waits. It ended there, the queue keeping a conflict.
func TestEvsQueueTakesOverAnOvertakenOnlineWrite(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.txt", []byte("seed"))
	client := writer.test.client
	client.settings.PushOvertakenCount = 1
	// the creation's plan and the one a creation's 409 gives it, then as the write starts over one more
	refusals := []*evsTestRefusal{}
	for range 3 {
		refusals = append(refusals, evsQueueTestOvertakenRefusal())
	}
	writer.refuseNext(refusals...)
	queueId := writer.queue(t, "mine.txt", []byte("mine"), 1, nil)
	writer.requireStillWaits(t, queueId)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the delivery of a write that was overtaken: %v", err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
	writer.requireRead(t, "mine.txt", []byte("mine"))
}

// A push that never reached the holder goes again as it was signed, onto a directory that another device made since. The
// change neither ends nor is sent twice: it waits until that statement can no longer land, and is planned again.
func TestEvsQueuePlansAnOvertakenReplayAgain(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	writer.commit(t, "seed.txt", []byte("seed"))
	transport, unreached := writer.holder.next, 1
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if 0 < unreached && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
			unreached -= 1
			request.Body.Close()
			return nil, &EvsHolderOfflineError{HolderId: writer.holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline}
		}
		return transport.RoundTrip(request)
	})
	queueId := writer.queue(t, "trip/mine.txt", []byte("mine"), 1, nil)
	if _, err := phone.write(t, "trip/theirs.txt", []byte("theirs")); err != nil {
		t.Fatal(err)
	}
	client := writer.test.client
	if err := client.DeliverQueue(t.Context()); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT) {
		t.Fatalf("the round that sends the push as it was signed: %v", err)
	}
	if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting {
		t.Fatalf("a push that a new directory refused left the change %s %s", entry.State, entry.Code)
	}
	writer.test.clock.advance(evsQueueStatementPostBound + 2*client.settings.JournalResolveMargin)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("once the statement can no longer land: %v", err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
	writer.requireRead(t, "trip/mine.txt", []byte("mine"))
}

// The island's other writers move only its index and its directories under a change that a left device brings over, more
// often than a change that the island's store refuses is tried. The change comes once they stop, and stays with the store
// left at no try.
func TestEvsQueueBringsAnOvertakenChangeOntoTheIsland(t *testing.T) {
	device := newEvsQueueTestIsland(t)
	change := device.waits(t, "trip/plan.txt", []byte("the plan"))
	removal := device.waits(t, "draft.txt", nil)
	device.leave(t, device.left)
	device.start(t)
	client := device.test.client
	client.settings.QueueFailureCount = 2
	for try := range client.settings.QueueFailureCount + 1 {
		// a creation is planned once more after its first 409
		device.refuseNext(evsQueueTestOvertakenRefusal(), evsQueueTestOvertakenRefusal())
		taken, err := client.writeQueue().takeLeft(t.Context(), device.own, evsQueueTestNoneGone, func(_ context.Context, repo *evsQueueLeftRepo) error {
			repo.IslandRepoId = device.world.repoId
			return nil
		})
		if taken || !evsQueueOvertaken(err) {
			t.Fatalf("try %d leaves the queue taken %t, %v", try, taken, err)
		}
		if records, _, err := client.writeQueue().leftBehind(device.own, true); err != nil || len(records) != 0 {
			t.Fatalf("after try %d %d changes stay, %v", try, len(records), err)
		}
	}
	device.take(t, "", 0)
	device.requireStays(t)
	for _, queueId := range []Id{change, removal} {
		if entry := device.entry(t, queueId); entry.State != EvsQueueCommitted {
			t.Errorf("change %s ended %s %s", queueId, entry.State, entry.Code)
		}
	}
	device.requireRead(t, "trip/plan.txt", []byte("the plan"))
}

// A store that takes the device back has the removal ahead of the file made below it overtaken, more often than a failing
// change is tried. The file that was removed still stands, which says nothing of a conflict: both land once nothing
// overtakes the removal.
func TestEvsQueueMakesWayAgainAfterAnOvertakenRemoval(t *testing.T) {
	device, plan, _ := newEvsQueueTestIslandOfATrip(t)
	device.hold(t)
	device.holder.comeBack()
	client := device.test.client
	client.settings.QueueFailureCount = 2
	for round := range client.settings.QueueFailureCount + 1 {
		device.refuseNext(evsQueueTestOvertakenRefusal())
		if err := client.DeliverQueue(t.Context()); !evsQueueOvertaken(err) {
			t.Fatalf("round %d: %v", round, err)
		}
		if entry := device.entry(t, plan); entry.State != EvsQueueWaiting {
			t.Fatalf("after round %d the change is %s %s", round, entry.State, entry.Code)
		}
	}
	device.deliverAll(t, 4, false)
	device.requireCommitted(t, plan)
	device.requireRead(t, "trip/plan.txt", []byte("the plan"))
}
