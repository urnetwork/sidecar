//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The write queue's delivery tests (evs_queue_deliver.go; §11.11's queue row, §7.10's queued revocation; FS-130's
// delivery clauses, FI-32; STORAGE-814 T46), on evs_queue_test.go's writer D and its holder:
//
//	lost answers  with ApplyThenDrop on each delivery, the holder applying each push and going away before its
//	              answer, and with D killed between queuing and each delivery, every change commits once, in the
//	              order made, one statement each: each attempt kept SENT is resolved from the history before
//	              anything is sent again; an online write whose try met the same is queued with its attempt and
//	              resolved alike
//	kills         a kill after an attempt was kept SENT and before its POST leaves the change pending until the
//	              statement's own bound and the margin pass, then sends it under a new push id, the first never
//	              reaching evs; a kill as a delivery begins sends nothing
//	generation    a change made under one generation is sealed under the one current at delivery
//	first         QueueFirst runs before any change is delivered, and a round stops while it fails (a revocation
//	              still pending); on Community with the holder away a revocation stays pending, signed again past
//	              its not_after in its act's place, and any other act is refused EVS_HOLDER_OFFLINE, nothing of it
//	              pending (identity_pending.go's holder rows)
//	outcomes      evs's answer for good ends a change refused with its code, the queue going on; a failure with no
//	              answer stops the round, and past QueueFailureCount ends the change refused (EVS_QUEUE_FAILED);
//	              outcomes are kept QueueOutcomeKeep, then pruned
//	a week        a week offline with a change every few minutes delivers every one in order, each once; its 10,000
//	              changes are TestEvsQueueWeekOfflineTenThousandChanges, a load test
//
// Every wait of the test clock answers at once, so nothing sleeps.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The kill a test makes at one of delivery's kill points.
var errEvsQueueTestKill = errors.New("the test killed the device here")

// Delivers until the queue is empty, the holder coming back after each round that met it away, at most rounds
// rounds, restarting D before each where restart says: the rounds that met the holder away.
func (self *evsQueueTestWriter) deliverAll(t *testing.T, rounds int, restart bool) int {
	t.Helper()
	away := 0
	for round := 0; ; round += 1 {
		if rounds <= round {
			t.Fatalf("%d changes wait after %d rounds", self.test.client.QueueCount(), rounds)
		}
		if restart {
			self.restart(t)
		}
		err := self.test.client.DeliverQueue(context.Background())
		if err == nil && self.test.client.QueueCount() == 0 {
			return away
		}
		if !errors.Is(err, ErrEvsHolderOffline) {
			t.Fatalf("round %d: %v", round, err)
		}
		away += 1
		self.holder.comeBack()
	}
}

// The generation each committed statement was sealed under, in version order.
func (self *evsQueueTestWriter) committedGenerations(t *testing.T) []uint64 {
	t.Helper()
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	generations := []uint64{}
	for _, commit := range self.world.commits {
		statement, err := ParseEvsStatement(commit.statement)
		if err != nil {
			t.Fatal(err)
		}
		generations = append(generations, statement.Push.GetGeneration())
	}
	return generations
}

// FS-130's lost answers: four changes queued away, the holder applying each delivery's push and going away before its
// answer, so each round commits one change and loses its answer, and the next resolves it from the history before it
// sends the next; with D killed between queuing and each delivery as well. Every change commits once, in the order
// made, one statement each, a change behind another on its path held to the version that one landed at.
func TestEvsQueueDeliversOnceWithApplyThenDropOnEachDelivery(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restart), func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			writer.commit(t, "drop/seed.txt", []byte("seed"))
			writer.holder.goAway()
			ids := []Id{
				writer.queue(t, "drop/a.txt", []byte("a"), 1, nil),
				writer.queue(t, "drop/b.txt", evsTestContent("b in a segment", 70*1024), 2, nil),
				writer.queue(t, "drop/a.txt", []byte("a again"), 3, nil),
				writer.queue(t, "drop/seed.txt", nil, 4, nil),
			}
			if restart {
				// D killed between queuing and delivery
				writer.restart(t)
			}
			writer.holder.comeBack()
			writer.holder.dropAfterApplying(len(ids))
			pushes, posted := writer.holder.pushCount(), writer.postedStatementCount()
			if away := writer.deliverAll(t, 2*len(ids)+2, restart); away != len(ids) {
				t.Fatalf("%d rounds met the holder away, for %d lost answers", away, len(ids))
			}
			writer.requireCommittedOnceInOrder(t, ids...)
			if sent := writer.holder.pushCount() - pushes; sent != len(ids) {
				t.Fatalf("%d push posts reached evs for %d changes", sent, len(ids))
			}
			if sent := writer.postedStatementCount() - posted; sent != len(ids) {
				t.Fatalf("%d statements for %d changes", sent, len(ids))
			}
			first, again := writer.entry(t, ids[0]), writer.entry(t, ids[2])
			if again.PathVersions[0] != first.PathVersions[0]+1 {
				t.Fatalf("a's versions %d then %d", first.PathVersions[0], again.PathVersions[0])
			}
			writer.requireRead(t, "drop/a.txt", []byte("a again"))
			writer.requireRead(t, "drop/b.txt", evsTestContent("b in a segment", 70*1024))
			if _, _, err := writer.read(t, "drop/seed.txt"); !errors.Is(err, ErrEvsPathAbsent) {
				t.Fatalf("the removed seed: %v", err)
			}
		})
	}
}

// An online write whose push the holder applied before going away, its answer lost: the write is queued with the
// attempt its try sent, answering its queue_id, and delivery resolves that attempt from the history, committed,
// sending nothing again; evs's own lost answer, a 503 of unknown outcome, is the same push id's retry, committing once.
func TestEvsQueueResolvesAnOnlineTrysAttempt(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "online/seed.txt", []byte("seed"))
	writer.holder.dropAfterApplying(1)
	posted := writer.postedStatementCount()
	queueId := writer.queue(t, "online/a.txt", []byte("applied, then dropped"), 1, func(args *EvsWriteArgs) { args.EffectKey = "online a" })
	if writer.postedStatementCount() != posted+1 {
		t.Fatalf("%d statements for the try", writer.postedStatementCount()-posted)
	}
	// a restart before the holder is back: the attempt is the store's
	writer.restart(t)
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
	if writer.postedStatementCount() != posted+1 {
		t.Fatal("the change's statement was sent again")
	}
	if entry, ok, err := writer.test.client.QueueLookup("online a"); err != nil || !ok || entry.State != EvsQueueCommitted {
		t.Fatalf("the lookup: %+v, %v, %v", entry, ok, err)
	}
	writer.requireRead(t, "online/a.txt", []byte("applied, then dropped"))

	// evs's own lost answer while delivering
	writer.holder.goAway()
	againId := writer.queue(t, "online/b.txt", []byte("b"), 1, nil)
	writer.holder.comeBack()
	writer.server.stateLock.Lock()
	writer.server.dropAnswers = 1
	writer.server.stateLock.Unlock()
	if err := writer.test.client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, againId)
	_ = client
}

// A kill after an attempt was kept SENT and before its first POST: the restarted D cannot tell whether it reached the
// holder, so the change stays pending, the round stopping, until the statement's own bound and JournalResolveMargin
// pass with the head read showing no such push; then it is planned again under a new push id and commits once, the
// killed attempt's push id never reaching evs. A kill as a delivery begins sends nothing.
func TestEvsQueueResolvesAKilledAttemptOnce(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "kill/seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "kill/a.txt", []byte("killed once"), 1, nil)
	writer.holder.comeBack()
	posted := writer.postedStatementCount()

	writer.test.client.writeQueue().killAt = func(point string) error {
		if point == "deliver" {
			return errEvsQueueTestKill
		}
		return nil
	}
	if err := writer.test.client.DeliverQueue(context.Background()); !errors.Is(err, errEvsQueueTestKill) {
		t.Fatalf("the kill as the delivery began: %v", err)
	}
	writer.restart(t)
	writer.test.client.writeQueue().killAt = func(point string) error {
		if point == "sent" {
			return errEvsQueueTestKill
		}
		return nil
	}
	if err := writer.test.client.DeliverQueue(context.Background()); !errors.Is(err, errEvsQueueTestKill) {
		t.Fatalf("the kill after SENT: %v", err)
	}
	if writer.postedStatementCount() != posted {
		t.Fatal("a statement was posted before the kill")
	}
	kept := func() *evsQueueRecord {
		queue := writer.test.client.writeQueue()
		queue.lock.Lock()
		defer queue.lock.Unlock()
		store, err := queue.store()
		if err != nil {
			t.Fatal(err)
		}
		record, err := queue.readRecord(store, evsQueueWaitingName(1))
		if err != nil || len(record.Attempts) != 1 || record.Failures != 0 {
			t.Fatalf("the record after the kill: %+v, %v", record, err)
		}
		return record
	}()
	killedPushId := kept.Attempts[0].PushId

	writer.restart(t)
	if err := writer.test.client.DeliverQueue(context.Background()); !errors.Is(err, errEvsQueuePending) {
		t.Fatalf("a round within the bound: %v", err)
	}
	// another device's commits meanwhile: the walk reads past them and finds no such push
	if _, err := writer.otherWriter(t, "phone").write(t, "kill/other.txt", []byte("other")); err != nil {
		t.Fatal(err)
	}
	posted = writer.postedStatementCount()
	writer.test.clock.advance(evsQueueStatementPostBound + writer.test.client.settings.JournalResolveMargin - time.Second)
	if err := writer.test.client.DeliverQueue(context.Background()); !errors.Is(err, errEvsQueuePending) {
		t.Fatalf("a round a second before the bound: %v", err)
	}
	writer.test.clock.advance(2 * time.Second)
	if err := writer.test.client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
	if entry := writer.entry(t, queueId); *entry.PushId == killedPushId {
		t.Fatal("the killed attempt's push id committed")
	}
	for _, pushId := range writer.committedPushIds(t) {
		if pushId == killedPushId {
			t.Fatal("the killed attempt reached evs")
		}
	}
	if writer.postedStatementCount() != posted+1 {
		t.Fatalf("%d statements for one change", writer.postedStatementCount()-posted)
	}
	writer.requireRead(t, "kill/a.txt", []byte("killed once"))
}

func TestEvsQueueRecoversAFinishedOutcomeBeforeDelivery(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.holder.goAway()
	firstId := writer.queue(t, "finish/refused.txt", []byte("refused"), 1, func(args *EvsWriteArgs) {
		args.EffectKey = "refused during delivery"
	})
	secondContent := []byte("still waiting")
	secondId := writer.queue(t, "finish/ready.txt", secondContent, 2, nil)

	queue := writer.test.client.writeQueue()
	record, err := queue.oldest()
	if err != nil || record == nil || record.QueueId != firstId {
		t.Fatalf("the first change: %+v, %v", record, err)
	}
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a kill after persisting the outcome and before removing the waiting record or its content.
	record.State, record.Code = EvsQueueRefused, "REPO_DELETED"
	record.EndedMs = writer.test.clock.Now().UnixMilli()
	if err := queue.writeRecord(store, record); err != nil {
		t.Fatal(err)
	}

	writer.restart(t)
	client := writer.test.client
	entry, ok, err := client.QueueLookup("refused during delivery")
	if err != nil || !ok || entry.State != EvsQueueRefused || entry.Code != "REPO_DELETED" {
		t.Fatalf("the saved outcome: %+v, %v, %v", entry, ok, err)
	}
	if status, err := client.QueueStatus(); err != nil || status.Count != 1 || status.Refused != 1 {
		t.Fatalf("queue status after restart: %+v, %v", status, err)
	}
	if usage, err := client.CacheUsage(); err != nil || usage.QueuedByteCount != int64(evsQueueChunkPrefixByteCount+len(secondContent)) {
		t.Fatalf("queued content after restart: %+v, %v", usage, err)
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, secondId)
	if got := writer.holder.pushCount(); got != 1 {
		t.Fatalf("posted %d pushes after restart, want one", got)
	}
}

// A paused delivery can outlive the usual outcome retention. Restart still needs the predecessor's committed
// version to deliver the dependent write with its original base.
func TestEvsQueueKeepsTheOutcomeForAWaitingChange(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.QueueOutcomeKeep = time.Minute
	writer.holder.goAway()
	firstId := writer.queue(t, "base.txt", []byte("first"), 1, nil)
	secondId := writer.queue(t, "base.txt", []byte("second"), 2, func(args *EvsWriteArgs) {
		args.IfQueued = &firstId
	})
	deliveries := 0
	client.writeQueue().killAt = func(point string) error {
		if point == "deliver" {
			deliveries += 1
			if deliveries == 2 {
				return errors.New("stopped before the dependent change")
			}
		}
		return nil
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueKilled) {
		t.Fatalf("initial delivery: %v", err)
	}
	writer.requireCommitted(t, firstId)
	if entry := writer.entry(t, secondId); entry.State != EvsQueueWaiting {
		t.Fatalf("dependent change: %+v", entry)
	}

	writer.test.clock.advance(client.settings.QueueOutcomeKeep + time.Second)
	writer.restart(t)
	client = writer.test.client
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, firstId, secondId)
	writer.requireRead(t, "base.txt", []byte("second"))

	// It is now safe to prune the predecessor.
	writer.restart(t)
	if _, ok, err := writer.test.client.QueueEntry(firstId); err != nil || ok {
		t.Fatalf("unreferenced outcome after its retention: %v, %v", ok, err)
	}
}

// A change made under one generation is sealed under the one current at its delivery: a REMOVE rotation while the
// holder was away seals both changes to the new generation.
func TestEvsQueueSealsToTheGenerationAtDelivery(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "gen/seed.txt", []byte("seed"))
	writer.holder.goAway()
	ids := []Id{writer.queue(t, "gen/a.txt", []byte("a"), 1, nil), writer.queue(t, "gen/seed.txt", []byte("seed again"), 2, nil)}
	writer.gkm.stateLock.Lock()
	writer.gkm.newest = 2
	writer.gkm.causes[2] = GkmCauseRemove
	writer.gkm.stateLock.Unlock()
	writer.world.generation = 2
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, ids...)
	generations := writer.committedGenerations(t)
	if len(generations) < 3 || generations[0] != 1 || generations[len(generations)-2] != 2 || generations[len(generations)-1] != 2 {
		t.Fatalf("the statements' generations %v", generations)
	}
	writer.requireRead(t, "gen/seed.txt", []byte("seed again"))
}

// §7.10's queued revocation: QueueFirst runs before any change is delivered, and while it fails, a revocation this
// device signed still pending, the round stops with nothing sent; once it passes the changes go. With nothing waiting
// it is not run.
func TestEvsQueueRevocationsGoFirst(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	order := []string{}
	pending := true
	client.args.QueueFirst = func(ctx context.Context) error {
		order = append(order, "first")
		if pending {
			return fmt.Errorf("%w: a revocation is still pending", ErrSidecarActPending)
		}
		return nil
	}
	if err := client.DeliverQueue(context.Background()); err != nil || len(order) != 0 {
		t.Fatalf("an empty queue's round: %v, %v", order, err)
	}
	writer.holder.goAway()
	queueId := writer.queue(t, "first/a.txt", []byte("a"), 1, nil)
	writer.holder.comeBack()
	writer.server.stateLock.Lock()
	writer.server.onPush = func(statement *EvsStatement) {
		order = append(order, "push")
	}
	writer.server.stateLock.Unlock()
	if err := client.DeliverQueue(context.Background()); !errors.Is(err, errEvsQueueFirst) || !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a round while a revocation is pending: %v", err)
	}
	if client.QueueCount() != 1 || len(order) != 1 {
		t.Fatalf("the round sent %v", order)
	}
	pending = false
	if err := client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(order) != "[first first push]" {
		t.Fatalf("the order %v", order)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
}

// A revocation that becomes pending during delivery goes before the next waiting change in the same round.
func TestEvsQueueChecksRevocationsBetweenDeliveredChanges(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.holder.goAway()
	firstId := writer.queue(t, "first.txt", []byte("first"), 1, nil)
	secondId := writer.queue(t, "second.txt", []byte("second"), 2, nil)
	writer.holder.comeBack()
	initialPushCount := writer.holder.pushCount()
	unfiled := true
	client.args.QueueFirst = func(context.Context) error {
		if unfiled && writer.holder.pushCount() > initialPushCount {
			return ErrSidecarActPending
		}
		return nil
	}
	err := client.DeliverQueue(t.Context())
	if !errors.Is(err, errEvsQueueFirst) || !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("delivery with a new pending revocation: %v", err)
	}
	writer.requireCommitted(t, firstId)
	if entry := writer.entry(t, secondId); entry.State != EvsQueueWaiting {
		t.Fatalf("change waiting for the revocation: %+v", entry)
	}
	unfiled = false
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, firstId, secondId)
}

// A moving repo refuses nothing. An online try and an already queued write both retain their content.
func TestEvsQueueKeepsChangesDuringRepositoryCutover(t *testing.T) {
	for _, name := range []string{"online", "queued"} {
		t.Run(name, func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			writer.commit(t, "a.txt", []byte("committed"))
			writer.server.stateLock.Lock()
			writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
				status: http.StatusConflict,
				reply:  &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING},
			})
			writer.server.stateLock.Unlock()
			if name == "queued" {
				writer.holder.goAway()
			}
			queueId := writer.queue(t, "a.txt", []byte("waiting during the move"), 1, nil)
			if name == "queued" {
				writer.holder.comeBack()
				err := writer.test.client.DeliverQueue(t.Context())
				if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_MOVING) {
					t.Fatalf("delivery during cutover: %v", err)
				}
			}
			writer.restart(t)
			waiting, err := writer.test.client.QueueWaiting(true)
			if err != nil || len(waiting) != 1 || waiting[0].QueueId != queueId {
				t.Fatalf("change retained after cutover refusal and restart: %+v, %v", waiting, err)
			}
		})
	}
}

// Outcomes: a queued push whose repo the holder's config dropped meanwhile is refused with its code (REPO_DELETED),
// and the queue goes on to the next; a failure evs answered nothing to stops the round, counted, and past
// QueueFailureCount ends the change refused with EVS_QUEUE_FAILED; a change's outcome is kept QueueOutcomeKeep and
// then pruned, its effect key with it.
func TestEvsQueueRefusedChangeKeepsItsCode(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.QueueFailureCount = 2
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	refusedId := writer.queue(t, "out/a.txt", []byte("a"), 1, func(args *EvsWriteArgs) { args.EffectKey = "refused a" })
	nextId := writer.queue(t, "out/b.txt", []byte("b"), 2, nil)
	writer.holder.comeBack()
	writer.server.stateLock.Lock()
	writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
		status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
	})
	writer.server.stateLock.Unlock()
	if err := client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if entry := writer.entry(t, refusedId); entry.State != EvsQueueRefused || entry.Code != "REPO_DELETED" {
		t.Fatalf("the refused change: %+v", entry)
	}
	writer.requireCommittedOnceInOrder(t, nextId)

	// a failure with no answer: 503s past the push's retries, each round
	writer.holder.goAway()
	failingId := writer.queue(t, "out/c.txt", []byte("c"), 1, nil)
	writer.holder.comeBack()
	unavailable := func() {
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		for range client.settings.PushRetryCount + 1 {
			writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
				status: http.StatusServiceUnavailable, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL},
			})
		}
	}
	unavailable()
	if err := client.DeliverQueue(context.Background()); err == nil || client.QueueCount() != 1 {
		t.Fatalf("the first failing round: %v, %d waiting", err, client.QueueCount())
	}
	if entry := writer.entry(t, failingId); entry.State != EvsQueueWaiting {
		t.Fatalf("after one failure: %+v", entry)
	}
	unavailable()
	if err := client.DeliverQueue(context.Background()); err != nil {
		t.Fatalf("the round past the failure count: %v", err)
	}
	if entry := writer.entry(t, failingId); entry.State != EvsQueueRefused || entry.Code != EvsQueueCodeFailed {
		t.Fatalf("past the failure count: %+v", entry)
	}
	status, err := client.QueueStatus()
	if err != nil || status.Refused != 2 || status.Count != 0 {
		t.Fatalf("the status: %+v, %v", status, err)
	}

	// kept a week, then pruned at the next load
	writer.test.clock.advance(client.settings.QueueOutcomeKeep + time.Hour)
	writer.restart(t)
	if _, ok, err := writer.test.client.QueueLookup("refused a"); err != nil || ok {
		t.Fatalf("an outcome past its keep: %v, %v", ok, err)
	}
	if _, ok, err := writer.test.client.QueueEntry(nextId); err != nil || ok {
		t.Fatalf("a committed outcome past its keep: %v, %v", ok, err)
	}
	if status, err := writer.test.client.QueueStatus(); err != nil || status.Refused != 0 {
		t.Fatalf("the status after the keep: %+v, %v", status, err)
	}
}

// One week offline: count changes made a few minutes apart over 7 days, across 8 paths, each path's later changes
// queued behind its earlier, and a removal among them; the status counts them all; once the holder is back one round
// delivers every one in the order made, each committing once, the last of each path standing.
func evsQueueTestWeekOffline(t *testing.T, count int) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "week/seed.txt", []byte("seed"))
	writer.holder.goAway()
	step := 7 * 24 * time.Hour / time.Duration(count)
	ids := make([]Id, 0, count)
	newest := map[string][]byte{}
	for index := range count {
		path := fmt.Sprintf("week/%d.txt", index%8)
		content := []byte(fmt.Sprintf("change %d", index))
		if index == count/2 {
			path, content = "week/seed.txt", nil
		}
		ids = append(ids, writer.queue(t, path, content, index+1, nil))
		newest[path] = content
		writer.test.clock.advance(step)
	}
	status, err := client.QueueStatus()
	if err != nil || status.Count != count || status.Text != fmt.Sprintf("%d changes waiting for desk", count) {
		t.Fatalf("the status after a week: %+v, %v", status, err)
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, ids...)
	for path, content := range newest {
		if content == nil {
			if _, _, err := writer.read(t, path); !errors.Is(err, ErrEvsPathAbsent) {
				t.Fatalf("%s: %v", path, err)
			}
			continue
		}
		writer.requireRead(t, path, content)
	}
	if usage, err := client.CacheUsage(); err != nil || usage.QueuedByteCount != 0 {
		t.Fatalf("the cache after the week: %+v, %v", usage, err)
	}
}

func TestEvsQueueWeekOffline(t *testing.T) {
	evsQueueTestWeekOffline(t, 96)
}

// FS-130's own count: a load test, deferred from the correctness runs.
func TestEvsQueueWeekOfflineTenThousandChanges(t *testing.T) {
	if testing.Short() {
		t.Skip("a load test")
	}
	evsQueueTestWeekOffline(t, 10000)
}

// QueueWaiting lists the changes waiting in the order made and, checked, reads each one's content back whole; a
// change whose content left the cache answers ErrEvsQueueContent (FI-32's never evicted).
func TestEvsQueueWaitingChecksItsContent(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.holder.goAway()
	ids := []Id{writer.queue(t, "wait/a.txt", []byte("a"), 1, nil), writer.queue(t, "wait/b.txt", evsTestContent("b", 9000), 2, nil)}
	waiting, err := client.QueueWaiting(true)
	if err != nil || len(waiting) != 2 || waiting[0].QueueId != ids[0] || waiting[1].QueueId != ids[1] {
		t.Fatalf("the waiting list: %d, %v", len(waiting), err)
	}
	record, err := client.writeQueue().oldest()
	if err != nil || record.QueueId != ids[0] {
		t.Fatalf("the oldest: %v", err)
	}
	cacheStore, err := client.mirrorCache().repoStore(writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if err := cacheStore.Remove(evsCacheSegmentName(record.Writes[0].Content.Chunks[0])); err != nil {
		t.Fatal(err)
	}
	if _, err := client.QueueWaiting(true); !errors.Is(err, ErrEvsQueueContent) {
		t.Fatalf("a change whose content is gone: %v", err)
	}
	if waiting, err := client.QueueWaiting(false); err != nil || len(waiting) != 2 {
		t.Fatalf("the list unchecked: %d, %v", len(waiting), err)
	}
	_ = bytes.Equal
}

// §7.10's queued revocation as the pending statements keep it (identity_pending.go's holder rows), on Community with
// the store's holder away: a device revocation stays pending and QueueFirst answers it pending, so no queued write goes
// ahead of it; held past its not_after, the next post signs it again, the same body but its header's not_after, in its
// act's place, still pending, never lapsing.
func TestEvsQueueRevocationAwayIsSignedAgainPastItsNotAfter(t *testing.T) {
	world, _ := newRemoveTestWorld(t, true)
	// the store's Genesis known, so the log's client dials the holder, which answers nothing: EVS_HOLDER_OFFLINE
	world.sidecar.SetCurrentStoreGenesis(bytes.Repeat([]byte{0x5a}, 32))
	ctx := context.Background()
	plan, err := world.sidecar.PreviewDeviceRevoke(ctx, world.otherId, DeviceRevokeLost, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.sidecar.RevokeDevicePlan(ctx, plan.PlanId, nil, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("the holder away: %v", err)
	}
	before, err := world.sidecar.pendingStatements()
	if err != nil || len(before) != 1 || !before[0].revokes() {
		t.Fatalf("the revocation pending: %d, %v", len(before), err)
	}
	if err := world.sidecar.postQueuedRevocations(ctx); !errors.Is(err, ErrSidecarActPending) || !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("QueueFirst with the revocation pending for the holder: %v", err)
	}

	world.clock.advance(time.Duration(before[0].notAfterMs-world.clock.Now().UnixMilli())*time.Millisecond + time.Minute)
	if err := world.sidecar.postQueuedRevocations(ctx); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("QueueFirst past the revocation's not_after: %v", err)
	}
	after, err := world.sidecar.pendingStatements()
	if err != nil || len(after) != 1 {
		t.Fatalf("the revocation past its not_after: %d pending, %v", len(after), err)
	}
	if after[0].notAfterMs <= world.clock.Now().UnixMilli() || bytes.Equal(after[0].signed, before[0].signed) {
		t.Fatalf("the revocation was not signed again: not_after %d at %d", after[0].notAfterMs, world.clock.Now().UnixMilli())
	}
	if after[0].act == nil || before[0].act == nil || after[0].act.actId != before[0].act.actId || after[0].act.index != before[0].act.index {
		t.Fatalf("the revocation left its act's place: %+v, %+v", after[0].act, before[0].act)
	}
	revokeOf := func(signedBytes []byte) *bridge.SidecarRevoke {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(signedBytes, signed); err != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
			t.Fatalf("not a SidecarRevoke: %v", err)
		}
		revoke := &bridge.SidecarRevoke{}
		if err := proto.Unmarshal(signed.GetBody(), revoke); err != nil {
			t.Fatal(err)
		}
		return revoke
	}
	was, now := revokeOf(before[0].signed), revokeOf(after[0].signed)
	if now.GetHeader().GetNotAfterMs() != after[0].notAfterMs {
		t.Fatalf("the header's not_after %d, the record's %d", now.GetHeader().GetNotAfterMs(), after[0].notAfterMs)
	}
	now.GetHeader().NotAfterMs = was.GetHeader().GetNotAfterMs()
	if !proto.Equal(was, now) {
		t.Fatal("the revocation signed again changed more than its header's not_after")
	}
}

// Any other act away from the holder: its first post answers EVS_HOLDER_OFFLINE, refused, and nothing of it stays
// pending, so no log statement but a revocation waits for the holder; with none pending QueueFirst lets the queue go.
func TestEvsQueueOtherActAwayAnswersHolderOffline(t *testing.T) {
	world, _ := newRemoveTestWorld(t, true)
	// the store's Genesis known, so the log's client dials the holder, which answers nothing: EVS_HOLDER_OFFLINE
	world.sidecar.SetCurrentStoreGenesis(bytes.Repeat([]byte{0x5a}, 32))
	suspend := &bridge.Suspend{Subject: world.otherId.Bytes(), SuspendId: NewId().Bytes()}
	err := removeTestRunAct(t, world, bridge.SignedType_SIGNED_SUSPEND, suspend)
	if !errors.Is(err, ErrSidecarActRefused) || !errors.Is(err, ErrEvsHolderOffline) {
		t.Fatalf("a suspension with the holder away: %v", err)
	}
	if pendings, err := world.sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
		t.Fatalf("%d statements pending after a refused act: %v", len(pendings), err)
	}
	if err := world.sidecar.postQueuedRevocations(context.Background()); err != nil {
		t.Fatalf("QueueFirst with nothing pending: %v", err)
	}
}
