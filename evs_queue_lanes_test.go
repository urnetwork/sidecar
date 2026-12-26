//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a change that can't get on holds up (evs_queue_deliver.go's stops and held rows; owner decision 1464), on
// evs_queue_test.go's writer D with further repos in the holder's store:
//
//	held     a repo that gets nowhere holds its own later changes, in order, and nothing else: another repo's file and
//	         message land meanwhile, a new write elsewhere goes to the store at once, and once the cause is gone the held
//	         ones land once each, in the order made, over a restart too
//	stops    what every change would meet ends the round: nothing of another repo is sent
//	first    a revocation this device signed goes before every repo's changes, held ones and others: while it is pending
//	         nothing is sent, and one that comes during a round ends it, however many repos are held
//	pauses   each held repo is tried again after a pause of its own that grows; a round for a new change elsewhere asks
//	         nothing for them
//	asks     a repo that is asked to wait is tried a few times in a round, not as often as a write online
//	records  a log's durable answer is acknowledged past a held repo, over a restart that forgot what was held

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Refuses the keys of some repos and counts what is asked for each.
type evsQueueTestRepoGkm struct {
	GkmClient

	stateLock sync.Mutex
	refused   map[Id]error
}

func (self *evsQueueTestRepoGkm) EnsureWritable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	self.stateLock.Lock()
	err := self.refused[repoId]
	self.stateLock.Unlock()
	if err != nil {
		return nil, err
	}
	return self.GkmClient.EnsureWritable(ctx, repoId)
}

func (self *evsQueueTestRepoGkm) refuse(repoId Id, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refused == nil {
		self.refused = map[Id]error{}
	}
	self.refused[repoId] = err
}

// Another repo of the writer's network in the same store, with a history of its own, and how many requests reached it.
func (self *evsQueueTestWriter) other(t *testing.T, label string) (*evsQueueTestWriter, func() int) {
	t.Helper()
	world := newEvsTestWorld(t)
	world.repoId = evsTestId(label)
	world.config.repo.RepoId = world.repoId.Bytes()
	refKey, err := NewEvsRefKey(evsTestRepoKey(world.repoId, 1))
	if err != nil {
		t.Fatal(err)
	}
	if world.refId, err = EvsRefId(refKey, EvsMainRefName); err != nil {
		t.Fatal(err)
	}
	server := newEvsTestPushServer(t, world)
	next, transport := self.holder.next, &evsTestTransport{handler: server}
	var stateLock sync.Mutex
	requests := 0
	self.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if !strings.Contains(request.URL.Path, "/repos/"+evsUrlId(world.repoId)) {
			return next.RoundTrip(request)
		}
		stateLock.Lock()
		requests += 1
		stateLock.Unlock()
		return transport.RoundTrip(request)
	})
	writer := &evsQueueTestWriter{holder: self.holder, evsTestWriter: &evsTestWriter{world: world, server: server, gkm: self.gkm}}
	writer.follow(self)
	return writer, func() int {
		stateLock.Lock()
		defer stateLock.Unlock()
		return requests
	}
}

// Writes through writer's client from here on, as after its restart.
func (self *evsQueueTestWriter) follow(writer *evsQueueTestWriter) {
	self.test, self.repo = writer.test, writer.test.client.Repo(self.world.repoId)
}

func TestEvsQueueHoldsBackOnlyTheRepoThatCannotGetOn(t *testing.T) {
	refused := func(code protocol.EvsRefusalCode) func(held *evsQueueTestWriter, gkm *evsQueueTestRepoGkm) func() {
		return func(held *evsQueueTestWriter, gkm *evsQueueTestRepoGkm) func() {
			status, _ := EvsRefusalStatus(code)
			held.refusePushes(status, code, code < protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE, nil)
			return held.takePushes
		}
	}
	failing := func(err error) func(held *evsQueueTestWriter, gkm *evsQueueTestRepoGkm) func() {
		return func(held *evsQueueTestWriter, gkm *evsQueueTestRepoGkm) func() {
			gkm.refuse(held.world.repoId, err)
			return func() { gkm.refuse(held.world.repoId, nil) }
		}
	}
	for name, begin := range map[string]func(held *evsQueueTestWriter, gkm *evsQueueTestRepoGkm) func(){
		"its key is missing":      failing(ErrGkmKeyMissing),
		"its next key isn't here": failing(ErrGkmWait),
		"the state lacks it yet":  failing(fmt.Errorf("%w: a repo the state does not hold", ErrEvsNoConfig)),
		"its scope is refused": failing(fmt.Errorf("%w: %w", errEvsNoServiceToken, &SidecarApiError{
			Status: http.StatusBadRequest, Code: sidecarExchangeCodeInvalidScope,
		})),
		"its sealing is stopped":   failing(&HeadStopError{Cause: HeadStopUnwitnessed, GroupId: evsTestId("group")}),
		"its rotation waits":       refused(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING),
		"its write gate is closed": refused(protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED),
		"it is asked to wait":      refused(protocol.EvsRefusalCode_EVS_REFUSAL_WAIT),
	} {
		t.Run(name, func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			gkm := &evsQueueTestRepoGkm{GkmClient: queuedDepositGkm(t, writer)}
			writer.test.client.args.Gkm = gkm
			seen := captureQueuedRecordPosts(t, writer)
			held, _ := writer.other(t, "held repo")
			writer.commit(t, "free/seed.txt", []byte("seed"))
			held.commit(t, "held/seed.txt", []byte("seed"))

			writer.holder.goAway()
			firstId := held.queue(t, "held/a.txt", []byte("written while away"), 1, nil)
			nextId := held.queue(t, "held/a.txt", []byte("written on it"), 2, func(args *EvsWriteArgs) { args.IfQueued = &firstId })
			freeId := writer.queue(t, "free/a.txt", []byte("another repo's"), 3, nil)
			body := []byte("a message")
			message, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))})
			if err != nil || message.Queued == nil || message.Queued.Count != 4 {
				t.Fatalf("the message while away: %+v, %v", message, err)
			}
			writer.holder.comeBack()
			end := begin(held, gkm)
			rounds := func() {
				for round := range writer.test.client.settings.QueueFailureCount + 2 {
					if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
						t.Fatalf("round %d says nothing of the held repo", round)
					}
				}
			}
			rounds()
			writer.requireCommittedOnceInOrder(t, freeId)
			writer.requireCommitted(t, message.Queued.QueueId)
			if len(seen.requests) != 1 {
				t.Fatalf("the message went out %d times", len(seen.requests))
			}
			status, err := writer.test.client.QueueStatus()
			if err != nil || status.Count != 2 || status.Waits != EvsQueueWaitsNone || status.Kept != 0 {
				t.Fatalf("the status meanwhile: %+v, %v", status, err)
			}
			writer.commit(t, "free/b.txt", []byte("written meanwhile, with nothing to wait for"))
			lastId := held.queue(t, "held/b.txt", []byte("behind its own repo's"), 3, nil)

			writer.restart(t)
			held.follow(writer)
			rounds()
			writer.commit(t, "free/c.txt", []byte("after the restart"))
			end()
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			held.requireCommittedOnceInOrder(t, firstId, nextId, lastId)
			held.requireRead(t, "held/a.txt", []byte("written on it"))
			if len(seen.requests) != 1 {
				t.Fatalf("the message went out %d times", len(seen.requests))
			}
		})
	}
}

func TestEvsQueueStopsAtWhatEveryChangeWouldMeet(t *testing.T) {
	for _, code := range []protocol.EvsRefusalCode{
		protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED,
		protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL,
	} {
		t.Run(code.String(), func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			further, requests := writer.other(t, "further repo")
			writer.holder.goAway()
			firstId := writer.queue(t, "a.txt", []byte("first"), 1, nil)
			furtherId := further.queue(t, "b.txt", []byte("further"), 2, nil)
			writer.holder.comeBack()
			status, _ := EvsRefusalStatus(code)
			writer.refusePushes(status, code, code < protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE, nil)
			stopped, held := writer.test.client.writeQueue().deliverRound(t.Context(), true)
			if stopped == nil || held != nil || requests() != 0 {
				t.Fatalf("the round: stopped by %v, held by %v, %d requests for the further repo", stopped, held, requests())
			}
			if _, holds := writer.test.client.writeQueue().nextHeld(); holds {
				t.Fatal("a repo is held for the whole store's cause")
			}
			writer.takePushes()
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			writer.requireCommittedOnceInOrder(t, firstId)
			further.requireCommittedOnceInOrder(t, furtherId)
		})
	}
}

// A repo that is asked to wait keeps the others waiting no longer than a read would: a few tries a second apart, and
// none where it is asked for a longer wait than that.
func TestEvsQueueAsksARepoThatWaitsOnlyAFewTimes(t *testing.T) {
	for name, retryAfterMs := range map[string]uint32{"no time named": 0, "a minute": 60 * 1000} {
		t.Run(name, func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			held, _ := writer.other(t, "held repo")
			held.commit(t, "seed.txt", []byte("seed"))
			writer.holder.goAway()
			heldId := held.queue(t, "a.txt", []byte("held"), 1, nil)
			freeId := writer.queue(t, "a.txt", []byte("free"), 2, nil)
			writer.holder.comeBack()
			code := protocol.EvsRefusalCode_EVS_REFUSAL_WAIT
			status, _ := EvsRefusalStatus(code)
			held.refusePushes(status, code, false, nil)
			held.server.stateLock.Lock()
			for _, refusal := range held.server.pushRefusals {
				refusal.reply.RetryAfterMs = retryAfterMs
			}
			held.server.stateLock.Unlock()
			settings := writer.test.client.settings
			tries, pushes := 1+settings.ReadRetryCount, writer.holder.pushCount()
			if retryAfterMs != 0 {
				tries = 1
			}
			stopped, heldBy := writer.test.client.writeQueue().deliverRound(t.Context(), true)
			if stopped != nil || !IsEvsRefusal(heldBy, code) {
				t.Fatalf("the round: stopped by %v, held by %v", stopped, heldBy)
			}
			writer.requireCommittedOnceInOrder(t, freeId)
			if pushed := writer.holder.pushCount() - pushes; pushed != tries+1 {
				t.Fatalf("%d pushes in the round, want %d of the repo that waits and one of the other", pushed, tries)
			}
			held.takePushes()
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			held.requireCommittedOnceInOrder(t, heldId)
		})
	}
}

// §7.10's queued revocation goes before every repo's changes, also while a repo is held.
func TestEvsQueueRevocationGoesBeforeEveryLane(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	queue := client.writeQueue()
	gkm := &evsQueueTestRepoGkm{GkmClient: client.args.Gkm}
	client.args.Gkm = gkm
	held, requests := writer.other(t, "held repo")
	held.commit(t, "seed.txt", []byte("seed"))
	stateLock := sync.Mutex{}
	order, pending, comesAfterPush := []string{}, false, false
	sees := func(step string) {
		stateLock.Lock()
		defer stateLock.Unlock()
		order = append(order, step)
		pending = pending || step == "free" && comesAfterPush
	}
	set := func(change func()) {
		stateLock.Lock()
		defer stateLock.Unlock()
		change()
	}
	for step, server := range map[string]*evsTestPushServer{"free": writer.server, "held": held.server} {
		server.stateLock.Lock()
		server.onPush = func(statement *EvsStatement) { sees(step) }
		server.stateLock.Unlock()
	}
	client.args.QueueFirst = func(context.Context) error {
		stateLock.Lock()
		defer stateLock.Unlock()
		if pending {
			return fmt.Errorf("%w: a revocation is still pending", ErrSidecarActPending)
		}
		if step := "revocation"; len(order) == 0 || order[len(order)-1] != step {
			order = append(order, step)
		}
		return nil
	}

	// one repo is held already, and the revocation comes then: a round for every lane asks nothing of the store
	writer.holder.goAway()
	heldId := held.queue(t, "a.txt", []byte("held"), 1, nil)
	gkm.refuse(held.world.repoId, ErrGkmKeyMissing)
	writer.holder.comeBack()
	if stopped, heldBy := queue.deliverRound(t.Context(), true); stopped != nil || !errors.Is(heldBy, ErrGkmKeyMissing) {
		t.Fatalf("the round that holds it: stopped by %v, held by %v", stopped, heldBy)
	}
	writer.holder.goAway()
	firstId := writer.queue(t, "a.txt", []byte("first"), 2, nil)
	secondId := writer.queue(t, "b.txt", []byte("second"), 3, nil)
	writer.holder.comeBack()
	gkm.refuse(held.world.repoId, nil)
	set(func() { order, pending = nil, true })
	pushes, asked := writer.holder.pushCount(), requests()
	for _, all := range []bool{false, true} {
		stopped, heldBy := queue.deliverRound(t.Context(), all)
		if !errors.Is(stopped, errEvsQueueFirst) || !errors.Is(stopped, ErrSidecarActPending) || heldBy != nil {
			t.Fatalf("every lane %v: stopped by %v, held by %v", all, stopped, heldBy)
		}
	}
	if status, err := client.QueueStatus(); err != nil || status.Count != 3 || writer.holder.pushCount() != pushes || requests() != asked {
		t.Fatalf("with the revocation pending: %+v, %v, %d pushes, %d requests of the held repo", status, err, writer.holder.pushCount()-pushes, requests()-asked)
	}

	// filed, it goes before the first change; another comes while that one is on its way, and ends the round before the
	// next, in whichever repo that is, with a repo held beside it
	gkm.refuse(held.world.repoId, ErrGkmKeyMissing)
	set(func() { order, pending, comesAfterPush = nil, false, true })
	stopped, _ := queue.deliverRound(t.Context(), true)
	if !errors.Is(stopped, errEvsQueueFirst) {
		t.Fatalf("the round that a revocation came into: %v", stopped)
	}
	stateLock.Lock()
	if len(order) != 2 || order[0] != "revocation" || order[1] != "free" {
		t.Errorf("the order: %v", order)
	}
	stateLock.Unlock()
	writer.requireCommitted(t, firstId)
	if entry := writer.entry(t, secondId); entry.State != EvsQueueWaiting {
		t.Fatalf("the change behind the revocation: %+v", entry)
	}

	// once all of it passes, everything lands, once each
	gkm.refuse(held.world.repoId, nil)
	set(func() { pending, comesAfterPush = false, false })
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, firstId, secondId)
	held.requireCommittedOnceInOrder(t, heldId)
}

func TestEvsQueueTriesEachHeldRepoAfterItsOwnPause(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	queue := client.writeQueue()
	code := protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED
	status, _ := EvsRefusalStatus(code)
	helds, counts, heldIds := []*evsQueueTestWriter{}, []func() int{}, []Id{}
	writer.holder.goAway()
	for index, label := range []string{"repo one", "repo two", "repo three", "repo four", "repo five"} {
		held, requests := writer.other(t, label)
		held.refusePushes(status, code, true, nil)
		helds, counts = append(helds, held), append(counts, requests)
		heldIds = append(heldIds, held.queue(t, "a.txt", evsTestContent(label, 3000), index+1, nil))
	}
	writer.holder.comeBack()
	requests := func() []int {
		now := []int{}
		for _, count := range counts {
			now = append(now, count())
		}
		return now
	}
	// one round, and which of the held repos it asked anything for
	round := func(want bool) {
		t.Helper()
		before := requests()
		stopped, held := queue.deliverRound(t.Context(), false)
		if stopped != nil || (held != nil) != want {
			t.Fatalf("the round: stopped by %v, held by %v", stopped, held)
		}
		for index, after := range requests() {
			if (before[index] < after) != want {
				t.Fatalf("held repo %d was asked for %d times", index, after-before[index])
			}
		}
	}
	round(true)

	// a new change elsewhere: its round leaves the held ones alone
	writer.holder.goAway()
	freeId := writer.queue(t, "free.txt", []byte("free"), 6, nil)
	writer.holder.comeBack()
	round(false)
	writer.requireCommittedOnceInOrder(t, freeId)

	for _, pause := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		if next, holds := queue.nextHeld(); !holds || next != pause {
			t.Fatalf("the next try comes after %v, %v; want %v", next, holds, pause)
		}
		writer.test.clock.advance(pause - time.Second)
		round(false)
		writer.test.clock.advance(time.Second)
		round(true)
	}

	// what one of them waited for is here: every one is tried at once, and lands
	for _, held := range helds {
		held.takePushes()
	}
	queue.retryHeld()
	if stopped, held := queue.deliverRound(t.Context(), false); stopped != nil || held != nil {
		t.Fatalf("the round after the cause: stopped by %v, held by %v", stopped, held)
	}
	for index, held := range helds {
		held.requireCommittedOnceInOrder(t, heldIds[index])
	}
	if next, holds := queue.nextHeld(); holds {
		t.Fatalf("still held, for %v", next)
	}
}

func TestRecordQueueAcknowledgesPastAHeldRepo(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := &recordQueueAckStore{SidecarStore: testRecordStore(t)}
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	held, _ := writer.other(t, "held repo")
	writer.holder.goAway()
	heldId := held.queue(t, "a.txt", []byte("held"), 1, nil)
	gkm := &evsQueueTestRepoGkm{}
	gkm.refuse(held.world.repoId, ErrGkmKeyMissing)
	refuse := func() {
		gkm.GkmClient = writer.test.client.args.Gkm
		writer.test.client.args.Gkm = gkm
	}
	refuse()
	first := queueRecordNote(t, record, "first in batch")
	second := queueRecordNote(t, record, "second in batch")
	if err := record.Land(t.Context(), []*RecordEntryRef{first, second}); !errors.Is(err, ErrRecordNotLanded) {
		t.Fatalf("a queue position counted as landed: %v", err)
	}
	plan := record.writer.currentPlan(first.LogId)
	if plan == nil || plan.Order == nil || len(plan.Entries) != 2 {
		t.Fatalf("the batch's plan: %+v", plan)
	}
	store.blocked = recordJournalName(second.LogId, second.Seq)
	writer.holder.comeBack()
	for _, restart := range []bool{false, true} {
		if restart {
			writer.restart(t)
			held.follow(writer)
			record = queuedRecordDepositor(t, writer, store)
			refuse()
		}
		if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, ErrGkmKeyMissing) {
			t.Fatalf("restarted %v: the round: %v", restart, err)
		}
		if len(seen.requests) != 1 || record.writer.landed(second.LogId, second.Seq) {
			t.Fatalf("restarted %v: %d posts, the second entry landed: %v", restart, len(seen.requests), record.writer.landed(second.LogId, second.Seq))
		}
	}
	store.blocked = ""
	if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, ErrGkmKeyMissing) {
		t.Fatalf("the round that acknowledges: %v", err)
	}
	writer.requireCommitted(t, plan.Order.QueueId)
	if journal, err := store.List(recordJournalDirectory + "/"); err != nil || len(journal) != 0 || len(seen.requests) != 1 {
		t.Fatalf("after the acknowledgement: journal %v, %v, %d posts", journal, err, len(seen.requests))
	}
	if entry := held.entry(t, heldId); entry.State != EvsQueueWaiting {
		t.Fatalf("the held repo's change: %+v", entry)
	}
	gkm.refuse(held.world.repoId, nil)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	held.requireCommittedOnceInOrder(t, heldId)
}
