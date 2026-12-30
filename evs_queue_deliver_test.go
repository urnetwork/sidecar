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
//	outcomes      evs's answer for good ends a change refused with its code, the queue going on; a failure of which
//	              nothing says that it passes stops the round, and past QueueFailureCount ends the change refused
//	              (EVS_QUEUE_FAILED); outcomes are kept QueueOutcomeKeep, then pruned, but for those whose content is
//	              kept for the person (evs_queue_kept_test.go; owner decision 1458)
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
	"io"
	"net/http"
	"slices"
	"strings"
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
		func(t *testing.T) {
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
		}(t)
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

// The first online FILE POST observes the complete durable journal. A kill before recording its reply resolves
// from the verified history without another statement POST.
func TestEvsQueueJournalsFirstOnlineFileBeforePosting(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.txt", []byte("seed"))
	const effectKey = "online-file"
	client := writer.test.client
	transport := writer.holder.next
	var queueId Id
	postCount := 0
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
			return transport.RoundTrip(request)
		}
		postCount += 1
		entry, ok, err := client.QueueLookup(effectKey)
		if err != nil || !ok || entry.State != EvsQueueWaiting {
			t.Fatalf("first POST had no durable effect record: %+v, %v, %v", entry, ok, err)
		}
		queueId = entry.QueueId
		if count := client.QueueCount(); count != 0 {
			t.Fatalf("foreground attempt reported as waiting: %d", count)
		}
		store, err := client.writeQueue().store()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(request.Body)
		request.Body.Close()
		message := &protocol.EvsPushRequest{}
		if err != nil || proto.Unmarshal(body, message) != nil {
			t.Fatalf("first push body: %v", err)
		}
		statement, err := ParseEvsStatement(message.GetStatement())
		if err != nil {
			t.Fatal(err)
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			t.Fatal(err)
		}
		prefix := evsQueueFileAttemptName(queueId, pushId)
		requests, err := evsCacheReadJson[evsQueueFileRequests](store, prefix+"requests")
		if err != nil || requests == nil || requests.Push == nil {
			t.Fatalf("exact request journal before POST: %+v, %v", requests, err)
		}
		reader, err := store.Open(requests.Push.name(prefix + "push-"))
		if err != nil {
			t.Fatal(err)
		}
		saved, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(saved, body) {
			t.Fatal("journaled body differs from first POST")
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		return transport.RoundTrip(request)
	})
	client.writeQueue().killAt = func(point string) error {
		if point == "online.after-post" {
			return errEvsQueueTestKill
		}
		return nil
	}
	write := func(args *EvsWriteArgs) { args.EffectKey = effectKey }
	_, err := writer.writeWith(t, "online.txt", []byte("committed"), write)
	if !errors.Is(err, errEvsQueueKilled) || postCount != 1 {
		t.Fatalf("lost result after first POST: %v, %d posts", err, postCount)
	}
	writer.restart(t)
	if _, err := writer.writeWith(t, "online.txt", []byte("committed"), write); !errors.Is(err, ErrEvsQueueEffectExists) {
		t.Fatalf("effect retry attempted another write: %v", err)
	}
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, queueId)
	if postCount != 1 {
		t.Fatalf("history recovery sent %d POSTs", postCount)
	}
}

// A new Genesis at the same holder cannot claim an unresolved foreground request.
func TestEvsQueueKeepsAnOnlineAttemptAtItsOriginalStore(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.writeQueue().killAt = func(point string) error {
		if point == "sent" {
			return errEvsQueueTestKill
		}
		return nil
	}
	_, err := writer.writeWith(t, "online.txt", []byte("waiting"), func(args *EvsWriteArgs) {
		args.EffectKey = "at original store"
	})
	if !errors.Is(err, errEvsQueueKilled) || writer.holder.pushCount() != 0 {
		t.Fatalf("first POST went past the kill: %v", err)
	}
	writer.restart(t)
	writer.holder.genesis = [32]byte{2}
	writer.hold(t)
	client = writer.test.client
	if err := client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueStoreChanged) {
		t.Fatalf("a different Genesis could resolve the first store's attempt: %v", err)
	}
	entry, ok, err := client.QueueLookup("at original store")
	if err != nil || !ok || entry.State != EvsQueueWaiting || writer.holder.pushCount() != 0 {
		t.Fatalf("the first store's request was not kept: %+v, %v, %v", entry, ok, err)
	}
}

// A store that moved whole keeps its Genesis, and what waits for it goes to the device that holds it now, in the order
// made: a change queued while the old holder was away, and one that the old holder refused as moved, which goes again
// as it is and does not wait out the time in which a lost answer could still show.
func TestEvsQueueFollowsAStoreThatMovedWhole(t *testing.T) {
	for _, tc := range []struct {
		name  string
		moved bool
	}{
		{name: "queued while the old holder was away"},
		{name: "refused as moved by the old holder", moved: true},
	} {
		func() {
			defer nameTestCase(t, tc.name)()
			writer := newEvsQueueTestWriter(t)
			writer.commit(t, "notes.txt", []byte("committed"))
			refusal := &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED}}
			if tc.moved {
				writer.server.stateLock.Lock()
				writer.server.pushRefusals = append(writer.server.pushRefusals, refusal)
				writer.server.stateLock.Unlock()
			} else {
				writer.holder.goAway()
			}
			firstId := writer.queue(t, "notes.txt", []byte("written as the store moved"), 1, nil)
			writer.restart(t)

			writer.holder.holderId = evsTestId("the next holder")
			writer.hold(t)
			writer.holder.goAway()
			// the path's newest change is still the one made before the move
			secondId := writer.queue(t, "notes.txt", []byte("written after it"), 2, func(args *EvsWriteArgs) { args.IfQueued = &firstId })
			writer.holder.comeBack()
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatalf("delivery to the store's next holder: %v", err)
			}
			writer.requireCommittedOnceInOrder(t, firstId, secondId)
			writer.requireRead(t, "notes.txt", []byte("written after it"))
		}()
	}
}

// A caller's context whose time runs out as the test says, not by a clock.
type evsQueueRunOutTestContext struct {
	context.Context
	done chan struct{}
}

func (self *evsQueueRunOutTestContext) Done() <-chan struct{} {
	return self.done
}

// The deadline's error once done is closed.
func (self *evsQueueRunOutTestContext) Err() error {
	select {
	case <-self.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// A deposit whose caller runs out of time while the holder is silent answers that it waits, since its kept record
// delivers it: a caller told that it failed would deposit it again.
func TestEvsQueueKeepsADepositItsCallerRanOutOfTimeFor(t *testing.T) {
	for _, tc := range []struct {
		name string
		// the request nothing answers
		silent string
	}{
		{name: "before anything was sent", silent: http.MethodPut},
		{name: "once it may have landed", silent: http.MethodPost},
	} {
		func() {
			defer nameTestCase(t, tc.name)()
			writer := newEvsQueueTestWriter(t)
			client := writer.test.client
			repoId := writer.world.repoId
			key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
				RepoId: repoId, GroupId: evsTestId("queue deposit group"), Generation: 1,
				Commitment: evsTestBytes("queue deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
				NotAfter: writer.test.clock.Now().Add(time.Hour),
			}}
			segments := &evsTestTransport{handler: http.HandlerFunc(writer.server.serveSegment)}
			ctx := &evsQueueRunOutTestContext{Context: t.Context(), done: make(chan struct{})}
			unanswered := 0
			writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.Method != tc.silent {
					return segments.RoundTrip(request)
				}
				if unanswered == 0 {
					close(ctx.done)
				}
				unanswered += 1
				return nil, context.DeadlineExceeded
			})
			body := []byte("the holder said nothing")
			result, err := writer.repo.Deposit(ctx, &EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))})
			if err != nil || result == nil || result.Queued == nil || unanswered == 0 {
				t.Fatalf("a deposit its caller ran out of time for: %+v, %v, %d unanswered", result, err, unanswered)
			}
			if waiting, err := client.QueueWaiting(true); err != nil || len(waiting) != 1 || waiting[0].QueueId != result.Queued.QueueId {
				t.Fatalf("what waits for the holder: %d changes, %v", len(waiting), err)
			}
		}()
	}
}

// A restarted depositor can ask only about the exact request it posted, even if its reply was lost.
func TestEvsQueueJournalsAndReplaysTheFirstOnlineDeposit(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	repoId := writer.world.repoId
	key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("queue deposit group"), Generation: 1,
		Commitment: evsTestBytes("queue deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
	const effectKey = "online-deposit"
	var originalRequest []byte
	var queueId Id
	posts, uploads := 0, 0
	handler := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut {
			record := requirePreparedQueueEffect(t, client, effectKey, EvsQueueKindDeposit)
			queueId = record.QueueId
			uploads += 1
			writer.server.serveSegment(response, request)
			return
		}
		posts += 1
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		if posts == 1 {
			entry, ok, err := client.QueueLookup(effectKey)
			if err != nil || !ok || entry.State != EvsQueueWaiting || entry.Kind != EvsQueueKindDeposit {
				t.Fatalf("the deposit reached the holder before its journal: %+v, %v, %v", entry, ok, err)
			}
			if queueId != entry.QueueId {
				t.Fatal("the first POST used a different work item from the segment PUT")
			}
			store, err := client.writeQueue().store()
			if err != nil {
				t.Fatal(err)
			}
			entries, err := store.List(evsQueueWaitingPrefix)
			if err != nil || len(entries) != 1 {
				t.Fatalf("deposit queue before POST: %v, %v", entries, err)
			}
			record, err := client.writeQueue().readRecord(store, entries[0].Name)
			if err != nil || record.Deposit == nil || !bytes.Equal(record.Deposit.Request, body) {
				t.Fatalf("journaled deposit bytes differ from first POST: %v", err)
			}
			originalRequest = body
		} else if !bytes.Equal(originalRequest, body) {
			t.Fatal("a restart prepared another deposit")
		}
		reply, err := proto.Marshal(&protocol.EvsPushReply{Version: 1, DepositHead: &protocol.EvsDepositHead{
			Version: 1, Chain: evsTestBytes("queue deposit head", 32),
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := response.Write(reply); err != nil {
			t.Fatal(err)
		}
	})
	writer.holder.next = &evsTestTransport{handler: handler}
	client.writeQueue().killAt = func(point string) error {
		if point == "online.after-post" {
			return errEvsQueueTestKill
		}
		return nil
	}
	body := []byte("accepted exactly once")
	_, err = writer.repo.Deposit(t.Context(), &EvsDepositArgs{
		Body: bytes.NewReader(body), Size: int64(len(body)), EffectKey: effectKey,
	})
	if !errors.Is(err, errEvsQueueKilled) || posts != 1 || uploads != 1 {
		t.Fatalf("lost deposit result: %v, %d POSTs, %d uploads", err, posts, uploads)
	}
	writer.restart(t)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry := writer.entry(t, queueId)
	if entry.State != EvsQueueCommitted || entry.EntryId == (EvsToken{}) || posts != 2 || uploads != 1 {
		t.Fatalf("replayed deposit: %+v, %d POSTs, %d uploads", entry, posts, uploads)
	}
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
	kept, err := writer.test.client.writeQueue().oldest(nil)
	if err != nil || kept == nil || len(kept.Attempts) != 1 || kept.Failures != 0 {
		t.Fatalf("the record after the kill: %+v, %v", kept, err)
	}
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
	record, err := queue.oldest(nil)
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
	checksBeforeRound := len(order)
	writer.server.stateLock.Lock()
	writer.server.onPush = func(statement *EvsStatement) {
		order = append(order, "push")
	}
	writer.server.stateLock.Unlock()
	if err := client.DeliverQueue(context.Background()); !errors.Is(err, errEvsQueueFirst) || !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a round while a revocation is pending: %v", err)
	}
	if client.QueueCount() != 1 || len(order) != checksBeforeRound+1 {
		t.Fatalf("the round sent %v", order)
	}
	pending = false
	if err := client.DeliverQueue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(order) < 3 || order[len(order)-1] != "push" {
		t.Fatalf("the order %v", order)
	}
	for _, step := range order[:len(order)-1] {
		if step != "first" {
			t.Fatalf("the order %v", order)
		}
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
		func(t *testing.T) {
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
		}(t)
	}
}

// Outcomes: a queued push whose repo the holder's config dropped meanwhile is refused with its code (REPO_DELETED),
// and the queue goes on to the next; a failure of which nothing says that it passes stops the round, counted, and past
// QueueFailureCount ends the change refused with EVS_QUEUE_FAILED; a change's outcome is kept QueueOutcomeKeep and
// then pruned, its effect key with it, but a refused change of a person's stays past it, until they deleted it (owner
// decision 1466). A full cluster's answer no longer ends a change (owner decision 1458, TestEvsQueueWaitsForWhatCanPass).
func TestEvsQueueRefusedChangeKeepsItsCode(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.QueueFailureCount = 2
	client.args.QueueRepoName = func(Id) string { return "notes" }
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

	// a failure that says nothing, each round
	writer.holder.goAway()
	failingId := writer.queue(t, "out/c.txt", []byte("c"), 1, nil)
	writer.holder.comeBack()
	gkm := &evsTestEnsureRefusedGkm{GkmClient: client.args.Gkm}
	client.args.Gkm = gkm
	gkm.set(errors.New("the test's failure without a reason"))
	if err := client.DeliverQueue(context.Background()); err == nil || client.QueueCount() != 1 {
		t.Fatalf("the first failing round: %v, %d waiting", err, client.QueueCount())
	}
	if entry := writer.entry(t, failingId); entry.State != EvsQueueWaiting {
		t.Fatalf("after one failure: %+v", entry)
	}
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

	gkm.set(nil)
	// a write whose caller had the refusal as its answer is counted, and told nobody else
	writer.server.stateLock.Lock()
	writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
		status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
	})
	writer.server.stateLock.Unlock()
	if result, err := writer.writeWith(t, "out/d.txt", []byte("d"), nil); err == nil {
		t.Fatalf("a refused write online answered %+v", result)
	}
	requireTold := func(when string, count int, repo string, path string, code string) {
		t.Helper()
		state := &SidecarStorageState{}
		writer.test.client.fillQueueStatus(state)
		if state.Refused != count || state.RefusedRepo != repo || state.RefusedPath != path || state.RefusedCode != code {
			t.Fatalf("%s the storage status tells of %d, %q in %q: %s", when, state.Refused, state.RefusedPath, state.RefusedRepo, state.RefusedCode)
		}
	}
	if status, err := client.QueueStatus(); err != nil || status.Refused != 3 {
		t.Fatalf("the status after a refused write online: %+v, %v", status, err)
	}
	requireTold("before the restart", 2, "notes", "out/c.txt", EvsQueueCodeFailed)
	writer.restart(t)
	requireTold("after the restart", 2, "notes", "out/c.txt", EvsQueueCodeFailed)
	client = writer.test.client
	writer.test.clock.advance(client.settings.QueueOutcomeKeep + time.Minute)
	requireTold("past the keep", 0, "", "", "")

	// kept a week, then the refused ones stay for the person, and once deleted are pruned at the next load
	writer.test.clock.advance(client.settings.QueueOutcomeKeep + time.Hour)
	writer.restart(t)
	if entry, ok, err := writer.test.client.QueueLookup("refused a"); err != nil || !ok || entry.QueueId != refusedId || entry.Code != "REPO_DELETED" {
		t.Fatalf("a refused change the person hasn't decided on: %+v, %v, %v", entry, ok, err)
	}
	if status, err := writer.test.client.QueueStatus(); err != nil || status.Refused != 2 {
		t.Fatalf("the status before the person decided: %+v, %v", status, err)
	}
	for _, queueId := range []Id{refusedId, failingId} {
		if _, err := writer.test.client.SettleChange(t.Context(), queueId, EvsConflictDelete, nil); err != nil {
			t.Fatal(err)
		}
	}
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

// A device that was away for days may seal nothing new in a shared group until another device confirms its log
// (HeadStopState.SealAllowed). What it queued waits for that however long it takes, and lands then.
func TestEvsQueueKeepsAChangeWhileSealingIsStopped(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.QueueFailureCount = 2
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	queueId := writer.queue(t, "out/a.txt", []byte("written while away"), 1, nil)
	gkm := &evsTestEnsureRefusedGkm{GkmClient: client.args.Gkm}
	client.args.Gkm = gkm
	gkm.set(&HeadStopError{Cause: HeadStopUnwitnessed, GroupId: evsTestId("group"), Since: client.clock.Now()})
	writer.holder.comeBack()
	for range client.settings.QueueFailureCount + 2 {
		if err := client.DeliverQueue(t.Context()); !errors.Is(err, ErrHeadStop) {
			t.Fatalf("a round while sealing is stopped: %v", err)
		}
		if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting {
			t.Fatalf("the change while sealing is stopped: %+v", entry)
		}
	}
	gkm.set(nil)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
}

// A person told that their files were not saved makes one change again, and it is saved: the storage status names that
// file no more, neither at once nor after a restart, and still names the one nobody saved. The same path in another
// branch, and a change that is refused too, take nothing back.
func TestEvsQueueRefusalEndsOnceTheFileIsSaved(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.test.client.args.QueueRepoName = func(Id) string { return "notes" }
	writer.commit(t, "out/seed.txt", []byte("seed"))
	refuse := func(count int) {
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		for range count {
			writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
				status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
			})
		}
	}
	requireTold := func(when string, count int, path string) {
		t.Helper()
		state := &SidecarStorageState{}
		writer.test.client.fillQueueStatus(state)
		if state.Refused != count || state.RefusedPath != path || (state.RefusedCode != "") != (count != 0) {
			t.Fatalf("%s the storage status tells of %d, %q: %q, want %d, %q", when, state.Refused, state.RefusedPath, state.RefusedCode, count, path)
		}
	}
	deliver := func() {
		t.Helper()
		writer.holder.comeBack()
		if err := writer.test.client.DeliverQueue(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	writer.holder.goAway()
	writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
	writer.queue(t, "out/b.txt", []byte("b"), 2, nil)
	refuse(2)
	deliver()
	requireTold("after both were refused", 2, "out/b.txt")

	// refused again: nothing was saved, and its caller had this one as its answer
	refuse(1)
	if result, err := writer.writeWith(t, "out/b.txt", []byte("b again"), nil); err == nil {
		t.Fatalf("a refused write online answered %+v", result)
	}
	requireTold("after a second refusal", 2, "out/b.txt")

	writer.commit(t, "out/b.txt", []byte("b at last"))
	requireTold("once b is saved online", 1, "out/a.txt")
	writer.restart(t)
	requireTold("after a restart", 1, "out/a.txt")

	// and through the queue
	writer.holder.goAway()
	writer.queue(t, "out/a.txt", []byte("a at last"), 1, nil)
	requireTold("while the change made again waits", 1, "out/a.txt")
	deliver()
	requireTold("once a is saved", 0, "")
	writer.restart(t)
	requireTold("after the last restart", 0, "")
}

// The change is made again where no change in the queue tells that it was saved: on the store of the network itself, or on
// this device's own island, or by a file editor, which names the exact version, at the holder. The storage status names the
// file no more, neither at once nor after a restart. A save that evs refuses, and a re-key or a copy, which make no change
// of the person's, take nothing back.
func TestEvsQueueRefusalEndsOnceTheFileIsSavedWithNoRecord(t *testing.T) {
	for _, held := range []bool{false, true} {
		writer := newEvsQueueTestWriter(t)
		writer.commit(t, "out/seed.txt", []byte("seed"))
		refuse := func(count int) {
			writer.server.stateLock.Lock()
			defer writer.server.stateLock.Unlock()
			for range count {
				writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
					status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
				})
			}
		}
		start := func() {
			writer.restart(t)
			if !held {
				endpoint := StorageEndpoint{Url: "https://evs.example", Transport: &evsTestTransport{handler: writer.server}, PeerAuthenticated: true}
				if err := writer.test.client.SetStoreEndpoint(endpoint); err != nil {
					t.Fatal(err)
				}
			}
		}
		requireTold := func(when string, count int, path string) {
			t.Helper()
			state := &SidecarStorageState{}
			writer.test.client.fillQueueStatus(state)
			if state.Refused != count || state.RefusedPath != path {
				t.Fatalf("held by another device %t, %s the storage status tells of %d, %q, want %d, %q", held, when, state.Refused, state.RefusedPath, count, path)
			}
		}
		save := func(path string, content string, change func(args *EvsWritePathsArgs)) error {
			writer.server.know(path)
			args := &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: path, Content: strings.NewReader(content)}}, saves: true}
			if change != nil {
				change(args)
			}
			_, err := writer.repo.WritePaths(t.Context(), args)
			return err
		}

		writer.holder.goAway()
		writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
		writer.queue(t, "out/b.txt", []byte("b"), 2, nil)
		refuse(2)
		writer.holder.comeBack()
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(err)
		}
		requireTold("after both were refused", 2, "out/b.txt")

		start()
		refuse(1)
		if err := save("out/b.txt", "b refused", nil); err == nil {
			t.Fatal("a refused save answered nothing")
		}
		requireTold("after a save that was refused", 2, "out/b.txt")
		if err := save("out/b.txt", "b as it was", func(args *EvsWritePathsArgs) { args.saves = false }); err != nil {
			t.Fatal(err)
		}
		requireTold("after a copy or a re-key", 2, "out/b.txt")

		if held {
			if err := save("out/b.txt", "b at last", nil); err != nil {
				t.Fatal(err)
			}
		} else {
			writer.commit(t, "out/b.txt", []byte("b at last"))
		}
		requireTold("once b is saved", 1, "out/a.txt")
		start()
		requireTold("after a restart", 1, "out/a.txt")
		if err := save("out/a.txt", "a at last", nil); err != nil {
			t.Fatal(err)
		}
		requireTold("once a is saved", 0, "")
		start()
		requireTold("after the last restart", 0, "")
	}
}

// Which saves take a refusal back: a later one, of every path it wrote, in the same branch of the same repo, or of the
// repo made again under its name.
func TestEvsQueueRefusalsPastASavedChange(t *testing.T) {
	repoId, madeAgain, pushId := testConfigId("refusal repo"), testConfigId("refusal repo made again"), testConfigId("refusal push")
	refusals := func() []evsQueueRefusal {
		return []evsQueueRefusal{
			{seq: 4, repoId: repoId, refName: string(EvsMainRefName), repo: "notes", paths: []string{"a", "b"}, code: "REPO_DELETED"},
			{seq: 5, repoId: repoId, repo: "notes", code: "REPO_DELETED"},
		}
	}
	saved := func(change func(record *evsQueueRecord), paths ...string) *evsQueueRecord {
		record := &evsQueueRecord{State: EvsQueueCommitted, Kind: EvsQueueKindFile, Seq: 6, RepoId: repoId, RepoName: "notes", PushId: &pushId}
		for _, path := range paths {
			record.Writes = append(record.Writes, &evsQueueWrite{Path: path})
		}
		if change != nil {
			change(record)
		}
		return record
	}
	for _, c := range []struct {
		name   string
		record *evsQueueRecord
		left   []string
	}{
		{name: "one path of two", record: saved(nil, "a"), left: []string{"b"}},
		{name: "every path", record: saved(nil, "b", "a", "c")},
		{name: "another path", record: saved(nil, "c"), left: []string{"a", "b"}},
		{name: "an earlier change", record: saved(func(record *evsQueueRecord) { record.Seq = 3 }, "a", "b"), left: []string{"a", "b"}},
		{name: "another branch", record: saved(func(record *evsQueueRecord) { record.RefName = []byte("refs/heads/other") }, "a", "b"), left: []string{"a", "b"}},
		{name: "another repo", record: saved(func(record *evsQueueRecord) { record.RepoId, record.RepoName = madeAgain, "other" }, "a", "b"), left: []string{"a", "b"}},
		{name: "the repo made again", record: saved(func(record *evsQueueRecord) { record.RepoId = madeAgain }, "a", "b")},
		{name: "a repo with no name here", record: saved(func(record *evsQueueRecord) { record.RepoId, record.RepoName = madeAgain, "" }, "a", "b"), left: []string{"a", "b"}},
		{name: "a refused change", record: saved(func(record *evsQueueRecord) { record.State = EvsQueueRefused }, "a", "b"), left: []string{"a", "b"}},
		{name: "a change that ended with its repo", record: saved(func(record *evsQueueRecord) { record.PushId = nil }, "a", "b"), left: []string{"a", "b"}},
		{name: "a change the island took", record: saved(func(record *evsQueueRecord) { record.PushId, record.OnIsland = nil, true }, "a", "b")},
	} {
		before := refusals()
		standing := evsQueueRefusalsPast(before, c.record)
		if len(standing) == 0 || len(standing[len(standing)-1].paths) != 0 {
			t.Fatalf("%s: a refused deposit fell: %+v", c.name, standing)
		}
		left := []string(nil)
		if len(standing) == 2 {
			left = standing[0].paths
		}
		if !slices.Equal(left, c.left) || !slices.Equal(before[0].paths, []string{"a", "b"}) {
			t.Errorf("%s: %q stand, want %q; the list before holds %q", c.name, left, c.left, before[0].paths)
		}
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
	record, err := client.writeQueue().oldest(nil)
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
	// this device joined that store, so the log's client dials the holder, which answers nothing: EVS_HOLDER_OFFLINE
	if inUse, err := world.sidecar.CompleteStoreJoin(bytes.Repeat([]byte{0x5a}, 32)); err != nil || inUse.Mode != StorageModeNetwork {
		t.Fatalf("the device's store after its join: %+v, %v", inUse, err)
	}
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
	// this device joined that store, so the log's client dials the holder, which answers nothing: EVS_HOLDER_OFFLINE
	if inUse, err := world.sidecar.CompleteStoreJoin(bytes.Repeat([]byte{0x5a}, 32)); err != nil || inUse.Mode != StorageModeNetwork {
		t.Fatalf("the device's store after its join: %+v, %v", inUse, err)
	}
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

// A foreground send already has a sequence number. It owns that sequence while its response is in flight.
func TestEvsQueueOrdersALaterWriteBehindForegroundSent(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "ordered.txt", []byte("seed"))
	client := writer.test.client
	transport := writer.holder.next
	var firstId, secondId Id
	fenced := false
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") && !fenced {
			fenced = true
			entry, ok, err := client.QueueLookup("first-foreground")
			if err != nil || !ok {
				t.Fatalf("first journal record: %+v, %v, %v", entry, ok, err)
			}
			firstId = entry.QueueId
			secondId = writer.queue(t, "ordered.txt", []byte("two"), 1, func(args *EvsWriteArgs) {
				args.IfQueued = &firstId
			})
			if err := client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueOnline) {
				t.Fatalf("delivery overtook the foreground send: %v", err)
			}
		}
		return transport.RoundTrip(request)
	})
	if _, err := writer.writeWith(t, "ordered.txt", []byte("one"), func(args *EvsWriteArgs) {
		args.EffectKey = "first-foreground"
	}); err != nil {
		t.Fatal(err)
	}
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, firstId, secondId)
	writer.requireRead(t, "ordered.txt", []byte("two"))
}

// The selected source only dispatches records from its Genesis. Old records stay available to status and effect lookup.
func TestEvsQueueDeliversPastAHeldStoreOrLegacyRecord(t *testing.T) {
	for _, name := range []string{"other-genesis", "legacy"} {
		func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			writer.commit(t, "same.txt", []byte("seed"))
			writer.holder.goAway()
			oldId := writer.queue(t, "same.txt", []byte("parked"), 1, nil)
			if name == "legacy" {
				queue := writer.test.client.writeQueue()
				record, err := queue.oldest(nil)
				if err != nil || record == nil {
					t.Fatalf("old record: %+v, %v", record, err)
				}
				store, err := queue.store()
				if err != nil {
					t.Fatal(err)
				}
				record.Source = nil
				if err := queue.writeRecord(store, record); err != nil {
					t.Fatal(err)
				}
			}
			writer.restart(t)
			writer.holder.genesis = [32]byte{2}
			writer.hold(t)
			writer.holder.goAway()
			if _, err := writer.writeWith(t, "same.txt", []byte("wrong base"), func(args *EvsWriteArgs) {
				args.IfQueued = &oldId
			}); !evsQueueConflictOf(err) {
				t.Fatalf("a previously selected source supplied the base: %v", err)
			}
			newId := writer.queue(t, "same.txt", []byte("selected"), 2, nil)
			writer.holder.comeBack()
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			writer.requireCommitted(t, newId)
			if entry := writer.entry(t, oldId); entry.State != EvsQueueWaiting {
				t.Fatalf("the parked record changed: %+v", entry)
			}
			writer.requireRead(t, "same.txt", []byte("selected"))
		}(t)
	}
}

// A revocation can be added while a request is in flight. Recheck it before the next mutation attempt.
func TestEvsQueueRechecksRevocationsBeforeAnOnlineRetry(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "retry.txt", []byte("seed"))
	client := writer.test.client
	client.settings.PushRetryCount = 2
	client.settings.ReadRetryWait = 0
	const effectKey = "foreground retry while revoked"
	pending, busy := false, true
	client.args.QueueFirst = func(context.Context) error {
		if pending {
			return ErrSidecarActPending
		}
		return nil
	}
	transport := writer.holder.next
	posts := 0
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
			return transport.RoundTrip(request)
		}
		posts++
		if !busy {
			return transport.RoundTrip(request)
		}
		pending = true
		refusal, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_WAIT})
		if err != nil {
			t.Fatal(err)
		}
		request.Body.Close()
		return &http.Response{
			StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(refusal)),
		}, nil
	})
	id := writer.queue(t, "retry.txt", []byte("awaits revocation"), 1, func(args *EvsWriteArgs) {
		args.EffectKey = effectKey
	})
	if posts != 1 {
		t.Fatalf("a retry passed the pending revocation: %d POSTs", posts)
	}
	if entry, ok, err := client.QueueLookup(effectKey); err != nil || !ok || entry.QueueId != id || entry.State != EvsQueueWaiting {
		t.Fatalf("durable attempt after revocation: %+v, %v, %v", entry, ok, err)
	}
	if err := client.DeliverQueue(t.Context()); !errors.Is(err, ErrSidecarActPending) || posts != 1 {
		t.Fatalf("background delivery with revocation: %v, %d POSTs", err, posts)
	}

	// the change waits for the revocation alone: evs applied nothing of the one send, and the next was not made
	pending, busy = false, false
	if err := client.DeliverQueue(t.Context()); err != nil || posts != 2 {
		t.Fatalf("delivery once the revocation is through: %v, %d POSTs", err, posts)
	}
	writer.requireCommittedOnceInOrder(t, id)
}

// A MOVING refusal proves the first send did not apply. If the move aborts, retry its exact request at the source.
func TestEvsQueueReplaysTheSameFileRequestAfterAnAbortedMove(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.txt", []byte("seed"))
	transport := writer.holder.next
	var first []byte
	posts := 0
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
			return transport.RoundTrip(request)
		}
		data, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		posts++
		if posts == 1 {
			first = data
			refusal, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING})
			if err != nil {
				t.Fatal(err)
			}
			return &http.Response{
				StatusCode: http.StatusConflict, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(refusal)),
			}, nil
		}
		if !bytes.Equal(first, data) {
			t.Fatal("the source received a different statement or request after the abort")
		}
		request.Body = io.NopCloser(bytes.NewReader(data))
		return transport.RoundTrip(request)
	})
	queueId := writer.queue(t, "cutover.txt", []byte("same request after abort"), 1, nil)
	writer.restart(t)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if posts != 2 {
		t.Fatalf("source POSTs across the aborted move: %d", posts)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
}

// A site loss takes the base of a change that was sent and not answered, and a repo admin's reseed names the shorter
// history: the statement can never land there, so the change is sealed again on it and those behind it go on, whether
// the ref has grown since or not. Until the device has the reseed, it takes nothing from the lower head.
func TestEvsQueueGoesOnAfterItsBaseWasLost(t *testing.T) {
	for _, grownCount := range []int{0, 1, 2} {
		writer := newEvsQueueTestWriter(t)
		world := writer.world
		func() {
			world.config.stateLock.Lock()
			defer world.config.stateLock.Unlock()
			world.config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: world.signer.sidecarId.Bytes()}}
		}()
		writer.commit(t, "lost/seed.txt", []byte("seed"))
		standing := world.snapshot()
		writer.commit(t, "lost/gone.txt", []byte("gone"))
		writer.holder.goAway()
		sentId := writer.queue(t, "lost/sent.txt", []byte("sent"), 1, nil)
		behindId := writer.queue(t, "lost/behind.txt", []byte("behind"), 2, nil)
		writer.holder.comeBack()
		writer.test.client.writeQueue().killAt = func(point string) error {
			if point == "sent" {
				return errEvsQueueTestKill
			}
			return nil
		}
		if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueTestKill) {
			t.Fatalf("%d: the kill after SENT: %v", grownCount, err)
		}
		writer.restart(t)

		world.restore(standing)
		if err := writer.test.client.DeliverQueue(t.Context()); err == nil || writer.test.client.QueueCount() != 2 {
			t.Fatalf("%d: a lower head with no reseed: %v, %d changes wait", grownCount, err, writer.test.client.QueueCount())
		}
		version, chain := world.head()
		reseed, err := SignEvsReseed(world.signer.sign, world.repoId, world.refId, version, chain, []byte("incident"))
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.test.client.verifier.AcceptReseed(reseed, world.repoId, world.refId, world.headSummaryNow()); err != nil {
			t.Fatal(err)
		}
		if 0 < grownCount {
			phone := writer.otherWriter(t, "phone")
			for i := range grownCount {
				if _, err := phone.write(t, fmt.Sprintf("lost/phone-%d.txt", i), []byte("phone")); err != nil {
					t.Fatal(err)
				}
			}
		}
		// the loss is read back from the store, as a device started since has it
		writer.restart(t)
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatalf("%d: a round after the loss: %v", grownCount, err)
		}
		writer.requireCommittedOnceInOrder(t, sentId, behindId)
		writer.requireRead(t, "lost/sent.txt", []byte("sent"))
	}
}

// A push that found the holder gone before it was sent has nothing to wait for: the same statement goes at the next round
// that reaches the holder, however often it was tried, from the caller's own try and from a delivery alike.
func TestEvsQueueSendsAgainAPushThatNeverReachedTheHolder(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.txt", []byte("seed"))
	transport := writer.holder.next
	unreached := 0
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if 0 < unreached && request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
			unreached -= 1
			request.Body.Close()
			return nil, &EvsHolderOfflineError{HolderId: writer.holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline}
		}
		return transport.RoundTrip(request)
	})
	deliver := func(what string, want error) {
		t.Helper()
		if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", what, err, want)
		}
	}

	// the caller's own try finds the holder gone, and so does the first round
	unreached = 2
	posted := writer.postedStatementCount()
	tried := writer.queue(t, "unsent/tried.txt", []byte("tried"), 1, nil)
	deliver("a round that finds it gone too", ErrEvsHolderOffline)
	writer.restart(t)
	deliver("a round that reaches it", nil)
	if count := writer.postedStatementCount() - posted; count != 1 {
		t.Fatalf("the holder was sent %d statements of the change, want 1", count)
	}

	// a change made with the holder away, whose first push finds it gone again
	writer.holder.goAway()
	delivered := writer.queue(t, "unsent/delivered.txt", []byte("delivered"), 1, nil)
	writer.holder.comeBack()
	unreached = 1
	deliver("a delivery that finds it gone", ErrEvsHolderOffline)
	deliver("the round after it", nil)
	if count := writer.postedStatementCount() - posted; count != 2 {
		t.Fatalf("the holder was sent %d statements of the two changes, want 2", count)
	}
	writer.requireCommittedOnceInOrder(t, tried, delivered)
}

// A holder that is switched off with the push in hand reads as away too, and may have committed it: the statement is not
// sent again before the history says that it did not land.
func TestEvsQueueWaitsForAPushWhoseHolderLeftBeforeItsAnswer(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.txt", []byte("seed"))
	transport := writer.holder.next
	pushes := 0
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
			return transport.RoundTrip(request)
		}
		if pushes += 1; pushes != 1 {
			return transport.RoundTrip(request)
		}
		request.Body.Close()
		return nil, &EvsHolderOfflineError{HolderId: writer.holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline, Unanswered: true}
	})
	queued := writer.queue(t, "sent/unanswered.txt", []byte("unanswered"), 1, nil)
	writer.restart(t)
	if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueuePending) || pushes != 1 {
		t.Fatalf("a push that the holder may have taken: %v, %d sends", err, pushes)
	}
	writer.test.clock.advance(evsQueueStatementPostBound + 2*writer.test.client.settings.JournalResolveMargin)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil || pushes != 2 {
		t.Fatalf("once it can no longer land: %v, %d sends", err, pushes)
	}
	writer.requireCommittedOnceInOrder(t, queued)
}

// A crash before the seal leaves the signed statement, every PART body and the seal-only slots durable.
func TestEvsQueueRetainsMultipartSlotsBeforeTheFirstPart(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	signer := newEvsTestSigner("multipart journal")
	plan := evsTestSlotPlan(t, signer, "multipart journal", 1025, 2)
	built, _ := evsTestBuildAndCheck(t, signer, plan)
	slotBytes := bytes.Clone(built.SlotBodies)
	if len(built.Parts) < 2 || len(slotBytes) == 0 {
		t.Fatal("multipart fixture has no parts or seal-only slots")
	}
	attempt := &evsPushAttempt{
		pushId: plan.PushId, built: built, refMode: plan.RefMode, scope: evsScopeWrite,
		partReceipts: make([][]*protocol.EvsUploadReceipt, len(built.Parts)),
		partStaged:   make([][]byte, len(built.Parts)),
	}
	queue := client.writeQueue()
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	record := &evsQueueRecord{QueueId: NewId()}
	if err := queue.keepFileRequests(store, record, attempt); err != nil {
		t.Fatal(err)
	}
	prefix := evsQueueFileAttemptName(record.QueueId, attempt.pushId)
	requests, err := evsCacheReadJson[evsQueueFileRequests](store, prefix+"requests")
	if err != nil || requests == nil || len(requests.PartSizes) != len(built.Parts) {
		t.Fatalf("multipart request manifest: %+v, %v", requests, err)
	}
	client.settings.PartConcurrency = 1
	var partBodies [][]byte
	var sealBody []byte
	interrupted := errors.New("parts stopped before sealing")
	killed := false
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		// A canceled PART can still reach the transport after the first one fails.
		if err := request.Context().Err(); err != nil {
			request.Body.Close()
			return nil, err
		}
		data, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		reply := &protocol.EvsPushReply{}
		if strings.HasSuffix(request.URL.Path, "/push") {
			sealBody = data
			reply.Version = 8
		} else if !killed {
			template, err := evsQueueSealTemplate(store, prefix, requests.SealTemplate, built.Statement.Bytes)
			if err != nil || !bytes.Equal(template.GetSlotBodies(), slotBytes) {
				t.Fatalf("seal-only slots before first PART: %v", err)
			}
			killed = true
			return nil, interrupted
		} else {
			partBodies = append(partBodies, data)
			reply.Place = &protocol.EvsPlace{Minute: 100, Seq: uint32(len(partBodies)), Length: uint32(len(data))}
		}
		encoded, err := proto.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(encoded))}, nil
	})
	ctx, endpoint := client.http.withQueueEndpoint(t.Context())
	source, err := client.queueSource(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	record.Source = &source
	repo := client.Repo(plan.RepoId)
	retryCount := client.settings.PushRetryCount
	client.settings.PushRetryCount = 0
	_, err = repo.sendParts(ctx, attempt)
	client.settings.PushRetryCount = retryCount
	if !errors.Is(err, interrupted) {
		t.Fatalf("initial part interrupted: %v", err)
	}
	if seal, err := evsCacheReadJson[evsQueueWireFile](store, prefix+"seal"); err != nil || seal != nil {
		t.Fatalf("seal journal before parts completed: %+v, %v", seal, err)
	}
	stmt := built.Statement
	expectedParts := len(built.Parts)
	built.Close()
	writer.restart(t)
	client = writer.test.client
	client.settings.PartConcurrency = 1
	ctx, _ = client.http.withQueueEndpoint(t.Context())
	store, err = client.writeQueue().store()
	if err != nil {
		t.Fatal(err)
	}
	requests, err = evsCacheReadJson[evsQueueFileRequests](store, prefix+"requests")
	if err != nil || requests == nil {
		t.Fatalf("multipart manifest after restart: %+v, %v", requests, err)
	}
	reply, err := client.Repo(plan.RepoId).replayFileParts(ctx, store, prefix, stmt, requests, nil)
	if err != nil || reply.GetVersion() != 8 || len(partBodies) != expectedParts {
		t.Fatalf("replayed multipart push: %v, %v, %d parts", reply, err, len(partBodies))
	}
	for index, data := range partBodies {
		reader, err := store.Open(evsQueuePartName(prefix, index))
		if err != nil {
			t.Fatal(err)
		}
		saved, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || !bytes.Equal(data, saved) {
			t.Fatalf("part %d changed after restart: %v", index, err)
		}
	}
	seal := &protocol.EvsPushRequest{}
	if err := proto.Unmarshal(sealBody, seal); err != nil || !bytes.Equal(seal.GetStatement(), stmt.Bytes) ||
		!bytes.Equal(seal.GetSlotBodies(), slotBytes) || len(seal.GetPartPlaces()) != expectedParts {
		t.Fatalf("replayed seal lost the statement, slots or places: %v", err)
	}
}

// A first POST may commit before its reply is lost. A later retry can be refused by a pre-handler guard.
func TestEvsQueueKeepsAnAmbiguousAttemptAfterALaterRefusal(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.PushRetryCount = 1
	writer.holder.goAway()
	queueId := writer.queue(t, "uncertain.txt", []byte("committed before a lost reply"), 1, nil)
	writer.holder.comeBack()
	transport := writer.holder.next
	posts := 0
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
			return transport.RoundTrip(request)
		}
		posts++
		if posts == 1 {
			response, err := transport.RoundTrip(request)
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("first push: %v, %v", response, err)
			}
			response.Body.Close()
			return nil, errEvsQueueTestLost
		}
		request.Body.Close()
		encoded, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(encoded)),
		}, nil
	})
	err := client.DeliverQueue(t.Context())
	var unsettled *evsUnsettledPushError
	if !errors.As(err, &unsettled) || posts != 2 {
		t.Fatalf("delivery with a lost reply and later refusal: %v, %d POSTs", err, posts)
	}
	record, err := client.writeQueue().oldest(nil)
	if err != nil || record == nil || len(record.Attempts) != 1 {
		t.Fatalf("unsettled attempt after a later refusal: %+v, %v", record, err)
	}
	original := record.Attempts[0].PushId
	writer.restart(t)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry := writer.requireCommitted(t, queueId)
	if entry.PushId == nil || *entry.PushId != original || posts != 2 {
		t.Fatalf("resolved original commit: %+v, %d POSTs", entry, posts)
	}
}

// A source-qualified read pin still supplies the queued base after its inline content is evicted.
func TestEvsQueueKeepsVerifiedReadBaseAfterInlineEviction(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	const path = "inline.txt"
	if _, err := phone.write(t, path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	// Read on the device that will queue the edit. requireRead uses a fresh reader.
	content, first, err := evsReadOfflineTestRead(t.Context(), writer.test, writer.world.repoId, &EvsReadArgs{Path: path})
	if err != nil || first == nil || first.Version == 0 || string(content) != "first" {
		t.Fatalf("writer's initial read: %q, %+v, %v", content, first, err)
	}
	client := writer.test.client
	store, err := client.mirrorCache().repoStore(writer.world.repoId)
	if err != nil {
		t.Fatal(err)
	}
	if inline, err := store.List(evsCacheInlineDirectory); err != nil || len(inline) == 0 {
		t.Fatalf("cached inline records: %v, %v", inline, err)
	}
	if err := client.SetCacheCap(1); err != nil {
		t.Fatal(err)
	}
	if inline, err := store.List(evsCacheInlineDirectory); err != nil || len(inline) != 0 {
		t.Fatalf("inline records after eviction: %v, %v", inline, err)
	}
	writer.holder.goAway()
	id := writer.queue(t, path, []byte("stale edit"), 1, nil)
	record, err := client.writeQueue().oldest(nil)
	if err != nil || record == nil || len(record.Writes) != 1 ||
		record.Writes[0].IfVersion == nil || *record.Writes[0].IfVersion != first.Version {
		t.Fatalf("saved source-qualified base: %+v, %v", record, err)
	}
	if _, err := phone.write(t, path, []byte("second")); err != nil {
		t.Fatal(err)
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entry := writer.entry(t, id); entry.State != EvsQueueConflict {
		t.Fatalf("write based on the evicted version: %+v", entry)
	}
	writer.requireRead(t, path, []byte("second"))
}

// The version read of a store is the base of an offline edit after the store moved whole to another device too: without
// it the edit would land over what a second device wrote meanwhile.
func TestEvsQueueKeepsAReadsBaseAsItsStoreMoves(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	const path = "moved.txt"
	if _, err := phone.write(t, path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	_, first, err := evsReadOfflineTestRead(t.Context(), writer.test, writer.world.repoId, &EvsReadArgs{Path: path})
	if err != nil || first == nil || first.Version == 0 {
		t.Fatalf("the read before the move: %+v, %v", first, err)
	}
	writer.holder.holderId = evsTestId("the next holder")
	writer.hold(t)
	writer.holder.goAway()
	id := writer.queue(t, path, []byte("stale edit"), 1, nil)
	if base := writer.waitingRecord(t, id).Writes[0].IfVersion; base == nil || *base != first.Version {
		t.Fatalf("the edit is based on %v, and version %d was read", base, first.Version)
	}
	if _, err := phone.write(t, path, []byte("second")); err != nil {
		t.Fatal(err)
	}
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entry := writer.entry(t, id); entry.State != EvsQueueConflict {
		t.Fatalf("the edit of an older version: %+v", entry)
	}
	writer.requireRead(t, path, []byte("second"))
}

// An earlier build noted a path's last write under a name with the store's holder in it. The path's next offline edit is
// based on that write still, and the note goes over to its present name.
func TestEvsQueueTakesAnEarlierBuildsPathNote(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	const path = "noted.txt"
	writer.holder.goAway()
	first := writer.queue(t, path, []byte("first"), 1, nil)
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	version := writer.requireCommitted(t, first).PathVersions[0]
	source := &evsCacheStoreRef{HolderId: writer.holder.holderId, GenesisSha256: writer.holder.genesis}
	repoId := writer.world.repoId
	notes := func() (SidecarStore, string, string) {
		queue := writer.test.client.writeQueue()
		queue.lock.Lock()
		defer queue.lock.Unlock()
		store, err := queue.store()
		if err != nil {
			t.Fatal(err)
		}
		earlier := evsQueuePathPrefix + queue.keyed(
			"evs queue store path", source.HolderId[:], source.GenesisSha256[:], repoId[:], EvsMainRefName, []byte(path),
		)
		return store, queue.pathName(source, repoId, nil, path), earlier
	}
	store, name, earlierName := notes()
	note, err := evsCacheReadJson[evsQueuePathNote](store, name)
	if err != nil || note == nil || note.Written == nil || *note.Written != version {
		t.Fatalf("the note of the first write: %+v, %v", note, err)
	}
	if err := errors.Join(evsCacheWriteJson(store, earlierName, note), store.Remove(name)); err != nil {
		t.Fatal(err)
	}
	writer.restart(t)
	writer.holder.goAway()
	second := writer.queue(t, path, []byte("second"), 1, nil)
	if base := writer.waitingRecord(t, second).Writes[0].IfVersion; base == nil || *base != version {
		t.Fatalf("the edit is based on %v, and this device wrote version %d last", base, version)
	}
	store, name, earlierName = notes()
	moved, err := evsCacheReadJson[evsQueuePathNote](store, name)
	if err != nil || moved == nil || moved.Written == nil || *moved.Written != version {
		t.Fatalf("the note under its present name: %+v, %v", moved, err)
	}
	if left, err := evsCacheReadJson[evsQueuePathNote](store, earlierName); err != nil || left != nil {
		t.Fatalf("the note under its earlier name: %+v, %v", left, err)
	}
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, second)
}

// A complete queue record, with durable content and its effect index, exists before its first segment reaches EVS.
func requirePreparedQueueEffect(t *testing.T, client *EvsClient, effectKey string, kind EvsQueueKind) *evsQueueRecord {
	t.Helper()
	entry, ok, err := client.QueueLookup(effectKey)
	if err != nil || !ok || entry.State != EvsQueueWaiting || entry.Kind != kind {
		t.Fatalf("first upload had no prepared queue effect: %+v, %v, %v", entry, ok, err)
	}
	queue := client.writeQueue()
	store, err := queue.store()
	if err != nil {
		t.Fatal(err)
	}
	note, err := evsCacheReadJson[evsQueueEffectNote](store, queue.effectName(effectKey))
	if err != nil || note == nil {
		t.Fatalf("queue effect at first upload: %+v, %v", note, err)
	}
	record, err := queue.readRecord(store, evsQueueWaitingName(note.Seq))
	if err != nil || record.Filling || record.QueueId != entry.QueueId || record.Source == nil ||
		len(record.Attempts) != 0 || record.Deposit != nil {
		t.Fatalf("queue record at first upload: %+v, %v", record, err)
	}
	content := record.Body
	if kind == EvsQueueKindFile {
		content = record.Writes[0].Content
	}
	if content == nil {
		t.Fatal("prepared operation has no durable content")
	}
	if err := queue.checkContent(record.RepoId, record.QueueId, content); err != nil {
		t.Fatalf("prepared content at first upload: %v", err)
	}
	return record
}

func TestEvsQueuePreparesFileBeforeFirstSegmentAndRecoversAfterRestart(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	const effectKey = "dies during first segment"
	var queueId Id
	transport := writer.holder.next
	uploads := 0
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method == http.MethodPut {
			uploads++
			if uploads == 1 {
				record := requirePreparedQueueEffect(t, client, effectKey, EvsQueueKindFile)
				queueId = record.QueueId
				if record.Writes[0].IfVersion == nil || *record.Writes[0].IfVersion != 0 {
					t.Fatalf("prepared file lacks its absent base: %+v", record.Writes[0])
				}
				request.Body.Close()
				return nil, errEvsQueueKilled
			}
		}
		return transport.RoundTrip(request)
	})
	path, content := "segment.bin", evsTestContent("first segment", 70*1024)
	retryCount := client.settings.PushRetryCount
	client.settings.PushRetryCount = 0
	_, err := writer.writeWith(t, path, content, func(args *EvsWriteArgs) {
		args.EffectKey = effectKey
	})
	client.settings.PushRetryCount = retryCount
	if !errors.Is(err, errEvsQueueKilled) || uploads != 1 || writer.postedStatementCount() != 0 {
		t.Fatalf("interrupted first segment: %v, %d uploads, %d statements", err, uploads, writer.postedStatementCount())
	}
	writer.restart(t)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, queueId)
	writer.requireRead(t, path, content)
}

// A definitive refusal clears that deposit attempt, even when its replacement cannot reach the holder yet.
func TestEvsQueueRebuildsADefinitivelyRefusedDepositAfterRestart(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	repoId := writer.world.repoId
	key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("queue deposit group"), Generation: 1,
		Commitment: evsTestBytes("queue deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
	var first []byte
	posts := 0
	writer.holder.next = &evsTestTransport{handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut {
			writer.server.serveSegment(response, request)
			return
		}
		message := &protocol.EvsPushRequest{}
		body, err := io.ReadAll(request.Body)
		if err != nil || proto.Unmarshal(body, message) != nil {
			t.Fatalf("deposit request: %v", err)
		}
		statement, err := ParseEvsStatementFormat2(message.GetStatement())
		if err != nil {
			t.Fatal(err)
		}
		posts++
		var reply proto.Message
		var status int
		if posts == 1 {
			first = bytes.Clone(statement.Push.GetPushId())
			writer.holder.goAway()
			status = http.StatusConflict
			reply = &protocol.EvsRefusalReply{
				PushId: first, Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE,
				DepositHead: &protocol.EvsDepositHead{Version: 1, Chain: evsTestBytes("refusing deposit head", 32)},
			}
		} else {
			if bytes.Equal(statement.Push.GetPushId(), first) || statement.Push.GetBaseVersion() != 1 {
				t.Fatalf("replacement deposit did not build on the refusal's head: %v", statement.Push)
			}
			status = http.StatusOK
			reply = &protocol.EvsPushReply{Version: 2, DepositHead: &protocol.EvsDepositHead{
				Version: 2, Chain: evsTestBytes("accepted deposit head", 32),
			}}
		}
		encoded, err := proto.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		response.WriteHeader(status)
		response.Write(encoded)
	})}
	body := []byte("retry after a definitive refusal")
	result, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{
		Body: bytes.NewReader(body), Size: int64(len(body)),
	})
	if err != nil || result == nil || result.Queued == nil || posts != 1 {
		t.Fatalf("the interrupted replacement was not queued: %+v, %v, %d posts", result, err, posts)
	}
	id := result.Queued.QueueId
	writer.restart(t)
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry := writer.requireCommitted(t, id)
	if posts != 2 || entry.CommitVersion != 2 {
		t.Fatalf("the replacement deposit did not commit once: %+v, %d posts", entry, posts)
	}
}

// A deposit whose answer was lost is replayed as it was sent. Once its holder was away past its time, evs says that no send of
// it was or will be taken (I-EVS-3), and it is sealed again under a new push id instead of ending uncertain.
func TestEvsQueueSealsALostDepositAgainOnceItsTimeHasPassed(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	repoId := writer.world.repoId
	key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	writer.test.client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("queue deposit group"), Generation: 1,
		Commitment: evsTestBytes("queue deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
	seen := captureQueuedRecordPosts(t, writer)
	seen.refuseAt, seen.refusal = 2, protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE
	loseFirstAnswer(writer, func() bool { return len(seen.requests) != 0 })
	body := []byte("a deposit whose holder left")
	result, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))})
	if err != nil || result == nil || result.Queued == nil || len(seen.requests) != 1 {
		t.Fatalf("the lost deposit was not queued: %+v, %v, %d posts", result, err, len(seen.requests))
	}
	writer.holder.goAway()
	writer.test.clock.advance(11 * time.Minute)
	writer.restart(t)
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the deposit was not made: %v after %d posts", err, len(seen.requests))
	}
	entry := writer.requireCommitted(t, result.Queued.QueueId)
	if len(seen.requests) != 3 || !bytes.Equal(seen.requests[0], seen.requests[1]) {
		t.Fatalf("the lost deposit was not replayed once as it was sent: %d posts", len(seen.requests))
	}
	if bytes.Equal(seen.pushes[2].GetPushId(), seen.pushes[0].GetPushId()) || !bytes.Equal(seen.pushes[2].GetPushId(), entry.PushId[:]) {
		t.Fatalf("the deposit landed as %+v", entry)
	}
}

// A lost deposit that each replay finds refused on its base stays, however many rounds there are: evs settles it once its
// statement's time has passed, and the person's file lands under a new push id instead of ending uncertain in 4 minutes.
func TestEvsQueueKeepsALostDepositThroughEveryRefusalInItsTime(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	repoId := writer.world.repoId
	key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	writer.test.client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("queue deposit group"), Generation: 1,
		Commitment: evsTestBytes("queue deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
	seen := captureQueuedRecordPosts(t, writer)
	seen.refuse = func(push *protocol.EvsPush) protocol.EvsRefusalCode {
		switch {
		case len(seen.pushes) == 1 || !bytes.Equal(push.GetPushId(), seen.pushes[0].GetPushId()):
			return protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
		case evsQueueStatementPostBound < writer.test.clock.Now().Sub(time.UnixMilli(push.GetTimeMs())):
			// evs judges a statement's time before its base
			return protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE
		}
		return protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE
	}
	loseFirstAnswer(writer, func() bool { return len(seen.requests) != 0 })
	body := []byte("a deposit whose holder left")
	result, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))})
	if err != nil || result == nil || result.Queued == nil || len(seen.requests) != 1 {
		t.Fatalf("the lost deposit was not queued: %+v, %v, %d posts", result, err, len(seen.requests))
	}
	settings := writer.test.client.settings
	rounds := 2 * settings.QueueFailureCount
	for round := range rounds {
		if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
			t.Fatalf("round %d took a refused deposit", round)
		}
		if entry := writer.entry(t, result.Queued.QueueId); entry.State != EvsQueueWaiting {
			t.Fatalf("round %d ended the deposit: %s %s", round, entry.State, entry.Code)
		}
		writer.test.clock.advance(settings.QueueRetryInterval)
	}
	writer.test.clock.advance(evsQueueStatementPostBound)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatalf("the deposit was not made: %v after %d posts", err, len(seen.requests))
	}
	entry := writer.requireCommitted(t, result.Queued.QueueId)
	if last := seen.pushes[len(seen.pushes)-1]; !bytes.Equal(last.GetPushId(), entry.PushId[:]) || bytes.Equal(last.GetPushId(), seen.pushes[0].GetPushId()) {
		t.Fatalf("the deposit landed as %+v", entry)
	}

	// evs that settles nothing past that time holds the changes behind the deposit no longer
	seen.refuse = func(*protocol.EvsPush) protocol.EvsRefusalCode { return protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE }
	posted := len(seen.requests)
	loseFirstAnswer(writer, func() bool { return posted < len(seen.requests) })
	result, err = writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))})
	if err != nil || result == nil || result.Queued == nil {
		t.Fatalf("the second lost deposit was not queued: %+v, %v", result, err)
	}
	writer.test.clock.advance(2*evsQueueStatementPostBound + time.Minute)
	for range settings.QueueFailureCount {
		writer.test.client.DeliverQueue(t.Context())
	}
	if entry := writer.entry(t, result.Queued.QueueId); entry.State != EvsQueueRefused || entry.Code != EvsQueueCodeUncertain {
		t.Fatalf("a deposit that evs never settles is %s %s", entry.State, entry.Code)
	}
}

func TestEvsQueueKeepsDepositHeadsAtTheirOriginalGenesis(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	first, err := client.queueSource(client.http.currentEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	refId := EvsDepositRefId(writer.world.repoId, client.args.Identity().SidecarId)
	head := &protocol.EvsDepositHead{Version: 3, Chain: evsTestBytes("first deposit head", 32)}
	if err := writer.repo.keepDepositHeadAt(&first, refId, head); err != nil {
		t.Fatal(err)
	}
	writer.holder.genesis = [32]byte{2}
	other, err := client.queueSource(client.http.currentEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	if cached, err := writer.repo.depositHeadAt(&other, refId); err != nil || cached.GetVersion() != 0 {
		t.Fatalf("the other Genesis inherited a deposit head: %v, %v", cached, err)
	}
	writer.restart(t)
	if cached, err := writer.repo.depositHeadAt(&first, refId); err != nil || !proto.Equal(cached, head) {
		t.Fatalf("original deposit head after restart: %v, %v", cached, err)
	}
}

// A deposit cannot pass a FILE already waiting at the holder, and a FILE behind that deposit must wait through a
// pending revocation and restart. Check push IDs on the wire because FILE and deposit use different ref histories.
func TestEvsQueueOrdersFileAndDepositAcrossRestart(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	repoId := writer.world.repoId
	key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	writer.test.client.args.Gkm = &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("ordered deposit group"), Generation: 1,
		Commitment: evsTestBytes("ordered deposit commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
	var posted []Id
	writer.holder.next = &evsTestTransport{handler: http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
			writer.server.ServeHTTP(response, request)
			return
		}
		data, err := io.ReadAll(request.Body)
		message := &protocol.EvsPushRequest{}
		if err != nil || proto.Unmarshal(data, message) != nil {
			t.Fatalf("read push: %v", err)
		}
		statement, err := ParseEvsStatement(message.GetStatement())
		if errors.Is(err, ErrEvsFormatUnsupported) {
			statement, err = ParseEvsStatementFormat2(message.GetStatement())
		}
		if err != nil {
			t.Fatal(err)
		}
		posted = append(posted, Id(statement.Push.GetPushId()))
		if statement.Push.GetRefKind() != uint32(protocol.EvsRefKind_EVS_REF_DEPOSIT) {
			request.Body = io.NopCloser(bytes.NewReader(data))
			writer.server.ServeHTTP(response, request)
			return
		}
		signer := writer.world.signer.sidecarId
		refId := EvsDepositRefId(repoId, signer)
		if !bytes.Equal(statement.Push.GetRefId(), refId[:]) || !bytes.Equal(statement.Push.GetSignerSidecarId(), signer[:]) {
			t.Fatal("unexpected depositor or ref")
		}
		if err := statement.Verify(writer.world.config.IdentityKey(signer)); err != nil {
			t.Fatal(err)
		}
		reply, err := proto.Marshal(&protocol.EvsPushReply{Version: 1, DepositHead: &protocol.EvsDepositHead{
			Version: 1, Chain: evsTestBytes("ordered deposit head", 32),
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := response.Write(reply); err != nil {
			t.Fatal(err)
		}
	})}
	writer.holder.goAway()
	first := writer.queue(t, "ordered.txt", []byte("first"), 1, nil)
	writer.holder.comeBack()
	body := []byte("second")
	deposit, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))})
	if err != nil || deposit == nil || deposit.Queued == nil || deposit.Queued.Count != 2 {
		t.Fatalf("deposit behind the waiting file: %+v, %v", deposit, err)
	}
	second := deposit.Queued.QueueId
	third := writer.queue(t, "ordered.txt", []byte("third"), 3, func(args *EvsWriteArgs) {
		args.IfQueued = &first
	})
	writer.restart(t)
	waiting, err := writer.test.client.QueueWaiting(true)
	if err != nil || len(waiting) != 3 || waiting[0].QueueId != first || waiting[1].QueueId != second ||
		waiting[2].QueueId != third || waiting[1].Kind != EvsQueueKindDeposit || len(posted) != 0 {
		t.Fatalf("durable order before delivery: %+v, %v, posts %v", waiting, err, posted)
	}
	writer.test.client.args.QueueFirst = func(context.Context) error {
		if len(posted) != 0 {
			return ErrSidecarActPending
		}
		return nil
	}
	if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueFirst) || !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("delivery with a revocation after the first file: %v", err)
	}
	if len(posted) != 1 || posted[0] != *writer.requireCommitted(t, first).PushId ||
		writer.entry(t, second).State != EvsQueueWaiting || writer.entry(t, third).State != EvsQueueWaiting {
		t.Fatalf("a later change passed the revocation: %v", posted)
	}
	writer.restart(t)
	writer.test.client.args.QueueFirst = func(context.Context) error { return nil }
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry := writer.requireCommitted(t, second)
	if entry.EntryId == (EvsToken{}) || len(posted) != 3 || posted[1] != *entry.PushId ||
		posted[2] != *writer.requireCommitted(t, third).PushId || writer.test.client.QueueCount() != 0 {
		t.Fatalf("delivery order across refs: %+v, posts %v", entry, posted)
	}
	writer.requireCommittedOnceInOrder(t, first, third)
	writer.requireRead(t, "ordered.txt", []byte("third"))
}
