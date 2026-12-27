//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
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

// The writer's gkm client with a drop key of its repo, so that a deposit there seals.
func queuedDepositGkm(t *testing.T, writer *evsQueueTestWriter) GkmClient {
	t.Helper()
	repoId := writer.world.repoId
	key, err := evsTestRepoKey(repoId, 1).DropKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &mailSendCheckpointGkm{GkmClient: writer.gkm, drop: &GkmDropKey{
		RepoId: repoId, GroupId: evsTestId("record queue group"), Generation: 1,
		Commitment: evsTestBytes("record queue commitment", 32), PublicKey: key.PublicKey().Bytes(),
		NotAfter: writer.test.clock.Now().Add(time.Hour),
	}}
}

// The RECORD depositor and a FILE client use the same durable EVS queue. Their component stores stay separate.
func queuedRecordDepositor(t *testing.T, writer *evsQueueTestWriter, store SidecarStore) *SidecarRecord {
	t.Helper()
	client := writer.test.client
	repoId := writer.world.repoId
	signer := writer.world.signer
	client.args.Gkm = queuedDepositGkm(t, writer)
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: client, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	auth := &testRecordDepositorAuth{testRecordVaultAuth: &testRecordVaultAuth{
		fuzzRecordAuth: &fuzzRecordAuth{pin: writer.world.config.Pin(), writerId: signer.sidecarId, logId: repoId, publicKey: signer.publicKey()},
		memberId:       evsTestId("record queue member"),
	}}
	record, err := NewSidecarRecord(&SidecarRecordArgs{
		SidecarId: signer.sidecarId, IdentityPublicKey: signer.publicKey(), Store: store, Sign: signer.sign,
		Clock: writer.test.clock, Settings: defaultSidecarRecordSettings(), Streams: streams,
		Auth:  func() RecordAuthView { return auth },
		Alarm: func(alarm *RecordAlarm) { t.Errorf("holder availability raised an alarm: %v", alarm.Reason) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func queueRecordNote(t *testing.T, record *SidecarRecord, text string) *RecordEntryRef {
	t.Helper()
	refs, err := record.Writer().Append(&RecordDraft{
		Kind: RecordKindNote, Source: RecordSourceAgent, Body: &protocol.CoordinationBody{Text: text},
	})
	if err != nil || len(refs) != 1 || refs[0].Spooled {
		t.Fatalf("note did not seal: %v %v", refs, err)
	}
	return refs[0]
}

// The FILE server handles all routes except a deposit's POST. Check the saved bytes at the transport boundary.
type queuedRecordPosts struct {
	requests [][]byte
	pushes   []*protocol.EvsPush
	refuseAt int
	// what the refusal says, BASE_STALE where it is unset
	refusal protocol.EvsRefusalCode
	// the deposit ref's head as the store holds it, whichever device has the store: a deposit on another base is refused
	// with it. Any base lands where it is unset.
	head *protocol.EvsDepositHead
	// what evs says of each push where it is set, unspecified to take it
	refuse func(push *protocol.EvsPush) protocol.EvsRefusalCode
}

func captureQueuedRecordPosts(t *testing.T, writer *evsQueueTestWriter) *queuedRecordPosts {
	t.Helper()
	seen := &queuedRecordPosts{}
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
		statement, err := ParseEvsStatementFormat2(message.GetStatement())
		if err != nil {
			t.Fatal(err)
		}
		if statement.Push.GetRefKind() != uint32(protocol.EvsRefKind_EVS_REF_DEPOSIT) {
			request.Body = io.NopCloser(bytes.NewReader(data))
			writer.server.ServeHTTP(response, request)
			return
		}
		seen.requests = append(seen.requests, data)
		seen.pushes = append(seen.pushes, statement.Push)
		version := statement.Push.GetBaseVersion() + 1
		head := &protocol.EvsDepositHead{Version: version, Chain: evsTestBytes("record queue head", 32)}
		var reply proto.Message = &protocol.EvsPushReply{Version: version, DepositHead: head}
		stale := seen.head != nil && seen.head.GetVersion() != statement.Push.GetBaseVersion()
		if stale {
			head = seen.head
		} else if seen.head != nil {
			seen.head = head
		}
		if stale || seen.refuseAt == len(seen.pushes) {
			response.WriteHeader(http.StatusConflict)
			refusal := &protocol.EvsRefusalReply{
				PushId: statement.Push.GetPushId(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, DepositHead: head,
			}
			if seen.refusal != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
				refusal.Code, refusal.DepositHead = seen.refusal, nil
			}
			reply = refusal
		}
		if seen.refuse != nil {
			if code := seen.refuse(statement.Push); code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
				response.WriteHeader(http.StatusConflict)
				reply = &protocol.EvsRefusalReply{PushId: statement.Push.GetPushId(), Code: code, DepositHead: head}
			}
		}
		encoded, err := proto.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := response.Write(encoded); err != nil {
			t.Fatal(err)
		}
	})}
	return seen
}

// Crash on either side of local acknowledgement. Neither the queue nor the writer may send the deposit again.
func TestRecordQueueResumesBetweenFileWrites(t *testing.T) {
	for _, point := range []string{"record.before-ack", "record.after-ack"} {
		func(t *testing.T) {
			t.Logf("case %v", point)
			writer := newEvsQueueTestWriter(t)
			store := testRecordStore(t)
			record := queuedRecordDepositor(t, writer, store)
			seen := captureQueuedRecordPosts(t, writer)
			writer.holder.goAway()
			first := writer.queue(t, "first.txt", []byte("first"), 1, nil)
			note := queueRecordNote(t, record, "second")
			if err := record.Land(t.Context(), []*RecordEntryRef{note}); !errors.Is(err, ErrRecordNotLanded) {
				t.Fatalf("a queue position counted as landed: %v", err)
			}
			plan := record.writer.currentPlan(note.LogId)
			if plan == nil || plan.Order == nil || !plan.Deposit || note.Seq != 1 {
				t.Fatal("a pending note needs its durable plan")
			}
			second := plan.Order.QueueId
			third := writer.queue(t, "third.txt", []byte("third"), 3, nil)
			writer.restart(t)
			writer.holder.comeBack()
			client := writer.test.client
			if err := client.DeliverQueue(t.Context()); !errors.Is(err, ErrRecordStreamsUnavailable) {
				t.Fatalf("an unbound writer did not hold its place: %v", err)
			}
			writer.requireCommitted(t, first)
			if writer.entry(t, second).State != EvsQueueWaiting || writer.entry(t, third).State != EvsQueueWaiting {
				t.Fatal("the next FILE passed an unbound RECORD")
			}
			queuedRecordDepositor(t, writer, store)
			client.args.QueueFirst = func(context.Context) error { return errors.New("revocation pending") }
			if err := client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueFirst) || len(seen.requests) != 0 {
				t.Fatalf("a deposit passed its revocation: %v", err)
			}
			client.args.QueueFirst = nil
			client.writeQueue().killAt = func(at string) error {
				if at == point {
					return errEvsQueueTestKill
				}
				return nil
			}
			if err := client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueKilled) || len(seen.requests) != 1 {
				t.Fatalf("local interruption: %v, %d deposit posts", err, len(seen.requests))
			}
			if writer.entry(t, third).State != EvsQueueWaiting {
				t.Fatal("the next FILE passed an interrupted acknowledgement")
			}
			writer.restart(t)
			record = queuedRecordDepositor(t, writer, store)
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			entry := writer.requireCommitted(t, second)
			writer.requireCommitted(t, third)
			if len(seen.requests) != 1 || *entry.PushId != plan.PushId || entry.EntryId != EvsToken(plan.DepositId) {
				t.Fatal("recovery changed the deposit or posted it twice")
			}
			if err := record.Land(t.Context(), []*RecordEntryRef{note}); err != nil {
				t.Fatal(err)
			}
			if next := queueRecordNote(t, record, "next"); next.Seq != note.Seq+1 {
				t.Fatalf("next writer sequence %d after %d", next.Seq, note.Seq)
			}
		}(t)
	}
}

// A lost reply followed by a later refusal cannot authorize a second deposit. Only the exact request may go again.
func TestRecordQueueKeepsUnansweredDepositAtOriginalGenesis(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	seen.refuseAt = 2
	writer.holder.dropAfterApplying(1)
	note := queueRecordNote(t, record, "one deposit")
	if err := record.Flush(t.Context()); err == nil || len(seen.requests) != 1 {
		t.Fatalf("lost answer: %v, %d posts", err, len(seen.requests))
	}
	plan := record.writer.currentPlan(note.LogId)
	writer.restart(t)
	writer.holder.comeBack()
	client := writer.test.client
	record = queuedRecordDepositor(t, writer, store)
	writer.holder.genesis = [32]byte{2}
	writer.hold(t)
	if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueStoreChanged) || len(seen.requests) != 1 {
		t.Fatalf("the other Genesis was able to replay the deposit: %v", err)
	}
	writer.holder.genesis = [32]byte{1}
	writer.hold(t)
	if err := client.DeliverQueue(t.Context()); err == nil || len(seen.requests) != 2 {
		t.Fatalf("a replay refusal resolved an unknown deposit: %v", err)
	}
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry := writer.requireCommitted(t, plan.Order.QueueId)
	if *entry.PushId != plan.PushId || len(seen.requests) != 3 || !bytes.Equal(seen.requests[0], seen.requests[1]) ||
		!bytes.Equal(seen.requests[1], seen.requests[2]) {
		t.Fatal("an unresolved deposit was rebuilt")
	}
}

// A deposit whose holder was switched off before its answer may stand there too, though the device then finds the holder
// away: a later refusal of the same request does not make it a second deposit.
func TestRecordQueueKeepsADepositWhoseHolderLeftBeforeItsAnswer(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	seen.refuseAt = 2
	loseFirstAnswer(writer, func() bool { return len(seen.requests) != 0 })
	note := queueRecordNote(t, record, "one deposit")
	if err := record.Flush(t.Context()); !errors.Is(err, ErrEvsHolderOffline) || len(seen.requests) != 1 {
		t.Fatalf("the holder left before its answer: %v, %d posts", err, len(seen.requests))
	}
	plan := record.writer.currentPlan(note.LogId)
	writer.restart(t)
	record = queuedRecordDepositor(t, writer, store)
	if err := writer.test.client.DeliverQueue(t.Context()); err == nil || len(seen.requests) != 2 {
		t.Fatalf("a refusal of the deposit sent again: %v, %d posts", err, len(seen.requests))
	}
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry := writer.requireCommitted(t, plan.Order.QueueId)
	if *entry.PushId != plan.PushId || len(seen.requests) != 3 || !bytes.Equal(seen.requests[0], seen.requests[2]) {
		t.Fatalf("the deposit became a second one: %d posts", len(seen.requests))
	}
}

// The holder leaves with the answer to the first request for which posted is true.
func loseFirstAnswer(writer *evsQueueTestWriter, posted func() bool) {
	transport := writer.holder.next
	left := false
	writer.holder.next = evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		response, err := transport.RoundTrip(request)
		if err != nil || left || !posted() {
			return response, err
		}
		left = true
		response.Body.Close()
		return nil, &EvsHolderOfflineError{HolderId: writer.holder.holderId, Holder: "desk", Err: ErrStorageHolderOffline, Unanswered: true}
	})
}

// A holder that comes back only once the lost deposit's time has passed never took it, and never will (I-EVS-3): the record
// goes under a new push id, and the changes queued behind it go too.
func TestRecordQueueRebuildsALostDepositWhoseTimeHasPassed(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	seen.refuseAt, seen.refusal = 2, protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE
	loseFirstAnswer(writer, func() bool { return len(seen.requests) != 0 })
	note := queueRecordNote(t, record, "one deposit")
	if err := record.Flush(t.Context()); !errors.Is(err, ErrEvsHolderOffline) || len(seen.requests) != 1 {
		t.Fatalf("the holder left before its answer: %v, %d posts", err, len(seen.requests))
	}
	plan := record.writer.currentPlan(note.LogId)
	writer.holder.goAway()
	later := writer.queue(t, "later.txt", []byte("later"), 2, nil)
	writer.test.clock.advance(11 * time.Minute)
	writer.restart(t)
	writer.holder.comeBack()
	record = queuedRecordDepositor(t, writer, store)
	if err := writer.test.client.DeliverQueue(t.Context()); err == nil || len(seen.requests) != 2 || !bytes.Equal(seen.requests[0], seen.requests[1]) {
		t.Fatalf("the lost deposit sent again: %v, %d posts", err, len(seen.requests))
	}
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil || len(seen.requests) != 3 {
		t.Fatalf("the deposit under a new push id: %v, %d posts", err, len(seen.requests))
	}
	entry := writer.requireCommitted(t, plan.Order.QueueId)
	writer.requireCommitted(t, later)
	if *entry.PushId == plan.PushId || !bytes.Equal(seen.pushes[2].GetPushId(), entry.PushId[:]) || !record.writer.landed(note.LogId, note.Seq) {
		t.Fatalf("the record landed as %+v, first sent as %s", entry, plan.PushId)
	}
}

// A first, definitive refusal spends only the attempt. The replacement cannot include a later capture.
func TestRecordQueueRebuildKeepsPositionAndBatch(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	seen.refuseAt = 1
	note := queueRecordNote(t, record, "first")
	if err := record.Flush(t.Context()); err == nil || len(seen.requests) != 1 {
		t.Fatalf("first attempt: %v, %d posts", err, len(seen.requests))
	}
	plan := record.writer.currentPlan(note.LogId)
	later := writer.queue(t, "later.txt", []byte("later"), 2, nil)
	writer.restart(t)
	record = queuedRecordDepositor(t, writer, store)
	next := queueRecordNote(t, record, "last")
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	entry := writer.requireCommitted(t, plan.Order.QueueId)
	writer.requireCommitted(t, later)
	if *entry.PushId == plan.PushId || entry.EntryId == EvsToken(plan.DepositId) || len(seen.pushes) != 2 || seen.pushes[1].GetBaseVersion() != 1 {
		t.Fatal("the replacement reused ids, lost the refusal's head or changed the admission")
	}
	if !record.writer.landed(note.LogId, note.Seq) || record.writer.landed(next.LogId, next.Seq) {
		t.Fatal("the replacement consumed a later entry")
	}
}

// A push of bodies alone that was refused goes again under a new id, with the same bodies, still with no slot, and reads
// back after a restart.
func TestRecordQueueRebuildsAPushOfBodiesAlone(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	record := queuedRecordDepositor(t, writer, testRecordStore(t))
	recordWriter := record.writer
	path, err := RecordBodyPath(7)
	if err != nil {
		t.Fatal(err)
	}
	ctx, plan, err := recordWriter.newPlan(t.Context(), recordWriter.auth(), writer.world.repoId)
	if err != nil || plan.Order == nil {
		t.Fatalf("a plan with no place in the queue: %+v, %v", plan, err)
	}
	plan.Bodies = []*recordPlanBody{{Seq: 9, Counter: 7, Path: path}}
	if err := recordWriter.installPlan(plan); err != nil {
		t.Fatal(err)
	}
	queue := writer.test.client.writeQueue()
	entry, err := queue.admitRecord(recordWriter, plan)
	if err != nil {
		t.Fatal(err)
	}
	entry.Record.Rebuild, entry.Record.Recount = &plan.PushId, true
	replacement, err := queue.rebuildRecord(ctx, recordWriter, entry, plan)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := recordWriter.readPlans()
	if err != nil || len(kept) != 1 {
		t.Fatalf("the plan does not read back: %d, %v", len(kept), err)
	}
	for _, got := range []*recordPushPlan{replacement, kept[0]} {
		if got.PushId == plan.PushId || got.SlotId != (Id{}) || len(got.Entries) != 0 || len(got.Bodies) != 1 || *got.Bodies[0] != *plan.Bodies[0] ||
			got.Order == nil || got.Order.QueueId != plan.Order.QueueId {
			t.Fatalf("the rebuilt push %+v of %+v", got, plan)
		}
	}
}

// A refused push of held bodies alone is rebuilt under another push id, with no slot still and each body at its
// header's n, a recount moving none.
func TestRecordQueueRebuildsBodiesAlone(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	record := queuedRecordDepositor(t, writer, testRecordStore(t))
	logId := writer.world.repoId
	queue := writer.test.client.writeQueue()
	_, order, err := record.writer.boundStreams().(*RecordEvsStreams).newRecordOrder(t.Context())
	if err != nil || order == nil {
		t.Fatalf("no holder's order: %v", err)
	}
	path, err := RecordBodyPath(4)
	if err != nil {
		t.Fatal(err)
	}
	plan := &recordPushPlan{
		Version: recordPlanVersion, LogId: logId, PushId: NewEvsPushId(),
		Order: order, Bodies: []*recordPlanBody{{Seq: 3, Counter: 4, Path: path}},
	}
	if err := record.writer.installPlan(plan); err != nil {
		t.Fatal(err)
	}
	queued, err := queue.admitRecord(record.writer, plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, recount := range []bool{false, true} {
		refused := plan.PushId
		queued.Record.Rebuild, queued.Record.Recount = &refused, recount
		rebuilt, err := queue.rebuildRecord(t.Context(), record.writer, queued, plan)
		if err != nil {
			t.Fatalf("recount %t: %v", recount, err)
		}
		if rebuilt.PushId == refused || rebuilt.SlotId != (Id{}) || len(rebuilt.Entries) != 0 ||
			!slices.EqualFunc(rebuilt.Bodies, plan.Bodies, func(a *recordPlanBody, b *recordPlanBody) bool { return *a == *b }) {
			t.Fatalf("recount %t rebuilt %+v", recount, rebuilt)
		}
		plan = rebuilt
	}
}

func TestRecordQueueKeepsRequiredReceiptsAndApprovalNoticesDirect(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	record := queuedRecordDepositor(t, writer, testRecordStore(t))
	writer.holder.goAway()
	request := &RecordReceiptRequest{RepoId: writer.world.repoId, Purpose: RecordReadPurposeRead, ObjectIds: [][]byte{NewId().Bytes()}, NoSession: true}
	if err := record.Receipts().Deposit(t.Context(), request); !errors.Is(err, ErrRecordReceiptRefused) {
		t.Fatalf("an offline receipt authorized the read: %v", err)
	}
	vault := NewApprovalNoticeEvsVault(writer.repo)
	if _, err := vault.PutNotice(t.Context(), "a/"+NewId().String(), 0, []byte("notice")); err == nil {
		t.Fatal("a notice turned into deferred success")
	}
	if waiting, err := writer.test.client.QueueWaiting(true); err != nil || len(waiting) != 0 {
		t.Fatalf("direct acts left deferred work: %v, %v", waiting, err)
	}
}

// A failed sealed-file removal leaves the journal intact, like an interrupted device write.
type recordQueueAckStore struct {
	SidecarStore
	blocked string
}

func (self *recordQueueAckStore) Remove(name string) error {
	if name == self.blocked {
		return errEvsQueueTestKill
	}
	return self.SidecarStore.Remove(name)
}

func TestRecordQueueRetriesPartialAcknowledgement(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := "same process"
		if restart {
			name = "interrupted again during restart"
		}
		func(t *testing.T) {
			t.Logf("case %v", name)
			writer := newEvsQueueTestWriter(t)
			store := &recordQueueAckStore{SidecarStore: testRecordStore(t)}
			record := queuedRecordDepositor(t, writer, store)
			seen := captureQueuedRecordPosts(t, writer)
			first := queueRecordNote(t, record, "first in batch")
			second := queueRecordNote(t, record, "second in batch")
			store.blocked = recordJournalName(second.LogId, second.Seq)
			if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueTestKill) || len(seen.requests) != 1 {
				t.Fatalf("partial acknowledgement: %v, %d posts", err, len(seen.requests))
			}
			plan := record.writer.currentPlan(first.LogId)
			if plan == nil || len(plan.Entries) != 2 {
				t.Fatal("lost the batch on partial acknowledgement")
			}
			later := writer.queue(t, "after.txt", []byte("after"), 2, nil)
			if restart {
				writer.restart(t)
				record = queuedRecordDepositor(t, writer, store)
			}
			if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, errEvsQueueTestKill) {
				t.Fatalf("the blocked acknowledgement stopped retrying: %v", err)
			}
			journal, err := store.List(recordJournalDirectory + "/")
			if err != nil || len(journal) != 1 || journal[0].Name != store.blocked || record.writer.landed(second.LogId, second.Seq) {
				t.Fatalf("the second entry must still wait: %v, %v", journal, err)
			}
			if writer.entry(t, later).State != EvsQueueWaiting {
				t.Fatal("a FILE passed a partial acknowledgement")
			}
			store.blocked = ""
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			writer.requireCommitted(t, plan.Order.QueueId)
			writer.requireCommitted(t, later)
			if journal, err := store.List(recordJournalDirectory + "/"); err != nil || len(journal) != 0 {
				t.Fatalf("journal survived an acknowledged batch: %v, %v", journal, err)
			}
			writer.restart(t)
			record = queuedRecordDepositor(t, writer, store)
			if err := record.Land(t.Context(), []*RecordEntryRef{first, second}); err != nil || len(seen.requests) != 1 {
				t.Fatalf("restart reposted the partial batch: %v, %d posts", err, len(seen.requests))
			}
		}(t)
	}
}

// A revocation can appear after the request became durable. Its refusal is not this push's refusal.
func TestRecordQueueKeepsAnUnsentAttemptThroughItsLastGuard(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	note := queueRecordNote(t, record, "nothing sent")
	queue := writer.test.client.writeQueue()
	queue.killAt = func(at string) error {
		if at == "sent" {
			writer.test.client.args.QueueFirst = func(context.Context) error {
				return &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE}
			}
		}
		return nil
	}
	if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueFirst) || len(seen.requests) != 0 {
		t.Fatalf("a late revocation was passed: %v, %d posts", err, len(seen.requests))
	}
	plan := record.writer.currentPlan(note.LogId)
	head, err := queue.oldest(nil)
	if err != nil || head == nil || len(head.Attempts) != 1 || !head.Attempts[0].ReplayUnapplied || head.Record.Rebuild != nil {
		t.Fatalf("the prepared request was lost: %v", err)
	}
	writer.test.client.args.QueueFirst = nil
	writer.restart(t)
	queuedRecordDepositor(t, writer, store)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entry := writer.requireCommitted(t, plan.Order.QueueId); len(seen.requests) != 1 || *entry.PushId != plan.PushId {
		t.Fatal("the revocation spent the push id")
	}
}

func TestRecordQueueHoldsItsOriginAndPlanBeforeUpload(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	note := queueRecordNote(t, record, "no upload yet")
	writer.test.client.args.QueueFirst = func(context.Context) error { return errors.New("pending revocation") }
	if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueFirst) || len(writer.server.uploads) != 0 {
		t.Fatalf("a revocation did not precede the first upload: %v", err)
	}
	plan := record.writer.currentPlan(note.LogId)
	writer.test.client.args.QueueFirst = nil
	writer.restart(t)
	record = queuedRecordDepositor(t, writer, store)
	writer.holder.genesis = [32]byte{2}
	writer.hold(t)
	if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueStoreChanged) || len(writer.server.uploads) != 0 {
		t.Fatalf("another Genesis started this plan: %v", err)
	}
	writer.holder.genesis = [32]byte{1}
	writer.hold(t)
	queuedRecordDepositor(t, writer, testRecordStore(t))
	if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, ErrEvsQueueContent) || len(seen.requests) != 0 {
		t.Fatalf("delivery without the writer's plan: %v", err)
	}
	// the store moved whole to another device meanwhile, which takes the plan as it stands
	writer.holder.holderId = NewId()
	writer.hold(t)
	queuedRecordDepositor(t, writer, store)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entry := writer.requireCommitted(t, plan.Order.QueueId); len(seen.requests) != 1 || *entry.PushId != plan.PushId {
		t.Fatal("re-binding the original writer did not resume its original push")
	}
}

// A store that moved whole holds this device's earlier deposits too. The next holder names their head as it refuses a
// deposit sealed on none, and the deposit lands on that head, with what waited behind it.
func TestRecordQueueDepositsOnTheNextHoldersHead(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	record := queuedRecordDepositor(t, writer, testRecordStore(t))
	seen := captureQueuedRecordPosts(t, writer)
	seen.head = &protocol.EvsDepositHead{}
	queueRecordNote(t, record, "made at the first holder")
	if err := record.Flush(t.Context()); err != nil || seen.head.GetVersion() != 1 {
		t.Fatalf("the first deposit: %v, head %v", err, seen.head)
	}
	note := queueRecordNote(t, record, "planned before the move")
	writer.test.client.args.QueueFirst = func(context.Context) error { return errors.New("pending revocation") }
	if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueFirst) {
		t.Fatalf("the plan was not kept: %v", err)
	}
	plan := record.writer.currentPlan(note.LogId)
	later := writer.queue(t, "later.txt", []byte("later"), 2, nil)
	writer.test.client.args.QueueFirst = nil
	writer.holder.holderId = NewId()
	writer.hold(t)
	var err error
	for range 3 {
		// a round ends at the refusal, and the next one seals the deposit again
		if err = writer.test.client.DeliverQueue(t.Context()); err == nil {
			break
		}
	}
	if err != nil || seen.head.GetVersion() != 2 {
		t.Fatalf("the deposit did not land at the next holder: %v, %d posts, head %v", err, len(seen.pushes), seen.head)
	}
	writer.requireCommitted(t, plan.Order.QueueId)
	writer.requireCommitted(t, later)
}

// The verified log of the device's store, which holds its Genesis and the pins of its own chain alone.
type recordQueueTestLog struct {
	*evsTestConfig
	genesis [32]byte
	chain   []byte
}

func (self *recordQueueTestLog) OnChain(pin *bridge.AuthPin) bool {
	if pin.GetVersion() == 0 {
		return bytes.Equal(pin.GetChain(), self.genesis[:])
	}
	return bytes.Equal(pin.GetChain(), self.chain)
}

// What waits for the store in the queue goes to this device's own service once the device took the store over whole: a
// deposit never sent, one refused as the store moved, and one whose answer was lost, as it was sent. A store of its own with
// another Genesis gets none (the reverse of HOME-4's move).
func TestRecordQueueDeliversHereWhatWaitedForTheLastHolder(t *testing.T) {
	for _, at := range []string{"never sent", "refused as moving", "its answer lost"} {
		writer := newEvsQueueTestWriter(t)
		client := writer.test.client
		client.settings.PushRetryCount = 0
		seen := captureQueuedRecordPosts(t, writer)
		record := queuedRecordDepositor(t, writer, testRecordStore(t))
		note := queueRecordNote(t, record, "stated before the move")
		sent := 1
		switch at {
		case "never sent":
			writer.holder.goAway()
			sent = 0
		case "refused as moving":
			seen.refuse = func(*protocol.EvsPush) protocol.EvsRefusalCode { return protocol.EvsRefusalCode_EVS_REFUSAL_MOVING }
		case "its answer lost":
			loseFirstAnswer(writer, func() bool { return len(seen.requests) != 0 })
		}
		if err := record.Flush(t.Context()); err == nil || len(seen.requests) != sent {
			t.Fatalf("%s: at the last holder: %v, %d posts", at, err, len(seen.requests))
		}
		seen.refuse = nil
		plan := record.writer.currentPlan(note.LogId)
		if plan == nil || plan.Order == nil {
			t.Fatalf("%s: the deposit has no place in the queue: %+v", at, plan)
		}
		writer.takeOver(t, [32]byte{2})
		if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueStoreChanged) || len(seen.requests) != sent {
			t.Fatalf("%s: a store with another Genesis got the plan: %v, %d posts", at, err, len(seen.requests))
		}
		writer.takeOver(t, [32]byte{1})
		if err := client.DeliverQueue(t.Context()); err != nil || len(seen.requests) != sent+1 {
			t.Fatalf("%s: at this device's own store: %v, %d posts", at, err, len(seen.requests))
		}
		entry := writer.requireCommitted(t, plan.Order.QueueId)
		if *entry.PushId != plan.PushId || record.writer.currentPlan(note.LogId) != nil || client.QueueCount() != 0 {
			t.Fatalf("%s: this device's own store's answer did not settle the plan", at)
		}
		if at == "its answer lost" && !bytes.Equal(seen.requests[0], seen.requests[1]) {
			t.Fatal("a deposit that may stand was made a second one")
		}
		// the next one goes to the store at once
		queueRecordNote(t, record, "stated at the own store")
		if err := record.Flush(t.Context()); err != nil || len(seen.requests) != sent+2 {
			t.Fatalf("%s: the next deposit: %v, %d posts", at, err, len(seen.requests))
		}
	}
}

// A deposit planned while this device held the store itself has no place in the queue. The store that then moved whole to
// another device gets it there all the same: one never sent, or refused as the store moved, built anew, and one whose
// answer was lost as it was sent. A store with another Genesis, or a log its pin is not on, gets none (HOME-4).
func TestRecordQueueDeliversWhatWasPlannedAtTheOwnStore(t *testing.T) {
	for _, at := range []string{"never sent", "refused as moving", "its answer lost"} {
		writer := newEvsQueueTestWriter(t)
		client := writer.test.client
		client.settings.PushRetryCount = 0
		log := &recordQueueTestLog{evsTestConfig: writer.world.config, genesis: [32]byte{1}, chain: writer.world.config.Pin().GetChain()}
		client.args.Config = func() GkmAuthView { return log }
		seen := captureQueuedRecordPosts(t, writer)
		own := &evsQueueTestHolder{next: writer.holder.next, holderId: client.args.Identity().SidecarId}
		if err := client.SetStoreEndpoint(StorageEndpoint{Url: "https://evs.example", Transport: own, PeerAuthenticated: true}); err != nil {
			t.Fatal(err)
		}
		record := queuedRecordDepositor(t, writer, testRecordStore(t))
		note := queueRecordNote(t, record, "stated before the move")
		sent := 0
		switch at {
		case "never sent":
			plan, err := record.writer.buildPlan(t.Context(), record.writer.auth(), note.LogId, true)
			if err != nil || plan == nil {
				t.Fatalf("%s: %v, %v", at, plan, err)
			}
			if err := record.writer.installPlan(plan); err != nil {
				t.Fatal(err)
			}
		case "refused as moving":
			seen.refuse = func(*protocol.EvsPush) protocol.EvsRefusalCode { return protocol.EvsRefusalCode_EVS_REFUSAL_MOVING }
			if err := record.Flush(t.Context()); err == nil {
				t.Fatalf("%s: the moving store took the deposit", at)
			}
			seen.refuse, sent = nil, 1
		case "its answer lost":
			own.dropAfterApplying(1)
			if err := record.Flush(t.Context()); err == nil {
				t.Fatalf("%s: the deposit was answered", at)
			}
			sent = 1
		}
		plan := record.writer.currentPlan(note.LogId)
		if plan == nil || plan.Order != nil || len(seen.requests) != sent {
			t.Fatalf("%s: plan %+v, %d posts", at, plan, len(seen.requests))
		}
		// the device goes over to a store of another log, then to one it has not followed the plan's pin on
		writer.holder.genesis = [32]byte{2}
		writer.hold(t)
		if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueStoreChanged) || len(seen.requests) != sent {
			t.Fatalf("%s: another Genesis got the plan: %v, %d posts", at, err, len(seen.requests))
		}
		writer.holder.genesis, log.chain = [32]byte{1}, evsTestBytes("another chain", 32)
		writer.hold(t)
		if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueStoreChanged) || len(seen.requests) != sent {
			t.Fatalf("%s: a plan off the log was sent: %v, %d posts", at, err, len(seen.requests))
		}
		log.chain = writer.world.config.Pin().GetChain()
		if err := record.Flush(t.Context()); err != nil || len(seen.requests) != sent+1 {
			t.Fatalf("%s: at the next holder: %v, %d posts", at, err, len(seen.requests))
		}
		if !bytes.Equal(seen.pushes[sent].GetPushId(), plan.PushId[:]) || record.writer.currentPlan(note.LogId) != nil || client.QueueCount() != 0 {
			t.Fatalf("%s: the next holder's answer did not settle the plan", at)
		}
		if at == "its answer lost" && !bytes.Equal(seen.requests[0], seen.requests[1]) {
			t.Fatal("a deposit that may stand was made a second one")
		}
		if at == "refused as moving" && bytes.Equal(seen.requests[0], seen.requests[1]) {
			t.Fatal("a deposit that no store took went as it was built for the store that moved")
		}
	}
}

// A store brought back from an older copy stands before the head this device kept of its own deposits, so a deposit goes
// by the head the refusal names, lower as it is: a record's, and one made straight to the repo.
func TestDepositsFollowAStoreThatWentBack(t *testing.T) {
	for _, straight := range []bool{false, true} {
		writer := newEvsQueueTestWriter(t)
		record := queuedRecordDepositor(t, writer, testRecordStore(t))
		seen := captureQueuedRecordPosts(t, writer)
		seen.head = &protocol.EvsDepositHead{}
		deposit := func(text string) error {
			if straight {
				_, err := writer.repo.Deposit(t.Context(), &EvsDepositArgs{Body: strings.NewReader(text), Size: int64(len(text))})
				return err
			}
			queueRecordNote(t, record, text)
			err := record.Flush(t.Context())
			for round := 0; round < 3 && err != nil; round += 1 {
				err = writer.test.client.DeliverQueue(t.Context())
			}
			return err
		}
		for _, text := range []string{"one", "two", "three"} {
			if err := deposit(text); err != nil {
				t.Fatalf("straight %v, %s: %v", straight, text, err)
			}
		}
		if seen.head.GetVersion() != 3 {
			t.Fatalf("straight %v: the ref stands at %v", straight, seen.head)
		}
		seen.head = &protocol.EvsDepositHead{Version: 1, Chain: evsTestBytes("record queue head", 32)}
		if err := deposit("after the older copy"); err != nil || seen.head.GetVersion() != 2 {
			t.Fatalf("straight %v: %v, the ref stands at %v after %d posts", straight, err, seen.head, len(seen.pushes))
		}
	}
}

// A plan predating shared admission relies on its source-qualified short journal. A newer direct request may
// run journal collection while this plan is behind a FILE, but must never evict the old exact request.
func TestRecordQueuePinsAPriorJournalAcrossUpgrade(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	note := queueRecordNote(t, record, "pre-queue deposit")
	plan, err := record.writer.buildPlan(t.Context(), record.writer.auth(), note.LogId, true)
	if err != nil || plan == nil {
		t.Fatalf("build old plan: %v", err)
	}
	prior := *plan
	prior.Order = nil
	if err := record.writer.installPlan(&prior); err != nil {
		t.Fatal(err)
	}
	// Stop after the direct EVS call and before writer acknowledgement, as the previous writer could.
	if _, err := record.writer.send(t.Context(), &prior); err != nil || len(seen.requests) != 1 {
		t.Fatalf("legacy push: %v", err)
	}
	writer.restart(t)
	record = queuedRecordDepositor(t, writer, store)
	writer.holder.goAway()
	first := writer.queue(t, "first.txt", []byte("first"), 1, nil)
	if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueEnqueued) {
		t.Fatalf("the pre-existing plan did not wait behind FILE: %v", err)
	}
	upgraded := record.writer.currentPlan(note.LogId)
	if upgraded == nil || upgraded.Order == nil || upgraded.Order.Existing == nil || *upgraded.Order.Existing != prior.PushId {
		t.Fatal("the upgrade lost the pre-existing attempt")
	}
	streams := record.writer.boundStreams().(*RecordEvsStreams)
	streams.settings.JournalKeep = time.Millisecond
	writer.test.clock.advance(2 * time.Millisecond)
	if err := streams.writeJournal(note.LogId, &recordEvsJournal{Kind: recordEvsJournalDeposit, PushId: NewId()}); err != nil {
		t.Fatal(err)
	}
	prefix := recordEvsJournalPrefix(note.LogId, &prior.PushId)
	if saved, err := store.List(prefix); err != nil || len(saved) != 1 || saved[0].Name != prefix+recordEvsJournalQueued {
		t.Fatalf("the prior request did not survive journal collection: %v, %v", saved, err)
	}
	writer.restart(t)
	queuedRecordDepositor(t, writer, store)
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, first)
	entry := writer.requireCommitted(t, upgraded.Order.QueueId)
	if *entry.PushId != prior.PushId || len(seen.requests) != 2 || !bytes.Equal(seen.requests[0], seen.requests[1]) {
		t.Fatal("an upgrade changed the signed deposit")
	}
	if saved, err := store.List(prefix); err != nil || len(saved) != 0 {
		t.Fatalf("a completed upgrade retained its temporary journal: %v, %v", saved, err)
	}
}

func TestRecordQueueMissingJournalNeedsAStoredAnswer(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	store := testRecordStore(t)
	record := queuedRecordDepositor(t, writer, store)
	seen := captureQueuedRecordPosts(t, writer)
	queueRecordNote(t, record, "first")
	second := queueRecordNote(t, record, "missing")
	writer.test.client.args.QueueFirst = func(context.Context) error { return errors.New("pending revocation") }
	if err := record.Flush(t.Context()); !errors.Is(err, errEvsQueueFirst) {
		t.Fatalf("unexpected admission: %v", err)
	}
	plan := record.writer.currentPlan(second.LogId)
	writer.test.client.args.QueueFirst = nil
	if err := store.Remove(recordJournalName(second.LogId, second.Seq)); err != nil {
		t.Fatal(err)
	}
	writer.restart(t)
	queuedRecordDepositor(t, writer, store)
	if err := writer.test.client.DeliverQueue(t.Context()); !errors.Is(err, ErrRecordChainCorrupt) || len(seen.requests) != 0 {
		t.Fatalf("a missing journal was treated as an acknowledgement: %v", err)
	}
	if writer.entry(t, plan.Order.QueueId).State != EvsQueueWaiting {
		t.Fatal("the corrupt plan lost its position")
	}
}
