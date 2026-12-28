//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What becomes of a change the store doesn't take (evs_queue_deliver.go's passes, unread, counts and outcomes rows,
// evs_queue_again.go, evs_queue.go's room row; owner decisions 1458 and 1480), on evs_queue_test.go's writer D and its
// holder; evs_queue_conflict_test.go has the choice between two versions:
//
//	passes   each cause that can pass, met for more rounds than QueueFailureCount: the change waits throughout, counted,
//	         with its cause named where it has a name, and lands once and only once when the cause is gone; a deposit goes
//	         out as the one request it was sealed as
//	unread   a read of this device's disk that fails ends nothing; past QueueFailureCount the change is the person's to
//	         decide on, with all of its content, which reads again once the disk does
//	kept     a refusal for good keeps the change with its content over a restart and past QueueOutcomeKeep, with why: a
//	         file, a message to send, and something left for somebody else, which may also be uncertain
//	again    a try never writes over a newer version: a file that meets one has two versions to choose from, and one with a
//	         newer change waiting here waits for that one first; a kill between a try and the end of its old outcome sends once
//	room     a full queue refuses a new write where it is made and keeps nothing of it, and takes it once there is room
//	pause    the pause between rounds that get nothing on doubles up to its bound
//	count    what a sign-out would lose is counted, and never "nothing" where it can't be read
//
// Every wait of the test clock answers at once, so nothing sleeps.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Answers every push with status and code until lifted: more of them than the rounds of a test ask for.
func (self *evsQueueTestWriter) refusePushes(status int, code protocol.EvsRefusalCode, recorded bool, quota *protocol.EvsQuotaRefusal) {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.pushRefusals = nil
	for range 400 {
		self.server.pushRefusals = append(self.server.pushRefusals, &evsTestRefusal{
			status: status, reply: &protocol.EvsRefusalReply{Code: code, Recorded: recorded, Quota: quota},
		})
	}
}

// Ends refusePushes.
func (self *evsQueueTestWriter) takePushes() {
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.pushRefusals = nil
}

// Refuses the next push alone, for good.
func (self *evsQueueTestWriter) refuseNextWith(code protocol.EvsRefusalCode) {
	status, _ := EvsRefusalStatus(code)
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.pushRefusals = []*evsTestRefusal{{status: status, reply: &protocol.EvsRefusalReply{Code: code, Recorded: true}}}
}

// The changes the person has to decide on, which must be count.
func (self *evsQueueTestWriter) kept(t *testing.T, count int) []*EvsUnsettledChange {
	t.Helper()
	kept, err := self.test.client.UnsettledChanges(t.Context())
	if err != nil || len(kept) != count {
		t.Fatalf("%d changes are kept, %v; want %d", len(kept), err, count)
	}
	status, err := self.test.client.QueueStatus()
	if err != nil || status.Kept != count {
		t.Fatalf("the status counts %+v kept, %v; want %d", status, err, count)
	}
	self.requireConflicts(t, count)
	return kept
}

// What this device's version of a kept change says.
func (self *evsQueueTestWriter) mine(t *testing.T, queueId Id) []byte {
	t.Helper()
	out := &bytes.Buffer{}
	if err := self.test.client.ReadUnsettledChange(t.Context(), queueId, EvsConflictMine, 0, 0, out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Sends a kept change again.
func (self *evsQueueTestWriter) again(t *testing.T, queueId Id) *EvsSettledChange {
	t.Helper()
	settled, err := self.test.client.SettleChange(t.Context(), queueId, EvsConflictAgain, nil)
	if err != nil {
		t.Fatal(err)
	}
	return settled
}

// The bytes the queue holds in the cache.
func (self *evsQueueTestWriter) heldByteCount(t *testing.T) int64 {
	t.Helper()
	usage, err := self.test.client.CacheUsage()
	if err != nil {
		t.Fatal(err)
	}
	return usage.QueuedByteCount
}

// Each cause that can pass, for three times as many rounds as a failure without a reason gets.
func TestEvsQueueWaitsForWhatCanPass(t *testing.T) {
	refused := func(code protocol.EvsRefusalCode, quota *protocol.EvsQuotaRefusal) func(writer *evsQueueTestWriter) func() {
		return func(writer *evsQueueTestWriter) func() {
			status, _ := EvsRefusalStatus(code)
			writer.refusePushes(status, code, code < protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE, quota)
			return writer.takePushes
		}
	}
	failing := func(err error) func(writer *evsQueueTestWriter) func() {
		return func(writer *evsQueueTestWriter) func() {
			gkm := &evsTestEnsureRefusedGkm{GkmClient: writer.test.client.args.Gkm}
			writer.test.client.args.Gkm = gkm
			gkm.set(err)
			return func() { gkm.set(nil) }
		}
	}
	for name, each := range map[string]struct {
		begin func(writer *evsQueueTestWriter) func()
		waits EvsQueueWaits
	}{
		"the store can't answer":          {begin: refused(protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, nil)},
		"too much at once":                {begin: refused(protocol.EvsRefusalCode_EVS_REFUSAL_WAIT, nil)},
		"the storage is full":             {begin: refused(protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, nil), waits: EvsQueueWaitsFull},
		"the storage isn't paid":          {begin: refused(protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT, nil), waits: EvsQueueWaitsFull},
		"the cluster is full":             {begin: refused(protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL, nil), waits: EvsQueueWaitsFull},
		"a rotation waits":                {begin: refused(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, nil)},
		"the write gate is closed":        {begin: refused(protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED, nil)},
		"a key is missing for the moment": {begin: failing(ErrGkmKeyMissing)},
		"the key service is away":         {begin: failing(ErrGkmUnavailable)},
		"a token is missing":              {begin: failing(ErrGkmTokenRefused)},
		"the device is locked":            {begin: failing(ErrSidecarStoreLocked), waits: EvsQueueWaitsLocked},
		"sealing is stopped":              {begin: failing(&HeadStopError{Cause: HeadStopUnwitnessed, GroupId: evsTestId("group")})},
		"the holder's disk is full": {
			begin: refused(protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED, &protocol.EvsQuotaRefusal{LimitKey: QuotaLimitKeyStoreDisk}),
			waits: EvsQueueWaitsFull,
		},
	} {
		writer := newEvsQueueTestWriter(t)
		client := writer.test.client
		writer.commit(t, "out/seed.txt", []byte("seed"))
		writer.holder.goAway()
		firstId := writer.queue(t, "out/a.txt", []byte("written while away"), 1, nil)
		nextId := writer.queue(t, "out/b.txt", []byte("written after it"), 2, nil)
		writer.holder.comeBack()
		end := each.begin(writer)
		for round := range 3 * client.settings.QueueFailureCount {
			if err := client.DeliverQueue(t.Context()); err == nil {
				t.Fatalf("%s: round %d delivered", name, round)
			}
			if entry := writer.entry(t, firstId); entry.State != EvsQueueWaiting {
				t.Fatalf("%s: round %d: %+v", name, round, entry)
			}
		}
		status, err := client.QueueStatus()
		if err != nil || status.Count != 2 || status.Waits != each.waits || status.Kept != 0 {
			t.Fatalf("%s: the status meanwhile: %+v, %v", name, status, err)
		}
		state := &SidecarStorageState{}
		client.fillQueueStatus(state)
		if state.Queued != 2 || state.QueueWaits != each.waits {
			t.Fatalf("%s: the storage status meanwhile: %+v", name, state)
		}
		// each try saves its request before it is sent, and the next one's takes its place
		store, err := client.writeQueue().store()
		if err != nil {
			t.Fatal(name+":", err)
		}
		if sent, err := store.List(evsQueueSentPrefix); err != nil || 4 < len(sent) {
			t.Fatalf("%s: %d saved requests after the rounds, %v", name, len(sent), err)
		}
		end()
		if err := client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(name+":", err)
		}
		writer.requireCommittedOnceInOrder(t, firstId, nextId)
		writer.requireRead(t, "out/a.txt", []byte("written while away"))
		if status, err := client.QueueStatus(); err != nil || status.Waits != EvsQueueWaitsNone || status.Count != 0 {
			t.Fatalf("%s: the status after: %+v, %v", name, status, err)
		}
		writer.kept(t, 0)
		if held := writer.heldByteCount(t); held != 0 {
			t.Fatalf("%s: %d bytes stay", name, held)
		}
	}
}

// The holder's answer to pushes while refusal is set, before the holder's store sees them, and what it was asked.
type evsQueueTestGate struct {
	next http.RoundTripper

	stateLock sync.Mutex
	refusal   *evsTestRefusal
	refused   [][]byte
}

// Puts a gate before the writer's holder, with the deposits that get past it.
func newEvsQueueTestGate(t *testing.T, writer *evsQueueTestWriter) (*evsQueueTestGate, *queuedRecordPosts) {
	t.Helper()
	writer.test.client.args.Gkm = queuedDepositGkm(t, writer)
	taken := captureQueuedRecordPosts(t, writer)
	gate := &evsQueueTestGate{next: writer.holder.next}
	writer.holder.next = gate
	return gate, taken
}

// Answers with code from here on, nil for nothing.
func (self *evsQueueTestGate) refuse(code *protocol.EvsRefusalCode, recorded bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusal = nil
	if code != nil {
		status, _ := EvsRefusalStatus(*code)
		self.refusal = &evsTestRefusal{status: status, reply: &protocol.EvsRefusalReply{Code: *code, Recorded: recorded}}
	}
}

// The requests refused since the last call.
func (self *evsQueueTestGate) take() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	refused := self.refused
	self.refused = nil
	return refused
}

func (self *evsQueueTestGate) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	refusal := self.refusal
	self.stateLock.Unlock()
	if refusal == nil || request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/push") {
		return self.next.RoundTrip(request)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	reply, err := proto.Marshal(refusal.reply)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refused = append(self.refused, body)
	return &http.Response{
		StatusCode: refusal.status, Header: http.Header{}, ContentLength: int64(len(reply)), Body: io.NopCloser(bytes.NewReader(reply)), Request: request,
	}, nil
}

// Leaves body for the holder, which is away.
func (self *evsQueueTestWriter) deposit(t *testing.T, body []byte) Id {
	t.Helper()
	left, err := self.repo.Deposit(t.Context(), &EvsDepositArgs{Body: bytes.NewReader(body), Size: int64(len(body))})
	if err != nil || left.Queued == nil {
		t.Fatalf("left while the holder is away: %+v, %v", left, err)
	}
	return left.Queued.QueueId
}

// A deposit's saved request meets the same causes, for more rounds than QueueFailureCount and over a restart: it waits, never
// uncertain, and what lands in the end is the very request that was refused first, once.
func TestEvsQueueKeepsADepositWhileTheStoreCannotAnswer(t *testing.T) {
	for _, code := range []protocol.EvsRefusalCode{
		protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT, protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL,
	} {
		name := code.String()
		writer := newEvsQueueTestWriter(t)
		gate, taken := newEvsQueueTestGate(t, writer)
		writer.holder.goAway()
		queueId := writer.deposit(t, []byte("left while away"))
		writer.holder.comeBack()
		gate.refuse(&code, false)
		for round := range 2 * writer.test.client.settings.QueueFailureCount {
			if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
				t.Fatalf("%s: round %d delivered", name, round)
			}
			if entry := writer.entry(t, queueId); entry.State != EvsQueueWaiting {
				t.Fatalf("%s: round %d: %+v", name, round, entry)
			}
			if round == writer.test.client.settings.QueueFailureCount {
				writer.restart(t)
			}
		}
		refused := gate.take()
		gate.refuse(nil, false)
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(name+":", err)
		}
		if entry := writer.entry(t, queueId); entry.State != EvsQueueCommitted || len(taken.requests) != 1 || len(refused) == 0 {
			t.Fatalf("%s: after the cause: %+v, taken %d times, refused %d times", name, entry, len(taken.requests), len(refused))
		}
		for index, request := range refused {
			if !bytes.Equal(request, taken.requests[0]) {
				t.Fatalf("%s: request %d of %d is another than the one that landed", name, index, len(refused))
			}
		}
		writer.kept(t, 0)
	}
}

// Something left for somebody else that the store refuses for good, or that may have arrived, stays with what it says, over a
// restart. It goes again under its own id, once, also where a kill came between the try and the end of its old outcome, and
// at once where this device reaches the store itself by now. Deleted it is gone.
func TestEvsQueueKeepsADepositTheStoreRefuses(t *testing.T) {
	scope, unavailable := protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE
	message := testMailIngestMessage("Hello", "left while away")
	plaintext := testMailIngestPlaintext(t, message, testMailIngestTrailer(NewId(), message))
	for name, each := range map[string]struct {
		uncertain bool
		body      []byte
		reads     []byte
		reason    string
		then      string
	}{
		"a message":                   {body: plaintext, reads: message, reason: EvsUnsettledReasonNotAllowed, then: EvsConflictAgain},
		"no message":                  {body: []byte("a file"), reads: []byte("a file"), reason: EvsUnsettledReasonNotAllowed, then: EvsConflictDelete},
		"it may have arrived":         {uncertain: true, body: plaintext, reads: message, reason: EvsUnsettledReasonUncertain, then: "killed"},
		"the store came to this side": {body: plaintext, reads: message, reason: EvsUnsettledReasonNotAllowed, then: "here"},
	} {
		func() {
			writer := newEvsQueueTestWriter(t)
			gate, taken := newEvsQueueTestGate(t, writer)
			writer.holder.goAway()
			queueId := writer.deposit(t, each.body)
			writer.holder.comeBack()
			if each.uncertain {
				// its request went out and nobody can tell what became of it
				gate.refuse(&unavailable, false)
				if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
					t.Fatal(name + ": delivered to a store that can't answer")
				}
				// while evs may still take the statement by its time, no refusal of a replay counts
				writer.test.clock.advance(2*evsQueueStatementPostBound + time.Minute)
			}
			gate.refuse(&scope, true)
			for range writer.test.client.settings.QueueFailureCount {
				if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
					break
				}
			}
			writer.test.clock.advance(5 * writer.test.client.settings.QueueOutcomeKeep)
			// gkm gives a drop key that hasn't lapsed by then
			writer.test.client.args.Gkm = queuedDepositGkm(t, writer)
			writer.restart(t)
			client := writer.test.client
			row := writer.kept(t, 1)[0]
			if row.QueueId != queueId || row.Kind != EvsUnsettledKindDeposit || row.Path != "" || row.Reason != each.reason || !row.Readable || row.Removed ||
				row.Theirs != nil || row.TheirsErr != nil || !slices.Equal(row.Choices, []string{EvsConflictAgain, EvsConflictDelete}) {
				t.Fatalf("%s: the row: %+v", name, row)
			}
			if mine := writer.mine(t, queueId); !bytes.Equal(mine, each.reads) {
				t.Fatalf("%s: it reads %q", name, mine)
			}
			if _, err := client.SettleChange(t.Context(), queueId, EvsConflictMine, nil); !errors.Is(err, ErrEvsUnsettledChoice) {
				t.Fatalf("%s: a file's choice: %v", name, err)
			}

			gate.refuse(nil, false)
			if len(taken.requests) != 0 {
				t.Fatalf("%s: %d requests were taken", name, len(taken.requests))
			}
			switch each.then {
			case EvsConflictDelete:
				if _, err := client.SettleChange(t.Context(), queueId, EvsConflictDelete, nil); err != nil {
					t.Fatal(name+":", err)
				}
				writer.restart(t)
				if err := writer.test.client.DeliverQueue(t.Context()); err != nil || len(taken.requests) != 0 {
					t.Fatalf("%s: deleted, it went out %d times, %v", name, len(taken.requests), err)
				}
			case "here":
				here := &evsQueueTestHolder{next: writer.holder.next, holderId: writer.world.signer.sidecarId, genesis: writer.holder.genesis}
				if err := client.SetStoreEndpoint(StorageEndpoint{Url: client.args.EvsUrl, Transport: here, PeerAuthenticated: true}); err != nil {
					t.Fatal(name+":", err)
				}
				if settled := writer.again(t, queueId); settled.Queued != nil || len(taken.requests) != 1 {
					t.Fatalf("%s: at the store itself: %+v, taken %d times", name, settled, len(taken.requests))
				}
			default:
				if each.then == "killed" {
					// the change waits again, and its old outcome is still there
					queue := client.writeQueue()
					func() {
						queue.lock.Lock()
						defer queue.lock.Unlock()
						store, record, err := queue.unsettledWithLock(queueId)
						if err != nil {
							t.Fatal(name+":", err)
						}
						record.Seq, _ = queue.nextWithLock()
						record.State, record.Code, record.EndedMs, record.Kept, record.Failures = EvsQueueWaiting, "", 0, false, 0
						if err := queue.writeRecord(store, record); err != nil {
							t.Fatal(name+":", err)
						}
					}()
				} else if settled := writer.again(t, queueId); settled.Queued == nil || settled.Queued.QueueId != queueId || settled.Path != "" {
					t.Fatalf("%s: sent again: %+v", name, settled)
				}
				writer.restart(t)
				writer.kept(t, 0)
				if count := writer.test.client.QueueCount(); count != 1 {
					t.Fatalf("%s: %d changes wait", name, count)
				}
				if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
					t.Fatal(name+":", err)
				}
				if entry := writer.entry(t, queueId); entry.State != EvsQueueCommitted || len(taken.requests) != 1 {
					t.Fatalf("%s: sent again: %+v, taken %d times", name, entry, len(taken.requests))
				}
			}
			writer.kept(t, 0)
			if held := writer.heldByteCount(t); held != 0 {
				t.Fatalf("%s: %d bytes stay", name, held)
			}
			if _, err := writer.test.client.SettleChange(t.Context(), queueId, EvsConflictAgain, nil); !errors.Is(err, ErrEvsUnsettledGone) {
				t.Fatalf("%s: a second choice: %v", name, err)
			}
		}()
	}
}

// The settings show the repository deleted while a file or something for somebody else waits for the holder: at the first round
// the person has it to decide on, as of a repository that is gone, and nothing went out. Once the repository is back it goes again.
func TestEvsQueueTellsAtOnceOfADeletedRepository(t *testing.T) {
	for _, kind := range []string{EvsUnsettledKindFile, EvsUnsettledKindDeposit} {
		writer := newEvsQueueTestWriter(t)
		body, queueId, taken := []byte("left while away"), Id{}, &queuedRecordPosts{}
		if kind == EvsUnsettledKindFile {
			writer.commit(t, "seed.txt", []byte("seed"))
			writer.holder.goAway()
			queueId = writer.queue(t, "plan.md", body, 1, nil)
		} else {
			_, taken = newEvsQueueTestGate(t, writer)
			writer.holder.goAway()
			queueId = writer.deposit(t, body)
		}
		writer.holder.comeBack()
		posted := writer.postedStatementCount()
		repo := writer.world.config.repo
		deleted := proto.Clone(repo).(*protocol.AclRepo)
		deleted.Deletion = &protocol.AclRepoDeletionRow{DeletionId: NewId().Bytes(), DeletedAt: 7}
		writer.world.config.repo = deleted
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(kind+":", err)
		}
		writer.restart(t)
		row := writer.kept(t, 1)[0]
		if row.QueueId != queueId || row.Kind != kind || row.Reason != EvsUnsettledReasonRepositoryGone || row.Code != "REPO_DELETED" ||
			!slices.Equal(row.Choices, []string{EvsConflictAgain, EvsConflictDelete}) || writer.postedStatementCount()+len(taken.requests) != posted {
			t.Fatalf("%s: the row: %+v, and %d statements went out", kind, row, writer.postedStatementCount()+len(taken.requests)-posted)
		}
		if mine := writer.mine(t, queueId); !bytes.Equal(mine, body) {
			t.Fatalf("%s: it reads %q", kind, mine)
		}

		restored := proto.Clone(deleted).(*protocol.AclRepo)
		restored.Deletion.RestoredAt = 8
		writer.world.config.repo = restored
		writer.again(t, queueId)
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(kind+":", err)
		}
		writer.kept(t, 0)
		if sent := writer.postedStatementCount() + len(taken.requests) - posted; sent != 1 || writer.test.client.QueueCount() != 0 {
			t.Fatalf("%s: sent again it went out %d times, and %d changes wait", kind, sent, writer.test.client.QueueCount())
		}
	}
}

// The settings are behind and show a repository deleted that is back at the holder. They alone refuse only a change that then
// stays for the person: a mailbox's marks, which nothing would keep, are asked of the holder and land.
func TestEvsQueueAsksTheHolderWhereARefusalWouldLoseAChange(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.world.autoRefs = true
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	path := MailFlagPath(MailYearMonthOf(uint64(writer.test.client.clock.Now().UnixMilli())), 0)
	writer.commit(t, path, []byte("marks"))
	writer.holder.goAway()
	queueId := writer.queue(t, path, []byte("later marks"), 1, nil)
	writer.holder.comeBack()
	repo := writer.world.config.repo
	behind := proto.Clone(repo).(*protocol.AclRepo)
	behind.Deletion = &protocol.AclRepoDeletionRow{DeletionId: NewId().Bytes(), DeletedAt: 7}
	writer.world.config.repo = behind

	queue := writer.test.client.writeQueue()
	for _, test := range []struct {
		name    string
		kind    protocol.RepoKind
		record  *evsQueueRecord
		refused bool
	}{
		{name: "a person's file", kind: protocol.RepoKind_REPO_KIND_GENERAL, refused: true,
			record: &evsQueueRecord{Kind: EvsQueueKindFile, Writes: []*evsQueueWrite{{Path: "a.txt"}}}},
		{name: "a mailbox's file", kind: protocol.RepoKind_REPO_KIND_MAILBOX,
			record: &evsQueueRecord{Kind: EvsQueueKindFile, Writes: []*evsQueueWrite{{Path: path}}}},
		{name: "a message to send", kind: protocol.RepoKind_REPO_KIND_MAILBOX, refused: true,
			record: &evsQueueRecord{Kind: EvsQueueKindFile, Outbox: true}},
		{name: "a deposit", kind: protocol.RepoKind_REPO_KIND_MAILBOX, refused: true, record: &evsQueueRecord{Kind: EvsQueueKindDeposit}},
		{name: "a device's own deposit", kind: protocol.RepoKind_REPO_KIND_RECORD, record: &evsQueueRecord{Kind: EvsQueueKindDeposit}},
	} {
		behind.Kind = test.kind
		test.record.QueueId, test.record.RepoId, test.record.State = NewId(), writer.world.repoId, EvsQueueWaiting
		if refused := queue.refusedAsDeleted(test.record); refused != test.refused || test.record.State != EvsQueueWaiting {
			t.Errorf("%s: refused %t by the settings alone, in state %s", test.name, refused, test.record.State)
		}
	}
	behind.Kind = protocol.RepoKind_REPO_KIND_MAILBOX

	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, queueId)
	writer.kept(t, 0)
	writer.world.config.repo = repo
	// read back by another device of the mailbox's owner: nobody else reads one
	writer.world.config.writers = append(writer.world.config.writers, evsTestId("check reader"))
	writer.requireRead(t, path, []byte("later marks"))
}

// A message whose copy the store refuses stays as a message that reads as it was written, without what the outbox puts before
// it. Sent again it reaches the holder as the entry its sender signed, once. Where this device may no longer read the mailbox
// without the store's record of it, nothing is read out here, and deleting it stays.
func TestEvsQueueKeepsARefusedMessage(t *testing.T) {
	world := newMailSentHolderWorld(t)
	writer := world.writer
	result, queueId, signed := world.queue()
	writer.holder.comeBack()
	writer.refuseNextWith(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.restart()
	row := writer.kept(t, 1)[0]
	if row.QueueId != queueId || row.Kind != EvsUnsettledKindMail || row.Path != "" || row.Reason != EvsUnsettledReasonNotAllowed || !row.Readable ||
		!slices.Equal(row.Choices, []string{EvsConflictAgain, EvsConflictDelete}) {
		t.Fatalf("the row: %+v", row)
	}
	message := writer.mine(t, queueId)
	if !bytes.Contains(message, []byte("Subject: Dinner")) || !bytes.Contains(message, []byte("Eight works.")) || bytes.Contains(message, signed) {
		t.Fatalf("it reads %q", message)
	}
	func() {
		writers := writer.world.config.writers
		writer.world.config.writers = nil
		defer func() { writer.world.config.writers = writers }()
		if row := writer.kept(t, 1)[0]; row.Readable || !slices.Contains(row.Choices, EvsConflictDelete) {
			t.Fatalf("the row of a mailbox this device only reads: %+v", row)
		}
		out := &bytes.Buffer{}
		if err := writer.test.client.ReadUnsettledChange(t.Context(), queueId, EvsConflictMine, 0, 0, out); !errors.Is(err, ErrEvsReceiptGate) || out.Len() != 0 {
			t.Fatalf("it reads %d bytes, %v", out.Len(), err)
		}
	}()

	pushed := writer.holder.pushCount()
	if settled := writer.again(t, queueId); settled.Queued == nil || settled.Queued.QueueId != queueId {
		t.Fatalf("sent again: %+v", settled)
	}
	writer.kept(t, 0)
	writer.deliverAll(t, 1, false)
	writer.requireCommitted(t, queueId)
	if count := writer.holder.pushCount(); count != pushed+1 {
		t.Fatalf("sent again it took %d pushes", count-pushed)
	}
	if envelope := world.envelope(result); !bytes.Equal(envelope, signed) {
		t.Fatal("another entry than the signed one reached the holder")
	}
}

// Every refusal for good of a file, over a restart and longer than an outcome is kept: it stays on the list with its
// content and why, and the queue goes on to the next one.
func TestEvsQueueKeepsWhatTheStoreRefuses(t *testing.T) {
	for code, reason := range map[protocol.EvsRefusalCode]string{
		protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE:        EvsUnsettledReasonNotAllowed,
		protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED: EvsUnsettledReasonRepositoryGone,
		protocol.EvsRefusalCode_EVS_REFUSAL_INVALID:      EvsUnsettledReasonRefused,
	} {
		writer := newEvsQueueTestWriter(t)
		writer.commit(t, "out/seed.txt", []byte("seed"))
		made := writer.test.client.clock.Now()
		content := evsTestContent("what a person wrote", 9000)
		writer.holder.goAway()
		refusedId := writer.queue(t, "out/a.txt", content, 1, func(args *EvsWriteArgs) { args.EffectKey = "a use" })
		nextId := writer.queue(t, "out/b.txt", []byte("b"), 2, nil)
		writer.holder.comeBack()
		writer.refuseNextWith(code)
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(reason+":", err)
		}
		writer.requireCommitted(t, nextId)
		events := writer.test.eventsOf(SidecarEventEvsConflict)
		if len(events) != 1 || events[0].Path != "out/a.txt" || events[0].Outcome != reason ||
			events[0].RequestId == nil || *events[0].RequestId != refusedId {
			t.Fatalf("%s: the events: %+v", reason, events)
		}
		writer.test.clock.advance(5 * writer.test.client.settings.QueueOutcomeKeep)
		writer.restart(t)
		row := writer.kept(t, 1)[0]
		if row.QueueId != refusedId || row.Kind != EvsUnsettledKindFile || row.Path != "out/a.txt" || row.Reason != reason ||
			row.Size != int64(len(content)) || row.Made.Before(made.Truncate(time.Millisecond)) || !row.Readable || row.Removed ||
			!slices.Equal(row.Choices, []string{EvsConflictAgain, EvsConflictDelete}) {
			t.Fatalf("%s: the row: %+v", reason, row)
		}
		if entry, ok, err := writer.test.client.QueueLookup("a use"); err != nil || !ok || !entry.Kept {
			t.Fatalf("%s: what a use's lookup finds: %+v, %v, %v", reason, entry, ok, err)
		}
		// a write on it hears that it is kept, not only that the path moved
		_, err := writer.writeWith(t, "out/a.txt", []byte("on it"), func(args *EvsWriteArgs) { args.IfQueued = &refusedId })
		if conflict := (&EvsPathConflictError{}); !errors.Is(err, ErrEvsQueueBaseKept) || !errors.As(err, &conflict) {
			t.Fatalf("%s: a write on the kept change: %v", reason, err)
		}
		// the very bytes, and the change stays listed
		if mine := writer.mine(t, refusedId); !bytes.Equal(mine, content) {
			t.Fatalf("%s: it reads %d bytes", reason, len(mine))
		}
		writer.kept(t, 1)
		// with the holder away it waits again; refused again it is listed again, with the same content; taken it lands
		writer.holder.goAway()
		if settled := writer.again(t, refusedId); settled.Queued == nil || settled.Path != "out/a.txt" {
			t.Fatalf("%s: the try: %+v", reason, settled)
		}
		writer.kept(t, 0)
		writer.restart(t)
		writer.holder.comeBack()
		writer.refuseNextWith(code)
		if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(reason+":", err)
		}
		row = writer.kept(t, 1)[0]
		if mine := writer.mine(t, row.QueueId); row.Reason != reason || !bytes.Equal(mine, content) {
			t.Fatalf("%s: refused again: %+v, %d bytes", reason, row, len(mine))
		}
		if settled := writer.again(t, row.QueueId); settled.Queued != nil {
			t.Fatalf("%s: the try with the holder there: %+v", reason, settled)
		}
		writer.kept(t, 0)
		writer.requireRead(t, "out/a.txt", content)
		if held := writer.heldByteCount(t); held != 0 {
			t.Fatalf("%s: %d bytes stay", reason, held)
		}
		for _, take := range []string{EvsConflictAgain, EvsConflictDelete} {
			if _, err := writer.test.client.SettleChange(t.Context(), refusedId, take, nil); !errors.Is(err, ErrEvsUnsettledGone) {
				t.Fatalf("%s: %s of a change that isn't kept: %v", reason, take, err)
			}
		}
	}
}

// A refused file that is sent again never goes over what came in between. While a newer change of it waits here, that one goes
// first; a version it wasn't made on makes it a changed file, with both versions to choose from, over a restart.
func TestEvsQueueSendsNothingAgainOverANewerVersion(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "out/a.txt", []byte("one"))
	writer.holder.goAway()
	refusedId := writer.queue(t, "out/a.txt", []byte("older"), 1, nil)
	writer.holder.comeBack()
	writer.refuseNextWith(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.holder.goAway()
	newerId := writer.queue(t, "out/a.txt", []byte("newer"), 1, nil)
	if _, err := client.SettleChange(t.Context(), refusedId, EvsConflictAgain, nil); !errors.Is(err, ErrEvsUnsettledWaits) {
		t.Fatalf("sent again before the newer one: %v", err)
	}
	if row := writer.kept(t, 1)[0]; row.Reason != EvsUnsettledReasonNotAllowed {
		t.Fatalf("the row: %+v", row)
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommitted(t, newerId)
	if _, err := client.SettleChange(t.Context(), refusedId, EvsConflictAgain, nil); !errors.Is(err, ErrEvsUnsettledMoved) {
		t.Fatalf("sent again over a newer version: %v", err)
	}
	writer.requireRead(t, "out/a.txt", []byte("newer"))
	writer.restart(t)
	row := writer.kept(t, 1)[0]
	if row.QueueId != refusedId || row.Reason != EvsUnsettledReasonChanged || row.Theirs == nil ||
		!slices.Equal(row.Choices, []string{EvsConflictMine, EvsConflictTheirs, EvsConflictBoth}) {
		t.Fatalf("the row after it met a newer version: %+v", row)
	}
	if mine, theirs := writer.version(t, row, EvsConflictMine), writer.version(t, row, EvsConflictTheirs); mine != "older" || theirs != "newer" {
		t.Fatalf("mine reads %q, theirs %q", mine, theirs)
	}
	writer.server.know("out/a (copy).txt")
	if _, err := writer.test.client.SettleChange(t.Context(), refusedId, EvsConflictBoth, &row.Theirs.Version); err != nil {
		t.Fatal(err)
	}
	writer.requireRead(t, "out/a.txt", []byte("newer"))
	writer.requireRead(t, "out/a (copy).txt", []byte("older"))
	writer.kept(t, 0)
}

// Where the store came to this device itself or to our servers meanwhile, a file that is sent again is written there at once.
func TestEvsQueueSendsAgainAtTheStoreItReachesNow(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "out/a.txt", []byte("one"))
	writer.holder.goAway()
	refusedId := writer.queue(t, "out/a.txt", []byte("two"), 1, nil)
	writer.holder.comeBack()
	writer.refuseNextWith(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the same store, held by this device
	here := &evsQueueTestHolder{next: writer.holder.next, holderId: writer.world.signer.sidecarId, genesis: writer.holder.genesis}
	if err := client.SetStoreEndpoint(StorageEndpoint{Url: client.args.EvsUrl, Transport: here, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	if _, remote := client.cacheHolder(); remote {
		t.Fatal("the store counts as another device's")
	}
	if settled := writer.again(t, refusedId); settled.Queued != nil || settled.Path != "out/a.txt" {
		t.Fatalf("the try: %+v", settled)
	}
	writer.requireRead(t, "out/a.txt", []byte("two"))
	writer.kept(t, 0)
	if held := writer.heldByteCount(t); held != 0 {
		t.Fatalf("%d bytes stay", held)
	}
}

// This device's disk, whose reads of what the queue keeps fail while failing is set.
type evsQueueTestDisk struct {
	*memoryStoreBackend

	failing atomic.Bool
}

func (self *evsQueueTestDisk) Open(name string) (io.ReadCloser, error) {
	in, err := self.memoryStoreBackend.Open(name)
	if err != nil || !self.failing.Load() || !strings.Contains(name, "/"+evsCacheSegmentDirectory) {
		return in, err
	}
	in.Close()
	return io.NopCloser(iotest.ErrReader(syscall.EIO)), nil
}

func (self *evsQueueTestWriter) disk(t *testing.T) *evsQueueTestDisk {
	t.Helper()
	instance := self.test.client.args.Store.(*sealedStore).instance
	backend, ok := instance.backend.(*memoryStoreBackend)
	if !ok {
		t.Fatalf("the test's backend is a %T", instance.backend)
	}
	disk := &evsQueueTestDisk{memoryStoreBackend: backend}
	instance.backend = disk
	return disk
}

// One read of this device's disk that fails ends no waiting change and deletes nothing of it: it lands at the next round.
// When reads keep failing, the change ends as one whose content didn't read, and all of it stays: once the disk reads again it
// reads whole, and goes again.
func TestEvsQueueKeepsAChangeItsDiskDoesNotRead(t *testing.T) {
	for _, kind := range []string{EvsUnsettledKindFile, EvsUnsettledKindDeposit} {
		func() {
			writer := newEvsQueueTestWriter(t)
			_, taken := newEvsQueueTestGate(t, writer)
			disk := writer.disk(t)
			writer.commit(t, "out/seed.txt", []byte("seed"))
			content := evsTestContent("on a disk that fails", 9000)
			left := func() Id {
				t.Helper()
				writer.holder.goAway()
				defer writer.holder.comeBack()
				if kind == EvsUnsettledKindDeposit {
					return writer.deposit(t, content)
				}
				return writer.queue(t, "out/a.txt", content, 1, nil)
			}
			landed := func(count int) {
				t.Helper()
				if kind == EvsUnsettledKindDeposit {
					if len(taken.requests) != count {
						t.Fatalf("%s: taken %d times, not %d", kind, len(taken.requests), count)
					}
					return
				}
				writer.requireRead(t, "out/a.txt", content)
			}

			onceId := left()
			held := writer.heldByteCount(t)
			disk.failing.Store(true)
			if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
				t.Fatal(kind + ": a round delivered what it couldn't read")
			}
			if entry := writer.entry(t, onceId); entry.State != EvsQueueWaiting || writer.heldByteCount(t) != held {
				t.Fatalf("%s: after one failed read: %+v, %d of %d bytes", kind, entry, writer.heldByteCount(t), held)
			}
			disk.failing.Store(false)
			writer.restart(t)
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(kind+":", err)
			}
			writer.requireCommitted(t, onceId)
			landed(1)

			content = evsTestContent("on a disk that keeps failing", 9000)
			againId := left()
			held = writer.heldByteCount(t)
			disk.failing.Store(true)
			for range writer.test.client.settings.QueueFailureCount {
				if err := writer.test.client.DeliverQueue(t.Context()); err == nil {
					break
				}
			}
			writer.restart(t)
			row := writer.kept(t, 1)[0]
			if row.QueueId != againId || row.Kind != kind || row.Reason != EvsUnsettledReasonContentLost || writer.heldByteCount(t) != held ||
				!slices.Equal(row.Choices, []string{EvsConflictAgain, EvsConflictDelete}) {
				t.Fatalf("%s: after many failed reads: %+v, %d of %d bytes", kind, row, writer.heldByteCount(t), held)
			}
			if err := writer.test.client.ReadUnsettledChange(t.Context(), againId, EvsConflictMine, 0, 0, io.Discard); err == nil {
				t.Fatal(kind + ": it reads from a disk that fails")
			}
			writer.kept(t, 1)

			disk.failing.Store(false)
			if mine := writer.mine(t, againId); !bytes.Equal(mine, content) {
				t.Fatalf("%s: it reads %d bytes", kind, len(mine))
			}
			writer.again(t, againId)
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(kind+":", err)
			}
			landed(2)
			writer.kept(t, 0)
			if held := writer.heldByteCount(t); held != 0 {
				t.Fatalf("%s: %d bytes stay", kind, held)
			}
		}()
	}
}

// A full queue refuses the next write where it is made, in words, and keeps nothing of it; what is kept for the person
// takes room as what waits does; and a queue that holds nothing takes one write of any size.
func TestEvsQueueRefusesAWriteItHasNoRoomFor(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	client.settings.QueueByteCount = 8000
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	bigId := writer.queue(t, "out/big.txt", evsTestContent("big", 9000), 1, nil)
	held := writer.heldByteCount(t)
	_, err := writer.writeWith(t, "out/more.txt", evsTestContent("more", 2000), nil)
	var full *EvsQueueFullError
	if !errors.As(err, &full) || !errors.Is(err, ErrEvsQueueFull) || full.WaitingCount != 1 || full.KeptCount != 0 || full.LimitByteCount != 8000 {
		t.Fatalf("a write past the room: %v", err)
	}
	if strings.Contains(err.Error(), "more.txt") || strings.Contains(err.Error(), "desk") {
		t.Fatalf("the refusal names what it must not: %v", err)
	}
	if now := writer.heldByteCount(t); now != held || client.QueueCount() != 1 {
		t.Fatalf("something of the refused write stays: %d bytes, %d before; %d wait", now, held, client.QueueCount())
	}
	writer.restart(t)
	client = writer.test.client
	client.settings.QueueByteCount = 8000
	writer.holder.comeBack()
	writer.refuseNextWith(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.kept(t, 1)
	// online, a full list stops no write
	writer.commit(t, "out/online.txt", []byte("online"))
	writer.holder.goAway()
	if _, err := writer.writeWith(t, "out/first.txt", []byte("first"), nil); !errors.As(err, &full) || full.KeptCount != 1 || full.WaitingCount != 0 {
		t.Fatalf("a write past the room the kept change takes: %v", err)
	}
	if _, err := client.SettleChange(t.Context(), bigId, EvsConflictDelete, nil); err != nil {
		t.Fatal(err)
	}
	waitingId := writer.queue(t, "out/first.txt", []byte("first"), 1, nil)
	moreId := writer.queue(t, "out/more.txt", evsTestContent("more", 2000), 2, nil)
	writer.holder.comeBack()
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, waitingId, moreId)
}

// The pause between rounds that get nothing on.
func TestEvsQueuePauseGrows(t *testing.T) {
	settings := DefaultEvsSettings()
	want := []time.Duration{30 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for stalls, pause := range want {
		if got := evsQueuePause(settings, EvsQueueWaitsFull, stalls); got != pause {
			t.Errorf("after %d rounds: %s, want %s", stalls, got, pause)
		}
	}
	if got := evsQueuePause(settings, EvsQueueWaitsLocked, 9); got != settings.QueueRetryInterval {
		t.Errorf("a locked device: %s", got)
	}
}

// A holder that was full and has room again is seen by its status, and the loop goes on at once.
func TestEvsQueueSeesRoomAtTheHolder(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	room := &evsQueueTestRoom{evsQueueTestHolder: writer.holder}
	room.set(&protocol.EvsStoreStatus{StoreByteCount: 100, CapByteCount: 100})
	if err := client.SetStoreEndpoint(StorageEndpoint{Url: sessionStoreStatusOrigin, Transport: room, PeerAuthenticated: true}); err != nil {
		t.Fatal(err)
	}
	queue := client.writeQueue()
	if bytes, known := queue.holderRoom(t.Context()); !known || bytes != 0 {
		t.Fatalf("the room of a full holder: %d, %v", bytes, known)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	asked := room.count()
	grown := queue.watchRoom(ctx)
	testAwaitDone(t, "two more looks at the holder's room", func() bool { return asked+2 <= room.count() })
	room.set(&protocol.EvsStoreStatus{StoreByteCount: 100, CapByteCount: 5000})
	select {
	case <-grown:
	case <-ctx.Done():
		t.Fatal("the raised limit wasn't seen")
	}
}

// A holder whose status says how much room it has.
type evsQueueTestRoom struct {
	*evsQueueTestHolder

	statusLock sync.Mutex
	status     *protocol.EvsStoreStatus
	askedCount int
}

func (self *evsQueueTestRoom) set(status *protocol.EvsStoreStatus) {
	self.statusLock.Lock()
	defer self.statusLock.Unlock()
	self.status = status
}

// How often the status was asked for.
func (self *evsQueueTestRoom) count() int {
	self.statusLock.Lock()
	defer self.statusLock.Unlock()
	return self.askedCount
}

func (self *evsQueueTestRoom) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != sessionStoreStatusRoute {
		return self.evsQueueTestHolder.RoundTrip(request)
	}
	self.statusLock.Lock()
	defer self.statusLock.Unlock()
	self.askedCount += 1
	body, err := proto.Marshal(self.status)
	if err != nil {
		return nil, err
	}
	header := http.Header{}
	header.Set("X-Urnetwork-Store-Counted", "1")
	return &http.Response{
		StatusCode: http.StatusOK, Header: header, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body)), Request: request,
	}, nil
}
