//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What becomes of a change the store doesn't take (evs_queue_deliver.go's passes, counts and outcomes rows,
// evs_queue_kept.go, evs_queue.go's room row; owner decision 1458), on evs_queue_test.go's writer D and its holder:
//
//	passes   each cause that can pass, met for more rounds than QueueFailureCount: the change waits throughout, counted,
//	         with its cause named where it has a name, and lands once and only once when the cause is gone
//	kept     a refusal for good and a conflict keep the change with its content over a restart and past
//	         QueueOutcomeKeep, on the list with why; then each choice: a copy saved, tried again, discarded
//	again    a try never writes over a newer version: beside it, or refused where nothing can go beside
//	room     a full queue refuses a new write where it is made and keeps nothing of it, and takes it once there is room
//	pause    the pause between rounds that get nothing on doubles up to its bound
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
	"strings"
	"sync"
	"testing"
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
func (self *evsQueueTestWriter) refuseNext(code protocol.EvsRefusalCode) {
	status, _ := EvsRefusalStatus(code)
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	self.server.pushRefusals = []*evsTestRefusal{{status: status, reply: &protocol.EvsRefusalReply{Code: code, Recorded: true}}}
}

// The kept changes, which must be count.
func (self *evsQueueTestWriter) kept(t *testing.T, count int) []*EvsQueueKept {
	t.Helper()
	kept, err := self.test.client.QueueKept()
	if err != nil || len(kept) != count {
		t.Fatalf("%d changes are kept, %v; want %d", len(kept), err, count)
	}
	status, err := self.test.client.QueueStatus()
	if err != nil || status.Kept != count {
		t.Fatalf("the status counts %+v kept, %v; want %d", status, err, count)
	}
	state := &SidecarStorageState{}
	self.test.client.fillQueueStatus(state)
	if state.Unsaved != count {
		t.Fatalf("the storage status counts %d unsaved, want %d", state.Unsaved, count)
	}
	return kept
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
		t.Run(name, func(t *testing.T) {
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
					t.Fatalf("round %d delivered", round)
				}
				if entry := writer.entry(t, firstId); entry.State != EvsQueueWaiting {
					t.Fatalf("round %d: %+v", round, entry)
				}
			}
			status, err := client.QueueStatus()
			if err != nil || status.Count != 2 || status.Waits != each.waits || status.Kept != 0 {
				t.Fatalf("the status meanwhile: %+v, %v", status, err)
			}
			state := &SidecarStorageState{}
			client.fillQueueStatus(state)
			if state.Queued != 2 || state.QueueWaits != each.waits {
				t.Fatalf("the storage status meanwhile: %+v", state)
			}
			// each try saves its request before it is sent, and the next one's takes its place
			store, err := client.writeQueue().store()
			if err != nil {
				t.Fatal(err)
			}
			if sent, err := store.List(evsQueueSentPrefix); err != nil || 4 < len(sent) {
				t.Fatalf("%d saved requests after the rounds, %v", len(sent), err)
			}
			end()
			if err := client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			writer.requireCommittedOnceInOrder(t, firstId, nextId)
			writer.requireRead(t, "out/a.txt", []byte("written while away"))
			if status, err := client.QueueStatus(); err != nil || status.Waits != EvsQueueWaitsNone || status.Count != 0 {
				t.Fatalf("the status after: %+v, %v", status, err)
			}
			writer.kept(t, 0)
			if held := writer.heldByteCount(t); held != 0 {
				t.Fatalf("%d bytes stay", held)
			}
		})
	}
}

// A deposit's saved request meets the same causes, and a holder that can't answer for longer than QueueFailureCount
// doesn't make it uncertain: the very same request lands.
func TestEvsQueueKeepsADepositWhileTheStoreCannotAnswer(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	record := &evsQueueRecord{Kind: EvsQueueKindDeposit, Deposit: &evsDepositRequest{PushId: NewId()}, State: EvsQueueWaiting}
	for _, code := range []protocol.EvsRefusalCode{
		protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT, protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL,
	} {
		status, _ := EvsRefusalStatus(code)
		if err := client.writeQueue().depositFailed(t.Context(), record, &EvsError{Status: status, Code: code}); err == nil || record.Failures != 0 {
			t.Fatalf("%s: %v, %d failures", code, err, record.Failures)
		}
	}
}

// Every refusal for good, over a restart and longer than an outcome is kept: the change stays on the list with its
// content and why, and the queue goes on to the next one.
func TestEvsQueueKeepsWhatTheStoreRefuses(t *testing.T) {
	for code, reason := range map[protocol.EvsRefusalCode]EvsQueueReason{
		protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE:        EvsQueueReasonAccess,
		protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED: EvsQueueReasonGone,
		protocol.EvsRefusalCode_EVS_REFUSAL_INVALID:      EvsQueueReasonRefused,
	} {
		t.Run(string(reason), func(t *testing.T) {
			writer := newEvsQueueTestWriter(t)
			writer.commit(t, "out/seed.txt", []byte("seed"))
			made := writer.test.client.clock.Now()
			content := evsTestContent("what a person wrote", 9000)
			writer.holder.goAway()
			refusedId := writer.queue(t, "out/a.txt", content, 1, func(args *EvsWriteArgs) { args.EffectKey = "a use" })
			nextId := writer.queue(t, "out/b.txt", []byte("b"), 2, nil)
			writer.holder.comeBack()
			writer.refuseNext(code)
			if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
			writer.requireCommitted(t, nextId)
			events := writer.test.eventsOf(SidecarEventEvsConflict)
			if len(events) != 1 || events[0].Path != "out/a.txt" || events[0].Outcome != string(reason) ||
				events[0].RequestId == nil || *events[0].RequestId != refusedId {
				t.Fatalf("the events: %+v", events)
			}
			writer.test.clock.advance(5 * writer.test.client.settings.QueueOutcomeKeep)
			writer.restart(t)
			kept := writer.kept(t, 1)[0]
			if kept.QueueId != refusedId || kept.Path != "out/a.txt" || kept.Reason != reason || kept.State != EvsQueueRefused ||
				kept.ByteCount != int64(len(content)) || kept.MadeTime.Before(made.Truncate(time.Millisecond)) || kept.SidecarId == nil ||
				!kept.CanSave || !kept.CanRetry || kept.RetryBeside || kept.Remove {
				t.Fatalf("the row: %+v", kept)
			}
			if entry, ok, err := writer.test.client.QueueLookup("a use"); err != nil || !ok || !entry.Kept {
				t.Fatalf("what a use's lookup finds: %+v, %v, %v", entry, ok, err)
			}
			// a write on it hears that it is kept, not only that the path moved
			_, err := writer.writeWith(t, "out/a.txt", []byte("on it"), func(args *EvsWriteArgs) { args.IfQueued = &refusedId })
			if conflict := (&EvsPathConflictError{}); !errors.Is(err, ErrEvsQueueBaseKept) || !errors.As(err, &conflict) {
				t.Fatalf("a write on the kept change: %v", err)
			}
			// a copy: the very bytes, and the change stays listed
			out := &bytes.Buffer{}
			if n, err := writer.test.client.QueueKeptContent(t.Context(), refusedId, out); err != nil || n != int64(len(content)) || !bytes.Equal(out.Bytes(), content) {
				t.Fatalf("the copy: %d bytes, %v", n, err)
			}
			writer.kept(t, 1)
			// again: refused again it is listed again, and taken it lands once
			writer.refuseNext(code)
			for range 2 {
				retried, err := writer.test.client.QueueKeptRetry(t.Context(), refusedId, "Laptop")
				if err != nil || !retried.Queued || retried.Beside || retried.Path != "out/a.txt" {
					t.Fatalf("the try: %+v, %v", retried, err)
				}
				writer.kept(t, 0)
				writer.restart(t)
				if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			writer.kept(t, 0)
			writer.requireCommittedOnceInOrder(t, refusedId)
			writer.requireRead(t, "out/a.txt", content)
			if held := writer.heldByteCount(t); held != 0 {
				t.Fatalf("%d bytes stay", held)
			}
			if _, err := writer.test.client.QueueKeptRetry(t.Context(), refusedId, ""); !errors.Is(err, ErrEvsQueueKeptAbsent) {
				t.Fatalf("a try of a change that isn't kept: %v", err)
			}
		})
	}
}

// Discarded, a kept change's content leaves the device, also where a kill came between; its outcome stays for a lookup
// until QueueOutcomeKeep, and the list says nothing of it.
func TestEvsQueueDiscardsAKeptChange(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	refusedId := writer.queue(t, "out/a.txt", evsTestContent("unwanted", 9000), 1, func(args *EvsWriteArgs) { args.EffectKey = "a use" })
	writer.holder.comeBack()
	writer.refuseNext(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	// the kill: the outcome says dropping, and nothing left the cache yet
	queue := writer.test.client.writeQueue()
	func() {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		store, record, err := queue.keptWithLock(refusedId)
		if err != nil {
			t.Fatal(err)
		}
		record.Kept, record.Dropping = false, true
		if err := queue.writeRecord(store, record); err != nil {
			t.Fatal(err)
		}
	}()
	if writer.heldByteCount(t) == 0 {
		t.Fatal("nothing was kept")
	}
	writer.restart(t)
	writer.kept(t, 0)
	if held := writer.heldByteCount(t); held != 0 {
		t.Fatalf("%d bytes stay after the restart", held)
	}

	writer.holder.goAway()
	secondId := writer.queue(t, "out/b.txt", evsTestContent("unwanted too", 9000), 1, nil)
	writer.holder.comeBack()
	writer.refuseNext(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := writer.test.client.QueueKeptDiscard(secondId); err != nil {
		t.Fatal(err)
	}
	if held := writer.heldByteCount(t); held != 0 {
		t.Fatalf("%d bytes stay", held)
	}
	writer.kept(t, 0)
	if entry := writer.entry(t, secondId); entry.State != EvsQueueRefused || entry.Kept {
		t.Fatalf("the outcome after the discard: %+v", entry)
	}
	if err := writer.test.client.QueueKeptDiscard(secondId); !errors.Is(err, ErrEvsQueueKeptAbsent) {
		t.Fatalf("a second discard: %v", err)
	}
	if err := writer.test.client.QueueKeptDiscard(NewId()); !errors.Is(err, ErrEvsQueueKeptAbsent) {
		t.Fatalf("a discard of nothing: %v", err)
	}
}

// A conflict stays as a refusal does. Tried again, the older text goes beside the newer version, never over it, under a
// name that says when and where it was written; a second one under another name; and what the person removed while
// somebody else changed it can only be let go.
func TestEvsQueueKeepsAConflictAndSavesItBeside(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	phone := writer.otherWriter(t, "phone")
	writer.commit(t, "shared/Notes.md", []byte("one"))
	writer.commit(t, "shared/gone.md", []byte("one"))
	writer.holder.goAway()
	firstId := writer.queue(t, "shared/Notes.md", []byte("the laptop's"), 1, nil)
	basedId := writer.queue(t, "shared/Notes.md", []byte("the laptop's again"), 2, func(args *EvsWriteArgs) { args.IfQueued = &firstId })
	removedId := writer.queue(t, "shared/gone.md", nil, 3, nil)
	for _, name := range []string{"shared/Notes.md", "shared/gone.md"} {
		phone.server.know(name)
		if _, err := phone.write(t, name, []byte("the phone's")); err != nil {
			t.Fatal(err)
		}
	}
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.test.clock.advance(5 * writer.test.client.settings.QueueOutcomeKeep)
	writer.restart(t)
	client := writer.test.client
	kept := writer.kept(t, 3)
	for index, want := range []struct {
		queueId Id
		reason  EvsQueueReason
	}{{firstId, EvsQueueReasonNewer}, {basedId, EvsQueueReasonBase}, {removedId, EvsQueueReasonNewer}} {
		if row := kept[index]; row.QueueId != want.queueId || row.Reason != want.reason || row.State != EvsQueueConflict ||
			row.CanRetry != (want.queueId != removedId) || row.CanSave != row.CanRetry || row.RetryBeside != row.CanRetry {
			t.Fatalf("row %d: %+v", index, row)
		}
	}
	made := kept[0].MadeTime.Local().Format("2006-01-02 15.04")
	names := []string{
		fmt.Sprintf("shared/Notes (%s, Sam s laptop).md", made), fmt.Sprintf("shared/Notes (%s, Sam s laptop, 2).md", made),
	}
	for index, queueId := range []Id{firstId, basedId} {
		writer.server.know(names[0])
		writer.server.know(names[1])
		retried, err := client.QueueKeptRetry(t.Context(), queueId, "Sam/s laptop")
		if err != nil || !retried.Queued || !retried.Beside || retried.Path != names[0] {
			t.Fatalf("try %d: %+v, %v", index, retried, err)
		}
		if err := client.DeliverQueue(t.Context()); err != nil {
			t.Fatal(err)
		}
		if index == 1 {
			// that name was taken by the first one: listed again, and the next try counts on
			if row := writer.kept(t, 2)[1]; row.QueueId != queueId || row.Path != "shared/Notes.md" || row.Reason != EvsQueueReasonNewer {
				t.Fatalf("the row after the taken name: %+v", row)
			}
			if retried, err := client.QueueKeptRetry(t.Context(), queueId, "Sam/s laptop"); err != nil || retried.Path != names[1] {
				t.Fatalf("the try after the taken name: %+v, %v", retried, err)
			}
			if err := client.DeliverQueue(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		writer.requireCommitted(t, queueId)
	}
	writer.requireRead(t, "shared/Notes.md", []byte("the phone's"))
	writer.requireRead(t, names[0], []byte("the laptop's"))
	writer.requireRead(t, names[1], []byte("the laptop's again"))
	if _, err := client.QueueKeptRetry(t.Context(), removedId, "Laptop"); !errors.Is(err, ErrEvsQueueKeptRetry) {
		t.Fatalf("a try of the removal: %v", err)
	}
	if _, err := client.QueueKeptContent(t.Context(), removedId, &bytes.Buffer{}); !errors.Is(err, ErrEvsQueueKeptSave) {
		t.Fatalf("a copy of the removal: %v", err)
	}
	if err := client.QueueKeptDiscard(removedId); err != nil {
		t.Fatal(err)
	}
	writer.requireRead(t, "shared/gone.md", []byte("the phone's"))
	writer.kept(t, 0)
}

// Where a read is recorded at the store first, no copy of a change it never took leaves this device, and the list says
// so instead of offering one; trying again and discarding stay.
func TestEvsQueueKeepsNoCopyWhereAReadIsRecorded(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_AGENT
	writer.holder.goAway()
	queueId := writer.queue(t, "notes/a.md", []byte("written while away"), 1, nil)
	writer.holder.comeBack()
	writer.refuseNext(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if row := writer.kept(t, 1)[0]; !row.CanSave || row.SaveRecorded || !row.CanRetry {
		t.Fatalf("the row of a repo this device writes: %+v", row)
	}
	writer.world.config.stateLock.Lock()
	writer.world.config.writers = nil
	writer.world.config.stateLock.Unlock()
	if row := writer.kept(t, 1)[0]; row.CanSave || !row.SaveRecorded || !row.CanRetry {
		t.Fatalf("the row of a repo this device only reads: %+v", row)
	}
	out := &bytes.Buffer{}
	if n, err := client.QueueKeptContent(t.Context(), queueId, out); !errors.Is(err, ErrEvsQueueKeptSave) || n != 0 || out.Len() != 0 {
		t.Fatalf("a copy of it: %d bytes, %v", n, err)
	}
	if err := client.QueueKeptDiscard(queueId); err != nil {
		t.Fatal(err)
	}
	writer.kept(t, 0)
}

// A refused change that is tried again while a newer change of the same file waits goes beside it too.
func TestEvsQueueRetriesBesideANewerWaitingChange(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "out/a.txt", []byte("one"))
	writer.holder.goAway()
	refusedId := writer.queue(t, "out/a.txt", []byte("older"), 1, nil)
	writer.holder.comeBack()
	writer.refuseNext(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.holder.goAway()
	newerId := writer.queue(t, "out/a.txt", []byte("newer"), 1, nil)
	retried, err := client.QueueKeptRetry(t.Context(), refusedId, "")
	if err != nil || !retried.Beside || retried.Path == "out/a.txt" || !strings.HasPrefix(retried.Path, "out/a (") || !strings.HasSuffix(retried.Path, ").txt") {
		t.Fatalf("the try: %+v, %v", retried, err)
	}
	writer.server.know(retried.Path)
	writer.holder.comeBack()
	if err := client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, newerId, refusedId)
	writer.requireRead(t, "out/a.txt", []byte("newer"))
	writer.requireRead(t, retried.Path, []byte("older"))
}

// Where the store came to this device itself or to our servers meanwhile, a try writes there at once.
func TestEvsQueueRetriesAtTheStoreItReachesNow(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	writer.commit(t, "out/a.txt", []byte("one"))
	writer.holder.goAway()
	refusedId := writer.queue(t, "out/a.txt", []byte("two"), 1, nil)
	writer.holder.comeBack()
	writer.refuseNext(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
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
	retried, err := client.QueueKeptRetry(t.Context(), refusedId, "Laptop")
	if err != nil || retried.Queued || retried.Beside {
		t.Fatalf("the try: %+v, %v", retried, err)
	}
	writer.requireRead(t, "out/a.txt", []byte("two"))
	writer.kept(t, 0)
	if held := writer.heldByteCount(t); held != 0 {
		t.Fatalf("%d bytes stay", held)
	}
}

// A kill between a try and the end of its old outcome: the change waits once, and lands once.
func TestEvsQueueRecoversATryAKillCutShort(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "out/seed.txt", []byte("seed"))
	writer.holder.goAway()
	refusedId := writer.queue(t, "out/a.txt", []byte("a"), 1, nil)
	writer.holder.comeBack()
	writer.refuseNext(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	queue := writer.test.client.writeQueue()
	func() {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		store, record, err := queue.keptWithLock(refusedId)
		if err != nil {
			t.Fatal(err)
		}
		next := *record
		next.Seq, _ = queue.nextWithLock()
		next.State, next.Code, next.Kept = EvsQueueWaiting, "", false
		if err := queue.writeRecord(store, &next); err != nil {
			t.Fatal(err)
		}
	}()
	writer.restart(t)
	writer.kept(t, 0)
	if count := writer.test.client.QueueCount(); count != 1 {
		t.Fatalf("%d changes wait", count)
	}
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireCommittedOnceInOrder(t, refusedId)
	writer.requireRead(t, "out/a.txt", []byte("a"))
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
	writer.refuseNext(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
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
	if err := client.QueueKeptDiscard(bigId); err != nil {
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
	for room.count() < asked+2 && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	room.set(&protocol.EvsStoreStatus{StoreByteCount: 100, CapByteCount: 5000})
	select {
	case <-grown:
	case <-ctx.Done():
		t.Fatal("the raised limit wasn't seen")
	}
}

// A file that goes beside another: its name.
func TestEvsQueueBesidePath(t *testing.T) {
	made := time.Date(2026, time.December, 26, 14, 5, 0, 0, time.Local)
	for _, each := range []struct {
		name, device, want string
		number             int
	}{
		{name: "a/b/Notes.md", device: "Kitchen iMac", number: 1, want: "a/b/Notes (2026-12-26 14.05, Kitchen iMac).md"},
		{name: "Notes", device: "", number: 1, want: "Notes (2026-12-26 14.05)"},
		{name: ".env", device: "x", number: 3, want: ".env (2026-12-26 14.05, x, 3)"},
		{name: "a.tar.gz", device: "a/b:c\n", number: 1, want: "a.tar (2026-12-26 14.05, a b c).gz"},
	} {
		if got := evsQueueBesidePath(each.name, made, each.device, each.number); got != each.want {
			t.Errorf("%s: %s, want %s", each.name, got, each.want)
		}
	}
	long := evsQueueBesidePath("x/"+strings.Repeat("ü", 200)+".md", made, strings.Repeat("ü", 100), 1)
	if name := strings.TrimPrefix(long, "x/"); 255 < len(name) || !strings.HasSuffix(name, ").md") || strings.ContainsRune(name, '�') {
		t.Errorf("a long name: %d bytes, %s", len(name), name)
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
