//go:build !ios_extension && !sidecar_http && !js

// record_batch.go's waits where a person asks for or answers an approval: the attempts that failed before it do not hold
// it back, and while it has not reached evs its log goes again within AnswerRetryInterval, not DepositInterval.
// Internal, the loop stepped by hand on a still clock.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// evs as a writer pushes to it while the way there is down, counting the attempts.
type testAnswerStreams struct {
	*testSessionPushStreams

	down         bool
	attemptCount int
	// the attempt after which the way goes down, 0 for none
	downAfter int
}

// Counts the attempt, which fails while the way is down.
func (self *testAnswerStreams) Append(ctx context.Context, repoId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	self.attemptCount += 1
	if self.down || 0 < self.downAfter && self.downAfter < self.attemptCount {
		return nil, errors.New("evs unreachable")
	}
	return self.testSessionPushStreams.Append(ctx, repoId, push)
}

// No answer while the way is down.
func (self *testAnswerStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	if self.down {
		return nil, errors.New("evs unreachable")
	}
	return self.testSessionPushStreams.Streams(ctx, repoId)
}

// No answer while the way is down.
func (self *testAnswerStreams) ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	if self.down {
		return nil, errors.New("evs unreachable")
	}
	return self.testSessionPushStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

// A stepped writer over streams that a test takes down.
func newTestAnswerWriter(t *testing.T) (*testSessionWriter, *testAnswerStreams) {
	t.Helper()
	session := newTestSessionWriter(t)
	streams := &testAnswerStreams{testSessionPushStreams: session.streams}
	session.writer.bind(streams, nil)
	session.pump()
	return session, streams
}

// Queues a person's request, as a device files one.
func (self *testSessionWriter) request() {
	self.t.Helper()
	stored, err := proto.Marshal(&protocol.ApprovalRequest{ApprovalId: NewId().Bytes()})
	if err != nil {
		self.t.Fatal(err)
	}
	sealed, err := RecordSeal(&RecordSealEnv{Chain: self.writer.chain, Sign: self.writer.sign}, &RecordSealArgs{
		LogId: self.logId, Kind: RecordKindApproval, Source: RecordSourceObserved, TimeMillis: self.clock.now.UnixMilli(), StoredBody: stored,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.writer.enqueue(&recordRoute{logId: self.logId}, sealed, RecordKindApproval)
}

// Queues an approver's decision, signed as a device stores it.
func (self *testSessionWriter) answer() {
	self.t.Helper()
	body, err := proto.Marshal(&protocol.ApprovalDecision{ApprovalId: NewId().Bytes()})
	if err != nil {
		self.t.Fatal(err)
	}
	signed, err := self.writer.sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	stored, err := proto.Marshal(signed)
	if err != nil {
		self.t.Fatal(err)
	}
	sealed, err := RecordSeal(&RecordSealEnv{Chain: self.writer.chain, Sign: self.writer.sign}, &RecordSealArgs{
		LogId: self.logId, Kind: RecordKindApprovalDecision, Source: RecordSourceApprover, TimeMillis: self.clock.now.UnixMilli(), StoredBody: stored,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.writer.enqueue(&recordRoute{logId: self.logId}, sealed, RecordKindApprovalDecision)
}

// Steps the loop at each of its own wakes while evs is away, until the wait before the next is DepositInterval.
func (self *testSessionWriter) failToTheLongestWait() {
	self.t.Helper()
	for range 32 {
		if err := self.writer.pump(self.t.Context(), false); err == nil {
			self.t.Fatal("a push committed while evs is away")
		}
		wakeAt, ok := self.writer.nextWake()
		if !ok {
			self.t.Fatal("an entry waits and nothing wakes the loop")
		}
		if self.args.Settings.DepositInterval <= wakeAt.Sub(self.clock.now) {
			return
		}
		self.clock.now = wakeAt
	}
	self.t.Fatal("the wait never reached DepositInterval")
}

// A phone was out of reach until its log waits five minutes between attempts. It is back, and its person answers a
// request: the answer is in evs with the loop's next pass, the clock standing still, and what waited before goes too.
func TestRecordAnswerGoesAtOnceAfterEvsWasAway(t *testing.T) {
	session, streams := newTestAnswerWriter(t)
	streams.down = true
	session.append(RecordKindModelCall, &protocol.ModelCallBody{Model: "local-gemma-3n-e4b-low"})
	session.clock.now = session.clock.now.Add(session.args.Settings.PushCoalesce)
	session.failToTheLongestWait()
	streams.down = false
	session.answer()
	if err := session.writer.pump(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	entryCount := 0
	for _, push := range streams.taken() {
		entryCount += len(push.Entries)
	}
	if entryCount != 2 {
		t.Fatalf("evs holds %d of the entry that waited and the answer", entryCount)
	}
}

// A computer was out of reach until its log waits five minutes between attempts. It is back, and its person asks for
// something: the request, whose card shows on no device before evs holds it, goes with the loop's next pass, and is no
// answer of this device's that the list of requests would call sent.
func TestRecordARequestGoesAtOnceAfterEvsWasAway(t *testing.T) {
	session, streams := newTestAnswerWriter(t)
	streams.down = true
	session.append(RecordKindModelCall, &protocol.ModelCallBody{Model: "local-gemma-3n-e4b-low"})
	session.clock.now = session.clock.now.Add(session.args.Settings.PushCoalesce)
	session.failToTheLongestWait()
	session.request()
	if err := session.writer.pump(t.Context(), false); err == nil {
		t.Fatal("a push committed while evs is away")
	}
	if wakeAt, ok := session.writer.nextWake(); !ok || session.args.Settings.AnswerRetryInterval < wakeAt.Sub(session.clock.now) {
		t.Fatalf("the request waits %s", wakeAt.Sub(session.clock.now))
	}
	if unsent := session.writer.unsentAnswers(); len(unsent) != 0 {
		t.Fatalf("a request reads as %d unsent answers", len(unsent))
	}
	streams.down = false
	session.clock.now, _ = session.writer.nextWake()
	if err := session.writer.pump(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	entryCount := 0
	for _, push := range streams.taken() {
		entryCount += len(push.Entries)
	}
	if entryCount != 2 {
		t.Fatalf("evs holds %d of the entry that waited and the request", entryCount)
	}
}

// A person answers while the phone is out of reach. However long that lasts, the log is tried again at least each
// AnswerRetryInterval, so the answer lands soon after the way is back; once it landed, the log's waits are as before.
func TestRecordAnswerIsTriedAgainSoonWhileEvsIsAway(t *testing.T) {
	session, streams := newTestAnswerWriter(t)
	streams.down = true
	session.answer()
	for index := range 16 {
		before := streams.attemptCount
		if err := session.writer.pump(t.Context(), false); err == nil {
			t.Fatal("a push committed while evs is away")
		}
		if streams.attemptCount != before+1 {
			t.Fatalf("pass %d made %d attempts", index, streams.attemptCount-before)
		}
		wakeAt, ok := session.writer.nextWake()
		if !ok {
			t.Fatal("an answer waits and nothing wakes the loop")
		}
		if wait := wakeAt.Sub(session.clock.now); wait <= 0 || session.args.Settings.AnswerRetryInterval < wait {
			t.Fatalf("after attempt %d the answer waits %s", index+1, wait)
		}
		session.clock.now = wakeAt
	}
	streams.down = false
	if err := session.writer.pump(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if pushes := streams.taken(); len(pushes) != 1 || len(pushes[0].Entries) != 1 {
		t.Fatalf("evs took %d pushes for one answer", len(pushes))
	}
	streams.down = true
	session.append(RecordKindModelCall, &protocol.ModelCallBody{Model: "local-gemma-3n-e4b-low"})
	session.clock.now = session.clock.now.Add(session.args.Settings.PushCoalesce)
	session.failToTheLongestWait()
}

// The stream could not be read again and again under a new binding, and then could: what is queued next goes after its
// coalesce wait, not after the wait those reads had grown to.
func TestRecordAReadStreamForgetsTheFailedAttempts(t *testing.T) {
	session, streams := newTestAnswerWriter(t)
	streams.down = true
	session.writer.bind(streams, nil)
	for range 12 {
		if err := session.writer.pump(t.Context(), false); err == nil {
			t.Fatal("a stream was read while evs is away")
		}
	}
	streams.down = false
	session.pump()
	session.append(RecordKindModelCall, &protocol.ModelCallBody{Model: "local-gemma-3n-e4b-low"})
	wakeAt, ok := session.writer.nextWake()
	if wait := wakeAt.Sub(session.clock.now); !ok || wait < 0 || session.args.Settings.PushCoalesce < wait {
		t.Fatalf("the entry waits %s", wait)
	}
}

// evs as a writer pushes to it while its log's key waits for a rotation, until this device takes the new key.
type testRotationStreams struct {
	*testSessionPushStreams

	taken chan struct{}
}

// Waits for the rotation until the new key is taken.
func (self *testRotationStreams) Append(ctx context.Context, repoId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	select {
	case <-self.taken:
		return self.testSessionPushStreams.Append(ctx, repoId, push)
	default:
		return nil, fmt.Errorf("%w: the drop key does not cover a removal", ErrGkmWait)
	}
}

// The taking of the new key.
func (self *testRotationStreams) keyTaken(repoId Id) <-chan struct{} {
	return self.taken
}

// A log's key waits for a rotation after a removal until its attempts are five minutes apart. Its key is turned and this
// device takes the new one: what waited goes with no wait left, the clock standing still.
func TestRecordAPushGoesOnceItsKeyIsTurned(t *testing.T) {
	session := newTestSessionWriter(t)
	streams := &testRotationStreams{testSessionPushStreams: session.streams, taken: make(chan struct{})}
	session.writer.bind(streams, nil)
	session.pump()
	session.append(RecordKindModelCall, &protocol.ModelCallBody{Model: "local-gemma-3n-e4b-low"})
	session.clock.now = session.clock.now.Add(session.args.Settings.PushCoalesce)
	session.failToTheLongestWait()

	went := make(chan struct{}, 1)
	streams.appended = func() { went <- struct{}{} }
	session.writer.clock = &testHoldClock{now: session.clock.now}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		session.writer.run(ctx, nil)
	}()
	defer func() {
		cancel()
		<-done
	}()
	close(streams.taken)
	select {
	case <-went:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the entry waits on after its key was turned")
	}
}
