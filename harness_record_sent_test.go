//go:build !ios_extension && !sidecar_http

// A run has nothing left to send only once the vault holds all of it (harness_record_sent.go): each way an entry can
// still be on this device alone, and what of others' does not count. External, on session_journal_test.go's world.

package sidecar_test

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Streams that run before ahead of each append.
type testSentStreams struct {
	sidecar.RecordStreams
	before func()
}

func (self *testSentStreams) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	self.before()
	return self.RecordStreams.Append(ctx, repoId, push)
}

// A Harness's record over the world's.
func (self *testSessionJournalWorld) harness() *sidecar.HarnessRecordForTest {
	return sidecar.NewHarnessRecordForTest(self.t, self.record, self.journal)
}

// The tool_call entries the vault holds, by their tool_use_ids, in order.
func (self *testSessionJournalWorld) storedCalls() []string {
	self.t.Helper()
	calls := []string{}
	_, _, entries := self.stored()
	for _, entry := range entries {
		if entry.Kind() == sidecar.RecordKindToolCall {
			calls = append(calls, testSentToolUseId(self.t, entry))
		}
	}
	return calls
}

func testSentToolUseId(t *testing.T, entry *sidecar.RecordReadEntry) string {
	t.Helper()
	body := &protocol.ToolCallBody{}
	if err := proto.Unmarshal(entry.BodyBytes(), body); err != nil {
		t.Fatal(err)
	}
	return body.GetToolUseId()
}

// A turn's entries ride until something sends them: the question sends them all, once, and asks nothing where they went.
func TestHarnessRunSentSendsWhatWaits(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	harness, run := world.harness(), testSessionRun()
	if err := harness.Sent(t.Context(), run); err != nil {
		t.Fatalf("a run with no entry: %v", err)
	}
	if err := harness.ToolResult(run, "a", "", "a synthetic result"); err != nil {
		t.Fatal(err)
	}
	if err := harness.Sent(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	pushed := world.device.tap.pushCount()
	if pushed == 0 {
		t.Fatal("answered with nothing sent")
	}
	if err := harness.Sent(t.Context(), run); err != nil || world.device.tap.pushCount() != pushed {
		t.Errorf("asked again: %d more pushes, %v", world.device.tap.pushCount()-pushed, err)
	}
	if calls := world.storedCalls(); !slices.Equal(calls, []string{"call-a"}) {
		t.Errorf("the vault holds %q", calls)
	}
}

// With no answer from evs, or one that was lost, a run is not known to be in the vault, until a later try.
func TestHarnessRunSentNeedsTheVaultsAnswer(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	harness, run := world.harness(), testSessionRun()
	world.device.tap.setDown(true)
	if err := harness.ToolResult(run, "a", "", "a synthetic result"); err != nil {
		t.Fatal(err)
	}
	if err := harness.Sent(t.Context(), run); !errors.Is(err, sidecar.ErrRecordNotLanded) || !errors.Is(err, errTestRecordEvsDown) {
		t.Fatalf("offline: %v", err)
	}
	world.device.tap.setDown(false)
	func() {
		world.device.tap.stateLock.Lock()
		defer world.device.tap.stateLock.Unlock()
		world.device.tap.loseNextOutcome = true
	}()
	if err := harness.Sent(t.Context(), run); !errors.Is(err, sidecar.ErrRecordNotLanded) {
		t.Fatalf("a push whose answer was lost: %v", err)
	}
	if err := harness.Sent(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	if calls := world.storedCalls(); !slices.Equal(calls, []string{"call-a"}) {
		t.Errorf("the vault holds %q", calls)
	}
}

// An entry still in the run's queue is waited for, as long as the caller waits.
func TestHarnessRunSentWaitsForTheRunsQueue(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	harness, run := world.harness(), testSessionRun()
	release := make(chan struct{})
	harness.Queue(run, &sidecar.RecordDraft{Kind: sidecar.RecordKindToolCall,
		Body: &protocol.ToolCallBody{ToolName: "read", ToolUseId: "queued"}}, release)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := harness.Sent(ended, run); !errors.Is(err, sidecar.ErrRecordNotLanded) || !errors.Is(err, context.Canceled) {
		t.Errorf("with an entry not written: %v", err)
	}
	close(release)
	if err := harness.Sent(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	if calls := world.storedCalls(); !slices.Equal(calls, []string{"queued"}) {
		t.Errorf("the vault holds %q", calls)
	}
}

// What a locked network spooled has no number in the vault's log yet: not sent until it is unlocked.
func TestHarnessRunSentRefusesASpooledEntry(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	harness, run := world.harness(), testSessionRun()
	world.device.setLocked(true)
	released := make(chan struct{})
	close(released)
	harness.Queue(run, &sidecar.RecordDraft{Kind: sidecar.RecordKindToolCall,
		Body: &protocol.ToolCallBody{ToolName: "read", ToolUseId: "spooled"}}, released)
	if err := harness.Sent(t.Context(), run); !errors.Is(err, sidecar.ErrRecordNotLanded) {
		t.Errorf("with an entry in the spool: %v", err)
	}
	world.device.setLocked(false)
	if err := harness.Sent(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	if calls := world.storedCalls(); !slices.Equal(calls, []string{"spooled"}) {
		t.Errorf("the vault holds %q", calls)
	}
}

// Another run's entry recorded while the question is asked is not this run's: the answer neither sends it nor waits for it,
// and it goes once it is asked for itself.
func TestHarnessRunSentLeavesOutWhatComesAfter(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	harness, run, other := world.harness(), testSessionRun(), testSessionRun()
	pushes := 0
	streams := &testSentStreams{RecordStreams: world.device.tap}
	streams.before = func() {
		pushes += 1
		if pushes != 1 {
			return
		}
		if err := harness.ToolResult(other, "b", "", "a later synthetic result"); err != nil {
			t.Error(err)
		}
	}
	world.record.Bind(streams, func() sidecar.RecordAuthView { return world.world.auth.Tip() })
	if err := harness.ToolResult(run, "a", "", "a synthetic result"); err != nil {
		t.Fatal(err)
	}
	if err := harness.Sent(t.Context(), run); err != nil || pushes != 1 {
		t.Errorf("after %d pushes, want the run's own: %v", pushes, err)
	}
	world.device.tap.setDown(true)
	if err := harness.Sent(t.Context(), other); !errors.Is(err, sidecar.ErrRecordNotLanded) {
		t.Errorf("the other run, which can't be sent: %v", err)
	}
	world.device.tap.setDown(false)
	if err := harness.Sent(t.Context(), other); err != nil || !slices.Equal(world.storedCalls(), []string{"call-a", "call-b"}) {
		t.Errorf("the other run, sent later: %v, the vault holds %q", err, world.storedCalls())
	}
}

// A push of the writer's own loop that hangs holds the question no longer than its caller waits.
func TestHarnessRunSentEndsWithItsCaller(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	harness, run := world.harness(), testSessionRun()
	entered, release := make(chan struct{}), make(chan struct{})
	pushes := 0
	streams := &testSentStreams{RecordStreams: world.device.tap}
	streams.before = func() {
		if pushes += 1; pushes == 1 {
			close(entered)
			<-release
		}
	}
	world.record.Bind(streams, func() sidecar.RecordAuthView { return world.world.auth.Tip() })
	if err := harness.ToolResult(run, "a", "", "a synthetic result"); err != nil {
		t.Fatal(err)
	}
	flushed := make(chan error, 1)
	go func() { flushed <- world.record.Flush(context.Background()) }()
	<-entered
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := harness.Sent(ended, run); !errors.Is(err, sidecar.ErrRecordNotLanded) || !errors.Is(err, context.Canceled) {
		t.Errorf("behind a push that hangs: %v", err)
	}
	close(release)
	if err := <-flushed; err != nil {
		t.Fatal(err)
	}
	if err := harness.Sent(t.Context(), run); err != nil {
		t.Error(err)
	}
}

// Streams that take nothing while err is set.
type testUnreachedStreams struct {
	sidecar.RecordStreams
	err error
}

func (self *testUnreachedStreams) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	if self.err != nil {
		return nil, self.err
	}
	return self.RecordStreams.Append(ctx, repoId, push)
}

// An app that was killed offline reads its run back from the vault: what it still had of the run is sent first, and with no answer the run
// is read later, never without its end. What waits of another run holds nothing up.
func TestHarnessRunSentBeforeItIsReadBack(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	harness, run, other := world.harness(), testSessionRun(), testSessionRun()
	noRoute := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}
	streams := &testUnreachedStreams{RecordStreams: world.device.tap, err: sidecar.StoreUnreachedForTest(noRoute)}
	world.record.Bind(streams, func() sidecar.RecordAuthView { return world.world.auth.Tip() })
	if err := harness.ToolResult(other, "b", "", "a synthetic result"); err != nil {
		t.Fatal(err)
	}
	if err := harness.SendBeforeRead(t.Context(), world.record, run); err != nil {
		t.Fatal("with another run's entry:", err)
	}
	if err := harness.ToolResult(run, "a", "", "a synthetic result"); err != nil {
		t.Fatal(err)
	}
	if err := harness.SendBeforeRead(t.Context(), world.record, run); !errors.Is(err, noRoute) {
		t.Fatal("without an answer:", err)
	}
	streams.err = nil
	if err := harness.SendBeforeRead(t.Context(), world.record, run); err != nil {
		t.Fatal(err)
	}
	if calls := world.storedCalls(); !slices.Equal(calls, []string{"call-b", "call-a"}) {
		t.Errorf("the vault holds %q", calls)
	}
}
