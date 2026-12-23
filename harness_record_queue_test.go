//go:build !ios_extension && !sidecar_http && !js

// Each run's own queue to the record (DESIGN-COMPUTE §53.3, D-MANY-6; MANY-3): a slow disk write is waited for by its
// own run alone, and nothing recorded is lost, reordered or passed.

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer whose appends of one run and kind wait at the disk until released, over the test record.
type harnessTestHeldWriter struct {
	*harnessTestRecordLog
	runId Id
	kind  RecordKind
	// each held append, as it begins
	entered chan *RecordDraft
	// one append goes on for each value, all once closed
	release chan struct{}
}

func (self *harnessTestHeldWriter) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	if draft.Kind == self.kind && draft.RunId != nil && *draft.RunId == self.runId {
		self.entered <- draft
		<-self.release
	}
	return self.harnessTestRecordLog.Append(draft)
}

// Holds the recorder's entries of kind in agent's run.
func (self *harnessRecordTestWorld) holdWrites(agent HarnessAgent, kind RecordKind) *harnessTestHeldWriter {
	held := &harnessTestHeldWriter{harnessTestRecordLog: self.record, runId: agent.Run().Id(), kind: kind,
		entered: make(chan *RecordDraft, 1024), release: make(chan struct{})}
	self.recorder.args.Writer = func() (RecordWriter, error) { return held, nil }
	return held
}

// The kinds of the run's entries the recorder wrote, in order.
func (self *harnessRecordTestWorld) recordedKinds(runId Id) []RecordKind {
	self.record.stateLock.Lock()
	defer self.record.stateLock.Unlock()
	kinds := []RecordKind{}
	for _, draft := range self.record.drafts {
		if draft.RunId != nil && *draft.RunId == runId && draft.Kind != RecordKindSessionEntry {
			kinds = append(kinds, draft.Kind)
		}
	}
	return kinds
}

// MANY-3: one run's recorder is held at its write, at each kind of entry it writes. Every other run streams its text
// and settles meanwhile, and the held run goes on with every entry in its order.
func TestHarnessSlowRecordHoldsOnlyItsRun(t *testing.T) {
	for _, kind := range []RecordKind{RecordKindContext, RecordKindToolCall, RecordKindModelCall, RecordKindCoverage, RecordKindCost} {
		tools := map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
			func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
				return &HarnessToolResult{Text: "42", Trust: HarnessToolTrusted}, nil
			})}
		world := newHarnessRecordTestWorld(t, nil, tools)
		slow, quick := world.agent(t, &HarnessAgentSpec{Name: "slow"}), world.agent(t, &HarnessAgentSpec{Name: "quick"})
		slowEvents, quickEvents := harnessCollect(t, slow), harnessCollect(t, quick)
		held := world.holdWrites(slow, kind)
		world.router.inferring = func(request *InferRequest) {
			// whatever the slow run's call follows is recorded before it is sent
			if request.RunId != nil && *request.RunId == slow.Run().Id() {
				kinds := world.recordedKinds(slow.Run().Id())
				if !slices.Contains(kinds, RecordKindContext) || request.Messages[len(request.Messages)-1].Role == InferRoleTool && !slices.Contains(kinds, RecordKindToolCall) {
					t.Errorf("%s: a call was sent after only %v were recorded", kind, kinds)
				}
			}
		}
		world.router.script(harnessToolsCall([3]string{"call_1", "lookup", `{}`}), harnessTextCall("a slow answer"))
		if kind == RecordKindContext {
			// the slow run makes no call before the quick run's
			world.router.calls = append([]*harnessScriptedCall{harnessTextCall("a quick answer")}, world.router.calls...)
		}
		harnessPromptIdle(t, slow, "a slow question")
		<-held.entered
		if kind != RecordKindContext {
			world.router.stateLock.Lock()
			world.router.calls = append([]*harnessScriptedCall{harnessTextCall("a quick answer")}, world.router.calls...)
			world.router.stateLock.Unlock()
		}
		harnessPromptThrough(t, quick, "a quick question")
		text := 0
		for _, event := range quickEvents.until(t, HarnessEventAgentSettled) {
			if event.Type == HarnessEventMessageUpdate {
				text += 1
			}
		}
		if text == 0 {
			t.Fatalf("%s: the quick run streamed no text while the slow run's write was held", kind)
		}
		if slices.Contains(world.recordedKinds(slow.Run().Id()), RecordKindCost) {
			t.Fatalf("%s: the slow run was not held", kind)
		}
		close(held.release)
		slowEvents.until(t, HarnessEventAgentSettled)
		if err := slow.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if kinds := world.recordedKinds(slow.Run().Id()); !slices.Equal(kinds, []RecordKind{RecordKindContext, RecordKindModelCall,
			RecordKindToolCall, RecordKindModelCall, RecordKindCoverage, RecordKindCost}) {
			t.Fatalf("%s: the held run's entries are %v", kind, kinds)
		}
	}
}

// Closing an agent whose entries still wait for the disk records them all before its run is freed.
func TestHarnessCloseRecordsItsQueue(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	agent := world.agent(t, nil)
	runId := agent.Run().Id()
	held := world.holdWrites(agent, RecordKindToolCall)
	const callCount = 20
	for i := range callCount {
		id := string(rune('a' + i))
		result := NewHarnessPiToolResultMessage(id, "lookup", []*HarnessPiBlock{NewHarnessPiTextBlock("result " + id)}, nil, false, 1)
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", world.clock.Now(), result)
		world.recorder.journaled(&HarnessJournalNode{RunId: runId, AgentId: agent.Id(), Entry: entry}, &SessionJournaled{NodeId: NewId()}, nil)
	}
	<-held.entered
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		agent.Close()
	}()
	// one at a time: the close goes on only after the last
	for i := range callCount - 1 {
		held.release <- struct{}{}
		<-held.entered
		select {
		case <-closed:
			t.Fatalf("the agent closed with %d entries written", i+1)
		default:
		}
	}
	held.release <- struct{}{}
	<-closed
	calls, _ := world.record.ofKind(RecordKindToolCall)
	if len(calls) != callCount {
		t.Fatalf("%d of %d entries are recorded", len(calls), callCount)
	}
	for i, call := range calls {
		if id := harnessRecordBody(t, call, &protocol.ToolCallBody{}).GetToolUseId(); id != string(rune('a'+i)) {
			t.Fatalf("entry %d is of call %q", i, id)
		}
	}
	world.checkNoneHeld(t, "after the close")
}

// A failed write is the run's gap, and the entries after it are recorded.
func TestHarnessFailedRecordIsAGap(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	agent := world.agent(t, nil)
	failing := &harnessTestFailingWriter{harnessTestRecordLog: world.record, kind: RecordKindContext}
	world.recorder.args.Writer = func() (RecordWriter, error) { return failing, nil }
	world.router.script(harnessTextCall("an answer"))
	harnessPromptThrough(t, agent, "a question")
	if kinds := world.recordedKinds(agent.Run().Id()); !slices.Equal(kinds, []RecordKind{RecordKindModelCall, RecordKindCoverage, RecordKindCost}) {
		t.Fatalf("after a failed write the run's entries are %v", kinds)
	}
	coverages, _ := world.record.ofKind(RecordKindCoverage)
	gaps := harnessRecordBody(t, coverages[0], &protocol.Coverage{}).GetGaps()
	if !slices.ContainsFunc(gaps, func(gap string) bool {
		code, _, ok := RecordCoverageGapParse(gap)
		return ok && code == RecordCoverageGapMissedEvent
	}) {
		t.Fatalf("the failed write left no gap: %v", gaps)
	}
}

// A writer that refuses every append of one kind.
type harnessTestFailingWriter struct {
	*harnessTestRecordLog
	kind RecordKind
}

func (self *harnessTestFailingWriter) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	if draft.Kind == self.kind {
		return nil, errors.New("the disk is full")
	}
	return self.harnessTestRecordLog.Append(draft)
}

// A full queue holds whoever adds to it, and no entry is dropped or passes another.
func TestHarnessFullRecordQueueWaits(t *testing.T) {
	queue := newHarnessRecordQueue(2)
	entered, release := make(chan struct{}), make(chan struct{})
	written := []int{}
	queue.add(func() {
		close(entered)
		<-release
		written = append(written, 0)
	})
	<-entered
	queue.add(func() { written = append(written, 1) })
	added := make(chan struct{})
	go func() {
		defer close(added)
		for i := 2; i < 100; i++ {
			queue.add(func() { written = append(written, i) })
		}
	}()
	// the adder waits for room once it watches the queue
	for watched := false; !watched; runtime.Gosched() {
		queue.stateLock.Lock()
		watched = queue.changed != nil
		if len(queue.writes) != 2 {
			t.Errorf("a queue of 2 holds %d", len(queue.writes))
		}
		queue.stateLock.Unlock()
	}
	select {
	case <-added:
		t.Fatal("a full queue took every entry")
	default:
	}
	close(release)
	<-added
	if err := queue.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(written) != 100 || !slices.IsSorted(written) || !queue.idle() {
		t.Fatalf("the writes: %v", written)
	}
}

// A wait covers the entries added before it, not those added since, and ends with its context while the entries go on.
func TestHarnessRecordQueueWait(t *testing.T) {
	queue := newHarnessRecordQueue(8)
	releases := []chan struct{}{make(chan struct{}), make(chan struct{})}
	written := make(chan int, 2)
	queue.add(func() { <-releases[0]; written <- 0 })
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := queue.wait(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled wait answered %v", err)
	}
	func() {
		// the canceled wait's watch is no one's now
		queue.stateLock.Lock()
		defer queue.stateLock.Unlock()
		queue.changed = nil
	}()
	waited := make(chan error, 1)
	go func() { waited <- queue.wait(t.Context()) }()
	for watched := false; !watched; runtime.Gosched() {
		queue.stateLock.Lock()
		watched = queue.changed != nil
		queue.stateLock.Unlock()
	}
	queue.add(func() { <-releases[1]; written <- 1 })
	close(releases[0])
	if err := <-waited; err != nil {
		t.Fatal(err)
	}
	if queue.idle() || <-written != 0 || len(written) != 0 {
		t.Fatal("a wait covered an entry added after it")
	}
	close(releases[1])
	if err := queue.wait(t.Context()); err != nil || <-written != 1 || !queue.idle() {
		t.Fatalf("the later entry: %v", err)
	}
}

// A run whose entry is on its way to the queue is not freed before the entry is recorded, so no second queue of the run
// begins beside it.
func TestHarnessRecordQueueExpectedEntryHoldsItsRun(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	runId, agentId := NewId(), NewId()
	run := func() *harnessRecordRun {
		world.recorder.stateLock.Lock()
		defer world.recorder.stateLock.Unlock()
		return world.recorder.runWithLock(runId, agentId)
	}()
	run.queue.expect()
	if run.queue.idle() {
		t.Fatal("a queue with an entry on its way is idle")
	}
	forgotten := make(chan bool, 1)
	written := false
	go func() {
		world.recorder.forget(runId)
		forgotten <- written
	}()
	for watched := false; !watched; runtime.Gosched() {
		run.queue.stateLock.Lock()
		watched = run.queue.changed != nil
		run.queue.stateLock.Unlock()
	}
	if world.recorder.heldRun(runId) != run {
		t.Fatal("the run was freed before its entry was added")
	}
	run.queue.addExpected(func() { written = true })
	if !<-forgotten || world.recorder.heldRun(runId) != nil {
		t.Fatal("the run was freed before its entry was written, or kept after")
	}
}
