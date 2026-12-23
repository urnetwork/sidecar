//go:build !ios_extension && !sidecar_http && !js

// A closed run's memory (DESIGN-COMPUTE §53.3, D-MANY-6; MANY-12): freed at its close, never before what still reads it.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The runs the journal, the recorder and the session journal hold in memory.
func (self *harnessRecordTestWorld) heldRuns() (journal int, recorder int, sessions int) {
	func() {
		self.journal.stateLock.Lock()
		defer self.journal.stateLock.Unlock()
		journal = len(self.journal.runs)
	}()
	func() {
		self.recorder.stateLock.Lock()
		defer self.recorder.stateLock.Unlock()
		recorder = len(self.recorder.runs)
	}()
	func() {
		self.sessions.stateLock.Lock()
		defer self.sessions.stateLock.Unlock()
		sessions = len(self.sessions.runs)
	}()
	return journal, recorder, sessions
}

// Fails where anything of a run is held.
func (self *harnessRecordTestWorld) checkNoneHeld(t *testing.T, when string) {
	t.Helper()
	if journal, recorder, sessions := self.heldRuns(); journal != 0 || recorder != 0 || sessions != 0 {
		t.Fatalf("%s, the journal holds %d runs, the recorder %d and the session journal %d", when, journal, recorder, sessions)
	}
}

// Prompts agent and waits until it is idle.
func harnessPromptThrough(t *testing.T, agent HarnessAgent, text string) {
	t.Helper()
	harnessPromptIdle(t, agent, text)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// The texts of a request's messages, joined.
func harnessRequestText(request *InferRequest) string {
	texts := []string{}
	for _, message := range request.Messages {
		texts = append(texts, message.Text())
	}
	return strings.Join(texts, "\n")
}

// MANY-12: after 200 runs open and close, the journal and the recorder hold none of them, and the record holds each
// run's entries as it would have.
func TestHarnessClosedRunsAreFreed(t *testing.T) {
	const runCount = 200
	world := newHarnessRecordTestWorld(t, nil, nil)
	for range runCount {
		world.router.script(harnessTextCall("an answer"))
		agent := world.agent(t, nil)
		harnessPromptThrough(t, agent, "a question")
		<-world.router.called
		if journal, recorder, _ := world.heldRuns(); journal != 1 || recorder != 1 {
			t.Fatalf("an open run is held %d times by the journal and %d by the recorder", journal, recorder)
		}
		agent.Close()
	}
	world.checkNoneHeld(t, "after 200 runs closed")
	for _, kind := range []RecordKind{RecordKindContext, RecordKindModelCall, RecordKindCoverage, RecordKindCost} {
		if drafts, _ := world.record.ofKind(kind); len(drafts) != runCount {
			t.Errorf("%d entries of kind %s for %d runs", len(drafts), kind, runCount)
		}
	}
}

// A run that continues another, and a second that continues it in turn, render their whole path after the runs they
// continue closed and were freed.
func TestHarnessContinuationOutlivesTheRunsItContinues(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	continueFrom := func(parent HarnessAgent) HarnessAgent {
		t.Helper()
		agent, err := world.harness.Continue(t.Context(), &HarnessAgentSpec{Model: harnessTestModel},
			&HarnessContinuation{ParentRunId: parent.Run().Id(), ParentNodeId: parent.(*harnessAgent).leafNodeId, PreviousModel: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		return agent
	}
	world.router.script(harnessTextCall("first answer"), harnessTextCall("second answer"), harnessTextCall("third answer"))
	first := world.agent(t, nil)
	harnessPromptThrough(t, first, "first question")
	<-world.router.called
	second := continueFrom(first)
	harnessPromptThrough(t, second, "second question")
	<-world.router.called
	third := continueFrom(second)
	first.Close()
	second.Close()
	if journal, recorder, sessions := world.heldRuns(); journal != 1 || recorder > 1 || sessions != 1 {
		t.Fatalf("beside one open run, %d runs are held, %d by the recorder and %d by the session journal", journal, recorder, sessions)
	}
	harnessPromptThrough(t, third, "third question")
	text := harnessRequestText(<-world.router.called)
	at := -1
	for _, want := range []string{"first question", "first answer", "second question", "second answer", "third question"} {
		next := strings.Index(text, want)
		if next <= at {
			t.Fatalf("the third run's call does not carry %q in its place: %q", want, text)
		}
		at = next
	}
	third.Close()
	world.checkNoneHeld(t, "after the last of them closed")
}

// A start refused after its first nodes were journaled leaves nothing held.
func TestHarnessRefusedStartIsFreed(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	refused := errors.New("the state did not write")
	stores := 0
	open := world.journal.store
	world.journal.store = func() (harnessSessionStore, error) {
		store, err := open()
		if err != nil {
			return nil, err
		}
		return &harnessTestRefusingStore{harnessSessionStore: store, refuse: func() error {
			if stores += 1; stores == 2 {
				return refused
			}
			return nil
		}}, nil
	}
	if agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Model: harnessTestModel}); agent != nil || !errors.Is(err, refused) {
		t.Fatalf("the start answered %v, %v", agent, err)
	}
	if stores != 2 {
		t.Fatalf("the start journaled %d nodes", stores)
	}
	if journal, recorder, _ := world.heldRuns(); journal != 0 || recorder != 0 {
		t.Fatalf("a refused start is held %d times by the journal and %d by the recorder", journal, recorder)
	}
}

// A session store that may refuse a node.
type harnessTestRefusingStore struct {
	harnessSessionStore
	refuse func() error
}

func (self *harnessTestRefusingStore) Journal(ctx context.Context, run *SessionRun, nodes ...*SessionNode) ([]*SessionJournaled, error) {
	if err := self.refuse(); err != nil {
		return nil, err
	}
	return self.harnessSessionStore.Journal(ctx, run, nodes...)
}

// A node journaled after its run closed is recorded, and is not held.
func TestHarnessLateNodeIsRecordedAndFreed(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	leaf := agent.leafNodeId
	agent.Close()
	entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), leaf, world.clock.Now(), NewHarnessPiUserMessage("a late note", nil, 1))
	if err := agent.appendNode(t.Context(), &HarnessJournalNode{RunId: agent.run.Id(), AgentId: agent.id, Entry: entry}); err != nil {
		t.Fatal(err)
	}
	world.checkNoneHeld(t, "after a late node")
	drafts, _ := world.record.ofKind(RecordKindSessionEntry)
	last := harnessRecordBody(t, drafts[len(drafts)-1], &protocol.SessionEntryBody{})
	if !strings.Contains(string(last.GetItem()), "a late note") {
		t.Fatalf("the last session entry holds %s", last.GetItem())
	}
	// the freed state was read again, so the node's parent was still known
	if _, _, ok := world.sessions.Node(agent.run.Id(), entry.Id()); !ok {
		t.Fatal("the late node is not in the session journal's state")
	}
}

// Two appends to one released run, one begun before its release, extend one state.
func TestSessionJournalReleaseKeepsOneState(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	runId := agent.run.Id()
	before, err := world.sessions.runState(runId)
	if err != nil {
		t.Fatal(err)
	}
	world.sessions.release(runId)
	appendTo := func(state *sessionJournalRun) *sessionJournalRun {
		world.sessions.journalLock.Lock()
		defer world.sessions.journalLock.Unlock()
		return world.sessions.stateToJournal(runId, state)
	}
	if held := appendTo(before); held != before {
		t.Fatal("an append begun before the release did not keep its state")
	}
	reloaded, err := world.sessions.runState(runId)
	if err != nil || reloaded != before {
		t.Fatalf("a later append took another state: %v", err)
	}
	world.sessions.release(runId)
	if reloaded, err = world.sessions.runState(runId); err != nil || reloaded == before || len(reloaded.keyNodes) != len(before.keyNodes) {
		t.Fatalf("the state read again differs: %v", err)
	}
	if held := appendTo(before); held != reloaded {
		t.Fatal("an append begun before the release did not take the state read since")
	}
}

// A continuation's adopted path is freed once the run that started from it closed, and at once where it did not start.
func TestHarnessAdoptedPathIsFreed(t *testing.T) {
	journal := newHarnessSessionJournal(func() (harnessSessionStore, error) { return nil, errors.New("no store") })
	first, second := NewId(), NewId()
	path := testAdoptedPath(t, first, second)
	if err := journal.adopt(path); err != nil {
		t.Fatal(err)
	}
	if err := journal.adopt(path); err != nil {
		t.Fatal(err)
	}
	keys, err := journal.pathKeys(second, path[len(path)-1].key)
	if err != nil || !slices.Equal(keys, []string{path[0].key, path[1].key, path[2].key}) {
		t.Fatalf("the adopted path reads %v, %v", keys, err)
	}
	journal.releaseAdopted(path)
	if len(journal.runs) != 2 {
		t.Fatalf("%d runs held while a second continuation starts", len(journal.runs))
	}
	journal.releaseAdopted(path)
	if len(journal.runs) != 0 {
		t.Fatalf("%d runs held after both continuations started", len(journal.runs))
	}
	// a path that is refused is let go
	bad := testAdoptedPath(t, first, second)
	bad[2].read = &SessionReadNode{}
	if err := journal.adopt(bad); !errors.Is(err, ErrSessionContinueRefused) {
		t.Fatalf("the adoption answered %v", err)
	}
	if len(journal.runs) != 0 {
		t.Fatalf("%d runs held after a refused adoption", len(journal.runs))
	}
}

// The keys of the path from key to its root, root first.
func (self *harnessSessionJournal) pathKeys(runId Id, key string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	path, err := self.pathWithLock(runId, key)
	keys := []string{}
	for _, node := range path {
		keys = append(keys, node.node.Entry.Id())
	}
	return keys, err
}

// A read path of one node in first and two in second, which continues it.
func testAdoptedPath(t *testing.T, first Id, second Id) []*sessionContinueNode {
	t.Helper()
	path := []*sessionContinueNode{}
	parent := ""
	for _, runId := range []Id{first, second, second} {
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parent, testHarnessTime, NewHarnessPiUserMessage("text", nil, 1))
		item, err := entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		nodeId := NewId()
		read := &SessionReadNode{Body: &protocol.SessionEntryBody{NodeId: nodeId.Bytes(), Item: item,
			ItemSha256: make([]byte, 32), ChainSha256: make([]byte, 32)}}
		path = append(path, &sessionContinueNode{runId: runId, read: read, itemNode: read, entry: entry, key: entry.Id()})
		parent = entry.Id()
	}
	return path
}

// A reopened run's cost, coverage and prompts go on from what its record holds, whether the daemon restarted or the run
// closed and was reopened here.
func TestHarnessResumedRunKeepsItsRecorderState(t *testing.T) {
	world := newHarnessRecordTestWorld(t, nil, nil)
	world.router.script(harnessTextCall("one"), harnessTextCall("two"))
	agent := world.agent(t, nil).(*harnessAgent)
	harnessPromptThrough(t, agent, "first")
	<-world.router.called
	runId := agent.run.Id()
	before := world.recorder.runs[runId]
	calls, refs := world.record.ofKind(RecordKindModelCall)
	recorded := &harnessRecordedRun{firstSeq: before.firstSeq, lastSeq: refs[0].Seq}
	recorded.calls = append(recorded.calls, harnessRecordBody(t, calls[0], &protocol.ModelCallBody{}))
	nodes, err := world.journal.branchPath(runId, agent.leafNodeId)
	if err != nil {
		t.Fatal(err)
	}
	world.recorder.forget(runId)
	world.journal.resumed(runId, agent.id, agent.currentModel(), nodes, recorded)
	harnessPromptThrough(t, agent, "second")
	if contexts, _ := world.record.ofKind(RecordKindContext); len(contexts) != 1 {
		t.Fatalf("the resumed run wrote %d contexts", len(contexts))
	}
	costs, _ := world.record.ofKind(RecordKindCost)
	cost := harnessRecordBody(t, costs[len(costs)-1], &protocol.RunCostBody{})
	if len(cost.GetUsage()) != 1 || cost.GetUsage()[0].GetCalls() != 2 || cost.GetUsage()[0].GetInputTokens() != 20 {
		t.Fatalf("the resumed run's cost: %v", cost)
	}
	coverages, _ := world.record.ofKind(RecordKindCoverage)
	coverage := harnessRecordBody(t, coverages[len(coverages)-1], &protocol.Coverage{})
	if coverage.GetFirstSeq() != recorded.firstSeq || coverage.GetLastSeq() <= recorded.lastSeq {
		t.Fatalf("the resumed run's coverage: %v", coverage)
	}
	if prompts := world.recorder.runs[runId].prompts; !slices.Equal(prompts, []string{"first", "second"}) {
		t.Fatalf("the resumed run's prompts: %v", prompts)
	}
}
