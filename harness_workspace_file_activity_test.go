//go:build !ios_extension && !sidecar_http && !js && !windows

// Regression for the shared-reader intersection of AU56 and FILE-3.
package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Reuse an actual workspace reference and run-backed newLoopCall for
// each reader, then interleave cancellation and consumption of identical ids.
func TestHarnessSharedReaderFileActivity(t *testing.T) {
	parent := newGitTestToolWorld(t, nil)
	child := newGitTestToolWorld(t, nil)
	ref := &harnessWorkspaceRef{workspace: parent.workspace, owners: 1}
	shared, err := ref.acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer shared.release()
	harness := &Harness{settings: DefaultHarnessSettings()}
	first := &harnessAgent{harness: harness, workspace: ref.workspace, workspaceRef: ref, run: parent.run, id: parent.run.AgentId()}
	second := &harnessAgent{harness: harness, workspace: shared.workspace, workspaceRef: shared, run: child.run, id: child.run.AgentId(), parent: first}
	if first.id == second.id || first.workspaceNames() != second.workspaceNames() {
		t.Fatal("test needs distinct readers and the same workspace")
	}
	call := func(agent *harnessAgent, path string, version uint64) *HarnessCall {
		c := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: "call_1", Name: "read"})
		c.noteFileActivity(agent.workspaceNames(), &protocol.FileLink{Where: 1, Who: 2, AgentId: agent.id.Bytes(), Path: path, Version: version})
		return c
	}
	a := call(first, "first", 7)
	b := call(second, "second", 11)
	parked := call(first, "withdrawn", 18)
	parked.files.Swap(nil).discard()
	left, right := a.files.Swap(nil), b.files.Swap(nil)
	if len(left.take(first.workspaceNames(), b.fileActivityKey())) != 0 {
		t.Fatal("other agent obtained first result")
	}
	check := func(c *HarnessCall, activity *fileCallActivity, path string, version uint64) {
		t.Helper()
		links := activity.take(c.agent.workspaceNames(), c.fileActivityKey())
		if len(links) != 1 || links[0].Path != path || links[0].Version != version || Id(links[0].AgentId) != c.AgentId() {
			t.Fatalf("crossed results for %s: %+v", path, links)
		}
		if len(activity.take(c.agent.workspaceNames(), c.fileActivityKey())) != 0 {
			t.Fatal("replayed result")
		}
	}
	check(b, right, "second", 11)
	check(a, left, "first", 7)
}

// A speculative sibling journals its own execution. A journal error
// drops the links without handing them to the next matching call.
func TestHarnessEarlySiblingFileActivity(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	journal := newHarnessTestJournal(t)
	agent := &harnessAgent{harness: &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), journal: journal}, workspace: world.workspace, run: world.run, id: world.run.AgentId()}
	early := &harnessEarlyRead{entryId: NewHarnessPiEntryId()}
	tool := &HarnessPiToolCall{Id: "call_1", Name: "read"}
	refused := errors.New("journal refused")
	for _, fail := range []bool{false, true} {
		call := agent.newLoopCall(agent.run, tool)
		call.noteFileActivity(agent.workspaceNames(), &protocol.FileLink{Where: 1, Who: 2, AgentId: agent.id.Bytes(), Path: "early", Version: 19})
		files := call.files.Swap(nil)
		if files == nil {
			t.Fatal("activity missing")
		}
		result := &harnessCallResult{toolCall: tool, files: files, keep: true, builtIn: true, text: "ok"}
		seen := false
		journal.gate = func(node *HarnessJournalNode) error {
			seen = true
			if node.names != agent.workspaceNames() || node.Tool == nil || node.Tool.files != files {
				t.Fatal("sibling lost its execution")
			}
			if fail {
				return refused
			}
			links := node.Tool.files.take(node.names, call.fileActivityKey())
			if len(links) != 1 || links[0].Version != 19 {
				t.Fatal("sibling lost its link")
			}
			return nil
		}
		err := early.journalAside(t.Context(), agent, result)
		if !seen || (fail && !errors.Is(err, refused)) || (!fail && err != nil) || result.files != nil || !files.consumed.Load() || len(files.links) != 0 {
			t.Fatalf("fail=%t, journal error %v", fail, err)
		}
	}
}

// A resumed approval delivers a new message. No late activity can be
// mistaken for a link belonging to its original provisional receipt.
func TestHarnessParallelParkedFileActivity(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	activity := make(chan *fileCallActivity, 1)
	fixture := &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil },
		execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			call, ok := HarnessCallFromContext(ctx)
			if !ok || call.workspace == nil {
				return nil, errors.New("missing workspace")
			}
			call.noteFileActivity(&call.workspace.names, &protocol.FileLink{Where: 1, Who: 2, AgentId: call.AgentId().Bytes(), Path: "held", Version: 27})
			activity <- call.files.Load()
			return &HarnessToolResult{Text: "done", Trust: HarnessToolTrusted}, nil
		}}
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: fixture}, false, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
	approval.gate.runs = world.runs
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("complete"))
	harnessPromptIdle(t, agent, "send a note")
	started := log.until(t, HarnessEventCallParked)
	view := started[len(started)-1].ParkedCall()
	if view == nil || view.ApprovalId != approval.gate.approvalId || len(activity) != 0 {
		t.Fatal("premature execution")
	}
	log.until(t, HarnessEventAgentSettled)
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	ended := log.until(t, HarnessEventCallResumed)
	if event := ended[len(ended)-1].ParkedCall(); event == nil || event.Outcome != HarnessParkedRan {
		t.Fatalf("unexpected result %+v", event)
	}
	log.until(t, HarnessEventAgentSettled)
	agent.Close()
	if len(activity) != 1 {
		t.Fatal("wrong execution count")
	}
	files := <-activity
	if files == nil || !files.consumed.Load() || len(files.links) != 0 {
		t.Fatal("resumed activity retained")
	}
}

// The detached job may finish on either side of the cut decision. A cut
// journals its main result exactly once instead of sending a new message.
func TestHarnessEarlyJobCutFileActivity(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	journal := newHarnessTestJournal(t)
	agent := &harnessAgent{harness: &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock(), journal: journal}, workspace: world.workspace, run: world.run, id: world.run.AgentId()}
	for _, finishedFirst := range []bool{true, false} {
		early := &harnessEarlyRead{entryId: NewHarnessPiEntryId()}
		tool := &HarnessPiToolCall{Id: "call_1", Name: "read"}
		call := agent.newLoopCall(agent.run, tool)
		call.noteFileActivity(agent.workspaceNames(), &protocol.FileLink{Where: 1, Who: 2, AgentId: agent.id.Bytes(), Path: "cut", Version: 31})
		files := call.files.Swap(nil)
		result := &harnessCallResult{toolCall: tool, files: files, keep: true, builtIn: true, text: "ok"}
		job := &harnessJob{agent: agent, call: tool, early: early, id: "background", done: make(chan struct{})}
		agent.jobs.idJobs = map[string]*harnessJob{job.id: job}
		count := 0
		journal.gate = func(node *HarnessJournalNode) error {
			count++
			if node.Tool == nil || node.Tool.files != files {
				t.Fatal("missing cut receipt")
			}
			links := node.Tool.files.take(node.names, call.fileActivityKey())
			if len(links) != 1 || links[0].Version != 31 {
				t.Fatal("cut result was discarded before journal")
			}
			return nil
		}
		if finishedFirst {
			job.finish(result)
			early.routeJob(nil, harnessEarlyCut)
		} else {
			early.routeJob(nil, harnessEarlyCut)
			job.finish(result)
		}
		early.routeJob(nil, harnessEarlyCut)
		if count != 1 || result.files != nil || !files.consumed.Load() || len(agent.jobs.idJobs) != 0 {
			t.Fatalf("finish first %t: %d journals", finishedFirst, count)
		}
	}
}
