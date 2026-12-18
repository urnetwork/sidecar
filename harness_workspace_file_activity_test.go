//go:build !ios_extension && !sidecar_http && !js && !windows

// Regression for the shared-reader intersection of AU55 and FILE-3.
package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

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
		early.result = result
		err := early.keepAside(t.Context(), agent)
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
