//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Scripted turns exercise deferred answers, conflicting keys and read-only streaming.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A complete read may end in a held stream. A write and all following calls must wait.
func TestHarnessParallelStreamReadBeforeEnd(t *testing.T) {
	var stateLock sync.Mutex
	var ran []string
	tools := map[string]*HarnessToolSpec{}
	for _, name := range []string{"read", "write"} {
		tier := HarnessToolTierRead
		if name == "write" {
			tier = HarnessToolTierWrite
		}
		tools[name] = harnessLoopTool(name, "", tier, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			stateLock.Lock()
			defer stateLock.Unlock()
			ran = append(ran, call.ToolCallId())
			return &HarnessToolResult{Text: "result " + call.ToolCallId(), Trust: HarnessToolTrusted}, nil
		})
	}
	world := newHarnessTestWorld(t, nil, tools, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	first := harnessToolsCall([3]string{"first", "read", `{"path":"a"}`}, [3]string{"second", "write", `{"path":"b"}`}, [3]string{"third", "read", `{"path":"b"}`})
	first.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(first.release) })
	defer release()
	world.router.script(first, harnessTextCall("done"))
	harnessPromptIdle(t, agent, "read, write, check")
	before := log.until(t, HarnessEventToolExecutionEnd)
	stateLock.Lock()
	started := slices.Clone(ran)
	stateLock.Unlock()
	if !slices.Equal(started, []string{"first"}) {
		t.Fatalf("while streaming %v", started)
	}
	for _, event := range before {
		if event.Type == HarnessEventMessageEnd && event.Message().Role() == HarnessPiRoleAssistant {
			t.Fatal("read did not start early")
		}
	}
	release()
	log.until(t, HarnessEventAgentSettled)
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Equal(ran, []string{"first", "second", "third"}) {
		t.Fatalf("order %v", ran)
	}
	for _, id := range ran {
		if got := testHarnessAskToolText(t, world.router.made()[1], id); got != "result "+id {
			t.Fatalf("result %s: %s", id, got)
		}
	}
}

// A truncated response keeps the read in the record, but its text never reaches the next request.
func TestHarnessParallelStreamCut(t *testing.T) {
	tools := map[string]*HarnessToolSpec{
		"read": harnessLoopTool("read", "", HarnessToolTierRead, func(context.Context, []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "discard this read", Trust: HarnessToolTrusted}, nil
		}),
		"write": harnessLoopTool("write", "", HarnessToolTierWrite, func(context.Context, []byte) (*HarnessToolResult, error) {
			t.Error("cut write ran")
			return nil, nil
		}),
	}
	world := newHarnessTestWorld(t, nil, tools, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	first := harnessToolsCall([3]string{"first", "read", `{"path":"a"}`}, [3]string{"second", "write", `{"path":"b"}`})
	for _, event := range first.events {
		if event.Kind == InferEventUsage {
			event.Usage.OutputTokens = 1000000
		}
	}
	world.router.script(first, harnessTextCall("done"))
	harnessPromptIdle(t, agent, "a cut response")
	log.until(t, HarnessEventAgentSettled)
	for _, id := range []string{"first", "second"} {
		if got := testHarnessAskToolText(t, world.router.made()[1], id); !strings.Contains(got, "output token limit") || strings.Contains(got, "discard this read") {
			t.Fatalf("cut %s: %s", id, got)
		}
	}
	world.journal.stateLock.Lock()
	defer world.journal.stateLock.Unlock()
	for _, node := range world.journal.runNodes[agent.Run().Id()] {
		if message := node.Entry.Message(); message != nil && message.Text() == "discard this read" {
			return
		}
	}
	t.Fatal("missing out-of-context read in the journal")
}

// While the first call holds a.txt the second can write b.txt but the third must wait.
func TestHarnessParallelKeys(t *testing.T) {
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	var stateLock sync.Mutex
	completed := []string{}
	tool := harnessLoopTool("write", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
		call, _ := HarnessCallFromContext(ctx)
		if call.ToolCallId() == "a1" {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		stateLock.Lock()
		defer stateLock.Unlock()
		completed = append(completed, call.ToolCallId())
		return &HarnessToolResult{Text: call.ToolCallId(), Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"write": tool}, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"a1", "write", `{"path":"a.txt"}`}, [3]string{"b", "write", `{"path":"b.txt"}`},
		[3]string{"a2", "write", `{"path":"a.txt"}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "write three files")
	waiting, done := false, false
	for !waiting || !done {
		select {
		case event := <-log.events:
			if event.Type == HarnessEventToolExecutionEnd {
				done = true
			}
			if wait := event.Wait(); wait != nil && wait.Row == "K-19" && wait.CallId == "a2" && wait.Phase == HarnessWaitPhaseStart {
				waiting = true
			}
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatal("no independent completion and key wait")
		}
	}
	stateLock.Lock()
	before := slices.Clone(completed)
	stateLock.Unlock()
	if !slices.Equal(before, []string{"b"}) {
		t.Fatalf("before key release: %v", before)
	}
	world.clock.Advance(time.Minute)
	resume()
	log.until(t, HarnessEventAgentSettled)
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Equal(completed, []string{"b", "a1", "a2"}) {
		t.Fatalf("completion order %v", completed)
	}
	if got := world.harness.RunWaits(agent.Run().Id()).ByCause[HarnessWaitKey]; got != time.Minute {
		t.Fatalf("key wait %s", got)
	}
}

// Two overlapping questions produce distinct receipts, and an answer after settlement resumes exactly once.
func TestHarnessParallelQuestionAfterTurn(t *testing.T) {
	world := newHarnessTestWorld(t, nil, testHarnessAskTools(), nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	runId := agent.Run().Id()
	t.Cleanup(world.harness.UiBroker().AttachPerson(runId))
	world.router.script(harnessToolsCall([3]string{"first", HarnessToolAskPerson, testHarnessAskArguments}),
		harnessToolsCall([3]string{"second", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("pending"))
	harnessPromptIdle(t, agent, "prepare a report")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending := world.harness.PendingQuestions(agent.Id(), runId)
	if len(pending) != 2 {
		t.Fatalf("questions: %+v", pending)
	}
	var receipt struct {
		Asked Id `json:"asked"`
	}
	if err := json.Unmarshal([]byte(testHarnessAskToolText(t, world.router.made()[1], "first")), &receipt); err != nil || receipt.Asked == (Id{}) {
		t.Fatalf("receipt %+v %v", receipt, err)
	}
	why := "the notes already specify the format"
	world.router.script(harnessToolsCall([3]string{"withdraw", HarnessToolAskPerson, fmt.Sprintf(`{"withdraw":"%s","why":%q}`, receipt.Asked, why)}), harnessTextCall("withdrawn"))
	harnessPromptIdle(t, agent, "check the notes")
	events := log.until(t, HarnessEventQuestionAnswered)
	withdrawn := events[len(events)-1].QuestionAnswered()
	if withdrawn == nil || withdrawn.Source != HarnessQuestionWithdrawn || withdrawn.Why != why {
		t.Fatalf("withdrawal %+v", withdrawn)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending = world.harness.PendingQuestions(agent.Id(), runId)
	if len(pending) != 1 || pending[0].Id == receipt.Asked {
		t.Fatalf("remaining: %+v", pending)
	}
	response := &HarnessQuestionResponse{Id: pending[0].Id, Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{1}}}}
	world.router.script(harnessTextCall("finished"))
	if err := world.harness.AnswerQuestion(agent.Id(), runId, response); err != nil {
		t.Fatal(err)
	}
	if err := world.harness.AnswerQuestion(agent.Id(), runId, response); !errors.Is(err, ErrHarnessQuestionNotPending) {
		t.Fatalf("duplicate %v", err)
	}
	log.until(t, HarnessEventQuestionAnswered)
	log.until(t, HarnessEventAgentSettled)
	calls := world.router.made()
	messages := calls[len(calls)-1].Messages
	if len(calls) != 6 || !strings.Contains(messages[len(messages)-1].Text(), "How should the report be delivered?: File") || agent.Run().Tainted() {
		t.Fatalf("calls %d, answer %s", len(calls), messages[len(messages)-1].Text())
	}
}

// A decision re-enters the actual gate after a completed prompt, preserving one-use accounting.
func TestHarnessParallelParkedApproval(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
	approval.gate.runs = world.runs
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("complete"))
	harnessPromptIdle(t, agent, "send a note")
	started := log.until(t, HarnessEventCallParked)
	view := started[len(started)-1].ParkedCall()
	if view == nil || view.ApprovalId != approval.gate.approvalId {
		t.Fatalf("parked %+v", view)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if approval.effect.count() != 0 || !strings.Contains(testHarnessAskToolText(t, world.router.made()[1], "send"), "hasn't happened yet") {
		t.Fatal("pending effect or receipt")
	}
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	ended := log.until(t, HarnessEventCallResumed)
	if event := ended[len(ended)-1].ParkedCall(); event == nil || event.Outcome != HarnessParkedRan {
		t.Fatalf("result %+v", event)
	}
	log.until(t, HarnessEventAgentSettled)
	if presentations, reserves := approval.gate.counts(); presentations != 2 || reserves != 1 || approval.effect.count() != 1 || len(world.router.made()) != 3 {
		t.Fatalf("%d presentations %d reserves %d effects", presentations, reserves, approval.effect.count())
	}
}
