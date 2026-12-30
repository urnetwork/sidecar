//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Scripted turns exercise deferred answers, conflicting keys and read-only streaming.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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
	for _, background := range []bool{false, true} {
		testHarnessParallelStreamCut(t, background)
	}
}

// A cut read stays out of context even when it has already become a job.
func testHarnessParallelStreamCut(t *testing.T, background bool) {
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
	args := `{"path":"a"}`
	if background {
		args = `{"path":"a","background":true}`
	}
	first := harnessToolsCall([3]string{"first", "read", args}, [3]string{"second", "write", `{"path":"b"}`})
	for _, event := range first.events {
		if event.Kind == InferEventUsage {
			event.Usage.OutputTokens = 1000000
		}
	}
	world.router.script(first, harnessTextCall("done"))
	harnessPromptIdle(t, agent, "a cut response")
	log.until(t, HarnessEventAgentSettled)
	if background {
		actual := agent.(*harnessAgent)
		actual.jobs.workers.Wait()
		if len(actual.jobs.unread(100)) != 0 || len(world.router.made()) != 2 {
			t.Fatal("a discarded job remained visible")
		}
	}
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
	// Keep this call foreground through the full minute of key contention.
	settings := DefaultHarnessSettings()
	settings.JobForegroundLimit = 2 * time.Minute
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"write": tool}, &HarnessArgs{Settings: settings})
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

// A call still holds its keys as the run shows its end, so no call behind it can be shown to end first.
func TestHarnessParallelKeysPastEnd(t *testing.T) {
	const path = `{"path":"a.txt"}`
	ids := []string{"read", "first", "second"}
	tools := map[string]*HarnessToolSpec{}
	for name, tier := range map[string]string{"read": HarnessToolTierRead, "write": HarnessToolTierWrite} {
		tools[name] = harnessLoopTool(name, "", tier, func(context.Context, []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "done", Trust: HarnessToolTrusted}, nil
		})
	}
	// called one event at a time
	queue, held := (*harnessKeyQueue)(nil), []string{}
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{Observer: func(_ Id, event *HarnessEvent) {
		var callId string
		if event.Type != HarnessEventToolExecutionEnd || !event.Decode("toolCallId", &callId) {
			return
		}
		queue.stateLock.Lock()
		defer queue.stateLock.Unlock()
		if slices.ContainsFunc(queue.active, func(claim *harnessKeyClaim) bool { return claim.callId == callId }) {
			held = append(held, callId)
		}
	}})
	agent := world.agent(t, nil)
	queue = &agent.(*harnessAgent).workspaceRef.keyQueue
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{ids[0], "read", path}, [3]string{ids[1], "write", path}, [3]string{ids[2], "write", path}),
		harnessTextCall("done"))
	harnessPromptIdle(t, agent, "read a file and write it twice")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(held, ids) {
		t.Fatalf("only %q held their keys as their ends came", held)
	}
	queue.stateLock.Lock()
	defer queue.stateLock.Unlock()
	if len(queue.active) != 0 {
		t.Fatalf("%d calls hold keys after the turn", len(queue.active))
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
	seen := 0
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		if card := event.Question(); card != nil {
			if !card.Working {
				t.Fatal("an asynchronous question was shown as a blocking wait")
			}
			seen++
		}
	}
	if seen != 2 {
		t.Fatalf("published %d questions", seen)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	activity, err := world.harness.WorkActivity(agent.Id(), runId)
	if err != nil || activity.Busy != AgentStateWaiting || activity.NeedsYou != 2 {
		t.Fatalf("two unanswered questions: %+v, %v", activity, err)
	}
	pending := world.harness.PendingQuestions(agent.Id(), runId)
	if len(pending) != 2 || !pending[0].Working || !pending[1].Working {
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

// A request to use an outside repository that was withdrawn has the waiting call made again: it runs where the person put
// the repository on their list themselves, and is refused where they didn't.
func TestHarnessParkedRepositoryUseWithdrawn(t *testing.T) {
	for _, listed := range []bool{true, false} {
		approval := newHarnessApprovalWorld(t, nil)
		stored, err := NewGitRepositoryUseAction(&GitRepositoryUse{Repository: "code.example/acme/app", Reason: GitHostAskFirst})
		if err != nil {
			t.Fatal(err)
		}
		request := &HarnessAuthorizeRequest{Kind: SidecarActionGitRepositoryUse, Action: stored, PolicyRisk: SidecarRiskHigh, AgentAskedRisk: SidecarRiskHigh, Uses: 1, Effect: approval.effect}
		added := atomic.Bool{}
		spec := harnessTestSpec(&harnessTestTool{name: "held", tier: HarnessToolTierWrite,
			execute: func(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
				call, _ := HarnessCallFromContext(ctx)
				if !added.Load() {
					if _, err := call.Run().Authorize(ctx, request); err != nil {
						return nil, err
					}
				}
				return &HarnessToolResult{Text: "cloned"}, nil
			}}, false, HarnessProfileLocal)
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
		approval.gate.runs = world.runs
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		world.router.script(harnessToolsCall([3]string{"clone", spec.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("complete"))
		harnessPromptIdle(t, agent, "clone it")
		started := log.until(t, HarnessEventCallParked)
		view := started[len(started)-1].ParkedCall()
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		added.Store(listed)
		approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusCancelled)
		ended := log.until(t, HarnessEventCallResumed)
		want := HarnessParkedRefused
		if listed {
			want = HarnessParkedRan
		}
		if event := ended[len(ended)-1].ParkedCall(); event == nil || event.Outcome != want {
			t.Errorf("listed %v: %+v", listed, event)
		}
		log.until(t, HarnessEventAgentSettled)
		if _, reserves := approval.gate.counts(); reserves != 0 || approval.effect.count() != 0 {
			t.Errorf("listed %v: an approval nobody gave was used", listed)
		}
	}
}

// A raise's effect at the broker.
type harnessTestRaiseEffect func() ([]byte, error)

// Runs the function it is.
func (self harnessTestRaiseEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	return self()
}

// Like the gate, keep a separate approval for each distinct canonical payload.
type harnessTestPayloadGate struct {
	stateLock sync.Mutex
	gate      *harnessTestGate
	ids       map[[sha256.Size]byte]Id
}

// Count uses only against the action the person actually saw.
func (self *harnessTestPayloadGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := action.PayloadSha256()
	id, ok := self.ids[key]
	if !ok {
		id = NewId()
		self.ids[key] = id
	}
	self.gate.approvalId = id
	return self.gate.Authorize(ctx, action, decision)
}

// An intervening edit requires another decision, and only the new effect runs.
func TestHarnessParallelParkedChangedFile(t *testing.T) {
	network := newHarnessTestNetwork()
	approvals := newHarnessTestApprovals()
	gate := &harnessTestPayloadGate{gate: &harnessTestGate{approvals: approvals}, ids: map[[sha256.Size]byte]Id{}}
	world := newHarnessTestWorld(t, nil, harnessDesignTestSpecs(), &HarnessArgs{Network: network, Gate: gate, Approvals: approvals,
		Settings: testWholeHeadSettings()})
	gate.gate.runs = world.runs
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	path := network.ingest.AgentConfigPaths[0]
	args := fmt.Sprintf(`{"repo":%q,"path":%q,"content":"be helpful","base_version":0}`, repoId.String(), path)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"write", HarnessToolEvsWrite, args}), harnessTextCall("waiting"), harnessTextCall("changed"), harnessTextCall("complete"))
	harnessPromptIdle(t, agent, "write the config")
	parked := log.until(t, HarnessEventCallParked)
	before := parked[len(parked)-1].ParkedCall()
	log.until(t, HarnessEventAgentSettled)
	repo.put(path, "another edit", NewId(), nil)
	approvals.decide(before.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	changed := log.until(t, HarnessEventCallResumed)
	after := changed[len(changed)-1].ParkedCall()
	if after == nil || after.Outcome != HarnessParkedChanged || after.ApprovalId == before.ApprovalId ||
		after.ChangedFrom == nil || *after.ChangedFrom != before.ApprovalId || len(network.effects) != 2 ||
		network.effects[0].runs != 0 || network.effects[1].runs != 0 || network.effects[1].effect.BaseVersion != 3 {
		t.Fatalf("changed action %+v, effects %+v", after, network.effects)
	}
	log.until(t, HarnessEventAgentSettled)
	approvals.decide(after.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	resumed := log.until(t, HarnessEventCallResumed)
	if got := resumed[len(resumed)-1].ParkedCall(); got == nil || got.Outcome != HarnessParkedRan || len(network.effects) != 3 ||
		network.effects[2].effect.BaseVersion != 3 || network.effects[2].runs != 1 {
		t.Fatalf("approved action %+v, effects %+v", got, network.effects)
	}
	log.until(t, HarnessEventAgentSettled)
}

// An approved raise of the agent's budget runs once on its first approval, though its detail is sealed afresh each time
// the raise is made.
func TestHarnessParallelParkedBudgetRaise(t *testing.T) {
	registered := computeBudgetRaiseEffectSource
	t.Cleanup(func() { computeBudgetRaiseEffectSource = registered })
	const amountNanoUsd = 5_000_000_000
	var stateLock sync.Mutex
	raised := [][]byte{}
	computeBudgetRaiseEffectSource = func(client *ComputeClient, action *StoredCanonicalAction) SidecarEffect {
		return harnessTestRaiseEffect(func() ([]byte, error) {
			stateLock.Lock()
			defer stateLock.Unlock()
			raised = append(raised, action.Bytes)
			return proto.Marshal(&protocol.ComputeBudgetRaiseAnswer{ApprovalId: NewId().Bytes(), Period: approvalComputeBudgetPeriodDay,
				Amount: amountNanoUsd, ExpireMs: 1_795_651_200_000})
		})
	}
	approvals := newHarnessTestApprovals()
	gate := &harnessTestPayloadGate{gate: &harnessTestGate{approvals: approvals}, ids: map[[sha256.Size]byte]Id{}}
	tool := &computeHarnessTool{tools: NewComputeTools(newTestComputeToolHost(t, ComputeAccountStateActive)), name: HarnessToolComputeBudgetRaise}
	spec := harnessTestSpec(tool, true, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{Gate: gate, Approvals: approvals})
	gate.gate.runs = world.runs
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"raise", spec.Name, `{"period":"day","amount_usd":5,"reason":"two more runs"}`}),
		harnessTextCall("waiting"), harnessTextCall("complete"))
	harnessPromptIdle(t, agent, "build it")
	parked := log.until(t, HarnessEventCallParked)
	asked := parked[len(parked)-1].ParkedCall()
	log.until(t, HarnessEventAgentSettled)
	approvals.decide(asked.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	resumed := log.until(t, HarnessEventCallResumed)
	if got := resumed[len(resumed)-1].ParkedCall(); got == nil || got.Outcome != HarnessParkedRan || got.ApprovalId != asked.ApprovalId {
		t.Fatalf("the approved raise came out as %+v", got)
	}
	log.until(t, HarnessEventAgentSettled)
	stateLock.Lock()
	defer stateLock.Unlock()
	if len(raised) != 1 || len(gate.ids) != 1 || gate.ids[sha256.Sum256(raised[0])] != asked.ApprovalId {
		t.Fatalf("%d raises over %d approvals", len(raised), len(gate.ids))
	}
}

// Another amount is another raise, which the approval of the first does not cover.
func TestComputeBudgetRaiseAgainKeepsItsAction(t *testing.T) {
	registered := computeBudgetRaiseEffectSource
	t.Cleanup(func() { computeBudgetRaiseEffectSource = registered })
	computeBudgetRaiseEffectSource = func(*ComputeClient, *StoredCanonicalAction) SidecarEffect { return &testComputeEffect{} }
	tool := &computeHarnessTool{tools: NewComputeTools(newTestComputeToolHost(t, ComputeAccountStateActive)), name: HarnessToolComputeBudgetRaise}
	call := &HarnessCall{agentId: NewId(), profile: HarnessProfileLocal}
	outward := func(call *HarnessCall, arguments string) *StoredCanonicalAction {
		t.Helper()
		request, err := tool.Outward(t.Context(), call, []byte(arguments))
		if err != nil {
			t.Fatalf("raise by %s: %v", arguments, err)
		}
		return request.Action
	}
	const asked = `{"period":"day","amount_usd":5,"reason":"two more runs"}`
	first := outward(call, asked)
	if fresh := outward(call, asked); bytes.Equal(fresh.Bytes, first.Bytes) {
		t.Fatal("a second raise sealed the same bytes, so this test shows nothing")
	}
	call.parkedAction = first
	if again := outward(call, asked); !bytes.Equal(again.Bytes, first.Bytes) {
		t.Fatal("the raise made again is not the one the person saw")
	}
	other := &HarnessCall{agentId: NewId(), profile: HarnessProfileLocal, parkedAction: first}
	for name, action := range map[string]*StoredCanonicalAction{
		"amount": outward(call, `{"period":"day","amount_usd":6,"reason":"two more runs"}`),
		"period": outward(call, `{"period":"month","amount_usd":5,"reason":"two more runs"}`),
		"agent":  outward(other, asked),
	} {
		if bytes.Equal(action.Bytes, first.Bytes) {
			t.Errorf("a raise of another %s passed as the first", name)
		}
	}
}

// A dialog decision from an earlier check cannot confirm a different target.
func TestHarnessParallelParkedDialogChanged(t *testing.T) {
	var stateLock sync.Mutex
	target, applied := "first target", ""
	tool := harnessLoopTool("agent_stop", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
		call, _ := HarnessCallFromContext(ctx)
		stateLock.Lock()
		defer stateLock.Unlock()
		response, err := call.Ask(ctx, &HarnessUiRequest{Method: HarnessUiConfirm, Title: "Stop?", Message: target})
		if err != nil || response == nil || response.Confirmed == nil || !*response.Confirmed {
			return nil, errors.New("stop was refused")
		}
		applied = target
		return &HarnessToolResult{Text: "stopped", Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"agent_stop": tool}, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	broker := world.harness.UiBroker()
	t.Cleanup(broker.AttachPerson(agent.Run().Id()))
	world.router.script(harnessToolsCall([3]string{"stop", "agent_stop", `{"agent":"alias"}`}), harnessTextCall("waiting"), harnessTextCall("finished"))
	harnessPromptIdle(t, agent, "stop the agent")
	events := log.until(t, HarnessEventAgentSettled)
	if !slices.ContainsFunc(events, func(event *HarnessEvent) bool {
		parked := event.ParkedCall()
		return parked != nil && parked.Row == "K-30" && parked.Need == HarnessNeedConfirmation
	}) {
		t.Fatal("the confirmation held the turn")
	}
	if !slices.ContainsFunc(events, func(event *HarnessEvent) bool { return event.Type == HarnessEventUiRequest }) {
		log.until(t, HarnessEventUiRequest)
	}
	respond := func(want string) {
		t.Helper()
		pending := broker.Pending(agent.Run().Id())
		if len(pending) != 1 || pending[0].Message != want {
			t.Fatalf("dialog for %q: %+v", want, pending)
		}
		yes := true
		if err := broker.Respond(&HarnessUiResponse{Id: pending[0].Id, Confirmed: &yes}); err != nil {
			t.Fatal(err)
		}
	}
	stateLock.Lock()
	target = "second target"
	stateLock.Unlock()
	respond("first target")
	log.until(t, HarnessEventUiRequest)
	stateLock.Lock()
	got := applied
	stateLock.Unlock()
	if got != "" {
		t.Fatalf("the stale confirmation applied to %q", got)
	}
	respond("second target")
	log.until(t, HarnessEventCallResumed)
	log.until(t, HarnessEventAgentSettled)
	stateLock.Lock()
	defer stateLock.Unlock()
	if applied != "second target" {
		t.Fatalf("applied %q", applied)
	}
}

// An acknowledgment store the test's person acknowledges in.
type testHarnessDisclosureAcks struct {
	acknowledged chan struct{}
}

// Waits for the person's acknowledgment, or for ctx.
func (self *testHarnessDisclosureAcks) Await(ctx context.Context, id string, version uint32) error {
	select {
	case <-self.acknowledged:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// A call that needs a disclosure parks on it, runs once it is acknowledged, and at its expiry fails with the code.
func TestHarnessParallelParkedDisclosure(t *testing.T) {
	for _, acknowledged := range []bool{true, false} {
		acks := &testHarnessDisclosureAcks{acknowledged: make(chan struct{})}
		tool := harnessLoopTool("harness_run", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			select {
			case <-acks.acknowledged:
				return &HarnessToolResult{Text: "sent", Trust: HarnessToolTrusted}, nil
			default:
			}
			call, _ := HarnessCallFromContext(ctx)
			return nil, call.askDisclosure(ctx, &DisclosureRequiredError{Id: "harness:claude", Version: 1, Scope: ComputeDisclosureScopePerson})
		})
		settings := DefaultHarnessSettings()
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"harness_run": tool}, &HarnessArgs{Settings: settings, Acks: acks})
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
		world.router.script(harnessToolsCall([3]string{"task", "harness_run", `{}`}), harnessTextCall("Waiting on you."), harnessTextCall("Done."))
		harnessPromptIdle(t, agent, "Send the task.")
		events := log.until(t, HarnessEventAgentSettled)
		if !slices.ContainsFunc(events, func(event *HarnessEvent) bool { return event.Type == HarnessEventUiRequest }) {
			log.until(t, HarnessEventUiRequest)
		}
		parked := world.harness.ParkedCalls(agent.Run().Id())
		if len(parked) != 1 || parked[0].Row != "K-1" || parked[0].ApprovalId != (Id{}) {
			t.Fatalf("the run left %d calls parked", len(parked))
		}
		outcome, want := HarnessParkedRan, "it was approved and ran"
		if acknowledged {
			close(acks.acknowledged)
		} else {
			outcome, want = HarnessParkedExpired, "disclosure_required: nobody acknowledged it"
			world.clock.Advance(settings.ParkedCallTimeout)
		}
		events = log.until(t, HarnessEventCallResumed)
		if resumed := events[len(events)-1].ParkedCall(); resumed == nil || resumed.Id != parked[0].Id || resumed.Outcome != outcome {
			t.Fatalf("the parked call came out as %+v", resumed)
		}
		if text := testHarnessDelivered(log.until(t, HarnessEventAgentSettled)); !strings.Contains(text, want) {
			t.Fatalf("the agent was told %q", text)
		}
		// a day later the run's limit is past, so the message alone arrives
		callCount := 2
		if acknowledged {
			callCount++
		}
		if made := len(world.router.made()); made != callCount {
			t.Fatalf("acknowledged=%t: the model was asked %d times", acknowledged, made)
		}
	}
}

// The text of the last message delivered to the agent in events, or none.
func testHarnessDelivered(events []*HarnessEvent) string {
	text := ""
	for _, event := range events {
		if event.Type != HarnessEventMessageEnd {
			continue
		}
		if message := event.Message(); message != nil && message.Role() == HarnessPiRoleUser {
			text = message.Text()
		}
	}
	return text
}

// A row is required even if the operation is already ready. The meter counts
// canceled waits, never forms a wait for a closed channel, and owns both events.
func TestHarnessWaitValidationAndCancellation(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	wait := &HarnessWait{Row: "K-19", Cause: HarnessWaitKey, On: "an earlier write", Holds: HarnessWaitHoldsCall,
		AgentId: agent.Id(), RunId: agent.Run().Id(), CallId: "write"}
	ready := make(chan struct{})
	close(ready)
	if err := world.harness.Wait(t.Context(), wait, ready, nil); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*HarnessWait){
		func(w *HarnessWait) { w.Row = "unregistered" },
		func(w *HarnessWait) { w.Cause = HarnessWaitProvider },
		func(w *HarnessWait) { w.Holds = "" },
		func(w *HarnessWait) { w.Holds = HarnessWaitHoldsRun },
		func(w *HarnessWait) { w.Default = "continue without the key" },
		func(w *HarnessWait) { w.Row, w.Cause = "K-29", HarnessWaitApproval },
		func(w *HarnessWait) { w.RunId = Id{} },
		func(w *HarnessWait) { w.AgentId = Id{} },
		func(w *HarnessWait) { w.On = "" },
	} {
		bad := *wait
		mutate(&bad)
		if err := world.harness.Wait(t.Context(), &bad, ready, nil); !errors.Is(err, ErrHarnessWaitInvalid) {
			t.Fatalf("invalid wait %+v: %v", bad, err)
		}
	}
	if err := world.harness.Emit(agent.Id(), NewHarnessWaitEvent(&HarnessWaitRecord{Row: "K-19", Phase: HarnessWaitPhaseStart})); !errors.Is(err, ErrHarnessEventInvalid) {
		t.Fatalf("forged event %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- world.harness.Wait(ctx, wait, nil, nil) }()
	log.until(t, HarnessEventWait)
	open := world.harness.RunWaits(wait.RunId).Open
	if len(open) != 1 || open[0].CallId != wait.CallId {
		t.Fatalf("open %+v", open)
	}
	world.clock.Advance(3 * time.Second)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventWait)
	end := events[len(events)-1].Wait()
	if end == nil || end.Id != open[0].Id || end.Ended != HarnessWaitCanceled || end.DurationMs != 3000 ||
		world.harness.RunWaits(wait.RunId).Total() != 3*time.Second {
		t.Fatalf("wait %+v", end)
	}
}

// A refusal or a scheduled pause limit ends the parked action without consuming a use.
func TestHarnessParallelParkedWithoutApproval(t *testing.T) {
	for _, outcome := range []HarnessParkedOutcome{HarnessParkedDenied, HarnessParkedExpired} {
		approval := newHarnessApprovalWorld(t, nil)
		request := approval.request(t)
		spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "post", tier: HarnessToolTierOutward,
			outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
		approval.gate.runs = world.runs
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		until := world.clock.Now().Add(time.Hour)
		if err := agent.Run().ParkUnder("K-19", until); !errors.Is(err, ErrHarnessWaitInvalid) {
			t.Fatalf("wrong schedule row %v", err)
		}
		if outcome == HarnessParkedExpired {
			if err := agent.Run().ParkUnderFor("K-86", time.Hour); err != nil {
				t.Fatal(err)
			}
			// Time spent before the first action parks does not count.
			world.clock.Advance(2 * time.Hour)
			until = world.clock.Now().Add(time.Hour)
		} else if err := agent.Run().ParkUnder("K-86", until); err != nil {
			t.Fatal(err)
		}
		world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("closed"))
		harnessPromptIdle(t, agent, "post this")
		events := log.until(t, HarnessEventCallParked)
		view := events[len(events)-1].ParkedCall()
		if view == nil || view.Row != "K-86" || !view.Expires.Equal(until) {
			t.Fatalf("schedule %+v", view)
		}
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if outcome == HarnessParkedExpired {
			world.clock.Advance(time.Hour)
		} else {
			approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusDenied)
		}
		events = log.until(t, HarnessEventCallResumed)
		got := events[len(events)-1].ParkedCall()
		if got == nil || got.Outcome != outcome || got.Id != view.Id {
			t.Fatalf("resolution %+v", got)
		}
		log.until(t, HarnessEventAgentSettled)
		approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
		if presentations, reserves := approval.gate.counts(); presentations != 1 || reserves != 0 || approval.effect.count() != 0 {
			t.Fatalf("effect after %s, %d presentations and %d uses", outcome, presentations, reserves)
		}
	}
}

// The key comparison is symmetric, with directory boundaries and write intent.
func TestHarnessParallelNestedKeys(t *testing.T) {
	for _, sample := range []struct {
		toolA    string
		argsA    string
		toolB    string
		argsB    string
		conflict bool
	}{
		{toolA: "write", argsA: `{"path":"src/main.go"}`, toolB: "git", argsB: `{"args":["-C","src","status"]}`, conflict: true},
		{toolA: "read", argsA: `{"path":"src/main.go"}`, toolB: "git", argsB: `{"args":["-C","src","status"]}`},
		{toolA: "write", argsA: `{"path":"src2/main.go"}`, toolB: "git", argsB: `{"args":["-C","src","reset"]}`},
		{toolA: "read", argsA: `{"path":"a"}`, toolB: harnessToolBash, argsB: `{"command":"cat x | tee a"}`, conflict: true},
		{toolA: "read", argsA: `{"path":"x"}`, toolB: harnessToolBash, argsB: `{"command":"cat x | wc -c"}`},
		{toolA: "read", argsA: `{"path":"x"}`, toolB: harnessToolBash, argsB: `{"command":"find . -delete"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd shards/01 && make test"}`, toolB: harnessToolBash, argsB: `{"command":"cd shards/02 && make test"}`},
		{toolA: harnessToolBash, argsA: `{"command":"cd shards/01 && make test"}`, toolB: harnessToolBash, argsB: `{"command":"cd shards/01 && make vet"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd shards/01 && make test"}`, toolB: "write", argsB: `{"path":"shards/01/case.go"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd shards/01 && make test"}`, toolB: harnessToolBash, argsB: `{"command":"make build"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd shards/01 && cat out > ../02/in"}`, toolB: "read", argsB: `{"path":"shards/02/in"}`, conflict: true},
		// git reads and writes the whole repository from any directory of it
		{toolA: harnessToolBash, argsA: `{"command":"cd web && git checkout main"}`, toolB: "write", argsB: `{"path":"api/x.go"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && git add . && git commit -m a"}`, toolB: harnessToolBash, argsB: `{"command":"cd api && git add . && git commit -m b"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && bash -c 'git stash'"}`, toolB: "write", argsB: `{"path":"api/x.go"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && make test; git stash"}`, toolB: harnessToolBash, argsB: `{"command":"cd api && make test"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && git status"}`, toolB: "write", argsB: `{"path":"api/x.go"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && git diff | head"}`, toolB: harnessToolBash, argsB: `{"command":"cd api && make test"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && git status"}`, toolB: harnessToolBash, argsB: `{"command":"cd api && git log"}`},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && git status"}`, toolB: "read", argsB: `{"path":"api/x.go"}`},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && git diff > out.patch"}`, toolB: "read", argsB: `{"path":"web/out.patch"}`, conflict: true},
		{toolA: harnessToolBash, argsA: `{"command":"cd web && git diff > out.patch"}`, toolB: "read", argsB: `{"path":"out.patch"}`},
		{toolA: "calendar_list", argsA: `{"calendar":"a"}`, toolB: "calendar_add", argsB: `{"calendar":"b"}`},
		{toolA: "calendar_list", argsA: `{}`, toolB: "calendar_add", argsB: `{"calendar":"b"}`, conflict: true},
		{toolA: "service_call", argsA: `{"connection":"a","method":"GET"}`, toolB: "service_call", argsB: `{"connection":"a","method":"POST"}`, conflict: true},
		{toolA: "evs_write", argsA: `{"repo":"a","path":"x/y"}`, toolB: "rg", argsB: `{"args":["match","ur://a/x"]}`, conflict: true},
		{toolA: "evs_write", argsA: `{"repo":"a","path":"x"}`, toolB: "search", argsB: `{"repos":["b"]}`},
		{toolA: "unknown", argsA: "{}", toolB: "read", argsB: `{"path":"notes"}`, conflict: true},
	} {
		a := harnessCallKeys(&harnessTestTool{name: sample.toolA}, []byte(sample.argsA))
		b := harnessCallKeys(&harnessTestTool{name: sample.toolB}, []byte(sample.argsB))
		_, ab := harnessCallsConflict(a, b)
		_, ba := harnessCallsConflict(b, a)
		if ab != sample.conflict || ba != sample.conflict {
			t.Errorf("keys %v and %v conflict %v / %v", a, b, ab, ba)
		}
	}
}

// Of a question that waited past its timeout a later message says that nobody answered, and the prompt that hears of it
// lists the question at its end, mid-turn or as the follow-up that resumes the run.
func TestHarnessParallelQuestionTimeoutListsTheQuestion(t *testing.T) {
	for _, working := range []bool{true, false} {
		settings := DefaultHarnessSettings()
		settings.QuestionTimeout = settings.Deadline.Default / 2
		world := newHarnessTestWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Settings: settings})
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
		held := harnessTextCall("Still working.")
		if working {
			held.release = make(chan struct{})
		}
		world.router.script(harnessToolsCall([3]string{"late", HarnessToolAskPerson, testHarnessAskArguments}), held, harnessTextCall("Went with text."))
		harnessPromptIdle(t, agent, "Prepare the report.")
		if working {
			for range 2 {
				select {
				case <-world.router.called:
				case <-t.Context().Done():
					t.Fatal(t.Context().Err())
				}
			}
		} else {
			log.until(t, HarnessEventAgentSettled)
		}
		world.clock.Advance(settings.QuestionTimeout)
		log.until(t, HarnessEventQuestionAnswered)
		if working {
			log.until(t, HarnessEventQueueUpdate)
			close(held.release)
		}
		var unanswered []HarnessQuestionDecision
		for _, event := range log.until(t, HarnessEventAgentSettled) {
			if event.Type == HarnessEventAgentEnd {
				event.Decode(harnessQuestionUnansweredMember, &unanswered)
			}
		}
		calls := world.router.made()
		messages := calls[len(calls)-1].Messages
		if len(calls) != 3 || !strings.HasSuffix(messages[len(messages)-1].Text(), "No answer came in time to: How should the report be delivered?\n"+harnessQuestionNoAnswer) {
			t.Fatalf("working=%t: the model heard %q in call %d", working, messages[len(messages)-1].Text(), len(calls))
		}
		if len(unanswered) != 1 || unanswered[0].Source != HarnessQuestionTimeout ||
			unanswered[0].Text() != "Nobody answered, so nothing was decided: How should the report be delivered?" {
			t.Fatalf("working=%t: the prompt listed %+v", working, unanswered)
		}
	}
}

// How often events open and close the wait on the person's answer.
func testHarnessQuestionWaits(events []*HarnessEvent) (openCount int, closeCount int) {
	for _, event := range events {
		if wait := event.Wait(); wait != nil && wait.Row == "K-95" {
			if wait.Phase == HarnessWaitPhaseStart {
				openCount++
			} else {
				closeCount++
			}
		}
	}
	return openCount, closeCount
}

// The run's limit passes while its question waits: the one wait stays open, and a late answer
// takes the run on (§33.5, §36.6).
func TestHarnessParallelQuestionOutlivesRunLimit(t *testing.T) {
	settings := DefaultHarnessSettings()
	world := newHarnessTestWorld(t, nil, testHarnessAskTools(), &HarnessArgs{Settings: settings})
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	world.router.script(harnessToolsCall([3]string{"late", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("Waiting on you."),
		harnessTextCall("Sent as text."))
	harnessPromptIdle(t, agent, "Prepare the report.")
	events := log.until(t, HarnessEventAgentSettled)
	pending := world.harness.PendingQuestions(agent.Id(), agent.Run().Id())
	if len(pending) != 1 {
		t.Fatalf("the run left %d questions", len(pending))
	}
	world.clock.Advance(3 * settings.Deadline.Default)
	if err := world.harness.AnswerQuestion(agent.Id(), agent.Run().Id(), &HarnessQuestionResponse{Id: pending[0].Id,
		Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{0}}}}); err != nil {
		t.Fatalf("answer after the run's limit: %v", err)
	}
	late := log.until(t, HarnessEventAgentSettled)
	events = append(events, late...)
	if openCount, closeCount := testHarnessQuestionWaits(events); openCount != 1 || closeCount != 1 {
		t.Fatalf("the question's wait opened %d times and closed %d times", openCount, closeCount)
	}
	if text := testHarnessDelivered(late); !strings.Contains(text, "The person answered: How should the report be delivered?: Text") {
		t.Fatalf("the agent was told %q", text)
	}
	calls := world.router.made()
	if len(calls) != 3 {
		t.Fatalf("the model was asked %d times", len(calls))
	}
	if heard := calls[2].Messages[len(calls[2].Messages)-1].Text(); !strings.Contains(heard, "The person answered: How should the report be delivered?: Text") {
		t.Fatalf("the model heard %q", heard)
	}
}

// The selected path contains the immediate receipt. Reopening keeps the
// question answerable across later prompts without rerunning the old call.
func TestHarnessParallelQuestionReopen(t *testing.T) {
	backend, _ := newTestOsBackend(t)
	instance, _, _ := newTestRunStoreOn(t, backend)
	openStore := func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory("harness", "harness")
	}
	tools := testHarnessAskTools()
	world := newHarnessTestWorld(t, nil, tools, &HarnessArgs{OpenRuns: &harnessStoreOpenRuns{store: openStore}})
	agent := world.agent(t, &HarnessAgentSpec{Name: "deferred-choice"})
	runId := agent.Run().Id()
	t.Cleanup(world.harness.UiBroker().AttachPerson(runId))
	world.router.script(harnessToolsCall([3]string{"question", HarnessToolAskPerson, testHarnessAskArguments}), harnessTextCall("waiting"), harnessTextCall("other work"))
	harnessPromptIdle(t, agent, "Prepare a report.")
	harnessPromptIdle(t, agent, "Do something else.")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	pending := world.harness.PendingQuestions(agent.Id(), runId)
	if len(pending) != 1 {
		t.Fatalf("pending before reopening %+v", pending)
	}
	restarted, err := NewHarness(&HarnessArgs{Router: world.router, Clock: world.clock, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(), OpenRuns: &harnessStoreOpenRuns{store: openStore},
		RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	reopened, err := restarted.Reopen(t.Context())
	if err != nil || len(reopened) != 1 || reopened[0].Running() || len(world.router.made()) != 3 {
		t.Fatalf("unexpected re-execution while opening %d agents, %v", len(reopened), err)
	}
	restored := restarted.PendingQuestions(agent.Id(), runId)
	if len(restored) != 1 || !restored[0].Working || restored[0].Id != pending[0].Id {
		t.Fatalf("after reopening %+v", restored)
	}
	log := harnessCollect(t, reopened[0])
	world.router.script(harnessTextCall("delivered"))
	if err := restarted.AnswerQuestion(agent.Id(), runId, &HarnessQuestionResponse{Id: restored[0].Id, Answers: []HarnessQuestionAnswer{{Question: 0, Choices: []int{1}}}}); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if len(world.router.made()) != 4 || len(restarted.PendingQuestions(agent.Id(), runId)) != 0 {
		t.Fatal("the answering prompt did not settle exactly once")
	}
}

// Concurrent runs can temporarily exceed the retention limit. The first one
// to finish then releases its place, and short waits still count toward time.
func TestHarnessWaitMeterKeepsActiveRuns(t *testing.T) {
	meter := newHarnessWaitMeter()
	a := &HarnessWaitRecord{RunId: NewId(), Cause: HarnessWaitJob}
	b := &HarnessWaitRecord{RunId: NewId(), Cause: HarnessWaitAgent}
	meter.open(a, 1)
	meter.open(b, 1)
	if len(meter.of(a.RunId).Open) != 1 || len(meter.of(b.RunId).Open) != 1 {
		t.Fatal("an active wait was evicted")
	}
	meter.close(a, time.Second, 1)
	if meter.of(a.RunId).Total() != 0 || len(meter.of(b.RunId).Open) != 1 {
		t.Fatal("closing the old wait did not release its place")
	}
	meter.close(b, 750*time.Microsecond, 1)
	meter.open(b, 1)
	meter.close(b, 750*time.Microsecond, 1)
	if got := meter.of(b.RunId).Total(); got != 1500*time.Microsecond {
		t.Fatalf("short waits totaled %s", got)
	}
}

// A foreground compaction is bounded by its summary call. A buffered turn
// before it must not conceal the summary's separate wait on the meter.
func TestHarnessWaitCompactionUsesSummaryDeadline(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	summary := harnessTextCall("summary")
	summary.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(summary.release) })
	defer release()
	world.router.script(harnessTextCall("answer"), summary)
	harnessPromptIdle(t, agent, "question")
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- agent.Compact(t.Context(), "") }()
	events := log.until(t, HarnessEventWait)
	before := events[len(events)-1].Wait()
	if before == nil || before.Row != "K-25" || before.Phase != HarnessWaitPhaseStart || before.Holds != HarnessWaitHoldsAgent {
		t.Fatalf("compaction wait %+v", before)
	}
	world.clock.Advance(time.Second)
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	events = log.until(t, HarnessEventWait)
	after := events[len(events)-1].Wait()
	if after == nil || after.Id != before.Id || after.Ended != HarnessWaitDone || after.DurationMs != 1000 {
		t.Fatalf("compaction end %+v", after)
	}
}

// An early not_after bounds only that approval. Later calls inherit the
// original shared deadline, including calls parked after time has run out.
func TestHarnessWaitScheduleSharesFirstActionDeadline(t *testing.T) {
	run := &HarnessRun{}
	if err := run.ParkUnderFor("K-29", time.Hour); !errors.Is(err, ErrHarnessWaitInvalid) {
		t.Fatalf("unexpected row accepted: %v", err)
	}
	if err := run.ParkUnderFor("K-86", 0); !errors.Is(err, ErrHarnessWaitInvalid) {
		t.Fatalf("empty pause limit accepted: %v", err)
	}
	if err := run.ParkUnderFor("K-86", 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	policy := run.parkPolicy.Load()
	start := testHarnessTime
	short := start.Add(time.Hour)
	if got := policy.expiresAt(start, short); !got.Equal(short) {
		t.Fatalf("first request expires at %s, want %s", got, short)
	}
	limit := start.Add(2 * time.Hour)
	for _, now := range []time.Time{short, limit, limit.Add(time.Hour)} {
		if got := policy.expiresAt(now, now.Add(24*time.Hour)); !got.Equal(limit) {
			t.Fatalf("action at %s expires at %s, want %s", now, got, limit)
		}
	}
}

// An edit can cause a new approval. At the bound only that request is
// withdrawn, and a restart cannot consume its eventual late approval.
func TestHarnessDeadlineWithdrawsOnlyReplacement(t *testing.T) {
	network := newHarnessTestNetwork()
	approvals := newHarnessTestApprovals()
	gate := &harnessTestPayloadGate{gate: &harnessTestGate{approvals: approvals}, ids: map[[sha256.Size]byte]Id{}}
	world := newHarnessTestWorld(t, nil, harnessDesignTestSpecs(), &HarnessArgs{Network: network, Gate: gate, Approvals: approvals,
		Settings: testWholeHeadSettings()})
	gate.gate.runs = world.runs
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	path := network.ingest.AgentConfigPaths[0]
	args := fmt.Sprintf(`{"repo":%q,"path":%q,"content":"be helpful","base_version":0}`, repoId.String(), path)
	agent := world.agent(t, &HarnessAgentSpec{laterStep: true}).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"write", HarnessToolEvsWrite, args}), harnessTextCall("waiting"), harnessTextCall("changed"), harnessTextCall("complete"))
	harnessPromptIdle(t, agent, "write the config in 20 minutes")
	parked := log.until(t, HarnessEventCallParked)
	before := parked[len(parked)-1].ParkedCall()
	log.until(t, HarnessEventAgentSettled)
	repo.put(path, "another edit", NewId(), nil)
	approvals.decide(before.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	changed := log.until(t, HarnessEventCallResumed)
	after := changed[len(changed)-1].ParkedCall()
	if after == nil || after.Outcome != HarnessParkedChanged || after.ApprovalId == before.ApprovalId ||
		after.ChangedFrom == nil || *after.ChangedFrom != before.ApprovalId || len(network.effects) != 2 ||
		network.effects[0].runs != 0 || network.effects[1].runs != 0 || network.effects[1].effect.BaseVersion != 3 {
		t.Fatalf("changed action %+v, effects %+v", after, network.effects)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(20 * time.Minute)
	events := log.until(t, HarnessEventCallResumed)
	closed := events[len(events)-1].ParkedCall()
	if closed == nil || !closed.Later || !closed.LocalWithdrawal || closed.Id != after.Id || closed.ApprovalId != after.ApprovalId || closed.Outcome != HarnessParkedWithdrawn {
		t.Fatalf("deadline withdrew %+v", closed)
	}
	approvals.decide(after.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	agent.parkedWorkers.Wait()
	if len(network.effects) != 2 || network.effects[1].runs != 0 {
		t.Fatal("late approval changed the file")
	}
	restored := &harnessAgent{harness: world.harness, id: agent.id, run: agent.run}
	var nodes []*HarnessJournalNode
	world.journal.stateLock.Lock()
	for _, id := range world.journal.order {
		if node := world.journal.runNodes[agent.run.Id()][id]; node != nil {
			nodes = append(nodes, node)
		}
	}
	world.journal.stateLock.Unlock()
	if err := restored.restoreDeadline(nodes); err != nil {
		t.Fatal(err)
	}
	call := &HarnessCall{agent: restored, toolCallId: after.CallId, parkedInvocation: after.Id}
	if call.mayReserve(after.ApprovalId) || call.mayReserve(NewId()) {
		t.Fatal("replay revived a withdrawn invocation")
	}
	call.toolCallId = "renamed"
	if call.mayReserve(NewId()) {
		t.Fatal("renaming the model id revived the withdrawn call")
	}
	call.toolCallId, call.parkedInvocation = after.CallId, NewId()
	if !call.mayReserve(NewId()) || !call.mayReserve(Id{}) {
		t.Fatal("an independent call inherited the previous id's retirement")
	}
	call.toolCallId = "unrelated"
	if call.mayReserve(after.ApprovalId) || !call.mayReserve(NewId()) {
		t.Fatal("approval retirement was not specific to the retired request")
	}
}

// A wall clock set back while the timer counts makes the timer end before the clock reads the deadline. The call still
// ends at the deadline.
func TestHarnessDeadlineOutlastsAClockSetBack(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	expired := make(chan struct{})
	timer := agent.watchLater(func() { close(expired) })
	defer timer.close()
	due := agent.deadlineSnapshot(world.clock.Now()).Due
	world.clock.Advance(due.Add(-time.Millisecond).Sub(world.clock.Now()))
	agent.deadline.lock.Lock()
	timer.stop()
	agent.deadline.lock.Unlock()
	timer.expire()
	select {
	case <-expired:
		t.Fatal("the call ended before the clock read the deadline")
	default:
	}
	world.clock.Advance(time.Millisecond)
	select {
	case <-expired:
	case <-t.Context().Done():
		t.Fatal("the call went on past the deadline")
	}
}

// Extensions move pending timers. Advancing the clock past a bound never
// lets a late change or key release revive an already-expired call.
func TestHarnessDeadlineRechecksAfterKeyWait(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	expired := make(chan struct{})
	timer := agent.watchLater(func() { close(expired) })
	defer timer.close()
	if _, err := agent.changeDeadline(world.clock.Now(), HarnessDeadlineChange{Extend: time.Minute}); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(time.Hour)
	if !timer.available() {
		t.Fatal("the old deadline won over the extension")
	}
	world.clock.Advance(time.Minute)
	select {
	case <-expired:
	default:
		t.Fatal("the extended deadline did not fire")
	}
	if _, err := agent.changeDeadline(world.clock.Now(), HarnessDeadlineChange{Extend: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if timer.available() {
		t.Fatal("a later extension revived an expired action")
	}
}

// A late first-pass approval extends that single action. Its result is
// delivered, without authorizing a new post-deadline inference.
func TestHarnessDeadlineLateFirstPassApproval(t *testing.T) {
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
	// First-pass approval can arrive after the ordinary deadline (§35.9).
	world.clock.Advance(time.Hour)
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	ended := log.until(t, HarnessEventCallResumed)
	if event := ended[len(ended)-1].ParkedCall(); event == nil || event.Outcome != HarnessParkedRan {
		t.Fatalf("result %+v", event)
	}
	log.until(t, HarnessEventAgentSettled)
	if presentations, reserves := approval.gate.counts(); presentations != 2 || reserves != 1 || approval.effect.count() != 1 || len(world.router.made()) != 2 {
		t.Fatalf("%d presentations %d reserves %d effects", presentations, reserves, approval.effect.count())
	}
}

// A key held outside the batch may clear after the phone leaves the
// foreground. Keep an independent result behind the gap until the batch
// resumes, even when the person tries Resume in the background first.
func TestHarnessForegroundAfterKeyWait(t *testing.T) {
	testHarnessForegroundAfterKeyWait(t, "parallel")
}

// A serial call also shares keys with work already underway.
func TestHarnessForegroundAfterSerialKeyWait(t *testing.T) {
	testHarnessForegroundAfterKeyWait(t, "serial")
}

// Canceling a waiting call leaves neither a reservation nor a paused invocation.
func TestHarnessForegroundAfterCanceledKeyWait(t *testing.T) {
	testHarnessForegroundAfterKeyWait(t, "cancel")
}

// Recheck foreground status after the shared tool key becomes available.
func testHarnessForegroundAfterKeyWait(t *testing.T, mode string) {
	t.Helper()
	foreground := &harnessTestForeground{foreground: true}
	var stateLock sync.Mutex
	var effects []string
	calls := func() []string {
		stateLock.Lock()
		defer stateLock.Unlock()
		return slices.Clone(effects)
	}
	name := "write"
	if mode == "serial" {
		name = "unknown_keys"
	}
	tool := harnessLoopTool(name, "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
		call, _ := HarnessCallFromContext(ctx)
		stateLock.Lock()
		defer stateLock.Unlock()
		effects = append(effects, call.ToolCallId())
		return &HarnessToolResult{Text: call.ToolCallId(), Trust: HarnessToolTrusted}, nil
	})
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{name: tool}, &HarnessArgs{Foreground: foreground})
	agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
	log := harnessCollect(t, agent)
	queue := &agent.(*harnessAgent).workspaceRef.keyQueue
	held := queue.reserve([]HarnessToolKey{harnessFileKey("a.txt", true)}, "earlier")
	release := sync.OnceFunc(func() { queue.release(held) })
	defer release()
	assertEmpty := func() {
		t.Helper()
		queue.stateLock.Lock()
		defer queue.stateLock.Unlock()
		if len(queue.active) != 0 {
			t.Fatalf("retained %d key reservations", len(queue.active))
		}
	}
	batch := [][3]string{{"waiting", name, `{"path":"a.txt"}`}}
	var expected []string
	if mode == "parallel" {
		batch = append(batch, [3]string{"independent", name, `{"path":"b.txt"}`})
		expected = append(expected, "independent")
	}
	world.router.script(harnessToolsCall(batch...))
	harnessPromptIdle(t, agent, "wait for a file")
	var events []*HarnessEvent
	waiting, independent := false, mode != "parallel"
	guard := time.After(testScaled(30 * time.Second))
	for !waiting || !independent {
		select {
		case event := <-log.events:
			events = append(events, event)
			if wait := event.Wait(); wait != nil && wait.Row == "K-19" && wait.CallId == "waiting" && wait.Phase == HarnessWaitPhaseStart {
				waiting = true
			}
			if event.Type == HarnessEventToolExecutionEnd {
				independent = true
			}
		case <-guard:
			t.Fatal("missing key wait or independent completion")
		}
	}
	foreground.set(false)
	if mode == "cancel" {
		agent.Abort()
		release()
		waitHarnessTurnStop(t, agent, log, HarnessStopAborted)
		assertEmpty()
		foreground.set(true)
		if err := agent.Resume(t.Context()); err != nil || agent.Running() || len(calls()) != 0 {
			t.Fatalf("canceled call survived: %v, %v", calls(), err)
		}
		return
	}
	release()
	for attempt := 0; attempt < 2; attempt++ {
		events = append(events, waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)...)
		assertEmpty()
		if !slices.Equal(calls(), expected) || len(harnessJournaledToolCallIds(world.journal, agent.Run().Id())) != 0 {
			t.Fatalf("effects while paused: %v", calls())
		}
		foreground.set(attempt == 1)
		if err := agent.Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	events = append(events, waitHarnessTurnStop(t, agent, log, HarnessStopMaxTurns)...)
	assertEmpty()
	var ended, ordered []string
	for _, call := range batch {
		ordered = append(ordered, call[0])
	}
	for _, event := range events {
		if event.Type == HarnessEventToolExecutionEnd {
			var id string
			event.Decode("toolCallId", &id)
			ended = append(ended, id)
		}
	}
	expected = append(expected, "waiting")
	if !slices.Equal(calls(), expected) || !slices.Equal(ended, expected) || len(world.router.made()) != 1 {
		t.Fatalf("effects %v, ends %v, requests %d", calls(), ended, len(world.router.made()))
	}
	assertHarnessResumedToolTurn(t, world.journal, agent, events, ordered)
}

// A resumed mixed batch keeps the pending call's original review only.
// No settled preview, reviewer retry or changed request may pass the gap.
func TestHarnessForegroundReviewBinding(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.reviewer = &harnessDeliveryReviewer{agent: agent}
	draft := &MailSendArgs{From: "sender@example.com", To: []string{"recipient@example.com"}, Subject: "Calendar", Text: "Synthetic invitation"}
	action, err := mailSendAction(draft, &mailSendPlan{fromAddress: draft.From, recipients: draft.To}, DefaultMailSendSettings())
	if err != nil {
		t.Fatal(err)
	}
	request := &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: action,
		Effect: &mailSendEffect{content: &mailSendContent{draft: draft}, approved: action.Action}}
	preview, err := agent.reviewPreview(request)
	if err != nil {
		t.Fatal(err)
	}
	pending := &harnessReviewBinding{digest: action.PayloadSha256(), preview: preview}
	batch := harnessReviewBatch{"waiting": pending, "finished": {released: true}}
	ctx := context.WithValue(t.Context(), harnessReviewBatchKey{}, batch)
	message := &HarnessPiMessage{}
	calls := []*HarnessPiToolCall{{Id: "waiting"}, {Id: "finished"}}
	started := []*harnessCallResult{nil, {toolCall: calls[1]}}
	if err := agent.pause(ctx, message, calls, nil, 1, nil, started); err != errHarnessBackgrounded {
		t.Fatal(err)
	}
	paused := agent.paused
	approved, retry, end := agent.reviewToolBatch(t.Context(), message, calls, nil, paused)
	if retry || end != nil || len(approved) != 1 || approved["waiting"] != pending {
		t.Fatal("lost pending binding or prepared the completed call again")
	}
	call := &HarnessCall{run: agent.run, agent: agent, reviewRequired: true, review: approved["waiting"]}
	if err := call.releaseDelivery(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	draft.Text += " edited"
	if !errors.Is(call.releaseDelivery(t.Context(), request), ErrHarnessReviewBlocked) {
		t.Fatal("changed action survived the pause")
	}
	draft.Text = "Synthetic invitation"
	call.reviewUntil = world.clock.Now()
	if !errors.Is(call.releaseDelivery(t.Context(), request), ErrHarnessReviewBlocked) {
		t.Fatal("expired review survived the pause")
	}
	agent.reviewer = &harnessDeliveryReviewer{agent: agent}
	if revived, retry, end := agent.reviewToolBatch(t.Context(), message, calls, nil, paused); retry || revived != nil || end == nil || end.stopReason != HarnessStopCheckFailed {
		t.Fatal("replacement reviewer inherited admission")
	}
}

// Declares a run's tools in one system message. The test journal takes the last one for the whole head, so where agent_launch
// makes the head two, a run would be offered only the tools of the second.
func testWholeHeadSettings() *HarnessSettings {
	settings := DefaultHarnessSettings()
	settings.SystemToolByteCount = 0
	return settings
}
