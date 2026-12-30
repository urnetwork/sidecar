//go:build !ios_extension && !sidecar_http && !js

// Sidecar's Harness as a connected harness's subagent, on this device (DESIGN-MCP.md §51.11; D-AG-24; AGENT-28's steps
// 1 to 3 and AGENT-30's step 3, on the Harness's own test world): the run starts at once, tainted, its file naming the
// asking session; its task reaches the model fenced, naming the connected harness; its calls bill the session's agent;
// a wait reads the tools it started and its result; a stop ends it before its step finishes; and a model the network
// can't use under the asking session's run is refused before anything starts.

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A subagent a connected harness starts is tainted from its start, names the asking session in its file, reads its task
// between the markers and bills the asker's agent.
func TestHarnessSubagentStartsTaintedNamingItsAsker(t *testing.T) {
	ctx := context.Background()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	askerAgentId, askerRunId := NewId(), NewId()
	asker := &RunAsker{Agent: "builder", AgentId: &askerAgentId, Harness: "claude", RunId: &askerRunId, Depth: 1}
	if err := world.runs.Create(ctx, &RunFile{RunId: askerRunId, Harness: "claude"}); err != nil {
		t.Fatal(err)
	}
	if err := world.runs.Mark(ctx, askerRunId, HarnessMarkPrivate.Names()[0]); err != nil {
		t.Fatal(err)
	}

	release := make(chan struct{})
	router.script(&harnessScriptedCall{events: harnessTextCall("the summary").events, release: release})
	subagent, err := world.harness.StartSubagent(ctx, &HarnessSubagentStart{Asker: asker, Model: harnessTestModel,
		Task: "summarize the release notes"})
	if err != nil {
		t.Fatal(err)
	}
	// it is held to what its asker has read
	if marks, err := world.runs.Marks(subagent.RunId()); err != nil || HarnessMarkOf(marks) != HarnessMarkPrivate {
		t.Fatalf("the subagent's marks: %v, %v", marks, err)
	}

	// its run starts tainted, whatever its asker's taint, and its file names the asking session
	file, err := world.runs.Get(subagent.RunId())
	if err != nil {
		t.Fatal(err)
	}
	if !file.Tainted || !slices.Contains(file.TaintReasons, RunTaintMcpSubagent) {
		t.Fatalf("the subagent's run: tainted %t, %v", file.Tainted, file.TaintReasons)
	}
	if file.Asker == nil || file.Asker.Agent != "builder" || file.Asker.Harness != "claude" || file.Asker.Depth != 1 ||
		file.Asker.AgentId == nil || *file.Asker.AgentId != askerAgentId || file.Asker.RunId == nil || *file.Asker.RunId != askerRunId {
		t.Fatalf("the run file's asker: %+v", file.Asker)
	}

	// the task reaches the model between the markers, naming the connected harness; the call bills the asker's agent
	request := <-router.called
	last := request.Messages[len(request.Messages)-1]
	if !strings.HasPrefix(last.Text(), HarnessUntrustedBegin+" (from the connected harness claude, agent builder)") ||
		!strings.Contains(last.Text(), "summarize the release notes") {
		t.Fatalf("the task as the model reads it: %q", last.Text())
	}
	if billing := request.agentForBilling(); billing == nil || *billing != askerAgentId {
		t.Fatalf("the call bills %v, not the asking session's agent", billing)
	}

	close(release)
	progress, err := subagent.Wait(ctx, 10*time.Second)
	for err == nil && progress.State == HarnessSubagentWorking {
		progress, err = subagent.Wait(ctx, 10*time.Second)
	}
	if err != nil {
		t.Fatal(err)
	}
	if progress.State != HarnessSubagentDone || progress.Result != "the summary" {
		t.Fatalf("the settled run: %+v", progress)
	}
	if err := subagent.Steer(ctx, &HarnessSubagentSteer{RunId: &askerRunId}); !errors.Is(err, ErrHarnessSubagentInvalid) {
		t.Fatalf("an empty steer: %v", err)
	}
	// no turn would read text sent to a run that has ended, so it is refused, never taken and lost
	for _, followUp := range []bool{false, true} {
		if err := subagent.Steer(ctx, &HarnessSubagentSteer{RunId: &askerRunId, Text: "one more thing", FollowUp: followUp}); !errors.Is(err, ErrHarnessSubagentInvalid) {
			t.Fatalf("a steer after the end, follow-up %t: %v", followUp, err)
		}
	}
	subagent.Stop()
	subagent.Stop()
}

// A second run is stopped before its first step ends: the stop answers stopped, and a steer after it is refused.
func TestHarnessSubagentStopsBeforeItsStepEnds(t *testing.T) {
	ctx := context.Background()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	release := make(chan struct{})
	defer close(release)
	router.script(&harnessScriptedCall{events: harnessTextCall("never read").events, release: release})
	subagent, err := world.harness.StartSubagent(ctx, &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", Depth: 1},
		Model: harnessTestModel, Task: "a long task"})
	if err != nil {
		t.Fatal(err)
	}
	<-router.called
	subagent.Stop()
	progress, err := subagent.Wait(ctx, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if progress.State != HarnessSubagentStopped || progress.Result != "" {
		t.Fatalf("the stopped run: %+v", progress)
	}
	if err := subagent.Steer(ctx, &HarnessSubagentSteer{Text: "go on"}); !errors.Is(err, ErrHarnessSubagentInvalid) {
		t.Fatalf("a steer after the stop: %v", err)
	}
}

// The model check runs under the asking session's run and refuses what the router refuses there, before anything
// starts; a start with no task, model or asker is refused.
func TestHarnessSubagentModelCheckUnderTheAskersRun(t *testing.T) {
	ctx := context.Background()
	router := newHarnessScriptedRouter(t)
	askerRunId := NewId()
	router.check = func(request *InferRequest) error {
		if request.RunId != nil && *request.RunId == askerRunId && request.Model == "plan-chatgpt" {
			return &InferError{Code: InferErrorModelRefused, Reason: "limited_use", Model: request.Model, Message: "a limited_use run"}
		}
		return nil
	}
	world := newHarnessTestWorld(t, router, nil, nil)
	asker := &RunAsker{Agent: "builder", RunId: &askerRunId, Depth: 1}
	refused := &HarnessLaunchError{}
	if err := world.harness.SubagentModelCheck(ctx, asker, "plan-chatgpt"); !errors.As(err, &refused) ||
		refused.Code != HarnessLaunchModelRefused {
		t.Fatalf("a limited_use run's plan model: %v", err)
	}
	if err := world.harness.SubagentModelCheck(ctx, asker, harnessTestModel); err != nil {
		t.Fatal(err)
	}
	// a session's own model is where a task goes, not one this device calls: the router isn't asked, and the refusal
	// says so
	if err := world.harness.SubagentModelCheck(ctx, asker, "harness/claude/claude-opus-5-5"); !errors.As(err, &refused) ||
		refused.Code != HarnessLaunchHarnessModel {
		t.Fatalf("a subagent on a session's own model: %v", err)
	}
	for _, start := range []*HarnessSubagentStart{
		{Asker: asker, Model: harnessTestModel},
		{Asker: asker, Task: "t"},
		{Model: harnessTestModel, Task: "t"},
	} {
		if _, err := world.harness.StartSubagent(ctx, start); !errors.Is(err, ErrHarnessSubagentInvalid) {
			t.Errorf("%+v: %v", start, err)
		}
	}
	if world.harness.SubagentDepthMax() != DefaultHarnessSubagentDepthMax {
		t.Errorf("the default depth: %d", world.harness.SubagentDepthMax())
	}
}

// Every event of the Harness's agents, from before a subagent starts.
func testSubagentLog(t *testing.T, world *harnessTestWorld) *harnessEventLog {
	t.Helper()
	log := &harnessEventLog{events: make(chan *HarnessEvent, 4096)}
	t.Cleanup(world.harness.Subscribe(func(event *HarnessEvent) { log.events <- event }))
	return log
}

// Waits, news by news, until the run is in state. The world's clock stands still, so no wait ends by its timeout.
func testSubagentUntil(t *testing.T, subagent *HarnessSubagent, state string) *HarnessSubagentProgress {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	for {
		progress, err := subagent.Wait(ctx, time.Hour)
		if err != nil {
			t.Fatalf("no news brought the run to %s: %v", state, err)
		}
		if progress.State == state {
			return progress
		}
	}
}

// Waits until the subagent has taken in every event its agent emitted so far. It hears them on a goroutine of its own, so
// a log may hold the run's last words before a wait tells them.
func testSubagentHeard(t *testing.T, subagent *HarnessSubagent) {
	t.Helper()
	emitted := subagent.agent.harness.stamper.seqOf(subagent.agent.id)
	heard := func() bool {
		subagent.stateLock.Lock()
		defer subagent.stateLock.Unlock()
		return emitted <= subagent.seenSeq
	}
	guard := time.After(testScaled(30 * time.Second))
	for !heard() {
		select {
		case <-guard:
			t.Fatalf("the subagent never heard its agent's event %d", emitted)
		default:
			runtime.Gosched()
		}
	}
}

// Waits until the ended run's agents are closed, so nothing of it keeps the daemon open.
func testSubagentClosed(t *testing.T, world *harnessTestWorld, subagent *HarnessSubagent) {
	t.Helper()
	closed := make(chan struct{}, 64)
	subagent.agent.followWork(func() { closed <- struct{}{} })
	guard := time.After(testScaled(30 * time.Second))
	for world.harness.Active() {
		select {
		case <-closed:
		case <-guard:
			t.Fatal("the ended run's agent stayed open")
		}
	}
}

// A run whose outward step parks for the person ends its turn, and is not over: a wait says where the prompt waits and
// what the run said, a steer meanwhile reaches the model, and the run ends with what it says once the approved step ran.
func TestHarnessSubagentWaitsForItsParkedApproval(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "send_note", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals})
	approval.gate.runs = world.runs
	log := testSubagentLog(t, world)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("I asked to send it."),
		harnessTextCall("I will keep it short."), harnessTextCall("The note went out."))
	askerRunId := NewId()
	subagent, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", RunId: &askerRunId, Depth: 1},
		Model: harnessTestModel, Task: "send the note"})
	if err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := subagent.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	testSubagentHeard(t, subagent)
	waiting := testSubagentUntil(t, subagent, HarnessSubagentWaiting)
	if waiting.Prompt == nil || waiting.Prompt.ApprovalId != approval.gate.approvalId.String() || waiting.Prompt.Kind != "alias_create" ||
		waiting.Prompt.At != HarnessSubagentPromptAtDevices || waiting.Message != "I asked to send it." || waiting.Result != "" ||
		subagent.Ended() || approval.effect.count() != 0 {
		t.Fatalf("the run whose step waits for the person: %+v, prompt %+v", waiting, waiting.Prompt)
	}

	// no turn runs now, so the steer starts one
	if err := subagent.Steer(t.Context(), &HarnessSubagentSteer{RunId: &askerRunId, Text: "keep it short"}); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := subagent.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	made := world.router.made()
	if len(made) != 3 || !strings.Contains(made[2].Messages[len(made[2].Messages)-1].Text(), "keep it short") {
		t.Fatalf("the steer of a waiting run reached the model in none of %d calls", len(made))
	}
	testSubagentHeard(t, subagent)
	if still, err := subagent.Wait(t.Context(), 0); err != nil || still.State != HarnessSubagentWaiting || still.Message != "I will keep it short." {
		t.Fatalf("the steered run, its step still waiting: %+v, %v", still, err)
	}

	approval.approvals.decide(approval.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	done := testSubagentUntil(t, subagent, HarnessSubagentDone)
	if done.Result != "The note went out." || done.StopReason != HarnessStopEnded || done.Prompt != nil || approval.effect.count() != 1 {
		t.Fatalf("the run after its approval: %+v, %d effects", done, approval.effect.count())
	}
	testSubagentClosed(t, world, subagent)
	if again, err := subagent.Wait(t.Context(), time.Hour); err != nil || again.Result != done.Result {
		t.Fatalf("the ended run's result, read again: %+v, %v", again, err)
	}
}

// A run that a model's refusal ended says why beside its stop reason, so its asker knows what to change; a run that ends
// well says nothing there.
func TestHarnessSubagentSaysWhyItFailed(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	const why = "the request was refused"
	world.router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: why}}, harnessTextCall("Read."))
	for _, failure := range []string{why, ""} {
		subagent, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", Depth: 1},
			Model: harnessTestModel, Task: "read the notes"})
		if err != nil {
			t.Fatal(err)
		}
		done := testSubagentUntil(t, subagent, HarnessSubagentDone)
		if failure == "" {
			if done.StopReason != HarnessStopEnded || done.Failure != "" {
				t.Fatalf("a run that ended well: %+v", done)
			}
		} else if done.StopReason != HarnessStopError || !strings.Contains(done.Failure, failure) {
			t.Fatalf("a run that a refusal ended: %+v", done)
		}
		testSubagentClosed(t, world, subagent)
	}
}

// A run cut short by what its asker can act on, here a disclosure that nobody at the device acknowledged, says which as a
// failed one does: its stop reason names neither the disclosure nor its version.
func TestHarnessSubagentSaysWhatCutItShort(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Acks: newHarnessTestAcks()})
	world.router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorDisclosureRequired, Reason: InferDisclosureReasonUnacknowledged,
		Model: harnessTestModel, DisclosureId: "inference:none", DisclosureVersion: 2, Message: "acknowledge first"}})
	subagent, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", Depth: 1},
		Model: harnessTestModel, Task: "read the notes"})
	if err != nil {
		t.Fatal(err)
	}
	done := testSubagentUntil(t, subagent, HarnessSubagentDone)
	if done.StopReason != HarnessStopDisclosureRequired || !strings.Contains(done.Failure, "disclosure inference:none version 2") {
		t.Fatalf("a run that a disclosure cut short: %+v", done)
	}
	testSubagentClosed(t, world, subagent)
}

// An ended run keeps its last answer. Its agent's close ends it, and an older message of the agent's that was still
// queued for it as it closed can come after that.
func TestHarnessSubagentKeepsItsResult(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	world.router.script(harnessTextCall("The page is done."))
	subagent, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", Depth: 1},
		Model: harnessTestModel, Task: "write the page"})
	if err != nil {
		t.Fatal(err)
	}
	testSubagentUntil(t, subagent, HarnessSubagentDone)
	testSubagentClosed(t, world, subagent)
	late := NewHarnessEvent(HarnessEventMessageEnd)
	late.Agent = subagent.agent.id.String()
	if err := late.SetField("message", NewHarnessPiAssistantMessage(&HarnessPiAssistant{
		Content: []*HarnessPiBlock{NewHarnessPiTextBlock("I will start with the page.")}})); err != nil {
		t.Fatal(err)
	}
	subagent.observe(late)
	if done, err := subagent.Wait(t.Context(), 0); err != nil || done.State != HarnessSubagentDone || done.Result != "The page is done." {
		t.Fatalf("the ended run's result: %+v, %v", done, err)
	}
}

// A run is at work while a job of its runs with no turn: it ends with what it makes of the job's result.
func TestHarnessSubagentWaitsForItsJob(t *testing.T) {
	finish := make(chan struct{})
	tool := &harnessTestTool{name: "compare", tier: HarnessToolTierRead}
	tool.execute = func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		select {
		case <-finish:
			return &HarnessToolResult{Text: "compared", Trust: HarnessToolTrusted}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	settings := DefaultHarnessSettings()
	settings.JobReadForegroundLimit = 0
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{tool.name: harnessTestSpec(tool, true, HarnessProfileLocal)}, &HarnessArgs{Settings: settings})
	log := testSubagentLog(t, world)
	world.router.script(harnessToolsCall([3]string{"one", tool.name, `{"background":true}`}), harnessTextCall("It is running."),
		harnessTextCall("They are the same."))
	subagent, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", Depth: 1},
		Model: harnessTestModel, Task: "compare them"})
	if err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if err := subagent.agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if progress, err := subagent.Wait(t.Context(), 0); err != nil || progress.State != HarnessSubagentWorking || progress.Result != "" {
		t.Fatalf("the run whose job still runs: %+v, %v", progress, err)
	}
	close(finish)
	if done := testSubagentUntil(t, subagent, HarnessSubagentDone); done.Result != "They are the same." {
		t.Fatalf("the run after its job: %+v", done)
	}
	testSubagentClosed(t, world, subagent)
}

// An agent the run launched has an end and words of its own: neither is the run's, which goes on until what it makes of
// the child's answer.
func TestHarnessSubagentOutlivesItsChild(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	log := testSubagentLog(t, world)
	release := make(chan struct{})
	world.router.script(&harnessScriptedCall{events: harnessTextCall("I asked a helper.").events, release: release},
		harnessTextCall("The helper's words."), harnessTextCall("Both agree."))
	subagent, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", Depth: 1},
		Model: harnessTestModel, Task: "check it twice"})
	if err != nil {
		t.Fatal(err)
	}
	<-world.router.called
	child, err := world.harness.Launch(t.Context(), subagent.agent.id, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Instructions: "check it"})
	if err != nil {
		t.Fatal(err)
	}
	for settled := ""; settled != child.Id().String(); {
		events := log.until(t, HarnessEventAgentSettled)
		settled = events[len(events)-1].Agent
	}
	if progress, err := subagent.Wait(t.Context(), 0); err != nil || progress.State != HarnessSubagentWorking || progress.Message == "The helper's words." {
		t.Fatalf("the run whose child ended: %+v, %v", progress, err)
	}
	close(release)
	if done := testSubagentUntil(t, subagent, HarnessSubagentDone); done.Result != "Both agree." {
		t.Fatalf("the run after its child's answer: %+v", done)
	}
	testSubagentClosed(t, world, subagent)
}

// A stop ends the agents the run launched with it.
func TestHarnessSubagentStopEndsItsChildren(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	release := make(chan struct{})
	defer close(release)
	for range 2 {
		world.router.script(&harnessScriptedCall{events: harnessTextCall("never read").events, release: release})
	}
	subagent, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{Asker: &RunAsker{Agent: "builder", Depth: 1},
		Model: harnessTestModel, Task: "a long task"})
	if err != nil {
		t.Fatal(err)
	}
	<-world.router.called
	child, err := world.harness.Launch(t.Context(), subagent.agent.id, &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Instructions: "a long part"})
	if err != nil {
		t.Fatal(err)
	}
	<-world.router.called
	subagent.Stop()
	if world.harness.Active() || child.Running() {
		t.Fatal("the stopped run left an agent at work")
	}
	if progress, err := subagent.Wait(t.Context(), time.Hour); err != nil || progress.State != HarnessSubagentStopped {
		t.Fatalf("the stopped run: %+v, %v", progress, err)
	}
}

// A run's marks follow the work it hands on: the subagent's run starts with its asker's, takes them again with a steer,
// and names them to whoever waits; an asker whose marks do not read gives every mark.
func TestHarnessSubagentTakesItsAskersMarks(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, test := range []struct {
		// the asker's marks when it starts the run and when it steers it, nil for a run with no file
		start []string
		steer []string
		want  HarnessMark
	}{
		{start: []string{}, steer: []string{}},
		{start: []string{RunMarkLimitedUse}, steer: []string{}, want: HarnessMarkLimitedUse},
		{start: []string{}, steer: []string{"private"}, want: HarnessMarkPrivate},
		{start: nil, steer: []string{}, want: harnessMarkAll},
	} {
		askerRunId := func(marks []string) *Id {
			runId := NewId()
			if marks != nil {
				if err := world.runs.Create(t.Context(), &RunFile{RunId: runId, Marks: marks}); err != nil {
					t.Fatal(err)
				}
			}
			return &runId
		}
		release := make(chan struct{})
		world.router.script(&harnessScriptedCall{events: harnessTextCall("first").events, release: release}, harnessTextCall("second"))
		subagent, err := world.harness.StartSubagent(t.Context(), &HarnessSubagentStart{
			Asker: &RunAsker{Agent: "builder", RunId: askerRunId(test.start), Depth: 1}, Model: harnessTestModel, Task: "t"})
		if err != nil {
			t.Fatal(err)
		}
		if err := subagent.Steer(t.Context(), &HarnessSubagentSteer{RunId: askerRunId(test.steer), Text: "go on"}); err != nil {
			t.Fatal(err)
		}
		close(release)
		done := testSubagentUntil(t, subagent, HarnessSubagentDone)
		names, err := world.runs.Marks(subagent.RunId())
		if err != nil || HarnessMarkOf(names) != test.want || done.Marks != test.want || done.Result != "second" {
			t.Errorf("start %v, steer %v: the run is marked %v (%v), a wait says %v of %q, want %v", test.start, test.steer, names, err,
				done.Marks.Names(), done.Result, test.want.Names())
		}
	}
}
