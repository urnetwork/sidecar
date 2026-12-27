//go:build !ios_extension && !sidecar_http && !js

// An evaluation's agents in the Harness's own loop, with a scripted model and a container that holds a tree
// (DESIGN-COMPUTE §31.14.1, §41.19).
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Files the raise it is asked for, for a person who approved it, and keeps what it was asked.
type templateEvalTestRaiser struct {
	t     *testing.T
	asked []*HarnessBudgetRaise
}

// See HarnessBudgetRaiser.
func (self *templateEvalTestRaiser) BudgetRaise(ctx context.Context, raise *HarnessBudgetRaise) (*HarnessAuthorizeRequest, error) {
	self.asked = append(self.asked, raise)
	return &HarnessAuthorizeRequest{Kind: SidecarActionComputeBudgetRaise, Action: testBudgetRaiseStored(self.t, raise.AgentId, approvalComputeBudgetPeriodRun, raise.amountNanoUsd),
		PolicyRisk: SidecarRiskNormal, AgentAskedRisk: SidecarRiskNormal, Effect: &harnessTestEffect{}}, nil
}

// A gate that spends every approval on an effect the broker didn't take.
type templateEvalTestUndoneGate struct{}

// Spends the approval with an uncertain outcome.
func (self *templateEvalTestUndoneGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	action.Outcome = &SidecarOutcome{State: ApprovalOutcomeUncertain, Err: errors.New("the broker is away")}
	return nil
}

// The agents of a claimed run of the eval suite, with calls scripted for the model and a person whose answer to a
// raise is decided.
func newTemplateEvalAgentTest(t *testing.T, decided ApprovalStatusState, calls ...*harnessScriptedCall) (context.Context, *programTemplateEvalAgents, *templateAgentTestContainer, *harnessTestWorld, *templateEvalTestRaiser) {
	t.Helper()
	router := newHarnessScriptedRouter(t)
	router.script(calls...)
	container := &templateAgentTestContainer{tree: map[string]string{"api/user.go": "old"}}
	approvals := newHarnessTestApprovals()
	gate := &harnessTestGate{approvals: approvals, approvalId: NewId()}
	approvals.file(gate.approvalId)
	approvals.decide(gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, decided)
	raiser := &templateEvalTestRaiser{t: t}
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]}, &HarnessArgs{Container: container, BudgetRaiser: raiser, Approvals: approvals})
	gate.runs = world.runs
	world.harness.gate = gate
	run, _ := testTemplateRepair("clean")
	program := &Program{Id: NewId(), Kind: ProgramKindTemplate, Name: "Eval suite", Entry: "runner", Trusted: true, Template: run.template,
		Agents: []ProgramAgent{{Spec: HarnessAgentSpec{Name: "runner", Model: harnessTestModel, Profile: HarnessProfileEnclave, Tools: []string{harnessToolBash}, Instructions: "The template's own words."}}}}
	start := &ProgramScheduledStart{RunId: NewId(), ApprovalId: NewId(), Version: &ProgramVersion{Program: program, EntryId: NewId(), WriterSidecarId: NewId()}, Approval: run.approval}
	start.Approval.Schedule = ProgramStandingSchedule{ProgramId: program.Id, ScheduleId: NewId(), PauseLimitMinutes: 60}
	start.Approval.Agents = []*ProgramStandingAgent{{Name: "runner", Model: harnessTestModel, Label: string(ComputeLabelA1)}}
	start.Approval.Tools = []string{harnessToolBash}
	start.Approval.Template.Drafts = &ProgramTemplateDraftQuote{Model: harnessTestModel, Label: string(ComputeLabelA1), ExtraNanoUsd: 1}
	start.Approval.RunBudget.Amount, start.Approval.MonthBudget.Amount = 10*harnessRunBudgetTestWorstCase, 100*harnessRunBudgetTestWorstCase
	origin := start.origin()
	origin.clock = world.clock
	origin.templateScheduler = &ProgramScheduler{}
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(origin.close)
	ctx, cancel := context.WithTimeout(origin.bind(t.Context()), time.Minute)
	t.Cleanup(cancel)
	agents, err := newProgramTemplateEvalAgents(ctx, world.harness, start, DefaultProgramSettings())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(agents.Close)
	return ctx, agents, container, world, raiser
}

// A room as the container's provider would have opened it.
func templateEvalTestRoom(slot int) *programTemplateRoom {
	return &programTemplateRoom{guest: NewId(), root: templateAgentTestFolder, name: "room-1", work: "/workspace", userId: 52000 + slot, env: []string{"HOME=" + templateAgentTestFolder + "/room-1/home"}}
}

// Every error under err, one after the other.
func templateEvalCauses(err error) string {
	switch wrapped := err.(type) {
	case nil:
		return ""
	case interface{ Unwrap() []error }:
		text := err.Error()
		for _, cause := range wrapped.Unwrap() {
			text += "; " + templateEvalCauses(cause)
		}
		return text
	default:
		return err.Error() + "; " + templateEvalCauses(errors.Unwrap(err))
	}
}

// The writer has no tool and words a rule until it is another text. The drafter has none either, and reads its evidence
// as it was fenced for it.
func TestProgramTemplateEvalWriters(t *testing.T) {
	ctx, agents, _, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved,
		harnessTextCall("Run make.\n"), harnessTextCall("```\nUse make to build.\n```"), harnessTextCall("Run make all, then the tests.\n\n=== commands ===\nmake all\n\n  make test\n"))
	text, err := agents.Reword(ctx, "AGENTS.md", "Run make.\n", nil)
	if err != nil || text != "Use make to build.\n" {
		t.Fatalf("the rule in other words is %q: %v", text, err)
	}
	evidence := HarnessUntrustedText("as-written trajectory", "$ make")
	draft, err := agents.Draft(ctx, &ProgramEvalDraftAsk{Model: harnessTestModel, Scope: "how the agents work", Instructions: "Improve how the agents work.", Rule: "Run make.\n", Evidence: evidence})
	if err != nil || draft.Text != "Run make all, then the tests.\n" || !slices.Equal(draft.Commands, []string{"make all", "make test"}) {
		t.Fatalf("the draft is %+v: %v", draft, err)
	}
	requests := world.router.made()
	if len(requests) != 3 {
		t.Fatalf("%d calls were made", len(requests))
	}
	for i, request := range requests {
		if len(request.Tools) != 0 {
			t.Errorf("call %d declares the tools %+v", i, request.Tools)
		}
	}
	if first := strings.Join(templateAgentTexts(requests[0]), "\n"); !strings.Contains(first, HarnessUntrustedText("AGENTS.md", "Run make.\n")) || strings.Contains(first, "The template's own words.") {
		t.Errorf("the writer reads %q", first)
	}
	if last := strings.Join(templateAgentTexts(requests[2]), "\n"); !strings.Contains(last, evidence) || !strings.Contains(last, "Improve how the agents work.") || !strings.Contains(last, HarnessUntrustedText("the rule", "Run make.\n")) || strings.Contains(last, "Use make to build.") {
		t.Errorf("the drafter reads %q", last)
	}
	if agents.Spent() != 3000 {
		t.Errorf("three calls were charged %d", agents.Spent())
	}
	// what broke is under the words for the person, and not among them
	ctx, agents, _, _, _ = newTemplateEvalAgentTest(t, ApprovalStatusApproved, &harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "the engine is gone"}})
	if _, err := agents.Reword(ctx, "AGENTS.md", "Run make.\n", nil); !errors.Is(err, ErrProgramScheduledStopped) || templateStopWords(err) != "its agent stopped before it finished; nothing was pushed" || !strings.Contains(templateEvalCauses(err), "the engine is gone") {
		t.Fatalf("a call that broke ends as %v: %s", err, templateEvalCauses(err))
	}
	// the same words twice are no rewording
	ctx, agents, _, _, _ = newTemplateEvalAgentTest(t, ApprovalStatusApproved, harnessTextCall("Run make."), harnessTextCall(" Run make.\n"))
	if text, err := agents.Reword(ctx, "AGENTS.md", "Run make.\n", nil); err == nil || !strings.Contains(templateEvalProblem(err), "AGENTS.md") {
		t.Fatalf("the rule itself passes as other words: %q, %v", text, err)
	}
}

// A measured agent has bash alone, enters its room with every command, and reads its rule and its task and nothing of
// the program's. Each is a run of its own, and its end isn't the schedule's.
func TestProgramTemplateEvalMeasuredAgent(t *testing.T) {
	ctx, agents, container, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved,
		harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"fix"}`}), harnessTextCall("The error is handled."), harnessTextCall("Use make to build."), harnessTextCall("Nothing to do."))
	room := templateEvalTestRoom(0)
	attempt, err := agents.Work(ctx, room, "AGENTS.md", "Run make.\n", "Handle the error\n\nIt is dropped.")
	if err != nil {
		t.Fatal(err)
	}
	if attempt.output != "The error is handled." || attempt.usage.Tokens != (PickerClasses{Fresh: 30, Output: 7}) || attempt.calls != 2 || attempt.elapsed <= 0 || attempt.run == agents.writer.run.Id() ||
		!strings.Contains(attempt.trajectory, "$ fix\n") || !strings.Contains(attempt.trajectory, "The error is handled.") {
		t.Fatalf("the attempt is %+v", attempt)
	}
	if container.tree["api/user.go"] != "fixed" || len(container.entered) != 1 {
		t.Fatalf("%d commands ran and left %q", len(container.entered), container.tree)
	}
	argv := container.entered[0]
	if at := slices.Index(argv, templateRoomScript); argv[0] != "unshare" || at < 0 || !slices.Equal(argv[at+2:at+6], []string{"/workspace", templateAgentTestFolder, "room-1", "52000"}) || container.folders[0] != templateAgentTestFolder {
		t.Fatalf("the command ran as %q in %q", argv, container.folders[0])
	}
	requests := world.router.made()
	if len(requests[0].Tools) != 1 || requests[0].Tools[0].Name != harnessToolBash {
		t.Fatalf("the agent holds the tools %+v", requests[0].Tools)
	}
	// a busy host makes it wait for a command and never hands it a job
	if schema := string(requests[0].Tools[0].Schema); schema == "" || strings.Contains(schema, `"background"`) {
		t.Fatalf("the agent may put a command in the background: %s", schema)
	}
	read := strings.Join(templateAgentTexts(requests[0]), "\n")
	if !strings.Contains(read, "This repository's rules, from AGENTS.md:\nRun make.\n") || !strings.Contains(read, "Your task:\nHandle the error\n\nIt is dropped.") {
		t.Errorf("the agent reads %q", read)
	}
	for _, text := range []string{"The template's own words.", "Program Eval suite", "Fix findings"} {
		if strings.Contains(read, text) {
			t.Errorf("the agent reads the program's %q", text)
		}
	}
	// a run hours after the writer's own prompt works as the first one did, and the writer hears of neither
	if text, err := agents.Reword(ctx, "AGENTS.md", "Run make.\n", nil); err != nil || text != "Use make to build.\n" {
		t.Fatalf("the rule in other words is %q: %v", text, err)
	}
	world.clock.Advance(5 * time.Hour)
	bare, err := agents.Work(ctx, templateEvalTestRoom(1), "AGENTS.md", "", "Handle the error")
	if err != nil || bare.run == attempt.run || bare.output != "Nothing to do." {
		t.Fatalf("the second run is %+v: %v", bare, err)
	}
	requests = world.router.made()
	if len(requests) != 4 {
		t.Fatalf("%d calls were made", len(requests))
	}
	if words := strings.Join(templateAgentTexts(requests[2]), "\n"); strings.Contains(words, "The error is handled.") {
		t.Errorf("the writer reads a measured run: %q", words)
	}
	if texts := templateAgentTexts(requests[3]); texts[len(texts)-1] != "Your task:\nHandle the error" {
		t.Errorf("the agent without a rule reads %q last", texts[len(texts)-1])
	}
	if agents.Spent() != 3000 {
		t.Errorf("the runs were charged %d", agents.Spent())
	}
}

// The person's threads, counting how often they are listed.
type templateEvalTestThreads struct {
	*ThreadStore
	listed atomic.Int64
}

// Counts the listing.
func (self *templateEvalTestThreads) List(ctx context.Context) ([]*ThreadVersion, error) {
	self.listed.Add(1)
	return self.ThreadStore.List(ctx)
}

// A measured agent's end neither reads nor files the person's threads, whichever way it ends.
func TestProgramTemplateEvalMeasuredAgentLeavesNoThreads(t *testing.T) {
	first := harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"fix"}`})
	first.events[len(first.events)-2].Usage.ChargeNanoUsd = harnessRunBudgetTestCharge
	ctx, agents, _, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved, harnessTextCall("It works. Shall I add the tests too?"), first)
	if err := agents.open(ctx); err != nil {
		t.Fatal(err)
	}
	store, _ := newThreadTestStore(nil)
	threads := &templateEvalTestThreads{ThreadStore: store}
	world.harness.threads = newHarnessThreads(world.harness, threads)
	if attempt, err := agents.Work(ctx, templateEvalTestRoom(0), "AGENTS.md", "", "Handle the error"); err != nil || attempt.calls != 1 {
		t.Fatalf("the attempt is %+v: %v", attempt, err)
	}
	agents.runNanoUsd = harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	if attempt, err := agents.Work(ctx, templateEvalTestRoom(1), "AGENTS.md", "", "Handle the error"); err != nil || attempt.calls != 1 {
		t.Fatalf("the attempt past its cap is %+v: %v", attempt, err)
	}
	if listed := threads.listed.Load(); listed != 0 {
		t.Errorf("two measured agents listed the person's threads %d times", listed)
	}
	if left, err := store.List(ctx); err != nil || len(left) != 0 {
		t.Errorf("they left the person %d threads: %v", len(left), err)
	}
}

// A store that is behind for a moment keeps no agent from its task, and one that stays behind ends the evaluation.
func TestProgramTemplateEvalStartsAgain(t *testing.T) {
	ctx, agents, _, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved, harnessTextCall("Nothing to do."))
	if err := agents.open(ctx); err != nil {
		t.Fatal(err)
	}
	asked := 0
	behind := func(count int) {
		asked = 0
		world.harness.sessionClaims = &harnessSessionClaims{clock: world.clock, settings: world.harness.settings, open: func() (*sessionClaimVault, error) {
			if asked += 1; asked == count {
				world.harness.sessionClaims = nil
			}
			return nil, ErrSessionClaimUnavailable
		}}
	}
	behind(2)
	attempt, err := agents.Work(ctx, templateEvalTestRoom(0), "AGENTS.md", "", "Handle the error")
	if err != nil || attempt.output != "Nothing to do." || asked != 2 {
		t.Fatalf("after %d refusals the attempt is %+v: %v", asked, attempt, err)
	}
	most := agents.settings.templateEval().RunStartMaxCount
	behind(most + 1)
	if attempt, err := agents.Work(ctx, templateEvalTestRoom(1), "AGENTS.md", "", "Handle the error"); attempt != nil || !errors.Is(err, ErrSessionClaimUnavailable) || asked != most {
		t.Fatalf("a store that stays behind was asked %d times: %+v, %v", asked, attempt, err)
	}
	world.harness.sessionClaims = nil
}

// The harness skill of a member whose other agents write cards faster than this one reads them.
type templateEvalTestOvertakenSkill struct {
	*harnessTestSkill
	left      int
	asked     int
	overtaken error
}

// See harnessTestSkill. What was overtaken is answered as the store's client answers it.
func (self *templateEvalTestOvertakenSkill) Register(ctx context.Context, registration *HarnessAgentRegistration) (string, error) {
	self.asked += 1
	if self.asked <= self.left {
		return "", self.overtaken
	}
	return self.harnessTestSkill.Register(ctx, registration)
}

// An agent whose start read or wrote what the batch's other agents were writing is started again, as often as one whose
// store is behind. A start refused for any other reason is not made again.
func TestProgramTemplateEvalStartsAgainWhereOvertaken(t *testing.T) {
	for _, overtakenErr := range []error{ErrEvsReadStale, errEvsIndexMoved} {
		ctx, agents, _, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved, harnessTextCall("Nothing to do."))
		if err := agents.open(ctx); err != nil {
			t.Fatal(err)
		}
		overtaken := func(count int) *templateEvalTestOvertakenSkill {
			skill := &templateEvalTestOvertakenSkill{harnessTestSkill: world.skill, left: count, overtaken: overtakenErr}
			world.harness.skill = skill
			return skill
		}
		skill := overtaken(2)
		attempt, err := agents.Work(ctx, templateEvalTestRoom(0), "AGENTS.md", "", "Handle the error")
		if err != nil || attempt.output != "Nothing to do." || skill.asked != 3 {
			t.Fatalf("%v: after %d registrations the attempt is %+v: %v", overtakenErr, skill.asked, attempt, err)
		}
		most := agents.settings.templateEval().RunStartMaxCount
		skill = overtaken(most + 1)
		if attempt, err := agents.Work(ctx, templateEvalTestRoom(1), "AGENTS.md", "", "Handle the error"); attempt != nil || !errors.Is(err, overtakenErr) || skill.asked != most {
			t.Fatalf("%v every time was met %d times: %+v, %v", overtakenErr, skill.asked, attempt, err)
		}
	}
}

// An agent stopped before it started says what stopped it, not what its claim met.
func TestProgramTemplateEvalStoppedStart(t *testing.T) {
	ctx, agents, _, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved)
	if err := agents.open(ctx); err != nil {
		t.Fatal(err)
	}
	working, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	failed := errors.New("another agent of the batch failed")
	asked := 0
	world.harness.sessionClaims = &harnessSessionClaims{clock: world.clock, settings: world.harness.settings, open: func() (*sessionClaimVault, error) {
		asked += 1
		stop(failed)
		return nil, ErrSessionClaimUnavailable
	}}
	attempt, err := agents.Work(working, templateEvalTestRoom(0), "AGENTS.md", "", "Handle the error")
	world.harness.sessionClaims = nil
	if attempt != nil || !errors.Is(err, failed) || asked != 1 {
		t.Fatalf("an agent stopped at claim %d gives %+v: %v", asked, attempt, err)
	}
}

// An agent that spent its own cap is graded as it stands. A model that refuses the call ends the evaluation.
func TestProgramTemplateEvalMeasuredAgentStops(t *testing.T) {
	first := harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"fix"}`})
	first.events[len(first.events)-2].Usage.ChargeNanoUsd = harnessRunBudgetTestCharge
	ctx, agents, container, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved, first)
	agents.runNanoUsd = harnessRunBudgetTestWorstCase + harnessRunBudgetTestCharge/2
	attempt, err := agents.Work(ctx, templateEvalTestRoom(0), "AGENTS.md", "", "Handle the error")
	if err != nil || attempt.usage.Tokens.Output != 5 || container.tree["api/user.go"] != "fixed" || len(world.router.made()) != 1 {
		t.Fatalf("a run past its own cap is %+v after %d calls: %v", attempt, len(world.router.made()), err)
	}
	world.router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "below the floor"}})
	if attempt, err := agents.Work(ctx, templateEvalTestRoom(1), "AGENTS.md", "", "Handle the error"); err == nil || attempt != nil || templateEvalProblem(err) == "" {
		t.Fatalf("a refused model gives %+v: %v", attempt, err)
	}
	if _, err := agents.Work(ctx, nil, "AGENTS.md", "", "Handle the error"); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatalf("an agent without a room worked: %v", err)
	}
}

// An agent stopped at its work, as another of its batch failed or the run's time ended, has paid for its calls so far.
func TestProgramTemplateEvalCountsWhatAStoppedAgentPaid(t *testing.T) {
	first := harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"fix"}`})
	first.events[len(first.events)-2].Usage.ChargeNanoUsd = harnessRunBudgetTestCharge
	second := &harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart}, {Kind: InferEventEnd}}, release: make(chan struct{})}
	ctx, agents, _, world, _ := newTemplateEvalAgentTest(t, ApprovalStatusApproved, first, second)
	working, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	failed := errors.New("another agent of the batch failed")
	go func() {
		for range 2 {
			select {
			case <-world.router.called:
			case <-ctx.Done():
			}
		}
		stop(failed)
	}()
	if attempt, err := agents.Work(working, templateEvalTestRoom(0), "AGENTS.md", "", "Handle the error"); attempt != nil || !errors.Is(err, failed) {
		t.Fatalf("a stopped agent gives %+v: %v", attempt, err)
	}
	if calls := len(world.router.made()); calls != 2 || agents.Spent() != harnessRunBudgetTestCharge {
		t.Fatalf("an agent stopped in call %d has cost %d", calls, agents.Spent())
	}
}

// The one raise asks for the amount itself, and a yes lifts the run to it and leaves the month alone. A no changes
// nothing.
func TestProgramTemplateEvalRaise(t *testing.T) {
	ctx, agents, _, _, raiser := newTemplateEvalAgentTest(t, ApprovalStatusApproved)
	worst := harnessRunBudgetTestWorstCase
	if month, run, call, bound := agents.Room(); !bound || month != 100*worst || run != 10*worst || call != worst {
		t.Fatalf("before it, %d of the month, %d of the run and %d a call", month, run, call)
	}
	if err := agents.Raise(ctx, 60*worst, "Measure AGENTS.md: 324 runs."); err != nil {
		t.Fatal(err)
	}
	if len(raiser.asked) != 1 || raiser.asked[0].amountNanoUsd != 60*worst || raiser.asked[0].RunId != agents.origin.root || raiser.asked[0].Period != ComputeBudgetPeriodRun.String() {
		t.Fatalf("asked %+v", raiser.asked)
	}
	if month, run, _, _ := agents.Room(); month != 100*worst || run != 60*worst {
		t.Fatalf("after a yes, %d of the month and %d of the run", month, run)
	}
	if child, err := harnessChildBudget(agents.writer, nil); err != nil || child.RunNanoUsd != 60*worst {
		t.Fatalf("a measured agent may have %+v: %v", child, err)
	}
	ctx, agents, _, _, _ = newTemplateEvalAgentTest(t, ApprovalStatusDenied)
	if err := agents.Raise(ctx, 60*worst, "Measure AGENTS.md: 324 runs."); !errors.Is(err, ErrHarnessApprovalRefused) {
		t.Fatalf("a no reads as %v", err)
	}
	if _, run, _, _ := agents.Room(); run != 10*worst {
		t.Fatalf("after a no, %d of the run", run)
	}
	// a yes that the broker didn't take is no refusal of the person's
	ctx, agents, _, _, _ = newTemplateEvalAgentTest(t, ApprovalStatusApproved)
	if err := agents.open(ctx); err != nil {
		t.Fatal(err)
	}
	agents.writer.run.gate = &templateEvalTestUndoneGate{}
	err := agents.Raise(ctx, 60*worst, "Measure AGENTS.md: 324 runs.")
	if errors.Is(err, ErrHarnessApprovalRefused) || !errors.Is(err, ErrProgramScheduledStopped) || templateStopWords(err) != "the raise you approved didn't go through; nothing was measured" ||
		!strings.Contains(templateEvalCauses(err), "the broker is away") {
		t.Fatalf("a raise that the broker didn't take reads as %v: %s", err, templateEvalCauses(err))
	}
	if _, run, _, _ := agents.Room(); run != 10*worst {
		t.Fatalf("after it, %d of the run", run)
	}
}
