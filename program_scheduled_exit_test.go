//go:build !ios_extension && !sidecar_http && !js

// The authorized path uses the real checker, budget ledger, journal
// and approval gate. Every provider and message in this file is local.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Register a native agent before any dispatch. A checked schedule without
// a registered agent is sufficient only for a non-dispatching preflight.
func testScheduledDisclosureAgent(t *testing.T, world *testInferCheckWorld, version uint32) (*programScheduledRun, *InferRequest) {
	t.Helper()
	return testSharedDisclosureAgent(t, world, version, nil)
}

// Keep the second agent's own terms even when it selects the entry model.
func testSharedDisclosureAgent(t *testing.T, world *testInferCheckWorld, version uint32, helper *ProgramStandingAgent) (*programScheduledRun, *InferRequest) {
	t.Helper()
	start, _, clock := testScheduledExecution(t)
	if helper != nil {
		start.Approval.Agents[1] = helper
	}
	const model = "engy-glm-5.2-off"
	start.Approval.Schedule.RunnerSidecarId = NewId()
	start.Approval.Agents[0].Model = model
	start.Approval.Agents[0].DisclosureVersion = version
	start.Approval.Tools = nil
	run := start.origin()
	run.clock = clock
	run.refresh = func(context.Context) (*ProgramScheduledStart, error) { return start, nil }
	harness := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Router: world.router})
	if err := run.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(run.close)
	agent, err := harness.harness.NewAgent(run.bind(t.Context()), &HarnessAgentSpec{Name: "entry", Program: &run.program, Model: model})
	if err != nil {
		t.Fatal(err)
	}
	request := testInferRequest(model, "")
	agent.Run().bindInferRequest(request)
	return run, request
}

// No unapproved model, unrelated run, gateway binding or expired agent
// can borrow the person's ordinary acknowledgment. Never ask a person.
func TestScheduledModelNotCoveredFailsDisclosureRequired(t *testing.T) {
	world := newTestInferCheckWorld(t, nil)
	run, request := testScheduledDisclosureAgent(t, world, 2)
	ctx := run.modelContext(t.Context(), request.Model)
	world.acks.acknowledge("inference:engy", 2)
	world.asker.attached[run.root] = true
	for _, change := range []func(*InferRequest){
		func(r *InferRequest) { r.Model = "engy-glm-5.2-high" },
		func(r *InferRequest) { r.Model = "engy-deepseek-v4.1-flash-off" },
		func(r *InferRequest) { other := NewId(); r.RunId = &other },
		func(r *InferRequest) { other := NewId(); r.AgentId = &other },
		func(r *InferRequest) { r.Binding = &InferBinding{GrantId: NewId(), Handle: "codex-1"} },
		func(r *InferRequest) { r.AgentId = nil },
	} {
		changed := *request
		change(&changed)
		testInferDisclosureRequired(t, world.router.Check(ctx, &changed), InferDisclosureReasonUnacknowledged)
	}
	if events, err := world.router.Infer(ctx, testInferRequest(request.Model, "")); events != nil || err == nil {
		t.Fatal("preflight became a dispatch")
	} else {
		testInferDisclosureRequired(t, err, InferDisclosureReasonUnacknowledged)
	}
	run.close()
	testInferDisclosureRequired(t, world.router.Check(ctx, request), InferDisclosureReasonUnacknowledged)
	if world.dispatched() != 0 || len(world.asker.asked()) != 0 {
		t.Fatal("an uncovered call reached a provider or a person")
	}
}

// The router consumes the approved provider version for this occurrence
// alone. Neither a later schedule nor an ordinary caller inherits it.
func TestScheduledApprovedDisclosureCoversItsRunsOnly(t *testing.T) {
	world := newTestInferCheckWorld(t, nil)
	run, request := testScheduledDisclosureAgent(t, world, 2)
	ctx := run.modelContext(t.Context(), request.Model)
	if err := world.router.Check(ctx, &InferRequest{Model: request.Model}); err != nil {
		t.Fatal("scheduled model preflight", err)
	}
	events, err := world.router.Infer(ctx, request)
	if err != nil {
		t.Fatal("approved occurrence", err)
	}
	all := testInferDrain(t, events)
	if len(all) == 0 || all[len(all)-1].Kind != InferEventEnd {
		t.Fatal("the approved call did not complete")
	}
	testInferDisclosureRequired(t, world.router.Check(t.Context(), request), InferDisclosureReasonUnacknowledged)
	stale, other := testScheduledDisclosureAgent(t, world, 1)
	testInferDisclosureRequired(t, world.router.Check(stale.modelContext(t.Context(), other.Model), other), InferDisclosureReasonUnacknowledged)
	testInferDisclosureRequired(t, world.router.Check(ctx, other), InferDisclosureReasonUnacknowledged)
	if world.dispatched() != 1 || len(world.asker.asked()) != 0 {
		t.Fatal("the authorization escaped its approved occurrence")
	}
}

// A schedule's approval names its agent's model and that provider's disclosure. The alternate the person named for the
// model serves their other runs, and a run of the schedule neither moves nor hedges to it (§29.10, D-PAR-8).
func TestScheduledRunTakesNoAlternate(t *testing.T) {
	world := newTestAlternateWorld(t)
	run, request := testScheduledDisclosureAgent(t, world, 2)
	const alternate = "saygm-glm-5.2-off"
	world.acks.acknowledge("inference:saygm", 1)
	world.key.read.Key.Alternates = map[string][]string{request.Model: {alternate}}
	primary, err := world.router.brokerCatalog(t.Context()).Resolve(request.Model, "")
	if err != nil {
		t.Fatal(err)
	}
	if route := world.router.nextAlternate(t.Context(), primary, nil); route == nil || route.Name != alternate {
		t.Fatalf("a run of no schedule has the alternate %+v", route)
	}
	ctx := run.modelContext(t.Context(), request.Model)
	if err := world.router.Check(ctx, request); err != nil {
		t.Fatal("the scheduled model itself", err)
	}
	if route := world.router.nextAlternate(ctx, primary, nil); route != nil {
		t.Fatalf("a scheduled run may move to %s", route.Name)
	}
	moved := *request
	moved.alternate = &inferAlternate{name: alternate}
	events, err := world.router.Infer(ctx, &moved)
	if events != nil {
		t.Fatal("a scheduled call reached the alternate")
	}
	if refused := testInferErrorOf(t, err, InferErrorDisclosureRequired); refused.DisclosureId != "inference:saygm" ||
		refused.Reason != InferDisclosureReasonUnacknowledged {
		t.Fatalf("the move was refused as %+v, want for the disclosure the schedule's approval does not name", refused)
	}
	if world.dispatched() != 0 || len(world.asker.asked()) != 0 {
		t.Fatal("a refused move reached a provider or a person")
	}
}

// A helper cannot lend its newer disclosure to the first agent or
// hide a change in the first agent's own signed row during revalidation.
func TestScheduledDisclosureSameModel(t *testing.T) {
	world := newTestInferCheckWorld(t, nil)
	current := &ProgramStandingAgent{Name: "helper", Model: "engy-glm-5.2-off", Label: "none", DisclosureId: "inference:engy", DisclosureVersion: 2}
	denied := func(run *programScheduledRun, request *InferRequest) {
		t.Helper()
		ctx := run.modelContext(t.Context(), request.Model)
		testInferDisclosureRequired(t, world.router.Check(ctx, &InferRequest{Model: request.Model}), InferDisclosureReasonUnacknowledged)
		events, err := world.router.Infer(ctx, request)
		if events != nil {
			t.Fatal("inconsistent per-agent approval reached dispatch")
		}
		testInferDisclosureRequired(t, err, InferDisclosureReasonUnacknowledged)
	}
	denied(testSharedDisclosureAgent(t, world, 1, current))
	local := &ProgramStandingAgent{Name: "helper", Model: current.Model, Label: "local"}
	denied(testSharedDisclosureAgent(t, world, 2, local))
	run, request := testSharedDisclosureAgent(t, world, 2, current)
	ctx := run.modelContext(t.Context(), request.Model)
	if err := world.router.Check(ctx, request); err != nil {
		t.Fatal("identical disclosures on a shared model", err)
	}
	verified := run.refresh
	run.refresh = func(ctx context.Context) (*ProgramScheduledStart, error) {
		start, err := verified(ctx)
		changed, approval, entry := *start, *start.Approval, *start.Approval.Agents[0]
		entry.DisclosureVersion--
		approval.Agents = slices.Clone(approval.Agents)
		approval.Agents[0] = &entry
		changed.Approval = &approval
		return &changed, err
	}
	denied(run, request)
	if world.dispatched() != 0 || len(world.asker.asked()) != 0 {
		t.Fatal("ambiguous approval caused an effect")
	}
}

// An earlier successful preflight cannot outlive eligibility, the
// active root, the selected version or the authority read itself.
func TestScheduledDisclosureRechecksTheClaim(t *testing.T) {
	world := newTestInferCheckWorld(t, nil)
	run, request := testScheduledDisclosureAgent(t, world, 2)
	ctx := run.modelContext(t.Context(), request.Model)
	if err := world.router.Check(ctx, request); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		events, err := world.router.Infer(ctx, request)
		if events != nil {
			t.Fatal("stale approval reached dispatch")
		}
		testInferDisclosureRequired(t, err, InferDisclosureReasonUnacknowledged)
	}
	verified := run.refresh
	run.refresh = nil
	check()
	run.refresh = func(context.Context) (*ProgramScheduledStart, error) { return nil, ErrProgramScheduleRefused }
	check()
	for _, change := range []func(*ProgramScheduledStart){
		func(s *ProgramScheduledStart) { s.RunId = NewId() },
		func(s *ProgramScheduledStart) { s.ApprovalId = NewId() },
		func(s *ProgramScheduledStart) { s.Version.EntryId = NewId() },
		func(s *ProgramScheduledStart) { s.Approval.Schedule.ProgramId = NewId() },
		func(s *ProgramScheduledStart) { s.Approval.Schedule.ScheduleId = NewId() },
		func(s *ProgramScheduledStart) { s.Approval.Schedule.RunnerSidecarId = NewId() },
		func(s *ProgramScheduledStart) { s.Approval.Schedule.ManifestSha256[0] ^= 1 },
		func(s *ProgramScheduledStart) { s.Approval.RunBudget.Amount-- },
		func(s *ProgramScheduledStart) { s.Approval.Agents[0].DisclosureVersion++ },
		func(s *ProgramScheduledStart) { s.Approval.Agents[0].Model = "another" },
		func(s *ProgramScheduledStart) { s.Deadline = s.Deadline.Add(time.Minute) },
	} {
		run.refresh = func(ctx context.Context) (*ProgramScheduledStart, error) {
			start, err := verified(ctx)
			current, version, approval, agent := *start, *start.Version, *start.Approval, *start.Approval.Agents[0]
			approval.Agents = slices.Clone(approval.Agents)
			approval.Agents[0] = &agent
			current.Approval, current.Version = &approval, &version
			change(&current)
			return &current, err
		}
		check()
	}
	run.refresh = verified
	run.clock.(*harnessTestClock).Advance(4 * time.Hour)
	testInferDisclosureRequired(t, world.router.Check(ctx, &InferRequest{Model: request.Model}), InferDisclosureReasonUnacknowledged)
	run.refresh = func(ctx context.Context) (*ProgramScheduledStart, error) {
		run.close()
		return verified(ctx)
	}
	check()
	if world.dispatched() != 0 || len(world.asker.asked()) != 0 {
		t.Fatal("unproved authority caused an effect")
	}
}

// A live budget increase needs the person's decision even before the
// scheduled call has spent its existing allowance. No extra use exists.
func TestScheduledRaisePauses(t *testing.T) {
	env := newTestScheduledApproval(t)
	stored := testComputeStored(t, SidecarActionComputeBudgetRaise)
	request := env.pendingRequest(env.gate.Authorize(env.ctx, env.action(stored), nil))
	if request.Action.PayloadSha256() != stored.PayloadSha256() ||
		len(env.state(request.ApprovalId()).Reserves) != 0 || env.local.pairs != 0 || env.signatures != 0 {
		t.Fatal("budget change received a standing use")
	}
}

// An allowed tool cannot confer personal authority over a machine or
// budget. Exercise the ordinary inbox even with a clean scheduled run.
func TestScheduledKinds19To22Pause(t *testing.T) {
	for _, kind := range []SidecarActionKind{SidecarActionEnclaveCreate, SidecarActionEnclaveEgressDirect,
		SidecarActionComputeBudgetRaise, SidecarActionEnclaveDelete} {
		env := newTestScheduledApproval(t)
		stored := testComputeStored(t, kind)
		request := env.pendingRequest(env.gate.Authorize(env.ctx, env.action(stored), nil))
		runs, effects := env.effect.counts()
		if request.Action.PayloadSha256() != stored.PayloadSha256() || runs != 0 || effects != 0 ||
			env.local.pairs != 0 || env.signatures != 0 || env.log.filedCount() != 1 {
			t.Fatalf("kind %d escaped the person's decision", kind)
		}
	}
}

// The arrival, spend and park tests exercise one worker. Their synthetic
// approval names the writer's explicit Off choice. A fresh read of those
// same terms is mandatory even when the worker has no reviewer.
func testScheduledSingleWorker(start *ProgramScheduledStart) *programScheduledRun {
	start.Approval.Schedule.RunnerSidecarId = NewId()
	start.Approval.Agents[0].Reviewer = ProgramStandingReviewer{Choice: "none"}
	origin := start.origin()
	origin.refresh = func(context.Context) (*ProgramScheduledStart, error) { return start, nil }
	return origin
}

// Start a native occurrence with only the specified tools. Its prompts,
// ledger and K-86 settlement use the same scheduler as the daemon.
func testScheduledExitAgent(t *testing.T, world *harnessTestWorld, amount uint64, tools ...string) (*programScheduledRun, HarnessAgent) {
	t.Helper()
	start, _, _ := testScheduledExecution(t)
	start.Approval.Agents[0].Model = harnessTestModel
	start.Approval.Tools = tools
	start.Approval.RunBudget.Amount = amount
	start.Approval.MonthBudget.Amount = 2 * amount
	run := testScheduledSingleWorker(start)
	run.clock = world.clock
	if err := run.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(run.close)
	agent, err := world.harness.NewAgent(run.bind(t.Context()), &HarnessAgentSpec{Name: "entry", Program: &run.program,
		Model: harnessTestModel, Tools: tools})
	if err != nil {
		t.Fatal(err)
	}
	return run, agent
}

// A missed refresh cannot inherit an explicit Off on a replaced grant.
func TestScheduledExitRequiresMatchingReview(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	run, agent := testScheduledExitAgent(t, world, harnessRunBudgetTestWorstCase)
	before := run.refresh
	run.refresh = func(ctx context.Context) (*ProgramScheduledStart, error) {
		current, err := before(ctx)
		if err != nil {
			return nil, err
		}
		current.Approval.Agents[0].Reviewer = ProgramStandingReviewer{}
		return current, nil
	}
	log := harnessCollect(t, agent)
	world.router.script(harnessTextCall("not allowed"))
	if err := agent.PromptAs(run.bind(t.Context()), &HarnessOrigin{Kind: HarnessOriginSchedule, schedule: run}, "report", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, agent, log, HarnessStopCheckFailed)
	if len(world.router.made()) != 0 || world.runBudgets.holds() != 0 {
		t.Fatal("a changed grant authorized an unreviewed run")
	}
}

// A charged first call consumes the entire allowance. The next prompt
// ends the occurrence without dispatching or retaining a new hold.
func TestScheduledBudgetReachedStops(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	run, agent := testScheduledExitAgent(t, world, harnessRunBudgetTestWorstCase)
	log := harnessCollect(t, agent)
	world.router.script(harnessRunBudgetTextCall("first", harnessRunBudgetTestWorstCase), harnessTextCall("must not run"))
	for i, reason := range []string{HarnessStopEnded, HarnessStopError} {
		if err := agent.PromptAs(run.bind(t.Context()), &HarnessOrigin{Kind: HarnessOriginSchedule, schedule: run}, "report", nil); err != nil {
			t.Fatal(i, err)
		}
		events := waitHarnessTurnStop(t, agent, log, reason)
		if i == 1 {
			var message string
			events[len(events)-1].Decode("errorMessage", &message)
			if !harnessRunBudgetRefusal(message) {
				t.Fatal("unexpected terminal refusal", message)
			}
		}
	}
	// a run says once how it ended
	err := run.wait(t.Context())
	if !errors.Is(err, ErrProgramScheduledStopped) ||
		len(world.router.made()) != 1 || world.runBudgets.holds() != 0 ||
		world.runBudgets.room(run.root, harnessRunBudgetTestWorstCase) != 0 {
		t.Fatal("a refused turn changed the ledger or the run outcome", err)
	}
	if reason := programScheduleReasonOf(err); reason != ProgramScheduleReasonBudget {
		t.Fatal("the schedule doesn't learn that the budget is used up", reason)
	}
}

// A child whose own model's disclosure changed stops alone: its end starts the
// entry and names the disclosure (34.8, D-PAR-6), the entry's agent_wait names
// it too, and the entry finishes the occurrence. The entry's own refusal still
// ends it.
func TestScheduledChildDisclosureStopLeavesTheRunGoing(t *testing.T) {
	refused := &harnessScriptedCall{refuse: &InferError{Code: InferErrorDisclosureRequired, Reason: InferDisclosureReasonUnacknowledged,
		Model: harnessTestModel, DisclosureId: "inference:none", DisclosureVersion: 2, Message: "acknowledge first"}}
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	run, entry := testScheduledExitAgent(t, world, 10*harnessRunBudgetTestWorstCase, HarnessToolAgentWait)
	// the approval names the entry's model and disclosure for the child as well: a run whose terms are not its
	// approval's is refused whole
	start, err := run.refresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	helper := start.Approval.Agents[1]
	*helper = *start.Approval.Agents[0]
	helper.Name = "helper"
	run.models[helper.Name], run.reviewers[helper.Name], run.disclosures[helper.Name] = helper.Model, helper.Reviewer, *helper
	// a child's events reach its parent's listeners too, and this waits for the entry's own end
	log := &harnessEventLog{events: make(chan *HarnessEvent, 4096)}
	t.Cleanup(entry.Subscribe(func(event *HarnessEvent) {
		if event.Agent == entry.Id().String() {
			log.events <- event
		}
	}))
	t.Cleanup(func() {
		if t.Failed() {
			for i, request := range world.router.made() {
				words := []string{}
				for _, message := range request.Messages[max(0, len(request.Messages)-3):] {
					words = append(words, message.Text())
				}
				t.Logf("request %d of %s ends with %q", i+1, request.Model, words)
			}
		}
	})
	world.router.script(refused, harnessTextCall("The helper stopped. I'll see what is left."),
		harnessToolsCall([3]string{"wait", HarnessToolAgentWait, `{"agent":"helper"}`}),
		harnessTextCall("The helper stopped. Its half is left undone."), refused)
	child, err := world.harness.Launch(run.bind(t.Context()), entry.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel,
		Instructions: "read the other half"})
	if err != nil {
		t.Fatal(err)
	}
	if err := child.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, entry, log, HarnessStopEnded)
	if err := entry.PromptAs(run.bind(t.Context()), &HarnessOrigin{Kind: HarnessOriginSchedule, schedule: run}, "report", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, entry, log, HarnessStopEnded)
	if err := run.wait(t.Context()); err != nil {
		t.Fatal("a child's disclosure ended the occurrence", err)
	}
	requests := world.router.made()
	if len(requests) != 4 {
		t.Fatalf("got %d requests", len(requests))
	}
	for by, told := range map[string]string{
		"the child's end": harnessChildEndText(requests[1]),
		"agent_wait":      requests[3].Messages[len(requests[3].Messages)-1].Text(),
	} {
		if !strings.Contains(told, HarnessStopDisclosureRequired) || !strings.Contains(told, "disclosure inference:none version 2") {
			t.Fatalf("%s told the entry %q", by, told)
		}
	}
	other, alone := testScheduledExitAgent(t, world, 10*harnessRunBudgetTestWorstCase)
	log = harnessCollect(t, alone)
	origin := &HarnessOrigin{Kind: HarnessOriginSchedule, schedule: other}
	if err := alone.PromptAs(other.bind(t.Context()), origin, "report", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, alone, log, HarnessStopDisclosureRequired)
	if err := other.wait(t.Context()); !errors.Is(err, ErrProgramScheduledStopped) {
		t.Fatal("the entry's own disclosure did not stop the occurrence", err)
	}
}

// The taint from the real mail tool precedes both the journal's summary
// and its one local notice. No outward action or extra turn is needed.
func TestScheduledDigestRunsToTheEnd(t *testing.T) {
	mail := newTestHarnessMail(t, nil)
	messages := testHarnessMailSummaryMessages(t, mail)
	world := newTestHarnessMailSummaryWorld(t, mail)
	run, agent := testScheduledExitAgent(t, world, 2*harnessRunBudgetTestWorstCase, HarnessToolMailList)
	log := harnessCollect(t, agent)
	answer := "Review the newest message " + messages[0].Id + " this morning."
	world.router.script(harnessToolsCall([3]string{"list", HarnessToolMailList, `{"unread":true}`}), harnessTextCall(answer))
	if err := agent.PromptAs(run.bind(t.Context()), &HarnessOrigin{Kind: HarnessOriginSchedule, schedule: run}, "summarize unread mail", nil); err != nil {
		t.Fatal(err)
	}
	events := waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
	if err := run.wait(t.Context()); err != nil || !world.runs.Tainted(run.root) || len(world.router.made()) != 2 {
		t.Fatal("the digest did not complete as one tainted occurrence", err)
	}
	notices := 0
	for _, event := range events {
		if event.Type == HarnessEventCallParked {
			t.Fatal("the local summary paused")
		}
		if notice := event.MailSummary(); notice != nil {
			notices++
			if notice.Text != answer || !slices.Equal(notice.Cited, []string{messages[0].Id}) {
				t.Fatal("the notice does not match the completed digest")
			}
		}
	}
	world.journal.stateLock.Lock()
	defer world.journal.stateLock.Unlock()
	roots, summaries := 0, 0
	for _, node := range world.journal.runNodes[run.root] {
		if node.scheduleId != nil && *node.scheduleId == run.schedule && node.ProgramId != nil && *node.ProgramId == run.program {
			roots++
		}
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleAssistant && message.Text() == answer && node.Tainted {
			summaries++
		}
	}
	if roots != 1 || summaries != 1 || notices != 1 {
		t.Fatal("unexpected scheduled roots, tainted summaries or notices", roots, summaries, notices)
	}
}
