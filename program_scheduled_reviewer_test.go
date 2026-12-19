//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A signed reviewer can check one agent's result with its own exact
// model. Nothing in the worker grants that choice to its ordinary turns.
func TestScheduledReviewerBinding(t *testing.T) {
	const worker = "engy-glm-5.2-off"
	const reviewer = "engy-deepseek-v4.1-flash-off"
	world := newTestInferCheckWorld(t, nil)
	start, _, clock := testScheduledExecution(t)
	start.Approval.Schedule.RunnerSidecarId = NewId()
	row := start.Approval.Agents[0]
	row.Model = worker
	row.DisclosureVersion = 2
	row.Reviewer = ProgramStandingReviewer{Choice: "named", Model: reviewer, Label: "none", DisclosureId: "inference:engy", DisclosureVersion: 2, WorstCaseNanoUsd: 6}
	start.Approval.Tools = nil
	start.Version.Program = &Program{Id: start.Approval.Schedule.ProgramId, Description: "Prepare a status note.", Agents: []ProgramAgent{{Spec: HarnessAgentSpec{Name: row.Name, Model: worker, Instructions: "Check Tuesday's report."}}}}
	origin := start.origin()
	origin.clock = clock
	origin.refresh = func(ctx context.Context) (*ProgramScheduledStart, error) { return start, nil }
	harness := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Router: world.router})
	if err := origin.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(origin.close)
	created, err := harness.harness.NewAgent(origin.bind(t.Context()), &HarnessAgentSpec{Name: row.Name, Program: &origin.program, Model: worker})
	if err != nil {
		t.Fatal(err)
	}
	agent := created.(*harnessAgent)
	if agent.reviewStart.schedule != "Check Tuesday's report." || agent.reviewStart.goal != "Prepare a status note." || agent.reviewStart.standing == nil {
		t.Fatal("signed review setup did not reach the agent")
	}
	claim := agent.reviewStart.standing
	ctx := origin.modelContext(t.Context(), worker)
	selected, err := claim.bind(ctx, claim.card)
	if err != nil {
		t.Fatal(err)
	}
	request := testInferRequest(reviewer, "")
	request.ToolChoice = "none"
	agent.run.bindInferRequest(request)
	denied := func(ctx context.Context, r *InferRequest) {
		t.Helper()
		testInferDisclosureRequired(t, world.router.Check(ctx, r), InferDisclosureReasonUnacknowledged)
	}
	denied(ctx, request)
	denied(origin.modelContext(selected, worker), request)
	denied(selected, &InferRequest{Model: reviewer})
	if _, err := origin.reviewAppointment(row.Name, worker).bind(ctx, claim.card); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal("a second instance borrowed this appointment")
	}
	if _, err := claim.bind(testScheduledOrigin().origin().bind(t.Context()), claim.card); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal("a different origin borrowed this appointment")
	}
	for _, change := range []func(*InferRequest){
		func(r *InferRequest) { id := NewId(); r.AgentId = &id },
		func(r *InferRequest) { id := NewId(); r.RunId = &id },
		func(r *InferRequest) { r.Model = worker },
		func(r *InferRequest) { r.Binding = &InferBinding{GrantId: NewId(), Handle: "test-binding"} },
	} {
		next := *request
		change(&next)
		denied(selected, &next)
	}
	checked := 0
	origin.refresh = func(inner context.Context) (*ProgramScheduledStart, error) {
		checked++
		if inner.Value(programScheduledReviewRefreshKey{}) != origin || checked > 5 {
			t.Fatal("unbounded or unscoped activation check")
		}
		quote := origin.role(row.Name).context(inner)
		if err := world.router.Check(quote, &InferRequest{Model: reviewer}); err != nil {
			t.Fatal("exact inner quote", err)
		}
		if events, err := world.router.Infer(quote, request); err == nil || events != nil {
			t.Fatal("inner quote became dispatch")
		}
		return start, nil
	}
	if err := world.router.Check(selected, request); err != nil {
		t.Fatal("registered reviewer preflight", err)
	}
	events, err := world.router.Infer(selected, request)
	if err != nil {
		t.Fatal(err)
	}
	all := testInferDrain(t, events)
	if len(all) == 0 || all[len(all)-1].Kind != InferEventEnd || checked < 2 {
		t.Fatal("the reviewer did not finish after independent checks")
	}
	origin.refresh = func(ctx context.Context) (*ProgramScheduledStart, error) { return start, nil }
	original := row.Reviewer
	for _, change := range []func(*ProgramStandingReviewer){
		func(c *ProgramStandingReviewer) { c.DisclosureVersion++ },
		func(c *ProgramStandingReviewer) { c.WorstCaseNanoUsd++ },
		func(c *ProgramStandingReviewer) { c.Model = worker },
		func(c *ProgramStandingReviewer) { c.SameFamily = true },
		func(c *ProgramStandingReviewer) { *c = ProgramStandingReviewer{} },
	} {
		row.Reviewer = original
		change(&row.Reviewer)
		denied(selected, request)
	}
	row.Reviewer = original
	origin.close()
	denied(selected, request)
	if world.dispatched() != 1 || len(world.asker.asked()) != 0 {
		t.Fatal("an unrelated call reached a provider or person")
	}
}
