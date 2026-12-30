//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The external fixture owns the synthetic login and provider. This
// side owns the private claim, native agent, policy and two clocks.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Supply a new occurrence for each clock without granting the caller
// any direct access to an active scheduler or sign-in credentials.
func testScheduledPlanOccurrence(t *testing.T, model string) (*ProgramScheduledStart, *programScheduledRun, *harnessTestClock) {
	t.Helper()
	start, _, clock := testScheduledExecution(t)
	start.Approval.Schedule.RunnerSidecarId = NewId()
	start.Approval.Tools = nil
	program := testRunProgram(true)
	program.Agents[0].Spec.Model = model
	if err := programPlanSelections(program, nil, RecordSourceApprover, map[string]string{program.Entry: model}); err != nil {
		t.Fatal(err)
	}
	if err := checkProgramPlans(program); err != nil {
		t.Fatal(err)
	}
	manifest, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	start.Version.Program = program
	start.Approval.Schedule.ProgramId = program.Id
	start.Approval.Schedule.ManifestSha256 = manifest
	for i, agent := range program.Agents {
		start.Approval.Agents[i].Name = agent.Spec.Name
		start.Approval.Agents[i].Model = agent.Spec.Model
	}
	approved := start.Approval.Agents[0]
	approved.Model, approved.DisclosureId, approved.DisclosureVersion = model, PlanDisclosureId(PlanIdGrok), 2
	run := start.origin()
	run.clock = clock
	run.refresh = func(context.Context) (*ProgramScheduledStart, error) {
		return start, checkProgramPlans(start.Version.Program)
	}
	return start, run, clock
}

// A previous personal acknowledgment can cover an exact standing
// selection only until its own grace ends. The claim never gets grace.
func (self *PlanRouterForTest) testStandingPlanPreflight(t *testing.T, model string) {
	t.Helper()
	start, run, clock := testScheduledPlanOccurrence(t, model)
	ctx := run.modelContext(t.Context(), model)
	id := PlanDisclosureId(PlanIdGrok)
	current := self.world.policy.policy.Disclosure(id)
	if current == nil || current.Version != 1 {
		t.Fatal("missing fixture plan disclosure")
	}
	current.Version, current.GraceDays, current.SinceMs = 2, 1, testInferDisclosureSince.UnixMilli()
	end := testInferDisclosureSince.Add(24 * time.Hour)
	self.world.policy.setNow(end.Add(-time.Millisecond))
	check := func(want bool) {
		t.Helper()
		err := self.Check(ctx, &InferRequest{Model: model})
		if want {
			if err != nil {
				t.Fatal("eligible plan preflight", err)
			}
		} else if InferErrorCodeOf(err) != InferErrorDisclosureRequired {
			t.Fatalf("uncovered plan preflight returned %v", err)
		}
	}
	check(true)
	approved := start.Approval.Agents[0]
	approved.DisclosureVersion = 1
	check(false)
	approved.DisclosureVersion = 2
	approved.DisclosureId = PlanDisclosureId(PlanIdChatGpt)
	check(false)
	approved.DisclosureId = id
	self.world.acks.scope = InferAcknowledgmentNetwork
	check(false)
	self.world.acks.scope = InferAcknowledgmentSponsor
	check(true)
	self.world.acks.scope = InferAcknowledgmentPerson
	current.GraceDays = 0
	check(false)
	current.GraceDays = 1
	self.world.policy.setNow(end)
	check(false)
	self.world.acks.acknowledge(id, 2)
	check(true)
	clock.Advance(4*time.Hour - time.Millisecond)
	check(true)
	clock.Advance(time.Millisecond)
	check(false)
}

// A schedule's call uses the plan only once the person allowed work that nobody started (DESIGN-COMPUTE §30.7): request is
// refused as that until they do, here on the login itself, as PlanEnd.SetBackground does.
func (self *PlanRouterForTest) allowBackground(ctx context.Context, t *testing.T, request *InferRequest) {
	t.Helper()
	failure := &InferError{}
	if events, err := self.Infer(ctx, request); events != nil || !errors.As(err, &failure) || failure.Reason != planBackgroundReason {
		t.Fatalf("a plan nobody allowed for a schedule answered %v", err)
	}
	store, err := self.world.router.remotePaths.paths[InferCatalogKindPlan].(*planPath).store()
	if err != nil {
		t.Fatal(err)
	}
	login, err := store.Get(ctx, PlanIdGrok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, login.RepoId, func(connection *Connection) (*Connection, error) {
		connection.Plan.Background = true
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Bind a native agent on the real plan router. An earlier preflight or
// an attached person cannot replace the current signed standing terms.
func (self *PlanRouterForTest) ScheduledPlanCall(t *testing.T, request *InferRequest) context.Context {
	t.Helper()
	self.testStandingPlanPreflight(t, request.Model)
	start, run, _ := testScheduledPlanOccurrence(t, request.Model)
	ctx := run.modelContext(t.Context(), request.Model)
	harness := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Router: self.InferRouter})
	if err := run.begin(start, DefaultProgramSettings()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(run.close)
	program := start.Version.Program
	spec := program.Agents[0].Spec
	spec.Program = &run.program
	agent, err := harness.harness.startAgent(run.bind(t.Context()), &spec, &harnessAgentStart{programPlans: programPlanModels(program)})
	if err != nil {
		t.Fatal(err)
	}
	agent.Run().bindInferRequest(request)
	self.world.asker.attached[run.root] = true
	self.allowBackground(ctx, t, request)
	denied := func(req *InferRequest) {
		t.Helper()
		events, err := self.Infer(ctx, req)
		if events != nil || InferErrorCodeOf(err) != InferErrorDisclosureRequired {
			t.Fatalf("uncovered plan dispatch returned %v", err)
		}
	}
	changed := *request
	changed.RunId, changed.AgentId = nil, nil
	denied(&changed)
	changed = *request
	other := NewId()
	changed.AgentId = &other
	denied(&changed)
	approved := start.Approval.Agents[0]
	approved.DisclosureVersion = 1
	denied(request)
	approved.DisclosureVersion = 2
	self.world.acks.acknowledge(approved.DisclosureId, 1)
	denied(request)
	self.world.policy.setNow(testInferDisclosureSince.Add(24*time.Hour - time.Millisecond))
	if len(self.world.asker.asked()) != 0 {
		t.Fatal("a scheduled plan asked an attached person")
	}
	return ctx
}
