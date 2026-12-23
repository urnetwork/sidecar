//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The host boundary runs over a synthetic clock and a private in-memory
// occurrence. No provider, plan account or client is opened.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A run with drafts on names one model more than its approval has agents, and starts and proves itself like any other. A
// model that neither the agents nor the drafts account for still refuses both.
func TestScheduledHostTakesAnEvaluationsDrafts(t *testing.T) {
	for _, drafts := range []*ProgramTemplateDraftQuote{nil, {Model: "none-drafter", Label: string(ComputeLabelA1), ExtraNanoUsd: 1}} {
		start, _, clock := testScheduledExecution(t)
		device := NewId()
		start.Approval.Schedule.RunnerSidecarId = device
		start.Approval.Template = &ProgramTemplateApproval{Id: "evals", Drafts: drafts}
		origin := start.origin()
		origin.clock = clock
		origin.refresh = func(context.Context) (*ProgramScheduledStart, error) { return start, nil }
		ctx := origin.bind(t.Context())
		agents := []string{}
		host := &ProgramScheduleHost{CheckModel: func(ctx context.Context, model ProgramScheduledModel) error {
			agents = append(agents, model.Agent)
			return nil
		}}
		current := func() bool { return true }
		if err := host.preflight(ctx, start, device, current); err != nil || len(agents) != len(start.Approval.Agents) {
			t.Fatalf("with the drafts %+v a run of %d agents asked about %v: %v", drafts, len(start.Approval.Agents), agents, err)
		}
		if !origin.currentInference(ctx) {
			t.Fatalf("with the drafts %+v the run can't prove its approval", drafts)
		}
		origin.models["unnamed"] = "none-drafter"
		if err := host.preflight(ctx, start, device, current); !errors.Is(err, ErrProgramScheduleRefused) || origin.currentInference(ctx) {
			t.Fatalf("with the drafts %+v a run took a model its approval doesn't name: %v", drafts, err)
		}
	}
}

// Every model, including a child, must match the signed selection.
// A terminal refusal cannot disclose the provider's opaque error.
func TestScheduledHostChecksEachApprovedModel(t *testing.T) {
	start, origin, _ := testScheduledExecution(t)
	device := NewId()
	start.Approval.Schedule.RunnerSidecarId = device
	current := func() bool { return true }
	ctx := origin.bind(t.Context())
	host := &ProgramScheduleHost{}
	if err := host.preflight(ctx, start, device, current); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal("missing eligibility source", err)
	}
	selected := []ProgramScheduledModel{}
	host.CheckModel = func(ctx context.Context, model ProgramScheduledModel) error {
		selected = append(selected, model)
		return ctx.Err()
	}
	if err := host.preflight(ctx, start, device, current); err != nil || len(selected) != 2 {
		t.Fatal("model eligibility", selected, err)
	}
	for i, model := range selected {
		agent := start.Approval.Agents[i]
		if model.Agent != agent.Name || model.Model != agent.Model || model.Label != agent.Label ||
			model.ProgramId != origin.program || model.ScheduleId != origin.schedule || model.ApprovalId != origin.approval || model.RunId != origin.root {
			t.Fatal("not the approved model", model)
		}
	}
	if err := host.preflight(ctx, start, NewId(), current); !errors.Is(err, ErrProgramScheduleRefused) || len(selected) != 2 {
		t.Fatal("changed runner reached eligibility", selected, err)
	}
	if err := host.preflight(t.Context(), start, device, current); !errors.Is(err, ErrProgramScheduleRefused) || len(selected) != 2 {
		t.Fatal("unbound claim reached eligibility", selected, err)
	}
	ended := errors.New("opaque source failure")
	host.CheckModel = func(ctx context.Context, model ProgramScheduledModel) error {
		if model.Agent == "helper" {
			return ended
		}
		return nil
	}
	err := host.preflight(ctx, start, device, current)
	var refusal *ProgramRunRefusedError
	if !errors.As(err, &refusal) || refusal.Agent != "helper" || refusal.Code != ProgramRunRefusedModel ||
		!errors.Is(err, ended) || strings.Contains(err.Error(), ended.Error()) {
		t.Fatal("missing personal terminal notice or raw source exposed", err)
	}
}

// The eligibility callback can wait. Recheck the owner and inclusive
// end of the runner's window after it returns.
func TestScheduledHostChangesDuringEligibility(t *testing.T) {
	start, origin, clock := testScheduledExecution(t)
	device := NewId()
	start.Approval.Schedule.RunnerSidecarId = device
	ctx := origin.bind(t.Context())
	active := true
	current := func() bool { return active }
	calls := 0
	host := &ProgramScheduleHost{CheckModel: func(context.Context, ProgramScheduledModel) error {
		calls++
		active = false
		return nil
	}}
	if err := host.preflight(ctx, start, device, current); !errors.Is(err, ErrProgramScheduleRefused) || calls != 1 {
		t.Fatal("continued after owner loss", calls, err)
	}
	active = true
	host.CheckModel = func(context.Context, ProgramScheduledModel) error {
		calls++
		clock.Advance(4 * time.Hour)
		return nil
	}
	if err := host.preflight(ctx, start, device, current); !errors.Is(err, context.DeadlineExceeded) || calls != 2 {
		t.Fatal("ignored window while waiting", calls, err)
	}
}

// Only a live generation with at least one actual worker keeps the
// daemon active. Replacement, closure and a closed client end it.
func TestScheduledHostGenerationAndIdle(t *testing.T) {
	component := &programScheduleComponent{network: NewId()}
	if err := component.Attach(&SidecarEnv{Ctx: t.Context(), Identity: &SidecarIdentity{NetworkId: NewId()}}); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal("accepted a different generation", err)
	}
	first, err := component.replace(t.Context())
	if err != nil || component.Active() {
		t.Fatal("empty watcher held daemon", err)
	}
	first.count.Add(1)
	if !component.Active() {
		t.Fatal("timer did not hold daemon")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	next, err := component.replace(ctx)
	if err != nil || first.ctx.Err() == nil || component.Active() {
		t.Fatal("old generation retained", err)
	}
	next.count.Add(1)
	cancel()
	if component.Active() || next.ctx.Err() == nil {
		t.Fatal("lost client still active")
	}
	component.Close()
	component.Close()
	if _, err := component.replace(t.Context()); !errors.Is(err, ErrSidecarClosed) {
		t.Fatal("reopened closed component", err)
	}
}

// A daemon whose schedules cannot be read yet looks again by itself, tells the person once, and stops with its
// generation.
func TestScheduledHostLooksAgainForItsSchedules(t *testing.T) {
	core, _, _, _ := newTestDaemonMemberTeamScope(t)
	clock := newHarnessTestClock()
	core.settings.Clock = clock
	interval := DefaultProgramSettings().ScheduleReadRetryInterval
	notices := make(chan ProgramScheduleNotice, 4)
	component := &programScheduleComponent{
		lifetime: t.Context(), network: core.Identity().NetworkId, local: core, hosted: func() bool { return true },
		host: ProgramScheduleHost{Report: func(notice ProgramScheduleNotice) { notices <- notice }},
	}
	generation, err := component.replace(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		component.watch(generation, core.Identity())
	}()
	if notice := <-notices; !errors.Is(notice.Err, ErrProgramScheduleRefused) {
		t.Fatalf("the schedules' first read came to %+v", notice)
	}
	for range 4 {
		if err := clock.AwaitTimers(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
		clock.Advance(interval)
	}
	if len(notices) != 0 {
		t.Fatal("the person heard of the same failure again")
	}
	component.Close()
	<-ended
}
