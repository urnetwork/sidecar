//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// What the person's other devices read once a plan sets its run's time (harness_deadline_plan.go).

import (
	"context"
	"testing"
	"time"
)

// A plan that proposes its run's time moves the time of the run's children too, and the status of a child that waits tells
// it with the next write the minute gate lets through.
func TestHarnessPlanProposalReachesTheChildsStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	env := newTestAgentStatusEnv(t)
	world := newHarnessTestWorld(t, nil, nil, nil)
	world.harness.skill = NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{
		Client:       func() (*AgentsClient, error) { return env.laptop, nil },
		StatusWriter: func() (*AgentStatusWriter, error) { return env.writer, nil },
		Harness:      "ur test",
	})
	parent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	child := world.agent(t, &HarnessAgentSpec{Name: "helper"}).(*harnessAgent)
	child.parent = parent
	start := world.clock.Now()
	for _, agent := range []*harnessAgent{parent, child} {
		agent.startDeadline(&harnessInput{requested: start, text: "Sort the notes", origin: HarnessPersonOrigin()})
	}
	due := func() time.Time {
		t.Helper()
		select {
		case written := <-env.written:
			if written.err != nil || written.name != "helper" {
				t.Fatalf("the status write: %+v", written)
			}
		case <-ctx.Done():
			t.Fatal("no status was written")
		}
		read, err := env.phone.Status(ctx, "helper")
		if err != nil || read.Status == nil || read.Status.RunId != child.run.Id() {
			t.Fatalf("the other device reads %+v: %v", read, err)
		}
		return read.Status.Deadline
	}
	agentsHarnessTurnHook.noteMeasured(child, nil)
	before := parent.deadlineSnapshot(start).WrapAt
	if got := due(); before.IsZero() || !got.Equal(before) {
		t.Fatalf("the child is due %v, want %v", got, before)
	}
	update := &agentWorkUpdate{
		Plan:   &AgentWorkPlan{Goal: "Sort notes", Steps: []AgentWorkStep{{Id: "sort", Title: "File notes", State: AgentWorkDoing, Estimate: 12, Makes: []string{"folders"}}}},
		Intent: &agentWorkIntent{Done: "Notes are in folders", FirstPass: []string{"sort"}, Deadline: "propose", Estimate: 12},
	}
	if _, err := parent.run.work.apply(ctx, "plan", update, start, world.harness.workSettings()); err != nil {
		t.Fatal(err)
	}
	parent.acceptDeadlinePlan(start)
	reading := parent.deadlineSnapshot(start)
	if reading.Source != HarnessDeadlineProposal || !reading.WrapAt.Before(before) {
		t.Fatalf("the plan set %+v, and the run was to wrap up at %v", reading, before)
	}
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	if got := due(); !got.Equal(reading.WrapAt) {
		t.Fatalf("after the plan the child is due %v, want %v", got, reading.WrapAt)
	}
}
