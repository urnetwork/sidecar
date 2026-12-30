//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// An attached session's run at its deadline (harness_attached_deadline.go).

import (
	"context"
	"testing"
	"time"
)

// DUE-9. A later run in an attached session is stopped once, at the deadline
// as the person last moved it. A first-pass run and another tool's answer
// have no such limit.
func TestAttachedRunStopsAtDeadline(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	stopped := make(chan struct{}, 2)
	agent.limitAttachedRun(func(context.Context) error {
		stopped <- struct{}{}
		return errAttachedStale
	})
	if _, err := agent.changeDeadline(world.clock.Now(), HarnessDeadlineChange{Extend: time.Minute}); err != nil {
		t.Fatal(err)
	}
	due := agent.deadlineSnapshot(world.clock.Now()).Due
	world.clock.Advance(due.Add(-time.Second).Sub(world.clock.Now()))
	select {
	case <-stopped:
		t.Fatal("the run was stopped before the moved deadline")
	default:
	}
	world.clock.Advance(time.Second)
	select {
	case <-stopped:
	case <-t.Context().Done():
		t.Fatal("the run went on past the deadline")
	}
	world.clock.Advance(time.Hour)
	select {
	case <-stopped:
		t.Fatal("the run was stopped twice")
	default:
	}

	started := &AgentsToolAnswer{Data: &attachedStartResult{Run: "run"}}
	limits := func() int {
		agent.deadline.lock.Lock()
		defer agent.deadline.lock.Unlock()
		return len(agent.deadline.actions)
	}
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	timer := agent.watchLater(func() {})
	for _, item := range []struct {
		name  string
		tool  string
		later bool
		limit int
	}{
		{name: "a first-pass run", tool: "harness_run", limit: 1},
		{name: "a steer", tool: "harness_run_steer", later: true, limit: 1},
		{name: "a later run", tool: "harness_run", later: true, limit: 2},
	} {
		call := &HarnessCall{agent: agent}
		if item.later {
			call.timer = timer
		}
		(&harnessAgentsTool{spec: &AgentToolSpec{Name: item.tool}}).limitLaterRun(call, started)
		if got := limits(); got != item.limit {
			t.Errorf("%s: %d limits, not %d", item.name, got, item.limit)
		}
	}
}

// DUE-9. The tool sets the limit itself as it answers with a later run that
// started, so no such run goes on past the deadline for want of its stop.
func TestAttachedLaterRunIsLimitedByItsTool(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	thread, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: agent.run, AgentName: "fix", Profile: HarnessProfileLocal, ToolCallId: "later", ToolName: "harness_run"})
	call.agent, call.timer = agent, agent.watchLater(func() {})
	// the person approved the run's start, which landed
	call.agentSend = &AgentTaintedSend{prepared: &agentPreparedSend{message: &AgentMessage{Thread: thread}}}
	call.outcome = &SidecarOutcome{State: ApprovalOutcomeDone}
	limits := func() int {
		agent.deadline.lock.Lock()
		defer agent.deadline.lock.Unlock()
		return len(agent.deadline.actions)
	}
	before := limits()
	tool := &harnessAgentsTool{spec: &AgentToolSpec{Name: "harness_run"}}
	result, err := tool.Execute(context.WithValue(t.Context(), harnessCallContextKey{}, call), "later", nil, nil)
	if err != nil || result.Text != "run "+ToolIdTextOf(thread.String()) {
		t.Fatalf("the later run answered %+v, %v", result, err)
	}
	if got := limits(); got != before+1 {
		t.Fatalf("a later run that started has %d limits, not one", got-before)
	}
}
