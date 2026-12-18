//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise real placement, the native parent queue and controlled
// settlement with no daemon, host credentials or external model.
package sidecar

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A fake transport with a test-controlled completion.
type testPlacedChild struct {
	finish   func()
	read     func()
	canceled chan struct{}
}

// The fake remote ran the declared check.
func (self *testPlacedChild) Checked() bool { return true }

// Only the placement's cancellation callback owns this channel.
func (self *testPlacedChild) Cancel() { close(self.canceled) }

// The test drives completion independently from the turn.
func (self *testPlacedChild) onDone(settled func()) { self.finish = settled }

// Simulate a change to the authenticated session during the reply.
func (self *testPlacedChild) parentAnswer(ctx context.Context) (*HarnessOrigin, string, error) {
	if self.read != nil {
		self.read()
	}
	return HarnessRunOrigin(Id{3}, Id{4}, false), "signed answer", nil
}

// A real work_plan tool is the entire signed ceiling for the step.
// The local CPU is fully occupied, so the independent short work can move.
func testHarnessPortableStep(t *testing.T) (*harnessAgent, *testPlacedChild, *bool) {
	t.Helper()
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	local, remote := testHarnessHostSample(world.clock, Id{1}), testHarnessHostSample(world.clock, Id{2})
	local.Load = 1
	pool := testHarnessHostPool(t, world.clock, &local, &remote).hosts
	world.harness.hosts = pool
	now := world.clock.Now()
	agent.startDeadline(&harnessInput{requested: now, text: "in 20 minutes", origin: HarnessPersonOrigin()})
	wrap := agent.deadlineSnapshot(now).WrapAt
	child := &testPlacedChild{canceled: make(chan struct{})}
	allowed := true
	source := pool.sources[remote.SidecarId]
	source.Enclave = agent.profile == HarnessProfileEnclave
	source.Allowed = func(ctx context.Context) bool { return allowed && ctx.Err() == nil }
	source.launch = func(ctx context.Context, parent *harnessAgent, spec *HarnessLaunchSpec) (harnessPlacedChild, error) {
		if parent != agent || !spec.Deadline.Equal(wrap) || wrap.IsZero() || ctx.Err() != nil {
			t.Fatalf("launch escaped parent or deadline: %+v", spec)
		}
		return child, nil
	}
	pool.sources[source.SidecarId] = source
	pool.hosts[source.SidecarId].source = source
	ctx, err := agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		agent.stateLock.Lock()
		agent.steering = nil
		agent.stateLock.Unlock()
		agent.endRun()
	})
	step := AgentWorkStep{Id: "answer", Title: "Compare", Estimate: 1, Agent: &AgentWorkLaunch{Model: "model", Instructions: "Compare", Tools: []string{AgentToolWorkPlan}}}
	receipt := &harnessStepReceipt{Goal: 1, Step: step.Id, State: AgentWorkDoing, Launch: "checked"}
	spec := &HarnessLaunchSpec{Name: "step-checked", Model: step.Agent.Model, Instructions: step.Agent.Instructions, Tools: step.Agent.Tools}
	for _, pinned := range []AgentWorkStep{
		{Id: step.Id, Agent: step.Agent, Makes: []string{"answer.txt"}},
		{Id: step.Id, Agent: step.Agent, After: []string{"local"}},
		{Id: step.Id, Agent: &AgentWorkLaunch{Workspace: "branch", Tools: step.Agent.Tools}},
		{Id: step.Id, Agent: &AgentWorkLaunch{Tools: []string{"bash"}}},
		{Id: step.Id, Agent: &AgentWorkLaunch{}},
	} {
		if agent.portableStep(pinned) {
			t.Fatalf("moved pinned step %v", pinned)
		}
	}
	if placed, err := agent.placeStep(ctx, receipt, step, spec); err != nil || !placed || child.finish == nil || len(pool.hosts[source.SidecarId].active) != 1 {
		t.Fatalf("placement failed: placed=%v err=%v", placed, err)
	}
	return agent, child, &allowed
}

// DUE-19. The authenticated parent queue owns a terminal receipt exactly
// once. Workspace work cannot piggyback on the permitted launch.
func TestHarnessHostsPlaceIndependentStep(t *testing.T) {
	agent, child, _ := testHarnessPortableStep(t)
	child.finish()
	child.finish()
	if len(agent.steering) != 1 || agent.steering[0].step.State != AgentWorkDone || !strings.Contains(agent.steering[0].text, "signed answer") ||
		len(agent.harness.hosts.hosts[Id{2}].active) != 0 {
		t.Fatal("the checked child did not release its lease or settle exactly once")
	}
}

// A revoked session may report failure, never its answer.
func TestHarnessHostsPlacedStepRevoked(t *testing.T) {
	agent, child, allowed := testHarnessPortableStep(t)
	child.read = func() { *allowed = false }
	child.finish()
	if len(agent.steering) != 1 || agent.steering[0].step.State != AgentWorkFailed || strings.Contains(agent.steering[0].text, "signed answer") {
		t.Fatal("revoked answer crossed the host boundary")
	}
}

// Shrinking the parent's deadline reaches an already admitted remote
// child before its previous timer and defeats a racing successful answer.
func TestHarnessHostsPlacedStepWrap(t *testing.T) {
	agent, child, _ := testHarnessPortableStep(t)
	clock := agent.harness.clock.(*harnessTestClock)
	now := clock.Now()
	state := &agent.deadline
	state.lock.Lock()
	reading := state.current
	reading.Due = now.Add(5 * time.Minute)
	agent.setDeadlineWithLock(reading, now)
	wrap := state.current.WrapAt
	state.lock.Unlock()
	if !wrap.Before(now.Add(5 * time.Minute)) {
		t.Fatal("no wrap-up")
	}
	clock.Advance(max(0, wrap.Sub(now)))
	select {
	case <-child.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("the shortened clock did not stop the child")
	}
	child.finish()
	if len(agent.steering) != 1 || agent.steering[0].step.State != AgentWorkFailed {
		t.Fatal("expired child delivered")
	}
}
