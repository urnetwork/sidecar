//go:build !ios_extension && !sidecar_http && !js

// An accepted speculative read can finish before or after its parent turn chooses its route.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The prompt covers a finished job until its decision. The job covers an accepted call after the prompt ends.
// Either order must wake the agent only once, even if the same decision is seen again.
func TestHarnessJobScheduledEarlyRead(t *testing.T) {
	for _, order := range []string{"finish-first", "accept-first"} {
		testHarnessJobScheduledEarlyOrder(t, order)
	}
}

// Run one ordering under its own deadline and wait for the scheduled job to finish.
func testHarnessJobScheduledEarlyOrder(t *testing.T, order string) {
	t.Helper()
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	schedule := &programScheduledRun{root: agent.run.Id(), clock: world.clock,
		life: programScheduledExecution{started: true, changed: make(chan struct{}, 1)}}
	agent.run.schedule = schedule
	world.router.script(harnessTextCall("Read received."))
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(30*time.Second))
	defer cancel()
	if _, err := agent.startRun(); err != nil {
		t.Fatal(err)
	}
	early := &harnessEarlyRead{entryId: NewHarnessPiEntryId()}
	call := &HarnessPiToolCall{Id: "read", Name: "check", Arguments: []byte("{}")}
	job := &harnessJob{agent: agent, early: early, call: call, background: true, cancel: cancel,
		ready: make(chan struct{}), done: make(chan struct{}), foreground: make(chan *harnessCallResult, 1)}
	if err := job.begin(ctx); err != nil {
		t.Fatal(err)
	}
	result := &harnessCallResult{toolCall: call, keep: true, text: "finished"}
	wantPending := func(n int) {
		t.Helper()
		schedule.life.stateLock.Lock()
		defer schedule.life.stateLock.Unlock()
		if schedule.life.closed || schedule.life.outcome != nil || schedule.life.pending != n {
			t.Fatalf("pending %d, closed %t, outcome %v, want %d open", schedule.life.pending,
				schedule.life.closed, schedule.life.outcome, n)
		}
	}
	wantPending(2)
	agent.stateLock.Lock()
	agent.lastStopReason = HarnessStopEnded
	agent.stateLock.Unlock()
	if order == "finish-first" {
		job.finish(result)
		wantPending(1)
		early.routeJob(nil, harnessEarlyAccepted)
		early.routeJob(nil, harnessEarlyAccepted)
		agent.stateLock.Lock()
		queued := len(agent.steering) == 1 && agent.steering[0].wake && agent.steering[0].job == job.id
		agent.stateLock.Unlock()
		if !queued {
			t.Fatal("the accepted reply must wake its parent exactly once")
		}
		agent.endRun()
	} else {
		early.routeJob(nil, harnessEarlyAccepted)
		agent.endRun()
		wantPending(1)
		job.finish(result)
		early.routeJob(nil, harnessEarlyAccepted)
	}
	if err := schedule.wait(ctx); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()
	if len(requests) != 1 || requests[0].AgentId == nil || *requests[0].AgentId != agent.id {
		t.Fatalf("expected one turn on the originating agent, got %d", len(requests))
	}
	if err := schedule.enter(); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("settled occurrence revived with %v", err)
	}
}
