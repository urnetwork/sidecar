//go:build !ios_extension && !sidecar_http && !js

// The scheduler keeps an occurrence alive across the transition from
// background execution to a prompt carrying that job's completion.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A pending job remains a reservation after the parent turn's end. The
// completion wakes that same agent, then the last prompt settles the run.
func TestHarnessJobScheduledDelivery(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	schedule := &programScheduledRun{root: agent.run.Id(), clock: world.clock,
		life: programScheduledExecution{started: true, changed: make(chan struct{}, 1)}}
	agent.run.schedule = schedule
	world.router.script(harnessTextCall("Job received."))
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(30*time.Second))
	defer cancel()
	turn, err := agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	call := &HarnessPiToolCall{Id: "scheduled", Name: "check", Arguments: []byte("{}")}
	answer := agent.runJobCall(turn, call, true, func(jobCtx context.Context, job *harnessJob) *harnessCallResult {
		if err := job.begin(jobCtx); err != nil {
			return &harnessCallResult{toolCall: call, isError: true, text: err.Error()}
		}
		select {
		case <-release:
			return &harnessCallResult{toolCall: call, keep: true, text: "finished"}
		case <-ctx.Done():
			return &harnessCallResult{toolCall: call, isError: true, text: ctx.Err().Error()}
		case <-jobCtx.Done():
			return &harnessCallResult{toolCall: call, isError: true, text: jobCtx.Err().Error()}
		}
	})
	agent.stateLock.Lock()
	agent.lastStopReason = HarnessStopEnded
	agent.stateLock.Unlock()
	agent.endRun()
	if answer == nil || answer.isError {
		t.Fatalf("background admission failed: %+v", answer)
	}
	schedule.life.stateLock.Lock()
	remaining := schedule.life.pending
	schedule.life.stateLock.Unlock()
	if remaining != 1 {
		t.Fatalf("got %d reservations after the parent settled, want one for the job", remaining)
	}
	close(release)
	if err := schedule.wait(ctx); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()
	if len(requests) != 1 || requests[0].AgentId == nil || *requests[0].AgentId != agent.id {
		t.Fatalf("completion delivered to %d model turns, expected one for its own agent", len(requests))
	}
	if err := schedule.enter(); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("settled occurrence revived: %v", err)
	}
}

// A closed occurrence rejects new jobs without consuming a slot or
// acquiring a second reservation for an already released operation.
func TestHarnessJobScheduledRefusal(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	schedule := &programScheduledRun{root: agent.run.Id(), clock: world.clock,
		life: programScheduledExecution{started: true, closed: true, changed: make(chan struct{}, 1)}}
	agent.run.schedule = schedule
	job := &harnessJob{agent: agent, background: true, call: &HarnessPiToolCall{Id: "settled", Name: "check"},
		ready: make(chan struct{}), done: make(chan struct{}), foreground: make(chan *harnessCallResult, 1)}
	if err := job.begin(t.Context()); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("closed occurrence admitted a job: %v", err)
	}
	job.finish(&harnessCallResult{toolCall: job.call, isError: true, text: "refused"})
	if schedule.life.pending != 0 || schedule.life.outcome != nil || agent.jobs.active != 0 || len(agent.jobs.queued) != 0 || job.id != "" {
		t.Fatal("refusal changed scheduling state")
	}
}
