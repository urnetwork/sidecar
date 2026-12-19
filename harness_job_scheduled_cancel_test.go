//go:build !ios_extension && !sidecar_http && !js

// A queued job stays part of its scheduled occurrence during cancellation.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Cancel at the registered slot wait. Finishing this call must release its
// reservation and leave capacity held by the other worker untouched.
func TestHarnessJobScheduledQueueCancel(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.JobConcurrentCount = 1
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: settings})
	agent := world.agent(t, nil).(*harnessAgent)
	schedule := &programScheduledRun{root: agent.run.Id(), clock: world.clock,
		life: programScheduledExecution{started: true, changed: make(chan struct{}, 1)}}
	agent.run.schedule = schedule
	world.router.script(harnessTextCall("Canceled."))
	agent.jobs.stateLock.Lock()
	agent.jobs.active = 1
	agent.jobs.stateLock.Unlock()
	log := harnessCollect(t, agent)
	guard, stop := context.WithTimeout(t.Context(), ScaledForTest(30*time.Second))
	defer stop()
	ctx, cancel := context.WithCancel(guard)
	defer cancel()
	job := &harnessJob{agent: agent, cancel: cancel, background: true, call: &HarnessPiToolCall{Id: "queued", Name: "check", Arguments: []byte("{}")},
		ready: make(chan struct{}), done: make(chan struct{}), foreground: make(chan *harnessCallResult, 1)}
	begun := make(chan error, 1)
	go func() { begun <- job.begin(ctx) }()
	log.until(t, HarnessEventWait)
	open := world.harness.RunWaits(agent.run.Id()).Open
	if len(open) != 1 || open[0].Row != "K-23" || open[0].CallId != job.call.Id {
		t.Fatalf("expected the queued job to be waiting for a slot, got %+v", open)
	}
	schedule.life.stateLock.Lock()
	pending := schedule.life.pending
	schedule.life.stateLock.Unlock()
	agent.jobs.stateLock.Lock()
	queued := !job.slot && job.id != "" && len(agent.jobs.queued) == 1 && agent.jobs.queued[0] == job
	agent.jobs.stateLock.Unlock()
	if pending != 1 || !queued {
		t.Fatalf("queued %t with %d reservations", queued, pending)
	}
	cancel()
	select {
	case err := <-begun:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled admission: %v", err)
		}
	case <-guard.Done():
		t.Fatal(guard.Err())
	}
	job.finish(&harnessCallResult{toolCall: job.call, isError: true, text: "canceled"})
	if err := schedule.wait(guard); err != nil {
		t.Fatal(err)
	}
	agent.jobs.stateLock.Lock()
	active, remaining := agent.jobs.active, len(agent.jobs.queued)
	started := job.slot || !job.started.IsZero()
	agent.jobs.active = 0
	agent.jobs.stateLock.Unlock()
	if remaining != 0 || active != 1 || started {
		t.Fatalf("canceled job retained or consumed capacity, active %d, queued %d", active, remaining)
	}
	if err := schedule.enter(); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatalf("canceled occurrence revived: %v", err)
	}
}
