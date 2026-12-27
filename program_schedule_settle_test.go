//go:build !ios_extension && !sidecar_http && !js

// A scheduled run that its runner's stop cut off (DESIGN-COMPUTE §29.10, §41.8), on the real signed vault: its claim
// holds back no later run, its end says what is known, and nothing of it starts again.
package sidecar_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The outcomes a schedule's entries hold, oldest first.
func programOutcomes(entries []*protocol.ProgramScheduleBody) string {
	outcomes := []string{}
	for _, entry := range entries {
		outcomes = append(outcomes, entry.GetLastOutcome())
	}
	return strings.Join(outcomes, " ")
}

// A run that a daemon's stop cut off is ended by the next start, its occurrence is used up, and the one after it runs.
func TestSchedulerEndsWhatARestartCutOff(t *testing.T) {
	r := newTestProgramRunner(t, 30*time.Minute)
	run := r.scheduler.Run
	life, stop := context.WithCancel(t.Context())
	r.scheduler.Run = func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
		if err := run(ctx, start); err != nil {
			return err
		}
		stop()
		return ctx.Err()
	}
	r.world.records.clock.AdvanceTo(r.activated.Add(time.Hour))
	if _, err := r.scheduler.RunDue(life, r.schedule); err == nil {
		t.Fatal("a stopped daemon wrote its run's end")
	}
	if got := programOutcomes(r.world.schedules(r.schedule)); got != " running" {
		t.Fatalf("the daemon left %q", got)
	}
	// the next start: the claim's occurrence is used up, and the one after it runs
	r.world.open()
	r.scheduler.Standing, r.scheduler.Run = r.world.standing, run
	if result := r.at(time.Hour + time.Minute); result.Outcome != "" || r.calls.Load() != 1 {
		t.Fatalf("the cut-off occurrence came to %+v after %d runs", result, r.calls.Load())
	}
	if got := programOutcomes(r.world.schedules(r.schedule)); got != " running interrupted" {
		t.Fatalf("the restart left %q", got)
	}
	if result := r.at(2 * time.Hour); result.Outcome != sidecar.ProgramScheduleCompleted || r.calls.Load() != 2 {
		t.Fatalf("the next occurrence came to %+v after %d runs", result, r.calls.Load())
	}
	entries := r.world.schedules(r.schedule)
	if string(entries[2].GetLastRunId()) != string(entries[1].GetLastRunId()) || entries[2].GetLastTimeMillis() != entries[1].GetLastTimeMillis() {
		t.Fatalf("the end is %v of %v", entries[2], entries[1])
	}
}

// What the pull request came to is in the record even where the runner stopped before it could write it, and a person's
// Run goes on after it.
func TestTemplateRunCutOffKeepsItsPullRequest(t *testing.T) {
	run := newTemplatePersonalRun(t, true)
	held := sidecar.KeepProgramEndsForTest(t, run.scheduler)
	control := run.control
	ask := func(ctx context.Context) (*sidecar.ProgramScheduleResult, error) {
		return sidecar.RunTemplateForPersonTest(ctx, run.scheduler, run.program, control)
	}
	last := func() *protocol.ProgramScheduleBody {
		entries := run.entries()
		return entries[len(entries)-1]
	}
	// cut off while it worked: nothing is known of it but that
	life, stop := context.WithCancel(t.Context())
	run.runs = func(start *sidecar.ProgramScheduledStart) error {
		stop()
		return life.Err()
	}
	if _, err := ask(life); err == nil || last().GetLastOutcome() != sidecar.ProgramScheduleRunning {
		t.Fatalf("a stopped daemon wrote %q, %v", last().GetLastOutcome(), err)
	}
	time0 := last().GetLastTimeMillis()
	run.runs = nil
	if result, err := ask(t.Context()); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatalf("the next Run came to %+v, %v", result, err)
	}
	entries := run.entries()
	if cut := entries[len(entries)-3]; cut.GetLastOutcome() != sidecar.ProgramScheduleInterrupted || cut.GetLastTimeMillis() != time0 ||
		!strings.Contains(string(cut.GetLastResultJson()), `"words":"Guardrails: its enclave stopped before the run ended"`) {
		t.Fatalf("the cut-off run reads %q, %s", cut.GetLastOutcome(), cut.GetLastResultJson())
	}

	// cut off while it waited for CI: the record names the pull request that is open
	life, stop = context.WithCancel(t.Context())
	run.runs = func(start *sidecar.ProgramScheduledStart) error {
		if err := sidecar.StandProgramDraftForTest(start, "7"); err != nil {
			return err
		}
		stop()
		return life.Err()
	}
	if _, err := ask(life); err == nil || held() != 1 {
		t.Fatalf("a stopped daemon kept %d ends, %v", held(), err)
	}
	if due, err := run.scheduler.RunDue(t.Context(), run.schedule); err != nil || due.Outcome != "" {
		t.Fatalf("the look after it came to %+v, %v", due, err)
	}
	if end := last(); end.GetLastOutcome() != sidecar.ProgramScheduleStopped || !strings.Contains(string(end.GetLastResultJson()), `"pull":"7"`) || held() != 0 {
		t.Fatalf("the end reads %q, %s, and %d are still kept", end.GetLastOutcome(), end.GetLastResultJson(), held())
	}
	// an end that got into the record is kept nowhere else
	run.runs = func(start *sidecar.ProgramScheduledStart) error {
		sidecar.SetProgramScheduledResultForTest(start, &sidecar.ProgramTemplateRunResult{State: sidecar.ProgramTemplateRunQuiet, Words: "Guardrails: nothing to fix; checks pass"})
		return errors.New("the synthetic checks failed")
	}
	if _, err := ask(t.Context()); err == nil || held() != 0 || last().GetLastOutcome() != sidecar.ProgramScheduleStopped {
		t.Fatalf("an ordinary end left %d kept and %q, %v", held(), last().GetLastOutcome(), err)
	}
}
