//go:build !ios_extension && !sidecar_http

// A person's Run of an installed template (DESIGN-COMPUTE §41.7, QD-2149): on the real signed vault, with a synthetic
// workspace in the enclave's place.
package sidecar_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One template approved for this device's runner, and the scheduler that runs it.
type templatePersonalRun struct {
	world     *testStandingWorld
	standing  *sidecar.ProgramStanding
	scheduler *sidecar.ProgramScheduler
	schedule  sidecar.Id
	program   sidecar.Id
	// what a claimed run does, nil for nothing
	runs func(start *sidecar.ProgramScheduledStart) error
	// the runs that started, by their run ids
	started []sidecar.Id
}

// Previews and approves the template. install finishes its first run.
func newTemplatePersonalRun(t *testing.T, install bool) *templatePersonalRun {
	t.Helper()
	return newTemplatePersonalRunOf(t, install, func(*sidecar.ProgramStanding, *templateFixture, *sidecar.ProgramTemplateRequest) {})
}

// newTemplatePersonalRun, once choose has set what is installed.
func newTemplatePersonalRunOf(t *testing.T, install bool, choose func(standing *sidecar.ProgramStanding, host *templateFixture, request *sidecar.ProgramTemplateRequest)) *templatePersonalRun {
	t.Helper()
	world, standing, host, request := templateService(t)
	host.snapshot.RunnerId = world.device.sidecarId
	choose(standing, host, request)
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	pending, err := standing.InstallTemplate(t.Context(), request, true)
	if err != nil || pending.Pending == "" {
		t.Fatalf("the unapproved install answered %+v %v", pending, err)
	}
	run := &templatePersonalRun{world: world, standing: standing, schedule: pending.Schedule, program: pending.Program}
	run.scheduler = &sidecar.ProgramScheduler{Standing: standing, Clock: world.records.clock, RunnerId: world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) { return world.gate.decided[id], ctx.Err() },
		Run: func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
			run.started = append(run.started, start.RunId)
			if run.runs == nil {
				return nil
			}
			return run.runs(start)
		}}
	if install {
		world.gate.approved = true
		if err := sidecar.InstallForPersonTest(t.Context(), run.scheduler, world.gate.approvalId, pending.Schedule, world.gate.presented[0]); err != nil {
			t.Fatal(err)
		}
	}
	return run
}

// The person's live control, which still stands.
func (self *templatePersonalRun) control(ctx context.Context) error {
	return ctx.Err()
}

// Asks for a run.
func (self *templatePersonalRun) ask(t *testing.T) (*sidecar.ProgramScheduleResult, error) {
	t.Helper()
	return sidecar.RunTemplateForPersonTest(t.Context(), self.scheduler, self.program, self.control)
}

// The signed schedule's entries, oldest first.
func (self *templatePersonalRun) entries() []*protocol.ProgramScheduleBody {
	return self.world.schedules(self.schedule)
}

// A person's Run is one signed claim and its end. The trigger's clock stands still through both, so its next
// occurrence comes when it would have, and each further Run is a claim of its own.
func TestProgramTemplatePersonalRun(t *testing.T) {
	run := newTemplatePersonalRun(t, true)
	before := run.entries()
	last := before[len(before)-1].GetLastTimeMillis()
	due, err := run.scheduler.RunDue(t.Context(), run.schedule)
	if err != nil || due.Outcome != "" || last <= 0 {
		t.Fatalf("before the run: %+v %v, last at %d", due, err, last)
	}
	next := due.Next

	first, err := run.ask(t)
	if err != nil || first.Outcome != sidecar.ProgramScheduleCompleted || len(run.started) != 1 || run.started[0] != first.RunId {
		t.Fatalf("the run came to %+v %v after %d starts", first, err, len(run.started))
	}
	second, err := run.ask(t)
	if err != nil || second.Outcome != sidecar.ProgramScheduleCompleted || second.RunId == first.RunId || len(run.started) != 2 {
		t.Fatalf("the second run came to %+v %v", second, err)
	}
	entries := run.entries()[len(before):]
	if len(entries) != 4 {
		t.Fatalf("two runs wrote %d entries", len(entries))
	}
	for i, entry := range entries {
		id := []sidecar.Id{first.RunId, second.RunId}[i/2]
		outcome := []string{sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleCompleted}[i%2]
		if entry.GetLastTimeMillis() != last || entry.GetLastOutcome() != outcome || string(entry.GetLastRunId()) != string(id[:]) {
			t.Fatalf("entry %d is %q at %d, not %q at %d", i, entry.GetLastOutcome(), entry.GetLastTimeMillis(), outcome, last)
		}
	}
	if due, err := run.scheduler.RunDue(t.Context(), run.schedule); err != nil || due.Outcome != "" || !due.Next.Equal(next) {
		t.Fatalf("the schedule moved: %+v %v, not %s", due, err, next)
	}

	// the week's own occurrence still runs, once
	run.world.records.clock.AdvanceTo(next)
	if due, err := run.scheduler.RunDue(t.Context(), run.schedule); err != nil || due.Outcome != sidecar.ProgramScheduleCompleted || !due.Due.Equal(next) || len(run.started) != 3 {
		t.Fatalf("the occurrence came to %+v %v", due, err)
	}
}

// Nothing is claimed without an installed template, an active schedule, the person's live control and the approval.
func TestProgramTemplatePersonalRunRefusals(t *testing.T) {
	approved := newTemplatePersonalRun(t, false)
	if _, err := approved.ask(t); !errors.Is(err, sidecar.ErrProgramTemplateNotInstalled) {
		t.Fatalf("ran before its approval: %v", err)
	}

	run := newTemplatePersonalRun(t, true)
	before := len(run.entries())
	gone := errors.New("the person left")
	if _, err := sidecar.RunTemplateForPersonTest(t.Context(), run.scheduler, run.program, func(context.Context) error { return gone }); !errors.Is(err, gone) {
		t.Fatalf("ran without its person: %v", err)
	}
	if _, err := sidecar.RunTemplateForPersonTest(t.Context(), run.scheduler, run.program, nil); err == nil {
		t.Fatal("ran without a control")
	}
	if _, err := sidecar.RunTemplateForPersonTest(t.Context(), run.scheduler, sidecar.NewId(), run.control); !errors.Is(err, sidecar.ErrProgramTemplateNotInstalled) {
		t.Fatalf("ran another program: %v", err)
	}
	decision := run.scheduler.Decision
	run.scheduler.Decision = func(context.Context, sidecar.Id) ([]byte, error) { return nil, sidecar.ErrProgramScheduleRefused }
	if _, err := run.ask(t); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
		t.Fatalf("ran on a decision taken back: %v", err)
	}
	run.scheduler.Decision = decision
	if after := len(run.entries()); after != before || len(run.started) != 0 {
		t.Fatalf("a refusal wrote %d entries and started %d runs", after-before, len(run.started))
	}
}

// One run at a time and no more than the day allows, whoever asked for each: a second Run while one goes on claims
// nothing, and an occurrence that comes due meanwhile is skipped as during any run.
func TestProgramTemplatePersonalRunCounts(t *testing.T) {
	run := newTemplatePersonalRun(t, true)
	due, err := run.scheduler.RunDue(t.Context(), run.schedule)
	if err != nil {
		t.Fatal(err)
	}
	run.runs = func(*sidecar.ProgramScheduledStart) error {
		if _, err := sidecar.RunTemplateForPersonTest(t.Context(), run.scheduler, run.program, run.control); !errors.Is(err, sidecar.ErrProgramTemplateRunBusy) {
			t.Errorf("a second run beside the first: %v", err)
		}
		run.world.records.clock.AdvanceTo(due.Next)
		if skipped, err := run.scheduler.RunDue(t.Context(), run.schedule); err != nil || skipped.Outcome != sidecar.ProgramScheduleSkippedBusy {
			t.Errorf("the occurrence during the run came to %+v %v", skipped, err)
		}
		return nil
	}
	if result, err := run.ask(t); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatalf("the run came to %+v %v", result, err)
	}
	entries := run.entries()
	if end := entries[len(entries)-1]; end.GetLastOutcome() != sidecar.ProgramScheduleCompleted || end.GetLastTimeMillis() != due.Next.UnixMilli() {
		t.Fatalf("the run's end is %q at %d", end.GetLastOutcome(), end.GetLastTimeMillis())
	}

	// the install and the run above took two of a day long gone
	run.runs = nil
	run.world.records.clock.Advance(24 * time.Hour)
	limit := sidecar.DefaultProgramSettings().ScheduleRunDayMaxCount
	for i := range limit {
		if result, err := run.ask(t); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
			t.Fatalf("run %d of the day came to %+v %v", i+1, result, err)
		}
	}
	if _, err := run.ask(t); !errors.Is(err, sidecar.ErrProgramTemplateRunLimit) {
		t.Fatalf("run %d of the day: %v", limit+1, err)
	}
}

// The person's device names the schedule's own runner, and no other version of the template finds one.
func TestProgramTemplatePersonalRunner(t *testing.T) {
	run := newTemplatePersonalRun(t, true)
	version, err := run.world.store.Get(t.Context(), run.program)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := sidecar.TemplateRunnerForTest(t.Context(), run.standing, version, run.world.records.clock)
	if err != nil || runner != run.world.device.sidecarId {
		t.Fatalf("the runner is %s, %v", runner, err)
	}
	version.Program.Agents[0].Spec.Instructions = "Something else."
	if _, err := sidecar.TemplateRunnerForTest(t.Context(), run.standing, version, run.world.records.clock); !errors.Is(err, sidecar.ErrProgramVersionConflict) {
		t.Fatalf("another version found a runner: %v", err)
	}
}
