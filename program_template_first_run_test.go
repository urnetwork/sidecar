//go:build !ios_extension && !sidecar_http

// A template's first run, which its approval starts (DESIGN-COMPUTE §41.7, §41.29): on the real signed vault and kind
// 29's own effect, with a synthetic workspace in the enclave's place.
package sidecar_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// One approved template whose schedule is filed and whose install nobody has done.
type templateFirstRun struct {
	world    *testStandingWorld
	standing *sidecar.ProgramStanding
	host     *templateFixture
	request  *sidecar.ProgramTemplateRequest
	schedule sidecar.Id
	program  sidecar.Id
	release  string
}

// Files the approval on the member's device, which starts nothing itself.
func newTemplateFirstRun(t *testing.T) *templateFirstRun {
	t.Helper()
	world, standing, host, request := templateService(t)
	host.snapshot.RunnerId = world.device.sidecarId
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	pending, err := standing.InstallTemplate(t.Context(), request, true)
	if err != nil || pending.Pending == "" {
		t.Fatalf("the unapproved install answered %+v %v", pending, err)
	}
	card := world.gate.presented[0]
	if err := sidecar.FileApprovedTemplateForTest(t.Context(), standing, world.gate.approvalId, card); err == nil {
		t.Fatal("a schedule was filed before its approval")
	}
	world.gate.approved = true
	if err := sidecar.FileApprovedTemplateForTest(t.Context(), standing, world.gate.approvalId, card); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.FileApprovedTemplateForTest(t.Context(), standing, world.gate.approvalId, card); err != nil {
		t.Fatal(err)
	}
	if entries := world.schedules(pending.Schedule); len(entries) != 1 || host.opens != 0 {
		t.Fatalf("the approval filed %d entries and opened %d workspaces", len(entries), host.opens)
	}
	return &templateFirstRun{world: world, standing: standing, host: host, request: request, schedule: pending.Schedule, program: pending.Program, release: preview.Sha256}
}

// The enclave's scheduler after a start of its daemon.
func (self *templateFirstRun) scheduler() *sidecar.ProgramScheduler {
	return &sidecar.ProgramScheduler{Standing: self.standing, Clock: self.world.records.clock, RunnerId: self.world.device.sidecarId,
		Eligible: func(ctx context.Context, id sidecar.Id) error { return ctx.Err() },
		Decision: func(ctx context.Context, id sidecar.Id) ([]byte, error) {
			return self.world.gate.decided[id], ctx.Err()
		},
		Run: func(ctx context.Context, start *sidecar.ProgramScheduledStart) error {
			return sidecar.ErrProgramTemplateUnavailable
		}}
}

// The outcomes on the signed schedule, oldest first.
func (self *templateFirstRun) outcomes() []string {
	outcomes := []string{}
	for _, body := range self.world.schedules(self.schedule) {
		outcomes = append(outcomes, body.GetLastOutcome())
	}
	return outcomes
}

// Holds the outcomes to want.
func (self *templateFirstRun) check(t *testing.T, want ...string) {
	t.Helper()
	found := self.outcomes()
	if len(found) != len(want) {
		t.Fatalf("the schedule holds %q, not %q", found, want)
	}
	for i := range want {
		if found[i] != want[i] {
			t.Fatalf("the schedule holds %q, not %q", found, want)
		}
	}
}

// Moves the clock over count waits of the scheduler's, and answers once they are over.
func (self *templateFirstRun) advance(t *testing.T, count int) chan error {
	t.Helper()
	ended := make(chan error, 1)
	go func() {
		for range count {
			at := self.world.records.clock.Now().Add(sidecar.DefaultProgramSettings().ScheduleReadRetryInterval)
			if err := self.world.records.clock.AwaitDeadline(t.Context(), at); err != nil {
				ended <- err
				return
			}
			self.world.records.clock.AdvanceTo(at)
		}
		ended <- nil
	}()
	return ended
}

// The approval alone starts the install: once, under one signed claim, whose end is the proof every device reads. The
// trigger's own occurrences stay as they were.
func TestProgramTemplateFirstRunOnce(t *testing.T) {
	run := newTemplateFirstRun(t)
	ctx := t.Context()
	if branch, err := sidecar.TemplateInstalledForTest(ctx, run.standing, run.program, run.schedule, run.release); err != nil || branch != "" {
		t.Fatalf("installed before the run: %q %v", branch, err)
	}
	result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule)
	if err != nil || result == nil || result.Outcome != sidecar.ProgramScheduleCompleted || run.host.deliveries != 1 {
		t.Fatalf("the first run ended %+v %v after %d deliveries", result, err, run.host.deliveries)
	}
	run.check(t, "", sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleCompleted)
	if again, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule); again != nil || err != nil || run.host.opens != 1 {
		t.Fatalf("a restart ran it again: %+v %v, %d workspaces", again, err, run.host.opens)
	}
	if outcome, branch, err := sidecar.TemplateInstallForTest(ctx, run.standing, run.schedule, run.host.entry); err != nil ||
		outcome != sidecar.ProgramScheduleCompleted || branch != "ur/guardrails/install" {
		t.Fatalf("the record reads %q %q %v", outcome, branch, err)
	}
	if branch, err := sidecar.TemplateInstalledForTest(ctx, run.standing, run.program, run.schedule, run.release); err != nil || branch != "ur/guardrails/install" {
		t.Fatalf("installed after the run: %q %v", branch, err)
	}
	for _, other := range []func() (string, error){
		func() (string, error) {
			return sidecar.TemplateInstalledForTest(ctx, run.standing, run.program, run.schedule, "another release")
		},
		func() (string, error) {
			return sidecar.TemplateInstalledForTest(ctx, run.standing, sidecar.NewId(), run.schedule, run.release)
		},
	} {
		if branch, err := other(); err != nil || branch != "" {
			t.Fatalf("another install's proof: %q %v", branch, err)
		}
	}
	// nothing of the trigger's is due yet, and the first run took none of its occurrences
	due, err := run.scheduler().RunDue(ctx, run.schedule)
	if err != nil || due == nil || due.Outcome != "" || !run.world.records.clock.Now().Before(due.Next) || 7*24*time.Hour < due.Next.Sub(run.world.records.clock.Now()) {
		t.Fatalf("the weekly occurrence after the first run: %+v %v", due, err)
	}
}

// A daemon that stops in the middle leaves its claim, and its next start takes that same claim up again.
func TestProgramTemplateFirstRunAfterRestart(t *testing.T) {
	run := newTemplateFirstRun(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	run.host.onChanges = stop
	if result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("the stopped daemon answered %+v %v", result, err)
	}
	run.check(t, "", sidecar.ProgramScheduleRunning)
	run.host.onChanges = nil
	result, err := sidecar.InstallTemplateForTest(t.Context(), run.scheduler(), run.schedule)
	if err != nil || result == nil || result.Outcome != sidecar.ProgramScheduleCompleted || run.host.deliveries != 1 {
		t.Fatalf("the next start answered %+v %v after %d deliveries", result, err, run.host.deliveries)
	}
	run.check(t, "", sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleCompleted)
	bodies := run.world.schedules(run.schedule)
	if string(bodies[1].GetLastRunId()) != string(result.RunId[:]) || string(bodies[2].GetLastRunId()) != string(result.RunId[:]) {
		t.Fatal("the next start made a second claim")
	}
}

// A host out of reach and a vault that moved are tried again within the settings' tries, under the one claim. Any other refusal ends the
// install at once, and nothing tries it again under that approval.
func TestProgramTemplateFirstRunTries(t *testing.T) {
	run := newTemplateFirstRun(t)
	run.host.refuse = []error{sidecar.TemplatePassingForTest(), sidecar.ErrProgramStandingHistoryUnproved}
	ended := run.advance(t, 2)
	result, err := sidecar.InstallTemplateForTest(t.Context(), run.scheduler(), run.schedule)
	if err != nil || result == nil || result.Outcome != sidecar.ProgramScheduleCompleted || run.host.opens != 1 {
		t.Fatalf("the third try ended %+v %v", result, err)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	run.check(t, "", sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleCompleted)

	refused := newTemplateFirstRun(t)
	refused.host.refuse = []error{sidecar.ErrProgramInvalid}
	result, err = sidecar.InstallTemplateForTest(t.Context(), refused.scheduler(), refused.schedule)
	if !errors.Is(err, sidecar.ErrProgramInvalid) || result == nil || result.Outcome != sidecar.ProgramScheduleStopped {
		t.Fatalf("the refused install ended %+v %v", result, err)
	}
	if again, err := sidecar.InstallTemplateForTest(t.Context(), refused.scheduler(), refused.schedule); again != nil || err != nil || refused.host.opens != 0 {
		t.Fatalf("a refused install was tried again: %+v %v", again, err)
	}
	refused.check(t, "", sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleStopped)
}

// An approval taken back before the enclave reads it starts nothing.
func TestProgramTemplateFirstRunNeedsApproval(t *testing.T) {
	run := newTemplateFirstRun(t)
	clear(run.world.gate.decided)
	if result, err := sidecar.InstallTemplateForTest(t.Context(), run.scheduler(), run.schedule); result != nil || err == nil || run.host.opens != 0 {
		t.Fatalf("an install with no approval to show: %+v %v", result, err)
	}
	run.check(t, "")
}

// An update's first run on the enclave reads the person's history as the runner they approved. The enclave is no device
// of theirs, so a plan that reads as a member's device finds no vault there and stops every update (TMPL-17).
func TestProgramTemplateUpdatesOnAnEnclave(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	initial, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	// the definition as an earlier release saved it
	version, err := world.store.Get(ctx, initial.Program)
	if err != nil {
		t.Fatal(err)
	}
	old := version.Program
	old.Template.Version, old.Template.Checks[0].Version, old.Template.Selection.Original = "0.9", "previous", ""
	digest, err := sidecar.ProgramManifestSha256(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Template.Selection.Original = sidecar.ProgramSha256(digest).String()
	world.put(old, &version.EntryId, sidecar.RecordSourceApprover)

	host.snapshot.RunnerId = world.device.sidecarId
	world.gate.approvalId, world.gate.approved = sidecar.NewId(), false
	request.Update, request.PreviewSha256 = true, ""
	if preview, err = standing.PreviewTemplate(ctx, request); err != nil || preview.Previous != "0.9" || !preview.CanInstall {
		t.Fatalf("the update's preview: %+v %v", preview, err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	pending, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || pending.Pending == "" {
		t.Fatalf("the unapproved update answered %+v %v", pending, err)
	}
	world.gate.approved = true
	if err := sidecar.FileApprovedTemplateForTest(ctx, standing, world.gate.approvalId, world.gate.presented[len(world.gate.presented)-1]); err != nil {
		t.Fatal(err)
	}
	world.schedules(pending.Schedule)
	entries, _ := world.record.Reader().EntriesOfKinds(world.records.vaultId, 0, sidecar.RecordKindProgramSchedule)

	world.record.Bind(world.device.tap, func() sidecar.RecordAuthView {
		return sidecar.TemplateEnclaveAuthForTest(world.records.auth.Tip(), world.records.memberId, world.records.vaultId, world.device.sidecarId)
	})
	if _, err := world.store.Get(ctx, pending.Program); !errors.Is(err, sidecar.ErrProgramVaultUnavailable) {
		t.Fatalf("the enclave reads the person's vault as a device of theirs: %v", err)
	}
	opens := host.opens
	result, err := standing.ResumeTemplate(ctx, pending.Schedule, entries[len(entries)-1].EntryId)
	if err != nil || result.Branch != "ur/guardrails/update" || result.Program != initial.Program || host.opens != opens+1 {
		t.Fatalf("the update on the enclave came to %+v after %d workspaces: %v", result, host.opens-opens, err)
	}
}

// The person's no to the install's own pull request leaves nothing installed: the weekly run reads no install, and
// neither does their own Run. A host that didn't answer is no such no, so the next try goes on with the same question.
func TestProgramTemplateDeclinedInstallRunsNothing(t *testing.T) {
	run := newTemplateFirstRun(t)
	ctx := t.Context()
	answers := &sidecar.TemplateInstallAnswersForTest{Answers: []error{sidecar.TemplateDeclinedForTest()}}
	run.host.opened = func(ctx context.Context) { sidecar.ParkTemplateInstallForTest(ctx, "ur/guardrails/install", answers) }
	result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule)
	if err != nil || result == nil || result.Outcome != sidecar.ProgramScheduleCompleted || result.Template.State != sidecar.ProgramTemplateRunHeld || answers.Asked != 1 {
		t.Fatalf("the declined install ended %+v %v after %d questions", result, err, answers.Asked)
	}
	if branch, err := sidecar.TemplateInstalledForTest(ctx, run.standing, run.program, run.schedule, run.release); err != nil || branch != "" {
		t.Fatalf("a declined install reads as installed on %q: %v", branch, err)
	}
	started := func(context.Context) error { return nil }
	if personal, err := sidecar.RunTemplateForPersonTest(ctx, run.scheduler(), run.program, started); !errors.Is(err, sidecar.ErrProgramTemplateNotInstalled) {
		t.Fatalf("the person's Run of a declined install came to %+v %v", personal, err)
	}

	approved := newTemplateFirstRun(t)
	answers = &sidecar.TemplateInstallAnswersForTest{Answers: []error{errors.New("the synthetic host did not answer")}}
	approved.host.opened = func(ctx context.Context) { sidecar.ParkTemplateInstallForTest(ctx, "ur/guardrails/install", answers) }
	ended := approved.advance(t, 1)
	result, err = sidecar.InstallTemplateForTest(ctx, approved.scheduler(), approved.schedule)
	if err != nil || result == nil || result.Outcome != sidecar.ProgramScheduleCompleted || result.Template.Install == nil || result.Template.Install.Pull != "8" || answers.Asked != 2 || approved.host.opens != 1 {
		t.Fatalf("the install behind a slow host ended %+v %v after %d questions and %d workspaces", result, err, answers.Asked, approved.host.opens)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	if branch, err := sidecar.TemplateInstalledForTest(ctx, approved.standing, approved.program, approved.schedule, approved.release); err != nil || branch != "ur/guardrails/install" {
		t.Fatalf("the delivered install reads as %q: %v", branch, err)
	}
}

// An approval names the one connection its branch may leave by. Another one in its place, even to a repository of the
// same name at the same commit, starts nothing.
func TestProgramTemplateFirstRunKeepsItsConnection(t *testing.T) {
	run := newTemplateFirstRun(t)
	run.host.snapshot.Connection = sidecar.NewId()
	if result, err := sidecar.InstallTemplateForTest(t.Context(), run.scheduler(), run.schedule); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) || result == nil || result.Outcome != sidecar.ProgramScheduleStopped || run.host.opens != 0 {
		t.Fatalf("the install over another connection ended %+v %v after %d workspaces", result, err, run.host.opens)
	}
}

// A schedule the person turned off stays off: an approval that comes after files nothing by itself, also where they
// turn it off in the very moment it is filed. It stays theirs to use, by pressing install again.
func TestProgramTemplateApprovalLeavesAScheduleOff(t *testing.T) {
	stopped := func(t *testing.T) (*templateFirstRun, *sidecar.ProgramTemplateRequest, []byte, func()) {
		run := newTemplateFirstRun(t)
		run.host.refuse = []error{sidecar.ErrProgramInvalid}
		if result, err := sidecar.InstallTemplateForTest(t.Context(), run.scheduler(), run.schedule); !errors.Is(err, sidecar.ErrProgramInvalid) || result == nil {
			t.Fatalf("the refused install ended %+v %v", result, err)
		}
		gate := run.world.gate
		gate.approved, gate.approvalId = false, sidecar.NewId()
		request := *run.request
		request.Again = true
		if pending, err := run.standing.InstallTemplate(t.Context(), &request, true); err != nil || pending.Pending == "" {
			t.Fatalf("installing again answered %+v %v", pending, err)
		}
		gate.approved = true
		sheet := sidecar.NewProgramSchedules(run.standing, run.world.records.clock, nil, nil)
		return run, &request, gate.presented[len(gate.presented)-1], func() {
			if _, err := sheet.Unschedule(t.Context(), run.program); err != nil {
				t.Error(err)
			}
		}
	}

	run, request, card, off := stopped(t)
	off()
	before := run.outcomes()
	if err := sidecar.FileApprovedTemplateForTest(t.Context(), run.standing, run.world.gate.approvalId, card); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
		t.Fatalf("filing over a schedule that is off answered %v", err)
	}
	if run.world.gate.decided[run.world.gate.approvalId] != nil || len(run.outcomes()) != len(before) {
		t.Fatal("the approval was used on a schedule that is off")
	}
	if installed, err := run.standing.InstallTemplate(t.Context(), request, true); err != nil || installed.Pending != "" || len(run.outcomes()) <= len(before) {
		t.Fatalf("the person's own press answered %+v %v", installed, err)
	}

	run, request, card, off = stopped(t)
	run.world.gate.using = off
	if err := sidecar.FileApprovedTemplateForTest(t.Context(), run.standing, run.world.gate.approvalId, card); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
		t.Fatalf("filing as the schedule goes off answered %v", err)
	}
	if bodies := run.world.schedules(run.schedule); bodies[len(bodies)-1].GetState() == 1 {
		t.Fatal("the approval turned the schedule on again")
	}
	run.world.gate.using = nil
	if installed, err := run.standing.InstallTemplate(t.Context(), request, true); err != nil || installed.Pending != "" {
		t.Fatalf("their own press, after the schedule went off as it was filed, answered %+v %v", installed, err)
	}
	if bodies := run.world.schedules(run.schedule); bodies[len(bodies)-1].GetState() != 1 {
		t.Fatal("their own press left the schedule off")
	}
}

// A schedule that paused because its program changed waits for the approval of the program as it is now, and that starts
// it by itself: whether its due time ended before the person approved, or in the very moment the approval is used.
func TestProgramTemplateApprovalStartsAScheduleThatWaitsForIt(t *testing.T) {
	for _, when := range []string{"before the approval", "as the approval is used"} {
		t.Log(when)
		run := newTemplateFirstRun(t)
		ctx, gate, clock := t.Context(), run.world.gate, run.world.records.clock
		if result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule); err != nil || result == nil || result.Outcome != sidecar.ProgramScheduleCompleted {
			t.Fatalf("the install ended %+v %v", result, err)
		}
		waiting, err := run.scheduler().RunDue(ctx, run.schedule)
		if err != nil || waiting == nil || waiting.Next.IsZero() {
			t.Fatalf("the weekly occurrence after the install: %+v %v", waiting, err)
		}
		// the program as an earlier release saved it, which an update is for
		version, err := run.world.store.Get(ctx, run.program)
		if err != nil {
			t.Fatal(err)
		}
		old := version.Program
		old.Template.Version, old.Template.Checks[0].Version, old.Template.Selection.Original = "0.9", "previous", ""
		digest, err := sidecar.ProgramManifestSha256(old)
		if err != nil {
			t.Fatal(err)
		}
		old.Template.Selection.Original = sidecar.ProgramSha256(digest).String()
		run.world.put(old, &version.EntryId, sidecar.RecordSourceApprover)

		gate.approvalId, gate.approved = sidecar.NewId(), false
		request := *run.request
		request.Update, request.PreviewSha256 = true, ""
		preview, err := run.standing.PreviewTemplate(ctx, &request)
		if err != nil || !preview.CanInstall {
			t.Fatalf("the update's preview: %+v %v", preview, err)
		}
		request.PreviewSha256 = preview.PreviewSha256
		if pending, err := run.standing.InstallTemplate(ctx, &request, true); err != nil || pending.Pending == "" || pending.Schedule != run.schedule {
			t.Fatalf("the unapproved update answered %+v %v", pending, err)
		}
		card := gate.presented[len(gate.presented)-1]

		due := func() {
			clock.AdvanceTo(waiting.Next)
			if result, err := run.scheduler().RunDue(ctx, run.schedule); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) || result == nil || !result.Paused {
				t.Errorf("the occurrence that came due before the update's approval ended %+v %v", result, err)
			}
			if bodies := run.world.schedules(run.schedule); bodies[len(bodies)-1].GetState() != 2 || bodies[len(bodies)-1].GetOffReason() != sidecar.ProgramScheduleReasonApproval {
				t.Errorf("the schedule stands at %+v, not paused for an approval", bodies[len(bodies)-1])
			}
		}
		if when == "before the approval" {
			due()
		} else {
			gate.using = due
		}
		gate.approved = true
		if err := sidecar.FileApprovedTemplateForTest(ctx, run.standing, gate.approvalId, card); err != nil {
			t.Fatalf("filing the approved update: %v", err)
		}
		gate.using = nil
		bodies := run.world.schedules(run.schedule)
		if last := bodies[len(bodies)-1]; last.GetState() != 1 || sidecar.Id(last.GetApprovalId()) != gate.approvalId {
			t.Fatalf("the update's approval left the schedule at %+v", last)
		}
	}
}

// A time of the schedule that comes between an update's request and the person's yes is refused and pauses the schedule for
// want of an approval. That yes is what it waits for: the update is filed and installed with no second press.
func TestProgramTemplateApprovalEndsThePauseItWasMissing(t *testing.T) {
	run := newTemplateFirstRun(t)
	ctx, gate, clock := t.Context(), run.world.gate, run.world.records.clock
	if result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted {
		t.Fatalf("the install ended %+v %v", result, err)
	}
	// the person's program as an earlier release saved it, and its update asked for
	version, err := run.world.store.Get(ctx, run.program)
	if err != nil {
		t.Fatal(err)
	}
	old := version.Program
	old.Template.Version, old.Template.Checks[0].Version, old.Template.Selection.Original = "0.9", "previous", ""
	digest, err := sidecar.ProgramManifestSha256(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Template.Selection.Original = sidecar.ProgramSha256(digest).String()
	run.world.put(old, &version.EntryId, sidecar.RecordSourceApprover)
	gate.approved, gate.approvalId = false, sidecar.NewId()
	request := *run.request
	request.Update, request.PreviewSha256 = true, ""
	preview, err := run.standing.PreviewTemplate(ctx, &request)
	if err != nil || !preview.CanInstall {
		t.Fatalf("the update's preview: %+v %v", preview, err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	if pending, err := run.standing.InstallTemplate(ctx, &request, true); err != nil || pending.Pending == "" {
		t.Fatalf("the unapproved update answered %+v %v", pending, err)
	}
	card := gate.presented[len(gate.presented)-1]

	waiting, err := run.scheduler().RunDue(ctx, run.schedule)
	if err != nil || waiting == nil || waiting.Outcome != "" || !clock.Now().Before(waiting.Next) {
		t.Fatalf("before its time: %+v %v", waiting, err)
	}
	clock.AdvanceTo(waiting.Next)
	if result, err := run.scheduler().RunDue(ctx, run.schedule); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) || !result.Paused || result.Reason != sidecar.ProgramScheduleReasonApproval {
		t.Fatalf("the time nobody approved ended %+v %v", result, err)
	}
	if bodies := run.world.schedules(run.schedule); bodies[len(bodies)-1].GetState() != 2 {
		t.Fatal("the schedule isn't paused")
	}

	clock.Advance(time.Minute)
	gate.approved = true
	if err := sidecar.FileApprovedTemplateForTest(ctx, run.standing, gate.approvalId, card); err != nil {
		t.Fatalf("filing what the paused schedule waits for answered %v", err)
	}
	if bodies := run.world.schedules(run.schedule); bodies[len(bodies)-1].GetState() != 1 {
		t.Fatal("the schedule stays paused after its approval")
	}
	opens := run.host.opens
	if result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule); err != nil || result.Outcome != sidecar.ProgramScheduleCompleted || run.host.opens != opens+1 {
		t.Fatalf("the approved update ended %+v %v after %d workspaces", result, err, run.host.opens-opens)
	}
}

// A vault out of reach as the install ends doesn't lose its end: it is written once the vault is back, and the program's
// later runs don't wait for the daemon's next start.
func TestProgramTemplateFirstRunWritesItsEnd(t *testing.T) {
	run := newTemplateFirstRun(t)
	answers := &sidecar.TemplateInstallAnswersForTest{Opened: func() { run.host.away = 1 }}
	run.host.opened = func(ctx context.Context) { sidecar.ParkTemplateInstallForTest(ctx, "ur/guardrails/install", answers) }
	ended := run.advance(t, 1)
	result, err := sidecar.InstallTemplateForTest(t.Context(), run.scheduler(), run.schedule)
	if err != nil || result == nil || result.Outcome != sidecar.ProgramScheduleCompleted || answers.Asked != 1 {
		t.Fatalf("the install ended %+v %v after %d questions", result, err, answers.Asked)
	}
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	run.check(t, "", sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleCompleted)
}

// A schedule its person narrows or turns off while its install is under way lets nothing more of that install leave.
func TestProgramTemplateFirstRunStopsWithItsSchedule(t *testing.T) {
	for name, act := range map[string]func(ctx context.Context, run *templateFirstRun) error{
		"narrowed": func(ctx context.Context, run *templateFirstRun) error {
			return sidecar.NarrowScheduleForTest(ctx, run.standing, run.world.gate.presented[0])
		},
		"turned off": func(ctx context.Context, run *templateFirstRun) error {
			_, err := sidecar.NewProgramSchedules(run.standing, run.world.records.clock, nil, nil).Unschedule(ctx, run.program)
			return err
		},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			run := newTemplateFirstRun(t)
			checked := false
			run.host.opened = func(ctx context.Context) {
				if err := sidecar.TemplateInstallCurrentForTest(ctx); err != nil {
					t.Errorf("the approved install is stopped by %v", err)
				}
				if err := act(ctx, run); err != nil {
					t.Error(err)
				}
				if err := sidecar.TemplateInstallCurrentForTest(ctx); !errors.Is(err, sidecar.ErrProgramScheduleRefused) {
					t.Errorf("the install may go on: %v", err)
				}
				checked = true
			}
			_, _ = sidecar.InstallTemplateForTest(t.Context(), run.scheduler(), run.schedule)
			if !checked {
				t.Fatal("the install never started")
			}
		}()
	}
}
