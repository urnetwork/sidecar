//go:build !ios_extension && !sidecar_http

// A runner consumes its own member's committed schedules only (§29.10).
// No timer or retry conveys approval. Recheck the current kind 29 decision
// and the manifest both before the claim and before entering the Harness.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A runner refused to start the scheduled work or its pause limit elapsed.
var (
	ErrProgramScheduleRefused       = errors.New("the current device cannot run this schedule")
	ErrProgramSchedulePausedTimeout = errors.New("the scheduled run reached its pause limit")

	// The schedule is off, paused, replaced or another device's, so nothing here waits for it any more. A timer that
	// ends with it refuses nothing of the person's.
	errProgramScheduleOver = fmt.Errorf("%w: it no longer names this activation on this device", ErrProgramScheduleRefused)
	// The run is over and its outcome isn't in the schedule yet. The runner's next look records it (endCutOff).
	errProgramScheduleUnrecorded = errors.New("the scheduled run's outcome is not recorded yet")
	// The vault took another entry between a runner's read of it and its write. Nothing was written.
	errProgramScheduleMoved = fmt.Errorf("%w: the vault changed as it was read", ErrProgramStandingHistoryUnproved)
)

// Repeats step, which reads the vault and then writes what follows from it, while another entry comes between the two.
// Schedules that share a minute write at the same time on one runner, and an outcome given up there would leave its
// run shown as running and each later occurrence skipped for it. Every repeat follows an entry that did get in.
func programScheduleSettle(ctx context.Context, step func() error) error {
	for {
		if err := step(); !errors.Is(err, errProgramScheduleMoved) || ctx.Err() != nil {
			return err
		}
	}
}

// programScheduleSettle for what a person does with a schedule, which would end on a read of the vault that its other
// writers overtook as well: such a read refused nothing, so it is made again (evsReadAgain).
func (self *ProgramStanding) settle(ctx context.Context, step func() error) error {
	_, err := evsReadAgain(ctx, self.program.ScheduleReadAttemptCount, func() (struct{}, error) {
		return struct{}{}, programScheduleSettle(ctx, step)
	})
	return err
}

// Only a runner host with verified local enrollment, access to the signed
// decision and an installed scheduled-run gate can supply these callbacks.
// The terminal callback runs outside the writer lock. A refusal or error
// consumes that occurrence alone and is returned for display to the person
// (program_schedule_failure.go).
type ProgramScheduler struct {
	// Timer workers that currently keep a desktop runner active.
	activity func(int64)
	runner   *Sidecar
	// Where a runner with no device behind it keeps a template run's end, nil for nowhere.
	kept SidecarStore
	// Only the locally verified daemon installs a reader for scheduled actions.
	review func(context.Context, *HarnessCall) (*programStandingDecision, error)
	// A device-level watch pins the vault and each activation separately.
	// A delayed wake may never claim its replacement.
	vault      Id
	activation Id
	Standing   *ProgramStanding
	Clock      Clock
	RunnerId   Id
	// Recheck the active device, host leg and Community reach on each wake.
	Eligible func(context.Context, Id) error
	// Whether a device was removed from the network. Nil says it of none.
	removed func(Id) bool
	// Read the committed decision and return the exact canonical kind 29 bytes.
	Decision func(context.Context, Id) ([]byte, error)
	// Run through the terminal outcome, once: its error is what it failed with.
	Run func(context.Context, *ProgramScheduledStart) error
}

// The effective, possibly narrower, approval and its checked version.
// Approval.Agents supplies the exact model and disclosure per named agent.
type ProgramScheduledStart struct {
	// Actual start plus the signed window, zero for a program-defined deadline.
	Deadline   time.Time
	RunId      Id
	ApprovalId Id
	Due        time.Time
	Version    *ProgramVersion
	Approval   *ProgramStandingApproval
	// What a template's run came to, which its end records (§41.8).
	result *ProgramTemplateRunResult
	// Its branch and pull request, nil until the scheduler checked the repository (§41.12).
	delivery *templateDelivery
	// The same for what it proposes about the checks themselves (§41.11).
	changes *templateDelivery
	// The findings of a template's the person said to suppress (§41.11).
	answers []templateAnsweredFinding
	// The eval suite's reports as its earlier runs left them (§41.19).
	reports []ProgramTemplateEvalRef
	// The last drafting of a skill's practice tasks, nil for none (§60.5).
	practice *ProgramTemplatePracticeRun
	// Keeps on the runner what a template's run came to so far, nil where there is no device to keep it on
	// (program_schedule_settle.go).
	keeps func(outcome string, result *ProgramTemplateRunResult) error
}

// A skipped or completed occurrence, and the next timer if the trigger
// still has one. Empty Outcome means the schedule was not due.
type ProgramScheduleResult struct {
	Due     time.Time
	Next    time.Time
	Missed  bool
	Outcome string
	RunId   Id
	// Why a run that stopped didn't complete, a ProgramScheduleReason; "" for any other outcome.
	Reason string
	// The schedule paused with Reason, so it has no next time until a person sets it again.
	Paused bool
	// The error behind Reason, for the local caller alone.
	Err error
	// A template run's own result, nil for any other occurrence.
	Template *ProgramTemplateRunResult
	// A person's Run, which leaves the trigger's time alone.
	personal bool
}

// One stable view of all schedules, including signed records still in the
// local writer's journal. A gap or contested head refuses the whole view.
type programScheduleView struct {
	record  *SidecarRecord
	store   *ProgramStore
	vaultId Id
	catalog *programScheduleCatalog
	history *programScheduleHistory
}

// Only the installed daemon can arm a view on an agents' incarnation.
// Supplying a public scheduling callback or a runner id is insufficient.
func (self *ProgramScheduler) openRunner() (*SidecarRecord, *ProgramStore, error) {
	record, store, err := self.Standing.open()
	if err != nil {
		return nil, nil, err
	}
	if self.runner != nil && self.review != nil {
		identity := self.runner.Identity()
		if identity == nil || identity.SidecarId != self.RunnerId || record.writer.sidecarId != self.RunnerId {
			return nil, nil, ErrProgramScheduleRefused
		}
		store.scheduleReader = self.RunnerId
	}
	return record, store, nil
}

// Read the actual record of the designated runner. A caller-provided id
// on its own is never enough to select another runner's schedules.
func (self *ProgramScheduler) read(ctx context.Context, record *SidecarRecord, store *ProgramStore) (*programScheduleView, error) {
	if record.writer == nil || self.RunnerId == (Id{}) || record.writer.sidecarId != self.RunnerId {
		return nil, ErrProgramScheduleRefused
	}
	view, err := readProgramScheduleView(ctx, record, store)
	if err == nil && self.vault != (Id{}) && view.vaultId != self.vault {
		return nil, ErrProgramVaultUnavailable
	}
	return view, err
}

// Capture the member's signed journal and synced log together.
func readProgramScheduleView(ctx context.Context, record *SidecarRecord, store *ProgramStore) (*programScheduleView, error) {
	vaultId, err := store.readableVault()
	if err != nil {
		return nil, err
	}
	catalog, err := programScheduleVersions(ctx, record, vaultId)
	if err != nil {
		return nil, err
	}
	history, err := catalog.history()
	if err != nil {
		return nil, err
	}
	if err := store.checkReadVault(ctx, vaultId); err != nil {
		return nil, err
	}
	return &programScheduleView{record: record, store: store, vaultId: vaultId, catalog: catalog, history: history}, nil
}

// Save an outcome on the writer's current chain and never to a spool. A
// changed reader revision, writer head or member forces a fresh scan.
func (self *programScheduleView) write(ctx context.Context, head *programScheduleVersion, result *ProgramScheduleResult) error {
	body := proto.Clone(head.body).(*protocol.ProgramScheduleBody)
	body.Replaces = head.entryId.Bytes()
	body.LastTimeMillis = max(body.LastTimeMillis, result.Due.UnixMilli())
	body.LastOutcome = result.Outcome
	body.OffReason = result.Reason
	if result.Paused && body.GetState() == programScheduleStateActive {
		body.State = programScheduleStatePaused
	}
	if result.RunId != (Id{}) {
		body.LastRunId = result.RunId.Bytes()
	}
	switch result.Outcome {
	case ProgramScheduleRunning:
		body.LastResultJson = nil
	case ProgramScheduleCompleted, ProgramScheduleStopped, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramScheduleInterrupted, ProgramSchedulePausedTimeout:
		raw, err := result.Template.redactedFor(self.record).encode(&self.store.settings)
		if err != nil {
			return err
		}
		body.LastResultJson = raw
	}
	runner := self.record.writer.sidecarId
	_, ordinary := self.record.writer.auth().Member(runner)
	if !ordinary && (self.store.scheduleReader != runner || !programRunnerTransition(runner, head, body)) {
		return ErrProgramScheduleRefused
	}
	_, err := self.appendChecked(ctx, body, !ordinary)
	return err
}

// A user's off version and a runner's claim obey the same writer checks.
// The caller holds the program writer lock and supplies the prior entry.
func (self *programScheduleView) appendVersion(ctx context.Context, body *protocol.ProgramScheduleBody) (Id, error) {
	return self.appendChecked(ctx, body, false)
}

// A changed view refuses both a person's edit and an outcome. Only the
// latter can request the separate verified incarnation route.
func (self *programScheduleView) appendChecked(ctx context.Context, body *protocol.ProgramScheduleBody, runner bool) (Id, error) {
	current := false
	if err := self.record.Reader().viewSynced(ctx, self.vaultId, nil, func(log *recordReadLog) {
		current = log != nil && log.complete && log.searchRevision == self.catalog.revision
	}); err != nil {
		return Id{}, err
	}
	switch {
	case !self.catalog.complete:
		return Id{}, ErrProgramStandingHistoryUnproved
	case !current:
		// after a whole read, a log with entries unread is one that another sync, cut off, has begun to read
		return Id{}, errProgramScheduleMoved
	}
	if err := self.store.checkReadVault(ctx, self.vaultId); err != nil {
		return Id{}, err
	}
	if err := ctx.Err(); err != nil {
		return Id{}, err
	}
	refs, err := self.record.writer.appendScopedDraft(&RecordDraft{
		Kind: RecordKindProgramSchedule, Source: RecordSourceObserved, NoSession: true, Body: body, LogId: &self.vaultId,
	}, &self.catalog.head, &self.vaultId, runner)
	if errors.Is(err, errRecordHeadChanged) {
		return Id{}, errors.Join(errProgramScheduleMoved, err)
	}
	if err != nil {
		return Id{}, err
	}
	if len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != self.vaultId {
		return Id{}, ErrProgramVaultUnavailable
	}
	return refs[0].EntryId, nil
}

// Prove the schedule's approval before a claim that a person's Run or an
// install makes: one that no longer covers the program claims nothing.
func (self *ProgramScheduler) prepare(ctx context.Context, scheduleId Id) (Id, error) {
	entryId, start, err := self.prove(ctx, scheduleId)
	if err != nil {
		return Id{}, err
	}
	if start.Verdict == ProgramStandingUnproved {
		return Id{}, start.refused(ErrProgramStandingHistoryUnproved)
	}
	if start.Verdict != ProgramStandingProceed || start.Scope == nil || start.Version == nil {
		return Id{}, start.refused(ErrProgramScheduleRefused)
	}
	return entryId, nil
}

// prepare for the trigger's own time. An approval that no longer covers the
// program doesn't stand in the way there: the claim takes the due time, and
// checked then ends it with that reason (owner decision 1256). Where this
// device can't tell, it takes nothing.
func (self *ProgramScheduler) prepareDue(ctx context.Context, scheduleId Id) (Id, error) {
	entryId, start, err := self.prove(ctx, scheduleId)
	if err != nil {
		return Id{}, err
	}
	if start.partial {
		return Id{}, start.refused(ErrProgramStandingHistoryUnproved)
	}
	return entryId, nil
}

// Obtain the verified activation and the current head before taking the
// writer lock, with what the approval says of the program as it is now.
// Neither the enrollment check nor a provider callback can execute while the
// signed writer is held.
func (self *ProgramScheduler) prove(ctx context.Context, scheduleId Id) (Id, *ProgramStandingStart, error) {
	if err := self.Eligible(ctx, self.RunnerId); err != nil {
		return Id{}, nil, err
	}
	record, store, err := self.openRunner()
	if err != nil {
		return Id{}, nil, err
	}
	view, err := self.readSettled(ctx, record, store)
	if err != nil {
		return Id{}, nil, err
	}
	head := view.history.heads[scheduleId]
	if head == nil || head.body.GetState() != programScheduleStateActive || !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId.Bytes()) {
		return Id{}, nil, errProgramScheduleOver
	}
	activation, err := view.history.activation(head)
	if err != nil {
		return Id{}, nil, err
	}
	if self.activation != (Id{}) && self.activation != activation.entryId {
		return Id{}, nil, errProgramScheduleOver
	}
	approvalId, err := IdFromBytes(activation.body.GetApprovalId())
	if err != nil || approvalId == (Id{}) {
		return Id{}, nil, ErrProgramScheduleRefused
	}
	canonical, err := self.Decision(ctx, approvalId)
	if err != nil {
		return Id{}, nil, err
	}
	actionId := ApprovalActionId(approvalId, canonical)
	if !bytes.Equal(actionId[:], activation.actionId) {
		return Id{}, nil, ErrProgramScheduleRefused
	}
	start, err := self.Standing.Check(ctx, approvalId, canonical, head.body)
	if err != nil {
		return Id{}, nil, err
	}
	return head.entryId, start, nil
}

// Whether a schedule's catch-up and pause windows are ones this device runs under.
func (self *ProgramSettings) scheduleWindows(body *protocol.ProgramScheduleBody) bool {
	catchUp := time.Duration(body.GetCatchUpMinutes()) * time.Minute
	pause := time.Duration(body.GetPauseLimitMinutes()) * time.Minute
	return self.CatchUpMin <= catchUp && catchUp <= self.CatchUpMax && self.PauseLimitMin <= pause && pause <= self.PauseLimitMax
}

// Recompute the due time from verified history. Calls on the same device
// serialize this read and the signed claim with every program publication.
// The returned body belongs to the immutable view, outside the lock.
// woke is when the timer of the due time fired, zero without one: the reads
// between it and this claim don't make a run late.
func (self *ProgramScheduler) claim(ctx context.Context, scheduleId Id, expected Id, woke time.Time) (*ProgramScheduleResult, *programScheduleVersion, error) {
	record, store, err := self.openRunner()
	if err != nil {
		return nil, nil, err
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, nil, err
	}
	head := view.history.heads[scheduleId]
	if head == nil || head.body.GetState() != programScheduleStateActive || !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId.Bytes()) {
		return nil, nil, errProgramScheduleOver
	}
	activation, err := view.history.activation(head)
	if err != nil {
		return nil, nil, err
	}
	body := head.body
	settings := &self.Standing.program
	trigger, err := ParseProgramTrigger(body.GetTrigger(), body.GetZone(), settings)
	if err != nil {
		return nil, nil, err
	}
	now := clockOrReal(self.Clock).Now()
	times := trigger.occurrences(time.UnixMilli(activation.writtenMillis), view.history.lastTime(head), now)
	result := &ProgramScheduleResult{Due: times.due, Next: times.next, Missed: times.missed}
	if times.due.IsZero() {
		return result, nil, nil
	}
	if expected != head.entryId {
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	outcome, err := view.history.permitted(recordIdOf(body.GetProgramId()), now, settings.ScheduleRunDayMaxCount, self.ended(view.history))
	if err != nil {
		return nil, nil, err
	}
	if outcome == ProgramScheduleRunning && self.Standing.runs.of(recordIdOf(body.GetProgramId())) {
		// its claim holds nothing back any more, and the run itself still ends
		outcome = ProgramScheduleSkippedBusy
	}
	if !settings.scheduleWindows(body) {
		return nil, nil, ErrProgramScheduleRefused
	}
	catchUp := time.Duration(body.GetCatchUpMinutes()) * time.Minute
	onTime := !woke.Before(times.due) && !woke.After(times.due.Add(settings.ScheduleStartGrace))
	switch {
	case !onTime && programScheduleLate(times.due, max(catchUp, settings.ScheduleStartGrace), now):
		result.Outcome = ProgramScheduleSkippedLate
	default:
		result.Outcome = outcome
		if outcome == ProgramScheduleRunning {
			result.RunId = NewId()
		}
	}
	if result.RunId != (Id{}) {
		// before its claim can be read: a claim that isn't among them ended with its process
		self.Standing.runs.add(result.RunId, recordIdOf(body.GetProgramId()))
	}
	if err := view.write(ctx, head, result); err != nil {
		self.Standing.runs.remove(result.RunId)
		return nil, nil, err
	}
	return result, activation, nil
}

// Revalidate the claimed head and its original signed activation. Return
// only the scope obtained by checking the signed decision, never a caller's
// edited scope, and never launch on a narrowed or changed head unseen here.
// A read of the vault that its other writers overtook is made again (evsReadAgain): the claim is written by then, so an
// occurrence that gave up here would be used up with nothing run, and a run at work would end as refused. Each time takes a
// look of its own, also inside a longer proof: what the person took back meanwhile counts.
func (self *ProgramScheduler) checked(ctx context.Context, scheduleId Id, result *ProgramScheduleResult, activation *programScheduleVersion) (*ProgramScheduledStart, error) {
	isAgain := false
	return evsReadAgain(ctx, self.Standing.program.ScheduleReadAttemptCount, func() (start *ProgramScheduledStart, err error) {
		if isAgain {
			recordSyncOnceOf(ctx).again()
		}
		isAgain = true
		err = programProved(ctx, func(ctx context.Context) error {
			start, err = self.checkedOnce(ctx, scheduleId, result, activation)
			return err
		})
		return start, err
	})
}

// One proof of what a run may do. It looks at the person's record at each of its steps, and a run proves itself before
// and after everything it does, so the proof reads the record from the store once, at its first look: every step goes by
// what the store held as the proof began or later (record_sync_once.go). prove writes nothing. What it refuses is proved
// again with a look for each step, since an entry this device pushed after that first look is in no journal any more, and
// the look doesn't show it. A store that is away or overtaken refused nothing, and its caller reads again. A proof
// inside another goes by the other's look.
func programProved(ctx context.Context, prove func(ctx context.Context) error) error {
	if recordSyncOnceOf(ctx) != nil {
		return prove(ctx)
	}
	err := func() error {
		once, end := withRecordSyncOnce(ctx)
		defer end()
		return prove(once)
	}()
	if err == nil || ctx.Err() != nil || evsReadOvertaken(err) || harnessStoreAway(err) {
		return err
	}
	return prove(withoutRecordSyncOnce(ctx))
}

// One such check.
func (self *ProgramScheduler) checkedOnce(ctx context.Context, scheduleId Id, result *ProgramScheduleResult, activation *programScheduleVersion) (*ProgramScheduledStart, error) {
	if err := self.Eligible(ctx, self.RunnerId); err != nil {
		return nil, err
	}
	approvalId, err := IdFromBytes(activation.body.GetApprovalId())
	if err != nil || approvalId == (Id{}) {
		return nil, ErrProgramScheduleRefused
	}
	canonical, err := self.Decision(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	actionId := ApprovalActionId(approvalId, canonical)
	if !bytes.Equal(actionId[:], activation.actionId) {
		return nil, ErrProgramScheduleRefused
	}
	record, store, err := self.openRunner()
	if err != nil {
		return nil, err
	}
	view, err := self.read(ctx, record, store)
	if err != nil {
		return nil, err
	}
	head := view.history.heads[scheduleId]
	if !view.history.running(head, self.RunnerId, result.RunId) {
		return nil, ErrProgramScheduleRefused
	}
	current, err := view.history.activation(head)
	if err != nil || current.entryId != activation.entryId {
		return nil, ErrProgramScheduleRefused
	}
	start, err := self.Standing.Check(ctx, approvalId, canonical, head.body)
	if err != nil {
		return nil, err
	}
	if start.partial {
		return nil, start.refused(ErrProgramStandingHistoryUnproved)
	}
	switch start.Verdict {
	case ProgramStandingProceed:
	case ProgramStandingUnproved:
		// the history is whole and still proves nothing, so only a new approval helps
		return nil, start.refused(fmt.Errorf("%w: %w: %w", ErrProgramScheduleRefused, ErrProgramStandingNotCovered, ErrProgramStandingHistoryUnproved))
	default:
		return nil, start.refused(fmt.Errorf("%w: %w", ErrProgramScheduleRefused, ErrProgramStandingNotCovered))
	}
	if start.Scope == nil || start.Version == nil {
		return nil, ErrProgramScheduleRefused
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	trigger, err := ParseProgramTrigger(start.Scope.Schedule.Trigger, start.Scope.Schedule.Zone, &self.Standing.program)
	if err != nil {
		return nil, err
	}
	if err := checkProgramPlans(start.Version.Program); err != nil {
		return nil, err
	}
	scheduled := &ProgramScheduledStart{RunId: result.RunId, ApprovalId: approvalId, Due: result.Due, Version: start.Version, Approval: start.Scope}
	if window := trigger.Window(); window != 0 {
		scheduled.Deadline = clockOrReal(self.Clock).Now().Add(window)
	}
	return scheduled, nil
}

// Writes a run's outcome, again on a fresh read for as long as another entry comes between. No run stands behind the
// claim afterwards, so one whose outcome didn't get in is ended at the runner's next look at its schedules.
func (self *ProgramScheduler) finish(ctx context.Context, scheduleId Id, result *ProgramScheduleResult) error {
	defer self.Standing.runs.remove(result.RunId)
	return programScheduleSettle(ctx, func() error { return self.finishOnce(ctx, scheduleId, result) })
}

// A simultaneous skipped occurrence may have advanced the due time.
// Preserve it while settling the original run, and never another run.
func (self *ProgramScheduler) finishOnce(ctx context.Context, scheduleId Id, result *ProgramScheduleResult) error {
	record, store, err := self.openRunner()
	if err != nil {
		return err
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	view, err := self.read(ctx, record, store)
	if err != nil {
		return err
	}
	head := view.history.heads[scheduleId]
	if head == nil || !bytes.Equal(head.body.GetLastRunId(), result.RunId.Bytes()) || !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId.Bytes()) {
		return ErrProgramScheduleRefused
	}
	// The host may have been occupied in the terminal callback throughout
	// another due time. Consume that overlap even if no second timer could
	// wake while this run was still working.
	terminal := *result
	if head.body.GetState() == programScheduleStateActive {
		activation, err := view.history.activation(head)
		if err != nil {
			return err
		}
		trigger, err := ParseProgramTrigger(head.body.GetTrigger(), head.body.GetZone(), &self.Standing.program)
		if err != nil {
			return err
		}
		times := trigger.occurrences(time.UnixMilli(activation.writtenMillis), view.history.lastTime(head), clockOrReal(self.Clock).Now())
		if !times.due.IsZero() && !result.personal {
			terminal.Due = times.due
			result.Missed = true
		}
		result.Next = times.next
		if terminal.Paused {
			result.Next = time.Time{}
		}
	} else {
		result.Paused = false
	}
	return view.write(ctx, head, &terminal)
}

// Run at most one due occurrence. A rollback or simultaneous wake cannot
// consume the same signed claim twice, and a run that failed isn't tried
// again. An uncertain finish leaves the claim held until readSettled ends it,
// without another start.
func (self *ProgramScheduler) RunDue(ctx context.Context, scheduleId Id) (*ProgramScheduleResult, error) {
	return self.runDue(ctx, scheduleId, time.Time{})
}

// RunDue, for a timer that fired at woke, zero for none.
func (self *ProgramScheduler) runDue(ctx context.Context, scheduleId Id, woke time.Time) (*ProgramScheduleResult, error) {
	if self == nil || self.Standing == nil || self.Eligible == nil || self.Decision == nil || self.Run == nil || scheduleId == (Id{}) {
		return nil, ErrProgramScheduleRefused
	}
	expected, err := self.prepareDue(ctx, scheduleId)
	if err != nil {
		return nil, err
	}
	var result *ProgramScheduleResult
	var activation *programScheduleVersion
	err = programScheduleSettle(ctx, func() error {
		var err error
		result, activation, err = self.claim(ctx, scheduleId, expected, woke)
		return err
	})
	if err != nil || result.Outcome != ProgramScheduleRunning {
		return result, err
	}
	return self.runClaimed(ctx, scheduleId, result, activation)
}

// Runs what this runner claimed and writes its end, whether its timer claimed it or a person's Run did.
func (self *ProgramScheduler) runClaimed(ctx context.Context, scheduleId Id, result *ProgramScheduleResult, activation *programScheduleVersion) (*ProgramScheduleResult, error) {
	start, err := self.checked(ctx, scheduleId, result, activation)
	if err == nil {
		origin := start.origin()
		if start.Approval.Template != nil || start.Version.Program != nil && start.Version.Program.Kind == ProgramKindTemplate {
			if start.Approval.Template == nil || start.Version.Program == nil || start.Version.Program.Kind != ProgramKindTemplate {
				err = ErrProgramScheduleRefused
			} else {
				origin.templateScheduler = self
				start.keeps = func(outcome string, result *ProgramTemplateRunResult) error {
					return self.keepEnd(scheduleId, start.RunId, outcome, result)
				}
			}
		}
		origin.clock = self.Clock
		origin.review = self.review
		origin.runner = self.runner
		if self.runner != nil && self.review != nil {
			// Only the installed daemon can repeat its eligibility, approval
			// and running-claim proof. Never adopt a fresh deadline.
			claim := *result
			deadline := start.Deadline
			origin.refresh = func(checkCtx context.Context) (*ProgramScheduledStart, error) {
				if ctx.Err() != nil || checkCtx.Err() != nil {
					return nil, ErrProgramScheduleRefused
				}
				current, err := self.checked(checkCtx, scheduleId, &claim, activation)
				if err != nil || ctx.Err() != nil || checkCtx.Err() != nil {
					return nil, ErrProgramScheduleRefused
				}
				current.Deadline = deadline
				return current, nil
			}
		}
		if err == nil {
			err = self.Run(origin.bind(ctx), start)
			result.Template = start.result
		}
	}
	result.Outcome = programScheduleOutcome(err)
	if err != nil {
		result.Reason, result.Err = programScheduleReasonOf(err), err
		result.Paused = programScheduleReasonLasts(result.Reason)
	}
	if start != nil && start.keeps != nil && result.Template != nil {
		// the vault may take no entry any more, and the runner's next look at its schedules then writes this end
		_ = start.keeps(result.Outcome, result.Template)
	}
	if ctx.Err() == nil {
		// one that ended because its watch did was interrupted, whatever it says itself
		self.Standing.runs.keep(*result)
	}
	if unrecorded := self.finish(ctx, scheduleId, result); unrecorded != nil {
		return result, errors.Join(err, errProgramScheduleUnrecorded, unrecorded)
	}
	self.Standing.runs.recorded(result.RunId)
	if start != nil && start.keeps != nil {
		self.dropEnd(scheduleId)
	}
	if err != nil {
		// the watch tells the person
		self.Standing.changes.changed()
	}
	return result, err
}

// Whether a run due while this device was off waited for it past its catch-up window (K-84), whose last millisecond
// still starts it: it is skipped then.
func programScheduleLate(due time.Time, window time.Duration, now time.Time) bool {
	wait, err := HoldWait(&HarnessWait{Row: "K-84", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsRun, On: "its device to be on",
		Deadline: time.UnixMilli(due.Add(window).UnixMilli() + 1)}, due)
	return err != nil || wait.Over(now)
}
