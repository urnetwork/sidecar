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
// consumes that occurrence and is returned for display to the person.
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
	// The run this schedule holds at its start (program_schedule_pause.go). A watch's timers alone hold one.
	hold     *programScheduleHold
	Standing *ProgramStanding
	Clock    Clock
	RunnerId Id
	// Recheck the active device, host leg and Community reach on each wake.
	Eligible func(context.Context, Id) error
	// Read the committed decision and return the exact canonical kind 29 bytes.
	Decision func(context.Context, Id) ([]byte, error)
	// Run through the terminal outcome. A model or plan refusal stops here.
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
	if result.RunId != (Id{}) {
		body.LastRunId = result.RunId.Bytes()
	}
	switch result.Outcome {
	case ProgramScheduleRunning:
		body.LastResultJson = nil
	case ProgramScheduleCompleted, ProgramScheduleStopped, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramSchedulePausedTimeout:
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

// Obtain the verified activation and the current head before taking the
// writer lock. Neither the enrollment check nor a provider callback can
// execute while the signed writer is held.
func (self *ProgramScheduler) prepare(ctx context.Context, scheduleId Id) (Id, error) {
	if err := self.Eligible(ctx, self.RunnerId); err != nil {
		return Id{}, err
	}
	record, store, err := self.openRunner()
	if err != nil {
		return Id{}, err
	}
	view, err := self.readSettled(ctx, record, store)
	if err != nil {
		return Id{}, err
	}
	head := view.history.heads[scheduleId]
	if head == nil || head.body.GetState() != programScheduleStateActive || !bytes.Equal(head.body.GetRunnerSidecarId(), self.RunnerId.Bytes()) {
		return Id{}, ErrProgramScheduleRefused
	}
	activation, err := view.history.activation(head)
	if err != nil {
		return Id{}, err
	}
	if self.activation != (Id{}) && self.activation != activation.entryId {
		return Id{}, errProgramScheduleReplaced
	}
	approvalId, err := IdFromBytes(activation.body.GetApprovalId())
	if err != nil || approvalId == (Id{}) {
		return Id{}, ErrProgramScheduleRefused
	}
	canonical, err := self.Decision(ctx, approvalId)
	if err != nil {
		return Id{}, err
	}
	actionId := ApprovalActionId(approvalId, canonical)
	if !bytes.Equal(actionId[:], activation.actionId) {
		return Id{}, ErrProgramScheduleRefused
	}
	start, err := self.Standing.Check(ctx, approvalId, canonical, head.body)
	if err != nil {
		return Id{}, err
	}
	if start.Verdict == ProgramStandingUnproved {
		return Id{}, start.refused(ErrProgramStandingHistoryUnproved)
	}
	if start.Verdict == ProgramStandingChanged {
		return Id{}, start.refused(errProgramScheduleChanged)
	}
	if start.Verdict != ProgramStandingProceed || start.Scope == nil || start.Version == nil {
		return Id{}, start.refused(ErrProgramScheduleRefused)
	}
	return head.entryId, nil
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
// A run held at its start is claimed as the due one, with stopped the one whose pause limit passed (K-85).
func (self *ProgramScheduler) claim(ctx context.Context, scheduleId Id, expected Id, stopped bool) (*ProgramScheduleResult, *programScheduleVersion, error) {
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
		return nil, nil, ErrProgramScheduleRefused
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
	times := trigger.occurrences(time.UnixMilli(activation.writtenMillis), time.UnixMilli(body.GetLastTimeMillis()), now)
	// a run held at its start came due before the approval that starts it now
	held := self.held(body)
	if held != nil && !stopped && !now.Before(held.deadline) {
		// approved only after its pause limit: it starts no more
		self.hold.CompareAndSwap(held, nil)
		held = nil
	}
	if held != nil && times.due.IsZero() {
		times.due = held.due
	}
	result := &ProgramScheduleResult{Due: times.due, Next: times.next, Missed: times.missed}
	if times.due.IsZero() {
		return result, nil, nil
	}
	if expected != head.entryId {
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	outcome, err := view.history.permitted(recordIdOf(body.GetProgramId()), now, settings.ScheduleRunDayMaxCount)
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
	switch {
	case held == nil && programScheduleLate(times.due, max(catchUp, settings.ScheduleStartGrace), now):
		result.Outcome = ProgramScheduleSkippedLate
	default:
		result.Outcome = outcome
		if outcome == ProgramScheduleRunning {
			result.RunId = NewId()
		}
	}
	if err := view.write(ctx, head, result); err != nil {
		return nil, nil, err
	}
	if result.Outcome == ProgramScheduleRunning {
		self.Standing.runs.add(result.RunId, recordIdOf(body.GetProgramId()))
	}
	if held != nil {
		self.hold.CompareAndSwap(held, nil)
	}
	return result, activation, nil
}

// Revalidate the claimed head and its original signed activation. Return
// only the scope obtained by checking the signed decision, never a caller's
// edited scope, and never launch on a narrowed or changed head unseen here.
// A read of the vault that its other writers overtook is made again (evsReadAgain): the claim is written by then, so an
// occurrence that gave up here would be used up with nothing run, and a run at work would end as refused.
func (self *ProgramScheduler) checked(ctx context.Context, scheduleId Id, result *ProgramScheduleResult, activation *programScheduleVersion) (*ProgramScheduledStart, error) {
	return evsReadAgain(ctx, self.Standing.program.ScheduleReadAttemptCount, func() (*ProgramScheduledStart, error) {
		return self.checkedOnce(ctx, scheduleId, result, activation)
	})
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
	if start.Verdict != ProgramStandingProceed || start.Scope == nil || start.Version == nil {
		return nil, start.refused(ErrProgramScheduleRefused)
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
		times := trigger.occurrences(time.UnixMilli(activation.writtenMillis), time.UnixMilli(head.body.GetLastTimeMillis()), clockOrReal(self.Clock).Now())
		if !times.due.IsZero() && !result.personal {
			terminal.Due = times.due
			result.Missed = true
		}
		result.Next = times.next
	}
	return view.write(ctx, head, &terminal)
}

// Run at most one due occurrence. A rollback or simultaneous wake cannot
// consume the same signed claim twice. An uncertain finish leaves the claim
// held until readSettled ends it, without another start.
func (self *ProgramScheduler) RunDue(ctx context.Context, scheduleId Id) (*ProgramScheduleResult, error) {
	if self == nil || self.Standing == nil || self.Eligible == nil || self.Decision == nil || self.Run == nil || scheduleId == (Id{}) {
		return nil, ErrProgramScheduleRefused
	}
	expected, err := self.prepare(ctx, scheduleId)
	if err != nil {
		return nil, err
	}
	var result *ProgramScheduleResult
	var activation *programScheduleVersion
	err = programScheduleSettle(ctx, func() error {
		var err error
		result, activation, err = self.claim(ctx, scheduleId, expected, false)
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
	if start != nil && start.keeps != nil && result.Template != nil {
		// the vault may take no entry any more, and the runner's next look at its schedules then writes this end
		_ = start.keeps(result.Outcome, result.Template)
	}
	finishErr := self.finish(ctx, scheduleId, result)
	if finishErr == nil && start != nil && start.keeps != nil {
		self.dropEnd(scheduleId)
	}
	return result, errors.Join(err, finishErr)
}

// Whether a run due while this device was off waited for it past its catch-up window (K-84), whose last millisecond
// still starts it: it is skipped then.
func programScheduleLate(due time.Time, window time.Duration, now time.Time) bool {
	wait, err := HoldWait(&HarnessWait{Row: "K-84", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsRun, On: "its device to be on",
		Deadline: time.UnixMilli(due.Add(window).UnixMilli() + 1)}, due)
	return err != nil || wait.Over(now)
}
