//go:build !ios_extension && !sidecar_http

// T18, the person's schedule sheet. An approval request is filed only
// for the canonical bytes reviewed on this member's active device.
// A pending request keeps the handle. Other outcomes consume it.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The instance's bounded table contains no mutable pointers to the sheet
// returned to a caller. No provider, ledger or record call holds its lock.
type ProgramSchedules struct {
	app      *Sidecar
	standing *ProgramStanding
	clock    Clock
	devices  func() (*ProgramPageDevices, error)
	decision func(context.Context, Id) ([]byte, error)

	lock sync.Mutex
	held map[string]*programScheduleHeld
}

// Bind a review to the selected predecessor, even when it was off. A change
// of an eval suite's drafts binds the approval's own version (selectDrafts).
type programScheduleSelection struct {
	vaultId     Id
	device      Id
	predecessor Id
}

// Pending approvals retry this same review, one caller at a time.
type programScheduleHeld struct {
	// Only an enrolled app review stays tied to the original live generation.
	current   func() bool
	timing    programTimingProof
	canonical []byte
	selection programScheduleSelection
	expires   time.Time
	busy      bool
	pending   Id
}

// A host supplies the current member's devices and the original approved
// bytes for an existing schedule. Neither comes from the draft.
func NewProgramSchedules(standing *ProgramStanding, clock Clock, devices func() (*ProgramPageDevices, error), decision func(context.Context, Id) ([]byte, error)) *ProgramSchedules {
	return &ProgramSchedules{standing: standing, clock: clock, devices: devices, decision: decision, held: map[string]*programScheduleHeld{}}
}

// Return this instance's reviews, scoped to the same lifetime as kind 29.
func (self *Sidecar) ProgramSchedules() (*ProgramSchedules, error) {
	standing, err := self.ProgramStanding()
	if err != nil {
		return nil, err
	}
	if standing.schedules == nil {
		return nil, ErrProgramVaultUnavailable
	}
	return standing.schedules, nil
}

// Invalidate all pending handles with the instance.
func (self *ProgramSchedules) close() {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.held = nil
}

// A program selection cannot silently choose between two active or paused
// schedules. A historical off version permits an idempotent cancellation.
func (self *programScheduleCatalog) selectProgram(programId, device, vaultId Id) (programScheduleSelection, *programScheduleVersion, error) {
	selection := programScheduleSelection{device: device, vaultId: vaultId}
	if !self.complete {
		return selection, nil, ErrProgramStandingHistoryUnproved
	}
	heads, err := self.heads()
	if err != nil {
		return selection, nil, err
	}
	var chosen *programScheduleVersion
	for _, head := range heads {
		if !bytes.Equal(head.body.GetProgramId(), programId[:]) {
			continue
		}
		if chosen != nil {
			if head.body.GetState() == programScheduleStateOff {
				if chosen.body.GetState() != programScheduleStateOff || head.writtenMillis < chosen.writtenMillis ||
					head.writtenMillis == chosen.writtenMillis && head.entryId.Cmp(chosen.entryId) <= 0 {
					continue
				}
			} else if chosen.body.GetState() != programScheduleStateOff {
				return selection, nil, ErrProgramVersionConflict
			}
		}
		chosen = head
	}
	if chosen != nil {
		selection.predecessor = chosen.entryId
	}
	return selection, chosen, nil
}

// The review of draft over the vault as it stands. The person's other devices, and the runs of this one, write to that
// vault at any time, and an entry of theirs that lands between two reads refuses nothing the person asked for: all of it
// is read again, and so is a read of the vault that they overtook. What moved the schedule or the program itself still is a
// conflict with what the person saw.
func (self *ProgramSchedules) prepare(ctx context.Context, programId Id, draft *ProgramPageScheduleRequest, expected *programScheduleSelection) (*ProgramStandingReview, *ProgramPageDevices, error) {
	var review *ProgramStandingReview
	var devices *ProgramPageDevices
	err := self.standing.settle(ctx, func() (err error) {
		review, devices, err = self.prepareOnce(ctx, programId, draft, expected)
		return err
	})
	return review, devices, err
}

// One such read, errProgramScheduleMoved where the vault changed under it.
// Resolve the actual writable vault and membership together. The user
// may pick an offline candidate, but only its own daemon can arm it.
func (self *ProgramSchedules) prepareOnce(ctx context.Context, programId Id, draft *ProgramPageScheduleRequest, expected *programScheduleSelection) (*ProgramStandingReview, *ProgramPageDevices, error) {
	if draft == nil || programId == (Id{}) || self.devices == nil {
		return nil, nil, ErrProgramStandingInvalid
	}
	request, err := draft.standingRequest(programId)
	if err != nil {
		return nil, nil, ErrProgramStandingInvalid
	}
	record, store, err := self.standing.open()
	if err != nil {
		return nil, nil, err
	}
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return nil, nil, err
	}
	device := record.writer.sidecarId
	vaultId, ok := recordProgramVault(record.writer.auth(), device)
	if !ok || vaultId != view.vaultId {
		return nil, nil, ErrProgramVaultUnavailable
	}
	scope, err := store.readableVaultScope()
	if err != nil || scope.vaultId != vaultId {
		return nil, nil, ErrProgramVaultUnavailable
	}
	devices, err := self.devices()
	if err != nil {
		return nil, nil, err
	}
	if devices == nil || devices.Devices == nil || devices.Devices.MemberId != scope.memberId || devices.SidecarId != device {
		return nil, nil, ErrProgramVaultUnavailable
	}
	readers := *devices.Devices
	readers.Daemon = func(id Id) bool { return id == request.RunnerSidecarId }
	if err := ProgramCommunityMayRun(&readers, request.RunnerSidecarId); err != nil {
		return nil, nil, err
	}
	if request.RunnerName == "" {
		request.RunnerName = request.RunnerSidecarId.String()
	}
	selected, head, err := view.catalog.selectProgram(programId, device, vaultId)
	if err != nil {
		return nil, nil, err
	}
	if expected != nil && selected != *expected {
		return nil, nil, ErrProgramVersionConflict
	}
	if head != nil && head.body.GetState() != programScheduleStateOff {
		if request.ScheduleId != recordIdOf(head.body.GetScheduleId()) {
			return nil, nil, ErrProgramVersionConflict
		}
		request.Previous, err = self.effective(ctx, view.history, head)
		if err != nil {
			return nil, nil, err
		}
	} else if expected == nil && request.ScheduleId != (Id{}) {
		return nil, nil, ErrProgramVersionConflict
	}
	request.turnsOn = head != nil && head.body.GetState() == programScheduleStateOff
	review, err := self.standing.Review(ctx, request)
	if err != nil {
		return nil, nil, err
	}
	if _, err := view.catalog.admit(ctx, store, vaultId, &review.Approval.Schedule); err != nil {
		return nil, nil, err
	}
	if prior := request.Previous; prior != nil && len(review.Approval.Widens) == 0 &&
		prior.Schedule.ProgramEntryId == review.Approval.Schedule.ProgramEntryId &&
		prior.Schedule.RunnerName == review.Approval.Schedule.RunnerName {
		review.previous = prior
	}
	review.selection = &selected
	return review, devices, nil
}

// Compare an edit to the current, possibly narrowed terms of the exact
// linked action. A stale or unprovable earlier approval has no scope. A
// paused schedule keeps the terms it ran under.
func (self *ProgramSchedules) effective(ctx context.Context, history *programScheduleHistory, head *programScheduleVersion) (*ProgramStandingApproval, error) {
	activation, err := history.activation(head)
	if err != nil {
		return nil, err
	}
	id := recordIdOf(activation.body.GetApprovalId())
	if id == (Id{}) || self.decision == nil {
		return nil, ErrProgramStandingHistoryUnproved
	}
	canonical, err := self.decision(ctx, id)
	if err != nil {
		return nil, err
	}
	action := ApprovalActionId(id, canonical)
	if !bytes.Equal(action[:], activation.actionId) {
		return nil, ErrProgramStandingHistoryUnproved
	}
	return self.standing.Scope(id, canonical, head.running())
}

// Keep an immutable copy of exactly the terms shown to the person.
func (self *ProgramSchedules) Review(ctx context.Context, programId Id, draft *ProgramPageScheduleRequest) (*ProgramPageScheduleReview, error) {
	review, devices, err := self.prepare(ctx, programId, draft, nil)
	if err != nil {
		return nil, err
	}
	return self.holdReview(review, devices, nil)
}

// Review for ur.io's page, by its leg's rules (program_page_leg.go): the page runs no schedule and no other browser's
// read-only page does, whatever the draft names, and no draft asks for the cheaper time, which the page has no figures
// for. The page's own device is no candidate. Schedule files exactly this runner, so it needs no rule of its own.
func (self *ProgramSchedules) ReviewForPage(ctx context.Context, programId Id, draft *ProgramPageScheduleRequest) (*ProgramPageScheduleReview, error) {
	if draft == nil || draft.CheapestBy || self.devices == nil {
		return nil, ErrProgramStandingInvalid
	}
	runnerId, err := ParseId(draft.Runner)
	if err != nil {
		return nil, ErrProgramStandingInvalid
	}
	devices, err := self.devices()
	if err != nil {
		return nil, err
	}
	if err := programPageRunnerRefusal(devices, runnerId); err != nil {
		return nil, err
	}
	review, devices, err := self.prepare(ctx, programId, draft, nil)
	if err != nil {
		return nil, err
	}
	sheet, err := self.holdReview(review, devices, nil)
	if err != nil {
		return nil, err
	}
	sheet.Runners, sheet.Candidates = programPageRunners(devices)
	return sheet, nil
}

// Reviews a schedule chosen where no sheet shows its tools, as at a terminal. It asks for the tools the program's own
// agents name. A live schedule keeps its id, its scope and every term the draft leaves out, and an unchanged program
// keeps the tools the person approved. The approval lists them all, so nothing is granted unseen.
func (self *ProgramSchedules) ReviewOwn(ctx context.Context, programId Id, draft *ProgramPageScheduleRequest) (*ProgramPageScheduleReview, error) {
	if draft == nil || programId == (Id{}) {
		return nil, ErrProgramStandingInvalid
	}
	var own *ProgramPageScheduleRequest
	if err := self.standing.settle(ctx, func() (err error) {
		own, err = self.ownDraft(ctx, programId, draft)
		return err
	}); err != nil {
		return nil, err
	}
	return self.Review(ctx, programId, own)
}

// draft with the terms it leaves out, from one read of the program and its schedule.
func (self *ProgramSchedules) ownDraft(ctx context.Context, programId Id, draft *ProgramPageScheduleRequest) (*ProgramPageScheduleRequest, error) {
	record, store, err := self.standing.open()
	if err != nil {
		return nil, err
	}
	versions, err := store.standingView(ctx, programId)
	if err != nil {
		return nil, err
	}
	if versions.current == nil {
		return nil, ErrProgramNotFound
	}
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return nil, err
	}
	_, head, err := view.catalog.selectProgram(programId, record.writer.sidecarId, view.vaultId)
	if err != nil {
		return nil, err
	}
	own := *draft
	own.Tools = nil
	for _, agent := range versions.current.Program.Agents {
		own.Tools = append(own.Tools, agent.Spec.Tools...)
	}
	if head != nil && head.body.GetState() != programScheduleStateOff {
		approved, err := self.effective(ctx, view.history, head)
		if err != nil {
			return nil, err
		}
		schedule := &approved.Schedule
		own.ScheduleId, own.Scope = schedule.ScheduleId.String(), &approved.Scope
		if schedule.ProgramEntryId == versions.current.EntryId {
			own.Tools = approved.Tools
		}
		if own.CatchUpMinutes == nil {
			own.CatchUpMinutes = &schedule.CatchUpMinutes
		}
		if own.PauseLimitMinutes == nil {
			own.PauseLimitMinutes = &schedule.PauseLimitMinutes
		}
		if own.RunBudgetNanoUsd == 0 {
			own.RunBudgetNanoUsd = approved.RunBudget.Amount
		}
		if own.MonthBudgetNanoUsd == 0 {
			own.MonthBudgetNanoUsd = approved.MonthBudget.Amount
		}
	}
	return &own, nil
}

// Retain the canonical action and timing proof separately from every
// presentation field. Never accept a rendered estimate as permission.
func (self *ProgramSchedules) holdReview(review *ProgramStandingReview, devices *ProgramPageDevices, current func() bool) (*ProgramPageScheduleReview, error) {
	// Include the reviewing device as a candidate for a native daemon.
	runners, candidates := programPageRunners(&ProgramPageDevices{Devices: devices.Devices})
	id := rand.Text()
	testHookSecret("program.schedule.review", []byte(id))
	now := self.clock.Now()
	held := &programScheduleHeld{current: current, timing: review.timing, canonical: bytes.Clone(review.Action.Bytes), selection: *review.selection, expires: now.Add(self.standing.program.ReviewTtl)}
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.held == nil {
		return nil, ErrProgramPageScheduleReviewExpired
	}
	for key, other := range self.held {
		if !other.busy && !now.Before(other.expires) {
			delete(self.held, key)
		}
	}
	if self.standing.program.PageScheduleReviewMaxCount <= len(self.held) {
		return nil, errProgramPageScheduleReviewsFull
	}
	self.held[id] = held
	unchanged := review.previous != nil && len(ProgramStandingWidens(review.Approval, review.previous)) == 0
	return &ProgramPageScheduleReview{Narrows: review.previous != nil, Unchanged: unchanged, ReviewId: id, Expires: held.expires, Approval: review.Approval, Runners: runners, Candidates: candidates}, nil
}

// The effective, capped choices are the only inputs to the second review.
// It must reproduce the exact same action, including any widening lines.
func programApprovedDraft(approval *ProgramStandingApproval) *ProgramPageScheduleRequest {
	schedule := approval.Schedule
	return &ProgramPageScheduleRequest{CheapestBy: schedule.CheapestBy, ScheduleId: schedule.ScheduleId.String(), Trigger: schedule.Trigger, Zone: schedule.Zone,
		Runner: schedule.RunnerSidecarId.String(), RunnerName: schedule.RunnerName, CatchUpMinutes: &schedule.CatchUpMinutes,
		PauseLimitMinutes: &schedule.PauseLimitMinutes, Tools: approval.Tools, Scope: &approval.Scope,
		RunBudgetNanoUsd: approval.RunBudget.Amount, MonthBudgetNanoUsd: approval.MonthBudget.Amount}
}

// Claim this handle for one filing. Leave it alone if a caller is polling.
func (self *ProgramSchedules) take(id string) (*programScheduleHeld, error) {
	now := self.clock.Now()
	self.lock.Lock()
	defer self.lock.Unlock()
	held := self.held[id]
	if held == nil || held.busy {
		return nil, ErrProgramPageScheduleReviewExpired
	}
	if !now.Before(held.expires) {
		delete(self.held, id)
		return nil, ErrProgramPageScheduleReviewExpired
	}
	held.busy = true
	return held, nil
}

// File the reviewed kind 29 action. A pending response is not a schedule.
func (self *ProgramSchedules) Schedule(ctx context.Context, id string) (*ProgramPageScheduleFiled, error) {
	held, err := self.take(id)
	if err != nil {
		return nil, err
	}
	retry := false
	defer func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		if retry {
			held.busy = false
		} else {
			delete(self.held, id)
		}
	}()
	if held.current != nil && !held.current() {
		return nil, ErrProgramPageScheduleReviewExpired
	}
	approval, err := ParseProgramScheduleAction(held.canonical, &self.standing.actions)
	if err != nil {
		return nil, err
	}
	review, _, err := self.prepare(ctx, approval.Schedule.ProgramId, programApprovedDraft(approval), &held.selection)
	if err != nil {
		return nil, err
	}
	if review.timing != held.timing || !bytes.Equal(review.Action.Bytes, held.canonical) {
		return nil, ErrProgramVersionConflict
	}
	self.lock.Lock()
	current := self.held[id] == held
	self.lock.Unlock()
	if !current || !self.clock.Now().Before(held.expires) || held.current != nil && !held.current() {
		return nil, ErrProgramPageScheduleReviewExpired
	}
	if review.previous != nil {
		return self.narrow(ctx, review)
	}
	review.pending = held.pending
	filed, err := self.standing.File(ctx, review)
	var pending *ApprovalPendingError
	if errors.As(err, &pending) {
		if pending.ApprovalId == (Id{}) || held.pending != (Id{}) && held.pending != pending.ApprovalId {
			return nil, ErrProgramVersionConflict
		}
		held.pending = pending.ApprovalId
		retry = true
		approvalId := pending.ApprovalId
		return &ProgramPageScheduleFiled{State: ProgramPageStatePending, ApprovalId: &approvalId}, nil
	}
	if err != nil {
		return nil, err
	}
	return &ProgramPageScheduleFiled{State: ProgramPageStateFiled, ScheduleId: &filed.ScheduleId, ScheduleEntryId: &filed.ScheduleEntryId}, nil
}

// A smaller scope or window retains the original approval and activation.
// Compare with the latest effective terms, including any prior narrowing,
// and bind the write to the same predecessor seen at review. This is also how
// a person sets a paused schedule going again, with its terms as they were or
// narrower: the approval still covers it. Another entry between the read and
// the write has both made again.
func (self *ProgramSchedules) narrow(ctx context.Context, review *ProgramStandingReview) (*ProgramPageScheduleFiled, error) {
	chosen := review.Approval
	narrowed, err := NewProgramStandingNarrowed(chosen.Tools, &chosen.Scope, chosen.RunBudget.Amount, chosen.MonthBudget.Amount, &self.standing.actions)
	if err != nil {
		return nil, err
	}
	canonical, err := narrowed.Body(review.previous, &self.standing.actions)
	if err != nil {
		return nil, err
	}
	record, store, err := self.standing.open()
	if err != nil {
		return nil, err
	}
	var entryId Id
	if err := self.standing.settle(ctx, func() error {
		record.programWriteLock.Lock()
		defer record.programWriteLock.Unlock()
		view, err := readProgramScheduleView(ctx, record, store)
		if err != nil {
			return err
		}
		vault, ok := recordProgramVault(record.writer.auth(), record.writer.sidecarId)
		if !ok || vault != view.vaultId {
			return ErrProgramVaultUnavailable
		}
		selected, head, err := view.catalog.selectProgram(chosen.Schedule.ProgramId, record.writer.sidecarId, vault)
		if err != nil {
			return err
		}
		if selected != *review.selection || head == nil || head.body.GetState() == programScheduleStateOff ||
			chosen.Schedule.ScheduleId != recordIdOf(head.body.GetScheduleId()) || len(ProgramStandingWidens(review.previous, chosen)) != 0 {
			return ErrProgramVersionConflict
		}
		body := proto.Clone(head.body).(*protocol.ProgramScheduleBody)
		body.Replaces = head.entryId.Bytes()
		if body.GetState() == programScheduleStatePaused {
			body.State, body.OffReason = programScheduleStateActive, ""
		}
		body.NarrowedScopeJson = canonical
		body.CatchUpMinutes = chosen.Schedule.CatchUpMinutes
		body.PauseLimitMinutes = chosen.Schedule.PauseLimitMinutes
		entryId, err = view.appendVersion(ctx, body)
		return err
	}); err != nil {
		return nil, err
	}
	self.standing.changes.changed()
	return &ProgramPageScheduleFiled{State: ProgramPageStateFiled, ScheduleId: &chosen.Schedule.ScheduleId, ScheduleEntryId: &entryId}, nil
}

// Narrow by turning the exact current schedule off. Preserve its approval,
// last run, scope and history. A subsequent edit cannot silently rearm it.
// Another entry between the read and the write has both made again.
func (self *ProgramSchedules) Unschedule(ctx context.Context, programId Id) (*ProgramUnscheduleResult, error) {
	if programId == (Id{}) {
		return nil, ErrProgramStandingInvalid
	}
	var result *ProgramUnscheduleResult
	err := self.standing.settle(ctx, func() (err error) {
		result, err = self.unscheduleOnce(ctx, programId)
		return err
	})
	return result, err
}

// One read and one write, errProgramScheduleMoved and nothing written where another entry came between.
func (self *ProgramSchedules) unscheduleOnce(ctx context.Context, programId Id) (*ProgramUnscheduleResult, error) {
	record, store, err := self.standing.open()
	if err != nil {
		return nil, err
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return nil, err
	}
	vault, ok := recordProgramVault(record.writer.auth(), record.writer.sidecarId)
	if !ok || vault != view.vaultId {
		return nil, ErrProgramVaultUnavailable
	}
	_, head, err := view.catalog.selectProgram(programId, record.writer.sidecarId, vault)
	if err != nil {
		return nil, err
	}
	if head == nil {
		return nil, ErrProgramNotFound
	}
	result := &ProgramUnscheduleResult{ScheduleId: recordIdOf(head.body.GetScheduleId()), ScheduleEntryId: head.entryId}
	// one that an entry not judged stops is turned off by the person's own version, and no longer waits for them
	if head.body.GetState() != programScheduleStateOff || head.uncheckedWriter != (Id{}) {
		body := proto.Clone(head.body).(*protocol.ProgramScheduleBody)
		body.Replaces = head.entryId.Bytes()
		body.State = programScheduleStateOff
		result.ScheduleEntryId, err = view.appendVersion(ctx, body)
		if err != nil {
			return nil, err
		}
		self.standing.changes.changed()
	}
	return result, nil
}

// What a schedule row says a held schedule waits on, an identifier the surfaces read.
const programScheduleWaitsOnApproval = "approval"

// What a paused schedule's row waits on, by why it paused: the person changes that and starts the schedule again, at their
// own pace (Appendix K's K-85, owner decision 1256).
func programSchedulePausedOn(reason string) string {
	return heldWaitOn(&HarnessWait{Row: "K-85", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsRun, On: reason}, time.Time{})
}

// Whether the program now differs from the manifest the person approved, which holds the next run at its start
// (§29.10). An approval or a history this device cannot read leaves the row as its signed state says. The runner reads
// both again at the start and refuses there.
func (self *ProgramSchedules) changed(ctx context.Context, store *ProgramStore, approvalId Id) bool {
	if self.decision == nil {
		return false
	}
	canonical, err := self.decision(ctx, approvalId)
	if err != nil {
		return false
	}
	approval, err := ParseProgramScheduleAction(canonical, &self.standing.actions)
	if err != nil {
		return false
	}
	start, err := self.standing.check(ctx, store, approvalId, approval)
	return err == nil && start.Verdict == ProgramStandingChanged
}

// Whether runner is a device of the network's no longer, so that it starts nothing again. The approval names its runner,
// so another device takes the schedule over only once the person approves it there (§29.10). A device list that doesn't
// read leaves the row as its signed state says.
func (self *ProgramSchedules) runnerGone(runner Id) bool {
	if self.devices == nil {
		return false
	}
	devices, err := self.devices()
	if err != nil || devices == nil || devices.Devices == nil || len(devices.Devices.Rows) == 0 {
		return false
	}
	return !slices.ContainsFunc(devices.Devices.Rows, func(row *bridge.SidecarRow) bool {
		return bytes.Equal(row.GetSidecarId(), runner[:]) && row.GetRevokedAt() == 0
	})
}

// Read T14's status directly from the selected member's verified history.
// An off schedule stays on its program for history but has no next run.
func (self *ProgramSchedules) List(ctx context.Context) ([]*ProgramListSchedule, error) {
	record, store, err := self.standing.open()
	if err != nil {
		return nil, err
	}
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return nil, err
	}
	ids := map[Id]bool{}
	for _, head := range view.history.heads {
		ids[recordIdOf(head.body.GetProgramId())] = true
	}
	now := self.clock.Now()
	overtaken := view.catalog.overtakenChanges(record.writer.sidecarId, view.history.heads)
	rows := []*ProgramListSchedule{}
	for id := range ids {
		_, head, err := view.catalog.selectProgram(id, record.writer.sidecarId, view.vaultId)
		if err != nil {
			return nil, err
		}
		body := head.body
		scheduleId := recordIdOf(body.GetScheduleId())
		row := &ProgramListSchedule{ProgramId: id, ScheduleId: &scheduleId, Trigger: body.GetTrigger(), Zone: body.GetZone(),
			Runner: recordIdOf(body.GetRunnerSidecarId()).String(), LastOutcome: body.GetLastOutcome(),
			LastResult: view.history.templateResult(head, &self.standing.program), Overtaken: overtaken[scheduleId],
			CatchUpMinutes: body.GetCatchUpMinutes(), PauseLimitMinutes: body.GetPauseLimitMinutes()}
		if 0 < body.GetLastTimeMillis() {
			row.LastTime = time.UnixMilli(body.GetLastTimeMillis()).UTC()
		}
		if failure := view.history.failure(head); failure != nil && body.GetState() != programScheduleStateOff {
			row.LastTime, row.LastReason = time.UnixMilli(failure.due).UTC(), failure.reason
		}
		switch body.GetState() {
		case programScheduleStateOff:
			row.State = ProgramStateOff
			if head.uncheckedWriter != (Id{}) {
				row.State, row.UncheckedDevice = ProgramStateOffUnchecked, head.uncheckedWriter.String()
			}
		case programScheduleStatePaused:
			row.State = ProgramStatePaused
			row.Paused = true
			row.WaitsOn = programSchedulePausedOn(body.GetOffReason())
			if body.GetOffReason() == ProgramScheduleReasonApproval && !self.runnerGone(recordIdOf(body.GetRunnerSidecarId())) {
				row.unapproved = self.changed(ctx, store, recordIdOf(body.GetApprovalId()))
			}
		case programScheduleStateActive:
			row.State = ProgramStateActive
			activation, err := view.history.activation(head)
			if err != nil {
				return nil, err
			}
			trigger, err := ParseProgramTrigger(body.GetTrigger(), body.GetZone(), &self.standing.program)
			if err != nil {
				return nil, err
			}
			times := trigger.occurrences(time.UnixMilli(activation.writtenMillis), view.history.lastTime(head), now)
			row.NextRun = times.next
			if !times.due.IsZero() && !now.After(times.due.Add(max(time.Duration(body.GetCatchUpMinutes())*time.Minute, self.standing.program.ScheduleStartGrace))) {
				row.NextRun = times.due
			}
			// The runner refuses this start until the person approves the program as it is now, and a revoked one starts none.
			gone := self.runnerGone(recordIdOf(body.GetRunnerSidecarId()))
			row.unapproved = !gone && self.changed(ctx, store, recordIdOf(activation.body.GetApprovalId()))
			if gone || row.unapproved {
				row.State = ProgramStatePaused
				row.Paused = true
				row.WaitsOn = programSchedulePausedOn(programScheduleWaitsOnApproval)
				row.NextRun = time.Time{}
			}
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b *ProgramListSchedule) int { return a.ProgramId.Cmp(b.ProgramId) })
	return rows, store.checkReadVault(ctx, view.vaultId)
}
