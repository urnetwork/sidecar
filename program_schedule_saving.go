//go:build !ios_extension && !sidecar_http && !js

// QD-2179. The current month's saving belongs to one schedule on the
// enrolled device which made the purchases. The regular page, signed
// schedule, shared spend read, command and daemon never acquire a field.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
)

// The verified head and owner before and after the spend read must
// agree, even if the displayed schedule fields remain unchanged.
type programSavingPin struct {
	target computeWaitTarget
	vault  programVaultScope
	entry  Id
	leaf   [sha256.Size]byte
}

// Never use a tagged, borrowed or stale read, or a second schedule
// supplied in a different part of the same page.
func programSavingRow(page *ProgramPage, id Id, scope computeSavingScope) *ProgramListSchedule {
	if !scope.current() || page == nil || page.Program == nil || id == (Id{}) || page.Program.Id != id ||
		!page.Program.Trusted || !slices.Contains(page.Actions, "favorite") || !slices.Contains(page.Actions, "schedule") ||
		page.Program.SpendTodayNanoUsd == nil {
		return nil
	}
	row := page.Schedule
	if row == nil || row != page.Program.Schedule || row.ProgramId != id || row.ScheduleId == nil || *row.ScheduleId == (Id{}) ||
		row.State != ProgramStateActive || row.Paused || row.Runner != scope.device.String() {
		return nil
	}
	return row
}

// Read the current kind 29 action, exact signed schedule, owner and
// selected vault. A runner's permission to read a sponsor's vault does
// not make it the owner.
func (self *ProgramSchedules) savingPin(ctx context.Context, scope computeSavingScope, row *ProgramListSchedule) (programSavingPin, bool) {
	record, store, err := self.standing.open()
	if err != nil || store.scheduleReader != (Id{}) || record.writer.sidecarId != scope.device {
		return programSavingPin{}, false
	}
	vault, err := store.readableVaultScope()
	if err != nil || vault.memberId != scope.member {
		return programSavingPin{}, false
	}
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil || view.vaultId != vault.vaultId {
		return programSavingPin{}, false
	}
	_, head, err := view.catalog.selectProgram(row.ProgramId, scope.device, vault.vaultId)
	if err != nil || head == nil || head.body.GetState() != programScheduleStateActive || head.entryId == (Id{}) {
		return programSavingPin{}, false
	}
	activation, err := view.history.activation(head)
	if err != nil {
		return programSavingPin{}, false
	}
	target := computeWaitTarget{schedule: *row.ScheduleId, program: row.ProgramId, approval: recordIdOf(activation.body.GetApprovalId())}
	approved, err := self.effective(ctx, view.history, head)
	if err != nil || approved == nil || !approved.Schedule.CheapestBy || !target.valid() || approved.Schedule.ProgramId != target.program || approved.Schedule.ScheduleId != target.schedule ||
		approved.Schedule.RunnerSidecarId != scope.device || approved.Schedule.Trigger != row.Trigger || approved.Schedule.Zone != row.Zone ||
		approved.Schedule.CatchUpMinutes != row.CatchUpMinutes || approved.Schedule.PauseLimitMinutes != row.PauseLimitMinutes ||
		head.body.GetLastOutcome() != row.LastOutcome {
		return programSavingPin{}, false
	}
	if now, err := store.readableVaultScope(); err != nil || now != vault || ctx.Err() != nil || !scope.current() {
		return programSavingPin{}, false
	}
	return programSavingPin{target: target, vault: vault, entry: head.entryId, leaf: head.leaf}, true
}

// Only the page's schedule gets the extra amount. The nested list
// row retains its ordinary schema, as do older and paired responses.
type programDeviceSchedule struct {
	*ProgramListSchedule
	SavedByWaitingNanoUsd uint64 `json:"saved_by_waiting_nano_usd"`
}

// Shadow the schedule only for the private app response.
type programDevicePage struct {
	*ProgramPage
	Schedule programDeviceSchedule `json:"schedule"`
}

// Keep the previous response byte for byte whenever there is no
// confirmed saving. A matching charge never appears in the response.
func programDevicePageJSON(page *ProgramPage, amount uint64) (string, error) {
	var reply any = page
	if amount != 0 {
		reply = programDevicePage{ProgramPage: page, Schedule: programDeviceSchedule{ProgramListSchedule: page.Schedule, SavedByWaitingNanoUsd: amount}}
	}
	body, err := json.Marshal(reply)
	return string(body), err
}

// Avoid a second spend read entirely on devices without matching
// settlements. Withheld evidence must keep the existing page usable.
func (self *ComputeClient) hasScheduleSaving(scope computeSavingScope, row *ProgramListSchedule) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.waitBook.incomplete || self.waitBook.scope != scope || !scope.current() {
		return false
	}
	for _, entry := range self.waitBook.records {
		if entry.program == row.ProgramId && entry.schedule == *row.ScheduleId {
			return true
		}
	}
	return false
}

// The authenticated native app reads its page. Use the ordinary
// 30-day read without grouping or sending any schedule identifier.
// Older windows cannot establish an amount for an incomplete month.
func (self *ProgramList) ShowForDeviceJSON(ctx context.Context, id Id) (string, error) {
	var selected *ProgramVersion
	var scope computeSavingScope
	if self.app != nil && self.app.settings != nil {
		scope = self.app.appDisplayScope(self.app.settings.ClockOrReal())
	}
	page, err := self.showVersion(ctx, id, &selected)
	if err != nil {
		return "", err
	}
	card := self.entryReviewer(ctx, page, selected, scope)
	render := func(amount uint64) (string, error) {
		reply, err := programDeviceReviewJSON(page, amount, card)
		if card != nil {
			now := self.entryReviewer(ctx, page, selected, scope)
			if now == nil || *now != *card {
				return programDevicePageJSON(page, amount)
			}
		}
		return reply, err
	}
	basic := func() (string, error) { return render(0) }
	if self.app == nil || page.Schedule == nil || self.tagged() {
		return basic()
	}
	client, err := self.app.ComputeClient()
	if err != nil {
		return basic()
	}
	if scope != client.savingScope() {
		return basic()
	}
	row := programSavingRow(page, id, scope)
	if row == nil || !client.hasScheduleSaving(scope, row) {
		return basic()
	}
	schedules, err := self.app.ProgramSchedules()
	if err != nil {
		return basic()
	}
	pin, ok := schedules.savingPin(ctx, scope, row)
	if !ok {
		return basic()
	}
	var current func() error
	view, err := client.readRecentSpend(ctx, ComputeSpendByNone, computeSpendReadOptions{releaseCheck: &current})
	if err != nil || current == nil {
		return basic()
	}
	amount := client.localWaitTotal(view, pin.target)
	if amount == 0 {
		return basic()
	}
	reply, err := render(amount)
	if err != nil {
		return "", err
	}
	now, ok := schedules.savingPin(ctx, scope, row)
	if !ok || now != pin || self.tagged() || scope != client.savingScope() ||
		amount != client.localWaitTotal(view, pin.target) || current() != nil || !scope.current() {
		return basic()
	}
	return reply, nil
}
