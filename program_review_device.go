//go:build !ios_extension && !sidecar_http && !js

// QD-2203. Only the enrolled app may ask for these two display rows.
// They never enter a signed schedule, the generic page or a paired reply.
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

// A person's program may be edited through T69. A template has its
// own sealed settings path, even if its owner can schedule it.
func programReviewerEditable(program *Program) bool {
	if program == nil || !program.Trusted || program.Id == (Id{}) || program.Entry == "" {
		return false
	}
	switch program.Kind {
	case ProgramKindPrompt, ProgramKindImported, ProgramKindDerived:
		return true
	}
	return false
}

// A version supplied by the list is only a hint until the same
// unambiguous, owned definition and reviewer have been read again.
func (self *ProgramList) entryReviewer(ctx context.Context, page *ProgramPage, version *ProgramVersion, scope computeSavingScope) *ProgramStandingReviewer {
	if self.app == nil || self.app.settings == nil || self.tagged() || !scope.current() || ctx.Err() != nil ||
		version == nil || version.EntryId == (Id{}) || !programReviewerEditable(version.Program) ||
		page == nil || page.Program == nil || !page.Program.Trusted || page.Program.Id != version.Program.Id ||
		page.Entry != version.Program.Entry || !slices.Contains(page.Actions, "favorite") || !slices.Contains(page.Actions, "schedule") {
		return nil
	}
	app := self.app
	store, err := app.ProgramStore()
	if err != nil || store.scheduleReader != (Id{}) || store.record.writer.sidecarId != scope.device {
		return nil
	}
	vault, err := store.readableVaultScope()
	if err != nil || vault.memberId != scope.member || vault.vaultId == (Id{}) {
		return nil
	}
	current, err := app.reviewProgram(ctx, page.Program.Id.String())
	if err != nil || current.EntryId != version.EntryId || current.Program.Id != page.Program.Id {
		return nil
	}
	cards, err := app.programReviewersAt(ctx, version.Program, version.EntryId, store)
	if err != nil {
		return nil
	}
	card, ok := cards[page.Entry]
	if !ok || card.Choice == "" || card.check(DefaultProgramActionSettings()) != nil {
		return nil
	}
	now, err := store.readableVaultScope()
	if err != nil || now != vault || self.tagged() || scope != app.appDisplayScope(app.settings.ClockOrReal()) || !scope.current() || ctx.Err() != nil {
		return nil
	}
	return &card
}

// The model, one-check price and disclosure come only from the
// checked entry agent. Omission retains the old response bytes.
func programDeviceReviewJSON(page *ProgramPage, amount uint64, card *ProgramStandingReviewer) (string, error) {
	if card == nil {
		return programDevicePageJSON(page, amount)
	}
	var display any = struct {
		*ProgramPage
		Reviewer *ProgramStandingReviewer `json:"delivery_reviewer"`
	}{ProgramPage: page, Reviewer: card}
	if amount != 0 && page.Schedule != nil {
		display = struct {
			programDevicePage
			Reviewer *ProgramStandingReviewer `json:"delivery_reviewer"`
		}{programDevicePage: programDevicePage{ProgramPage: page, Schedule: programDeviceSchedule{ProgramListSchedule: page.Schedule, SavedByWaitingNanoUsd: amount}}, Reviewer: card}
	}
	body, err := json.Marshal(display)
	return string(body), err
}

// An estimate for one run. The deadline is always relative to its
// actual start. Neither field allows a caller to set a clock or price.
type programTimingDisplay struct {
	WindowSeconds uint64 `json:"window_seconds"`
	SavingNanoUsd uint64 `json:"saving_nano_usd"`
}

// Run the same signed eligibility check on a detached copy even when
// the selected mode is still On time. No offer modifies the draft.
func (self *ProgramStanding) displayTiming(ctx context.Context, review *ProgramStandingReview) (programTimingDisplay, programTimingProof, bool) {
	var none programTimingDisplay
	if self.timing == nil || review == nil || review.Approval == nil {
		return none, programTimingProof{}, false
	}
	pending := *review.Approval
	pending.Schedule.CheapestBy = true
	proof, err := self.reviewTiming(ctx, &pending)
	if err != nil || review.Approval.Schedule.CheapestBy && proof != review.timing {
		return none, programTimingProof{}, false
	}
	trigger, err := ParseProgramTrigger(pending.Schedule.Trigger, pending.Schedule.Zone, &self.program)
	if err != nil || trigger.Window() < time.Second || trigger.Window()%time.Second != 0 {
		return none, programTimingProof{}, false
	}
	before, priced := proof.units.billed(proof.original.tier)
	after, comparable := proof.units.billed(proof.discount.tier)
	if !priced || !comparable || after == 0 || after >= before {
		return none, programTimingProof{}, false
	}
	return programTimingDisplay{WindowSeconds: uint64(trigger.Window() / time.Second), SavingNanoUsd: before - after}, proof, true
}

// The current eligibility and selection are checked on both sides of
// encoding. A second read can withdraw an offer, never improve one.
func (self *ProgramSchedules) deviceTiming(ctx context.Context, scope computeSavingScope, review *ProgramStandingReview) (programTimingDisplay, programTimingProof, bool) {
	var none programTimingDisplay
	if self.app == nil || !scope.current() || self.app.appDisplayScope(self.clock) != scope ||
		review == nil || review.selection == nil || review.selection.device != scope.device ||
		review.Approval == nil || review.Version == nil || review.Version.Program == nil || !review.Version.Program.Trusted ||
		review.Version.EntryId != review.Approval.Schedule.ProgramEntryId || review.Version.Program.Id != review.Approval.Schedule.ProgramId {
		return none, programTimingProof{}, false
	}
	record, store, err := self.standing.open()
	if err != nil || record.writer.sidecarId != scope.device || store.scheduleReader != (Id{}) {
		return none, programTimingProof{}, false
	}
	vault, err := store.readableVaultScope()
	if err != nil || vault.memberId != scope.member || vault.vaultId != review.selection.vaultId {
		return none, programTimingProof{}, false
	}
	offer, proof, ok := self.standing.displayTiming(ctx, review)
	if !ok || store.checkReviewProgram(ctx, review.Version.Program, review.Version.EntryId) != nil ||
		!scope.current() || self.app.appDisplayScope(self.clock) != scope || ctx.Err() != nil {
		return none, programTimingProof{}, false
	}
	return offer, proof, true
}

// T18. Return the same held kind 29 approval as Review. Only the
// authenticated local app sees a currently proven saving per run.
func (self *ProgramSchedules) ReviewForDeviceJSON(ctx context.Context, id Id, draft *ProgramPageScheduleRequest) (string, error) {
	scope := self.app.appDisplayScope(self.clock)
	if !scope.current() {
		return "", ErrProgramPageScheduleReviewExpired
	}
	review, devices, err := self.prepare(ctx, id, draft, nil)
	if err != nil {
		return "", err
	}
	offer, proof, eligible := self.deviceTiming(ctx, scope, review)
	if !eligible && review.Approval.Schedule.CheapestBy {
		return "", ErrProgramStandingNotCovered
	}
	current := func() bool {
		return scope.current() && self.app.appDisplayScope(self.clock) == scope
	}
	sheet, err := self.holdReview(review, devices, current)
	if err != nil {
		return "", err
	}
	var shown any = sheet
	if eligible {
		shown = struct {
			*ProgramPageScheduleReview
			Offer programTimingDisplay `json:"timing_offer"`
		}{ProgramPageScheduleReview: sheet, Offer: offer}
	}
	body, err := json.Marshal(shown)
	if eligible && err == nil {
		next, currentProof, ok := self.deviceTiming(ctx, scope, review)
		if !ok || currentProof != proof || next != offer {
			if review.Approval.Schedule.CheapestBy {
				err = ErrProgramVersionConflict
			} else {
				body, err = json.Marshal(sheet)
			}
		}
	}
	if err == nil && !current() {
		err = ErrProgramPageScheduleReviewExpired
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && (self.held[sheet.ReviewId] == nil || !self.clock.Now().Before(sheet.Expires) ||
		!scope.current()) {
		err = ErrProgramPageScheduleReviewExpired
	}
	if err != nil {
		delete(self.held, sheet.ReviewId)
		return "", err
	}
	return string(body), nil
}
