//go:build !ios_extension && !sidecar_http

// QD-2203, T14 and T69: who reviews a program's results, for the person's own
// app alone, which on ur.io is the page Worker of a browser enrolled as theirs.
// It never enters a signed schedule, the generic page or a paired reply.
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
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

// The program's page and its reviewer's row. A page without one keeps its bytes.
func programReviewedPageJSON(page *ProgramPage, card *ProgramStandingReviewer) (string, error) {
	var display any = page
	if card != nil {
		display = struct {
			*ProgramPage
			Reviewer *ProgramStandingReviewer `json:"delivery_reviewer"`
		}{ProgramPage: page, Reviewer: card}
	}
	body, err := json.Marshal(display)
	return string(body), err
}

// T14 on ur.io's page Worker: Show, with the reviewer that the program's owner
// set where the same one is read again before the answer leaves. A device's own
// savings are ShowForDeviceJSON's, whose purchases a page doesn't make.
func (self *ProgramList) ShowReviewedJSON(ctx context.Context, id Id) (string, error) {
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
	if card != nil {
		if now := self.entryReviewer(ctx, page, selected, scope); now == nil || *now != *card {
			card = nil
		}
	}
	return programReviewedPageJSON(page, card)
}
