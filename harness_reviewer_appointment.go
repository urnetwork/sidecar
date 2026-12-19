//go:build !ios_extension && !sidecar_http

// A schedule's kind 29 names an exact reviewer on each agent. Its
// worker, mentor and reviewer never inherit each other's disclosures.
package sidecar

import "context"

// Set only by the local scheduler on the verified run. The binding checks
// the specific run, agent and card at use, including after a pause.
type harnessReviewAppointment struct {
	card ProgramStandingReviewer
	bind func(context.Context, ProgramStandingReviewer) (context.Context, error)
}

// An absent historical card must first pass the scheduler's narrower
// legacy check. An empty card is never equivalent to the person's Off.
func (self *harnessReviewAppointment) choice(ctx context.Context) (*harnessReviewChoice, error) {
	card := self.card
	if self.bind == nil || card.Choice == "" || card.check(DefaultProgramActionSettings()) != nil {
		return nil, ErrHarnessReviewUnavailable
	}
	if _, err := self.bind(ctx, card); err != nil {
		return nil, err
	}
	if card.Choice == "none" {
		return nil, nil
	}
	choice := &harnessReviewChoice{Reviewer: HarnessReviewer{Model: "auto", On: true}}
	if card.Choice == "named" {
		choice.Reviewer.Model = card.Model
		choice.Disclosure = self.disclosure()
	}
	if !harnessReviewChoiceValid(&choice.Reviewer, choice.Disclosure) {
		return nil, ErrHarnessReviewUnavailable
	}
	return choice, nil
}

// A confirmed named change can carry a disclosure. Auto may reuse only
// a recipient already acknowledged for a worker in this same program.
func (self *harnessReviewAppointment) disclosure() *HarnessReviewDisclosure {
	card := self.card
	if card.DisclosureId == "" {
		return nil
	}
	return &HarnessReviewDisclosure{Model: card.Model, Label: card.Label, Id: card.DisclosureId, Version: card.DisclosureVersion}
}

// Bind only this exact dispatch. The signed model and label must still
// name a live, permitted offer with the same disclosure and cost.
func (self *harnessReviewAppointment) checked(ctx context.Context, host *Harness, selection *InferCatalogResolution) (context.Context, error) {
	if self == nil {
		return ctx, nil
	}
	card := self.card
	if self.bind == nil || card.Choice == "none" || card.Choice == "" || card.check(DefaultProgramActionSettings()) != nil ||
		harnessReviewPrivacy(selection) == 0 || selection.Name != card.Model || string(selection.Entry.Label) != card.Label {
		return nil, ErrHarnessReviewUnavailable
	}
	if proof := self.disclosure(); proof != nil {
		member, ok := host.network.(*harnessSidecarNetwork)
		if !ok || member == nil || member.sidecar == nil || !harnessReviewDisclosed(member.sidecar, selection, proof) {
			return nil, ErrHarnessReviewAcknowledgment
		}
	}
	var worst uint64
	if harnessRunBudgetBinds(selection.Entry) {
		if host.runBudgets == nil {
			return nil, ErrHarnessReviewUnavailable
		}
		var ok bool
		worst, ok = host.runBudgets.WorstCase(selection.Entry)
		if !ok {
			return nil, ErrHarnessReviewUnavailable
		}
	}
	if worst != card.WorstCaseNanoUsd {
		return nil, ErrHarnessReviewUnavailable
	}
	return self.bind(ctx, card)
}
