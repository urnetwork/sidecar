//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// The schedule can neither run without its current approval nor borrow a
// worker's disclosure. A preflight result does not survive withdrawal.
func TestHarnessReviewAppointment(t *testing.T) {
	ctx := t.Context()
	selected := testHarnessReviewModel("judge", "example", InferCatalogKindLocal)
	selected.Entry.Label = ComputeLabelLocal
	initial := ProgramStandingReviewer{Choice: "auto", Model: selected.Name, Label: string(ComputeLabelLocal)}
	approved := initial
	var inactive bool
	appointment := &harnessReviewAppointment{card: approved, bind: func(ctx context.Context, card ProgramStandingReviewer) (context.Context, error) {
		if inactive || card != approved {
			return nil, ErrHarnessReviewUnavailable
		}
		return ctx, nil
	}}
	parent := NewId()
	host := &Harness{reviewSettings: harnessTestSingleWorkerSettings}
	agent := &harnessAgent{harness: host, spec: &HarnessAgentSpec{Parent: &parent, Reviewer: &HarnessReviewer{Model: "auto", On: false}},
		reviewStart: harnessReviewStart{program: true, schedule: "Check the scheduled task.", standing: appointment}}
	choice, err := agent.reviewChoice(ctx)
	if err != nil || choice == nil || choice.Reviewer.Model != "auto" || !choice.Reviewer.On || choice.Disclosure != nil {
		t.Fatalf("the approved schedule changed: %+v %v", choice, err)
	}
	if got, err := appointment.checked(ctx, host, selected); err != nil || got != ctx {
		t.Fatalf("missing checked context: %v", err)
	}
	inactive = true
	refusal := func() {
		t.Helper()
		if got, err := appointment.checked(ctx, host, selected); err == nil || got != nil {
			t.Fatal("accepted a stale or unrelated reviewer")
		}
	}
	refusal()
	inactive = false
	for _, change := range []func(*ProgramStandingReviewer){
		func(card *ProgramStandingReviewer) { card.Model = "different" },
		func(card *ProgramStandingReviewer) { card.Label = string(ComputeLabelA1) },
		func(card *ProgramStandingReviewer) { card.WorstCaseNanoUsd = 1 },
		func(card *ProgramStandingReviewer) { card.SameFamily = true },
	} {
		appointment.card = initial
		change(&appointment.card)
		refusal()
	}
	appointment.card = ProgramStandingReviewer{}
	if _, err := agent.reviewChoice(ctx); !errors.Is(err, ErrHarnessReviewUnavailable) {
		t.Fatal("unresolved legacy terms started a schedule")
	}
	appointment.card = ProgramStandingReviewer{Choice: "none"}
	approved = appointment.card
	if choice, err := agent.reviewChoice(ctx); err != nil || choice != nil {
		t.Fatal("an explicit Off was lost")
	}
	agent.reviewStart.standing = nil
	if _, err := agent.reviewChoice(ctx); !errors.Is(err, ErrHarnessReviewUnavailable) {
		t.Fatal("an absent card acted as Off")
	}
	selected.Entry.Kind = InferCatalogKindDirect
	selected.Entry.Label = ComputeLabelNone
	approved = ProgramStandingReviewer{Choice: "named", Model: selected.Name, Label: string(ComputeLabelNone), DisclosureId: selected.Entry.DisclosureId(), DisclosureVersion: 3}
	appointment.card = approved
	if choice, err := appointment.choice(ctx); err != nil || choice == nil || choice.Disclosure == nil || choice.Disclosure.Id != approved.DisclosureId ||
		choice.Disclosure.Version != 3 || choice.Reviewer.Model != selected.Name {
		t.Fatalf("approved disclosure lost: %+v %v", choice, err)
	}
	if _, err := appointment.checked(ctx, host, selected); !errors.Is(err, ErrHarnessReviewAcknowledgment) {
		t.Fatal("an old disclosure substituted for the live registry")
	}
}
