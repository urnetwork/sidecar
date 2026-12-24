//go:build !ios_extension && !sidecar_http && !js

// Exercise the private display seams with synthetic offers and an
// unchanged ordinary kind 29 action. No seller or account is contacted.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// A complete, current offer may be displayed before a choice. It
// cannot change the reviewed bytes or replace the quote on a retry.
func TestProgramScheduleTimingOffer(t *testing.T) {
	standing := &ProgramStanding{program: *DefaultProgramSettings()}
	approval := testStandingApproval()
	approval.Schedule.Trigger = "every 1h due in 30m"
	approval.Agents[0].Model = "example-model"
	review := &ProgramStandingReview{Approval: approval}
	before, err := approval.Body(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := standing.displayTiming(t.Context(), review); ok {
		t.Fatal("no seller was enrolled")
	}
	quote := testTimingQuote(approval.Schedule)
	standing.timing = func(context.Context, ProgramStandingSchedule) *programTimingQuote { return quote }
	offer, proof, ok := standing.displayTiming(t.Context(), review)
	due, known := proof.units.billed(proof.original.tier)
	sale, priced := proof.units.billed(proof.discount.tier)
	if !ok || !known || !priced || offer.WindowSeconds != 1800 || offer.SavingNanoUsd != due-sale || offer.SavingNanoUsd == 0 {
		t.Fatal("no comparable timing", offer)
	}
	after, err := approval.Body(nil)
	if err != nil || !bytes.Equal(before, after) || approval.Schedule.CheapestBy {
		t.Fatal("display changed the approved action", err)
	}
	approval.Schedule.CheapestBy = true
	if _, _, ok := standing.displayTiming(t.Context(), review); ok {
		t.Fatal("missing positive timing proof")
	}
	review.timing = proof
	if next, _, ok := standing.displayTiming(t.Context(), review); !ok || next != offer {
		t.Fatal("the eligible quote disappeared")
	}
	for _, change := range []string{"reference", "price", "readers", "grace", "window"} {
		quote.proof = proof
		switch change {
		case "reference":
			quote.proof.lastRun = NewId()
		case "price":
			quote.proof.discount.tier.InputNanoUsdPerMillion++
		case "readers":
			quote.proof.readers = 0
		case "grace":
			quote.current = func() bool { return false }
		case "window":
			quote.current = func() bool { return true }
			approval.Schedule.Trigger = "every 1h due in 1m"
		}
		if _, _, ok := standing.displayTiming(t.Context(), review); ok {
			t.Fatal("accepted a changed timing proof", change)
		}
	}
}

// The evaluator can be available on an unscheduled program. Existing
// app savings and the paired or ordinary page remain independent.
func TestProgramScheduleReviewerProjection(t *testing.T) {
	program := &Program{Id: NewId(), Entry: "editor", Trusted: true, Kind: ProgramKindPrompt}
	if !programReviewerEditable(program) {
		t.Fatal("trusted entry")
	}
	program.Trusted = false
	if programReviewerEditable(program) {
		t.Fatal("untrusted program")
	}
	program.Trusted = true
	program.Kind = ProgramKind("template")
	if programReviewerEditable(program) {
		t.Fatal("sealed template")
	}
	card := &ProgramStandingReviewer{Choice: "auto", Model: "example-model", Label: "A1", WorstCaseNanoUsd: 30}
	page := &ProgramPage{Program: &ProgramListRow{Id: program.Id, Trusted: true}, Entry: "editor"}
	for _, amount := range []uint64{0, 5} {
		if amount > 0 {
			page.Schedule = &ProgramListSchedule{ProgramId: program.Id}
		}
		regular, err := programDevicePageJSON(page, amount)
		if err != nil || strings.Contains(regular, "delivery_reviewer") {
			t.Fatal("ordinary page", err)
		}
		old, err := programDeviceReviewJSON(page, amount, nil)
		if err != nil || old != regular {
			t.Fatal("no-reviewer field changed the response", err)
		}
		raw, err := programDeviceReviewJSON(page, amount, card)
		if err != nil {
			t.Fatal(err)
		}
		if reviewed, err := programReviewedPageJSON(page, card); err != nil || amount == 0 && reviewed != raw {
			t.Fatal("ur.io's page and the app's differ", err)
		}
		var data struct {
			Reviewer ProgramStandingReviewer `json:"delivery_reviewer"`
			Entry    string                  `json:"entry"`
			Schedule *programDeviceSchedule  `json:"schedule"`
		}
		if err := json.Unmarshal([]byte(raw), &data); err != nil || data.Entry != page.Entry || data.Reviewer != *card ||
			(amount == 0) != (data.Schedule == nil) || data.Schedule != nil && data.Schedule.SavedByWaitingNanoUsd != amount {
			t.Fatal("mismatched entry", err)
		}
	}
}
