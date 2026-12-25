//go:build !ios_extension && !sidecar_http

// Only this test service gets the proposed quote and synthetic catalog.
// Production requires a live, scoped reviewer resolver.
package sidecar

import (
	"context"
	"testing"
)

// A reviewer's verdict on the run's change. One that fails names the criterion and the line.
func templateTestVerdict(pass bool) *HarnessReview {
	review := &HarnessReview{Model: "example/judge@high", Verdict: HarnessReviewVerdict{Pass: pass, Severity: "none", Criteria: []string{"Is the error handled?"}, Reasons: []HarnessReviewReason{}}}
	if !pass {
		review.Verdict.Severity = "major"
		review.Verdict.Reasons = []HarnessReviewReason{{Criterion: "Is the error handled?", Finding: "It is dropped", Evidence: "api/user.go:1"}}
	}
	return review
}

// The test can change an offer between the preview and the actual tap.
func TemplateReviewersForTest(standing *ProgramStanding, quote *HarnessReviewerPreview, card *ProgramStandingReviewer) {
	standing.templateReviewer = func(ctx context.Context, model string) (*HarnessReviewerPreview, error) {
		return quote, ctx.Err()
	}
	standing.reviewers = func(ctx context.Context, program *Program, entryId Id, store *ProgramStore) (map[string]ProgramStandingReviewer, error) {
		if program.Id == (Id{}) || program.Validate(&standing.program) != nil || program.Template == nil || card == nil {
			return nil, ErrProgramStandingNotCovered
		}
		reviewers := map[string]ProgramStandingReviewer{}
		for _, agent := range program.Agents {
			if agent.Spec.Task != program.Template.Task || agent.Spec.Model == "" {
				return nil, ErrProgramStandingNotCovered
			}
			reviewers[agent.Spec.Name] = *card
		}
		return reviewers, ctx.Err()
	}
}

// Two reviews and a draft compete for the same run and monthly scope.
func TestProgramTemplateReviewBudget(t *testing.T) {
	ctx := t.Context()
	card := testStandingApproval()
	for _, agent := range card.Agents {
		agent.Reviewer = ProgramStandingReviewer{Choice: "auto", Model: "selected-model", Label: "A1", WorstCaseNanoUsd: 3}
	}
	version := &ProgramVersion{Program: &Program{Id: card.Schedule.ProgramId, Agents: make([]ProgramAgent, len(card.Agents))}, EntryId: NewId()}
	service := &ProgramStanding{actions: *DefaultProgramActionSettings()}
	service.reviewers = func(context.Context, *Program, Id, *ProgramStore) (map[string]ProgramStandingReviewer, error) {
		reviewers := map[string]ProgramStandingReviewer{}
		for _, agent := range card.Agents {
			reviewers[agent.Name] = agent.Reviewer
		}
		return reviewers, nil
	}
	card.Template = &ProgramTemplateApproval{Drafts: &ProgramTemplateDraftQuote{ExtraNanoUsd: 7}}
	amount := uint64(len(card.Agents))*6 + 7
	card.RunBudget.Amount, card.MonthBudget.Amount = amount, amount
	check := func(want bool) {
		t.Helper()
		_, err := service.resolvedReviewers(ctx, version, card, programReviewRun, nil)
		if (err == nil) != want {
			t.Fatal("joint budget", err)
		}
	}
	check(true)
	card.MonthBudget.Amount--
	check(false)
	card.MonthBudget.Amount++
	card.RunBudget.Amount--
	check(false)
	card.Template.Drafts.ExtraNanoUsd = ^uint64(0)
	check(false)
	card.Template.Drafts.ExtraNanoUsd = 0
	card.Agents[0].Reviewer.WorstCaseNanoUsd = ^uint64(0)
	check(false)
}
