//go:build !ios_extension && !sidecar_http

// Existing schedule fixtures use only their own isolated reviewer offer.
// The normal constructor still requires the current, verified catalog.
package sidecar

import (
	"context"
	"errors"
	"testing"
)

// Give one synthetic fixture a current reviewer priced within its small
// budget. No signer, authority or program global is replaced here.
func StandingReviewersForTest(standing *ProgramStanding) {
	standing.reviewers = func(ctx context.Context, program *Program, _ Id, _ *ProgramStore) (map[string]ProgramStandingReviewer, error) {
		quotes := map[string]ProgramStandingReviewer{}
		for _, agent := range program.Agents {
			quotes[agent.Spec.Name] = ProgramStandingReviewer{Choice: "auto", Model: "fixture/reviewer", Label: "A1"}
		}
		return quotes, ctx.Err()
	}
}

// Has the fixture's reviewers check the program in the store they were given first, as this device's own do.
func StandingReviewersReadForTest(standing *ProgramStanding) {
	resolve := standing.reviewers
	standing.reviewers = func(ctx context.Context, program *Program, entryId Id, store *ProgramStore) (map[string]ProgramStandingReviewer, error) {
		if store != nil {
			if err := store.checkReviewProgram(ctx, program, entryId); err != nil {
				return nil, err
			}
		}
		return resolve(ctx, program, entryId, store)
	}
}

// Has the read of the fixture's reviewers end with what answer gives as an approved schedule is written.
func StandingReviewersEndForTest(standing *ProgramStanding, answer func() error) {
	resolve := standing.reviewers
	standing.reviewers = func(ctx context.Context, program *Program, entryId Id, store *ProgramStore) (map[string]ProgramStandingReviewer, error) {
		if store != nil {
			if err := answer(); err != nil {
				return nil, err
			}
		}
		return resolve(ctx, program, entryId, store)
	}
}

// Preserve old canonical bytes while refusing unknown prices, an extra
// recipient under an old card, and a review over the narrowed budget.
func TestProgramStandingResolvedReviewers(t *testing.T) {
	card := testStandingApproval()
	version := &ProgramVersion{Program: &Program{Id: card.Schedule.ProgramId, Agents: make([]ProgramAgent, len(card.Agents))}, EntryId: card.Schedule.ProgramEntryId}
	for i, agent := range card.Agents {
		version.Program.Agents[i].Spec.Name = agent.Name
	}
	standing := &ProgramStanding{actions: *DefaultProgramActionSettings()}
	if _, err := standing.resolvedReviewers(t.Context(), version, card, programReviewPreview, nil); err == nil {
		t.Fatal("review unavailable")
	}
	StandingReviewersForTest(standing)
	reviewed, err := standing.resolvedReviewers(t.Context(), version, card, programReviewPreview, nil)
	if err != nil || reviewed.Agents[0].Reviewer.Model != "fixture/reviewer" || card.Agents[0].Reviewer.Choice != "" {
		t.Fatal("preview", err)
	}
	if _, err := standing.resolvedReviewers(t.Context(), version, card, programReviewRun, nil); err == nil {
		t.Fatal("new recipient on an old approval")
	}
	if _, err := standing.resolvedReviewers(t.Context(), version, reviewed, programReviewFile, nil); err != nil {
		t.Fatal("unchanged file", err)
	}
	current := map[string]ProgramStandingReviewer{}
	for _, agent := range card.Agents {
		current[agent.Name] = ProgramStandingReviewer{Choice: "auto", Model: card.Agents[0].Model, Label: card.Agents[0].Label, WorstCaseNanoUsd: 5}
	}
	standing.reviewers = func(context.Context, *Program, Id, *ProgramStore) (map[string]ProgramStandingReviewer, error) {
		return current, nil
	}
	if _, err := standing.resolvedReviewers(t.Context(), version, reviewed, programReviewFile, nil); err == nil {
		t.Fatal("changed price and model")
	}
	if _, err := standing.resolvedReviewers(t.Context(), version, card, programReviewRun, nil); err != nil {
		t.Fatal("old approval within its existing scope", err)
	}
	card.RunBudget.Amount = 19
	if _, err := standing.resolvedReviewers(t.Context(), version, card, programReviewRun, nil); err == nil {
		t.Fatal("missing one check")
	}
	card.RunBudget.Amount = 20
	exact, err := standing.resolvedReviewers(t.Context(), version, card, programReviewPreview, nil)
	if err != nil {
		t.Fatal("two checks per agent", err)
	}
	quote := current[card.Agents[0].Name]
	quote.WorstCaseNanoUsd--
	current[card.Agents[0].Name] = quote
	if _, err := standing.resolvedReviewers(t.Context(), version, exact, programReviewRun, nil); err == nil {
		t.Fatal("changed price")
	}
	delete(current, card.Agents[1].Name)
	if _, err := standing.resolvedReviewers(t.Context(), version, card, programReviewPreview, nil); err == nil {
		t.Fatal("missing quote")
	}
}

// A scoped read forwards exactly the store already checked by the
// activation. The resolver must not open a different member's vault.
func TestProgramStandingReviewScopedStore(t *testing.T) {
	card := testStandingApproval()
	version := &ProgramVersion{Program: &Program{Id: card.Schedule.ProgramId, Agents: make([]ProgramAgent, len(card.Agents))}, EntryId: card.Schedule.ProgramEntryId}
	for i, agent := range card.Agents {
		version.Program.Agents[i].Spec.Name = agent.Name
	}
	standing := &ProgramStanding{actions: *DefaultProgramActionSettings()}
	StandingReviewersForTest(standing)
	reviewed, err := standing.resolvedReviewers(t.Context(), version, card, programReviewPreview, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := &ProgramStore{}
	called := false
	resolve := standing.reviewers
	standing.reviewers = func(ctx context.Context, program *Program, entry Id, current *ProgramStore) (map[string]ProgramStandingReviewer, error) {
		called = true
		if current != store || entry != version.EntryId {
			t.Fatal("activation's verified store changed")
		}
		return resolve(ctx, program, entry, current)
	}
	if _, err := standing.resolvedReviewers(t.Context(), version, reviewed, programReviewRun, store); err != nil || !called {
		t.Fatal("scoped review", err)
	}
}

// The device's own model sends nothing to a provider, so its label waits for no policy. Any other model still does.
func TestProgramStandingModelLocal(t *testing.T) {
	models := &programStandingRegistryModels{infer: DefaultInferSettings(), registry: func() (*ComputeDisclosureRegistry, error) {
		return nil, errors.New("no verified policy")
	}}
	local, err := models.StandingModel("local-worker-off")
	if err != nil || local.Label != ComputeLabelLocal || local.DisclosureId != "" {
		t.Fatalf("local model %+v %v", local, err)
	}
	if remote, err := models.StandingModel("example-worker-off"); err == nil {
		t.Fatalf("a provider's label came from no policy: %+v", remote)
	}
}
