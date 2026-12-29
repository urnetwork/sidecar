//go:build !ios_extension && !sidecar_http

// Resolve one program quote at T51 or T18, again on acceptance and
// before execution. A quote never registers an agent, spends money,
// acknowledges a disclosure or gives a template authority to choose.
package sidecar

import (
	"context"
	"math"

	"google.golang.org/protobuf/proto"
)

// Check the installed version, including metadata outside the manifest.
// The zero id belongs only to a proposed, unsaved definition.
func (self *ProgramStore) checkReviewProgram(ctx context.Context, program *Program, entryId Id) error {
	if entryId == (Id{}) {
		return ctx.Err()
	}
	version, err := self.Get(ctx, program.Id)
	if err != nil {
		return err
	}
	if version == nil || version.Program == nil || version.EntryId != entryId {
		return ErrHarnessReviewUnavailable
	}
	return checkReviewDefinition(program, version.Program)
}

// Compare the complete definitions with their predecessor omitted on
// both sides. A matching agent list alone does not bind a changed goal.
func checkReviewDefinition(program, current *Program) error {
	if program == nil || current == nil {
		return ErrProgramInvalid
	}
	settings := DefaultProgramSettings()
	expected, err := programBodyOf(current, nil, settings)
	if err != nil {
		return err
	}
	actual, err := programBodyOf(program, nil, settings)
	if err != nil || !proto.Equal(expected, actual) {
		return ErrHarnessReviewUnavailable
	}
	return nil
}

// A standing approval binds the effective model, never merely the word
// Auto. Never silently omit an unavailable reviewer or reprice a paid
// check at zero. A personal plan and a local model have no balance hold.
func programReviewCard(choice HarnessReviewer, pick *harnessReviewPick, disclosure *HarnessReviewDisclosure, worst uint64) (ProgramStandingReviewer, error) {
	if pick == nil || harnessReviewPrivacy(pick.selection) == 0 || !choice.On || worst > math.MaxUint64/2 {
		return ProgramStandingReviewer{}, ErrHarnessReviewUnavailable
	}
	selection := pick.selection
	card := ProgramStandingReviewer{Choice: "auto", Model: selection.Name, Label: string(selection.Entry.Label), SameFamily: pick.sameFamily, WorstCaseNanoUsd: worst}
	if choice.Model != "auto" {
		if choice.Model != selection.Name {
			return ProgramStandingReviewer{}, ErrHarnessReviewUnavailable
		}
		card.Choice = "named"
	}
	if card.Label == programStandingLabelNone {
		if disclosure == nil || disclosure.Model != selection.Name || disclosure.Label != card.Label || disclosure.Id != selection.Entry.DisclosureId() || disclosure.Version == 0 {
			return ProgramStandingReviewer{}, ErrHarnessReviewAcknowledgment
		}
		card.DisclosureId, card.DisclosureVersion = disclosure.Id, disclosure.Version
	}
	if err := card.check(DefaultProgramActionSettings()); err != nil {
		return ProgramStandingReviewer{}, err
	}
	return card, nil
}

// Obtain a current disclosure from the same registry used by the
// person's confirmed settings. Only a named change can introduce a new
// recipient. Auto was restricted to the workers' existing disclosures.
func (self *Sidecar) programReviewer(ctx context.Context, harness *Harness, spec *HarnessAgentSpec, names []string) (ProgramStandingReviewer, error) {
	if !harnessReviewChoiceValid(spec.Reviewer, spec.ReviewerDisclosure) {
		return ProgramStandingReviewer{}, ErrHarnessReviewUnavailable
	}
	setup := harnessReviewSetup{program: true, choice: spec.Reviewer}
	choice := harnessReviewChoice{Reviewer: setup.reviewer(), Disclosure: spec.ReviewerDisclosure}
	if !choice.Reviewer.On {
		return ProgramStandingReviewer{Choice: "none"}, nil
	}
	if origin, ok := ctx.Value(programScheduledReviewRefreshKey{}).(*programScheduledRun); ok {
		if origin == nil || origin.models[spec.Name] != spec.Model {
			return ProgramStandingReviewer{}, ErrProgramScheduleRefused
		}
		ctx = origin.role(spec.Name).context(ctx)
	}
	pick, err := harness.selectDeliveryReviewer(ctx, spec, names, nil, &choice, nil, false)
	if err != nil {
		return ProgramStandingReviewer{}, err
	}
	selected := pick.selection
	var worst uint64
	if harnessRunBudgetBinds(selected.Entry) {
		if harness.runBudgets == nil {
			return ProgramStandingReviewer{}, ErrHarnessReviewUnavailable
		}
		var ok bool
		if worst, ok = harness.runBudgets.WorstCase(selected.Entry); !ok {
			return ProgramStandingReviewer{}, ErrHarnessReviewUnavailable
		}
	}
	disclosure := choice.Disclosure
	if disclosure != nil && !harnessReviewDisclosed(self, selected, disclosure) {
		return ProgramStandingReviewer{}, ErrHarnessReviewAcknowledgment
	}
	if selected.Entry.Label == ComputeLabelNone && choice.Reviewer.Model == "auto" {
		registry, err := self.ComputeDisclosureRegistry()
		if err != nil {
			return ProgramStandingReviewer{}, err
		}
		id := selected.Entry.DisclosureId()
		current, err := registry.Disclosure(id)
		if err != nil || current == nil || current.Label != selected.Entry.Label {
			return ProgramStandingReviewer{}, ErrHarnessReviewUnavailable
		}
		disclosure = &HarnessReviewDisclosure{Model: selected.Name, Label: string(current.Label), Id: id, Version: current.Version()}
	}
	return programReviewCard(choice.Reviewer, pick, disclosure, worst)
}

// Return one exact, current card per named agent, including explicit off.
// Activation must compare the whole map and bind it to the approved
// definition. A template or worker cannot turn this read into a change.
func (self *Sidecar) ProgramReviewers(ctx context.Context, program *Program, entryId Id) (map[string]ProgramStandingReviewer, error) {
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	return self.programReviewersAt(ctx, program, entryId, store)
}

// A scheduled run already has its read-only store scoped by the current
// activation. Retain that scope and the same local record throughout.
// This method cannot supply a runner id or grant access to a vault.
func (self *Sidecar) programReviewersAt(ctx context.Context, program *Program, entryId Id, store *ProgramStore) (map[string]ProgramStandingReviewer, error) {
	record, err := self.Record()
	if err != nil || store == nil || record == nil || store.record != record {
		return nil, ErrProgramVaultUnavailable
	}
	if err := program.Validate(&store.settings); err != nil {
		return nil, err
	}
	before, err := store.readableVaultScope()
	if err != nil || before.memberId == (Id{}) || before.vaultId == (Id{}) {
		return nil, ErrProgramVaultUnavailable
	}
	program = program.clone()
	if err := store.checkReviewProgram(ctx, program, entryId); err != nil {
		return nil, err
	}
	harness, err := self.Harness()
	if err != nil {
		return nil, err
	}
	// an enclave lists its sponsor's models by one read of their picks, for every agent
	ctx = self.withModelEnclaveConfigCheck(ctx)
	names := make([]string, 0, len(program.Agents))
	for _, agent := range program.Agents {
		names = append(names, agent.Spec.Model)
	}
	cards := map[string]ProgramStandingReviewer{}
	room := uint64(math.MaxUint64)
	for i := range program.Agents {
		spec := &program.Agents[i].Spec
		card, err := self.programReviewer(ctx, harness, spec, names)
		if err != nil {
			return nil, err
		}
		if card.WorstCaseNanoUsd > room/2 {
			return nil, ErrHarnessReviewUnavailable
		}
		room -= 2 * card.WorstCaseNanoUsd
		cards[spec.Name] = card
	}
	// the models were chosen since the first look, so this one reads the store again, inside a check too
	if err := store.checkReviewProgram(withoutRecordSyncOnce(ctx), program, entryId); err != nil {
		return nil, err
	}
	after, err := store.readableVaultScope()
	if err != nil || before != after || ctx.Err() != nil {
		return nil, ErrProgramVaultUnavailable
	}
	return cards, nil
}
