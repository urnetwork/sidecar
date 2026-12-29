//go:build !ios_extension && !sidecar_http

// The person chooses a model. All other draft terms come from a verified
// current offer and must fit the existing limits before any evidence read.
package sidecar

import (
	"context"
	"reflect"
)

// Resolve the exact per-run amount from the selected repository's private
// plan. The quote includes every extra arm, even if no draft later helps.
func (self *ProgramStanding) quoteDrafts(snapshot *ProgramTemplateRepository, template, model, library, skill string) (*ProgramTemplateDraftQuote, error) {
	if model == "" {
		return nil, nil
	}
	if template != "evals" || snapshot == nil || snapshot.DraftQuote == nil || self.models == nil ||
		!programTemplateDraftChoice(model, &self.actions) {
		return nil, ErrProgramTemplateUnavailable
	}
	if _, err := InferParseModelName(model, DefaultInferSettings()); err != nil {
		return nil, ErrProgramTemplateUnavailable
	}
	quote, err := snapshot.DraftQuote(model)
	if err != nil {
		return nil, err
	}
	if library != "" {
		// no arm of a rule is drafted, only the one skill
		if snapshot.TeachOffer == nil {
			return nil, ErrProgramTemplateUnavailable
		}
		offer, err := snapshot.TeachOffer(library, model)
		if err != nil {
			return nil, err
		}
		if offer.Library != library {
			return nil, ErrProgramTemplateUnavailable
		}
		quote.ExtraNanoUsd = offer.DraftNanoUsd
	}
	if skill != "" {
		// what one task's sessions cost. How many are drafted is the run's to count and its budget's to hold, so that a
		// merged task changes nothing the person signed
		if snapshot.PracticeOffer == nil {
			return nil, ErrProgramTemplateUnavailable
		}
		offer, err := snapshot.PracticeOffer(skill, model)
		if err != nil {
			return nil, err
		}
		if offer.Skill != skill {
			return nil, ErrProgramTemplateUnavailable
		}
		quote.ExtraNanoUsd = offer.TaskNanoUsd
	}
	if quote.check(template, model, &self.actions) != nil {
		return nil, ErrProgramStandingNotCovered
	}
	info, err := self.models.StandingModel(model)
	if err != nil || info == nil || string(info.Label) != quote.Label || info.DisclosureId != quote.DisclosureId || info.DisclosureVersion != quote.DisclosureVersion {
		return nil, ErrProgramStandingNotCovered
	}
	return &quote, nil
}

// Adds the drafts' price to what a run may cost, as far as the person's ceiling and the month allow: neither ever rises
// for a quote. What a run costs beyond that is asked for once, before anything is spent (§41.19), as it is where drafts
// are turned on later. A price that alone passes a limit is refused, since no approval could carry it.
func (self *ProgramTemplatePreview) includeDrafts(quote *ProgramTemplateDraftQuote, ceiling uint64) error {
	if quote == nil {
		return nil
	}
	room := min(ceiling, self.MonthNanoUsd)
	if self.RunNanoUsd > room || quote.ExtraNanoUsd > room {
		return ErrProgramStandingNotCovered
	}
	self.RunNanoUsd += min(quote.ExtraNanoUsd, room-self.RunNanoUsd)
	self.Drafts = quote
	return nil
}

// Historical checks bind the model and the approved quote. They must
// not read today's price or interpret a choice on an imported program.
func (self *Program) matchesTemplateApproval(card *ProgramTemplateApproval) bool {
	expected := self.templateApproval()
	if expected == nil || card == nil {
		return expected == nil && card == nil
	}
	if card.Drafts.check(expected.Id, self.Template.Selection.DraftModel, DefaultProgramActionSettings()) != nil {
		return false
	}
	expected.Drafts = card.Drafts
	return reflect.DeepEqual(card, expected)
}

// Re-resolve under current membership before approval, filing and use.
// Neither a previous personal choice nor a stored quote supplies evidence
// of today's offer, authorization, disclosure or price.
func (self *ProgramStanding) currentDrafts(ctx context.Context, program *Program) (*ProgramTemplateDraftQuote, error) {
	if program == nil {
		return nil, ErrProgramInvalid
	}
	template := program.Template
	if template == nil || template.Selection == nil || template.Selection.DraftModel == "" {
		return nil, nil
	}
	selected := template.Selection
	if self.program.TemplateHost == nil || !program.Trusted || program.Source != "" || !program.matchesTemplateInstall() {
		return nil, ErrProgramTemplateUnavailable
	}
	snapshot, err := self.program.TemplateHost.TemplateRepository(ctx, selected.Repository, template.Task)
	if err != nil {
		return nil, err
	}
	return self.quoteDrafts(snapshot, template.Id, selected.DraftModel, selected.Library, selected.Practice)
}

// A changed selection or bill changes the preview and the whole signed
// approval. A stale review must not reach the gate or a private checker.
func (self *ProgramStanding) checkDrafts(ctx context.Context, program *Program, approval *ProgramStandingApproval) error {
	if program == nil || approval == nil || !program.matchesTemplateApproval(approval.Template) {
		return ErrProgramStandingNotCovered
	}
	if approval.Template == nil || approval.Template.Drafts == nil {
		return nil
	}
	quote, err := self.currentDrafts(ctx, program)
	if err != nil || quote == nil || *quote != *approval.Template.Drafts || quote.ExtraNanoUsd > min(approval.RunBudget.Amount, approval.MonthBudget.Amount) {
		return ErrProgramStandingNotCovered
	}
	return ctx.Err()
}
