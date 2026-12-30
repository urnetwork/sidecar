//go:build !ios_extension && !sidecar_http

// Personal reviewer setup at T51 (QD-2153). The early quote authorizes
// no installation. The per-agent cards name the actual recipients.
package sidecar

import (
	"context"
	"maps"
	"slices"
)

// An explicit switch must still have the same scope and terms on this
// member. No model supplied by the repository can enter this call.
func (self *ProgramStanding) templateReviewerChoice(ctx context.Context, request *ProgramTemplateRequest) (*HarnessReviewerPreview, error) {
	if request.ReviewerModel == "" && request.ReviewerQuote == "" {
		return nil, nil
	}
	if _, ok := agentxSha256(request.ReviewerQuote); !ok || self.templateReviewer == nil ||
		programActionText("the delivery reviewer", request.ReviewerModel, &self.actions, false, false) != nil {
		return nil, ErrProgramStandingNotCovered
	}
	if request.ReviewerModel != "auto" && request.ReviewerModel != "none" {
		name, err := InferParseModelName(request.ReviewerModel, DefaultInferSettings())
		if err != nil || name.String() != request.ReviewerModel {
			return nil, ErrProgramStandingNotCovered
		}
	}
	quote, err := self.templateReviewer(ctx, request.ReviewerModel)
	if err != nil {
		return nil, err
	}
	if quote == nil || !quote.Template || quote.Quote != request.ReviewerQuote ||
		!harnessReviewChoiceValid(&quote.Choice, quote.Disclosure) {
		return nil, ErrProgramStandingNotCovered
	}
	if request.ReviewerModel == "none" {
		if quote.Choice.On || quote.Choice.Model != "auto" || quote.WorstCaseNanoUsd != 0 {
			return nil, ErrProgramStandingNotCovered
		}
	} else if !quote.Choice.On || quote.Choice.Model != request.ReviewerModel {
		return nil, ErrProgramStandingNotCovered
	}
	return quote, ctx.Err()
}

// Inherit only the same agent's verified personal setting. An update
// that changes the set of agents needs an explicit new selection.
func (self *Program) inheritTemplateReviewers(previous *Program) error {
	if previous == nil || !previous.Trusted || previous.Source != "" || previous.Template == nil ||
		!previous.matchesTemplateOrigin() || len(previous.Agents) != len(self.Agents) {
		return ErrProgramStandingNotCovered
	}
	for i := range self.Agents {
		from := previous.Agents[i].Spec
		spec := &self.Agents[i].Spec
		if from.Name != spec.Name || !harnessReviewChoiceValid(from.Reviewer, from.ReviewerDisclosure) {
			return ErrProgramStandingNotCovered
		}
		spec.Reviewer = from.Reviewer.clone()
		spec.ReviewerDisclosure = from.ReviewerDisclosure.clone()
	}
	return nil
}

// Check the terms of the selected model even though no program existed
// for the earlier quote. Auto resolves only after the workers are known.
func templateReviewerMatches(spec *HarnessAgentSpec, card ProgramStandingReviewer, quote *HarnessReviewerPreview) bool {
	switch {
	case spec.Reviewer == nil:
		return card.Choice == "auto"
	case !spec.Reviewer.On:
		return card.Choice == "none"
	case spec.Reviewer.Model == "auto":
		return card.Choice == "auto"
	case card.Choice != "named" || card.Model != spec.Reviewer.Model || quote != nil && quote.WorstCaseNanoUsd != card.WorstCaseNanoUsd:
		return false
	}
	disclosure := spec.ReviewerDisclosure
	if disclosure != nil && (disclosure.Model != card.Model || disclosure.Label != card.Label) {
		return false
	}
	return card.Label != programStandingLabelNone ||
		disclosure != nil && disclosure.Id == card.DisclosureId && disclosure.Version == card.DisclosureVersion
}

// On activation Check has already verified this grant against the
// current version through its scoped store. Never fetch a second store
// or consult the installing device's provisional quote on the runner.
func (self *ProgramTemplatePreview) matchesReviewers(approval *ProgramStandingApproval) bool {
	if approval == nil || len(self.Reviewers) == 0 || len(self.Reviewers) != len(approval.Agents) {
		return false
	}
	for _, agent := range approval.Agents {
		if agent == nil || agent.Reviewer.Choice == "" || agent.Reviewer != self.Reviewers[agent.Name] {
			return false
		}
	}
	return true
}

// Bind every agent and both reviews inside the two original limits.
// A draft reserves its own amount first. Missing prices cannot become
// an implicit choice to turn review off.
func (self *ProgramStanding) templateReviewers(ctx context.Context, request *ProgramTemplateRequest, preview *ProgramTemplatePreview, program *Program, previous *ProgramVersion, start *ProgramStandingStart) error {
	if program.hasReviewerChoice() || len(program.Agents) == 0 {
		return ErrProgramStandingNotCovered
	}
	var quote *HarnessReviewerPreview
	var err error
	if start != nil {
		if start.Verdict != ProgramStandingProceed || start.Version == nil || start.Scope == nil ||
			program.inheritTemplateReviewers(start.Version.Program) != nil {
			return ErrProgramStandingNotCovered
		}
	} else {
		quote, err = self.templateReviewerChoice(ctx, request)
		if err != nil {
			return err
		}
		if quote == nil && previous != nil {
			if preview.Proposal {
				// A changed import may be compared but cannot supply a choice.
				return nil
			}
			if err := program.inheritTemplateReviewers(previous.Program); err != nil {
				return err
			}
		}
	}
	for i := range program.Agents {
		spec := &program.Agents[i].Spec
		spec.Model = preview.Model
		spec.Task = preview.Task
		if quote != nil {
			spec.Reviewer = quote.Choice.clone()
			spec.ReviewerDisclosure = quote.Disclosure.clone()
		}
	}
	if start != nil {
		preview.Reviewers = map[string]ProgramStandingReviewer{}
		for _, agent := range start.Scope.Agents {
			if agent == nil {
				return ErrProgramStandingNotCovered
			}
			preview.Reviewers[agent.Name] = agent.Reviewer
		}
		if !preview.matchesReviewers(start.Scope) {
			return ErrProgramStandingNotCovered
		}
	} else {
		if self.reviewers == nil {
			return ErrProgramStandingNotCovered
		}
		proposed := program.clone()
		proposed.Id = NewId()
		if previous != nil {
			proposed.Id = previous.Program.Id
		}
		reviewers, err := self.reviewers(ctx, proposed, Id{}, nil)
		if err != nil {
			return err
		}
		preview.Reviewers = maps.Clone(reviewers)
	}
	if len(preview.Reviewers) != len(program.Agents) {
		return ErrProgramStandingNotCovered
	}
	room := min(preview.RunNanoUsd, preview.MonthNanoUsd)
	if preview.Drafts != nil {
		if preview.Drafts.ExtraNanoUsd > room {
			return ErrProgramStandingNotCovered
		}
		room -= preview.Drafts.ExtraNanoUsd
	}
	for _, agent := range program.Agents {
		card, ok := preview.Reviewers[agent.Spec.Name]
		if !ok || card.check(&self.actions) != nil || !templateReviewerMatches(&agent.Spec, card, quote) || card.WorstCaseNanoUsd > room/2 {
			return ErrProgramStandingNotCovered
		}
		room -= 2 * card.WorstCaseNanoUsd
	}
	return ctx.Err()
}

// Display the same per-agent terms on a terminal as on the kind 29 card.
func (self *ProgramTemplatePreview) ReviewLines() []string {
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(self.Reviewers)) {
		lines = append(lines, name+" · "+self.Reviewers[name].line())
	}
	if self.Drafts != nil {
		lines = append(lines, self.Drafts.line(self.evalAim()))
	}
	if self.Teach != nil {
		lines = append(lines, self.Teach.lines()...)
	}
	if self.Practice != nil {
		lines = append(lines, self.Practice.lines()...)
	}
	return lines
}
