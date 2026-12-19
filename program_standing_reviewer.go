//go:build !ios_extension && !sidecar_http

// Bind each reviewer to the same program and price shown on the card.
// No settings, selections or provider credentials travel in a run request.
package sidecar

import "context"

// Only the private current offer resolver can give a reviewed program an
// active reviewer. Empty cards are still readable for historical lookup.
type programReviewers func(context.Context, *Program, Id, *ProgramStore) (map[string]ProgramStandingReviewer, error)

// Existing signed grants cannot be enlarged by a fresh selection.
type programReviewPhase int

const (
	programReviewPreview programReviewPhase = iota + 1
	programReviewFile
	programReviewRun
)

// Only an Auto choice already covered by a signed recipient may be used
// under an older card. Never add a disclosure that was not on that card.
func (self *ProgramStandingApproval) coversOldReviewer(reviewer ProgramStandingReviewer) bool {
	if reviewer.Choice != "auto" {
		return false
	}
	for _, agent := range self.Agents {
		if agent != nil && agent.Model == reviewer.Model && agent.Label == reviewer.Label && agent.DisclosureId == reviewer.DisclosureId && agent.DisclosureVersion == reviewer.DisclosureVersion {
			return true
		}
	}
	return false
}

// The approval and its original canonical bytes remain unchanged at
// start. Only the effective copy may receive an older card's Auto quote.
// Narrowed budgets must still cover two checks for each reviewer.
func (self *ProgramStanding) resolvedReviewers(ctx context.Context, version *ProgramVersion, approval *ProgramStandingApproval, phase programReviewPhase, store *ProgramStore) (*ProgramStandingApproval, error) {
	if self.reviewers == nil || version == nil || version.Program == nil || approval == nil || version.EntryId == (Id{}) ||
		version.Program.Id != approval.Schedule.ProgramId || len(approval.Agents) == 0 || len(approval.Agents) != len(version.Program.Agents) {
		return nil, ErrProgramStandingNotCovered
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	quotes, err := self.reviewers(ctx, version.Program, version.EntryId, store)
	if err != nil {
		return nil, err
	}
	if len(quotes) != len(approval.Agents) {
		return nil, ErrProgramStandingNotCovered
	}
	copyOf := *approval
	copyOf.Agents = make([]*ProgramStandingAgent, len(approval.Agents))
	room := min(approval.RunBudget.Amount, approval.MonthBudget.Amount)
	if approval.Template != nil && approval.Template.Drafts != nil {
		extra := approval.Template.Drafts.ExtraNanoUsd
		if extra > room {
			return nil, ErrProgramStandingNotCovered
		}
		room -= extra
	}
	seen := map[string]bool{}
	for i, agent := range approval.Agents {
		if agent == nil || seen[agent.Name] {
			return nil, ErrProgramStandingNotCovered
		}
		seen[agent.Name] = true
		quote, ok := quotes[agent.Name]
		if !ok || quote.Choice == "" || quote.check(&self.actions) != nil || quote.WorstCaseNanoUsd > room/2 {
			return nil, ErrProgramStandingNotCovered
		}
		if phase != programReviewPreview && quote != agent.Reviewer && !(phase == programReviewRun && agent.Reviewer == (ProgramStandingReviewer{}) && approval.coversOldReviewer(quote)) {
			return nil, ErrProgramStandingNotCovered
		}
		room -= 2 * quote.WorstCaseNanoUsd
		bound := *agent
		bound.Reviewer = quote
		copyOf.Agents[i] = &bound
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &copyOf, nil
}
