//go:build !ios_extension && !sidecar_http

// QD-2181. A price observation never changes a schedule. An eligible
// choice must be in the reviewed canonical action and its current
// occurrence. No caller-provided quote material enters these checks.
package sidecar

import (
	"context"
	"time"
)

// In-memory evidence from the compatible, authenticated native reader.
// A real seller and matching reader contract are both release gates.
// No current producer supplies this source on a released device.
type programTimingSource func(context.Context, ProgramStandingSchedule) *programTimingQuote

// Changes to the program, price, reference units, grants or eligibility
// invalidate a pending confirmation even when the mode still looks good.
type programTimingProof struct {
	lastRun   Id
	entry     Id
	manifest  ProgramSha256
	readers   uint64
	policy    uint64
	agent     string
	units     inferTeeEstimate
	original  inferTeeOffer
	discount  inferTeeOffer
	anySeller bool
}

// Prices, compatible readers, complete last-run units, account and policy
// proof must still hold at every use. Neither a stored choice nor the
// earlier approval authorizes a purchase.
type programTimingQuote struct {
	proof   programTimingProof
	current func() bool
	choice  inferTeeSellerChoice
}

// Compare after per-call ceiling division as well as the exact posted
// rates. On-time work still needs room if a batch has to be abandoned.
func (self *ProgramStanding) reviewTiming(ctx context.Context, approval *ProgramStandingApproval) (programTimingProof, error) {
	var none programTimingProof
	if !approval.Schedule.CheapestBy {
		return none, nil
	}
	if self.timing == nil || ctx.Err() != nil {
		return none, ErrProgramStandingNotCovered
	}
	schedule := approval.Schedule
	trigger, err := ParseProgramTrigger(schedule.Trigger, schedule.Zone, &self.program)
	if err != nil || trigger.Window() <= 0 {
		return none, ErrProgramStandingNotCovered
	}
	quote := self.timing(ctx, schedule)
	if quote == nil || quote.current == nil || !quote.current() || ctx.Err() != nil {
		return none, ErrProgramStandingNotCovered
	}
	proof, choice := quote.proof, quote.choice
	due, next := proof.original, proof.discount
	if proof.lastRun == (Id{}) || proof.entry != schedule.ProgramEntryId || proof.manifest != schedule.ManifestSha256 ||
		proof.readers == 0 || proof.policy == 0 || proof.agent == "" || choice.settings == nil ||
		choice.settings.MinimumSavingPercent < 10 || choice.settings.MinimumSavingPercent > 100 ||
		choice.now.IsZero() || !choice.independent || choice.behind || choice.attended || choice.anySeller != proof.anySeller ||
		due.tier.Name != inferTierInteractive || due.start.After(choice.now) ||
		next.tier.Name != inferTierBatch && !next.start.After(choice.now) ||
		due.tier.InputNanoUsdPerMillion <= 0 || due.tier.OutputNanoUsdPerMillion <= 0 ||
		next.tier.InputNanoUsdPerMillion <= 0 || next.tier.OutputNanoUsdPerMillion <= 0 {
		return none, ErrProgramStandingNotCovered
	}
	found := false
	for _, agent := range approval.Agents {
		if agent != nil && agent.Name == proof.agent && agent.Model == due.name && agent.Label == string(due.label) {
			found = true
		}
	}
	before, ok := proof.units.billed(due.tier)
	after, cheaper := proof.units.billed(next.tier)
	if !found || !ok || !cheaper || after == 0 || after >= before || before > approval.RunBudget.Amount ||
		before > approval.MonthBudget.Amount || before-after < 1+(before-1)/10 {
		return none, ErrProgramStandingNotCovered
	}
	choice.cheapestBy = true
	choice.deadline = choice.now.Add(trigger.Window())
	choice.estimate = proof.units
	if choice.choose(ctx, due, []inferTeeOffer{next}) != next || !quote.current() || ctx.Err() != nil {
		return none, ErrProgramStandingNotCovered
	}
	return proof, nil
}

// Bind the immutable clock and timing choice to the actual approved
// occurrence. A wake or recovery cannot acquire a fresh window.
func (self *programScheduledRun) coversTiming(ctx context.Context, agent *harnessAgent, model string, now time.Time, discounted bool) bool {
	if self == nil || discounted && !self.cheapestBy || self.deadline.IsZero() || !now.Before(self.deadline) ||
		self.checkWindow(ctx) != nil || agent == nil || agent.lifeCtx == nil || agent.lifeCtx.Err() != nil ||
		agent.run == nil || !agent.run.scheduleRestricted || agent.run.schedule != self || agent.spec == nil || agent.id != agent.run.AgentId() ||
		model == "" || self.models[agent.spec.Name] != model || ctx.Value(approvalScheduleContextKey{}) != self ||
		scheduledReviewOf(ctx).owner != nil || !self.currentInference(ctx) {
		return false
	}
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if !life.started || life.closed || life.outcome != nil || life.pauseExpired {
		return false
	}
	for _, active := range life.agents {
		if active == agent {
			return self.checkWindow(ctx) == nil && agent.lifeCtx.Err() == nil
		}
	}
	return false
}
