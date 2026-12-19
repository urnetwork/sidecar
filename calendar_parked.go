//go:build !ios_extension && !sidecar_http

// A parked Add returns its ticket immediately. Only the later, journaled result message can
// carry its calendar notices (QD-2217). Neither the ticket nor text can reconstruct this witness.

package sidecar

import (
	"context"
	"sync/atomic"
)

// Retain the local installation that requested approval. A replacement host, gate, component
// or identity cannot inherit the result, even for the same call id and agent name.
type calendarParkedSource struct {
	agent      *harnessAgent
	host       *Sidecar
	identity   *SidecarIdentity
	generation int64
	gate       *ApprovalGate
	core       *CalendarTools
	component  *CalendarComponent
	claimed    atomic.Bool
}

// Bind before releasing the original invocation. The call and its approval proceed normally
// if no projection is available.
func captureCalendarParkedSource(agent *harnessAgent, tool HarnessTool) *calendarParkedSource {
	native, ok := tool.(*calendarHarnessTool)
	if !ok || native.name != CalendarToolAdd || native.proposalHarness != agent.harness || agent.profile != HarnessProfileLocal {
		return nil
	}
	host := native.proposalSidecar
	if host == nil || host.mailCalendarLocalCheck() != nil {
		return nil
	}
	source := &calendarParkedSource{agent: agent, host: host, identity: host.currentIdentity(), generation: host.lifecycleGeneration()}
	var err error
	if source.gate, err = host.ApprovalGate(); err != nil {
		return nil
	}
	if source.core, err = host.CalendarTools(); err != nil {
		return nil
	}
	if source.component, err = host.CalendarComponent(); err != nil {
		return nil
	}
	return source
}

// Recheck after any time spent waiting for the approval or in a steering queue.
func (self *calendarParkedSource) current(agent *harnessAgent) bool {
	if self.agent != agent || agent.profile != HarnessProfileLocal || agent.isClosed() {
		return false
	}
	host, err := harnessMailCalendarSidecar(agent.harness)
	if err != nil || host != self.host || host.mailCalendarLocalCheck() != nil {
		return false
	}
	identity := host.currentIdentity()
	if identity == nil || self.identity == nil || !identity.equal(self.identity) || host.lifecycleGeneration() != self.generation {
		return false
	}
	if gate, err := host.ApprovalGate(); err != nil || gate != self.gate {
		return false
	}
	component, err := host.CalendarComponent()
	return err == nil && component == self.component
}

// A transient, one-use receipt. Nothing in the journal or prompt serializes it.
type calendarParkedDelivery struct {
	source    *calendarParkedSource
	view      HarnessParkedCall
	text      string
	proposals *calendarProposalProjection
	spent     atomic.Bool
}

// The gate verifies the exact canonical action and per-event receipts in verifiedCalendarWriteAnswers.
// A local proposal, another approval or the result of a different execution cannot supply a card.
func (self *calendarParkedSource) delivery(view HarnessParkedCall, text string, proposals *calendarProposalProjection) *calendarParkedDelivery {
	if self == nil || proposals == nil || view.Outcome != HarnessParkedRan || view.ToolName != CalendarToolAdd ||
		view.ApprovalId == (Id{}) || view.ApprovalId != proposals.approval || proposals.core != self.core || proposals.host != self.host ||
		len(proposals.events) != 0 || view.AgentId != self.agent.id || view.RunId != self.agent.run.Id() || self.claimed.Swap(true) {
		return nil
	}
	return &calendarParkedDelivery{source: self, view: view, text: text, proposals: proposals}
}

// Delivery failure never permits a retry from a different journal entry.
func (self *calendarParkedDelivery) publish(ctx context.Context, agent *harnessAgent, origin *HarnessOrigin, message *HarnessPiMessage, seq uint64) {
	if self == nil || self.spent.Swap(true) || seq == 0 || ctx.Err() != nil || agent.lifeCtx.Err() != nil ||
		origin == nil || origin.Kind != HarnessOriginRun || origin.AgentId == nil || *origin.AgentId != self.view.AgentId ||
		origin.RunId == nil || *origin.RunId != self.view.RunId || agent.run.Id() != self.view.RunId || agent.id != self.view.AgentId ||
		message.Role() != HarnessPiRoleUser || message.Text() != self.text {
		return
	}
	// A receipt can remain queued for longer than the prior holder's entire
	// term. Its local clock alone cannot prove that the session is still held.
	if agent.lease != nil && !agent.sessionHeld(ctx) {
		return
	}
	agent.emitCalendarNotices(self.proposals, seq, func() bool {
		return ctx.Err() == nil && agent.lifeCtx.Err() == nil && agent.lease.live() &&
			agent.harness.clock.Now().Before(self.view.Expires) && self.source.current(agent)
	})
}
