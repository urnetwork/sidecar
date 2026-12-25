//go:build !ios_extension && !sidecar_http

// A compaction fork starts at four fifths of the working budget (§34.10).
// The foreground keeps its whole context until the trigger, and waits on
// a pending fork only after the provider reports a size refusal.

package sidecar

import (
	"context"
	"slices"
)

// A fixed summary request and its immutable input prefix.
type harnessAheadSummary struct {
	selection *InferCatalogResolution
	nodes     []*harnessContextNode
	system    string
	lead      *harnessCompactionLead
	cut       int
	branch    bool
	cancel    context.CancelFunc
	done      chan struct{}
	// Published by closing done.
	text string
	err  error
}

// Invalidate an obsolete fork without waiting on its transport.
func (self *harnessAgent) cancelAhead() {
	if self.ahead != nil {
		self.ahead.cancel()
		self.ahead = nil
	}
}

// A changed model, system prompt, tool set, edited branch or changed
// verified catalog row invalidates the fork. Appending turns does not.
func (self *harnessAheadSummary) applies(router InferRouter, selection *InferCatalogResolution, system string, nodes []*harnessContextNode) bool {
	if self.system != system || self.selection.Name != selection.Name || self.selection.Effort != selection.Effort ||
		len(nodes) < len(self.nodes) || !slices.Equal(self.nodes, nodes[:len(self.nodes)]) {
		return false
	}
	if _, verifies := router.(harnessSelectionRouter); verifies {
		return inferModelSelectionMatches(self.selection, selection)
	}
	return self.selection.Entry.ContextWindow == selection.Entry.ContextWindow
}

// Prepare at the early threshold, then install on the owning turn once needed.
func (self *harnessAgent) compactAhead(ctx context.Context, selection *InferCatalogResolution, threshold int64, overflow bool) error {
	tokens := self.contextTokens()
	if !overflow && tokens < threshold-threshold/5 {
		self.cancelAhead()
		return nil
	}
	self.stateLock.Lock()
	nodes := slices.Clone(self.contextNodes)
	leaf, system := self.leafNodeId, self.systemNodeId
	self.stateLock.Unlock()
	if self.ahead != nil && !self.ahead.applies(self.harness.router, selection, system, nodes) {
		self.cancelAhead()
	}
	if self.ahead == nil {
		if overflow {
			return ErrHarnessNothingToCompact
		}
		if self.lostSummary != nil {
			// the run goes on uncompacted, until the model refuses its length or the person says to summarize again
			return nil
		}
		_, keep := harnessWorkingBudget(self.harness.settings, selection.Entry)
		cut := harnessCompactionCut(nodes, keep)
		lead := harnessCompactionLeadOf(self.harness.settings, nodes, threshold)
		if cut <= lead.pinned || self.contextStrength() != self.harness.selectionStrength(selection) {
			return nil
		}
		branch := self.planCompactionBranch(nodes, lead, cut, leaf, system, "") == nil
		background, cancel := context.WithCancel(self.lifeCtx)
		pending := &harnessAheadSummary{selection: selection, nodes: nodes, system: system, lead: lead, cut: cut, branch: branch,
			cancel: cancel, done: make(chan struct{})}
		self.ahead = pending
		instruction := harnessCompactionInstructionFor(lead.summaryCount, lead.merge || !branch, "")
		self.summaries.Go(func() {
			defer close(pending.done)
			defer cancel()
			pending.text, pending.err = self.advisoryFrom(self.workContext(background), instruction, selection, harnessAdvisorySummary, leaf, system, nil)
		})
		return nil
	}
	if !overflow && tokens <= threshold {
		return nil
	}
	pending := self.ahead
	reason := HarnessCompactionThreshold
	if overflow {
		reason = HarnessCompactionOverflow
		if err := self.harness.Wait(ctx, &HarnessWait{Row: "K-25", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsAgent, On: "the prepared summary", AgentId: self.id, RunId: self.run.Id()}, pending.done, nil); err != nil {
			self.cancelAhead()
			return err
		}
	} else {
		select {
		case <-pending.done:
		default:
			return nil
		}
	}
	self.cancelAhead()
	if pending.err != nil {
		self.lostSummary = inferMaybeChargedOf(pending.err)
		if overflow && self.lostSummary != nil {
			return pending.err
		}
		if overflow {
			return ErrHarnessNothingToCompact
		}
		return nil
	}
	self.emit(NewHarnessCompactionStartEvent(reason))
	if err := self.installSummary(ctx, reason, nodes, pending.lead, pending.cut, pending.text+self.boundedIntentSections(threshold), leaf, system, pending.branch, tokens); err != nil {
		return err
	}
	self.noteCacheBreak(InferCacheBreakCompaction)
	return nil
}
