//go:build !ios_extension && !sidecar_http

// The Harness's part of Any verified seller (infer_tee_seller_run.go): which run a call belongs to, whether a person
// waits for it, and the picked seller as the way back.
package sidecar

import (
	"context"
	"time"
)

// Where this call of the agent's run goes instead of the seller its model names; nil for that seller. A call to no
// remote model, and a Harness that keeps no ledger of run budgets, never leaves it.
func (self *harnessAgent) runSeller(ctx context.Context, router *inferRouter, primary *InferCatalogResolution, tokens int64) *inferTeeSellerMove {
	if router == nil || router.sellers == nil || self.run == nil || self.harness.runBudgets == nil {
		return nil
	}
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.meter.charged || self.meter.incomplete || 0 < self.meter.turns
	}()
	return router.runSeller(ctx, &inferTeeSellerStart{
		runId: self.run.AffinityRunId(), callerId: self.run.Id(), primary: primary, started: started, attended: self.harness.ui.Attached(self.run.Id()),
		task: self.spec.Task, strength: self.contextStrength().effective(), worstCase: self.harness.runBudgets.WorstCase,
		firstToken: func(entry *InferCatalogEntry) time.Duration {
			key := harnessTiming(entry, tokens)
			key.effort = primary.Effort
			return router.tokenTimes.measured(key, entry, self.harness.settings)
		},
	})
}

// The hold a call at the seller its run chose is sent under, given the picked seller's: that one while it covers the
// call, else one of the call's own. False where a budget has no room for it; nothing is held then.
func (self *harnessAgent) holdAtSeller(move *inferTeeSellerMove, hold *harnessRunBudgetHold) (*harnessRunBudgetHold, bool) {
	if !move.dearer {
		return hold, true
	}
	hold.release()
	own, refused := self.admitRunBudget(move.selection)
	return own, refused == nil
}

// Whether a failure at the seller a run chose is one the picked seller may still answer: nothing was charged for it.
// Where nobody can tell, the call ends with its failure, so that no one pays for it twice.
func harnessSellerCannot(failure *InferError) bool {
	return failure != nil && !failure.taken && (harnessRunBudgetUnsent(failure) || inferCanFailOver(failure))
}

// Whether a call at the seller a run chose ended with no answer and may still be charged. It is repeated nowhere, and
// the run's next call goes to the picked seller.
func harnessSellerLost(failure *InferError) bool {
	return failure != nil && failure.taken && failure.Code != InferErrorCanceled
}

// Sends the turn to the seller the person picked, which the run then keeps. Its budgets and checks are its own, as for
// a run that never left it.
func (self *harnessTurnRoute) toPicked(ctx context.Context) (*harnessTurnAttempt, error) {
	self.seller.leave()
	self.left = self.seller.selection.Entry.Provider
	self.seller = nil
	hold, refused := self.agent.admitRunBudget(self.primary)
	if refused != nil {
		return nil, refused
	}
	attempt, err := self.open(ctx, self.primary, hold, false)
	if err != nil {
		return self.failOver(ctx, err)
	}
	return attempt, nil
}

// What the turn says of a seller that wasn't expected to answer it; empty where the expected one did. The badge names
// the seller of every message, so a run that keeps the seller it chose says nothing more.
func (self *harnessTurnRoute) notice(winner *harnessTurnAttempt) string {
	expected := self.primary
	if self.seller != nil {
		expected = self.seller.selection
	}
	switch {
	case winner.hedge || winner.selection.Name != expected.Name:
		return self.moveNotice(winner.hedge, winner.selection.Entry.Provider, expected.Entry.Provider)
	case self.left != "":
		return winner.selection.Entry.Provider + " answers this run now because " + self.left + " could not"
	}
	return ""
}

// Where a call beside the run's turns goes, a compaction's summary or a consult: the seller the run is at.
func (self *harnessAgent) keptSeller(ctx context.Context, request *InferRequest, primary *InferCatalogResolution) *inferTeeSellerMove {
	router := self.harness.turnRouter()
	if router == nil || router.sellers == nil || primary == nil || primary.Entry == nil || !primary.Entry.remote() {
		return nil
	}
	return self.runSeller(ctx, router, primary, self.harness.hedgePromptTokens(ctx, primary.Entry, request))
}
