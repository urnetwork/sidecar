//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"testing"
)

// Repins a name once, after the Harness has read the catalog used to decide whether compaction is due.
type harnessCompactionCatalogRouter struct {
	*harnessStrengthTestRouter
	lookups int
	repin   func()
}

func (self *harnessCompactionCatalogRouter) Catalog(ctx context.Context) (*InferCatalog, error) {
	self.lookups += 1
	catalog, err := self.harnessStrengthTestRouter.Catalog(ctx)
	if err == nil && self.repin != nil {
		self.repin()
		self.repin = nil
	}
	return catalog, err
}

// The Harness resolves a named model through a router's catalogForModel where it has one (inferCatalogForModel), as
// the Sidecar's router does; this one's goes through Catalog, so that lookup is the one counted and repinned.
func (self *harnessCompactionCatalogRouter) catalogForModel(ctx context.Context, model string) (*InferCatalog, error) {
	return self.Catalog(ctx)
}

// Admission must refuse the stale selection, even when the replacement still answers the same name.
func TestHarnessCompactionUsesTheDueSelection(t *testing.T) {
	settings := DefaultHarnessSettings()
	// Any nonempty context is due and the summary replaces all of it.
	settings.CompactionReserveTokenCount = 0
	settings.CompactionReserveFraction = 1
	settings.CompactionKeepTokenCount = 0
	settings.CompactionKeepFraction = 0
	world := newHarnessStrengthTestWorldWith(t, settings, nil)
	router := &harnessCompactionCatalogRouter{harnessStrengthTestRouter: world.router}
	world.harness.router = router
	agent := world.agent(t, harnessStrengthTestWeakModel)
	message := NewHarnessPiUserMessage("A message to summarize.", nil, agent.harness.clock.Now().UnixMilli())
	if _, err := agent.journalMessage(t.Context(), message, false, ""); err != nil {
		t.Fatal(err)
	}
	if agent.contextTokens() <= 0 || agent.contextStrength() != HarnessStrengthWeak {
		t.Fatal("expected a nonempty weak context")
	}
	before := router.lookups
	replacement := testInferHarnessStrengthReplacement(t)
	router.repin = func() {
		world.check.policy.setPolicy(replacement, nil)
	}

	err := agent.compactIfDue(t.Context())
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if refused.Reason != inferRefusedRuleSelectionChanged || router.lookups != before+1 || router.admissions != 1 {
		t.Fatalf("compaction used %d catalog lookups and %d admissions, got %+v", router.lookups-before, router.admissions, refused)
	}
	if world.check.dispatched() != 0 || agent.contextStrength() != HarnessStrengthWeak ||
		len(world.journal.entries(agent.run.Id(), HarnessPiEntryCompaction)) != 0 {
		t.Fatal("a stale compaction dispatched, changed strength or committed a summary")
	}
}
