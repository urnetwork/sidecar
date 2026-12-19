package model

// The ledger's settings and the root's store products name the same compute tiers (DESIGN-COMPUTE §48.5, §48.17;
// D-TIER-1, D-TIER-12; QD-702): server sells and credits by the ledger's TierPlans (controller's
// ComputeTierProductSettings), and the device's compute client offers the root's default products, so the two lists
// stay one: each tier, in order, at one price and its compute credits, and compute_tier's numbers and words the root's.

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestComputeStoreProductsMatchTheLedger(t *testing.T) {
	ledger := DefaultComputeLedgerSettings()
	products := sidecar.ComputeStoreProducts(sidecar.DefaultComputeStoreProductSettings())
	if len(products) != len(ledger.TierPlans) {
		t.Fatalf("%d products on the device and %d tiers in the ledger", len(products), len(ledger.TierPlans))
	}
	for i, product := range products {
		plan := ledger.TierPlans[i]
		if ComputeTierLevel(product.Tier) != plan.Tier || product.PriceNanoUsd != plan.PriceNanoUsd || product.ComputeCredits != plan.ComputeCredits {
			t.Errorf("the device sells %s at %d with %d credits, the ledger %s at %d with %d", product.Tier.Name(), product.PriceNanoUsd,
				product.ComputeCredits, plan.Tier, plan.PriceNanoUsd, plan.ComputeCredits)
		}
	}
	for _, tier := range []sidecar.ComputeTier{sidecar.ComputeTierMini, sidecar.ComputeTierPro, sidecar.ComputeTierUltra} {
		level := ComputeTierLevel(tier)
		if !level.Valid() || level.String() != tier.String() {
			t.Errorf("compute_tier holds %s as %d, %s", tier.Name(), level, level)
		}
	}
	if ComputeTierLevel(4).Valid() {
		t.Error("compute_tier names a fourth tier")
	}
}
