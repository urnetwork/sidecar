package sidecar

import (
	"testing"
	"time"
)

// What a change of plan tells the person before they confirm: a smaller plan starts at the renewal, and the plan the
// month was paid at renews then, moved down before or not, so neither charges anything today; a larger one, and a first
// one, say nothing of the kind (D-BAL-8, DESIGN-COMPUTE §48.6).
func TestComputeTierReviewSaysWhatRenews(t *testing.T) {
	end := time.Date(2027, time.January, 3, 9, 0, 0, 0, time.UTC).UnixMilli()
	for _, c := range []struct {
		current ComputePeriod
		tier    ComputeTier
		want    string
	}{
		{ComputePeriod{Tier: "ultra", EndMs: end}, ComputeTierPro, "Compute Pro starts when Compute Ultra renews on Jan 3, 2027"},
		{ComputePeriod{Tier: "ultra", EndMs: end}, ComputeTierUltra, "Compute Ultra renews on Jan 3, 2027"},
		{ComputePeriod{Tier: "pro", EndMs: end}, ComputeTierUltra, ""},
		{ComputePeriod{}, ComputeTierMini, ""},
	} {
		review := &ComputeTierReview{Current: c.current, Tier: c.tier}
		if got := review.RenewalLine(); got != c.want {
			t.Errorf("%s asked for on %q: %q, want %q", c.tier.Name(), c.current.Tier, got, c.want)
		}
	}
}
