//go:build !ios_extension && !sidecar_http

package sidecar

// What a change of plan tells its person before they confirm it (compute_tiers.go).

import (
	"testing"
	"time"
)

// What a change of plan tells the person before they confirm: a smaller plan starts at the renewal, and the plan the
// month was paid at renews then, moved down before or not, so neither charges anything today; a cancelled plan chosen
// again renews then, and a smaller one starts as it ends; a larger one than a cancelled plan, paid for today, says that
// it renews; any other larger one, and a first one, say nothing of the kind (D-BAL-8, DESIGN-COMPUTE §48.6).
func TestComputeTierReviewSaysWhatRenews(t *testing.T) {
	end := time.Date(2027, time.January, 3, 9, 0, 0, 0, time.UTC).UnixMilli()
	for _, c := range []struct {
		current ComputePeriod
		tier    ComputeTier
		want    string
		again   string
	}{
		{current: ComputePeriod{Tier: "ultra", EndMs: end}, tier: ComputeTierPro, want: "Compute Pro starts when Compute Ultra renews on Jan 3, 2027"},
		{current: ComputePeriod{Tier: "ultra", EndMs: end}, tier: ComputeTierUltra, want: "Compute Ultra renews on Jan 3, 2027"},
		{current: ComputePeriod{Tier: "ultra", State: "active", EndMs: end}, tier: ComputeTierMini, want: "Compute Mini starts when Compute Ultra renews on Jan 3, 2027"},
		{current: ComputePeriod{Tier: "ultra", State: "ending", EndMs: end}, tier: ComputeTierMini,
			want: "Compute Ultra was cancelled and ends on Jan 3, 2027, and Compute Mini starts then"},
		{current: ComputePeriod{Tier: "ultra", State: "ending", EndMs: end}, tier: ComputeTierUltra,
			want: "Compute Ultra was cancelled and renews again on Jan 3, 2027"},
		{current: ComputePeriod{Tier: "pro", State: "ending", EndMs: end}, tier: ComputeTierUltra,
			again: "Compute Pro was cancelled, and Compute Ultra renews on Jan 3, 2027"},
		{current: ComputePeriod{Tier: "pro", EndMs: end}, tier: ComputeTierUltra},
		{current: ComputePeriod{}, tier: ComputeTierMini},
	} {
		review := &ComputeTierReview{Current: c.current, Tier: c.tier}
		if got := review.RenewalLine(); got != c.want {
			t.Errorf("%s asked for on %q: %q, want %q", c.tier.Name(), c.current.Tier, got, c.want)
		}
		if got := review.RenewsAgainLine(); got != c.again {
			t.Errorf("%s asked for on %q renews again: %q, want %q", c.tier.Name(), c.current.Tier, got, c.again)
		}
	}
}
