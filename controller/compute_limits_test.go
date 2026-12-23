// What a refused purchase is told ("Paying is always easy", 2026-12-22; compute_limits.go): the largest amount of
// §48.7's steps its limits let through now, or when they let one through again. The limits themselves run over a real
// ledger in server's computet3/compute_limits_t3_test.go.

package controller

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// The amount is the least room of the limits in the way, on the steps, at most what a payment buys and never under the
// least; with none, the latest opening of the limits that are full, and no time for the cap's.
func TestComputePurchaseLimitsOfferWhatWorksNow(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	usd := model.ComputeCreditNanoUsd
	tomorrow := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	nextWeek := tomorrow.AddDate(0, 0, 5)
	breach := func(reason ComputeLimitReason, room int64, open *time.Time) *ComputeLimitBreach {
		return &ComputeLimitBreach{Reason: reason, RoomNanoUsd: room, OpenTime: open}
	}
	for name, c := range map[string]struct {
		breaches []*ComputeLimitBreach
		maxSold  int64
		retry    *time.Time
	}{
		"nothing in the way":      {nil, 0, nil},
		"a day's room":            {[]*ComputeLimitBreach{breach(ComputeLimitNewAccountDay, 75*usd, &tomorrow)}, 75 * usd, nil},
		"room off the steps":      {[]*ComputeLimitBreach{breach(ComputeLimitDailyLoad, 73*usd+1, &tomorrow)}, 70 * usd, nil},
		"the least of two":        {[]*ComputeLimitBreach{breach(ComputeLimitBalanceCap, 40*usd, nil), breach(ComputeLimitDailyLoad, 200*usd, &tomorrow)}, 40 * usd, nil},
		"past a payment's most":   {[]*ComputeLimitBreach{breach(ComputeLimitDailyLoad, 900*usd, &tomorrow)}, settings.CreditMaxNanoUsd, nil},
		"under a payment's least": {[]*ComputeLimitBreach{breach(ComputeLimitDailyLoad, 4*usd, &tomorrow)}, 0, &tomorrow},
		"a day full":              {[]*ComputeLimitBreach{breach(ComputeLimitNewAccountDay, 0, &tomorrow)}, 0, &tomorrow},
		"a day and a week full":   {[]*ComputeLimitBreach{breach(ComputeLimitNewAccountDay, 0, &tomorrow), breach(ComputeLimitNewAccountWindow, 0, &nextWeek)}, 0, &nextWeek},
		"a day full, room a week": {[]*ComputeLimitBreach{breach(ComputeLimitNewAccountDay, 0, &tomorrow), breach(ComputeLimitNewAccountWindow, 50*usd, &nextWeek)}, 0, &tomorrow},
		"the cap full":            {[]*ComputeLimitBreach{breach(ComputeLimitBalanceCap, 0, nil), breach(ComputeLimitNewAccountDay, 0, &tomorrow)}, 0, nil},
	} {
		answer := &ComputePurchaseAnswer{Allowed: len(c.breaches) == 0, Breaches: c.breaches}
		if maxSold := answer.MaxSoldNanoUsd(settings); maxSold != c.maxSold {
			t.Errorf("%s: at most %d, want %d", name, maxSold, c.maxSold)
		}
		retry := answer.RetryTime(settings)
		if (retry == nil) != (c.retry == nil) || (retry != nil && !retry.Equal(*c.retry)) {
			t.Errorf("%s: again at %v, want %v", name, retry, c.retry)
		}
	}
}
