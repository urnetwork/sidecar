// Check the first invoice, spending limits and billing periods for metered compute.
package controller

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// January's 31st clamps to February's last day and returns to March's 31st.
// Threshold invoices leave both this anchor and the monthly cap intact.
func TestComputePaygoCapFollowsTheSubscriptionMonth(t *testing.T) {
	anchor := time.Date(2028, 1, 31, 12, 0, 0, 0, time.UTC)
	settings := model.DefaultComputeLedgerSettings()
	row := &model.ComputePaygoBilling{Anchor: anchor, ComputePaygo: model.ComputePaygo{NetworkId: sidecar.NewId(), PeriodStart: anchor, PeriodBlocksNanoUsd: settings.PaygoBlockNanoUsd}}
	feb := time.Date(2028, 2, 29, 12, 0, 0, 0, time.UTC)
	mar := time.Date(2028, 3, 31, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		now   time.Time
		start time.Time
		spent int64
	}{
		{feb.Add(-time.Nanosecond), anchor, settings.PaygoBlockNanoUsd},
		{feb, feb, 0}, {mar.Add(-time.Nanosecond), feb, 0}, {mar, mar, 0},
	} {
		got := computePaygoCurrent(settings, row.NetworkId, row, test.now)
		if got.PeriodStart != test.start || got.PeriodBlocksNanoUsd != test.spent {
			t.Fatalf("at %v got %v and %d", test.now, got.PeriodStart, got.PeriodBlocksNanoUsd)
		}
	}
}

// Bound setup before Checkout. A payer may lower the cap below the blocks this
// period already holds, which leaves those blocks as they are. The first
// invoice's limit remains in force until real payment.
func TestComputePaygoFirstInvoiceAndLimits(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	usd := int64(model.ComputeCreditNanoUsd)
	state := computePaygoCurrent(settings, sidecar.NewId(), nil, time.Time{})
	if state.ThresholdNanoUsd != 5*usd || settings.PaygoBlockNanoUsd != 5*usd || state.BillAtNanoUsd != 50*usd || state.CapNanoUsd != 200*usd || state.State != model.ComputePaygoStateOff {
		t.Fatalf("default setup %+v", state)
	}
	state.PeriodBlocksNanoUsd = 15 * usd
	for _, change := range []*ComputePaygoChange{{ThresholdNanoUsd: -1}, {BillAtNanoUsd: 55 * usd}, {CapNanoUsd: usd}, {CapNanoUsd: 16 * usd}, {BillAtNanoUsd: usd}} {
		copy := *state
		if !errors.Is(computePaygoLimits(settings, &copy, change), ErrComputePaygoArgs) {
			t.Fatalf("accepted %+v", change)
		}
	}
	lowered := *state
	if err := computePaygoLimits(settings, &lowered, &ComputePaygoChange{CapNanoUsd: 10 * usd}); err != nil || lowered.CapNanoUsd != 10*usd || lowered.PeriodBlocksNanoUsd != 15*usd {
		t.Fatalf("a cap below the period's blocks: %+v %v", lowered, err)
	}
	state.FirstPaid = true
	if err := computePaygoLimits(settings, state, &ComputePaygoChange{BillAtNanoUsd: 55 * usd, CapNanoUsd: 15 * usd}); err != nil || state.PeriodBlocksNanoUsd != 15*usd {
		t.Fatalf("paid change reset usage %+v %v", state, err)
	}
}
