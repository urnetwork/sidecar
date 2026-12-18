// Exercise the five-dollar purchase increments and reject unsupported quantities.
package controller

import (
	"errors"
	"math"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// Credits are sold in §48.7's steps of $5, from $5 to $500, a credit a dollar (D-TIER-3): every step in the range is
// sold, and nothing off a step, below $5 or past $500 is, an amount whose nano-USD would overflow included.
func TestComputeCreditsSoldInFiveDollarSteps(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	for credits := int64(5); credits <= 500; credits += 5 {
		if !ComputeCreditsSold(settings, credits) {
			t.Errorf("$%d is a step and not sold", credits)
		}
	}
	for _, credits := range []int64{0, -5, 1, 4, 12, 499, 505, 510, 1000, math.MaxInt64, math.MinInt64} {
		if ComputeCreditsSold(settings, credits) {
			t.Errorf("$%d is sold", credits)
		}
	}
	unstepped := model.DefaultComputeLedgerSettings()
	unstepped.CreditStepNanoUsd = 0
	if ComputeCreditsSold(unstepped, 5) {
		t.Error("settings with no step sold credits")
	}
}

// TIER-5's refusals before checkout: $12, $0 and $505 never reach the limits or Stripe, while $5, $35 and $500, alone or
// pass the shape check. The retired threshold mode refuses every amount.
func TestComputeCheckoutRefusesCreditsOffTheSteps(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	networkId, memberId := sidecar.NewId(), sidecar.NewId()
	for _, credits := range []int64{12, 0, 505, -5} {
		err := computeCheckoutCheck(settings, &ComputeCheckoutRequest{NetworkId: networkId, MemberId: memberId, Credits: credits})
		if !errors.Is(err, ErrComputeCheckoutArgs) {
			t.Errorf("$%d: %v", credits, err)
		}
	}
	for _, credits := range []int64{5, 35, 500} {
		if err := computeCheckoutCheck(settings, &ComputeCheckoutRequest{NetworkId: networkId, MemberId: memberId, Credits: credits}); err != nil {
			t.Errorf("$%d: %v", credits, err)
		}
		err := computeCheckoutCheck(settings, &ComputeCheckoutRequest{
			NetworkId: networkId, MemberId: memberId, Credits: credits, AutoRenew: model.ComputeAutoRenewModeThreshold,
		})
		if !errors.Is(err, ErrComputeCheckoutArgs) {
			t.Errorf("$%d with the retired mode: %v", credits, err)
		}
	}
}
