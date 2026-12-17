package handler

import (
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
)

// The answer's body is the device's: both modes, each with on, the off reason as its code, the payer an opaque id,
// and no card, customer or subscription.
func TestComputeAutoRenewBodyIsTheDevicesShape(t *testing.T) {
	payer := sidecar.NewId()
	reason := model.ComputeAutoRenewOffFailed
	body := ComputeAutoRenewBodyOf(&controller.ComputeAutoRenewState{
		Threshold: &controller.ComputeThresholdState{
			BelowNanoUsd: 5_000_000_000, PackCredits: 20, MonthLimitNanoUsd: 200_000_000_000, OffReason: &reason,
			PayerMemberId: &payer, TopUpsToday: 1, FailuresToday: 3, MonthNanoUsd: 20_000_000_000,
		},
		Monthly: &controller.ComputeMonthlyState{On: true, Credits: 25, Market: model.ComputeMarketStripe, PayerMemberId: &payer},
	})
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]map[string]any{}
	if err := json.Unmarshal(encoded, &read); err != nil {
		t.Fatal(err)
	}
	threshold, monthly := read["threshold"], read["monthly"]
	if threshold["on"] != false || threshold["off_reason"] != "failed" || threshold["pack_credits"] != float64(20) ||
		threshold["payer_member_id"] != payer.String() || threshold["failures_today"] != float64(3) {
		t.Errorf("threshold: %v", threshold)
	}
	if monthly["on"] != true || monthly["credits"] != float64(25) || monthly["market"] != float64(1) || monthly["payer_member_id"] != payer.String() {
		t.Errorf("monthly: %v", monthly)
	}
	for _, mode := range read {
		for _, field := range []string{"stripe_customer_id", "stripe_payment_method_id", "stripe_subscription_id", "card"} {
			if _, ok := mode[field]; ok {
				t.Errorf("the answer holds %s", field)
			}
		}
	}
}
