// The balance's legacy billing summary, kept while devices move to tiers.
package handler

import (
	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/controller"
)

// threshold's body, as the device reads it.
type computeThresholdBody struct {
	On                bool         `json:"on"`
	BelowNanoUsd      int64        `json:"below_nano_usd"`
	PackCredits       int64        `json:"pack_credits"`
	MonthLimitNanoUsd int64        `json:"month_limit_nano_usd"`
	OffReason         string       `json:"off_reason"`
	PayerMemberId     *operator.Id `json:"payer_member_id"`
	TopUpsToday       int64        `json:"top_ups_today"`
	FailuresToday     int64        `json:"failures_today"`
	MonthNanoUsd      int64        `json:"month_nano_usd"`
}

// monthly's body.
type computeMonthlyBody struct {
	On            bool         `json:"on"`
	Credits       int64        `json:"credits"`
	Market        int16        `json:"market"`
	PayerMemberId *operator.Id `json:"payer_member_id"`
}

// Both modes' body: the auto-renew routes' answer, and the balance route's auto_renew.
type ComputeAutoRenewBody struct {
	Threshold *computeThresholdBody `json:"threshold"`
	Monthly   *computeMonthlyBody   `json:"monthly"`
}

// The body of state.
func ComputeAutoRenewBodyOf(state *controller.ComputeAutoRenewState) *ComputeAutoRenewBody {
	threshold, monthly := state.Threshold, state.Monthly
	return &ComputeAutoRenewBody{
		Threshold: &computeThresholdBody{
			On:                threshold.On,
			BelowNanoUsd:      threshold.BelowNanoUsd,
			PackCredits:       threshold.PackCredits,
			MonthLimitNanoUsd: threshold.MonthLimitNanoUsd,
			OffReason:         controller.ComputeAutoRenewOffCode(threshold.OffReason),
			PayerMemberId:     threshold.PayerMemberId,
			TopUpsToday:       threshold.TopUpsToday,
			FailuresToday:     threshold.FailuresToday,
			MonthNanoUsd:      threshold.MonthNanoUsd,
		},
		Monthly: &computeMonthlyBody{
			On:            monthly.On,
			Credits:       monthly.Credits,
			Market:        int16(monthly.Market),
			PayerMemberId: monthly.PayerMemberId,
		},
	}
}
