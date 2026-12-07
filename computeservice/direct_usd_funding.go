// E5d's manual funding recommendation (DESIGN-COMPUTE §10.10, TEEP-6): read a provider's current prepaid balance
// beside its forecast, then recommend raising it to the rail's lead time plus three days of forecast when it holds
// less than the lead time plus a day and a half. All amounts use nano-USD.

package computeservice

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// ErrComputeDirectUSDFundingInput marks an invalid forecast, rail timing, or balance observation.
var ErrComputeDirectUSDFundingInput = errors.New("compute direct usd funding: invalid input")

// ComputeDirectUSDFundingStatus describes the advisory from one balance observation.
type ComputeDirectUSDFundingStatus int

const (
	// The hourly job needs a current balance observation.
	ComputeDirectUSDFundingNeedsBalance ComputeDirectUSDFundingStatus = iota
	// The observed balance is at or above the alert floor.
	ComputeDirectUSDFundingSufficient
	// The observed balance is below the alert floor and the job may present the recommendation for operator review.
	ComputeDirectUSDFundingTopUp
)

// ComputeDirectUSDFundingPlan is a recommendation tied to the balance read that supplied it.
type ComputeDirectUSDFundingPlan struct {
	Status            ComputeDirectUSDFundingStatus
	BalanceEntryId    operator.Id
	AlertBelowNanoUsd int64
	TargetNanoUsd     int64
	TopUpNanoUsd      int64
}

// PlanComputeDirectUSDFunding evaluates the forecast band against an observed balance. The caller selects the approved
// provider account and owns payment-stop checks, pending funding requests, and any durable operator intent.
func PlanComputeDirectUSDFunding(now time.Time, forecast *ComputeTreasuryForecast, balance *model.ComputeProviderLedgerEntry,
	railLead time.Duration, maxBalanceAge time.Duration) (ComputeDirectUSDFundingPlan, error) {
	if forecast == nil || forecast.DailyNanoUsd <= 0 {
		return ComputeDirectUSDFundingPlan{}, fmt.Errorf("%w: a positive daily forecast is required", ErrComputeDirectUSDFundingInput)
	}
	provider, known := ComputeProviderCodeOf(forecast.Provider)
	if !known {
		return ComputeDirectUSDFundingPlan{}, fmt.Errorf("%w: the forecast has no known provider", ErrComputeDirectUSDFundingInput)
	}
	if now.IsZero() || maxBalanceAge <= 0 || railLead < 0 || time.Duration(math.MaxInt64)-3*computeTreasuryDay < railLead {
		return ComputeDirectUSDFundingPlan{}, fmt.Errorf("%w: invalid observation or rail timing", ErrComputeDirectUSDFundingInput)
	}
	// Round down as in the treasury forecast, checking the exact result before conversion.
	target := new(big.Int).Mul(big.NewInt(forecast.DailyNanoUsd), big.NewInt(int64(railLead+3*computeTreasuryDay)))
	target.Quo(target, big.NewInt(int64(computeTreasuryDay)))
	if !target.IsInt64() {
		return ComputeDirectUSDFundingPlan{}, fmt.Errorf("%w: the target exceeds the funding range", ErrComputeDirectUSDFundingInput)
	}
	targetNanoUsd := target.Int64()
	alertUnder := railLead + 36*time.Hour
	floor := computeTreasuryScale(forecast.DailyNanoUsd, int64(alertUnder), int64(computeTreasuryDay))
	// The first whole nano-USD amount that lasts to the alert boundary.
	if forecast.Lasts(floor) < alertUnder {
		floor++
	}
	plan := ComputeDirectUSDFundingPlan{
		Status:            ComputeDirectUSDFundingNeedsBalance,
		AlertBelowNanoUsd: floor,
		TargetNanoUsd:     targetNanoUsd,
	}
	if balance == nil {
		return plan, nil
	}
	if balance.EntryId == (operator.Id{}) || balance.Provider != int16(provider) ||
		balance.Kind != model.ComputeProviderLedgerBalance || balance.EntryTime.IsZero() ||
		now.Before(balance.EntryTime) || balance.AmountNanoUsd < 0 ||
		balance.Day != nil || balance.Note != nil || balance.ReviewedTime != nil || balance.ReviewReference != nil {
		return ComputeDirectUSDFundingPlan{}, fmt.Errorf("%w: invalid provider balance observation", ErrComputeDirectUSDFundingInput)
	}
	if maxBalanceAge <= now.Sub(balance.EntryTime) {
		return plan, nil
	}
	plan.BalanceEntryId = balance.EntryId
	plan.Status = ComputeDirectUSDFundingSufficient
	if balance.AmountNanoUsd < floor {
		plan.Status = ComputeDirectUSDFundingTopUp
		plan.TopUpNanoUsd = targetNanoUsd - balance.AmountNanoUsd
	}
	return plan, nil
}
