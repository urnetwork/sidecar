// Every provider's forecast daily cost (DESIGN-COMPUTE §10.4, D-GAMMA-5; GAMMA-M12-01), whatever pays it: the largest
// of
//
//	trailing   P's trailing mean daily cost: its charges' cost_nano_usd over the settings' whole UTC days before
//	           today, 7, each day without a charge counting as nothing
//	enclaves   the daily cost of the enclaves running at P, their hourly rates × 24, plus P's trailing mean of
//	           inference, the same days' cost less the enclave kinds'
//	floor      P's floor in compute_gamma.yml, set at its gate to at least a day of its largest shape for one enclave
//	           or of a busy network's inference
//
// so a new provider, and a GPU enclave bigger than P's history, start covered, and a provider with a floor never
// forecasts zero. Since the owner's simplification of 2026-12-02 nothing sizes a float, a deposit or a cap from it
// (QD-1636): the balance check pages when a provider's account holds under the settings' days of it, and a top-up
// raises the account to the settings' target (GAMMA-M12-10, GAMMA-M12-07, GAMMA-M12-12), which Lasts, Low and
// TopUpNanoUsd answer.
//
// The page and the target are those of the provider's method, which the forecast carries from compute_gamma.yml
// (QD-1776): by default under 3 days and up to 7 for a provider paid in gamma, whose account at the provider one chain
// key controls, and under 5 and up to 14 for one paid by hand. A provider the file gives no method, one with charges or
// a running enclave that the file does not list, still has its forecast, but Low and TopUpNanoUsd refuse it rather than
// take either pair.
//
// Reading the window touches the charges of every provider once; its days are whole UTC days before today, so a caller
// that reads it hourly reads the same answer all day and may keep it. NewComputeTreasuryForecast holds no state; a
// forecast is plain data a caller owns.

package computeservice

import (
	"context"
	"fmt"
	"math"
	"math/big"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

// A day, in which §10.4 counts a forecast and its hourly rates times 24: a unit, not a limit.
const computeTreasuryDay = 24 * time.Hour

// Which of the three a forecast took. Identifiers.
type ComputeTreasuryForecastBasis int

const (
	// P's trailing mean daily cost.
	ComputeTreasuryForecastTrailing ComputeTreasuryForecastBasis = 1
	// P's running enclaves' rates and its trailing mean of inference.
	ComputeTreasuryForecastEnclaves ComputeTreasuryForecastBasis = 2
	// P's floor.
	ComputeTreasuryForecastFloor ComputeTreasuryForecastBasis = 3
)

// The basis's word.
func (self ComputeTreasuryForecastBasis) String() string {
	switch self {
	case ComputeTreasuryForecastTrailing:
		return "trailing"
	case ComputeTreasuryForecastEnclaves:
		return "enclaves"
	case ComputeTreasuryForecastFloor:
		return "floor"
	}
	return "none"
}

// One provider's cost on one UTC day, as its charges at cost sum it.
type ComputeTreasuryCostDay struct {
	// The UTC day, at midnight.
	Day time.Time
	// Every charge's cost_nano_usd that day, a refund's negative cost among them.
	CostNanoUsd int64
	// The enclave kinds' part of it.
	EnclaveCostNanoUsd int64
}

// One provider's forecast. See the file header.
type ComputeTreasuryForecast struct {
	Provider ComputeProviderId
	// How compute_gamma.yml pays the provider, which names its page and its target (QD-1776): gamma, or
	// ComputeProviderPaymentApiKey for a provider paid by hand. ComputeTreasuryForecasts sets it from the file, and
	// leaves ComputeProviderPaymentNone, which Low and TopUpNanoUsd refuse, for a provider the file does not list.
	Method ComputeProviderPaymentMethod
	// The forecast, nano-USD a day: the largest of the three below.
	DailyNanoUsd int64
	Basis        ComputeTreasuryForecastBasis
	// The three, each nano-USD a day.
	TrailingDailyNanoUsd int64
	EnclavesDailyNanoUsd int64
	FloorNanoUsd         int64
}

// a + b, held at the largest int64 rather than wrapping.
func computeTreasuryAdd(a int64, b int64) int64 {
	if 0 < b && math.MaxInt64-b < a {
		return math.MaxInt64
	}
	return a + b
}

// amount × numerator ÷ denominator, rounded down, in exact arithmetic, held at the largest int64; 0 for a denominator
// that is not positive.
func computeTreasuryScale(amount int64, numerator int64, denominator int64) int64 {
	if denominator <= 0 {
		return 0
	}
	scaled := new(big.Int).Mul(big.NewInt(amount), big.NewInt(numerator))
	scaled.Quo(scaled, big.NewInt(denominator))
	if !scaled.IsInt64() {
		if scaled.Sign() < 0 {
			return math.MinInt64
		}
		return math.MaxInt64
	}
	return scaled.Int64()
}

// provider's forecast as of until: its cost days in the settings' trailing window, the whole UTC days before until's
// (a day outside the window is not read, a day missing reads as nothing), the running enclaves' hourly rate at it and
// its floor, each in nano-USD. A mean that refunds take under zero reads as zero. Its Method is none until the caller
// sets the one compute_gamma.yml gives, as ComputeTreasuryForecasts does, so until then its page and target are
// refused.
func NewComputeTreasuryForecast(provider ComputeProviderId, until time.Time, costDays []*ComputeTreasuryCostDay, enclaveHourlyNanoUsd int64, floorNanoUsd int64, settings *GammaTreasurySettings) *ComputeTreasuryForecast {
	if settings == nil {
		settings = DefaultGammaTreasurySettings()
	}
	dayCount := int64(max(settings.ForecastTrailingDayCount, 1))
	end := model.ComputeUtcDay(until)
	start := end.AddDate(0, 0, -int(dayCount))
	var costSum int64
	var inferenceSum int64
	for _, costDay := range costDays {
		day := model.ComputeUtcDay(costDay.Day)
		if day.Before(start) || !day.Before(end) {
			continue
		}
		costSum = computeTreasuryAdd(costSum, costDay.CostNanoUsd)
		inferenceSum = computeTreasuryAdd(inferenceSum, costDay.CostNanoUsd-costDay.EnclaveCostNanoUsd)
	}
	forecast := &ComputeTreasuryForecast{
		Provider:             provider,
		TrailingDailyNanoUsd: max(costSum/dayCount, 0),
		FloorNanoUsd:         max(floorNanoUsd, 0),
	}
	enclavesDaily := computeTreasuryScale(max(enclaveHourlyNanoUsd, 0), int64(computeTreasuryDay), int64(time.Hour))
	forecast.EnclavesDailyNanoUsd = computeTreasuryAdd(enclavesDaily, max(inferenceSum/dayCount, 0))
	forecast.DailyNanoUsd, forecast.Basis = forecast.TrailingDailyNanoUsd, ComputeTreasuryForecastTrailing
	if forecast.DailyNanoUsd < forecast.EnclavesDailyNanoUsd {
		forecast.DailyNanoUsd, forecast.Basis = forecast.EnclavesDailyNanoUsd, ComputeTreasuryForecastEnclaves
	}
	if forecast.DailyNanoUsd < forecast.FloorNanoUsd {
		forecast.DailyNanoUsd, forecast.Basis = forecast.FloorNanoUsd, ComputeTreasuryForecastFloor
	}
	return forecast
}

// How long balanceNanoUsd lasts at the forecast, rounded down; the longest duration for a forecast of nothing, which
// a provider with a floor never has, and nothing for a balance of nothing or less.
func (self *ComputeTreasuryForecast) Lasts(balanceNanoUsd int64) time.Duration {
	if balanceNanoUsd <= 0 {
		return 0
	}
	if self.DailyNanoUsd <= 0 {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(computeTreasuryScale(balanceNanoUsd, int64(computeTreasuryDay), self.DailyNanoUsd))
}

// Whether balanceNanoUsd holds less of the forecast than the page the provider's method names (GAMMA-M12-10's page;
// QD-1637, QD-1776): by default under 3 days for gamma, under 5 for a provider paid by hand. An error, wrapping
// ErrGammaTreasuryConfig, for a provider compute_gamma.yml gives no method, answered with true, so a caller that pages on
// the answer pages rather than stay quiet about a provider no pair bounds.
func (self *ComputeTreasuryForecast) Low(balanceNanoUsd int64, settings *GammaTreasurySettings) (bool, error) {
	if settings == nil {
		settings = DefaultGammaTreasurySettings()
	}
	pageUnder, _, err := settings.Bounds(self.Method)
	if err != nil {
		return true, fmt.Errorf("%s: %w", self.Provider, err)
	}
	return self.Lasts(balanceNanoUsd) < pageUnder, nil
}

// What raises balanceNanoUsd to the target of the forecast that the provider's method names, in nano-USD (QD-1776): by
// default 7 days for gamma, 14 for a provider paid by hand; nothing where it holds that already. An error, wrapping
// ErrGammaTreasuryConfig, with nothing, for a provider compute_gamma.yml gives no method: no amount is sized from another
// method's target.
func (self *ComputeTreasuryForecast) TopUpNanoUsd(balanceNanoUsd int64, settings *GammaTreasurySettings) (int64, error) {
	if settings == nil {
		settings = DefaultGammaTreasurySettings()
	}
	_, topUpTo, err := settings.Bounds(self.Method)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", self.Provider, err)
	}
	target := computeTreasuryScale(self.DailyNanoUsd, int64(topUpTo), int64(computeTreasuryDay))
	if target <= balanceNanoUsd {
		return 0, nil
	}
	return target - max(balanceNanoUsd, 0), nil
}

// The running enclaves' rates at each provider, in nano-USD an hour, for the forecast (§10.4): EnclaveProviderRates
// reads them from the enclaves' rows, and a binary that links none gives nil, which reads every provider at nothing. BAL's
// ComputeEnclaveRates gives the same rates by network (controller/compute_state.go); the forecast needs them by
// provider.
type ComputeTreasuryEnclaveRates interface {
	ProviderHourlyNanoUsd(env operator.Env, ctx context.Context) (map[ComputeProviderId]int64, error)
}

// Every provider's forecast as of now: one for each provider config lists, each with a charge in the window and each
// with an enclave running, the window's cost days read once from the charges (model.ComputeProviderCostDays), the
// running enclaves' rates through rates, nil reading nothing, and each floor and method from config, nil or unlisted
// reading none, so an unlisted provider's page and target are refused (QD-1776). A charge under a code this build does
// not know names no provider and is left out.
func ComputeTreasuryForecasts(env operator.Env, ctx context.Context, config *GammaTreasuryConfig, rates ComputeTreasuryEnclaveRates, now time.Time, settings *GammaTreasurySettings) (map[ComputeProviderId]*ComputeTreasuryForecast, error) {
	if settings == nil {
		settings = DefaultGammaTreasurySettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	end := model.ComputeUtcDay(now)
	costDays, err := model.ComputeProviderCostDays(env, ctx, end.AddDate(0, 0, -settings.ForecastTrailingDayCount), end)
	if err != nil {
		return nil, err
	}
	providerIdHourlyNanoUsds := map[ComputeProviderId]int64{}
	if rates != nil {
		if providerIdHourlyNanoUsds, err = rates.ProviderHourlyNanoUsd(env, ctx); err != nil {
			return nil, err
		}
	}
	providerIdCostDays := map[ComputeProviderId][]*ComputeTreasuryCostDay{}
	if config != nil {
		for _, id := range config.Providers() {
			providerIdCostDays[id] = []*ComputeTreasuryCostDay{}
		}
	}
	for id, hourlyNanoUsd := range providerIdHourlyNanoUsds {
		if _, known := ComputeProviderCodeOf(id); known && 0 < hourlyNanoUsd && providerIdCostDays[id] == nil {
			providerIdCostDays[id] = []*ComputeTreasuryCostDay{}
		}
	}
	for _, costDay := range costDays {
		id, known := ComputeProviderIdOf(ComputeProviderCode(costDay.Provider))
		if !known {
			continue
		}
		providerIdCostDays[id] = append(providerIdCostDays[id], &ComputeTreasuryCostDay{
			Day:                costDay.Day,
			CostNanoUsd:        costDay.CostNanoUsd,
			EnclaveCostNanoUsd: costDay.EnclaveCostNanoUsd,
		})
	}
	providerIdForecasts := map[ComputeProviderId]*ComputeTreasuryForecast{}
	for id, days := range providerIdCostDays {
		var floorNanoUsd int64
		method := ComputeProviderPaymentNone
		if config != nil {
			if provider := config.Provider(id); provider != nil {
				floorNanoUsd = provider.FloorNanoUsd
				method = provider.Method
			}
		}
		forecast := NewComputeTreasuryForecast(id, now, days, providerIdHourlyNanoUsds[id], floorNanoUsd, settings)
		forecast.Method = method
		providerIdForecasts[id] = forecast
	}
	return providerIdForecasts, nil
}
