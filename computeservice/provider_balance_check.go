package computeservice

import (
	"context"
	"fmt"
	"time"
)

// One observation of an account the treasury pays (GAMMA-M12-10, QD-1637, QD-1776). The method sets both
// durations. Reading is nil when the adapter could not supply a balance, including when it offers no such read.
type ComputeProviderBalanceCheck struct {
	Provider  ComputeProviderId
	Method    ComputeProviderPaymentMethod
	PageUnder time.Duration
	TopUpTo   time.Duration
	Reading   *ComputeProviderBalanceReading
}

// A successful read, including a zero or overdrawn balance. Lasts is the time left at the forecast daily cost.
type ComputeProviderBalanceReading struct {
	BalanceNanoUsd int64
	Lasts          time.Duration
	Low            bool
}

// The job owns the retry limit. A known low balance pages immediately, an unreadable one only after the
// job's last allowed try. Both go to the same class (C-49). An empty class means no page from this read.
func (self *ComputeProviderBalanceCheck) PageClass(triesExhausted bool) string {
	if (self.Reading == nil && triesExhausted) || (self.Reading != nil && self.Reading.Low) {
		return "compute-provider-balance-low"
	}
	return ""
}

// Checks one forecast from ComputeTreasuryForecasts against one Balance call. The caller supplies the
// catalog adapter and its read context. A mismatched forecast or canceled check gives no observation.
// Neither an adapter error nor a partial amount returned with it belongs in the report.
func CheckComputeProviderBalance(ctx context.Context, provider ComputeProvider, forecast *ComputeTreasuryForecast,
	settings *GammaTreasurySettings) (*ComputeProviderBalanceCheck, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if settings == nil {
		settings = DefaultGammaTreasurySettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if provider == nil || forecast == nil || forecast.DailyNanoUsd <= 0 {
		return nil, fmt.Errorf("%w: the balance check needs an adapter and a positive daily forecast", ErrGammaTreasuryConfig)
	}
	kind, known := ComputeProviderKindOf(forecast.Provider)
	if !known || kind == ComputeProviderKindSearch || forecast.Provider == ComputeProviderIdReference || provider.Id() != forecast.Provider {
		return nil, fmt.Errorf("%w: the forecast must name the adapter's treasury provider", ErrGammaTreasuryConfig)
	}
	pageUnder, topUpTo, err := settings.Bounds(forecast.Method)
	if err != nil {
		return nil, err
	}
	payment := provider.Payment()
	if payment.Method != forecast.Method || payment.Validate() != nil {
		return nil, fmt.Errorf("%w: the adapter needs a valid payment matching the forecast method", ErrGammaTreasuryConfig)
	}

	check := &ComputeProviderBalanceCheck{
		Provider:  forecast.Provider,
		Method:    forecast.Method,
		PageUnder: pageUnder,
		TopUpTo:   topUpTo,
	}
	balance, readErr := provider.Balance(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if readErr != nil {
		return check, nil
	}
	low, err := forecast.Low(balance, settings)
	if err != nil {
		return nil, err
	}
	check.Reading = &ComputeProviderBalanceReading{
		BalanceNanoUsd: balance,
		Lasts:          forecast.Lasts(balance),
		Low:            low,
	}
	return check, nil
}
