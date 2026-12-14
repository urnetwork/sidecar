package computeservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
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

// The hourly job's read budget. Each field must be positive.
type ComputeProviderBalanceSettings struct {
	// One read per scheduled observation by default. The host can allow more tries on an unreadable account.
	ReadTryCount int
	// Ten seconds for lookup and read together leaves room for the six treasury providers in a two-minute task.
	ReadTimeout time.Duration
	// When more tries are enabled, wait a second between reads to avoid immediate repeats.
	RetryAfter time.Duration
}

func DefaultComputeProviderBalanceSettings() *ComputeProviderBalanceSettings {
	return &ComputeProviderBalanceSettings{ReadTryCount: 1, ReadTimeout: 10 * time.Second, RetryAfter: time.Second}
}

// The monitor receives one observation per provider, including recoveries. Lasts is nil for an
// unreadable account. A known zero has a non-nil zero duration. An empty PageClass clears the page.
type ComputeProviderBalanceObservation struct {
	Provider  ComputeProviderId
	Method    ComputeProviderPaymentMethod
	CheckedAt time.Time
	Lasts     *time.Duration
	TopUpTo   time.Duration
	PageClass string
}

// The registry lists current catalog adapters. Reachable also serves accounts still held
// at suspended or retired providers, subject to the deployment and registry gates.
type ComputeProviderBalanceRegistry interface {
	EnabledProviders(ctx context.Context) ([]ComputeProvider, error)
	Reachable(ctx context.Context, id ComputeProviderId) (ComputeProvider, error)
}

var _ ComputeProviderBalanceRegistry = (*ComputeProviderRegistry)(nil)

// The host installs Run in work.ComputeJobDeps before registering the taskworker chains.
type ComputeProviderBalanceJob struct {
	// The host must link the charges (MG-C1) and the providers' ledger (MG-C2).
	Env       operator.Env
	Config    *GammaTreasuryConfig
	Providers ComputeProviderBalanceRegistry
	// Optional, as in ComputeTreasuryForecasts.
	Rates ComputeTreasuryEnclaveRates
	// Required. The host replaces each provider's observation and ignores older deliveries on replay.
	Deliver func(context.Context, ComputeProviderBalanceObservation) error
	// Nil uses the respective defaults and the wall clock.
	Treasury *GammaTreasurySettings
	Settings *ComputeProviderBalanceSettings
	Clock    sidecar.Clock
}

// Read the charges once for the configured accounts. A fault on one account leaves the rest
// observable. Only a successful read contributes to the ledger the status command reads.
func (self ComputeProviderBalanceJob) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.Env == nil || self.Config == nil || self.Providers == nil || self.Deliver == nil {
		return errors.New("compute_provider_balance needs the treasury, registry and monitoring destination")
	}
	if self.Clock == nil {
		self.Clock = sidecar.RealClock{}
	}
	if self.Treasury == nil {
		self.Treasury = DefaultGammaTreasurySettings()
	}
	if self.Settings == nil {
		self.Settings = DefaultComputeProviderBalanceSettings()
	}
	if self.Settings.ReadTryCount <= 0 || self.Settings.ReadTimeout <= 0 || self.Settings.RetryAfter <= 0 {
		return errors.New("compute_provider_balance needs positive read limits")
	}
	forecasts, err := ComputeTreasuryForecasts(self.Env, ctx, self.Config, self.Rates, self.Clock.Now(), self.Treasury)
	if err != nil {
		return errors.Join(ctx.Err(), errors.New("compute_provider_balance could not load the forecast"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	enabled, err := self.Providers.EnabledProviders(ctx)
	if err != nil {
		return errors.Join(ctx.Err(), errors.New("compute_provider_balance could not load the provider registry"))
	}
	payments := self.Config.Payments()
	var failures error
	// Never silently omit an active provider or use the method of another account.
	for _, provider := range enabled {
		if provider == nil || (provider.Id() != ComputeProviderIdReference && payments[provider.Id()] == nil) {
			failures = fmt.Errorf("%w: a catalog provider has no treasury account", ErrGammaTreasuryConfig)
			break
		}
	}
	for _, id := range self.Config.Providers() {
		if ctx.Err() != nil {
			break
		}
		check, err := self.observe(ctx, forecasts[id], *payments[id])
		if err == nil {
			err = self.publish(ctx, check)
		}
		failures = errors.Join(failures, err)
	}
	return errors.Join(failures, ctx.Err())
}

// Resolve the adapter anew on each attempt. Only the exact configured account may supply a
// balance. A lookup or read timeout is local to this provider. Job cancellation ends the run.
func (self *ComputeProviderBalanceJob) observe(ctx context.Context, forecast *ComputeTreasuryForecast,
	payment ComputeProviderPayment) (*ComputeProviderBalanceCheck, error) {
	for i := 0; i < self.Settings.ReadTryCount; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-self.Clock.After(self.Settings.RetryAfter):
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		readCtx, cancel := context.WithTimeout(ctx, self.Settings.ReadTimeout)
		provider, err := self.Providers.Reachable(readCtx, forecast.Provider)
		if err == nil && readCtx.Err() == nil {
			if provider == nil || provider.Id() != forecast.Provider || provider.Payment() != payment {
				cancel()
				return nil, fmt.Errorf("%w: %s's adapter does not match its account", ErrGammaTreasuryConfig, forecast.Provider)
			}
			check, checkErr := CheckComputeProviderBalance(readCtx, provider, forecast, self.Treasury)
			cancel()
			if checkErr == nil && check.Reading != nil {
				return check, nil
			}
			if checkErr != nil && !errors.Is(checkErr, context.DeadlineExceeded) {
				return nil, checkErr
			}
		} else {
			cancel()
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pageUnder, target, err := self.Treasury.Bounds(forecast.Method)
	if err != nil {
		return nil, err
	}
	return &ComputeProviderBalanceCheck{Provider: forecast.Provider, Method: forecast.Method, PageUnder: pageUnder, TopUpTo: target}, nil
}

// Delivery stays independent of the ledger write so a persistence failure cannot suppress a low
// balance. Neither sink's error text reaches the task log.
func (self *ComputeProviderBalanceJob) publish(ctx context.Context, check *ComputeProviderBalanceCheck) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	observation := ComputeProviderBalanceObservation{
		Provider: check.Provider, Method: check.Method, CheckedAt: self.Clock.Now().UTC(),
		TopUpTo: check.TopUpTo, PageClass: check.PageClass(true),
	}
	var failure error
	if reading := check.Reading; reading != nil {
		lasts := reading.Lasts
		observation.Lasts = &lasts
		code, _ := ComputeProviderCodeOf(check.Provider)
		inserted, err := model.ComputeProviderLedgerAppend(self.Env, ctx, &model.ComputeProviderLedgerEntry{
			EntryId: sidecar.NewId(), Provider: int16(code), Kind: model.ComputeProviderLedgerBalance,
			EntryTime: observation.CheckedAt, AmountNanoUsd: reading.BalanceNanoUsd,
		}, self.Treasury.RecordTextMaxByteCount)
		if err != nil || !inserted {
			failure = fmt.Errorf("compute_provider_balance could not record %s's reading", check.Provider)
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(failure, err)
	}
	if err := self.Deliver(ctx, observation); err != nil {
		failure = errors.Join(failure, fmt.Errorf("compute_provider_balance could not deliver %s's observation", check.Provider))
	}
	return failure
}
