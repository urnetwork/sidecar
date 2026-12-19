// QD-1920. The K-112 fallback shares compute_direct_topup's worker with the USD reader.
// A read may request an operator top-up. This process has no transfer or signing method.
package computeservice

import (
	"context"
	"errors"
	"math"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
)

// One authenticated observation of Chutes' approved USDC account. Only the billing authority
// can say which served calls the observation includes.
type ComputeChutesUsdcReading struct {
	AccountId      string
	UnitId         string
	At             time.Time
	Units          int64
	NanoUsdPerUnit int64
	Reflected      []operator.Id
}

// The deployment installs this only after K-112. The forecast uses the configured manual
// provider floor and trailing cost. Each call checks the same authority as the relay.
type ComputeChutesUsdcTopUpJob struct {
	Env          operator.Env
	Clock        sidecar.Clock
	Chutes       *ComputeChutesProviderSettings
	Installation *ComputeTeeInstallation
	Config       *GammaTreasuryConfig
	Read         func(ctx context.Context) (*ComputeChutesUsdcReading, error)
	Deliver      func(context.Context, ComputeProviderBalanceObservation) error
}

// Write a current balance to the reservation store, then the same dollars to the treasury ledger.
// A failed read pages, retaining the last verified observation until it expires.
func (self *ComputeChutesUsdcTopUpJob) Run(ctx context.Context) error {
	if self == nil || self.Env == nil || self.Clock == nil || self.Chutes == nil || !self.Chutes.UsdcFallback || self.Chutes.Gamma != nil ||
		self.Installation == nil || self.Installation.Account == nil || self.Installation.Authority == nil || self.Config == nil || self.Read == nil || self.Deliver == nil {
		return errors.New("chutes: no K-112 fallback installation")
	}
	account := self.Installation.Account
	provider := self.Config.Provider(ComputeProviderIdChutes)
	if provider == nil || provider.Method != ComputeProviderPaymentApiKey || account.Validate() != nil ||
		account.AccountId == "" || account.UnitId == "" || account.UnitId == ComputeChutesGammaUnit {
		return errors.New("chutes: no separate manual account")
	}
	job := &ComputeProviderBalanceJob{Env: self.Env, Config: self.Config, Clock: self.Clock, Deliver: self.Deliver,
		Treasury: DefaultGammaTreasurySettings(), Settings: DefaultComputeProviderBalanceSettings()}
	ctx, cancel := context.WithTimeout(ctx, job.Settings.RunBudget)
	defer cancel()
	begin := self.Clock.Now().UTC()
	check := &ComputeProviderBalanceCheck{Provider: ComputeProviderIdChutes, Method: ComputeProviderPaymentApiKey,
		PageUnder: job.Treasury.ManualPageUnder, TopUpTo: job.Treasury.ManualTopUpTo}
	readCtx, cancelRead := context.WithTimeout(ctx, job.Settings.ReadTimeout)
	amount, err := self.observe(readCtx, account, begin)
	cancelRead()
	if err == nil {
		forecastCtx, cancelForecast := context.WithTimeout(ctx, job.Settings.ForecastTimeout)
		forecasts, forecastErr := ComputeTreasuryForecasts(self.Env, forecastCtx, self.Config, nil, begin, job.Treasury)
		cancelForecast()
		forecast := forecasts[ComputeProviderIdChutes]
		if forecastErr != nil || forecast == nil {
			err = errors.New("chutes: cannot read the USDC funding forecast")
		} else {
			low, lowErr := forecast.Low(amount, job.Treasury)
			if lowErr == nil {
				check.Reading = &ComputeProviderBalanceReading{BalanceNanoUsd: amount, Lasts: forecast.Lasts(amount), Low: low}
			}
			err = lowErr
		}
	}
	return errors.Join(err, job.publish(ctx, begin.Truncate(job.Settings.OccurrenceInterval), check))
}

// Recheck the approval after waiting for the balance. The evidence binds the same account and unit,
// and the recorded amount must convert to whole nano-USD without overflow.
func (self *ComputeChutesUsdcTopUpJob) observe(ctx context.Context, account *ComputeChutesUsdcSettings, begin time.Time) (int64, error) {
	ref := computeUsdcAccountRef{provider: ComputeProviderIdChutes, accountId: account.AccountId, unitId: account.UnitId}
	allowed, err := self.Installation.Authority.CheckAccount(ctx, begin)
	if err != nil || !allowed.evidence().currentFor(ref, self.Clock.Now()) || ctx.Err() != nil {
		return 0, errors.New("chutes: K-112 account not confirmed")
	}
	read, err := self.Read(ctx)
	now := self.Clock.Now()
	if err != nil || read == nil || !allowed.evidence().currentFor(ref, now) || now.Before(begin) || read.At.After(now) ||
		now.Sub(read.At) >= account.BalanceMaxAge || read.AccountId != ref.accountId || read.UnitId != ref.unitId ||
		read.Units < 0 || read.NanoUsdPerUnit <= 0 || read.Units > math.MaxInt64/read.NanoUsdPerUnit {
		return 0, errors.New("chutes: USDC balance is stale or does not match the approved account")
	}
	store := &computeChutesUsdcPostgresStore{env: self.Env, now: self.Clock.Now}
	if err := store.observeBalance(ctx, computeUsdcBalance{account: ref, observedAt: read.At, units: computeUsdcUnits(read.Units)}, read.Reflected); err != nil {
		return 0, err
	}
	return read.Units * read.NanoUsdPerUnit, nil
}
