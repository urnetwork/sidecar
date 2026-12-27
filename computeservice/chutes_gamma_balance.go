// The hourly Chutes account read runs where K_P signs btauth/1, on the installed compute host.
// It uses the treasury job's forecast, occurrence, write and page paths. It never funds the account.
package computeservice

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The independent billing authority may confirm which of our requests are already charged against this
// exact observation. A balance change alone proves nothing about a particular request.
type ComputeChutesGammaReflections interface {
	GammaReflected(ctx context.Context, accountId string, at time.Time, nanoUsd int64) ([]operator.Id, error)
}

// Check the selected method and scope before admitting a call, publishing a catalog or reading a balance.
// A changed publisher, signer or account requires a fresh deployment review.
func (self *chutesProvider) checkAccount(ctx context.Context, account computeUsdcAccountRef) error {
	payment := self.Payment()
	if !account.valid() || account.provider != self.Id() {
		return errors.New("chutes: unnamed account")
	}
	switch payment.Method {
	case ComputeProviderPaymentGamma:
		if account.accountId != payment.ApiKeyHotkey || account.unitId != ComputeChutesGammaUnit || self.args.HotkeySigner == nil {
			return errors.New("chutes: wrong gamma account or no signer")
		}
		key, err := self.args.HotkeySigner.Hotkey(self.Id())
		if err != nil || key == nil || key.Ss58 != payment.ApiKeyHotkey {
			return errors.New("chutes: wrong gamma signer")
		}
		_, err = self.gammaReceiver(ctx, payment)
		return err
	case ComputeProviderPaymentDirect:
		if account.unitId != ComputeChutesGammaUnit {
			return ctx.Err()
		}
	}
	return errors.New("chutes: payment route does not cover this account")
}

// The service can report an overdrawn account. Its forecast shows the debt. No units remain for holds.
// Unreflected usage and concurrent reservations remain in the transactional exposure.
func (self *computeChutesUsdcAccount) observeGamma(ctx context.Context, authority ComputeTeeAuthority, amount int64, at time.Time) error {
	account := self.account()
	if account.unitId != ComputeChutesGammaUnit {
		return errors.New("chutes: gamma balance offered for another unit")
	}
	var reflected []operator.Id
	if verifier, ok := authority.(ComputeChutesGammaReflections); ok {
		ids, err := verifier.GammaReflected(ctx, account.accountId, at, amount)
		if err != nil {
			return errors.New("chutes: reflected usage could not be verified")
		}
		reflected = ids
	}
	return self.observeBalance(ctx, computeUsdcBalance{account: account, observedAt: at, units: computeUsdcUnits(max(amount, 0))}, reflected)
}

// A failed hold and the hourly check use the same page series. No spend or payment job is queued.
func (self *ComputeEngine) pageChutesBalance() {
	if self.chutesBalance == nil {
		return
	}
	now := self.clock.Now().UTC()
	if err := self.chutesBalance.Deliver(self.ctx, ComputeProviderBalanceObservation{
		Provider: ComputeProviderIdChutes, Method: ComputeProviderPaymentGamma,
		Occurrence: now.Truncate(self.chutesBalance.Settings.OccurrenceInterval), CheckedAt: now,
		PageClass: "compute-provider-balance-low",
	}); err != nil && self.ctx.Err() == nil {
		self.alarm("compute_provider_balance", "Chutes balance page failed")
	}
}

// The account only changes after a completed authenticated read. A missing or failed read still pages.
func (self *ComputeEngine) checkChutesBalance(ctx context.Context) error {
	job := self.chutesBalance
	ctx, cancel := context.WithTimeout(ctx, job.Settings.RunBudget)
	defer cancel()
	started := job.Clock.Now().UTC()
	// a payment Chutes never credited takes it out of the catalog before its balance is read, and pages for no balance
	if err := job.suspendUncredited(ctx, []ComputeProviderId{ComputeProviderIdChutes}, started); err != nil && ctx.Err() == nil {
		self.alarm(ComputeAlarmProviderUncredited, "%s", err)
	}
	account, err := self.chutesUsdcAccount()
	if err != nil {
		return err
	}
	forecastCtx, cancelForecast := context.WithTimeout(ctx, job.Settings.ForecastTimeout)
	forecasts, err := ComputeTreasuryForecasts(job.Env, forecastCtx, job.Config, job.Rates, started, job.Treasury)
	cancelForecast()
	if err != nil {
		return err
	}
	forecast := forecasts[ComputeProviderIdChutes]
	payment := job.Config.Payments()[ComputeProviderIdChutes]
	if forecast == nil || payment == nil || payment.Method != ComputeProviderPaymentGamma || payment.ApiKeyHotkey != account.account().accountId {
		return errors.New("chutes: forecast and account differ")
	}
	check, err := job.observe(ctx, forecast, *payment)
	if err != nil {
		return err
	}
	if check.Reading != nil {
		writeCtx, cancelWrite := context.WithTimeout(ctx, job.Settings.RecordTimeout)
		err = account.observeGamma(writeCtx, self.deps.Tee.Authority, check.Reading.BalanceNanoUsd, started)
		cancelWrite()
	}
	return errors.Join(err, job.publish(ctx, started.Truncate(job.Settings.OccurrenceInterval), check))
}

// Start only for a linked, installed gamma payment host. The worker has no K_P signer. The engine owns
// the lifetime. Across hosts the occurrence's ledger row is idempotent and only newer balances replace it.
func (self *ComputeEngine) startChutesBalance() {
	installation := self.deps.Tee
	if installation == nil || installation.Account == nil || installation.Authority == nil || self.deps.Env == nil ||
		!self.GroupLinked(ComputeMigrationGroupC1) || !self.GroupLinked(ComputeMigrationGroupC2) {
		return
	}
	provider, ok := self.providers.adapters[ComputeProviderIdChutes].(*chutesProvider)
	if !ok || provider.Payment().Method != ComputeProviderPaymentGamma {
		return
	}
	if _, ok := installation.Authority.(ComputeTeeServedAuthority); ok {
		// what a call used is known in this process alone, so its settlement is finished here
		go self.runChutesRecovery(self.ctx)
	}
	job := &ComputeProviderBalanceJob{
		Env: self.deps.Env, Providers: self.providers, Config: provider.settings.Gamma,
		Treasury: DefaultGammaTreasurySettings(), Settings: DefaultComputeProviderBalanceSettings(),
		Deliver: NewComputeProviderBalanceGauges(self.host.Metrics), Clock: self.clock, Alarm: self.alarm,
	}
	self.chutesBalance = job
	go self.runChutesBalance(self.ctx)
}

// Looks after the calls whose settlement did not finish, every RecoverInterval. A call whose usage is not known yet stays
// for the next run, until it is given up (RecoverTeeCharge).
func (self *ComputeEngine) runChutesRecovery(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(self.teeBrokerSettings().RecoverInterval):
		}
		if err := self.RecoverTeeCharges(ctx); err != nil && ctx.Err() == nil {
			self.log.V(1).Infof("[compute] some TEE calls are still open: %v", err)
		}
	}
}

// Read once at startup, then at each UTC hour, with no catch-up spending or payment authority.
func (self *ComputeEngine) runChutesBalance(ctx context.Context) {
	for ctx.Err() == nil {
		if err := self.checkChutesBalance(ctx); err != nil && ctx.Err() == nil {
			self.pageChutesBalance()
		}
		now := self.clock.Now().UTC()
		interval := self.chutesBalance.Settings.OccurrenceInterval
		select {
		case <-ctx.Done():
			return
		case <-self.clock.After(now.Truncate(interval).Add(interval).Sub(now)):
		}
	}
}
