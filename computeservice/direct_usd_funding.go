// A provider paid directly in US dollars (E5d, DESIGN-COMPUTE §10.10 as DESIGN-SECOND-PASS entry 10 amends it,
// D-TEEP-2; TEE-LAUNCH-M12B's teep-m12b-direct-usd): the provider with no Bittensor subnet that the owner excepted
// from gamma by name (CO-82), which URnetwork pays in US dollars into its own prepaid account there, by the rail its
// agreement fixes. Its payment setup is the API-key method with no subnet (§4.6). This file holds the path's settings,
// the forecast band the account is kept in, and compute_direct_topup, the hourly job that reads the account's balance
// and asks the treasury rota for a transfer; direct_usd_balance.go admits and settles calls against the account, and
// direct_usd_reconcile.go matches each day's charges with the provider's usage, request by request.
//
//	band     the account is kept between the rail's lead time plus AlertUnderPastLead (1.5 days) and plus
//	         TargetPastLead (3 days) of the provider's forecast daily cost (§10.4): $400 a day and a lead time of 2 days
//	         give a $1,400 alert floor and a $2,000 target
//	read     each run reads the account's balance through the provider's adapter (ComputeProvider.Balance) and keeps
//	         it twice: as the treasury's balance row (compute_provider_ledger, kind balance) and as the account's newest
//	         balance, which the broker's admission reads (direct_usd_balance.go)
//	ask      under the floor, it pages the treasury rota for a transfer raising the account to the target, unless
//	         recorded transfers not yet credited lift it to the floor; the ask is less what they carry. It sends
//	         nothing: an operator sends the transfer by the rail and records it (compute_payout, `sidecarctl compute
//	         payout record`), the bank's own approvals bounding a mistake
//	credit   a recorded transfer the provider has not credited UncreditedPastLead (2 days) past the rail's lead time
//	         pauses the provider's calls and pages, naming the agreement's notice clause; the pause lifts at the first
//	         complete read that finds no such transfer. A failed or incomplete payment read also pauses calls. A
//	         credit below what was sent pages, once, at the run after it is marked
//	gamma    no gamma is minted or spent for the provider: a gamma payment recorded for it pages, once
//
// What stays open (K-108, and the provider's written commitment): the provider is withheld until it commits in
// writing, so this build names no provider, adapter, rail, lead time or account for it. The defaults configure no
// account and never reach the store. Without a deployment's approved provider the job reads nothing and the
// broker's admission refuses every call (direct_usd_balance.go).

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The path's settings (QD-702), each default set only by DefaultComputeDirectUsdSettings. A caller reads settings and
// never changes them once another holds them.
type ComputeDirectUsdSettings struct {
	// The provider paid directly, by its slug: none by default, the provider being withheld until it commits in writing
	// (K-108), so no account is configured and every call is refused.
	Provider ComputeProviderId
	// URnetwork's account at the provider, as the deployment names it: a non-secret id that differs between
	// environments. Empty by default, which configures no account either.
	AccountId string
	// The rail's lead time, from a transfer sent to the provider's credit of it (K-108): none by default, until the
	// provider's answers fix the rail. It must not be negative.
	RailLead time.Duration
	// The band (D-TEEP-2): the job asks for a transfer when the account holds less than the rail's lead time plus
	// AlertUnderPastLead of forecast, 1.5 days, and the transfer raises it to the lead time plus TargetPastLead, 3
	// days, which must pass the alert's.
	AlertUnderPastLead time.Duration
	TargetPastLead     time.Duration
	// How long past the rail's lead time a recorded transfer may stand uncredited before the provider's calls pause
	// and the rota is paged: 2 days.
	UncreditedPastLead time.Duration
	// How often compute_direct_topup runs and reads the balance: hourly. A credit or gamma payment marked within the
	// last interval pages once.
	BalanceReadInterval time.Duration
	// The oldest balance a call's hold relies on: 2 hours, two of the hourly reads, so one missed read stops no call
	// and a second does. It must pass BalanceReadInterval.
	BalanceMaxAge time.Duration
	// How long after a call settles the account's balance is taken to include its cost: 1 hour, until K-108 says how
	// soon the provider debits a call. A balance read sooner leaves the call's cost in the exposure, so the account's
	// room reads low, never high. It must not be negative.
	ServedReflectedAfter time.Duration
	// The retry time a capacity refusal carries: 30 seconds, as the direct path's provider refusals carry
	// (ComputeBrokerSettings.DirectCapacityRetryAfter).
	CapacityRetryAfter time.Duration
	// The retry time a paused provider's refusal carries: 15 minutes, since a pause lifts at a job's run or when two
	// operators clear the payment stop, never within seconds.
	PausedRetryAfter time.Duration
	// The most recorded payments a run reads, every provider's, the uncredited first: 1000. A run whose read is all
	// uncredited payments and full refuses, pausing the provider's calls.
	PaymentReadMaxCount int
	// Terminal receipts live as long as compute-1's charge rows, 90 days.
	ReceiptRetention time.Duration
	// Bound one prune transaction to the ledger's recovery batch size.
	PruneBatchRowCount int
	// A charged call whose usage the provider has no finished record of this long after it started pages: a day.
	UsageMissingPageAfter time.Duration
	// How many days before compute_reconcile's day the direct reconciliation reads: 1, so every call of the day it
	// reads is a day old when compute_reconcile runs at 04:00 UTC.
	ReconcileLagDayCount int
	// How far past each end of its day the reconciliation reads charges, so a call the provider bills on the day next
	// to the one it started is not taken for one URnetwork never charged: 1 hour. It must be under a day.
	ReconcileDayEdge time.Duration
	// The most the day's charges and the provider's bill may differ before a review opens, in basis points of the
	// charges' cost: 100, 1% (§10.7).
	DayGapMaxBasisPoints int64
	// The most charges, and the most billed records, one day's reconciliation reads: 1,000,000. A day with more
	// refuses rather than reconciling part of it.
	ReconcileDayMaxCount int
	// The longest note a review the reconciliation opens holds, in bytes: 1024, the treasury's record bound
	// (GammaTreasurySettings.RecordTextMaxByteCount).
	RecordTextMaxByteCount int
}

// The defaults, a new value each call: no provider or account configured.
func DefaultComputeDirectUsdSettings() *ComputeDirectUsdSettings {
	ledger := model.DefaultComputeLedgerSettings()
	return &ComputeDirectUsdSettings{
		ReceiptRetention:       ledger.ChargeRetention,
		PruneBatchRowCount:     ledger.RecoverBatchRowCount,
		AlertUnderPastLead:     36 * time.Hour,
		TargetPastLead:         72 * time.Hour,
		UncreditedPastLead:     48 * time.Hour,
		BalanceReadInterval:    1 * time.Hour,
		BalanceMaxAge:          2 * time.Hour,
		ServedReflectedAfter:   1 * time.Hour,
		CapacityRetryAfter:     30 * time.Second,
		PausedRetryAfter:       15 * time.Minute,
		PaymentReadMaxCount:    1000,
		UsageMissingPageAfter:  24 * time.Hour,
		ReconcileLagDayCount:   1,
		ReconcileDayEdge:       1 * time.Hour,
		DayGapMaxBasisPoints:   100,
		ReconcileDayMaxCount:   1_000_000,
		RecordTextMaxByteCount: 1024,
	}
}

// An error for settings no account may run under. Settings that configure no account are not one: they refuse every
// call.
func (self *ComputeDirectUsdSettings) Validate() error {
	switch {
	case self.ReceiptRetention <= 0 || self.PruneBatchRowCount <= 0:
		return errors.New("compute direct usd: receipt retention and prune batch size must be positive")
	case self.RailLead < 0 || self.ServedReflectedAfter < 0:
		return errors.New("compute direct usd: the rail's lead time and the served cost's reflection are not negative")
	case self.AlertUnderPastLead <= 0 || self.TargetPastLead <= self.AlertUnderPastLead:
		return fmt.Errorf("compute direct usd: the band's target, %s past the lead time, must pass its alert, %s", self.TargetPastLead, self.AlertUnderPastLead)
	case self.UncreditedPastLead <= 0 || self.BalanceReadInterval <= 0 || self.BalanceMaxAge <= self.BalanceReadInterval:
		return errors.New("compute direct usd: the uncredited wait and the read interval are positive, and a balance lives past one read")
	case time.Duration(math.MaxInt64)-self.TargetPastLead < self.RailLead || time.Duration(math.MaxInt64)-self.UncreditedPastLead < self.RailLead:
		return errors.New("compute direct usd: the rail's lead time is past what a duration holds")
	case self.CapacityRetryAfter <= 0 || self.PausedRetryAfter <= 0:
		return errors.New("compute direct usd: every retry time is positive")
	case self.PaymentReadMaxCount <= 0 || self.ReconcileDayMaxCount <= 0 || self.RecordTextMaxByteCount <= 0:
		return errors.New("compute direct usd: every read bound is positive")
	case self.UsageMissingPageAfter <= 0 || self.ReconcileLagDayCount <= 0 || math.MaxInt32 < self.ReconcileLagDayCount ||
		time.Duration(self.ReconcileLagDayCount)*computeTreasuryDay < self.UsageMissingPageAfter:
		return errors.New("compute direct usd: the reconciliation's lag covers the wait for a usage record")
	case self.ReconcileDayEdge < 0 || computeTreasuryDay <= self.ReconcileDayEdge:
		return fmt.Errorf("compute direct usd: a day's edge of %s is not within a day", self.ReconcileDayEdge)
	case self.DayGapMaxBasisPoints < 0 || 10_000 < self.DayGapMaxBasisPoints:
		return fmt.Errorf("compute direct usd: a day's gap of %d basis points is no share", self.DayGapMaxBasisPoints)
	}
	return nil
}

// The account the settings configure, valid only where they name a provider this build knows and an account.
func (self *ComputeDirectUsdSettings) account() computeDirectUsdAccountRef {
	return computeDirectUsdAccountRef{provider: self.Provider, accountId: self.AccountId}
}

// The alarms the path raises, each a kind of urnetwork_compute_alarms_total: identifiers.
const (
	// The account holds under its alert floor: an operator sends the transfer the page names and records it.
	ComputeAlarmDirectUsdTopUp = "direct_usd_topup"
	// A recorded transfer stands uncredited past the rail's lead time plus UncreditedPastLead: calls pause, and the
	// agreement's notice clause is raised.
	ComputeAlarmDirectUsdUncredited = "direct_usd_uncredited"
	// The provider credited less than a recorded transfer sent.
	ComputeAlarmDirectUsdCreditShort = "direct_usd_credit_short"
	// A gamma payment was recorded for the provider, which takes none.
	ComputeAlarmDirectUsdGamma = "direct_usd_gamma"
	// A run could not read the balance or plan the band: the account's balance ages toward refusal.
	ComputeAlarmDirectUsdBalance = "direct_usd_balance"
	// A charged call the provider has no finished usage record of a day after it started.
	ComputeAlarmDirectUsdUsageMissing = "direct_usd_usage_missing"
	// A day's reconciliation opened a review: a mismatch, a duplicate, a request billed and never charged, or a gap
	// past the day's bound.
	ComputeAlarmDirectUsdReview = "direct_usd_review"
)

// Nano-USD in a US dollar, as the ledger counts money (operator.NanoCents): a unit, not a limit.
const computeDirectUsdNanoPerDollar uint64 = 1_000_000_000

// An invalid forecast, band setting or balance read.
var ErrComputeDirectUsdFundingInput = errors.New("compute direct usd funding: invalid input")

// What one balance read means for the band.
type ComputeDirectUsdFundingStatus int

const (
	// No balance, or none newer than BalanceMaxAge: the job needs a read before it can say.
	ComputeDirectUsdFundingNeedsBalance ComputeDirectUsdFundingStatus = iota
	// The balance holds at least the alert floor.
	ComputeDirectUsdFundingSufficient
	// The balance holds less than the alert floor: a transfer raising it to the target is asked.
	ComputeDirectUsdFundingTopUp
)

// The band for one balance read, tied to the read that gave it.
type ComputeDirectUsdFundingPlan struct {
	Status         ComputeDirectUsdFundingStatus
	BalanceEntryId operator.Id
	// The least balance that lasts the rail's lead time plus AlertUnderPastLead at the forecast.
	AlertBelowNanoUsd int64
	// The rail's lead time plus TargetPastLead at the forecast, rounded down.
	TargetNanoUsd int64
	// What raises the balance to the target, for a balance under the floor; else nothing.
	TopUpNanoUsd int64
}

// The band of forecast against balance, the treasury's newest balance read of the forecast's provider (§10.4,
// D-TEEP-2): the floor rounded up to the first whole nano-USD that lasts its span, the target rounded down. A nil
// balance, or one as old as settings' BalanceMaxAge, needs a read. A forecast of nothing, a provider this build does not
// know, a target past int64, settings that do not validate and a balance row that is not a clean balance read of the
// provider refuse.
func PlanComputeDirectUsdFunding(now time.Time, forecast *ComputeTreasuryForecast, balance *model.ComputeProviderLedgerEntry,
	settings *ComputeDirectUsdSettings) (ComputeDirectUsdFundingPlan, error) {
	if settings == nil {
		settings = DefaultComputeDirectUsdSettings()
	}
	if err := settings.Validate(); err != nil {
		return ComputeDirectUsdFundingPlan{}, fmt.Errorf("%w: %w", ErrComputeDirectUsdFundingInput, err)
	}
	if forecast == nil || forecast.DailyNanoUsd <= 0 {
		return ComputeDirectUsdFundingPlan{}, fmt.Errorf("%w: a positive daily forecast is required", ErrComputeDirectUsdFundingInput)
	}
	provider, known := ComputeProviderCodeOf(forecast.Provider)
	if !known {
		return ComputeDirectUsdFundingPlan{}, fmt.Errorf("%w: the forecast has no known provider", ErrComputeDirectUsdFundingInput)
	}
	if now.IsZero() {
		return ComputeDirectUsdFundingPlan{}, fmt.Errorf("%w: no time", ErrComputeDirectUsdFundingInput)
	}
	// round down as the treasury's forecast does, checking the exact result before it is converted
	target := new(big.Int).Mul(big.NewInt(forecast.DailyNanoUsd), big.NewInt(int64(settings.RailLead+settings.TargetPastLead)))
	target.Quo(target, big.NewInt(int64(computeTreasuryDay)))
	if !target.IsInt64() {
		return ComputeDirectUsdFundingPlan{}, fmt.Errorf("%w: the target exceeds the funding range", ErrComputeDirectUsdFundingInput)
	}
	targetNanoUsd := target.Int64()
	alertUnder := settings.RailLead + settings.AlertUnderPastLead
	floor := computeTreasuryScale(forecast.DailyNanoUsd, int64(alertUnder), int64(computeTreasuryDay))
	// the first whole nano-USD that lasts to the alert's span
	if forecast.Lasts(floor) < alertUnder {
		floor++
	}
	plan := ComputeDirectUsdFundingPlan{
		Status:            ComputeDirectUsdFundingNeedsBalance,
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
		return ComputeDirectUsdFundingPlan{}, fmt.Errorf("%w: invalid provider balance observation", ErrComputeDirectUsdFundingInput)
	}
	if settings.BalanceMaxAge <= now.Sub(balance.EntryTime) {
		return plan, nil
	}
	plan.BalanceEntryId = balance.EntryId
	plan.Status = ComputeDirectUsdFundingSufficient
	if balance.AmountNanoUsd < floor {
		plan.Status = ComputeDirectUsdFundingTopUp
		plan.TopUpNanoUsd = targetNanoUsd - balance.AmountNanoUsd
	}
	return plan, nil
}

// The treasury's rows the job reads and writes, over the Env or a test's.
type computeDirectUsdTreasury interface {
	// Appends entry, a balance read, to compute_provider_ledger.
	appendBalance(ctx context.Context, entry *model.ComputeProviderLedgerEntry) error
	// The recorded payments, every provider's, at most maxCount: the uncredited first, then the newest.
	payments(ctx context.Context, maxCount int) ([]*model.ComputePayment, error)
}

// compute_provider_ledger and compute_payout over an Env (GAMMA's MG-C2 part).
type envComputeDirectUsdTreasury struct {
	env                    operator.Env
	recordTextMaxByteCount int
}

// See computeDirectUsdTreasury.
func (self *envComputeDirectUsdTreasury) appendBalance(ctx context.Context, entry *model.ComputeProviderLedgerEntry) error {
	_, err := model.ComputeProviderLedgerAppend(self.env, ctx, entry, self.recordTextMaxByteCount)
	return err
}

// See computeDirectUsdTreasury: every payment from the Unix epoch on, so an uncredited one is never too old to read.
func (self *envComputeDirectUsdTreasury) payments(ctx context.Context, maxCount int) ([]*model.ComputePayment, error) {
	return model.ComputePaymentsSince(self.env, ctx, time.Unix(0, 0), maxCount)
}

// What builds a ComputeDirectUsdTopUpJob.
type ComputeDirectUsdTopUpJobArgs struct {
	// The process's Env, whose Db holds compute_provider_ledger and compute_payout. nil: operator's global one.
	Env operator.Env
	// The provider's adapter, whose Balance reads the account (§4.6). nil: none, as this build has none for the
	// provider (K-108), so a configured run fails and pages.
	Provider ComputeProvider
	// The deployment's payment setup for the provider (ComputeProviderSettings.Payment): the direct form, the API-key
	// method naming no subnet, or a configured run fails and pages.
	Payment ComputeProviderPayment
	// The provider's forecast as of a time (§10.4), from ComputeTreasuryForecasts with compute_gamma.yml's floors. nil:
	// none, so a configured run fails and pages.
	Forecast func(ctx context.Context, now time.Time) (*ComputeTreasuryForecast, error)
	// nil: DefaultComputeDirectUsdSettings, which configure no account.
	Settings *ComputeDirectUsdSettings
	// nil: the wall clock.
	Clock sidecar.Clock
	// Where the pages go. nil: the Env's metrics, and none where it gives none.
	Metrics sidecar.Metrics
	// nil discards.
	Log sidecar.Logger

	// The in-memory fixture's account, in place of the Env's primary.
	store computeDirectUsdStore
	// A test's treasury rows, in place of the Env's.
	testTreasury computeDirectUsdTreasury
}

// compute_direct_topup (§10.10, §14.5): hourly, the balance of the account the settings configure read, kept and
// planned against its band, a transfer asked of the rota under the floor, and the provider's calls paused while a
// recorded transfer stands uncredited past its time. See the file header. Built once per process; its Run is what
// sidecar/work's install takes. Safe for concurrent use: each run reads its rows afresh.
type ComputeDirectUsdTopUpJob struct {
	settings *ComputeDirectUsdSettings
	provider ComputeProvider
	payment  ComputeProviderPayment
	forecast func(ctx context.Context, now time.Time) (*ComputeTreasuryForecast, error)
	treasury computeDirectUsdTreasury
	store    computeDirectUsdStore
	clock    sidecar.Clock
	log      sidecar.Logger
	alarms   sidecar.MetricsCounter
}

// The job over args: settings that do not validate refuse it.
func NewComputeDirectUsdTopUpJob(args *ComputeDirectUsdTopUpJobArgs) (*ComputeDirectUsdTopUpJob, error) {
	if args == nil {
		args = &ComputeDirectUsdTopUpJobArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeDirectUsdSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	env := args.Env
	if env == nil {
		env = operator.GlobalEnv()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	log := args.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	var treasury computeDirectUsdTreasury = &envComputeDirectUsdTreasury{env: env, recordTextMaxByteCount: settings.RecordTextMaxByteCount}
	if args.testTreasury != nil {
		treasury = args.testTreasury
	}
	self := &ComputeDirectUsdTopUpJob{
		settings: settings,
		provider: args.Provider,
		payment:  args.Payment,
		forecast: args.Forecast,
		treasury: treasury,
		store:    args.store,
		clock:    clock,
		log:      log,
	}
	if self.store == nil && args.testTreasury == nil && settings.account().valid() {
		self.store = &computeDirectUsdPostgresStore{env: env, now: clock.Now}
	}
	metrics := args.Metrics
	if metrics == nil {
		if envMetrics, err := env.Metrics(); err == nil {
			metrics = envMetrics
		}
	}
	if metrics != nil {
		self.alarms = metrics.Counter("urnetwork_compute_alarms_total", "compute faults that alarm, by kind", "kind")
	}
	return self, nil
}

// What one run came to.
type ComputeDirectUsdTopUpRun struct {
	// Whether the settings configure an account; a run that is not configured reads and writes nothing.
	Configured bool
	// The balance read, kept as the treasury's row.
	Balance *model.ComputeProviderLedgerEntry
	// The band against it.
	Plan ComputeDirectUsdFundingPlan
	// What recorded transfers not yet credited carry, in nano-USD.
	InFlightNanoUsd int64
	// The transfer asked of the rota, in nano-USD: under the floor, what raises the balance and what is in flight to
	// the target; nothing where those reach the floor.
	AskNanoUsd int64
	// The recorded transfer, uncredited past its time, that paused the provider's calls; nil where none does.
	Paused *model.ComputePayment
}

// One run: see the file header.
func (self *ComputeDirectUsdTopUpJob) Run(ctx context.Context) error {
	result, err := self.run(ctx)
	if err != nil || !result.Configured {
		return err
	}
	if store, ok := self.store.(*computeDirectUsdPostgresStore); ok {
		before := self.clock.Now().Add(-self.settings.ReceiptRetention)
		for {
			deleted, err := model.ComputeDirectUsdPrune(store.env, ctx, before, self.settings.PruneBatchRowCount)
			if err != nil || deleted < int64(self.settings.PruneBatchRowCount) {
				return err
			}
		}
	}
	return nil
}

// One run, and what it came to.
func (self *ComputeDirectUsdTopUpJob) run(ctx context.Context) (*ComputeDirectUsdTopUpRun, error) {
	result := &ComputeDirectUsdTopUpRun{}
	account := self.settings.account()
	if !account.valid() {
		// the provider is withheld until it commits in writing (K-108): nothing is configured, and the broker's
		// admission refuses every call
		return result, nil
	}
	result.Configured = true
	code, _ := ComputeProviderCodeOf(account.provider)
	now := self.clock.Now()
	fail := func(err error) (*ComputeDirectUsdTopUpRun, error) {
		self.alarm(ComputeAlarmDirectUsdBalance, "provider %s: compute_direct_topup could not run: %v", account.provider, err)
		return result, err
	}
	if err := computeDirectUsdPaymentForm(self.payment); err != nil {
		return fail(err)
	}
	if self.provider == nil || self.provider.Id() != account.provider {
		return fail(errors.New("no adapter reads the provider's balance"))
	}
	if self.store == nil {
		return fail(errComputeDirectUsdNoStore)
	}

	// the transfers first, so a balance that cannot be read still pauses calls a late transfer should
	payments, err := self.treasury.payments(ctx, self.settings.PaymentReadMaxCount)
	var late *model.ComputePayment
	if err == nil {
		late, err = self.payments(account, int16(code), payments, now, result)
	}
	if err != nil {
		// A read that cannot rule out a late transfer pauses calls.
		if pauseErr := self.store.setPause(ctx, account, &computeDirectUsdPause{since: now}); pauseErr != nil {
			return fail(errors.Join(err, pauseErr))
		}
		return fail(err)
	}
	if late != nil {
		result.Paused = late
		if err := self.store.setPause(ctx, account, &computeDirectUsdPause{paymentId: late.PaymentId, since: now}); err != nil {
			return fail(err)
		}
		self.alarm(ComputeAlarmDirectUsdUncredited,
			"provider %s: the transfer %s of $%s paid %s stands uncredited %s past the rail's lead time; its calls are paused: raise the agreement's notice clause",
			account.provider, late.PaymentId, computeDirectUsdDollars(late.AmountNanoUsd), late.PaidTime.UTC().Format(time.RFC3339), self.settings.UncreditedPastLead)
	} else if err := self.store.setPause(ctx, account, nil); err != nil {
		return fail(err)
	}

	balanceNanoUsd, err := self.provider.Balance(ctx)
	if err != nil {
		return fail(fmt.Errorf("the balance read: %w", err))
	}
	if balanceNanoUsd < 0 {
		return fail(fmt.Errorf("the balance read $%s is below nothing", computeDirectUsdDollars(balanceNanoUsd)))
	}
	entry := &model.ComputeProviderLedgerEntry{
		EntryId:       sidecar.NewId(),
		Provider:      int16(code),
		Kind:          model.ComputeProviderLedgerBalance,
		EntryTime:     now,
		AmountNanoUsd: balanceNanoUsd,
	}
	if err := self.treasury.appendBalance(ctx, entry); err != nil {
		return fail(err)
	}
	result.Balance = entry
	balance := computeDirectUsdBalance{account: account, nanoUsd: balanceNanoUsd, observedAt: now}
	if err := self.store.observeBalance(ctx, balance, now.Add(-self.settings.ServedReflectedAfter)); err != nil {
		return fail(err)
	}

	if self.forecast == nil {
		return fail(errors.New("no forecast of the provider's daily cost"))
	}
	forecast, err := self.forecast(ctx, now)
	if err != nil {
		return fail(err)
	}
	if forecast == nil || forecast.Provider != account.provider {
		return fail(errors.New("the forecast is not the provider's"))
	}
	plan, err := PlanComputeDirectUsdFunding(now, forecast, entry, self.settings)
	if err != nil {
		return fail(err)
	}
	result.Plan = plan
	if plan.Status == ComputeDirectUsdFundingTopUp {
		// a transfer in flight that lifts the balance to the floor answers the page already; one that does not is
		// topped up to the target
		projected := computeTreasuryAdd(balanceNanoUsd, result.InFlightNanoUsd)
		if projected < plan.AlertBelowNanoUsd {
			result.AskNanoUsd = plan.TargetNanoUsd - projected
		}
		if 0 < result.AskNanoUsd {
			self.alarm(ComputeAlarmDirectUsdTopUp,
				"provider %s: the account holds $%s, under its alert floor of $%s: send $%s by the rail and record it, raising it to $%s ($%s already in flight)",
				account.provider, computeDirectUsdDollars(balanceNanoUsd), computeDirectUsdDollars(plan.AlertBelowNanoUsd),
				computeDirectUsdDollars(result.AskNanoUsd), computeDirectUsdDollars(plan.TargetNanoUsd), computeDirectUsdDollars(result.InFlightNanoUsd))
		}
	}
	return result, nil
}

// Reads the recorded payments for the provider whose code is code: what is in flight, into result; the page a short
// credit or a gamma payment marked within the last read interval raises; and the earliest transfer uncredited past its
// time, nil where none is. An error where the read may have left an uncredited payment out.
func (self *ComputeDirectUsdTopUpJob) payments(account computeDirectUsdAccountRef, code int16, payments []*model.ComputePayment,
	now time.Time, result *ComputeDirectUsdTopUpRun) (*model.ComputePayment, error) {
	if len(payments) == self.settings.PaymentReadMaxCount && 0 < len(payments) &&
		(payments[len(payments)-1] == nil || !payments[len(payments)-1].Credited()) {
		return nil, fmt.Errorf("the read of %d recorded payments holds no credited one, so an uncredited one may lie past it", len(payments))
	}
	fresh := now.Add(-self.settings.BalanceReadInterval)
	var late *model.ComputePayment
	for _, payment := range payments {
		if payment == nil || payment.Provider != code {
			continue
		}
		if payment.Method == model.ComputePaymentMethodGamma {
			if fresh.Before(payment.RecordTime) {
				self.alarm(ComputeAlarmDirectUsdGamma, "provider %s: a gamma payment %s was recorded for a provider paid in US dollars",
					account.provider, payment.PaymentId)
			}
			continue
		}
		if payment.Credited() {
			if payment.CreditedNanoUsd == nil || *payment.CreditedNanoUsd < payment.AmountNanoUsd {
				if fresh.Before(*payment.CreditedTime) {
					credited := int64(0)
					if payment.CreditedNanoUsd != nil {
						credited = *payment.CreditedNanoUsd
					}
					self.alarm(ComputeAlarmDirectUsdCreditShort, "provider %s: the transfer %s sent $%s and was credited $%s",
						account.provider, payment.PaymentId, computeDirectUsdDollars(payment.AmountNanoUsd), computeDirectUsdDollars(credited))
				}
			}
			continue
		}
		result.InFlightNanoUsd = computeTreasuryAdd(result.InFlightNanoUsd, max(payment.AmountNanoUsd, 0))
		deadline := payment.PaidTime.Add(self.settings.RailLead + self.settings.UncreditedPastLead)
		if !now.Before(deadline) && (late == nil || payment.PaidTime.Before(late.PaidTime)) {
			late = payment
		}
	}
	return late, nil
}

// Raises a page of kind.
func (self *ComputeDirectUsdTopUpJob) alarm(kind string, format string, args ...any) {
	if self.alarms != nil {
		self.alarms.Add(1, kind)
	}
	self.log.Errorf("[compute-direct-usd] "+format, args...)
}

// An error unless payment is the direct form (§4.6): the API-key method, naming no subnet.
func computeDirectUsdPaymentForm(payment ComputeProviderPayment) error {
	if err := payment.Validate(); err != nil {
		return err
	}
	if payment.Method != ComputeProviderPaymentApiKey || payment.Netuid != 0 {
		return fmt.Errorf("the provider's payment is %s with subnet %d, not the direct form", payment.Method, payment.Netuid)
	}
	return nil
}

// nanoUsd in dollars, to the cent rounded toward zero, its thousands grouped, for an operator's page.
func computeDirectUsdDollars(nanoUsd int64) string {
	sign := ""
	magnitude := uint64(nanoUsd)
	if nanoUsd < 0 {
		sign = "-"
		magnitude = uint64(-(nanoUsd + 1)) + 1
	}
	dollars := magnitude / computeDirectUsdNanoPerDollar
	cents := magnitude % computeDirectUsdNanoPerDollar / (computeDirectUsdNanoPerDollar / 100)
	digits := fmt.Sprintf("%d", dollars)
	var grouped strings.Builder
	for index, digit := range digits {
		if 0 < index && (len(digits)-index)%3 == 0 {
			grouped.WriteByte(',')
		}
		grouped.WriteRune(digit)
	}
	return fmt.Sprintf("%s%s.%02d", sign, grouped.String(), cents)
}

// The worker uses the same interval that payment freshness is judged against.
func (self *ComputeDirectUsdTopUpJob) BalanceReadInterval() time.Duration {
	return self.settings.BalanceReadInterval
}
