// The providers' balance check (GAMMA-M12-10; DESIGN-COMPUTE §10.4, §10.9, §14.5 as the owner's QD-1637 and QD-1776
// amend them): compute_provider_balance, hourly on taskworker, reads each treasury account through its adapter's
// Balance and compares it with the provider's forecast (ComputeTreasuryForecast). Under the method's page line (gamma 3
// days, a prepaid account 5) it raises the one page class, compute-provider-balance-low, naming the provider, its days
// left and the top-up target (gamma 7 days, prepaid 14), for gamma's top-up or a payment the operator records with
// `sidecarctl compute payout record` (GAMMA-M12-12); an account that cannot be read pages after the job's last try.
//
//	evaluate  CheckComputeProviderBalance: one forecast against one Balance call, a measured zero or overdraft a reading,
//	          an adapter's error no reading and no amount
//	run       ComputeProviderBalanceJob.Run: the forecast once, then each account compute_gamma.yml lists, its adapter
//	          looked up anew each try and refused where it is another account's; a successful read is a balance row
//	          of compute_provider_ledger, which `sidecarctl compute payout status` reads, and every account's outcome
//	          is delivered to the host, recoveries included
//	replay    an observation belongs to its occurrence, the UTC hour of the run (OccurrenceInterval): a run replayed
//	          in the same hour, after a failure or as a coalesced request, writes the occurrence's row once (its id
//	          is the provider's and the occurrence's) and delivers under the same key, so the host's page replaces
//	          rather than repeats
//	budgets   the forecast, the registry's list, each read, each ledger write and each delivery has its own bound,
//	          so one slow account, store or sink cannot spend another account's time, and a run whose worst case
//	          passes the host task's time is refused before any read
//
//	credit    a recorded gamma payment the provider has not credited in UncreditedWait (48 h) suspends it
//	          (provider_uncredited.go), before the accounts are read
//
//	deliver   NewComputeProviderBalanceGauges, the host's delivery to the monitor: by provider, the days the newest
//	          reading lasts and whether the check pages, the decision the monitor's compute-provider-balance-low
//	          reads as it is made here, an unreadable account paging without a days value
//
// The host (server's taskworker) builds the job over its registry, compute_gamma.yml and Postgres, and installs Run
// in work.ComputeJobDeps; until it does, the job's chain does not start (work/provider_balance_check.go).

package computeservice

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync"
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

// The hourly job's budgets (QD-702), each default set only by DefaultComputeProviderBalanceSettings. Every field must
// be positive, and the run's worst case over its accounts must fit RunBudget (Validate).
type ComputeProviderBalanceSettings struct {
	// One read per scheduled observation by default. The host can allow more tries on an unreadable account.
	ReadTryCount int
	// Ten seconds for an account's lookup and read together, and for the registry's list of enabled providers.
	ReadTimeout time.Duration
	// When more tries are enabled, wait a second between reads to avoid immediate repeats.
	RetryAfter time.Duration
	// An account's ledger write and its delivery to the monitor each have their own bound, 3 and 2 seconds, so a slow
	// store or sink for one account cannot spend another account's time.
	RecordTimeout  time.Duration
	DeliverTimeout time.Duration
	// The forecast's read of the charges, once a run: 10 seconds.
	ForecastTimeout time.Duration
	// The occurrence an observation belongs to: the job's schedule, hourly, as work.ComputeJobSettings'
	// ProviderBalanceInterval. A run replayed within the same UTC hour observes the same occurrence.
	OccurrenceInterval time.Duration
	// The host task's time, server/task's default of 2 minutes: the run stops at it, and a run whose worst case
	// passes it is refused before any read. With the defaults six accounts take at most 115 seconds.
	RunBudget time.Duration
	// How long a recorded gamma payment may stand uncredited before its provider leaves the catalog (§10.9): 48 hours.
	UncreditedWait time.Duration
	// The read of the recorded payments and the suspensions together, once a run: 5 seconds.
	UncreditedTimeout time.Duration
	// The most recorded payments a run reads, every provider's, the uncredited first: 1000.
	UncreditedReadMaxCount int
	// Who a suspension's history names: the job.
	UncreditedBy string
}

// The defaults, the only place one is set.
func DefaultComputeProviderBalanceSettings() *ComputeProviderBalanceSettings {
	return &ComputeProviderBalanceSettings{
		ReadTryCount:       1,
		ReadTimeout:        10 * time.Second,
		RetryAfter:         time.Second,
		RecordTimeout:      3 * time.Second,
		DeliverTimeout:     2 * time.Second,
		ForecastTimeout:    10 * time.Second,
		OccurrenceInterval: time.Hour,
		RunBudget:          2 * time.Minute,

		UncreditedWait:         48 * time.Hour,
		UncreditedTimeout:      5 * time.Second,
		UncreditedReadMaxCount: 1000,
		UncreditedBy:           "compute_provider_balance",
	}
}

// The longest one account's observation can take: every try's lookup and read, the waits between them, its ledger
// write and its delivery.
func (self *ComputeProviderBalanceSettings) accountWorstCase() time.Duration {
	tries := time.Duration(self.ReadTryCount)
	return tries*self.ReadTimeout + (tries-1)*self.RetryAfter + self.RecordTimeout + self.DeliverTimeout
}

// Checks the settings for a run over accountCount accounts: every field positive, and the payments, the forecast, the
// registry's list and every account's worst case together within RunBudget.
func (self *ComputeProviderBalanceSettings) Validate(accountCount int) error {
	if self.ReadTryCount <= 0 || self.ReadTimeout <= 0 || self.RetryAfter <= 0 || self.RecordTimeout <= 0 ||
		self.DeliverTimeout <= 0 || self.ForecastTimeout <= 0 || self.OccurrenceInterval <= 0 || self.RunBudget <= 0 {
		return errors.New("compute_provider_balance needs positive read, write, delivery and run limits")
	}
	if self.UncreditedWait <= 0 || self.UncreditedTimeout <= 0 || self.UncreditedReadMaxCount <= 0 || self.UncreditedBy == "" {
		return errors.New("compute_provider_balance needs positive limits on an uncredited payment and a name to suspend under")
	}
	worst := self.UncreditedTimeout + self.ForecastTimeout + self.ReadTimeout + time.Duration(max(accountCount, 0))*self.accountWorstCase()
	if self.RunBudget < worst {
		return fmt.Errorf("compute_provider_balance's worst case for %d accounts, %s, passes its run budget of %s", accountCount, worst, self.RunBudget)
	}
	return nil
}

// The monitor receives one observation per provider, including recoveries. Lasts is nil for an unreadable account. A
// known zero has a non-nil zero duration. An empty PageClass clears the page.
type ComputeProviderBalanceObservation struct {
	Provider ComputeProviderId
	Method   ComputeProviderPaymentMethod
	// The UTC hour the run observes, the observation's key with Provider: a replay of the same occurrence delivers
	// under the same key, and its observation replaces the earlier one.
	Occurrence time.Time
	// When this account's outcome was known: its successful read, or its last try.
	CheckedAt time.Time
	Lasts     *time.Duration
	TopUpTo   time.Duration
	PageClass string
}

// The registry lists current catalog adapters. Reachable also serves accounts still held at suspended or retired
// providers, subject to the deployment and registry gates.
type ComputeProviderBalanceRegistry interface {
	EnabledProviders(ctx context.Context) ([]ComputeProvider, error)
	Reachable(ctx context.Context, id ComputeProviderId) (ComputeProvider, error)
}

var _ ComputeProviderBalanceRegistry = (*ComputeProviderRegistry)(nil)

// The accounts of config the installed compute hosts read themselves, each hour, since their read is signed by K_P,
// whose signer no other host holds (§10.5): Chutes' paid in gamma (startChutesBalance). SayGM's read is signed by K_P
// too, and no compute host reads it before G-PROV-saygm passes, so it is not among them and pages as unreadable.
func ComputeHostBalanceProviders(config *GammaTreasuryConfig) map[ComputeProviderId]bool {
	ids := map[ComputeProviderId]bool{}
	if payment := config.Payments()[ComputeProviderIdChutes]; payment != nil && payment.Method == ComputeProviderPaymentGamma {
		ids[ComputeProviderIdChutes] = true
	}
	return ids
}

// The host installs Run in work.ComputeJobDeps before registering the taskworker chains.
type ComputeProviderBalanceJob struct {
	// The host must link the charges (MG-C1) and the providers' ledger (MG-C2).
	Env       operator.Env
	Config    *GammaTreasuryConfig
	Providers ComputeProviderBalanceRegistry
	// The accounts another process reads (ComputeHostBalanceProviders): neither read nor missed here.
	Elsewhere map[ComputeProviderId]bool
	// Optional, as in ComputeTreasuryForecasts.
	Rates ComputeTreasuryEnclaveRates
	// Required. Keyed by the observation's provider and occurrence: a delivery under a key already delivered replaces
	// it, and one for an occurrence older than the provider's newest is ignored. Called under DeliverTimeout.
	Deliver func(context.Context, ComputeProviderBalanceObservation) error
	// Nil uses the respective defaults and the wall clock.
	Treasury *GammaTreasurySettings
	Settings *ComputeProviderBalanceSettings
	Clock    sidecar.Clock
	// Raised in each hour that an uncredited payment keeps a provider out. nil raises nothing.
	Alarm func(kind string, format string, args ...any)
	// The recorded payments, at most limit, the uncredited first. nil: compute_payout's, over Env.
	Payments func(ctx context.Context, limit int) ([]*model.ComputePayment, error)
	// nil: ComputeProviderStore.Suspend over Env's Db.
	Suspend func(ctx context.Context, id ComputeProviderId, change *ComputeProviderStatusChange) error
}

// Reads the charges once for the configured accounts. A fault on one account leaves the rest observable. Only a
// successful read contributes to the ledger the status command reads, once an occurrence.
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
	accounts := slices.DeleteFunc(slices.Clone(self.Config.Providers()), func(id ComputeProviderId) bool { return self.Elsewhere[id] })
	if err := self.Settings.Validate(len(accounts)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, self.Settings.RunBudget)
	defer cancel()
	now := self.Clock.Now().UTC()
	occurrence := now.Truncate(self.Settings.OccurrenceInterval)
	// its failure keeps no account from its read
	uncredited := self.suspendUncredited(ctx, accounts, now)

	forecastCtx, forecastCancel := context.WithTimeout(ctx, self.Settings.ForecastTimeout)
	forecasts, err := ComputeTreasuryForecasts(self.Env, forecastCtx, self.Config, self.Rates, now, self.Treasury)
	forecastCancel()
	if err != nil {
		return errors.Join(uncredited, ctx.Err(), errors.New("compute_provider_balance could not load the forecast"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	listCtx, listCancel := context.WithTimeout(ctx, self.Settings.ReadTimeout)
	enabled, err := self.Providers.EnabledProviders(listCtx)
	listCancel()
	if err != nil {
		return errors.Join(uncredited, ctx.Err(), errors.New("compute_provider_balance could not load the provider registry"))
	}
	payments := self.Config.Payments()
	failures := uncredited
	// Never silently omit an active provider or use the method of another account.
	for _, provider := range enabled {
		if provider == nil || (provider.Id() != ComputeProviderIdReference && !self.Elsewhere[provider.Id()] && payments[provider.Id()] == nil) {
			failures = errors.Join(failures, fmt.Errorf("%w: a catalog provider has no treasury account", ErrGammaTreasuryConfig))
			break
		}
	}
	for _, id := range accounts {
		if ctx.Err() != nil {
			break
		}
		check, err := self.observe(ctx, forecasts[id], *payments[id])
		if err == nil {
			err = self.publish(ctx, occurrence, check)
		}
		failures = errors.Join(failures, err)
	}
	return errors.Join(failures, ctx.Err())
}

// Resolves the adapter anew on each attempt. Only the exact configured account may supply a balance. A lookup or read
// timeout is local to this provider. Job cancellation ends the run.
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

// The ledger row of provider's reading in occurrence: its id is the provider's and the occurrence's, so a replay of the
// occurrence names the row already written. Time-ordered as sidecar.NewId's are: the occurrence's milliseconds, then
// 80 bits of SHA-256 over the job's domain, the provider's code and the occurrence.
func computeProviderBalanceEntryId(code ComputeProviderCode, occurrence time.Time) operator.Id {
	ms := uint64(occurrence.UnixMilli())
	hash := sha256.New()
	hash.Write([]byte("urnetwork compute_provider_balance occurrence"))
	hash.Write([]byte{0})
	hash.Write(binary.BigEndian.AppendUint16(nil, uint16(code)))
	hash.Write(binary.BigEndian.AppendUint64(nil, ms))
	sum := hash.Sum(nil)
	var id operator.Id
	id[0] = byte(ms >> 40)
	id[1] = byte(ms >> 32)
	id[2] = byte(ms >> 24)
	id[3] = byte(ms >> 16)
	id[4] = byte(ms >> 8)
	id[5] = byte(ms)
	copy(id[6:], sum[:10])
	return id
}

// Delivery stays independent of the ledger write so a persistence failure cannot suppress a low balance. Each has its
// own bound. Neither sink's error text reaches the task log.
func (self *ComputeProviderBalanceJob) publish(ctx context.Context, occurrence time.Time, check *ComputeProviderBalanceCheck) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	observation := ComputeProviderBalanceObservation{
		Provider: check.Provider, Method: check.Method, Occurrence: occurrence, CheckedAt: self.Clock.Now().UTC(),
		TopUpTo: check.TopUpTo, PageClass: check.PageClass(true),
	}
	var failure error
	if reading := check.Reading; reading != nil {
		lasts := reading.Lasts
		observation.Lasts = &lasts
		code, _ := ComputeProviderCodeOf(check.Provider)
		recordCtx, cancel := context.WithTimeout(ctx, self.Settings.RecordTimeout)
		// Not inserted is the occurrence's row already written by an earlier run, which keeps its first reading.
		_, err := model.ComputeProviderLedgerAppend(self.Env, recordCtx, &model.ComputeProviderLedgerEntry{
			EntryId: computeProviderBalanceEntryId(code, occurrence), Provider: int16(code), Kind: model.ComputeProviderLedgerBalance,
			EntryTime: observation.CheckedAt, AmountNanoUsd: reading.BalanceNanoUsd,
		}, self.Treasury.RecordTextMaxByteCount)
		cancel()
		if err != nil {
			failure = fmt.Errorf("compute_provider_balance could not record %s's reading", check.Provider)
		}
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(failure, err)
	}
	deliverCtx, cancel := context.WithTimeout(ctx, self.Settings.DeliverTimeout)
	defer cancel()
	if err := self.Deliver(deliverCtx, observation); err != nil {
		failure = errors.Join(failure, fmt.Errorf("compute_provider_balance could not deliver %s's observation", check.Provider))
	}
	return failure
}

// The gauges the balance check's delivery sets, which the monitor's compute-provider-balance-low reads (SIGNALS.md
// §32.2).
const (
	// The days the provider's newest reading lasts at its forecast, set only by a reading.
	ComputeProviderBalanceDaysMetric = "urnetwork_compute_provider_balance_days"
	// 1 where the check pages for the provider, under its method's page line or unreadable after its tries; 0 where
	// it does not.
	ComputeProviderBalancePageMetric = "urnetwork_compute_provider_balance_page"
)

// The host's delivery to the monitor over its metrics: each observation sets the provider's page gauge to the check's
// decision and, where it read a balance, the provider's days gauge, so the monitor pages on the decision as the check
// made it and never reads an unreadable account as zero days. An observation of an occurrence older than the
// provider's newest is ignored, and one of the same occurrence replaces it. Safe for concurrent use.
func NewComputeProviderBalanceGauges(metrics sidecar.Metrics) func(context.Context, ComputeProviderBalanceObservation) error {
	days := metrics.Gauge(ComputeProviderBalanceDaysMetric, "the days a compute provider's newest balance read lasts at its forecast", "provider")
	page := metrics.Gauge(ComputeProviderBalancePageMetric, "whether the hourly balance check pages for a compute provider, 1 or 0", "provider")
	var stateLock sync.Mutex
	newest := map[ComputeProviderId]time.Time{}
	return func(ctx context.Context, observation ComputeProviderBalanceObservation) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, known := ComputeProviderKindOf(observation.Provider); !known || observation.Occurrence.IsZero() {
			return fmt.Errorf("%w: an observation names a known provider and its occurrence", ErrGammaTreasuryConfig)
		}
		stateLock.Lock()
		defer stateLock.Unlock()
		if observation.Occurrence.Before(newest[observation.Provider]) {
			return nil
		}
		newest[observation.Provider] = observation.Occurrence
		if observation.Lasts != nil {
			days.Set(float64(*observation.Lasts)/float64(24*time.Hour), string(observation.Provider))
		}
		paging := 0.0
		if observation.PageClass != "" {
			paging = 1
		}
		page.Set(paging, string(observation.Provider))
		return nil
	}
}
