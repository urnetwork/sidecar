// compute_reconcile's provider part in a process (DESIGN-COMPUTE §10.7, §14.5, §14.7; GAMMA-M12-06): the report of
// gamma_reconcile.go over Postgres, its reviews and the two gauges the monitor pages on.
//
//	providers  the accounts compute_gamma.yml lists, and every provider that was charged for or paid: what is sold is
//	           said there and in the signed list alone, so a provider that opens later needs no change here. Parallel's
//	           day is web search's own
//	bill       the provider's export where the host has one (ComputeReconcileRunArgs.Billing), else, where its balance is
//	           read every hour (Chutes, on the compute hosts), the fall of its balance. One that documents neither
//	           (Cathedral) has no bill to compare: its day is logged as that, and its week's margin still stands
//	Run        once a day, by the job's chain: each day over the gap opens the provider's review in the ledger, once
//	Watch      in every process, hourly: sets the gauges from the newest day due and the newest whole week, so that no
//	           worker holds an old day's page. A provider whose newest day has no bill to compare keeps the gap of the
//	           last day this process compared: a page is cleared by a day that balances, never by one that could not be
//	           read
//
// It moves no money and calls no provider. Safe for concurrent use.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"sync"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The gauges the monitor's compute-reconcile-gap and compute-margin-low read, by provider, as ratios. Not a number
// where nothing is known, which the monitor passes over.
const (
	// The day's gap between the charges at cost and the bill, over the charges.
	ComputeReconcileGapMetric = "urnetwork_compute_reconcile_gap_ratio"
	// The week's charges at cost less the dollars paid, over the charges.
	ComputeReconcileMarginMetric = "urnetwork_compute_margin_ratio"
)

// What the run is built over.
type ComputeReconcileRunArgs struct {
	// The host links the charges (MG-C1) and the providers' ledger (MG-C2).
	Env operator.Env
	// Nil where the deployment has no treasury: the providers charged for are reported all the same.
	Config *GammaTreasuryConfig
	// The bill exports the host has, by provider. One without is compared by its balance.
	Billing map[ComputeProviderCode]ComputeProviderBilling
	// Nil for the Env's.
	Metrics sidecar.Metrics
	// Nil for the defaults, real time and no log.
	Settings *GammaReconcileSettings
	Treasury *GammaTreasurySettings
	Clock    sidecar.Clock
	Log      sidecar.Logger
}

// See the file header.
type ComputeReconcileRun struct {
	args       ComputeReconcileRunArgs
	reconciler *GammaReconciler
	gap        sidecar.MetricsGauge
	margin     sidecar.MetricsGauge

	stateLock sync.Mutex
	// what each gauge says, by provider
	gaps    map[ComputeProviderCode]float64
	margins map[ComputeProviderCode]float64
}

func NewComputeReconcileRun(args *ComputeReconcileRunArgs) (*ComputeReconcileRun, error) {
	if args == nil || args.Env == nil {
		return nil, errors.New("compute_reconcile: an Env")
	}
	self := &ComputeReconcileRun{args: *args}
	if self.args.Metrics == nil {
		metrics, err := args.Env.Metrics()
		if err != nil {
			return nil, err
		}
		self.args.Metrics = metrics
	}
	if self.args.Settings == nil {
		self.args.Settings = DefaultGammaReconcileSettings()
	}
	if self.args.Treasury == nil {
		self.args.Treasury = DefaultGammaTreasurySettings()
	}
	if self.args.Clock == nil {
		self.args.Clock = sidecar.RealClock{}
	}
	if self.args.Log == nil {
		self.args.Log = sidecar.NewNoopLogger()
	}
	settings := self.args.Settings
	if settings.BalanceReadMaxGap <= 0 || settings.PublishInterval <= 0 || settings.TimeOfDay < 0 {
		return nil, errors.New("compute_reconcile: positive read and publish intervals")
	}
	billing := map[ComputeProviderCode]ComputeProviderBilling{}
	if args.Config != nil {
		for _, id := range args.Config.Providers() {
			if code, known := ComputeProviderCodeOf(id); known && !computeProviderCodeIsSearch(code) {
				billing[code] = nil
			}
		}
	}
	maps.Copy(billing, args.Billing)
	env := args.Env
	reconciler, err := NewGammaReconciler(ComputeReconcileReader{
		ChargeDays: func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeProviderCostDay, error) {
			return model.ComputeProviderCostDays(env, ctx, start, end)
		},
		RecordedPaymentDays: func(ctx context.Context, start time.Time, end time.Time) ([]model.ComputeProviderPaymentDay, error) {
			return model.ComputeRecordedPaymentDays(env, ctx, start, end)
		},
		BalanceDay: func(ctx context.Context, provider int16, day time.Time) (*model.ComputeProviderBalanceDay, error) {
			return model.ComputeProviderBalanceDayRead(env, ctx, provider, day, settings.BalanceReadMaxGap)
		},
	}, billing, settings)
	if err != nil {
		return nil, err
	}
	self.reconciler = reconciler
	self.gap = self.args.Metrics.Gauge(ComputeReconcileGapMetric, "the gap between a compute provider's bill and our charges at cost for the newest day compared, over the charges", "provider")
	self.margin = self.args.Metrics.Gauge(ComputeReconcileMarginMetric, "a compute provider's charges at cost less the dollars paid for the newest whole week, over the charges", "provider")
	return self, nil
}

// The job's step for the closed UTC day day (work.ComputeReconcileStep): its reviews opened, each once, and what has no
// bill to compare said.
func (self *ComputeReconcileRun) Run(ctx context.Context, day time.Time) error {
	report, err := self.reconciler.Reconcile(ctx, day, self.args.Clock.Now())
	if err != nil {
		return err
	}
	var failures error
	for _, entry := range report.Providers {
		name, dayText := computeReconcileProviderName(entry.Provider), report.Day.Format(time.DateOnly)
		if entry.BilledNanoUsd == nil {
			if entry.CostNanoUsd != 0 {
				self.args.Log.Warningf("[compute_reconcile]%s has no bill to compare with $%s charged at cost on %s\n", name,
					computeDirectUsdDollars(entry.CostNanoUsd), dayText)
			}
			continue
		}
		if !entry.NeedsReview {
			continue
		}
		note := fmt.Sprintf("%s: billed $%s (%s) against $%s charged at cost", dayText, computeDirectUsdDollars(*entry.BilledNanoUsd),
			entry.BillBasis, computeDirectUsdDollars(entry.CostNanoUsd))
		opened, err := model.ComputeProviderLedgerAppend(self.args.Env, ctx, &model.ComputeProviderLedgerEntry{
			EntryId: sidecar.NewId(), Provider: int16(entry.Provider), Kind: model.ComputeProviderLedgerReview,
			EntryTime: self.args.Clock.Now(), AmountNanoUsd: computeReconcileGapNanoUsd(*entry.BilledNanoUsd, entry.CostNanoUsd), Day: &report.Day, Note: &note,
		}, self.args.Treasury.RecordTextMaxByteCount)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("compute_reconcile could not open %s's review: %w", name, err))
			continue
		}
		if opened {
			self.args.Log.Errorf("[compute_reconcile]%s needs a review, %s\n", name, note)
		}
	}
	return failures
}

// Sets both gauges from the newest day due and the newest whole ISO week, and a provider no longer in them to not a
// number. A read that fails leaves the gauges as they stand, and a provider's day without a bill its gap.
func (self *ComputeReconcileRun) Publish(ctx context.Context) error {
	now := self.args.Clock.Now()
	day := model.ComputeReconcileDayDue(now, self.args.Settings.TimeOfDay)
	report, err := self.reconciler.Reconcile(ctx, day, now)
	if err != nil {
		return err
	}
	week := report
	if report.WeekStart == nil {
		if week, err = self.reconciler.Reconcile(ctx, day.AddDate(0, 0, -int(day.Weekday())), now); err != nil {
			return err
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	gaps, margins := map[ComputeProviderCode]float64{}, map[ComputeProviderCode]float64{}
	for _, entry := range report.Providers {
		if entry.BilledNanoUsd != nil {
			gaps[entry.Provider] = computeReconcileGapShare(*entry.BilledNanoUsd, entry.CostNanoUsd)
		} else if last, compared := self.gaps[entry.Provider]; compared {
			gaps[entry.Provider] = last
		} else {
			gaps[entry.Provider] = math.NaN()
		}
	}
	for _, entry := range week.WeekProviders {
		margins[entry.Provider] = math.NaN()
		if entry.MarginRateAvailable {
			margins[entry.Provider] = float64(entry.MarginNanoUsd) / float64(entry.CostNanoUsd)
		}
	}
	computeReconcileSet(self.gap, gaps, self.gaps)
	computeReconcileSet(self.margin, margins, self.margins)
	self.gaps, self.margins = gaps, margins
	return nil
}

// Publishes at once and every PublishInterval, until ctx ends. A failure is said when it begins.
func (self *ComputeReconcileRun) Watch(ctx context.Context) {
	failing := false
	for ctx.Err() == nil {
		err := self.Publish(ctx)
		if err != nil && !failing && ctx.Err() == nil {
			self.args.Log.Warningf("[compute_reconcile]the providers' gaps and margins do not read: %v\n", err)
		}
		failing = err != nil
		select {
		case <-ctx.Done():
		case <-self.args.Clock.After(self.args.Settings.PublishInterval):
		}
	}
}

// Sets gauge to levels, and to not a number for each of before that has none now.
func computeReconcileSet(gauge sidecar.MetricsGauge, levels map[ComputeProviderCode]float64, before map[ComputeProviderCode]float64) {
	for provider := range before {
		if _, stands := levels[provider]; !stands {
			levels[provider] = math.NaN()
		}
	}
	for provider, level := range levels {
		gauge.Set(level, computeReconcileProviderName(provider))
	}
}

// The bill less the charges, held at the largest amount rather than wrapping.
func computeReconcileGapNanoUsd(billed int64, cost int64) int64 {
	gap := billed - cost
	switch {
	case 0 <= billed && cost < 0 && gap < 0:
		return math.MaxInt64
	case billed < 0 && 0 <= cost && 0 <= gap:
		return math.MinInt64
	}
	return gap
}

// The gap as a share of the charges. A bill against no charge is a whole gap.
func computeReconcileGapShare(billed int64, cost int64) float64 {
	if billed == cost {
		return 0
	}
	if cost == 0 {
		return 1
	}
	return math.Abs(float64(billed)-float64(cost)) / math.Abs(float64(cost))
}

// The provider's id, or its code for one this build doesn't know.
func computeReconcileProviderName(provider ComputeProviderCode) string {
	if id, known := ComputeProviderIdOf(provider); known {
		return string(id)
	}
	return fmt.Sprintf("code %d", int16(provider))
}
