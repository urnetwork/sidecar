// compute_reconcile's provider part in a process (DESIGN-COMPUTE §10.7, §14.5, §14.7; GAMMA-M12-06): the report of
// gamma_reconcile.go over Postgres, its reviews and the two gauges the monitor pages on.
//
//	providers  the accounts compute_gamma.yml lists, and every provider that was charged for or paid: what is sold is
//	           said there and in the signed list alone, so a provider that opens later needs no change here. Parallel's
//	           day is web search's own
//	bill       no adapter exports one yet. A provider whose balance is read every hour (Chutes, on the compute hosts) is
//	           compared by the fall of its balance. One that documents neither (Cathedral) has no bill to compare: its
//	           day is logged as that, and its week's margin still stands
//	Run        once a day, by the job's chain: each day over the gap opens the provider's review in the ledger, once
//	Watch      in every process, hourly: sets the gauges from the newest day due and the newest whole week, so that each
//	           process says the same, a restart loses nothing and no worker holds an old day's page
//
// It moves no money and calls no provider. Safe for concurrent use.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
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
	ComputeMarginMetric = "urnetwork_compute_margin_ratio"
)

// What the run is built over.
type ComputeReconcileRunArgs struct {
	// The host links the charges (MG-C1) and the providers' ledger (MG-C2).
	Env operator.Env
	// Nil where the deployment has no treasury: the providers charged for are reported all the same.
	Config  *GammaTreasuryConfig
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
	// the providers each gauge has a level for
	gapProviders    []ComputeProviderCode
	marginProviders []ComputeProviderCode
}

func NewComputeReconcileRun(args *ComputeReconcileRunArgs) (*ComputeReconcileRun, error) {
	if args == nil || args.Env == nil || args.Metrics == nil {
		return nil, errors.New("compute_reconcile: an Env and metrics")
	}
	self := &ComputeReconcileRun{args: *args}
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
			if code, known := ComputeProviderCodeOf(id); known && code != ComputeProviderCodeParallel {
				billing[code] = nil
			}
		}
	}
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
	self.gap = args.Metrics.Gauge(ComputeReconcileGapMetric, "the gap between a compute provider's bill and our charges at cost for the newest day compared, over the charges", "provider")
	self.margin = args.Metrics.Gauge(ComputeMarginMetric, "a compute provider's charges at cost less the dollars paid for the newest whole week, over the charges", "provider")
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
			EntryTime: self.args.Clock.Now(), AmountNanoUsd: *entry.BilledNanoUsd - entry.CostNanoUsd, Day: &report.Day, Note: &note,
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
// number. A read that fails leaves the gauges as they stand.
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
	gaps, margins := map[ComputeProviderCode]float64{}, map[ComputeProviderCode]float64{}
	for _, entry := range report.Providers {
		switch {
		case entry.BilledNanoUsd == nil:
			gaps[entry.Provider] = math.NaN()
		case entry.CostNanoUsd == 0 && *entry.BilledNanoUsd == 0:
			gaps[entry.Provider] = 0
		case entry.CostNanoUsd == 0:
			// billed for nothing we charged: the whole bill is the gap
			gaps[entry.Provider] = 1
		default:
			gaps[entry.Provider] = math.Abs(float64(entry.CostNanoUsd)-float64(*entry.BilledNanoUsd)) / math.Abs(float64(entry.CostNanoUsd))
		}
	}
	for _, entry := range week.WeekProviders {
		margins[entry.Provider] = math.NaN()
		if entry.MarginRateAvailable {
			margins[entry.Provider] = float64(entry.MarginNanoUsd) / float64(entry.CostNanoUsd)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.gapProviders = computeReconcileSet(self.gap, gaps, self.gapProviders)
	self.marginProviders = computeReconcileSet(self.margin, margins, self.marginProviders)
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

// Sets gauge to levels, and to not a number for each of before that has none now. Answers the providers set.
func computeReconcileSet(gauge sidecar.MetricsGauge, levels map[ComputeProviderCode]float64, before []ComputeProviderCode) []ComputeProviderCode {
	for _, provider := range before {
		if _, stands := levels[provider]; !stands {
			levels[provider] = math.NaN()
		}
	}
	providers := []ComputeProviderCode{}
	for provider, level := range levels {
		gauge.Set(level, computeReconcileProviderName(provider))
		providers = append(providers, provider)
	}
	slices.Sort(providers)
	return providers
}

// The provider's id, or its code for one this build doesn't know.
func computeReconcileProviderName(provider ComputeProviderCode) string {
	if id, known := ComputeProviderIdOf(provider); known {
		return string(id)
	}
	return fmt.Sprintf("code %d", int16(provider))
}
