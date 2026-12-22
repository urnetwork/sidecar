// compute_reconcile's provider report as a worker runs it (DESIGN-COMPUTE §10.7, §14.5; GAMMA-M12-06): the closed day's
// GammaReconciler over the ledger's own rows, and what its decisions do.
//
//	read     each provider's charges at cost (compute_charge), the dollars recorded paid (compute_payout), and its bill:
//	         the provider's export where the host has one, else the fall of its balance between the day's midnights
//	         (model.ComputeProviderBalanceDayOf)
//	review   a gap over the settings' 1% opens one review of the provider's day in compute_provider_ledger, which
//	         `sidecarctl compute payout status` lists until an operator closes it; a repeated run opens no second one
//	page     the gauges the monitor's compute-reconcile-gap and compute-margin-low read: the day's gap as a share of the
//	         charges, and on Sunday the finished week's realized margin
//
// A provider with no comparable bill keeps the gap its last comparable day set, so a page is cleared by a day that
// balances and never by a day that could not be read. The run changes no charge, payment or balance.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The gauges the monitor's providers' family reads (server/monitor/SIGNALS.md §33.2).
const (
	// The absolute gap between a provider's bill and its charges at cost, as a share of the charges.
	ComputeReconcileGapMetric = "urnetwork_compute_reconcile_gap_ratio"
	// The finished ISO week's realized margin: charges less dollars paid, as a share of the charges.
	ComputeReconcileMarginMetric = "urnetwork_compute_margin_ratio"
)

// The provider report of one closed UTC day. The host builds it over its Env and installs Run as
// work.ComputeJobDeps.ReconcileRun.
type ComputeProviderReconcileJob struct {
	// Links the charges (MG-C1) and the providers' ledger and payments (MG-C2), and gives the metrics.
	Env operator.Env
	// compute_gamma.yml, whose providers are reported even on a day without a charge. Nil lists none.
	Config *GammaTreasuryConfig
	// The bill exports the host has, by provider. A provider without one is compared by its balance.
	Billing map[ComputeProviderCode]ComputeProviderBilling
	// Nil uses the respective defaults and the wall clock.
	Settings *GammaReconcileSettings
	Treasury *GammaTreasurySettings
	Clock    sidecar.Clock
	// Nil discards.
	Log sidecar.Logger
}

// Reports day, once it has ended. A review or gauge of one provider does not wait on another's.
func (self ComputeProviderReconcileJob) Run(ctx context.Context, day time.Time) error {
	if self.Env == nil {
		return errors.New("compute_reconcile needs the ledger's environment")
	}
	settings := self.Settings
	if settings == nil {
		settings = DefaultGammaReconcileSettings()
	}
	treasury := self.Treasury
	if treasury == nil {
		treasury = DefaultGammaTreasurySettings()
	}
	clock := self.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	log := self.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	metrics, err := self.Env.Metrics()
	if err != nil {
		return err
	}
	billing := map[ComputeProviderCode]ComputeProviderBilling{}
	if self.Config != nil {
		for _, id := range self.Config.Providers() {
			if code, known := ComputeProviderCodeOf(id); known {
				billing[code] = nil
			}
		}
	}
	maps.Copy(billing, self.Billing)
	reconciler, err := NewGammaReconciler(self.reader(settings), billing, settings)
	if err != nil {
		return err
	}
	now := clock.Now()
	report, err := reconciler.Reconcile(ctx, day, now)
	if err != nil {
		return err
	}
	gaps := metrics.Gauge(ComputeReconcileGapMetric, "the gap between a provider's bill and its charges at cost, as a share of the charges", "provider")
	margins := metrics.Gauge(ComputeReconcileMarginMetric, "a provider's realized margin over the finished week, as a share of its charges", "provider")
	var failures error
	for _, row := range report.Providers {
		id, known := ComputeProviderIdOf(row.Provider)
		if !known || row.BilledNanoUsd == nil {
			continue
		}
		gaps.Set(computeReconcileGapShare(*row.BilledNanoUsd, row.CostNanoUsd), string(id))
		if !row.NeedsReview {
			continue
		}
		note := fmt.Sprintf("reconcile %s: %s says $%s against $%s charged at cost", report.Day.Format(time.DateOnly), row.BillBasis,
			computeDirectUsdDollars(*row.BilledNanoUsd), computeDirectUsdDollars(row.CostNanoUsd))
		opened, err := model.ComputeProviderLedgerAppend(self.Env, ctx, &model.ComputeProviderLedgerEntry{
			EntryId: sidecar.NewId(), Provider: int16(row.Provider), Kind: model.ComputeProviderLedgerReview, EntryTime: now,
			AmountNanoUsd: computeReconcileGapNanoUsd(*row.BilledNanoUsd, row.CostNanoUsd), Day: &report.Day, Note: &note,
		}, treasury.RecordTextMaxByteCount)
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("compute_reconcile could not open %s's review: %w", id, err))
			continue
		}
		if opened {
			log.Errorf("[compute-reconcile]%s: %s\n", id, note)
		}
	}
	for _, week := range report.WeekProviders {
		id, known := ComputeProviderIdOf(week.Provider)
		if !known || !week.MarginRateAvailable {
			continue
		}
		margins.Set(float64(week.MarginNanoUsd)/float64(week.CostNanoUsd), string(id))
	}
	return errors.Join(failures, ctx.Err())
}

// The report's rows over the Env.
func (self ComputeProviderReconcileJob) reader(settings *GammaReconcileSettings) ComputeReconcileReader {
	return ComputeReconcileReader{
		ChargeDays: func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeProviderCostDay, error) {
			return model.ComputeProviderCostDays(self.Env, ctx, start, end)
		},
		RecordedPaymentDays: func(ctx context.Context, start time.Time, end time.Time) ([]model.ComputeProviderPaymentDay, error) {
			return model.ComputeRecordedPaymentDays(self.Env, ctx, start, end)
		},
		BalanceDay: func(ctx context.Context, provider int16, day time.Time) (*model.ComputeProviderBalanceDay, error) {
			return model.ComputeProviderBalanceDayOf(self.Env, ctx, provider, day, settings.BalanceReadMaxAge)
		},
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
