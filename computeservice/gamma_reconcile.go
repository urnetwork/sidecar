package computeservice

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/model"
)

// An adapter's optional bill export for one UTC day, in nano-USD (QD-1257). ErrComputeNotOffered selects balance
// deltas. An export that failed leaves the bill unavailable.
type ComputeProviderBilling interface {
	BilledUsage(ctx context.Context, day time.Time) (int64, error)
}

// The report's read-only inputs. The first two readers return one total per provider and UTC day in [start, end),
// or an error if the window is incomplete. An absent row in a complete window means no activity. ChargeDays uses
// model.ComputeProviderCostDays, which reads compute_charge.cost_nano_usd. RecordedPaymentDays uses
// model.ComputeRecordedPaymentDays, which groups recorded compute_payout dollars by paid_time. BalanceDay returns
// nil for insufficient coverage. A nil BalanceDay leaves the balance estimate unavailable.
type ComputeReconcileReader struct {
	ChargeDays          func(ctx context.Context, start time.Time, end time.Time) ([]*model.ComputeProviderCostDay, error)
	RecordedPaymentDays func(ctx context.Context, start time.Time, end time.Time) ([]model.ComputeProviderPaymentDay, error)
	BalanceDay          func(ctx context.Context, provider int16, day time.Time) (*model.ComputeProviderBalanceDay, error)
}

// The gap and weekly margin thresholds of §10.7, and how a process runs the report (gamma_reconcile_run.go).
type GammaReconcileSettings struct {
	BillGapBasisPoints      int64
	WeeklyMarginBasisPoints int64
	// How far from a day's midnight the balance reads on either side of it may be. The reads are hourly.
	BalanceReadMaxGap time.Duration
	// How long after a UTC day's end it is compared, as work.ComputeJobSettings' ReconcileTimeOfDay.
	TimeOfDay time.Duration
	// How often a process sets the gauges again.
	PublishInterval time.Duration
}

// The default daily gap is 1%, and the default weekly margin threshold is 5%. A midnight takes balance reads within 3
// hours of it, a day is compared from 04:00 UTC after it, and the gauges are set hourly.
func DefaultGammaReconcileSettings() *GammaReconcileSettings {
	return &GammaReconcileSettings{BillGapBasisPoints: 100, WeeklyMarginBasisPoints: 500,
		BalanceReadMaxGap: 3 * time.Hour, TimeOfDay: 4 * time.Hour, PublishInterval: time.Hour}
}

// How the bill was obtained. The unavailable basis has no comparable bill.
type ComputeReconcileBillBasis string

const (
	ComputeReconcileBillUnavailable   ComputeReconcileBillBasis = "unavailable"
	ComputeReconcileBillExport        ComputeReconcileBillBasis = "billing_export"
	ComputeReconcileBillBalanceDeltas ComputeReconcileBillBasis = "balance_deltas"
)

// One provider's three dollar totals for the day. NeedsReview applies to a comparable bill whose absolute gap
// exceeds BillGapBasisPoints of the absolute charge total. A nonzero bill against zero charges needs review.
type ComputeProviderReconcileDay struct {
	// Aggregate direct overruns for the day. Neither a network identifier nor an expense.
	OverrunCount   int64
	OverrunNanoUsd int64
	Provider       ComputeProviderCode
	CostNanoUsd    int64
	PaidNanoUsd    int64
	BilledNanoUsd  *int64
	BillBasis      ComputeReconcileBillBasis
	NeedsReview    bool
}

// One provider's realized margin for a completed ISO week. MarginNanoUsd is cost less dollars paid. The rate is
// margin / cost, defined for positive cost. BelowMargin applies when MarginRateAvailable is true.
type ComputeProviderReconcileWeek struct {
	Provider            ComputeProviderCode
	CostNanoUsd         int64
	PaidNanoUsd         int64
	MarginNanoUsd       int64
	MarginRateAvailable bool
	BelowMargin         bool
}

// The completed day's report, with rows ordered by provider code. Sunday's report includes the completed ISO week.
// Parallel is handled by the web search reconciliation step.
type ComputeGammaReconcileReport struct {
	Day           time.Time
	Providers     []ComputeProviderReconcileDay
	WeekStart     *time.Time
	WeekProviders []ComputeProviderReconcileWeek
}

// Compares provider charges and bills, and reports recorded dollar payments and weekly margins (GAMMA-M12-06,
// QD-1637, QD-1638 and QD-1678). The report carries review and page decisions for a caller to act on.
type GammaReconciler struct {
	reader   ComputeReconcileReader
	billing  map[ComputeProviderCode]ComputeProviderBilling
	settings GammaReconcileSettings
}

// The read inputs cannot supply a complete, comparable report window.
var ErrComputeReconcileData = errors.New("compute reconcile: incomplete or invalid ledger data")

// The caller supplies a complete set of active providers as keys in billing. A nil value selects a balance estimate.
// Providers with charges or payments also appear, including providers absent from the active set.
func NewGammaReconciler(reader ComputeReconcileReader, billing map[ComputeProviderCode]ComputeProviderBilling, settings *GammaReconcileSettings) (*GammaReconciler, error) {
	if reader.ChargeDays == nil || reader.RecordedPaymentDays == nil {
		return nil, fmt.Errorf("%w: charge and payment readers are required", ErrComputeReconcileData)
	}
	if settings == nil {
		settings = DefaultGammaReconcileSettings()
	}
	if settings.BillGapBasisPoints < 0 || settings.WeeklyMarginBasisPoints < 0 {
		return nil, errors.New("compute reconcile: thresholds must be nonnegative")
	}
	providers := make(map[ComputeProviderCode]ComputeProviderBilling, len(billing))
	for provider, bill := range billing {
		if provider <= ComputeProviderCodeNone || provider == ComputeProviderCodeParallel {
			return nil, fmt.Errorf("%w: provider %d is outside the treasury reports", ErrComputeReconcileData, provider)
		}
		providers[provider] = bill
	}
	return &GammaReconciler{reader: reader, billing: providers, settings: *settings}, nil
}

type computeReconcileProviderDay struct {
	provider ComputeProviderCode
	day      time.Time
}

type computeReconcileTotals struct {
	overrunCount   int64
	overrunNanoUsd int64
	daily          bool
	cost           int64
	paid           int64
	weeklyCost     big.Int
	weeklyPaid     big.Int
}

// Compares the caller's UTC day once it has closed as of asOf. An incomplete charge or payment window suppresses
// all decisions. Missing billing evidence leaves only that provider's daily comparison unavailable.
func (self *GammaReconciler) Reconcile(ctx context.Context, day time.Time, asOf time.Time) (*ComputeGammaReconcileReport, error) {
	if self == nil || self.reader.ChargeDays == nil {
		return nil, fmt.Errorf("%w: no reconciliation readers", ErrComputeReconcileData)
	}
	if !model.ComputeReconcileDayClosed(day, asOf) {
		return nil, fmt.Errorf("%w: expected a UTC day that has ended", ErrComputeReconcileData)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	day = model.ComputeUtcDay(day)
	start, end := day, day.AddDate(0, 0, 1)
	report := &ComputeGammaReconcileReport{Day: day}
	if day.Weekday() == time.Sunday {
		start = end.AddDate(0, 0, -7)
		report.WeekStart = &start
	}
	costDays, err := self.reader.ChargeDays(ctx, start, end)
	if err != nil {
		return nil, computeReconcileReadError(ctx, "charge days")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	paymentDays, err := self.reader.RecordedPaymentDays(ctx, start, end)
	if err != nil {
		return nil, computeReconcileReadError(ctx, "recorded payment days")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	totals := make(map[ComputeProviderCode]*computeReconcileTotals, len(self.billing))
	for provider := range self.billing {
		totals[provider] = &computeReconcileTotals{daily: true}
	}
	add := func(provider int16, entryDay time.Time, amount int64, seen map[computeReconcileProviderDay]bool, payment bool) error {
		utcDay := model.ComputeUtcDay(entryDay)
		code := ComputeProviderCode(provider)
		key := computeReconcileProviderDay{provider: code, day: utcDay}
		if code <= ComputeProviderCodeNone || !entryDay.Equal(utcDay) || utcDay.Before(start) || !utcDay.Before(end) || seen[key] {
			return fmt.Errorf("%w: unexpected or duplicate provider day", ErrComputeReconcileData)
		}
		seen[key] = true
		if code == ComputeProviderCodeParallel {
			return nil
		}
		total := totals[code]
		if total == nil {
			total = &computeReconcileTotals{}
			totals[code] = total
		}
		if utcDay.Equal(day) {
			total.daily = true
			if payment {
				total.paid = amount
			} else {
				total.cost = amount
			}
		}
		if report.WeekStart != nil {
			if payment {
				total.weeklyPaid.Add(&total.weeklyPaid, big.NewInt(amount))
			} else {
				total.weeklyCost.Add(&total.weeklyCost, big.NewInt(amount))
			}
		}
		return nil
	}
	seen := make(map[computeReconcileProviderDay]bool, len(costDays))
	for _, row := range costDays {
		if row == nil {
			return nil, fmt.Errorf("%w: missing charge day", ErrComputeReconcileData)
		}
		if err := add(row.Provider, row.Day, row.CostNanoUsd, seen, false); err != nil {
			return nil, err
		}
		if total := totals[ComputeProviderCode(row.Provider)]; total != nil && row.Day.Equal(day) {
			total.overrunCount = row.OverrunCount
			total.overrunNanoUsd = row.OverrunNanoUsd
		}
	}
	clear(seen)
	for _, row := range paymentDays {
		if row.PaidNanoUsd < 0 {
			return nil, fmt.Errorf("%w: negative recorded payments", ErrComputeReconcileData)
		}
		if err := add(row.Provider, row.Day, row.PaidNanoUsd, seen, true); err != nil {
			return nil, err
		}
	}

	providers := make([]ComputeProviderCode, 0, len(totals))
	for provider := range totals {
		providers = append(providers, provider)
	}
	slices.Sort(providers)
	for _, provider := range providers {
		total := totals[provider]
		if report.WeekStart != nil {
			margin := new(big.Int).Sub(&total.weeklyCost, &total.weeklyPaid)
			if !total.weeklyCost.IsInt64() || !total.weeklyPaid.IsInt64() || !margin.IsInt64() {
				return nil, fmt.Errorf("%w: weekly amount out of range", ErrComputeReconcileData)
			}
			week := ComputeProviderReconcileWeek{
				Provider: provider, CostNanoUsd: total.weeklyCost.Int64(), PaidNanoUsd: total.weeklyPaid.Int64(),
				MarginNanoUsd: margin.Int64(), MarginRateAvailable: total.weeklyCost.Sign() > 0,
			}
			if week.MarginRateAvailable {
				week.BelowMargin = computeReconcileRatioCompare(margin, &total.weeklyCost, self.settings.WeeklyMarginBasisPoints) < 0
			}
			report.WeekProviders = append(report.WeekProviders, week)
		}
		if total.daily {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			billed, basis := self.bill(ctx, provider, day)
			entry := ComputeProviderReconcileDay{
				OverrunCount: total.overrunCount, OverrunNanoUsd: total.overrunNanoUsd,
				Provider: provider, CostNanoUsd: total.cost, PaidNanoUsd: total.paid, BilledNanoUsd: billed, BillBasis: basis,
			}
			if billed != nil {
				cost := big.NewInt(total.cost)
				gap := new(big.Int).Sub(cost, big.NewInt(*billed))
				entry.NeedsReview = computeReconcileRatioCompare(gap.Abs(gap), cost.Abs(cost), self.settings.BillGapBasisPoints) > 0
			}
			report.Providers = append(report.Providers, entry)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return report, nil
}

func (self *GammaReconciler) bill(ctx context.Context, provider ComputeProviderCode, day time.Time) (*int64, ComputeReconcileBillBasis) {
	if billing := self.billing[provider]; billing != nil {
		amount, err := billing.BilledUsage(ctx, day)
		if err == nil {
			return &amount, ComputeReconcileBillExport
		}
		if !errors.Is(err, ErrComputeNotOffered) || ctx.Err() != nil {
			return nil, ComputeReconcileBillUnavailable
		}
	}
	if self.reader.BalanceDay == nil {
		return nil, ComputeReconcileBillUnavailable
	}
	balances, err := self.reader.BalanceDay(ctx, int16(provider), day)
	if err != nil || balances == nil || balances.CreditedNanoUsd < 0 {
		return nil, ComputeReconcileBillUnavailable
	}
	amount := new(big.Int).Add(big.NewInt(balances.OpeningNanoUsd), big.NewInt(balances.CreditedNanoUsd))
	amount.Sub(amount, big.NewInt(balances.ClosingNanoUsd))
	if amount.Sign() < 0 || !amount.IsInt64() {
		return nil, ComputeReconcileBillUnavailable
	}
	billed := amount.Int64()
	return &billed, ComputeReconcileBillBalanceDeltas
}

// The comparison is exact even when the total or the unscaled gap is close to the integer limit.
func computeReconcileRatioCompare(numerator *big.Int, denominator *big.Int, threshold int64) int {
	scaled := new(big.Int).Mul(numerator, big.NewInt(10_000))
	limit := new(big.Int).Mul(denominator, big.NewInt(threshold))
	return scaled.Cmp(limit)
}

func computeReconcileReadError(ctx context.Context, source string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fmt.Errorf("%w: could not read %s", ErrComputeReconcileData, source)
}
