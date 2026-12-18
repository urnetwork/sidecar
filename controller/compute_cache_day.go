// The daily fleet alarm reads only per-model sums from the closed day and
// the preceding week. Writes are part of input and never count as reads.
package controller

import (
	"context"
	"errors"
	"math"
	"math/big"
	"slices"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// §50.5's day thresholds and comparison window.
type ComputeCacheAlertSettings struct {
	// The seven prior closed days. All seven must have usage for a median.
	MedianDayCount int
	// Page below 80% or on a drop of at least ten percentage points.
	FloorPercent int64
	DropPoints   int64
}

// The fleet defaults for a model's daily cache share.
func DefaultComputeCacheAlertSettings() *ComputeCacheAlertSettings {
	return &ComputeCacheAlertSettings{MedianDayCount: 7, FloorPercent: 80, DropPoints: 10}
}

// A closed day's measurement. An empty day clears a previous page.
type ComputeCacheAlert struct {
	Model      string
	HitRate    float64
	BelowFloor bool
	MedianDrop bool
}

// Compares exact ratios at the thresholds, including a ten-point drop.
// A missing day is not a zero. No partial week establishes the baseline.
func ComputeCacheAlerts(settings *ComputeCacheAlertSettings, day time.Time, rows []model.ComputeCacheDay) ([]ComputeCacheAlert, error) {
	if settings.MedianDayCount <= 0 || settings.MedianDayCount%2 == 0 || settings.FloorPercent < 0 || settings.FloorPercent > 100 || settings.DropPoints <= 0 {
		return nil, errors.New("invalid cache alert settings")
	}
	type counts struct{ input, cached int64 }
	day = model.ComputeUtcDay(day)
	first := day.AddDate(0, 0, -settings.MedianDayCount)
	totals := map[string]map[time.Time]counts{}
	names := []string{}
	infer := sidecar.DefaultInferSettings()
	for _, row := range rows {
		at := model.ComputeUtcDay(row.Day)
		if at.Before(first) || day.Before(at) || row.InputTokens == 0 {
			continue
		}
		name, err := sidecar.InferParseModelName(row.CatalogId, infer)
		if err != nil {
			return nil, err
		}
		key := name.Provider + "-" + name.Model
		if totals[key] == nil {
			totals[key] = map[time.Time]counts{}
			names = append(names, key)
		}
		sum := totals[key][at]
		if row.InputTokens < 0 || row.CachedTokens < 0 || row.CachedTokens > row.InputTokens || math.MaxInt64-sum.input < row.InputTokens {
			return nil, errors.New("invalid model cache totals")
		}
		sum.input += row.InputTokens
		sum.cached += row.CachedTokens
		totals[key][at] = sum
	}
	slices.Sort(names)
	reports := make([]ComputeCacheAlert, 0, len(names))
	for _, name := range names {
		days := totals[name]
		today := days[day]
		alert := ComputeCacheAlert{Model: name}
		if today.input > 0 {
			alert.HitRate = sidecar.InferCacheHitRate(uint64(today.cached), uint64(today.input))
			current := big.NewRat(today.cached, today.input)
			alert.BelowFloor = current.Cmp(big.NewRat(settings.FloorPercent, 100)) < 0
			if len(days) == settings.MedianDayCount+1 {
				prior := make([]*big.Rat, 0, settings.MedianDayCount)
				for at, count := range days {
					if !at.Equal(day) {
						prior = append(prior, big.NewRat(count.cached, count.input))
					}
				}
				slices.SortFunc(prior, func(a, b *big.Rat) int { return a.Cmp(b) })
				drop := new(big.Rat).Sub(prior[len(prior)/2], current)
				alert.MedianDrop = drop.Cmp(big.NewRat(settings.DropPoints, 100)) >= 0
			}
		}
		reports = append(reports, alert)
	}
	return reports, nil
}

// The daily rollup job invokes this after completing a day. Repeating a day
// sets the same values. A model is the only label sent to the monitor.
func ComputeCacheAlertDay(env operator.Env, ctx context.Context, settings *ComputeCacheAlertSettings, day time.Time) error {
	day = model.ComputeUtcDay(day)
	clock, err := env.Clock()
	if err != nil {
		return err
	}
	if !day.Before(model.ComputeUtcDay(clock.Now())) {
		return errors.New("cache alerts require a closed UTC day")
	}
	rows, err := model.ComputeCacheDays(env, ctx, day.AddDate(0, 0, -settings.MedianDayCount), day.AddDate(0, 0, 1))
	if err != nil {
		return err
	}
	reports, err := ComputeCacheAlerts(settings, day, rows)
	if err != nil {
		return err
	}
	metrics, err := env.Metrics()
	if err != nil {
		return err
	}
	gauge := metrics.Gauge("urnetwork_compute_cache_day_page", "model below the daily cache floor or down from the seven-day median", "model")
	for _, report := range reports {
		value := 0.0
		if report.BelowFloor || report.MedianDrop {
			value = 1
		}
		gauge.Set(value, report.Model)
	}
	return nil
}
