//go:build !ios_extension && !sidecar_http

// Cache measurements from the bench's own runs (§50.4 and §50.5).
// Miss labels and release notes stay in the report. The policy carries
// each weighted rate and its theoretical ceiling.
package harnessbench

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Release thresholds in percentage points.
type CacheSettings struct {
	// Include runs of at least ten calls, so the cold head is amortized.
	MinimumCallCount int
	// The goal is 95%. Alarm below 80%. Hold on a five-point loss.
	GoalPercent  int64
	FloorPercent int64
	DropPoints   int64
}

// §50.5's release thresholds.
func DefaultCacheSettings() *CacheSettings {
	return &CacheSettings{MinimumCallCount: 10, GoalPercent: 95, FloorPercent: 80, DropPoints: 5}
}

// One complete run, using the router's counts. The next call can reuse the
// prior input, or just the shared prefix measured across a planned break.
type CacheRun struct {
	TaskType string
	Strength string
	Calls    []*sidecar.InferUsage
}

// A report row is per task type and strength. Only the measurement is signed.
type CacheScore struct {
	Measurement  sidecar.InferBenchCache
	HitRate      float64
	Ceiling      float64
	BelowGoal    bool
	BelowFloor   bool
	Drop         bool
	CrossedFloor bool
	Misses       map[string]int
}

// The bench compares one pinned model with the last release. A new pin
// needs a new measurement even where the catalog name did not change.
type CacheReport struct {
	Provider        string
	Model           string
	ProviderModelId string
	Rows            []*CacheScore
}

// What the provider could have reported, rounded down to its step.
func cacheReadable(cache *sidecar.InferRemoteCache, prefix uint64) uint64 {
	if cache == nil || prefix < uint64(max(0, cache.MinPrefixTokens)) {
		return 0
	}
	step := uint64(max(1, cache.StepTokens))
	return prefix - prefix%step
}

// Exact fractions for release decisions, avoiding a float comparison at
// exactly five percentage points.
func cachePercent(row sidecar.InferBenchCache) *big.Rat {
	rate := new(big.Rat).SetFrac(new(big.Int).SetUint64(row.CachedTokens), new(big.Int).SetUint64(row.InputTokens))
	return rate.Mul(rate, big.NewRat(100, 1))
}

// Aggregates tokens over eligible runs. A planned break limits the ceiling.
// An unplanned change, eviction or provider miss leaves that ceiling intact.
func MeasureCache(settings *CacheSettings, provider, model, providerModelId string, cache *sidecar.InferRemoteCache, runs []CacheRun, previous []sidecar.InferBenchCache) (*CacheReport, error) {
	if settings == nil {
		settings = DefaultCacheSettings()
	}
	if provider == "" || model == "" || providerModelId == "" || cache == nil || settings.MinimumCallCount <= 0 || settings.FloorPercent < 0 || settings.GoalPercent < settings.FloorPercent || settings.GoalPercent > 100 || settings.DropPoints <= 0 {
		return nil, errors.New("invalid cache bench settings or model")
	}
	type key struct{ task, strength string }
	old := map[key]sidecar.InferBenchCache{}
	for _, row := range previous {
		k := key{task: row.TaskType, strength: row.Strength}
		if !row.Valid() || old[k].InputTokens > 0 {
			return nil, errors.New("invalid previous cache rate")
		}
		old[k] = row
	}
	report := &CacheReport{Provider: provider, Model: model, ProviderModelId: providerModelId}
	byKey := map[key]*CacheScore{}
	ceilings := map[key]uint64{}
	for _, run := range runs {
		if len(run.Calls) < settings.MinimumCallCount {
			continue
		}
		k := key{task: run.TaskType, strength: run.Strength}
		score := byKey[k]
		if score == nil {
			score = &CacheScore{Measurement: sidecar.InferBenchCache{TaskType: k.task, Strength: k.strength}, Misses: map[string]int{}}
			byKey[k] = score
			report.Rows = append(report.Rows, score)
		}
		var prefix uint64
		for _, usage := range run.Calls {
			rate := &score.Measurement
			if usage == nil || usage.InputTokens == 0 || usage.CachedTokens > usage.InputTokens || usage.CacheWriteTokens > usage.InputTokens-usage.CachedTokens ||
				usage.CacheWriteLongTokens > usage.CacheWriteTokens || math.MaxUint64-rate.InputTokens < usage.InputTokens {
				return nil, errors.New("invalid cache bench call")
			}
			if miss := usage.CacheMiss; miss != nil {
				label := string(miss.Kind)
				switch miss.Kind {
				case sidecar.InferCacheMissPlannedBreak:
					if miss.Break == "" {
						return nil, errors.New("unnamed planned cache break")
					}
					label = string(miss.Break)
					prefix = min(prefix, miss.SharedTokens)
				case sidecar.InferCacheMissUnplannedChange:
					// where the byte moved, so a held release's alarm says what to fix
					if miss.Part != "" {
						label += " in " + string(miss.Part)
					}
				case sidecar.InferCacheMissProvider:
				default:
					return nil, errors.New("unknown cache miss")
				}
				score.Misses[label]++
			}
			possible := cacheReadable(cache, min(prefix, usage.InputTokens))
			// A warm initial head, or a provider caching part of the output,
			// is positive evidence of what it could serve.
			ceilings[k] += max(possible, usage.CachedTokens)
			prefix = usage.InputTokens
			rate.InputTokens += usage.InputTokens
			rate.CachedTokens += usage.CachedTokens
		}
	}
	floor := big.NewRat(settings.FloorPercent, 1)
	for k, score := range byKey {
		score.Measurement.CeilingTokens = ceilings[k]
		rate := score.Measurement
		if !rate.Valid() {
			return nil, errors.New("invalid cache task type or strength")
		}
		score.HitRate = sidecar.InferCacheHitRate(rate.CachedTokens, rate.InputTokens)
		score.Ceiling = sidecar.InferCacheHitRate(ceilings[k], rate.InputTokens)
		current := cachePercent(rate)
		score.BelowFloor = current.Cmp(floor) < 0
		score.BelowGoal = current.Cmp(big.NewRat(settings.GoalPercent, 1)) < 0
		if last, ok := old[k]; ok {
			prior := cachePercent(last)
			score.CrossedFloor = score.BelowFloor && prior.Cmp(floor) > 0
			score.Drop = new(big.Rat).Sub(prior, current).Cmp(big.NewRat(settings.DropPoints, 1)) >= 0
		}
	}
	slices.SortFunc(report.Rows, func(a, b *CacheScore) int {
		if a.Measurement.TaskType != b.Measurement.TaskType {
			return strings.Compare(a.Measurement.TaskType, b.Measurement.TaskType)
		}
		return strings.Compare(a.Measurement.Strength, b.Measurement.Strength)
	})
	return report, nil
}

// Supplies the reviewed policy change. The caller must retain the report,
// including the labels explaining a floor alarm, with the release evidence.
func (self *CacheReport) PolicyChange(releaseNote string) (*sidecar.ComputePolicyModelChange, error) {
	if len(self.Rows) == 0 {
		return nil, errors.New("no measured cache runs")
	}
	change := &sidecar.ComputePolicyModelChange{Provider: self.Provider, Model: self.Model, ProviderModelId: self.ProviderModelId}
	for _, row := range self.Rows {
		if (row.Drop || row.CrossedFloor) && strings.TrimSpace(releaseNote) == "" {
			return nil, fmt.Errorf("release held for %s/%s %s %s cache drop, misses %v", self.Provider, self.Model, row.Measurement.TaskType, row.Measurement.Strength, row.Misses)
		}
		change.BenchCache = append(change.BenchCache, row.Measurement)
	}
	return change, nil
}

// Invokes the model on the original request, then on its continuation after
// a person's reply. The template must preserve the cacheable prior prefix.
// The bench supplies the model's own renderer and its pinned instance.
func ProbeReplyCache(ctx context.Context, cache *sidecar.InferRemoteCache, send func(context.Context, bool) (*sidecar.InferUsage, error)) error {
	first, err := send(ctx, false)
	if err != nil {
		return err
	}
	if first == nil || cacheReadable(cache, first.InputTokens) == 0 {
		return errors.New("reply probe needs a cacheable prefix")
	}
	second, err := send(ctx, true)
	if err != nil {
		return err
	}
	if second == nil || second.InputTokens < first.InputTokens || second.CachedTokens > second.InputTokens || second.CachedTokens < cacheReadable(cache, first.InputTokens) {
		return errors.New("the model template lost the prior prefix across a person's reply")
	}
	return nil
}

// The input classes for one model in a draft release projection.
// Measured distinguishes an observed cold run from a missing split.
type CacheInput struct {
	Fresh    int64
	Read     int64
	Write    int64
	Measured bool
}

// Apply the reviewed bench rate to the modeled input before publication.
// Count writes as misses. Preserve every recorded split, including an
// observed zero. Use the same projection for costs and credited useful
// work, rounding down so a subset never gains more reads than the total.
// Frozen picker rows and the device's own model history are never inputs.
func ProjectCacheInput(change *sidecar.ComputePolicyModelChange, taskType, strength string, input CacheInput) (CacheInput, error) {
	if input.Fresh < 0 || input.Read < 0 || input.Write < 0 {
		return CacheInput{}, errors.New("negative cache input")
	}
	if change == nil || input.Measured || input.Read != 0 || input.Write != 0 || input.Fresh == 0 {
		return input, nil
	}
	var row *sidecar.InferBenchCache
	for i := range change.BenchCache {
		candidate := &change.BenchCache[i]
		if candidate.TaskType == taskType && candidate.Strength == strength {
			if row != nil || !candidate.Valid() {
				return CacheInput{}, errors.New("invalid or ambiguous cache projection")
			}
			row = candidate
		}
	}
	if row == nil {
		return input, nil
	}
	hi, lo := bits.Mul64(uint64(input.Fresh), row.CachedTokens)
	cached, _ := bits.Div64(hi, lo, row.InputTokens)
	input.Read = int64(cached)
	input.Fresh -= input.Read
	return input, nil
}
