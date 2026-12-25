//go:build !ios_extension && !sidecar_http

package tuning

import (
	"context"
	"math"
	"time"
)

// What is still to come, or the whole of it before the start.
type Estimate struct {
	LikelyRuns int `json:"likely_runs"`
	MostRuns   int `json:"most_runs"`
	// Nano-USD, 0 where nothing is charged or no price is known.
	LikelyNanoUsd uint64 `json:"likely_nano_usd,omitempty"`
	MostNanoUsd   uint64 `json:"most_nano_usd,omitempty"`
	// Calls are charged and the price isn't known, so there is no cost to estimate.
	PriceUnknown  bool  `json:"price_unknown,omitempty"`
	LikelySeconds int64 `json:"likely_seconds"`
	MostSeconds   int64 `json:"most_seconds"`
	// The runs the numbers rest on, 0 for assumptions nobody measured.
	MeasuredRuns int `json:"measured_runs"`
	// A limit that lets the likely course finish.
	Limit Limit `json:"limit"`
}

// What a tuning in runs still needs. The assumptions about a run give way to the runs once there are enough.
func (self *search) estimate(ctx context.Context, runs map[Key]*Run) (*Estimate, error) {
	step, err := self.next(ctx, runs)
	if err != nil {
		return nil, err
	}
	estimate := &Estimate{LikelyRuns: len(step.Keys) + step.LikelyMore, MostRuns: len(step.Keys) + step.Most}
	cost := self.subject.priced(self.settings.AssumedInputTokens, self.settings.AssumedCachedTokens, self.settings.AssumedOutputTokens)
	elapsed := self.settings.AssumedElapsed
	if self.subject.Counting == CountTime {
		elapsed = self.settings.AssumedLocalElapsed
	}
	if self.settings.MeasuredRunCount <= len(runs) {
		spent, took := uint64(0), time.Duration(0)
		for _, run := range runs {
			spent = addCapped(spent, self.subject.charge(&run.Usage))
			took += time.Duration(run.ElapsedMs) * time.Millisecond
		}
		cost, elapsed, estimate.MeasuredRuns = spent/uint64(len(runs)), took/time.Duration(len(runs)), len(runs)
	}
	if self.subject.Charged() {
		estimate.LikelyNanoUsd, estimate.MostNanoUsd = cost*uint64(estimate.LikelyRuns), cost*uint64(estimate.MostRuns)
		estimate.PriceUnknown = cost == 0
		// a whole dollar, so the person reads a round number
		const dollar = 1_000_000_000
		estimate.Limit.NanoUsd = uint64(math.Ceil(float64(estimate.LikelyNanoUsd)*self.settings.SuggestedLimitFactor/dollar)) * dollar
	} else {
		estimate.Limit.Runs = int(math.Ceil(float64(estimate.LikelyRuns) * self.settings.SuggestedLimitFactor))
	}
	seconds := func(count int) int64 {
		return int64((elapsed * time.Duration(count) / time.Duration(self.subject.concurrent(self.settings))).Seconds())
	}
	estimate.LikelySeconds, estimate.MostSeconds = seconds(estimate.LikelyRuns), seconds(estimate.MostRuns)
	return estimate, nil
}
