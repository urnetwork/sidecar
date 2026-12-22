//go:build !ios_extension && !sidecar_http

// A model's signed hit rate, the input blend for placement and a picker's
// projected cost per solved task. No projection determines an actual charge.
package sidecar

import (
	"math"
	"math/bits"
)

// A bench rate travels as its exact numerator and denominator. This preserves
// both a measured zero and the model's token weights across task types.
type InferBenchCache struct {
	TaskType     string `json:"task_type"`
	Strength     string `json:"strength"`
	InputTokens  uint64 `json:"input_tokens"`
	CachedTokens uint64 `json:"cached_tokens"`
	// §50.13. The ideal hit count for the same input. Older signed
	// measurements which only report the observed rate omit this field.
	CeilingTokens uint64 `json:"ceiling_tokens,omitempty"`
}

// The two strengths of §42 and the picker's task types in §40.6. A code
// fixture can also measure the combined code tasks (§50.5, CACHE-5).
func (self InferBenchCache) Valid() bool {
	if self.InputTokens == 0 || self.CachedTokens > self.InputTokens || self.Strength != "weak" && self.Strength != "strong" {
		return false
	}
	if self.CeilingTokens > 0 && (self.CeilingTokens < self.CachedTokens || self.InputTokens < self.CeilingTokens) {
		return false
	}
	switch self.TaskType {
	case "code", "chat", "quick_fix", "hard_bug", "build", "files", "ops", "research":
		return true
	}
	return false
}

// Refuses ambiguous selections and totals that would wrap during a blend.
func inferBenchCacheValid(rows []InferBenchCache) bool {
	seen := map[[2]string]bool{}
	var total uint64
	for _, row := range rows {
		key := [2]string{row.TaskType, row.Strength}
		if !row.Valid() || seen[key] || math.MaxUint64-total < row.InputTokens {
			return false
		}
		seen[key] = true
		total += row.InputTokens
	}
	return true
}

// The verified model's token-weighted rate, in basis points for the public
// price list. An unmeasured model keeps the list's projected rate.
func (self *ComputePolicy) BenchCacheUse(provider, model string) (int64, bool) {
	if self == nil || len(self.signature) == 0 {
		return 0, false
	}
	var rows []InferBenchCache
	if tee := self.Provider(provider); tee != nil {
		if entry := tee.Model(model); entry != nil {
			rows = entry.BenchCache
		}
	} else if direct := self.DirectProvider(provider); direct != nil {
		if entry := direct.Model(model); entry != nil {
			rows = entry.BenchCache
		}
	}
	if len(rows) == 0 || !inferBenchCacheValid(rows) {
		return 0, false
	}
	var cached, input uint64
	for _, row := range rows {
		cached += row.CachedTokens
		input += row.InputTokens
	}
	hi, lo := bits.Mul64(cached, 10000)
	value, _ := bits.Div64(hi, lo, input)
	return int64(value), true
}

// A device's expectation for one task. The token classes are totals across
// the attempts. Solved counts completed tasks, with zero meaning none.
type InferTaskEstimate struct {
	TaskType     string      `json:"task_type"`
	Strength     string      `json:"strength"`
	InputTokens  uint64      `json:"input_tokens"`
	OutputTokens uint64      `json:"output_tokens"`
	Solved       uint64      `json:"solved"`
	Run          *InferUsage `json:"run,omitempty"`
	PreviousRun  *InferUsage `json:"previous_run,omitempty"`
}

// The observed cache share overrides the bench, including an observed zero.
// With no measurement, use the uncached input price.
func (self *InferTaskEstimate) hitRate(rows []InferBenchCache) float64 {
	for _, usage := range []*InferUsage{self.Run, self.PreviousRun} {
		if usage != nil && usage.InputTokens > 0 && usage.CachedTokens <= usage.InputTokens {
			return usage.CacheHitRate()
		}
	}
	for _, row := range rows {
		if row.TaskType == self.TaskType && row.Strength == self.Strength {
			return InferCacheHitRate(row.CachedTokens, row.InputTokens)
		}
	}
	return 0
}

// §6.6.1's E in nano-USD, computed on a copy of the price fields from the
// catalog. The projection counts writes in the uncached class as §50.5 does.
func (self *InferTaskEstimate) price(remote *InferRemoteModel, rows []InferBenchCache) float64 {
	h := self.hitRate(rows)
	input := float64(remote.InputNanoUsdPerMillion)*(1-h) + float64(remote.CachedInputNanoUsdPerMillion)*h
	return (input*float64(self.InputTokens) + float64(remote.OutputNanoUsdPerMillion)*float64(self.OutputTokens)) / 1_000_000
}

// Compares the eligible sellers at the start of a run or a fresh pair.
// The caller supplies the assurance- and placement-filtered catalog.
func (self *InferCatalog) PlaceForTask(estimate *InferTaskEstimate) (*InferCatalogEntry, float64) {
	if self == nil || estimate == nil {
		return nil, 0
	}
	var best *InferCatalogEntry
	var cost float64
	for _, entry := range self.Entries() {
		if entry.Kind != InferCatalogKindTee || entry.Remote == nil || entry.Unavailable != "" || !entry.matchesPolicyModel() || entry.Probe.Refuses() {
			continue
		}
		price := estimate.price(entry.Remote, entry.BenchCache)
		if best == nil || price < cost {
			best, cost = entry, price
		}
	}
	return best, cost
}

// Goodput's token classes priced for the picker. A model that solved nothing
// has no cost per solved task. The model's own bench supplies the blend.
func (self *InferModelsEntry) ProjectedSolvedTaskNanoUsd(estimate *InferTaskEstimate) (float64, bool) {
	if self == nil || estimate == nil || !self.Signed || self.Unavailable != "" || estimate.Solved == 0 {
		return 0, false
	}
	if self.Kind == InferCatalogKindLocal {
		return 0, true
	}
	if self.Remote == nil {
		return 0, false
	}
	return estimate.price(self.Remote, self.BenchCache) / float64(estimate.Solved), true
}
