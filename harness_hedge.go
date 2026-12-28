//go:build !ios_extension && !sidecar_http

// First-token timing and provider races (§34.9). The device's router owns
// these observations, shared by agents and keyed by provider, model and band.

package sidecar

import (
	"slices"
	"sync"
	"time"
)

// Whether an unanswered turn can use one additional provider dispatch.
type HarnessHedge string

const (
	HarnessHedgeAuto HarnessHedge = "auto"
	HarnessHedgeOn   HarnessHedge = "on"
	HarnessHedgeOff  HarnessHedge = "off"
)

// Automatic mode follows actual attendance at the deadline.
func (self HarnessHedge) enabled(attended bool) bool {
	return self == HarnessHedgeOn || (self == "" || self == HarnessHedgeAuto) && attended
}

// The catalog's first-token p95 figures in milliseconds, measured in the
// four prompt-size bands. A missing figure takes the configured fallback.
type InferFirstTokenTimes struct {
	Under8K     int64 `json:"under_8k,omitempty"`
	Under32K    int64 `json:"under_32k,omitempty"`
	Through128K int64 `json:"through_128k,omitempty"`
	Over128K    int64 `json:"over_128k,omitempty"`
}

// The four prompt-size bands in §34.9.
type harnessPromptBand int

const (
	harnessUnder8K harnessPromptBand = iota
	harnessUnder32K
	harnessThrough128K
	harnessOver128K
)

// First-token measurements are local to one model, provider and input band.
type harnessTimingKey struct {
	provider string
	model    string
	band     harnessPromptBand
	effort   InferEffort
}

// Classify a rendered request before either provider receives it.
func harnessTiming(entry *InferCatalogEntry, tokens int64) harnessTimingKey {
	return harnessTimingKey{provider: entry.Provider, model: entry.Model, effort: entry.DefaultEffort, band: harnessPromptBand(HarnessPromptSizeBand(tokens))}
}

// Share exactly the router's band boundaries with the benchmark probe.
func HarnessPromptSizeBand(tokens int64) int {
	switch {
	case tokens < 8192:
		return int(harnessUnder8K)
	case tokens < 32768:
		return int(harnessUnder32K)
	case tokens <= 131072:
		return int(harnessThrough128K)
	default:
		return int(harnessOver128K)
	}
}

// Recent first-token times shared by this device's native router.
type harnessTokenTimes struct {
	stateLock sync.Mutex
	recent    map[harnessTimingKey][]time.Duration
}

// Retain only the newest samples in this band.
func (self *harnessTokenTimes) record(key harnessTimingKey, elapsed time.Duration, limit int) {
	if elapsed <= 0 || limit <= 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.recent == nil {
		self.recent = map[harnessTimingKey][]time.Duration{}
	}
	times := self.recent[key]
	if limit <= len(times) {
		times = times[len(times)-limit+1:]
	}
	self.recent[key] = append(times, elapsed)
}

// This device's own percentile once it has enough samples, else the figure the signed policy gives; 0 for neither.
func (self *harnessTokenTimes) measured(key harnessTimingKey, entry *InferCatalogEntry, settings *HarnessSettings) time.Duration {
	self.stateLock.Lock()
	times := slices.Clone(self.recent[key])
	self.stateLock.Unlock()
	if 0 < len(times) && settings.HedgeSampleCount <= len(times) {
		slices.Sort(times)
		return times[(95*len(times)-1)/100]
	}
	if entry.HarnessSettings != nil && entry.matchesPolicyModel() {
		if row := entry.HarnessSettings.FirstTokenP95.For(key.effort); row != nil {
			if ms := [...]int64{row.Under8K, row.Under32K, row.Through128K, row.Over128K}[key.band]; 0 < ms && ms <= int64((1<<63-1)/time.Millisecond) {
				return time.Duration(ms) * time.Millisecond
			}
		}
	}
	return 0
}

// Use the catalog until enough local samples exist for a measured percentile.
func (self *harnessTokenTimes) delay(key harnessTimingKey, entry *InferCatalogEntry, settings *HarnessSettings) time.Duration {
	if measured := self.measured(key, entry, settings); 0 < measured {
		return measured
	}
	if entry.Remote != nil && entry.Remote.FirstTokenP95 != nil {
		figure := entry.Remote.FirstTokenP95
		ms := [...]int64{figure.Under8K, figure.Under32K, figure.Through128K, figure.Over128K}[key.band]
		if 0 < ms && ms <= int64((1<<63-1)/time.Millisecond) {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return settings.HedgeDelay
}
