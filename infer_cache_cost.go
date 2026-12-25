//go:build !ios_extension && !sidecar_http

// The second-pass purchase decisions of §50.9. Compare only the
// incremental cost. An equality, unsupported retention or an unknown
// price never justifies a longer lifetime or another paid request.
package sidecar

import (
	"math"
	"math/bits"
	"time"
)

// A frequency from this run, its program or a policy prior. The numerator
// may exceed the number of observations when more than one reuse is likely.
type inferCacheFrequency struct {
	uses         uint64
	observations uint64
}

// Products are exact, including when historical counts and prices would
// overflow a single word.
func inferCacheCheaper(left, count, right, uses uint64) bool {
	hi, lo := bits.Mul64(left, count)
	otherHigh, otherLow := bits.Mul64(right, uses)
	return hi < otherHigh || hi == otherHigh && lo < otherLow
}

// A catalog quote under the member's effective switch. An unmeasured
// TEE cache has no renewable lifetime, even if the broker lists one.
type inferCacheQuote struct {
	short    time.Duration
	long     time.Duration
	read     uint64
	write    uint64
	extended uint64
	renews   bool
}

// No lifetime is implied by a provider name. Where the catalog gives
// zero for a write, the ordinary input price applies, as it does at billing.
func inferQuoteCache(entry *InferCatalogEntry, off bool, measuredTee bool) inferCacheQuote {
	if off || entry == nil || entry.Remote == nil || entry.Remote.Cache == nil || entry.Kind != InferCatalogKindDirect && (entry.Kind != InferCatalogKindTee || !measuredTee) {
		return inferCacheQuote{}
	}
	remote := entry.Remote
	cache := remote.Cache
	if len(cache.Lifetimes) == 0 || remote.CachedInputNanoUsdPerMillion < 0 || remote.InputNanoUsdPerMillion <= 0 {
		return inferCacheQuote{}
	}
	period := func(item *InferRemoteCacheLifetime) time.Duration {
		if item == nil || item.Seconds <= 0 || item.Seconds > math.MaxInt64/int64(time.Second) {
			return 0
		}
		return time.Duration(item.Seconds) * time.Second
	}
	short, long := cache.WritePrices()
	if short < 0 || long < 0 {
		return inferCacheQuote{}
	}
	if short == 0 {
		short = remote.InputNanoUsdPerMillion
	}
	if long == 0 {
		long = remote.InputNanoUsdPerMillion
	}
	quote := inferCacheQuote{short: period(cache.Lifetimes[0]), read: uint64(remote.CachedInputNanoUsdPerMillion), write: uint64(short), renews: cache.ReadRenews}
	if len(cache.Lifetimes) > 1 {
		quote.long = period(cache.Lifetimes[len(cache.Lifetimes)-1])
		quote.extended = uint64(long)
	}
	return quote
}

// Whether what this device settles names a write at the longer lifetime for
// what it cost. Messages' usage counts each lifetime's writes. The other forms
// give one count for all, which prices them right only where both cost the
// same; the broker takes nobody's word for the rest (§50.9).
func (self inferCacheQuote) settlesLonger(api InferApiForm) bool {
	return api == InferApiMessages || self.long > 0 && self.extended <= self.write
}

// Use the first history that has observations. Measure every gap
// start-to-start. Never mix program and run samples in the same estimate.
func (self inferCacheQuote) estimate(run, program []time.Duration, prior inferCacheFrequency) inferCacheFrequency {
	for _, gaps := range [][]time.Duration{run, program} {
		var observed inferCacheFrequency
		for start, gap := range gaps {
			if gap <= 0 {
				continue
			}
			observed.observations++
			var elapsed time.Duration
			for _, next := range gaps[start:] {
				if next <= 0 || next >= self.long-elapsed {
					break
				}
				elapsed += next
				if next >= self.short {
					observed.uses++
				}
			}
		}
		if observed.observations > 0 {
			return observed
		}
	}
	return prior
}

// Compare the extra long-write price to the reads replacing short writes.
func (self inferCacheQuote) extend(frequency inferCacheFrequency) bool {
	if self.short <= 0 || self.long <= self.short || self.write <= self.read || frequency.observations == 0 || frequency.uses == 0 {
		return false
	}
	if self.extended <= self.write {
		return true
	}
	return inferCacheCheaper(self.extended-self.write, frequency.observations, self.write-self.read, frequency.uses)
}

// A provider may evict the head at the exact lifetime. For a known wait,
// use the smallest count that makes every interval strictly shorter.
// Never buy the series if it costs as much as a rewrite.
func (self inferCacheQuote) pings(wait time.Duration) uint64 {
	if !self.renews || self.short <= time.Nanosecond || wait < self.short || self.read >= self.write {
		return 0
	}
	count := uint64(wait / self.short)
	if !inferCacheCheaper(self.read, count, self.write-self.read, 1) {
		return 0
	}
	return count
}

// Unknown waits are re-evaluated for every renewal. Both the entire
// series and the next ping at the current odds must still pay.
func (self inferCacheQuote) another(sent uint64, chance inferCacheFrequency) bool {
	if !self.renews || self.short <= 0 || self.read >= self.write || sent == math.MaxUint64 || chance.uses == 0 || chance.uses > chance.observations {
		return false
	}
	saving := self.write - self.read
	return inferCacheCheaper(self.read, sent+1, saving, 1) && inferCacheCheaper(self.read, chance.observations, saving, chance.uses)
}
