//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"math"
	"testing"
	"time"
)

// The provider fixture charges 1.25 and 2 for writes, 0.1 for reads.
// Costs use integers so an exact tie still buys nothing.
func TestInferCacheCost(t *testing.T) {
	entry := &InferCatalogEntry{Kind: InferCatalogKindDirect, Remote: &InferRemoteModel{InputNanoUsdPerMillion: 100, CachedInputNanoUsdPerMillion: 10, Cache: &InferRemoteCache{ReadRenews: true, Lifetimes: []*InferRemoteCacheLifetime{{Seconds: 300, WriteNanoUsdPerMillion: 125}, {Seconds: 3600, WriteNanoUsdPerMillion: 200}}}}}
	quote := inferQuoteCache(entry, false, false)
	prior := inferCacheFrequency{uses: 9, observations: 10}
	program := []time.Duration{time.Minute, 2 * time.Minute}
	run := []time.Duration{10 * time.Minute, 40 * time.Minute}
	if !quote.extend(quote.estimate(run, program, prior)) || quote.extend(quote.estimate(nil, program, prior)) || !quote.extend(quote.estimate(nil, nil, prior)) {
		t.Fatal("wrong prediction source")
	}
	if quote.extend(inferCacheFrequency{uses: 75, observations: 115}) || !quote.extend(inferCacheFrequency{uses: 76, observations: 115}) {
		t.Fatal("non-strict price comparison")
	}
	if quote.pings(25*time.Minute) != 5 || quote.pings(5*time.Minute-time.Nanosecond) != 0 || quote.pings(5*time.Minute) != 1 || quote.pings(3*time.Hour) != 0 || quote.pings(time.Minute) != 0 {
		t.Fatal("known wait bought uneconomic renewals")
	}
	if !quote.another(10, prior) || quote.another(11, prior) || quote.another(1, inferCacheFrequency{uses: 1, observations: 20}) {
		t.Fatal("unbounded renewal or ignored odds")
	}
	if inferCacheCheaper(math.MaxUint64, 2, math.MaxUint64-1, 2) || !inferCacheCheaper(math.MaxUint64-1, 2, math.MaxUint64, 2) {
		t.Fatal("product overflow")
	}
	atShort := quote.estimate([]time.Duration{quote.short}, nil, inferCacheFrequency{})
	atLong := quote.estimate([]time.Duration{quote.long}, nil, inferCacheFrequency{})
	if atShort.uses != 1 || atLong.uses != 0 {
		t.Fatal("a request at expiry was considered a hit")
	}
	off := inferQuoteCache(entry, true, true)
	entry.Kind = InferCatalogKindTee
	noBench := inferQuoteCache(entry, false, false)
	for _, closed := range []inferCacheQuote{off, noBench} {
		if closed.extend(prior) || closed.pings(25*time.Minute) != 0 || closed.another(0, prior) {
			t.Fatal("a disabled or unmeasured cache charged for retention")
		}
	}
}
