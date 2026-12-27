package tlsedgeservice

import (
	"fmt"
	"testing"
	"time"
)

// An entry refuses its key for exactly the ttl, and the key is free from then on.
func TestTlsNegativeCacheExpiresAtTtl(t *testing.T) {
	clock := newTestManualClock()
	cache := newTlsNegativeCache(30*time.Second, 16, time.Minute, clock)
	cache.Add("tls/443/blog", 443, []string{"h2", "http/1.1"}, TlsNegativeNoListener)
	clock.Advance(30*time.Second - time.Nanosecond)
	if reason, ok := cache.Lookup("tls/443/blog", 443, []string{"h2", "http/1.1"}); !ok || reason != TlsNegativeNoListener {
		t.Fatalf("lookup before the ttl: %q, %v", reason, ok)
	}
	clock.Advance(time.Nanosecond)
	if _, ok := cache.Lookup("tls/443/blog", 443, []string{"h2", "http/1.1"}); ok {
		t.Fatal("an entry outlived its ttl")
	}
}

// The ALPN set is part of the key and order-free: a scanner's bogus id caches only its own set, so a
// visitor offering a served id still reaches Find (reading 18), and the same set in another order hits.
func TestTlsNegativeCacheAlpnMismatchNeverBlocks(t *testing.T) {
	cache := newTlsNegativeCache(30*time.Second, 16, time.Minute, newTestManualClock())
	cache.Add("tls/443/blog", 443, []string{"bogus"}, TlsNegativeNoListener)
	if _, ok := cache.Lookup("tls/443/blog", 443, []string{"h2", "http/1.1"}); ok {
		t.Fatal("a bogus id's entry blocked a visitor offering served ids")
	}
	if _, ok := cache.Lookup("tls/443/blog", 443, []string{}); ok {
		t.Fatal("a bogus id's entry blocked a visitor offering no ALPN")
	}
	if _, ok := cache.Lookup("tls/443/blog", 8443, []string{"bogus"}); ok {
		t.Fatal("the entry blocked another port")
	}
	cache.Add("tls/443/shop", 443, []string{"http/1.1", "h2"}, TlsNegativeDenied)
	if reason, ok := cache.Lookup("tls/443/shop", 443, []string{"h2", "http/1.1"}); !ok || reason != TlsNegativeDenied {
		t.Fatalf("the same set in another order missed: %q, %v", reason, ok)
	}
	// ids written with their lengths, so a set never reads as another set's bytes
	cache.Add("tls/443/api", 443, []string{"ab", "c"}, TlsNegativeNoListener)
	if _, ok := cache.Lookup("tls/443/api", 443, []string{"a", "bc"}); ok {
		t.Fatal("two sets with the same joined bytes shared an entry")
	}
}

// Only no_listener and denied are cached.
func TestTlsNegativeCacheOnlyTwoReasons(t *testing.T) {
	cache := newTlsNegativeCache(30*time.Second, 16, time.Minute, newTestManualClock())
	cache.Add("tls/443/blog", 443, nil, TlsNegativeReason("busy"))
	if _, ok := cache.Lookup("tls/443/blog", 443, nil); ok || cache.Count() != 0 {
		t.Fatal("a busy answer was cached")
	}
}

// A scan of distinct names never holds more than the bound, the oldest going first, and what it
// evicts is counted.
func TestTlsNegativeCacheBoundedUnderScan(t *testing.T) {
	clock := newTestManualClock()
	cache := newTlsNegativeCache(30*time.Second, 64, time.Minute, clock)
	evictedCount := 0
	for index := range 10000 {
		evictedCount += cache.Add(fmt.Sprintf("tls/443/host%d", index), 443, []string{"h2"}, TlsNegativeNoListener)
		if 64 < cache.Count() {
			t.Fatalf("%d entries past a bound of 64", cache.Count())
		}
		clock.Advance(time.Millisecond)
	}
	if evictedCount != 10000-64 {
		t.Fatalf("%d evicted", evictedCount)
	}
	if _, ok := cache.Lookup("tls/443/host0", 443, []string{"h2"}); ok {
		t.Fatal("the oldest entry survived the bound")
	}
	if _, ok := cache.Lookup("tls/443/host9999", 443, []string{"h2"}); !ok {
		t.Fatal("the newest entry was evicted")
	}
	if len(cache.queue) > 2*64 {
		t.Fatalf("the queue holds %d items", len(cache.queue))
	}

	// expired entries leave first and are not counted as evictions
	clock.Advance(30 * time.Second)
	if evicted := cache.Add("tls/443/after", 443, nil, TlsNegativeDenied); evicted != 0 || cache.Count() != 1 {
		t.Fatalf("after expiry: %d evicted, %d held", evicted, cache.Count())
	}
}

// A name whose listener answered lately is asked again on each connection while it is away, so its visitors reach it as
// soon as it is back. Its denied is cached as any name's, and so is its no_listener once it has long been silent.
func TestTlsNegativeCacheAsksAgainForANameThatAnsweredLately(t *testing.T) {
	clock := newTestManualClock()
	cache := newTlsNegativeCache(30*time.Second, 16, time.Minute, clock)
	cache.Answered("tls/443/room", 443)
	for _, wait := range []time.Duration{0, 30 * time.Second, 30 * time.Second, 60*time.Second - time.Nanosecond} {
		clock.Advance(wait)
		cache.Add("tls/443/room", 443, []string{"h2"}, TlsNegativeNoListener)
		if _, ok := cache.Lookup("tls/443/room", 443, []string{"h2"}); ok {
			t.Fatal("a room that answered lately is refused without a Find")
		}
	}
	cache.Add("tls/443/room", 8443, []string{"h2"}, TlsNegativeNoListener)
	if _, ok := cache.Lookup("tls/443/room", 8443, []string{"h2"}); !ok {
		t.Fatal("a port nobody answered on is asked again")
	}
	cache.Add("tls/443/room", 443, []string{"h2"}, TlsNegativeDenied)
	if reason, ok := cache.Lookup("tls/443/room", 443, []string{"h2"}); !ok || reason != TlsNegativeDenied {
		t.Fatalf("a room closed to the public: %q, %v", reason, ok)
	}
	// two minutes after the answer it is any name again
	clock.Advance(30 * time.Second)
	cache.Add("tls/443/room", 443, []string{"h2"}, TlsNegativeNoListener)
	if _, ok := cache.Lookup("tls/443/room", 443, []string{"h2"}); !ok {
		t.Fatal("a room silent for two minutes is asked again on each connection")
	}
}

// The no_listener of a name that answered lately is not kept at all, so in a full cache it takes no refusal's place.
func TestTlsNegativeCacheKeepsNoEntryOfANameThatAnsweredLately(t *testing.T) {
	cache := newTlsNegativeCache(30*time.Second, 1, time.Minute, newTestManualClock())
	cache.Add("tls/443/closed", 443, nil, TlsNegativeDenied)
	cache.Answered("tls/443/room", 443)
	if evicted := cache.Add("tls/443/room", 443, nil, TlsNegativeNoListener); evicted != 0 || cache.Count() != 1 {
		t.Errorf("a room that answered lately evicted %d of %d", evicted, cache.Count())
	}
	if reason, ok := cache.Lookup("tls/443/closed", 443, nil); !ok || reason != TlsNegativeDenied {
		t.Errorf("the refusal it met there: %q, %v", reason, ok)
	}
}

// What answered is remembered within the cache's own bound, the newest names first.
func TestTlsNegativeCacheRemembersABoundedCountOfAnswers(t *testing.T) {
	cache := newTlsNegativeCache(30*time.Second, 64, time.Minute, newTestManualClock())
	for index := range 1000 {
		cache.Answered(fmt.Sprintf("tls/443/host%d", index), 443)
		if count := len(cache.answered) + len(cache.answeredBefore); 2*64 < count {
			t.Fatalf("%d names remembered past a bound of 64 a turn", count)
		}
	}
	for index, cached := range map[int]bool{0: true, 999: false} {
		name := fmt.Sprintf("tls/443/host%d", index)
		cache.Add(name, 443, nil, TlsNegativeNoListener)
		if _, ok := cache.Lookup(name, 443, nil); ok != cached {
			t.Errorf("%s cached %v, want %v", name, ok, cached)
		}
	}
}

// A name was away for long, so its no_listener is cached for one browser's ALPN set. Once a visitor with another set finds
// it back, that browser's visitors are asked for again too. A denied stands, and so does another port's entry.
func TestTlsNegativeCacheLetsInAfterAnotherVisitorWasAnswered(t *testing.T) {
	cache := newTlsNegativeCache(30*time.Second, 16, time.Minute, newTestManualClock())
	browser := []string{"h2", "http/1.1"}
	cache.Add("tls/443/room", 443, browser, TlsNegativeNoListener)
	cache.Add("tls/443/room", 8443, browser, TlsNegativeNoListener)
	cache.Add("tls/443/room", 443, []string{"bogus"}, TlsNegativeDenied)
	if _, ok := cache.Lookup("tls/443/room", 443, browser); !ok {
		t.Fatal("a name nobody answered on is asked for again")
	}
	cache.Answered("tls/443/room", 443)
	if _, ok := cache.Lookup("tls/443/room", 443, browser); ok {
		t.Error("a browser is refused though the app answered another visitor since")
	}
	if _, ok := cache.Lookup("tls/443/room", 8443, browser); !ok {
		t.Error("an answer on one port lifted another's entry")
	}
	if reason, ok := cache.Lookup("tls/443/room", 443, []string{"bogus"}); !ok || reason != TlsNegativeDenied {
		t.Errorf("a denied after the answer: %q, %v", reason, ok)
	}
}
