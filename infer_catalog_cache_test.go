//go:build !ios_extension && !sidecar_http

package sidecar

// A remote model's prompt cache in the catalog (DESIGN-SECOND-PASS.md entry 25 §50.11, D-CACHE-16, Q-CACHE-12;
// infer_catalog_cache.go): read from the broker's answer onto the device's entry, through the remote catalog's join,
// with a write's price at each lifetime; left out where it does not read; a newer broker's word read as unknown.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A marked cache of two lifetimes, the shorter's write at 1.25 times the test input price and the longer's at twice it.
func testInferCatalogCache() *protocol.InferCatalogCache {
	return &protocol.InferCatalogCache{
		Mode:            protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_MARKED,
		MinPrefixTokens: 1024,
		StepTokens:      128,
		Lifetimes: []*protocol.InferCatalogCacheLifetime{
			{Seconds: 300, WriteNanoUsdPerMillion: 1_500_000_000},
			{Seconds: 3600, WriteNanoUsdPerMillion: 2_400_000_000},
		},
		ReadRenews: true,
		RoutingKey: protocol.InferCatalogCacheRoutingKey_INFER_CATALOG_CACHE_ROUTING_KEY_PROMPT_CACHE_KEY,
	}
}

// A direct model's cache reaches the joined entry as the broker wrote it, its write prices the two a charge prices its
// shorter- and longer-lived writes at; a model whose catalog says nothing of a cache lists none, and its writes price as
// input; and the entry's copy shares nothing with the kept one.
func TestCatalogCacheReachesTheDevicesEntry(t *testing.T) {
	model := testInferCatalogAnswerModel("engy", "deepseek-v4.1-flash", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none")
	model.Host = "api.engy.example"
	model.ReceiverHotkey = "5ReceiverEngy"
	model.Targets = []*protocol.InferCatalogTarget{{Method: http.MethodPost, Path: "/v1/chat/completions"}}
	model.Cache = testInferCatalogCache()
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{model}}
	catalog := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, testInferCatalogPolicy(), newTestEnvelopeClock())
	entries, err := catalog.Entries(context.Background())
	if err != nil || len(entries) != 1 {
		t.Fatalf("%d entries: %v", len(entries), err)
	}
	cache := entries[0].Remote.Cache
	if cache == nil {
		t.Fatal("the entry lists no cache")
	}
	if cache.Mode != InferCacheModeMarked || cache.MinPrefixTokens != 1024 || cache.StepTokens != 128 || !cache.ReadRenews ||
		cache.RoutingKey != InferCacheRoutingKeyPromptCacheKey || len(cache.Lifetimes) != 2 ||
		cache.Lifetimes[0].Seconds != 300 || cache.Lifetimes[1].Seconds != 3600 {
		t.Fatalf("the cache: %+v", cache)
	}
	if short, long := cache.WritePrices(); short != 1_500_000_000 || long != 2_400_000_000 {
		t.Errorf("write prices %d and %d", short, long)
	}
	if short, long := InferCatalogCacheWritePrices(model.Cache); short != 1_500_000_000 || long != 2_400_000_000 {
		t.Errorf("the answer's write prices %d and %d", short, long)
	}
	if entries[0].Remote.CachedInputNanoUsdPerMillion != 120_000_000 {
		t.Errorf("the read price %d", entries[0].Remote.CachedInputNanoUsdPerMillion)
	}
	// the listed copy shares nothing with the kept answer's entry
	cache.Lifetimes[0].WriteNanoUsdPerMillion = 1
	again, err := catalog.Entries(context.Background())
	if err != nil || again[0].Remote.Cache.Lifetimes[0].WriteNanoUsdPerMillion != 1_500_000_000 {
		t.Errorf("an entry's cache was shared: %v", err)
	}
	// one lifetime prices the shorter writes only; none, and no cache at all, price neither
	if short, long := (&InferRemoteCache{Lifetimes: []*InferRemoteCacheLifetime{{Seconds: 300, WriteNanoUsdPerMillion: 7}}}).WritePrices(); short != 7 || long != 0 {
		t.Errorf("one lifetime: %d and %d", short, long)
	}
	if short, long := (*InferRemoteCache)(nil).WritePrices(); short != 0 || long != 0 {
		t.Errorf("no cache: %d and %d", short, long)
	}
	model.Cache = nil
	if entries, _, err := InferCatalogAnswerEntries(answer, DefaultInferSettings()); err != nil || entries[0].Entry.Remote.Cache != nil {
		t.Errorf("a model without a cache listed one: %v", err)
	}
}

// A TEE seller's facts reach the entry: whether it honors the salt, how it keeps affinity, and whether it reports and
// bills cached tokens; a write it prices at nothing stays 0, charged as plain input, as on Chutes.
func TestCatalogCacheCarriesATeeSellersFacts(t *testing.T) {
	model := testInferCatalogAnswerModel("chutes", "qwen3.8-27b-tee", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "AP")
	model.Cache = &protocol.InferCatalogCache{
		Mode:          protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_AUTOMATIC,
		Lifetimes:     []*protocol.InferCatalogCacheLifetime{{Seconds: 600}},
		HonorsSalt:    true,
		Affinity:      protocol.InferCatalogCacheAffinity_INFER_CATALOG_CACHE_AFFINITY_CLIENT_PINNING,
		ReportsCached: true,
		BillsCached:   true,
	}
	entries, faults, err := InferCatalogAnswerEntries(&protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{model}}, DefaultInferSettings())
	if err != nil || len(faults) != 0 || len(entries) != 1 {
		t.Fatalf("%d entries, faults %v: %v", len(entries), faults, err)
	}
	cache := entries[0].Entry.Remote.Cache
	if cache.Mode != InferCacheModeAutomatic || !cache.HonorsSalt || cache.Affinity != InferCacheAffinityClientPinning ||
		!cache.ReportsCached || !cache.BillsCached || cache.RoutingKey != "" {
		t.Fatalf("the seller's facts: %+v", cache)
	}
	if short, long := cache.WritePrices(); short != 0 || long != 0 {
		t.Errorf("a seller with no write price lists %d and %d", short, long)
	}
	// each word goes back to the value it came from
	if cache.Mode.Proto() != model.Cache.Mode || cache.Affinity.Proto() != model.Cache.Affinity ||
		InferCacheRoutingKeyPromptCacheKey.Proto() != protocol.InferCatalogCacheRoutingKey_INFER_CATALOG_CACHE_ROUTING_KEY_PROMPT_CACHE_KEY ||
		InferCacheMode("").Proto() != protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_UNSPECIFIED {
		t.Error("a word does not go back to its value")
	}
}

// A cache that does not read leaves its model out, the answer's other models kept: a negative count or write price, a
// lifetime missing or of no length, lifetimes not shortest first, or more than the settings take. A value of an enum the
// device does not know reads as unknown and keeps the model.
func TestCatalogCacheThatDoesNotReadLeavesTheModelOut(t *testing.T) {
	settings := DefaultInferSettings()
	for name, change := range map[string]func(cache *protocol.InferCatalogCache){
		"a negative minimum":     func(cache *protocol.InferCatalogCache) { cache.MinPrefixTokens = -1 },
		"a negative step":        func(cache *protocol.InferCatalogCache) { cache.StepTokens = -128 },
		"a negative write price": func(cache *protocol.InferCatalogCache) { cache.Lifetimes[1].WriteNanoUsdPerMillion = -1 },
		"a missing lifetime":     func(cache *protocol.InferCatalogCache) { cache.Lifetimes[0] = nil },
		"a lifetime of no length": func(cache *protocol.InferCatalogCache) {
			cache.Lifetimes[0].Seconds = 0
		},
		"lifetimes longest first": func(cache *protocol.InferCatalogCache) {
			cache.Lifetimes[0], cache.Lifetimes[1] = cache.Lifetimes[1], cache.Lifetimes[0]
		},
		"two lifetimes alike": func(cache *protocol.InferCatalogCache) { cache.Lifetimes[1].Seconds = 300 },
		"three lifetimes": func(cache *protocol.InferCatalogCache) {
			cache.Lifetimes = append(cache.Lifetimes, &protocol.InferCatalogCacheLifetime{Seconds: 86_400})
		},
	} {
		bad := testInferCatalogAnswerModel("engy", "bad-cache", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none")
		bad.Cache = testInferCatalogCache()
		change(bad.Cache)
		good := testInferCatalogAnswerModel("engy", "good-cache", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none")
		good.Cache = testInferCatalogCache()
		entries, faults, err := InferCatalogAnswerEntries(&protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{bad, good}}, settings)
		if err != nil || len(entries) != 1 || entries[0].Entry.Model != "good-cache" {
			t.Errorf("%s: %d entries kept: %v", name, len(entries), err)
			continue
		}
		if len(faults) != 1 || !strings.Contains(faults[0], "cache") {
			t.Errorf("%s: faults %v", name, faults)
		}
	}
	// a broker of a later release names words this device does not know: unknown, and the model listed
	later := testInferCatalogAnswerModel("engy", "later-words", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none")
	later.Cache = testInferCatalogCache()
	later.Cache.Mode = protocol.InferCatalogCacheMode(9)
	later.Cache.RoutingKey = protocol.InferCatalogCacheRoutingKey(9)
	later.Cache.Affinity = protocol.InferCatalogCacheAffinity(9)
	entries, faults, err := InferCatalogAnswerEntries(&protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{later}}, settings)
	if err != nil || len(faults) != 0 || len(entries) != 1 {
		t.Fatalf("later words: %d entries, faults %v: %v", len(entries), faults, err)
	}
	if cache := entries[0].Entry.Remote.Cache; cache.Mode != "" || cache.RoutingKey != "" || cache.Affinity != "" {
		t.Errorf("later words read as %+v", cache)
	}
	// a word set by hand that is none of the device's is a fault
	entry := entries[0].Entry.clone()
	entry.Remote.Cache.RoutingKey = "x-routing"
	if fault := entry.fault(settings); !strings.Contains(fault, "routing key") {
		t.Errorf("an unknown routing key: %q", fault)
	}
	// settings that take no lifetime list no model that names one
	none := DefaultInferSettings()
	none.RemoteCatalogCacheLifetimeMaxCount = 0
	if entries, _, _ := InferCatalogAnswerEntries(&protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{later}}, none); len(entries) != 0 {
		t.Error("a model naming a lifetime was listed under settings that take none")
	}
}
