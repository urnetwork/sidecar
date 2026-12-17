//go:build !ios_extension && !sidecar_http

// A remote model's prompt cache in the catalog (DESIGN-SECOND-PASS.md entry 25 §50.11, D-CACHE-16, Q-CACHE-12, until
// its fold as DESIGN-COMPUTE.md §50): per model, not per provider, how it matches a prompt (automatic or at markers),
// its minimum prefix and the step its reads are reported in, its lifetimes, shortest first, with a write's price at
// each where the provider charges one, whether a read renews them, the routing key it takes, and for a TEE seller
// whether it honors the salt, how it keeps affinity and whether it reports and bills cached tokens. Its read price is
// the model's cached-input price, as before.
//
// The broker writes it from its providers' reads (computeservice/broker_catalog.go), every write price the provider's
// times the markup, rounded up, as each other price (§9.6); the device reads it here into InferRemoteModel.Cache. Like
// the rest of the catalog it is unsigned and decides nothing about who reads a prompt: a routing key is a hint where to
// route, never a namespace, and the salt stays the isolation (§50.6, D-ATTEST-4). A value of an enum the device does
// not know reads as unknown, so a newer broker's word never takes a model out, and nothing here sends a key or places a
// marker on an unknown word.
//
// A charge's cache writes come in two fields (QD-1884): every write, and the part written at the model's longer
// lifetime. So the shorter lifetime's write price prices the first less the second, and the longer lifetime's the
// second; a write at a lifetime the catalog prices at nothing, or does not list, is charged as plain input, as on Chutes
// (InferCacheWritePrices).
//
// Values are plain data a caller owns; the functions are pure.

package sidecar

import (
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// How a model's cache matches a prompt (§50.10).
type InferCacheMode string

const (
	// It matches prefixes by itself: Chutes' and other vLLM or SGLang models, OpenAI's before GPT-5.6.
	InferCacheModeAutomatic InferCacheMode = "automatic"
	// It caches only at the markers a request places: Messages' cache_control, Responses' explicit breakpoints.
	InferCacheModeMarked InferCacheMode = "marked"
)

// The per-user opaque routing key a model's provider takes (§50.6).
type InferCacheRoutingKey string

const (
	// OpenAI's prompt_cache_key.
	InferCacheRoutingKeyPromptCacheKey InferCacheRoutingKey = "prompt_cache_key"
)

// How a TEE seller keeps a run's calls where their prefix is warm (§50.11).
type InferCacheAffinity string

const (
	// Neither: each call lands where the seller puts it.
	InferCacheAffinityNone InferCacheAffinity = "none"
	// The client pins the instance it chose, as the TEE pin does on Chutes (D-CACHE-20).
	InferCacheAffinityClientPinning InferCacheAffinity = "client_pinning"
	// The server routes by a key it derives.
	InferCacheAffinityServerKeying InferCacheAffinity = "server_keying"
)

// A remote model's prompt cache, as the catalog lists it (see the file header). Empty words are unknown.
type InferRemoteCache struct {
	Mode InferCacheMode `json:"mode,omitempty"`
	// The shortest prefix it caches and the step its reads are reported in, in tokens; 0 where the provider names none.
	MinPrefixTokens int64 `json:"min_prefix_tokens,omitempty"`
	StepTokens      int64 `json:"step_tokens,omitempty"`
	// Its lifetimes, shortest first, at most InferSettings.RemoteCatalogCacheLifetimeMaxCount.
	Lifetimes []*InferRemoteCacheLifetime `json:"lifetimes,omitempty"`
	// Whether a read renews an entry's lifetime.
	ReadRenews bool                 `json:"read_renews,omitempty"`
	RoutingKey InferCacheRoutingKey `json:"routing_key,omitempty"`
	// A TEE seller's: whether its cache honors the salt that heads every remote request, how it keeps affinity, and
	// whether it reports cached tokens and bills them at the cached price.
	HonorsSalt    bool               `json:"honors_salt,omitempty"`
	Affinity      InferCacheAffinity `json:"affinity,omitempty"`
	ReportsCached bool               `json:"reports_cached,omitempty"`
	BillsCached   bool               `json:"bills_cached,omitempty"`
}

// One lifetime of a model's cache.
type InferRemoteCacheLifetime struct {
	// How long an entry lives from its last write, or its last read where a read renews it, in seconds.
	Seconds int64 `json:"seconds"`
	// The network's price of a write at this lifetime per million tokens, in nano-USD; 0 where the provider charges
	// none, a write then charged as plain input.
	WriteNanoUsdPerMillion int64 `json:"write_nano_usd_per_million,omitempty"`
}

// A copy sharing nothing, nil for nil.
func (self *InferRemoteCache) clone() *InferRemoteCache {
	if self == nil {
		return nil
	}
	clone := *self
	clone.Lifetimes = make([]*InferRemoteCacheLifetime, len(self.Lifetimes))
	for i, lifetime := range self.Lifetimes {
		if lifetime != nil {
			lifetimeClone := *lifetime
			clone.Lifetimes[i] = &lifetimeClone
		}
	}
	return &clone
}

// Why the cache cannot be listed, or "": a count or price below zero, a lifetime missing, of no length or not longer
// than the one before it, more lifetimes than settings take, or a word the device knows that is not one.
func (self *InferRemoteCache) fault(settings *InferSettings) string {
	if self == nil {
		return ""
	}
	switch {
	case self.MinPrefixTokens < 0 || self.StepTokens < 0:
		return "a cache with a negative count"
	case settings.RemoteCatalogCacheLifetimeMaxCount < len(self.Lifetimes):
		return fmt.Sprintf("a cache with more than %d lifetimes", max(settings.RemoteCatalogCacheLifetimeMaxCount, 0))
	}
	for i, lifetime := range self.Lifetimes {
		switch {
		case lifetime == nil || lifetime.Seconds <= 0:
			return "a cache lifetime of no length"
		case 0 < i && self.Lifetimes[i-1] != nil && lifetime.Seconds <= self.Lifetimes[i-1].Seconds:
			return "cache lifetimes not shortest first"
		case lifetime.WriteNanoUsdPerMillion < 0:
			return "a cache write with a negative price"
		}
	}
	switch self.Mode {
	case "", InferCacheModeAutomatic, InferCacheModeMarked:
	default:
		return "a cache of an unknown mode"
	}
	switch self.RoutingKey {
	case "", InferCacheRoutingKeyPromptCacheKey:
	default:
		return "a cache of an unknown routing key"
	}
	switch self.Affinity {
	case "", InferCacheAffinityNone, InferCacheAffinityClientPinning, InferCacheAffinityServerKeying:
	default:
		return "a cache of an unknown affinity"
	}
	return ""
}

// The write prices per million tokens, in nano-USD, of the shorter lifetime and the longer one (QD-1884): the first
// lifetime's and, where two are listed, the last one's; 0 for a lifetime the cache does not list or prices at nothing,
// whose writes are charged as plain input. Both 0 for a nil cache.
func (self *InferRemoteCache) WritePrices() (short int64, long int64) {
	if self == nil || len(self.Lifetimes) == 0 {
		return 0, 0
	}
	if first := self.Lifetimes[0]; first != nil {
		short = first.WriteNanoUsdPerMillion
	}
	if 1 < len(self.Lifetimes) {
		if last := self.Lifetimes[len(self.Lifetimes)-1]; last != nil {
			long = last.WriteNanoUsdPerMillion
		}
	}
	return short, long
}

// The write prices of a catalog answer's cache, as InferRemoteCache.WritePrices gives them: what a charge prices its
// writes at (computeservice's computeDirectUsageCharge). Both 0 for nil.
func InferCatalogCacheWritePrices(cache *protocol.InferCatalogCache) (short int64, long int64) {
	return inferRemoteCacheOf(cache).WritePrices()
}

// One answer's cache as the device keeps it, nil for none. An enum value the device does not know reads as unknown.
func inferRemoteCacheOf(cache *protocol.InferCatalogCache) *InferRemoteCache {
	if cache == nil {
		return nil
	}
	remote := &InferRemoteCache{
		Mode:            InferCacheModeOf(cache.GetMode()),
		MinPrefixTokens: cache.GetMinPrefixTokens(),
		StepTokens:      cache.GetStepTokens(),
		Lifetimes:       make([]*InferRemoteCacheLifetime, len(cache.GetLifetimes())),
		ReadRenews:      cache.GetReadRenews(),
		RoutingKey:      InferCacheRoutingKeyOf(cache.GetRoutingKey()),
		HonorsSalt:      cache.GetHonorsSalt(),
		Affinity:        InferCacheAffinityOf(cache.GetAffinity()),
		ReportsCached:   cache.GetReportsCached(),
		BillsCached:     cache.GetBillsCached(),
	}
	for i, lifetime := range cache.GetLifetimes() {
		if lifetime == nil {
			// fault refuses the hole
			continue
		}
		remote.Lifetimes[i] = &InferRemoteCacheLifetime{
			Seconds:                lifetime.GetSeconds(),
			WriteNanoUsdPerMillion: lifetime.GetWriteNanoUsdPerMillion(),
		}
	}
	return remote
}

// The catalog's mode as a word, "" for one the device does not know.
func InferCacheModeOf(mode protocol.InferCatalogCacheMode) InferCacheMode {
	switch mode {
	case protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_AUTOMATIC:
		return InferCacheModeAutomatic
	case protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_MARKED:
		return InferCacheModeMarked
	}
	return ""
}

// The word's catalog mode, unspecified for "" or a word of none.
func (self InferCacheMode) Proto() protocol.InferCatalogCacheMode {
	switch self {
	case InferCacheModeAutomatic:
		return protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_AUTOMATIC
	case InferCacheModeMarked:
		return protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_MARKED
	}
	return protocol.InferCatalogCacheMode_INFER_CATALOG_CACHE_MODE_UNSPECIFIED
}

// The catalog's routing key as a word, "" for none or one the device does not know.
func InferCacheRoutingKeyOf(key protocol.InferCatalogCacheRoutingKey) InferCacheRoutingKey {
	if key == protocol.InferCatalogCacheRoutingKey_INFER_CATALOG_CACHE_ROUTING_KEY_PROMPT_CACHE_KEY {
		return InferCacheRoutingKeyPromptCacheKey
	}
	return ""
}

// The word's catalog routing key, unspecified for "" or a word of none.
func (self InferCacheRoutingKey) Proto() protocol.InferCatalogCacheRoutingKey {
	if self == InferCacheRoutingKeyPromptCacheKey {
		return protocol.InferCatalogCacheRoutingKey_INFER_CATALOG_CACHE_ROUTING_KEY_PROMPT_CACHE_KEY
	}
	return protocol.InferCatalogCacheRoutingKey_INFER_CATALOG_CACHE_ROUTING_KEY_UNSPECIFIED
}

// The catalog's affinity as a word, "" for one not known.
func InferCacheAffinityOf(affinity protocol.InferCatalogCacheAffinity) InferCacheAffinity {
	switch affinity {
	case protocol.InferCatalogCacheAffinity_INFER_CATALOG_CACHE_AFFINITY_NONE:
		return InferCacheAffinityNone
	case protocol.InferCatalogCacheAffinity_INFER_CATALOG_CACHE_AFFINITY_CLIENT_PINNING:
		return InferCacheAffinityClientPinning
	case protocol.InferCatalogCacheAffinity_INFER_CATALOG_CACHE_AFFINITY_SERVER_KEYING:
		return InferCacheAffinityServerKeying
	}
	return ""
}

// The word's catalog affinity, unspecified for "" or a word of none.
func (self InferCacheAffinity) Proto() protocol.InferCatalogCacheAffinity {
	switch self {
	case InferCacheAffinityNone:
		return protocol.InferCatalogCacheAffinity_INFER_CATALOG_CACHE_AFFINITY_NONE
	case InferCacheAffinityClientPinning:
		return protocol.InferCatalogCacheAffinity_INFER_CATALOG_CACHE_AFFINITY_CLIENT_PINNING
	case InferCacheAffinityServerKeying:
		return protocol.InferCatalogCacheAffinity_INFER_CATALOG_CACHE_AFFINITY_SERVER_KEYING
	}
	return protocol.InferCatalogCacheAffinity_INFER_CATALOG_CACHE_AFFINITY_UNSPECIFIED
}
