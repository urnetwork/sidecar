//go:build !ios_extension && !sidecar_http

// A program burst shares placement, never a run id, grant or meter.
// It exists only within this member's live Harness and dies at logout.
package sidecar

import (
	"sync"
	"time"
)

// The definition entry changes with a new template or manifest. A
// different seller, model, effort or policy cannot continue this burst.
type harnessCacheBurstKey struct {
	program       Id
	version       Id
	model         string
	providerModel string
	policy        *ComputePolicy
}

// Live calls and completed successful uses are tracked separately.
// Starting a run without sending anything never extends a window.
type harnessCacheBurst struct {
	table  *harnessCacheBursts
	key    harnessCacheBurstKey
	root   Id
	kind   InferCatalogKind
	salt   string
	window time.Duration
	limit  time.Duration
}

// Timing state of one program version, protected by its table lock.
type harnessCacheUse struct {
	salt     string
	root     Id
	first    time.Time
	last     time.Time
	measured time.Duration
}

// A device-local collection of bounded reuse windows.
type harnessCacheBursts struct {
	lock   sync.Mutex
	active map[harnessCacheBurstKey]harnessCacheUse
}

// Read the cap through the signed model and restrict it further by
// the shortest advertised direct lifetime or the measured TEE window.
func (self *harnessCacheBursts) begin(now time.Time, program, version, run Id, resolution *InferCatalogResolution) *harnessCacheBurst {
	if resolution == nil || resolution.Entry == nil || program == (Id{}) || version == (Id{}) || run == (Id{}) {
		return nil
	}
	entry := resolution.Entry
	joined := entry.policyModel
	if entry.Remote == nil || entry.Remote.Cache == nil || joined == nil || joined.policy == nil || joined.provider != entry.Provider || joined.model != entry.Model || joined.providerModelId != entry.Remote.ProviderModelId || joined.kind != entry.Kind {
		return nil
	}
	policy := joined.policy
	if !policy.Current(now) || policy.Cache == nil || policy.Cache.BurstSeconds == 0 || !policy.Cache.valid() {
		return nil
	}
	limit := time.Duration(policy.Cache.BurstSeconds) * time.Second
	key := harnessCacheBurstKey{program: program, version: version, model: resolution.Name, providerModel: entry.Remote.ProviderModelId, policy: policy}
	burst := &harnessCacheBurst{table: self, key: key, root: run, kind: entry.Kind, limit: limit}
	self.lock.Lock()
	defer self.lock.Unlock()
	use := self.active[key]
	switch entry.Kind {
	case InferCatalogKindDirect:
		burst.window = min(inferQuoteCache(entry, false, false).short, limit)
	case InferCatalogKindTee:
		burst.window = min(use.measured, limit)
	default:
		return nil
	}
	if use.root != (Id{}) && !now.Before(use.last) && now.Sub(use.last) < burst.window && now.Sub(use.first) < limit && use.salt != "" {
		burst.salt, burst.root = use.salt, use.root
	}
	return burst
}

// Observe only real admissions whose provider reported usage. An older
// request finishing last cannot extend a newer one or undo invalidation.
func (self *harnessCacheBurst) used(call *InferCall, start time.Time, usage *InferUsage, count int) {
	if self == nil || count <= 0 || call == nil || call.Entry == nil || call.Entry.Remote == nil || call.Name != self.key.model || call.Entry.Remote.ProviderModelId != self.key.providerModel || call.Policy != self.key.policy || !call.Policy.Current(start) || usage == nil || usage.InputTokens == 0 || usage.CachedTokens > usage.InputTokens || self.salt == "" {
		return
	}
	table := self.table
	table.lock.Lock()
	defer table.lock.Unlock()
	if table.active == nil {
		table.active = make(map[harnessCacheBurstKey]harnessCacheUse)
	}
	use, seen := table.active[self.key]
	if !seen && len(table.active) >= count {
		var oldest harnessCacheBurstKey
		var first time.Time
		for k, entry := range table.active {
			if first.IsZero() || entry.last.Before(first) {
				oldest, first = k, entry.last
			}
		}
		delete(table.active, oldest)
	}
	if seen && !start.After(use.last) {
		return
	}
	if use.root != self.root {
		use = harnessCacheUse{root: self.root, salt: self.salt, first: start}
	} else if self.kind == InferCatalogKindTee {
		if usage.CachedTokens > 0 {
			use.measured = min(self.limit, max(use.measured, start.Sub(use.last)))
		} else {
			use.measured = 0
		}
	}
	use.last = start
	table.active[self.key] = use
}
