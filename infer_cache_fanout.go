//go:build !ios_extension && !sidecar_http

// The router sends the first request immediately. Concurrent calls with
// the same current model, run, conversation and head wait only for its
// first token. Each still needs its own admission and accounting.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"time"
)

// A bounded wait before fan-out, K-140 (§50.7).
type InferCacheFanoutSettings struct {
	// Shortest shared prefix worth warming, in estimated tokens.
	MinPrefixTokens int64
	// Upper bound when the catalog's measured p95 is slower or unavailable.
	MaxFirstTokenWait time.Duration
	// Upper bound on distinct active heads. Overflow proceeds at once.
	ActiveHeadCount int
	// Start-to-start observations kept for one head.
	GapCount int
	// Bytes per estimated token when no tokenizer supplied a count.
	TokenEstimateByteCount int
}

// The release's cache warming limits.
func DefaultInferCacheFanoutSettings() *InferCacheFanoutSettings {
	return &InferCacheFanoutSettings{MinPrefixTokens: 4096, MaxFirstTokenWait: 30 * time.Second, ActiveHeadCount: 1024, GapCount: 32, TokenEstimateByteCount: DefaultHarnessSettings().TokenEstimateByteCount}
}

// A digest avoids retaining a prompt while another call waits.
type inferCacheHead struct {
	program       bool
	run           Id
	conversation  string
	model         string
	providerModel string
	prefix        [sha256.Size]byte
}

// Each head has one shared cutoff measured from the first request.
type inferCacheWarm struct {
	done  chan struct{}
	limit time.Duration
	start time.Time
}

// Active calls, local to this device and router. Never wait holding the
// table lock. A late token from an earlier generation cannot release a new one.
type inferCacheFanout struct {
	settings InferCacheFanoutSettings
	clock    Clock
	lock     sync.Mutex
	active   map[inferCacheHead]*inferCacheWarm
	history  map[inferCacheHead]*inferCacheHistory
}

// Construct one wait table with the same clock as the router.
func newInferCacheFanout(settings *InferCacheFanoutSettings, clock Clock) *inferCacheFanout {
	if settings == nil {
		settings = DefaultInferCacheFanoutSettings()
	}
	return &inferCacheFanout{settings: *settings, clock: clockOrReal(clock), active: map[inferCacheHead]*inferCacheWarm{}, history: map[inferCacheHead]*inferCacheHistory{}}
}

// The shared prefix ends before variable user input. A model below its
// provider minimum, or a call without an owned affinity, has no wait.
func (self *inferCacheFanout) head(call *InferCall, minimum int64) (inferCacheHead, bool) {
	var key inferCacheHead
	if call == nil || call.Request == nil || call.Entry == nil || call.Entry.Remote == nil || call.Entry.Remote.Cache == nil || self.settings.TokenEstimateByteCount <= 0 {
		return key, false
	}
	request := call.Request
	affinity := request.cacheAffinity()
	if affinity == nil || affinity.RunId == (Id{}) {
		return key, false
	}
	n := 0
	for n < len(request.Messages) && request.Messages[n] != nil && request.Messages[n].Role == InferRoleSystem {
		n++
	}
	if request.cacheProgramId != (Id{}) {
		for n < len(request.Messages) && request.Messages[n] != nil && request.Messages[n].Role == InferRoleUser && request.Messages[n].cacheOpening {
			n++
		}
	}
	if n == 0 && len(request.Tools) == 0 {
		return key, false
	}
	raw, err := json.Marshal(struct {
		System []*InferMessage
		Tools  []*InferTool
	}{System: request.Messages[:n], Tools: request.Tools})
	if err != nil {
		return key, false
	}
	count := int64(len(raw) / self.settings.TokenEstimateByteCount)
	if affinity.HeadTokenCount > 0 {
		count = min(count, affinity.HeadTokenCount)
	}
	if count < max(minimum, call.Entry.Remote.Cache.MinPrefixTokens) {
		return key, false
	}
	return inferCacheHead{run: affinity.RunId, conversation: affinity.Conversation, model: call.Name, providerModel: call.Entry.Remote.ProviderModelId, prefix: sha256.Sum256(raw)}, true
}

// Join an in-flight first call, or start one. A cancelled follower does
// not release the others. The first timeout releases all of them.
func (self *inferCacheFanout) enter(ctx context.Context, call *InferCall, p95 time.Duration) (func(), error) {
	if self == nil || self.settings.MaxFirstTokenWait <= 0 || call != nil && call.Request != nil && call.Request.cacheBypassFanout {
		return nil, nil
	}
	key, ok := self.head(call, self.settings.MinPrefixTokens)
	if !ok {
		return nil, nil
	}
	now := self.clock.Now()
	self.lock.Lock()
	active := self.active[key]
	leader := active == nil
	if leader {
		if len(self.active) >= self.settings.ActiveHeadCount {
			self.lock.Unlock()
			return nil, nil
		}
		limit := self.settings.MaxFirstTokenWait
		if p95 > 0 {
			limit = min(limit, p95)
		}
		active = &inferCacheWarm{start: now, limit: limit, done: make(chan struct{})}
		self.active[key] = active
	}
	self.lock.Unlock()
	release := func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		if self.active[key] == active {
			delete(self.active, key)
			close(active.done)
		}
	}
	if leader {
		return release, nil
	}
	remaining := active.limit - self.clock.Now().Sub(active.start)
	if remaining <= 0 {
		release()
		return nil, ctx.Err()
	}
	if wait := call.Request.cacheWait; wait != nil {
		if err := wait(ctx, active.start.Add(active.limit), active.done, release); err != nil {
			return nil, err
		}
		return nil, ctx.Err()
	}
	stop := self.clock.AfterFunc(remaining, release)
	defer stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-active.done:
		return nil, ctx.Err()
	}
}

// The stream header, attestation and usage do not prove a readable entry.
func inferCacheFirstToken(event *InferEvent) bool {
	if event == nil {
		return false
	}
	switch event.Kind {
	case InferEventText, InferEventReasoning, InferEventToolCallStart, InferEventToolCallArgs:
		return inferEventEmitted(event) != nil
	}
	return false
}
