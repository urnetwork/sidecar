//go:build !ios_extension && !sidecar_http

// The Harness's cache miss labels (DESIGN-SECOND-PASS.md entry 25 §50.5, D-CACHE-23; infer_cache_miss.go): each agent
// keeps one labeler for its main turn calls, which compares each call's sent bytes with the last call's, and the
// planned breaks noted since its last call, which name a moved byte's cause:
//
//	compaction      a compaction took effect (compactIfDue, compact)
//	clearing        a context edit took effect (applyContextEdit)
//	tool_load       a tool load journaled the run's new tools (admitToolsLoad)
//	model_change    the run moved to another model (changeSelection, from applyPendingModel)
//	setting_change  a policy refresh moved the run to another mode on the same model, or the run changed only its
//	                model's effort (changeSelection; harness_cache_affinity.go)
//	redaction       the live check gave a message already sent other text, a value confirmed since becoming its marker
//	                (noteRedactedHistory, harness_cache_redaction.go)
//
// A call's label rides on its usage: the assistant message's sidecarUsage member journals it in the run's record on
// the device, and the usage event shows it, the latest a run's usage shows. Nothing of it leaves the device. A reopened
// run starts with no last call, so its first call is labeled by nothing. The compaction's own summary call is not
// labeled: it is a fork of the agent's request (D-CACHE-22), and the main call after it compares with the main call
// before.
//
// Every field is the agent's, under its stateLock.

package sidecar

import (
	"context"
	"slices"
)

// An agent's labeler and the breaks noted since its last call.
type harnessCacheMissState struct {
	labeler *InferCacheMissLabeler
	breaks  []InferCacheBreak
	// the last main call's messages, which find a redaction of what was already sent
	sent []harnessSentMessage
}

// Notes a planned break for the next call's label, once a type.
func (self *harnessAgent) noteCacheBreakWithLock(kind InferCacheBreak) {
	if !slices.Contains(self.cacheMiss.breaks, kind) {
		self.cacheMiss.breaks = append(self.cacheMiss.breaks, kind)
	}
}

// noteCacheBreakWithLock under the agent's lock.
func (self *harnessAgent) noteCacheBreak(kind InferCacheBreak) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.noteCacheBreakWithLock(kind)
}

// ctx watching the bytes the call under it sends, and the watch.
func harnessWatchCacheBody(ctx context.Context) (context.Context, *inferCacheBodyWatch) {
	watch := &inferCacheBodyWatch{}
	return inferWithCacheBodyWatch(ctx, watch), watch
}

// Labels a main call that reported usage against the agent's last, from the bytes watch saw it send, taking the breaks
// noted since; the label, nil for none, is set on usage. A call that reported no usage takes nothing, so the breaks
// wait for the call that does.
func (self *harnessAgent) labelCacheMiss(watch *inferCacheBodyWatch, usage *InferUsage) {
	if usage == nil {
		return
	}
	prefix := watch.prefix()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.cacheMiss.labeler == nil {
		self.cacheMiss.labeler = NewInferCacheMissLabeler(self.harness.settings.CacheMiss)
	}
	breaks := self.cacheMiss.breaks
	self.cacheMiss.breaks = nil
	usage.CacheMiss = self.cacheMiss.labeler.Observe(prefix, breaks, usage)
}
