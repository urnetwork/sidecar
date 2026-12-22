//go:build !ios_extension && !sidecar_http

// A paused agent can renew a measured direct prefix, never its transcript.
// An active wait owns the renewal, not a durable task or a background loop.
package sidecar

import (
	"context"
	"slices"
	"sync"
	"time"
)

// A successful primary direct call contributes at most one renewal series.
// Only the already checked, stable system prefix and tool declarations survive.
type harnessCacheHead struct {
	key       inferCacheHead
	start     time.Time
	expires   time.Time
	quote     inferCacheQuote
	selection InferCatalogResolution
	policy    *ComputePolicy
	request   InferRequest
	cancel    context.CancelFunc
	used      bool
	// Set where the head outlives its run, which ended with a call parked: canceled by the run's next call or its close.
	parked context.Context
}

// Capture the prefix before a provider can change its short-lived copy.
// Keep a new message slice with no spare capacity into the conversation.
// A program opening, alternate, one-shot or shared gateway has no such copy.
func (self *inferCacheFanout) candidate(call *InferCall) *harnessCacheHead {
	if call == nil || call.Request == nil || call.Policy == nil || !call.Policy.Current(self.clock.Now()) {
		return nil
	}
	req := call.Request
	quote := inferQuoteCache(call.Entry, false, false)
	if !quote.renews || quote.short <= 0 || quote.read >= quote.write || req.RunId == nil || req.AgentId == nil ||
		*req.RunId == (Id{}) || *req.AgentId == (Id{}) || req.cacheTaskType == "" || req.cacheProgramId != (Id{}) ||
		req.cacheOneShot || req.cachePing != nil || req.alternate != nil || req.Binding != nil || req.gatewayForm != "" ||
		req.cacheBypassFanout || req.Model != call.Name {
		return nil
	}
	key, ok := self.head(call, 0)
	if !ok || key.conversation != "" {
		return nil
	}
	prefix := []*InferMessage{}
	for _, message := range req.Messages {
		if message == nil || message.Role != InferRoleSystem {
			break
		}
		if message.ToolCallId != "" || len(message.ToolCalls) != 0 || message.Reasoning != "" || message.cacheSummary {
			return nil
		}
		for _, part := range message.Parts {
			if part == nil || part.Kind != InferPartText || len(part.Data) != 0 {
				return nil
			}
		}
		prefix = append(prefix, message)
	}
	if len(prefix) == 0 {
		return nil
	}
	runId, agentId, affinity := *req.RunId, *req.AgentId, *req.affinity
	prefix = append(prefix, &InferMessage{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "."}}})
	request := InferRequest{
		Model: call.Name, Reasoning: req.Reasoning, Messages: prefix, Tools: slices.Clone(req.Tools), ToolChoice: "none", MaxOutput: 1,
		RunId: &runId, AgentId: &agentId, Budget: req.Budget, billingAgentId: req.billingAgentId, affinity: &affinity,
		allowedTools: slices.Clone(req.allowedTools), cacheTaskType: req.cacheTaskType, cacheBypassFanout: true,
	}
	return &harnessCacheHead{key: key, quote: quote, policy: call.Policy, request: request,
		selection: InferCatalogResolution{Name: call.Name, Entry: call.Entry.clone(), Effort: call.Effort}}
}

// The ordinary router checks the selection, price, egress and disclosure.
// Recheck the setting and exact redacted prefix before consuming admission.
func (self *harnessCacheHead) admitted(ctx context.Context, router *inferRouter, call *InferCall) bool {
	if router.cacheLonger == nil || router.fanout == nil || ctx.Err() != nil || call.Policy == nil ||
		call.Policy.Version != self.policy.Version || !call.Policy.Current(router.fanout.clock.Now()) ||
		call.Request.cachePing != self || call.Request.ToolChoice != "none" || call.Request.MaxOutput != 1 ||
		call.Request.Binding != nil || call.Request.alternate != nil || call.Request.gatewayForm != "" ||
		call.Request.RunId == nil || *call.Request.RunId != *self.request.RunId || call.Request.AgentId == nil ||
		*call.Request.AgentId != *self.request.AgentId || inferQuoteCache(call.Entry, false, false) != self.quote {
		return false
	}
	key, ok := router.fanout.head(call, 0)
	return ok && key == self.key && router.cacheLonger(ctx) == HarnessCacheLongerAuto && ctx.Err() == nil && router.fanout.clock.Now().Before(self.expires)
}

// A new turn, close or cancellation invalidates any pending renewal.
func (self *harnessAgent) clearCacheHeadWithLock() {
	if head := self.warmHead; head != nil && head.cancel != nil {
		head.cancel()
	}
	self.warmHead = nil
}

// Marks the agent's next answer as coming. The answer to call once its head
// is kept, or once it is known to leave none.
func (self *harnessAgent) openAnswer() func() {
	answering := make(chan struct{})
	self.stateLock.Lock()
	self.answering = answering
	self.stateLock.Unlock()
	return sync.OnceFunc(func() {
		self.stateLock.Lock()
		if self.answering == answering {
			self.answering = nil
		}
		self.stateLock.Unlock()
		close(answering)
	})
}

// The run's head for one wait's series, which cancel ends, and the waits seen
// for cause so far. Nil where the run holds none that is still unused.
func (self *harnessAgent) takeCacheHeadWithLock(runId Id, cause HarnessWaitCause, cancel context.CancelFunc) (*harnessCacheHead, []time.Duration) {
	head := self.warmHead
	if head == nil || head.used || runId != *head.request.RunId || !self.running || self.closed || self.pendingModel != "" {
		return nil, nil
	}
	head.used, head.cancel = true, cancel
	return head, slices.Clone(self.cacheWaits[cause])
}

// A provider must have reported an actual read or short write. A price or
// an unverified prompt length alone is insufficient.
func (self *harnessAgent) keepCacheHead(head *harnessCacheHead, usage *InferUsage) {
	if head == nil || head.start.IsZero() || usage == nil || usage.CacheWriteLongTokens != 0 ||
		usage.InputTokens == 0 || usage.CachedTokens > usage.InputTokens || usage.CacheWriteTokens > usage.InputTokens-usage.CachedTokens ||
		usage.CachedTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.running && !self.closed && self.run != nil && *head.request.RunId == self.run.Id() && *head.request.AgentId == self.id &&
		head.selection.Name == self.model && self.pendingModel == "" {
		self.warmHead = head
	}
}

// Estimate the chance of resuming before the next expiry, conditional on
// having waited this long. Outside the observed tail no new purchase pays.
func (self *harnessCacheHead) chances(now time.Time, gaps []time.Duration) inferCacheFrequency {
	if len(gaps) == 0 {
		return self.policy.cachePrior(now, self.request.cacheTaskType, true)
	}
	elapsed := now.Sub(self.start)
	var result inferCacheFrequency
	for _, gap := range gaps {
		if gap > elapsed {
			result.observations++
			if gap-elapsed < self.quote.short {
				result.uses++
			}
		}
	}
	return result
}

// Only an agent waiting on its own work may spend. A timeout for an
// unknown answer or job is an upper bound, not an estimate of duration.
// Other work can invalidate the head while a single approval is parked.
// A read such as job_wait starts while the answer that asks for it still
// comes, so its series begins with the head that answer leaves.
// A parked call's approval holds nobody while its run goes on, so its wait
// leaves the head to the run, whose end hands it to renewWhileParked.
func (self *Harness) renewWhileWaiting(ctx context.Context, wait *HarnessWait) func(bool) {
	if wait.RunId == (Id{}) || wait.AgentId == (Id{}) || wait.Row != "K-24" && wait.Row != "K-18" && wait.Row != "K-95" && wait.Cause != HarnessWaitApproval {
		return nil
	}
	if wait.Cause == HarnessWaitApproval && ctx.Value(harnessParkedDeadlineKey{}) != nil {
		return nil
	}
	current, _ := self.Agent(wait.AgentId)
	agent, ok := current.(*harnessAgent)
	if !ok || agent == nil {
		return nil
	}
	router := self.renewalRouter()
	if router == nil {
		return nil
	}
	child, cancel := context.WithCancel(ctx)
	agent.stateLock.Lock()
	head, gaps := agent.takeCacheHeadWithLock(wait.RunId, wait.Cause, cancel)
	answering := agent.answering
	agent.stateLock.Unlock()
	if head == nil && answering == nil {
		cancel()
		return nil
	}
	var work sync.WaitGroup
	work.Go(func() {
		if head == nil {
			select {
			case <-answering:
			case <-child.Done():
				return
			}
			agent.stateLock.Lock()
			head, gaps = agent.takeCacheHeadWithLock(wait.RunId, wait.Cause, cancel)
			agent.stateLock.Unlock()
			if head == nil {
				return
			}
		}
		if wait.Cause == HarnessWaitJob && !wait.Deadline.IsZero() && head.quote.pings(wait.Deadline.Sub(head.start)) == 0 {
			return
		}
		active := func(child context.Context) bool {
			if child.Err() != nil || !head.policy.Current(self.clock.Now()) || !wait.Deadline.IsZero() && !self.clock.Now().Before(wait.Deadline) {
				return false
			}
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			return agent.running && !agent.closed && agent.warmHead == head && agent.model == head.selection.Name && agent.pendingModel == ""
		}
		self.cacheRenewal(router, agent, head, gaps, active).run(child)
	})
	return func(resumed bool) {
		cancel()
		work.Wait()
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		if !resumed || head == nil || agent.warmHead != head || ctx.Err() != nil {
			return
		}
		agent.noteCacheWaitWithLock(wait.Cause, self.clock.Now().Sub(head.start), router.fanout.settings.GapCount)
	}
}

// The router whose measured heads this Harness may renew, or nil.
func (self *Harness) renewalRouter() *inferRouter {
	router := self.turnRouter()
	if router == nil || router.fanout == nil || router.fanout.settings.GapCount <= 0 || router.cacheLonger == nil {
		return nil
	}
	return router
}

// One wait's series on head, by the waits this agent has seen, else the policy's prior.
func (self *Harness) cacheRenewal(router *inferRouter, agent *harnessAgent, head *harnessCacheHead, gaps []time.Duration,
	active func(context.Context) bool) *inferCacheRenewal {
	return &inferCacheRenewal{clock: self.clock, start: head.start, quote: head.quote, enabled: active,
		chances: func(now time.Time, sent uint64) inferCacheFrequency { return head.chances(now, gaps) },
		send: func(child context.Context, expires time.Time) bool {
			if !active(child) || router.cacheLonger(child) != HarnessCacheLongerAuto || !self.clock.Now().Before(expires) {
				return false
			}
			// The exact expiry travels only with this renewal. A late receipt
			// cannot change the dispatch ceiling on an earlier request.
			ping := *head
			ping.expires = expires
			return agent.renewCacheHead(child, &ping)
		}}
}

// Keeps how long a wait of cause held the agent, start to start, as later waits' odds.
func (self *harnessAgent) noteCacheWaitWithLock(cause HarnessWaitCause, observed time.Duration, count int) {
	if observed <= 0 {
		return
	}
	if self.cacheWaits == nil {
		self.cacheWaits = make(map[HarnessWaitCause][]time.Duration)
	}
	gaps := append(slices.Clone(self.cacheWaits[cause]), observed)
	self.cacheWaits[cause] = gaps[max(0, len(gaps)-count):]
}

// A run can end with calls still parked for its person, whose decision resumes it (Q-PAR-8). The wait is the run's, as
// an approval that holds the agent is, so its last head outlives the turn and is renewed while the odds pay. The next
// call of the run, a close or the last parked approval's end stops it. Answers the head to renew, taken as the run
// settles; every other head ends with its run.
func (self *harnessAgent) keepParkedHeadWithLock(parked bool) *harnessCacheHead {
	head := self.warmHead
	if !parked || head == nil || head.used || self.closed || self.pendingModel != "" || self.lastStopReason != HarnessStopEnded {
		self.clearCacheHeadWithLock()
		return nil
	}
	head.used = true
	head.parked, head.cancel = context.WithCancel(self.lifeCtx)
	return head
}

// Renews head while a call of the settled run waits on an approval.
func (self *Harness) renewWhileParked(agent *harnessAgent, head *harnessCacheHead) {
	ctx := head.parked
	defer head.cancel()
	router := self.renewalRouter()
	if router == nil {
		return
	}
	gaps := func() []time.Duration {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		return slices.Clone(agent.cacheWaits[HarnessWaitApproval])
	}()
	active := func(child context.Context) bool {
		if child.Err() != nil || !head.policy.Current(self.clock.Now()) || !self.parked.waitsForApproval(agent) ||
			agent.lease != nil && !agent.sessionHeld(child) {
			return false
		}
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		return !agent.closed && agent.warmHead == head && agent.model == head.selection.Name && agent.pendingModel == ""
	}
	self.cacheRenewal(router, agent, head, gaps, active).run(ctx)
	// the run's next call ends the wait, however long after the last renewal
	<-ctx.Done()
	if agent.lifeCtx.Err() != nil || self.parked.waitsForApproval(agent) {
		return
	}
	agent.stateLock.Lock()
	defer agent.stateLock.Unlock()
	agent.noteCacheWaitWithLock(HarnessWaitApproval, self.clock.Now().Sub(head.start), router.fanout.settings.GapCount)
}

// An ordinary checked dispatch, including K-6, live masking, a fresh
// hold and late provider settlement. Never deliver a delta or run a tool.
func (self *harnessAgent) renewCacheHead(ctx context.Context, head *harnessCacheHead) bool {
	selection := &head.selection
	if _, ok := self.harness.router.(harnessSelectionRouter); !ok || ctx.Err() != nil {
		return false
	}
	hold, refused := self.admitRunBudget(selection)
	if refused != nil {
		return false
	}
	call := head.request
	call.cachePing = head
	call.turnCharge = &inferTurnCharge{}
	var started, hit, ended, tool bool
	var failure *InferError
	receive := func(event *InferEvent) {
		switch event.Kind {
		case InferEventStart:
			started = true
		case InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd:
			tool = true
		case InferEventUsage:
			hit = event.Usage != nil && event.Usage.CachedTokens > 0 && event.Usage.CachedTokens <= event.Usage.InputTokens
		case InferEventError:
			failure = event.Error
			if failure == nil {
				failure = newInferError(InferErrorEngineFailed, "the renewal did not finish")
			}
		case InferEventEnd:
			ended = true
		}
	}
	err := self.inferWithObservedWork(inferCheckWithoutAsking(ctx), &call, selection, "keeping the prompt cached", "K-6", receive, nil)
	if err != nil {
		hold.release()
		return false
	}
	call.turnCharge.discard(func(usage *InferUsage) {
		hold.end(usage, failure, started)
		if usage != nil {
			spent := self.countUsage(usage, false)
			self.emitResponseUsage(selection.Name, &harnessResponseUsage{Call: usage, RunNanoUsd: spent}, nil)
		}
	})
	return ctx.Err() == nil && started && hit && ended && !tool && failure == nil
}
