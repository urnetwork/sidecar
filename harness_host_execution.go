//go:build !ios_extension && !sidecar_http

// Capacity sits below authorization. Only an already permitted execution
// can request space. A lease cannot turn a local call into a shell command.
package sidecar

import (
	"context"
	"errors"
	"runtime/metrics"
	"sync"
	"time"
)

// A local lease pins the exact execution authority and the run's origin.
// A remote dispatch must instead resolve its own eligible target list.
func (self *harnessAgent) localLease(ctx context.Context, work harnessHostWork) (*harnessHostLease, error) {
	if self == nil || self.harness == nil || self.harness.hosts == nil {
		return nil, nil
	}
	pool := self.harness.hosts
	for id, source := range pool.sources {
		if source.Local {
			work.targets = []harnessHostTarget{{id: id}}
			if work.shell && (!source.Enclave || self.profile != HarnessProfileEnclave || self.harness.container == nil) {
				return nil, ErrHarnessToolOutsideProfile
			}
			if source.Phone && !self.harness.inForeground() {
				return nil, errors.New("host is in the background")
			}
			break
		}
	}
	if len(work.targets) == 0 {
		return nil, errors.New("no active local host")
	}
	if work.on.RunId == (Id{}) {
		work.on.RunId = self.run.Id()
	}
	if work.on.AgentId == (Id{}) {
		work.on.AgentId = self.id
	}
	if work.on.Holds == "" {
		work.on.Holds = HarnessWaitHoldsCall
	}
	rank := self.workRank()
	work.critical = rank.critical
	if rank.later && work.rank < harnessHostLater {
		work.rank = harnessHostLater
	}
	lease, err := self.harness.reserveHost(ctx, work)
	if err != nil {
		return nil, err
	}
	lease.startObservation()
	return lease, nil
}

// Read the live heap via the runtime's non-stopping counters. This keeps a
// floor for native work between host samples without inventing a declared size.
func harnessHostHeap() int64 {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(sample)
	return int64(sample[0].Value.Uint64())
}

// The observation is private to a single dispatch. Neither the model
// nor its arguments can set measured peaks.
func (self *harnessHostLease) startObservation() {
	heap := harnessHostHeap()
	self.pool.stateLock.Lock()
	defer self.pool.stateLock.Unlock()
	self.initialHeap = heap
	self.initialFree = self.host.sample.Available
	self.started = self.pool.clock.Now()
}

// Keep the observed peak while the call is active. Only an isolated
// invocation can be charged for the whole change in available RAM.
func (self *harnessHostLease) observeWithLock(sample HarnessHostSample) {
	if self.started.IsZero() || self.retained {
		return
	}
	if len(self.host.active) == 1 {
		self.peak = max(self.peak, self.initialFree-sample.Available)
		self.cpuSum += sample.Load * sample.cores(self.pool.settings)
		self.cpuSamples++
	}
}

// Count native allocation, host samples and the verified execution
// measurement. A missing measurement does not imply zero-cost capacity.
func (self *harnessHostLease) completed(oom bool) {
	if self == nil {
		return
	}
	defer self.close()
	heap := harnessHostHeap()
	self.pool.stateLock.Lock()
	if self.started.IsZero() {
		self.pool.stateLock.Unlock()
		return
	}
	self.peak = max(self.peak, heap-self.initialHeap)
	peak := self.peak
	cpu := self.cpuSum / float64(max(1, self.cpuSamples))
	// The success path releases capacity before the tool batch. Its
	// deferred cleanup must not account for the following work a second time.
	self.started = time.Time{}
	if (peak > 0 || oom) && self.pool.hosts[self.host.source.SidecarId] == self.host {
		kind := self.request.work.kind
		self.pool.measureWithLock(self.host, kind, peak, cpu, oom)
		history := self.host.history[kind]
		if now := self.pool.clock.Now(); oom && history.raised <= self.memory {
			// What it was admitted with was a guess, or an earlier raise.
			history.raise(self.memory, now, self.pool.settings)
		}
	}
	self.pool.stateLock.Unlock()
}

// Include only the bounded native workspace tools and the already
// approved enclave execution. Parent/child and person waits hold no capacity.
func (self *HarnessCall) toolLease(ctx context.Context, tier string, args []byte) (*harnessHostLease, error) {
	if self.agent == nil || self.agent.harness.hosts == nil {
		return nil, nil
	}
	work := harnessHostWork{kind: self.toolName, short: true, on: HarnessWait{CallId: self.toolCallId}}
	switch self.toolName {
	case "read", "ls", "grep", "find", "rg":
		work.restartable = tier == HarnessToolTierRead
	case "write", "edit":
		work.bytes = int64(len(args))
	case HarnessToolGit:
	case harnessToolBash:
		work.kind = harnessCommandKind(args)
		work.shell = true
		work.short = false
		work.threads = 1
	default:
		return nil, nil
	}
	if self.job != nil && self.job.later {
		work.rank = harnessHostLater
	}
	return self.agent.localLease(ctx, work)
}

// A restartable read has no outward effects. A platform pressure stop
// or first-pass preemption may authorize a fresh attempt. A command the
// kernel killed for memory is queued again with its figure raised (§35.15),
// so the attempts end where no host has that much.
func (self *HarnessCall) executeOnHost(ctx context.Context, tool HarnessTool, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	started := false
	for {
		lease, err := self.toolLease(ctx, self.tier, args)
		if err != nil {
			return nil, err
		}
		if self.job != nil && !started {
			if err := self.job.begin(ctx); err != nil {
				lease.close()
				return nil, err
			}
			started = true
		}
		killed := false
		result, err := func() (*HarnessToolResult, error) {
			execution := ctx
			if lease != nil {
				execution = lease.ctx
				defer func() {
					peak, oom := self.memoryKill.take()
					lease.observeKill(peak, oom)
					lease.completed(oom)
					killed = oom
				}()
			}
			observed, done := harnessObserveToolWork(execution, self)
			defer done()
			var result *HarnessToolResult
			var err error
			harnessPriorityWorker(lease.priority(), func() {
				result, err = tool.Execute(harnessCallContext(observed, self), self.toolCallId, args, update)
			})
			return result, err
		}()
		if killed && ctx.Err() == nil {
			continue
		}
		if lease != nil && lease.interrupted() && ctx.Err() == nil && errors.Is(err, context.Canceled) {
			continue
		}
		return result, err
	}
}

// The branch keeps its storage lease until the final workspace reference
// disappears, even after the child's last turn. Never release a parent copy.
func (self *harnessHostLease) keepCopy(used int64) {
	if self == nil {
		return
	}
	self.pool.stateLock.Lock()
	defer self.pool.stateLock.Unlock()
	self.retained = true
	self.copiedAt = self.pool.clock.Now()
	self.request.work.bytes = used
	self.pool.changedWithLock()
}

// Include local engine latency in the next admission. Only first-pass
// observations in the absence of contending work establish its baseline.
func (self *harnessHostLease) firstToken(at time.Time) {
	if self == nil || self.request.work.rank != harnessHostFirst {
		return
	}
	self.pool.stateLock.Lock()
	defer self.pool.stateLock.Unlock()
	elapsed := at.Sub(self.started)
	if elapsed <= 0 || !self.firstPending || self.started.IsZero() {
		return
	}
	self.firstPending = false
	self.firstAt = at
	self.host.sample.FirstToken = elapsed
	kind := self.request.work.kind
	history := self.host.history[kind]
	if history == nil {
		history = &harnessHostHistory{}
		self.host.history[kind] = history
	}
	baseline := history.soloFirst
	if baseline == 0 {
		baseline = self.host.sample.SoloFirstToken
	}
	self.slowFirst = baseline > 0 && float64(elapsed) > float64(baseline)*(1+self.pool.settings.EngineSlowdown)
	if !self.shared {
		history.soloFirst = elapsed
		self.host.sample.SoloFirstToken = elapsed
	}
	self.pool.changedWithLock()
}

// Compare output speed using this completed first pass's actual token
// count and generation interval. A startup measurement alone cannot clear
// a slowdown while sharing. Only a fresh isolated stream can do that.
func (self *harnessHostLease) generated(usage *InferUsage, last time.Time) {
	if self == nil || usage == nil || usage.OutputTokens <= 1 || self.request.work.rank != harnessHostFirst {
		return
	}
	self.pool.stateLock.Lock()
	defer self.pool.stateLock.Unlock()
	if self.firstAt.IsZero() || !last.After(self.firstAt) || self.started.IsZero() {
		return
	}
	history := self.host.history[self.request.work.kind]
	speed := float64(usage.OutputTokens-1) / last.Sub(self.firstAt).Seconds()
	if !self.shared {
		history.soloTokensPerSecond = speed
		history.slowSharing = false
	} else if history.soloTokensPerSecond > speed*(1+self.pool.settings.EngineSlowdown) {
		history.slowSharing = true
	}
	self.pool.changedWithLock()
}

// Measure the parent tree before copying. Any failure releases the
// reservation with the new workspace's ordinary rollback path.
func (self *harnessAgent) admitParentBranches(ctx context.Context, parent *harnessAgent) error {
	if self.harness.hosts == nil {
		return self.copyParentBranches(ctx, parent)
	}
	size, err := parent.workspace.Usage()
	if err != nil {
		return err
	}
	lease, err := parent.localLease(ctx, harnessHostWork{kind: "workspace copy", writer: true, bytes: size,
		on: HarnessWait{Cause: HarnessWaitHost, Holds: HarnessWaitHoldsAgent, On: "workspace copy"}})
	if err != nil {
		return err
	}
	self.workspaceRef.storage = lease
	volume := self.harness.workspaceArgs().volume
	started := volume.begin()
	harnessPriorityWorker(lease.priority(), func() { err = self.copyParentBranches(ctx, parent) })
	if err != nil {
		return err
	}
	actual, err := self.workspace.Usage()
	if err != nil {
		return err
	}
	if actual > size {
		return errors.New("workspace grew past its storage reservation")
	}
	volume.end(started, actual)
	lease.keepCopy(actual)
	return nil
}

// What the kernel did to a call's own processes. The container reports it
// before the call returns, and the lease takes it once.
type harnessMemoryKill struct {
	stateLock sync.Mutex
	killed    bool
	peak      int64
}

// Record a kill of any process the call started.
func (self *harnessMemoryKill) set(peak int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.killed = true
	self.peak = max(self.peak, peak)
}

// The most memory the killed processes held, and whether there was a kill.
func (self *harnessMemoryKill) take() (int64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	peak, killed := self.peak, self.killed
	self.peak, self.killed = 0, false
	return peak, killed
}

// A killed job's own count holds even where it did not run alone.
func (self *harnessHostLease) observeKill(peak int64, killed bool) {
	if !killed {
		return
	}
	self.pool.stateLock.Lock()
	defer self.pool.stateLock.Unlock()
	self.peak = max(self.peak, peak)
}
