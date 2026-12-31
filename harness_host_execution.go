//go:build !ios_extension && !sidecar_http

// Capacity sits below authorization. Only an already permitted execution
// can request space. A lease cannot turn a local call into a shell command.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"runtime/metrics"
	"slices"
	"sync"
	"time"
)

// A local lease pins the exact execution authority and the run's origin.
// A remote dispatch must instead resolve its own eligible target list.
func (self *harnessAgent) localLease(ctx context.Context, work harnessHostWork) (*harnessHostLease, error) {
	if self == nil || self.harness == nil {
		return nil, nil
	}
	pool := self.harness.hostPool()
	if pool == nil {
		return nil, nil
	}
	watched := func() {}
	for id, source := range pool.sources {
		if source.Local {
			work.targets = []harnessHostTarget{{id: id}}
			if work.shell && (!source.Enclave || self.profile != HarnessProfileEnclave || self.harness.container == nil) {
				return nil, ErrHarnessToolOutsideProfile
			}
			if source.Phone && !self.harness.inForeground() {
				return nil, errors.New("host is in the background")
			}
			if source.Allowed(ctx) && !pool.measured(ctx, source) && ctx.Err() == nil {
				return nil, nil
			}
			watched = self.watchHold(&work, source)
			break
		}
	}
	defer watched()
	if len(work.targets) == 0 {
		return nil, errors.New("no active local host")
	}
	self.rankWork(&work)
	lease, err := self.harness.reserveHost(ctx, work)
	if err != nil {
		return nil, err
	}
	lease.startObservation()
	return lease, nil
}

// Name the agent the work is for, and rank it as that agent's own.
func (self *harnessAgent) rankWork(work *harnessHostWork) {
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
	if self.spec != nil && self.spec.helps {
		work.rank = harnessHostWider
	}
}

// Admits one call to the device's own model, whichever part of the agent makes it: a turn, the review of its result, a
// judge or a summary. A later agent's calls wait behind every first pass's at the engine, and no other call joins a
// first pass's where that would slow it (§35.15). A model served elsewhere needs no admission here and gets no lease.
func (self *harnessAgent) engineLease(ctx context.Context, selection *InferCatalogResolution) (context.Context, *harnessHostLease, error) {
	if selection.Entry.Kind != InferCatalogKindLocal || self.harness.hostPool() == nil {
		return ctx, nil, nil
	}
	lease, err := self.localLease(ctx, harnessHostWork{kind: "model/" + selection.Name, model: true, localEngine: true, quick: true, waiting: self.parent == nil,
		on: HarnessWait{Cause: HarnessWaitHost, Holds: HarnessWaitHoldsAgent, On: "local model host"}})
	if err != nil {
		return ctx, nil, err
	}
	if lease != nil && lease.request.work.rank.yields() {
		ctx = withInferLaterCall(ctx)
	}
	return ctx, lease, nil
}

// Reads the engine's speed from a call's own events on their way to receive.
func (self *harnessHostLease) observing(receive func(*InferEvent)) func(*InferEvent) {
	if self == nil {
		return receive
	}
	var last time.Time
	return func(event *InferEvent) {
		switch event.Kind {
		case InferEventText, InferEventReasoning, InferEventToolCallStart, InferEventToolCallArgs:
			at := self.pool.clock.Now()
			if last.IsZero() {
				self.firstToken(at)
			}
			last = at
		case InferEventUsage:
			self.generated(event.Usage, last)
		}
		receive(event)
	}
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
// invocation can be charged for the whole change in available RAM and in
// busy cores. What other programs took before it is not its own.
func (self *harnessHostLease) observeWithLock(sample HarnessHostSample) {
	if self.started.IsZero() || self.retained {
		return
	}
	if len(self.host.active) == 1 {
		self.peak = max(self.peak, self.initialFree-sample.Available)
		self.cpuSum += self.host.takenWithLock(self.pool.settings)
		self.cpuSamples++
	}
}

// Measure a kind this host never ran while its first runs go on, once they
// all ran for a whole interval. The next is then admitted by what these take
// and not only after they end, which a server or a watcher never does. What
// they take is what the sample shows less what other programs and the
// measured work are known to. Two such kinds at once can't be told apart
// and keep their margin.
func (self *HarnessHostPool) observeKindWithLock(host *harnessHost, now time.Time) {
	var kind string
	var leases []*harnessHostLease
	var known, before int64
	var load float64
	for lease := range host.active {
		work := lease.request.work
		if lease.retained || work.bounded || lease.started.IsZero() {
			continue
		}
		before = max(before, lease.initialFree)
		if memory, cpu := host.history[work.kind].measured(now, self.settings); memory > 0 {
			known += memory
			load += cpu
			continue
		}
		if kind != "" && kind != work.kind || now.Sub(lease.started) < self.settings.SampleInterval {
			return
		}
		kind = work.kind
		leases = append(leases, lease)
	}
	if len(leases) == 0 {
		return
	}
	count := len(leases)
	peak := (before - host.sample.Available - known) / int64(count)
	if peak <= 0 && known > 0 {
		// The measured work holds less than its peak now and hides them.
		return
	}
	peak = max(1, peak)
	cpu := max(0, host.takenWithLock(self.settings)-load) / float64(count)
	self.measureWithLock(host, kind, peak, cpu, false)
	for _, lease := range leases {
		lease.memory, lease.cpu = harnessHostIncrease(peak, self.settings.PeakMargin), cpu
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
	if !self.shared {
		// Another call's allocations are not this one's, and this process's
		// are not another host's. A run that ended alone and never showed
		// measured its kind too, as next to nothing.
		self.peak = max(1, self.peak)
		if self.host.source.Local {
			self.peak = max(self.peak, heap-self.initialHeap)
		}
	}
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
	if self.agent == nil || self.agent.harness.hostPool() == nil {
		return nil, nil
	}
	// The person waits on the agent they asked, so what its turn does goes on
	// where heat pauses everything else (§35.19).
	work := harnessHostWork{kind: self.toolName, short: true, bounded: true, waiting: self.agent.parent == nil,
		quick: self.job == nil || !self.job.sent(), on: HarnessWait{CallId: self.toolCallId}}
	if self.job != nil && self.job.sent() {
		// it waits for its room as a queued job, and holds up no turn
		work.held = self.job.hold
	}
	switch self.toolName {
	case "read", "ls", "grep", "find", "rg":
		work.restartable = tier == HarnessToolTierRead
	case "write", "edit":
		work.bytes = int64(len(args))
	case HarnessToolGit, HarnessToolJj:
	case harnessToolBash:
		work.kind = harnessCommandKind(args)
		work.shell = true
		work.short, work.bounded, work.waiting, work.quick = false, false, false, false
		work.threads = 1
		var named struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(args, &named) == nil {
			// §35.15's restartable job is a test shard
			work.restartable = harnessTestCommand(named.Command)
		}
		if self.job != nil {
			work.held = self.job.hold
		}
	default:
		return nil, nil
	}
	if self.job != nil && self.job.later {
		// what the person just said yes to they wait on, whichever pass it belongs to
		work.rank, work.waiting = harnessHostLater, work.waiting && self.parkedInvocation != (Id{})
	}
	return self.agent.localLease(ctx, work)
}

// A restartable read or test run has no outward effects. A platform pressure
// stop or first-pass preemption may authorize a fresh attempt. A command the
// kernel killed for memory is queued again with its figure raised (§35.15),
// so the attempts end where no host has that much.
func (self *HarnessCall) executeOnHost(ctx context.Context, tool HarnessTool, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	if err := self.crossAhead(ctx, tool, args); err != nil {
		return nil, err
	}
	yes := self.crossed
	started := false
	for {
		// an attempt made again is the same command, so its person's yes holds for it too, also one its tool asked for
		if self.agreed != nil {
			yes = self.agreed
		}
		self.crossed = yes
		lease, err := self.toolLease(ctx, self.tier, args)
		if placer, ok := tool.(harnessHostPlacer); ok {
			lease, err = placer.place(ctx, self, args)
		}
		if err != nil {
			return nil, err
		}
		if self.job != nil && !started {
			if err := self.job.begin(ctx); err != nil {
				lease.close()
				return nil, err
			}
			started = true
			// the job's agent, as its begin reads it: a call can be made with no agent of its own
			if began := self.job.agent.harness.callBegan; began != nil {
				began(ctx, self.toolName)
			}
		}
		killed := false
		result, err := func() (*HarnessToolResult, error) {
			execution := ctx
			if lease != nil {
				if lease.host.source.Local {
					// A command placed on another host has no known way to be
					// repeated, so losing that host's reports never stops it.
					execution = lease.ctx
				}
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
		if ctx.Err() == nil && (killed || lease != nil && lease.interrupted() && errors.Is(err, context.Canceled)) {
			if self.job != nil && lease.request.work.shell {
				self.job.requeue()
				started = false
			}
			continue
		}
		return result, err
	}
}

// The branch keeps its storage lease until the final workspace reference
// disappears, even after the child's last turn. Never release a parent copy.
// A copy can hold more than what was measured before it: the child's own
// branch, or what a parent's job wrote meanwhile. It is counted at what it
// holds, and keepCopy reports whether the volume still has its reserve.
func (self *harnessHostLease) keepCopy(used int64) bool {
	if self == nil {
		return true
	}
	self.pool.stateLock.Lock()
	defer self.pool.stateLock.Unlock()
	grown := self.request.work.bytes < used
	self.retained = true
	self.copiedAt = self.pool.clock.Now()
	self.request.work.bytes = used
	self.pool.changedWithLock()
	if !grown {
		return true
	}
	sample := self.host.sample
	i := slices.IndexFunc(sample.Volumes, func(volume HarnessHostVolume) bool { return volume.Name == self.volume })
	if i < 0 {
		return false
	}
	free := harnessHostRoom(sample.Volumes[i].Total, sample.Volumes[i].Free, self.pool.settings.StorageMargin)
	for lease := range self.host.active {
		if lease.volume == self.volume {
			free -= lease.unseenBytes(sample.At)
		}
	}
	return 0 <= free
}

// What the lease writes that a sample taken at does not show as used yet.
func (self *harnessHostLease) unseenBytes(at time.Time) int64 {
	if self.retained && at.After(self.copiedAt) {
		return 0
	}
	return self.request.work.bytes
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

// A child's copy of its parent's tree. The daemon clones it itself, within the caps its git tool has, so it starts
// beside a model call or a command whatever is known of their memory; storage and writer limits still hold it.
func harnessWorkspaceCopyWork(size int64) harnessHostWork {
	return harnessHostWork{kind: "workspace copy", writer: true, bounded: true, bytes: size,
		on: HarnessWait{Cause: HarnessWaitHost, Holds: HarnessWaitHoldsAgent, On: "workspace copy"}}
}

// Measure the parent tree before copying (copyLease). Any failure releases
// the reservation with the new workspace's ordinary rollback path.
func (self *harnessAgent) admitParentBranches(ctx context.Context, parent *harnessAgent) error {
	// In the agents' image every agent works on the container's own files, and an attempt or a later item in the clone
	// its parent made for it: none has a second tree to fill.
	if parent.workspace.inContainer() || self.spec.attemptDir != "" || self.spec.itemDir != "" {
		return nil
	}
	if self.harness.hostPool() == nil {
		return self.copyParentBranches(ctx, parent)
	}
	// Only a clone is copied. Without one there is no copy to make room for,
	// nor to count among the host's writers while the child lives.
	if cloned, err := parent.workspace.holdsClone(); err != nil || !cloned {
		return err
	}
	lease, err := self.copyLease(ctx, parent)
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
	volume.end(started, actual)
	if len(self.branches) == 0 {
		// A repository with no remote or no commit was left where it is.
		lease.close()
		return nil
	}
	if !lease.keepCopy(actual) {
		return errors.New("workspace copy grew into its host's storage reserve")
	}
	return nil
}

// Room for a copy of the parent's tree, measured now. A launch that has to wait
// for room gives its keys up, so the parent's later calls go on (K-97), and
// claims the tree again for the copy once there is some. It holds no room while
// it waits for a call that writes the tree, which may need that room itself.
func (self *harnessAgent) copyLease(ctx context.Context, parent *harnessAgent) (*harnessHostLease, error) {
	claim := harnessKeyClaimOf(ctx, parent.id)
	for {
		// counted anew, since a copy past the reservation fails
		size, err := parent.workspace.Recount()
		if err != nil {
			return nil, err
		}
		work := harnessWorkspaceCopyWork(size)
		if claim != nil {
			work.held = claim.yield
		}
		lease, err := parent.localLease(ctx, work)
		if err != nil || !claim.isYielded() {
			return lease, err
		}
		lease.close()
		if err := claim.claimAgain(ctx, parent, []HarnessToolKey{harnessWorkspaceKey(".", false)}); err != nil {
			return nil, err
		}
		if err := self.takeMarks(ctx, parent); err != nil {
			return nil, err
		}
	}
}

// Give the agent the taint and marks another has by now, whose files it takes. A
// child started with those its parent had before its wait, and copies what the
// parent did since. A parent takes a child's with a later item's files.
func (self *harnessAgent) takeMarks(ctx context.Context, from *harnessAgent) error {
	marks, err := from.run.Marks()
	if err != nil {
		marks = harnessMarkAll
	}
	// The crossing of a mark the run already has was decided when it got it. A
	// write that failed then leaves the mark in memory alone.
	held := HarnessMark(0)
	if own, err := self.run.Marks(); err == nil {
		held = marks & own
	}
	if err := self.run.persistMarks(ctx, held); err != nil {
		return err
	}
	if err := self.run.Mark(ctx, marks&^held); err != nil {
		return err
	}
	if !from.run.Tainted() {
		return nil
	}
	if file, err := self.run.runs.Get(self.run.Id()); err == nil && file != nil && file.Tainted {
		return nil
	}
	return self.run.Taint(ctx, RunTaintUntrustedData)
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
