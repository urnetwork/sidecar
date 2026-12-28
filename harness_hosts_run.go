//go:build !ios_extension && !sidecar_http

// A reporting session belongs to the prompt, including its capacity
// waits. Each timer is tied to that session and cancelled at shutdown.
package sidecar

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"
)

// When this device's status is next written to the person's vault. All runs of a pool keep the one status: it is due
// at each run's start and end, and a WriteInterval after the last (DESIGN-COMPUTE §35.14). Runs that start or end
// within a sample interval of the last write share the next one, which any run that still reports makes with its next
// sample, and the last run to end writes at once. A write for each of them would tell a reader nothing more, and each
// is a push to the repo in which every launch claims its session.
type harnessHostStatus struct {
	stateLock sync.Mutex
	// How many runs report now.
	runCount int
	// A run started or ended since the last write, or that write failed.
	due bool
	// When a run last undertook a write, zero before the first.
	at time.Time
}

// Counts a run in. Its start makes the status due.
func (self *harnessHostStatus) enter() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runCount += 1
	self.due = true
}

// Counts a run out at now. Its end makes the status due for the runs that still report, and the last run is told to
// write it.
func (self *harnessHostStatus) leave(now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runCount -= 1
	if 0 < self.runCount {
		self.due = true
		return false
	}
	self.due, self.at = false, now
	return true
}

// Whether the run that reports at now writes the status, which no other then does until it is due again.
func (self *harnessHostStatus) take(now time.Time, settings HarnessHostSettings) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	since := now.Sub(self.at)
	if !self.at.IsZero() && since < settings.WriteInterval && (!self.due || since < settings.SampleInterval) {
		return false
	}
	self.due, self.at = false, now
	return true
}

// A run that undertook the write did not make it.
func (self *harnessHostStatus) missed() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.due = true
}

// The run keeps only the latest reports. These are native UI events,
// never a system message or a model-visible tool.
type harnessHostReporter struct {
	sampled   map[*harnessHostAttachment]bool
	stateLock sync.Mutex
	agent     *harnessAgent
	pool      *HarnessHostPool
	ctx       context.Context
	cancel    context.CancelFunc
	stop      func() bool
	workers   sync.WaitGroup
}

// Start with a synchronous measurement so callers do not race the first
// sample. Child launches borrow the active run's same host scheduler.
func (self *harnessAgent) reportHosts(ctx context.Context) func() {
	pool := self.harness.hostPool()
	if pool == nil {
		return func() {}
	}
	active, cancel := context.WithCancel(ctx)
	reporter := &harnessHostReporter{agent: self, pool: pool, ctx: active, cancel: cancel}
	unwatch := pool.watchPressure()
	pool.status.enter()
	reporter.tick()
	return func() {
		reporter.close()
		unwatch()
	}
}

// Capture a single generation. A callback closing the run cannot rearm it.
func (self *harnessHostReporter) tick() {
	if self.ctx.Err() != nil {
		return
	}
	pool := self.pool
	now := pool.clock.Now()
	save := pool.status.take(now, pool.settings)
	// The reporter may outlive multiple connections to the same device.
	for link := range self.sampled {
		if link.ctx.Err() != nil {
			delete(self.sampled, link)
		}
	}
	var samples []HarnessHostSample
	for _, source := range pool.sourceSnapshot() {
		if !self.needsHost(source) {
			continue
		}
		sample, err := pool.refresh(context.WithValue(self.ctx, harnessSchedulerAgent{}, self.agent), source, false)
		if sample != nil && source.Allowed(self.ctx) {
			samples = append(samples, sample.clone())
			if save && source.Local {
				save = false
				self.agent.harness.saveHost(self.ctx, pool, source, sample.clone())
			}
		}
		if err != nil && self.ctx.Err() == nil && self.agent.harness.log != nil {
			self.agent.harness.log.Warningf("[harness] host report unavailable: %v", err)
		}
	}
	if save {
		// A read of this machine that fails leaves its write due, and the next report makes it.
		pool.status.missed()
	}
	slices.SortFunc(samples, func(a, b HarnessHostSample) int { return slices.Compare(a.SidecarId[:], b.SidecarId[:]) })
	if self.ctx.Err() != nil {
		return
	}
	if len(samples) > 0 {
		run := self.agent.run.Id()
		idle := pool.idleReady(run, samples)
		_, _ = self.agent.harness.publishEvent(self.agent.id, newHarnessEventOf(HarnessEventHosts, "run", run, "hosts", samples, "idle_ready", idle), nil)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx.Err() != nil {
		return
	}
	self.workers.Add(1)
	self.stop = ClockAfterFuncAtAsync(pool.clock, now.Add(pool.settings.SampleInterval), func() {
		defer self.workers.Done()
		self.tick()
	})
}

// The last report cannot race an older write or leave a polling timer
// behind. Respect the agent's lifetime when its prompt has been stopped.
func (self *harnessHostReporter) close() {
	self.cancel()
	self.stateLock.Lock()
	if self.stop != nil && self.stop() {
		self.workers.Done()
	}
	self.stateLock.Unlock()
	self.workers.Wait()
	pool := self.pool
	if !pool.status.leave(pool.clock.Now()) {
		return
	}
	for _, source := range pool.sources {
		if source.Local && source.Save != nil && self.agent.lifeCtx != nil {
			sample, err := pool.refresh(self.agent.lifeCtx, source, false)
			if err != nil {
				pool.status.missed()
				continue
			}
			self.agent.harness.saveHost(context.WithoutCancel(self.agent.lifeCtx), pool, source, sample.clone())
		}
	}
}

// The vault's copy follows the run without holding it. A store that is slow
// or out of reach delays neither the prompt, the next report nor the run's
// end. Each write has one sample interval, and closing the Harness joins it.
// One that fails, or that ends with the run that made it, leaves the status
// due for the next report of any run.
func (self *Harness) saveHost(ctx context.Context, pool *HarnessHostPool, source HarnessHostSource, sample HarnessHostSample) {
	if !source.Local || source.Save == nil {
		return
	}
	self.hostSaves.Go(func() {
		write, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := ClockAfterFuncAtAsync(pool.clock, pool.clock.Now().Add(pool.settings.SampleInterval), cancel)
		defer stop()
		if !source.Allowed(write) {
			pool.status.missed()
			return
		}
		if err := source.Save(write, sample); err != nil {
			pool.status.missed()
			if ctx.Err() == nil && self.log != nil {
				self.log.Warningf("[harness] host status was not saved")
			}
		}
	})
}

// A detached copy with every sample validated, for the person only.
func (self *HarnessEvent) Hosts() []HarnessHostSample {
	var samples []HarnessHostSample
	if self.Type != HarnessEventHosts || !self.Decode("hosts", &samples) {
		return nil
	}
	seen := map[Id]bool{}
	for _, sample := range samples {
		if !sample.valid() || seen[sample.SidecarId] {
			return nil
		}
		seen[sample.SidecarId] = true
	}
	return samples
}

// Weight measured load by equivalent cores, never by number of hosts.
func harnessHostsLine(samples []HarnessHostSample, settings HarnessHostSettings) string {
	var used, total float64
	for _, sample := range samples {
		weight := sample.cores(settings)
		used += sample.Load * weight
		total += weight
	}
	if total <= 0 {
		return ""
	}
	label := "hosts"
	if len(samples) == 1 {
		label = "host"
	}
	return fmt.Sprintf("CPU %.0f%% on %d %s", math.Round(used*100/total), len(samples), label)
}

// Render an authenticated observation only beside its authorized samples.
// Missing or out-of-range values leave the ordinary load line intact.
func (self *HarnessEvent) hostsLine(settings HarnessHostSettings) string {
	samples := self.Hosts()
	base := harnessHostsLine(samples, settings)
	var idle int
	if base == "" || !self.Decode("idle_ready", &idle) || idle < 1 {
		return base
	}
	var logical int
	for _, sample := range samples {
		logical += min(math.MaxInt-logical, sample.Logical)
	}
	if idle > logical {
		return base
	}
	label := "cores"
	if idle == 1 {
		label = "core"
	}
	return fmt.Sprintf("%s · %d %s idle with work ready", base, idle, label)
}

// Sum only reachable sources which hold an active grant for this run.
func (self *HarnessHostPool) logicalCores() int {
	if self == nil {
		return 0
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	total := 0
	for _, host := range self.hosts {
		if host.reachable && now.Sub(host.sample.At) <= self.settings.MaximumAge {
			total += min(math.MaxInt-total, host.sample.Logical)
		}
	}
	return total
}

// Honor narrower caller backstops, including a caller who disabled jobs.
func (self *Harness) jobLimit() int {
	count := self.settings.JobConcurrentCount
	if pool := self.hostPool(); pool != nil && count == DefaultHarnessSettings().JobConcurrentCount {
		return max(count, pool.logicalCores())
	}
	return count
}

// A host a plan's steps may go to is read all through the run, since each fit
// plans with its capacity (D-DUE-15). Another link is read at admission, and
// then only while this run has work there. A second link gets a fresh read.
func (self *harnessHostReporter) needsHost(source HarnessHostSource) bool {
	if source.attachment == nil {
		return true
	}
	if source.attachment.ctx.Err() != nil {
		return false
	}
	if self.agent.run != nil && self.agent.run.Tainted() {
		// The host refuses a tainted run's request (QD-2069), and a refused
		// one would show it as out of reach to every other agent here.
		return false
	}
	if source.launch != nil {
		return source.takesStepsOf(self.agent)
	}
	if self.sampled == nil {
		self.sampled = map[*harnessHostAttachment]bool{}
	}
	if !self.sampled[source.attachment] {
		self.sampled[source.attachment] = true
		return true
	}
	pool := self.pool
	run := self.agent.run.Id()
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	host := pool.activeHostWithLock(source)
	if host == nil {
		return false
	}
	// A child the agent launched there by name holds no lease here.
	if slices.ContainsFunc(pool.links[source.SidecarId], func(link HarnessHostSource) bool {
		return link.run == run && link.attachment.ctx.Err() == nil
	}) {
		return true
	}
	for lease := range host.active {
		if lease.request.work.on.RunId == run {
			return true
		}
	}
	for _, request := range pool.queue {
		if request.work.on.RunId == run {
			for _, target := range request.work.targets {
				if target.id == source.SidecarId {
					return true
				}
			}
		}
	}
	return false
}
