//go:build !ios_extension && !sidecar_http

// A work request reserves capacity immediately before dispatch. It carries
// only targets the surrounding tool and data guards already authorized.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"
)

// The order ready work takes hosts in (§35.18). Later and speculative requests cannot jump a waiting first pass.
type harnessHostRank int

const (
	harnessHostFirst harnessHostRank = iota
	harnessHostCheck
	// wider tests of an open first pass, and attempts at its steps (harness_deadline_idle.go)
	harnessHostWider
	harnessHostLater
	harnessHostHelp
)

// Whether the work gives its room back to the first pass and its checks, and runs below the person's own.
func (self harnessHostRank) yields() bool { return harnessHostCheck < self }

// Whether the work only helps, so none of it runs at serious heat (§35.19).
func (self harnessHostRank) helps() bool { return self == harnessHostWider || self == harnessHostHelp }

// Transfer cost is determined by the native workspace and cache indexes.
// A pinned request has only its original host, even if another has space.
type harnessHostTarget struct {
	id       Id
	volume   string
	transfer int64
}

// No field comes from the model's claimed CPU or memory requirement.
type harnessHostWork struct {
	kind        string
	targets     []harnessHostTarget
	rank        harnessHostRank
	shell       bool
	writer      bool
	restartable bool
	critical    bool
	short       bool
	waiting     bool
	// A call its turn waits on: a turn of the model, or a tool of the
	// daemon's own. A command and a background job are long.
	quick bool
	// The model sent it to the background, so it is a long job to every
	// other call from its start, while its turn waits on it for a moment too.
	long        bool
	model       bool
	localEngine bool
	// Known to load its host's CPU before it was ever measured there.
	heavy     bool
	bytes     int64
	bandwidth int64
	threads   int
	readAhead int64
	// Takes room that is free now or none. It never waits, and nothing is
	// stopped to make room for it.
	optional bool
	// Asked at each look at the hosts, outside the scheduler's lock. Work that
	// may no longer go to any of them stops waiting. Nil always may.
	allowed func() bool
	// When it was first ready, for work that asks for a host again. Zero is now.
	since time.Time
	// The daemon's own call, whose memory its caps bound, so it needs no
	// measured peak to run beside other work.
	bounded bool
	// Called once, outside the scheduler's lock, before the first wait.
	held func() error
	on   HarnessWait
}

// Only the first pass's quick calls have a queue of their own (§35.13).
func (self *harnessHostWork) ownQueue() bool {
	return self.quick && !self.rank.yields()
}

// K-98 has one absolute deadline, including any number of sample changes.
type harnessHostRequest struct {
	work    harnessHostWork
	asked   time.Time
	until   time.Time
	ordinal uint64
	// The full host whose data it waits for under K-98, and what that host lacked. Zero before such a wait.
	holder Id
	lacked string
}

// A reservation stays live through a writer's cleanup, or the final
// response and observer measurements for a normal call.
type harnessHostLease struct {
	admitted    time.Time
	started     time.Time
	initialHeap int64
	initialFree int64
	peak        int64
	cpuSum      float64
	cpuSamples  int
	retained    bool
	// When a retained copy was complete. A later sample already counts it.
	copiedAt     time.Time
	firstPending bool
	firstAt      time.Time
	slowFirst    bool
	shared       bool
	pool         *HarnessHostPool
	host         *harnessHost
	request      *harnessHostRequest
	memory       int64
	cpu          float64
	volume       string
	ctx          context.Context
	cancel       context.CancelFunc
	stopped      bool
	once         sync.Once
}

// Drop all dimensions together, waking even smaller work behind a held request.
func (self *harnessHostLease) close() {
	if self == nil {
		return
	}
	self.once.Do(func() {
		self.pool.stateLock.Lock()
		delete(self.host.active, self)
		if self.stopped {
			self.host.giveBackWithLock(self)
		}
		self.pool.changedWithLock()
		self.pool.stateLock.Unlock()
		self.cancel()
	})
}

// A restart is explicit. Cancellation or a tool failure alone cannot repeat a write.
func (self *harnessHostLease) interrupted() bool {
	self.pool.stateLock.Lock()
	defer self.pool.stateLock.Unlock()
	return self.stopped
}

// Pressure interrupts the youngest restartable item. Tail work gets out
// of the way at serious heat. An ordinary busy CPU never interrupts a call.
func (self *harnessHost) brakeWithLock(pressure bool) []context.CancelFunc {
	var youngest *harnessHostLease
	var stop []context.CancelFunc
	for lease := range self.active {
		work := lease.request.work
		if !work.restartable || lease.stopped {
			continue
		}
		if self.sample.Thermal == "critical" && !work.waiting || self.sample.Thermal == "serious" && work.rank.helps() {
			lease.stopped = true
			stop = append(stop, lease.cancel)
		} else if pressure && (youngest == nil || lease.request.ordinal > youngest.request.ordinal) {
			youngest = lease
		}
	}
	if youngest != nil {
		youngest.stopped = true
		stop = append(stop, youngest.cancel)
	}
	return stop
}

// The platform pressure callback does not wait for the next periodic report.
func (self *HarnessHostPool) pressure(id Id, active bool) {
	self.stateLock.Lock()
	host := self.hosts[id]
	var stop []context.CancelFunc
	if host != nil && host.source.Local {
		self.pressureVersion++
	}
	if host != nil && host.sample.Pressure != active {
		host.sample.Pressure = active
		stop = host.brakeWithLock(active)
		self.changedWithLock()
	}
	self.stateLock.Unlock()
	for _, cancel := range stop {
		cancel()
	}
}

// A reservation's actual headroom is computed from the sampled host plus
// live holds. The first, never-measured invocation must run alone.
type harnessHostFit struct {
	host       *harnessHost
	volume     string
	resource   string
	impossible bool
	memory     int64
	cpu        float64
	spare      float64
	transfer   int64
	lowered    bool
	// Admitted over the CPU target, from the quick calls' own queue.
	over bool
}

// For an unknown family, take the largest measurement on any of the
// person's hosts until this host supplies its own.
func (self *HarnessHostPool) demandWithLock(host *harnessHost, kind string, now time.Time) (int64, float64) {
	memory, cpu := host.history[kind].demand(now, self.settings)
	if memory == 0 {
		for _, other := range self.hosts {
			peak, average := other.history[kind].demand(now, self.settings)
			memory = max(memory, peak)
			cpu = max(cpu, average)
		}
	}
	if memory == 0 {
		return self.likeDemandWithLock(host, kind, now)
	}
	return memory, cpu
}

// Reserve percentages are rounded up. Negative remaining space always blocks.
func harnessHostRoom(total, free int64, margin float64) int64 {
	return max(0, free) - int64(math.Ceil(float64(total)*margin))
}

// Check permanent failures before transient ones. A full memory bar cannot
// disguise that the requested copy would never fit on this volume.
func (self *HarnessHostPool) fitWithLock(host *harnessHost, work harnessHostWork, target harnessHostTarget, now time.Time) harnessHostFit {
	settings := host.source.classSettings(self.settings)
	sample := host.sample
	memory, cpu := self.demandWithLock(host, work.kind, now)
	if work.readAhead > 0 {
		// Cache hints have a known bound even before the first measured run.
		memory, cpu = max(memory, work.readAhead), max(cpu, float64(work.threads))
	}
	fit := harnessHostFit{host: host, memory: memory, cpu: cpu, transfer: target.transfer, lowered: sample.target(settings) < settings.CpuTarget}
	volume := sample.Volumes[0]
	if target.volume != "" {
		i := slices.IndexFunc(sample.Volumes, func(v HarnessHostVolume) bool { return v.Name == target.volume })
		if i < 0 {
			fit.resource, fit.impossible = "storage volume", true
			return fit
		}
		volume = sample.Volumes[i]
	}
	fit.volume = volume.Name
	if memory > harnessHostRoom(sample.Total, sample.Total, settings.MemoryMargin) {
		fit.resource, fit.impossible = fmt.Sprintf("memory (%d bytes)", memory), true
		return fit
	}
	if work.bytes > harnessHostRoom(volume.Total, volume.Total, settings.StorageMargin) ||
		volume.BytesPerSecond > 0 && work.bandwidth > volume.BytesPerSecond {
		fit.resource, fit.impossible = fmt.Sprintf("storage (%d bytes, %d bytes/s)", work.bytes, work.bandwidth), true
		return fit
	}
	if work.threads > sample.Logical {
		fit.resource, fit.impossible = "CPU tokens", true
		return fit
	}
	if sample.Pressure {
		fit.resource = "memory"
		return fit
	}
	available := harnessHostRoom(sample.Total, sample.Available, settings.MemoryMargin)
	free := harnessHostRoom(volume.Total, volume.Free, settings.StorageMargin)
	bandwidth := volume.BytesPerSecond
	threads := sample.Logical
	cores := sample.cores(settings)
	var load float64
	writers := 0
	engineBusy := false
	firstModel, protectModel, otherWork := false, false, false
	longJob, quickCount := false, 0
	for lease := range host.active {
		held := lease.request.work
		if held.ownQueue() && !held.long && now.Sub(lease.admitted) < settings.QuickInterval {
			quickCount++
		} else if !held.model && !lease.retained {
			longJob = true
		}
		if work.readAhead > 0 && held.readAhead > 0 {
			fit.resource = "cache already warming"
			return fit
		}
		if !lease.retained && !held.bounded && !work.bounded && (lease.memory == 0 || memory == 0) {
			fit.resource = "memory"
			return fit
		}
		if !lease.retained && available < lease.memory {
			fit.resource = "memory"
			return fit
		}
		if !lease.retained {
			available -= lease.memory
		}
		if lease.volume == volume.Name {
			free -= lease.unseenBytes(sample.At)
			if !lease.retained {
				// Until the first measured transfer, let one writer copy
				// establish throughput without competing with another.
				if volume.BytesPerSecond == 0 && work.writer && held.writer && work.bytes > 0 && held.bytes > 0 {
					fit.resource = "storage"
					return fit
				}
				bandwidth -= held.transferRate(volume.BytesPerSecond, settings.SampleInterval)
			}
			if free < 0 || volume.BytesPerSecond > 0 && bandwidth < 0 {
				fit.resource = "storage"
				return fit
			}
		}
		if !lease.retained {
			load += lease.cpu
		}
		threads -= held.threads
		if held.writer {
			writers++
		}
		engineBusy = engineBusy || held.localEngine
		firstModel = firstModel || held.localEngine && held.rank == harnessHostFirst
		if held.localEngine && held.rank == harnessHostFirst {
			history := host.history[held.kind]
			protectModel = protectModel || lease.firstPending || lease.slowFirst || history != nil && history.slowSharing
		}
		otherWork = otherWork || !lease.retained && held.rank != harnessHostFirst
	}
	if work.writer {
		fit.cpu = max(1, fit.cpu)
	}
	busy := max(host.loadWithLock(settings), load/cores)
	fit.spare = cores - busy*cores
	switch {
	case available < memory:
		fit.resource = "memory"
	case free < work.bytes || volume.BytesPerSecond > 0 && bandwidth < work.transferRate(volume.BytesPerSecond, settings.SampleInterval):
		fit.resource = "storage"
	case host.source.Phone && !sample.Foreground:
		fit.resource = "foreground"
	case sample.Thermal == "critical" && !work.waiting || sample.Thermal == "serious" && work.rank.helps():
		fit.resource = "thermal"
	case work.localEngine && engineBusy && host.source.Phone:
		fit.resource = "engine"
	// Until the active call sends a first token, an older good latency
	// cannot justify sharing its engine. One successful measurement
	// permits one companion, never an unmeasured burst of other work.
	case firstModel && work.rank != harnessHostFirst && (protectModel || otherWork || sample.SoloFirstToken <= 0 || sample.FirstToken <= 0 || float64(sample.FirstToken) > float64(sample.SoloFirstToken)*(1+settings.EngineSlowdown)):
		fit.resource = "first pass model speed"
	case work.writer && writers > 0 && float64(writers+1) >= min(float64(settings.WriterLimit), cores*settings.WriterFraction):
		fit.resource = "CPU for writer"
	case threads < work.threads:
		fit.resource = "CPU"
	case busy >= sample.target(settings):
		// No quick call of the first pass waits behind a long job. Beside
		// other programs' load alone it waits as all work does. A look at a
		// file or a small change of one that the person waits on takes no
		// core worth the wait, however long other programs keep them.
		fit.over = work.waiting && work.short && work.bounded || work.ownQueue() && longJob && quickCount < settings.QuickCount
		if !fit.over {
			fit.resource = "CPU"
		}
	}
	return fit
}

// Prefer the fastest critical path, then least data moved, then spare capacity.
// Keep data locality ahead of ordinary load balancing only while it can help.
func harnessPreferHost(a, b *harnessHostFit, work harnessHostWork) bool {
	if b == nil {
		return true
	}
	if a.lowered != b.lowered && (work.shell || work.writer || work.localEngine || work.heavy || a.cpu >= 1) {
		return !a.lowered
	}
	if work.critical && a.host.sample.Speed != b.host.sample.Speed {
		return a.host.sample.Speed > b.host.sample.Speed
	}
	if !work.short && a.transfer != b.transfer {
		return a.transfer < b.transfer
	}
	return a.spare > b.spare
}

// None of the work's hosts may take it now, or none reports.
var errHarnessNoHost = errors.New("no authorized host is reachable")

// Ignore sleeping hosts. A full data holder can keep the request at most
// once, and only if an eligible alternative actually exists.
func (self *HarnessHostPool) chooseWithLock(request *harnessHostRequest, now time.Time) (*harnessHostFit, bool, error) {
	work := request.work
	var best, busy, silent *harnessHostFit
	var reason string
	for _, target := range work.targets {
		host := self.hosts[target.id]
		if host == nil || now.Sub(host.sample.At) > self.settings.MaximumAge || work.shell && !host.source.Enclave {
			continue
		}
		if !host.reachable {
			if target.id == request.holder {
				fit := self.fitWithLock(host, work, target, now)
				fit.resource = request.lacked
				if !fit.impossible {
					silent = &fit
				}
			}
			continue
		}
		fit := self.fitWithLock(host, work, target, now)
		if fit.impossible {
			reason = fit.resource
			continue
		}
		if fit.resource != "" {
			if busy == nil || fit.transfer < busy.transfer {
				busy = &fit
			}
		} else if harnessPreferHost(&fit, best, work) {
			best = &fit
		}
	}
	if best != nil {
		// A lost report says nothing of the room there. The work already waits for this host, so it goes on until the
		// wait's own deadline, and is given to it only once it reports.
		if silent != nil && (busy == nil || silent.transfer < busy.transfer) {
			busy = silent
		}
		if busy != nil && !work.short && busy.transfer < best.transfer && now.Before(request.until) && !busy.lowered && busy.resource != "foreground" {
			return busy, true, nil
		}
		return best, false, nil
	}
	if busy != nil {
		return busy, false, nil
	}
	if reason != "" {
		return nil, false, fmt.Errorf("no host fits the required %s", reason)
	}
	return nil, false, errHarnessNoHost
}

// Whether the requests before this one take the room it needs on this host.
// A larger head of queue cannot prevent another host or a smaller request
// from making progress, and calls that ask at once and all fit wait for none
// of each other. Optional work leaves the room to whoever asked before it.
func (self *HarnessHostPool) aheadWithLock(request *harnessHostRequest, host *harnessHost, now time.Time) bool {
	// what each one before it is about to hold
	var taken []*harnessHostLease
	defer func() {
		for _, lease := range taken {
			delete(host.active, lease)
		}
	}()
	for _, other := range self.queue {
		if other == request {
			break
		}
		if request.work.ownQueue() && !other.work.ownQueue() {
			continue
		}
		fit, _, err := self.chooseWithLock(other, now)
		if err == nil && fit.resource == "" && fit.host == host {
			if request.work.optional {
				return true
			}
			lease := &harnessHostLease{admitted: now, pool: self, host: host, request: other, memory: fit.memory, cpu: fit.cpu, volume: fit.volume,
				firstPending: other.work.localEngine && other.work.rank == harnessHostFirst}
			host.active[lease] = true
			taken = append(taken, lease)
		}
	}
	if len(taken) == 0 {
		return false
	}
	fit, _, err := self.chooseWithLock(request, now)
	return err != nil || fit.resource != "" || fit.host != host
}

// Whether a source's last sample is too old to admit work, and whether its
// host had answered until then. A host that failed to answer is left to the
// reporter, so waiters don't wake each other by asking it again.
func (self *HarnessHostPool) stale(source HarnessHostSource) (stale, reachable bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	host := self.activeHostWithLock(source)
	if host == nil {
		return false, false
	}
	return self.clock.Now().Sub(host.sample.At) > self.settings.MaximumAge, host.reachable
}

// How old the source's last sample is.
func (self *HarnessHostPool) sampleAge(source HarnessHostSource) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	host := self.activeHostWithLock(source)
	if host == nil {
		return 0
	}
	return self.clock.Now().Sub(host.sample.At)
}

// Whether this machine's counters have ever answered. Where they can't be
// read there is no capacity to compare, and the fixed counts alone apply.
func (self *HarnessHostPool) measured(ctx context.Context, source HarnessHostSource) bool {
	if stale, _ := self.stale(source); !stale {
		return true
	}
	if _, err := self.refresh(ctx, source, false); err == nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	host := self.activeHostWithLock(source)
	return host != nil && !host.sample.At.IsZero()
}

// Wait only after releasing the scheduler lock, using the run's clock and
// deadline. A sponsor revocation while queued cancels the grant before use.
func (self *Harness) reserveHost(ctx context.Context, work harnessHostWork) (*harnessHostLease, error) {
	pool := self.hostPool()
	if pool == nil || work.kind == "" || work.bytes < 0 || work.bandwidth < 0 || work.threads < 0 {
		return nil, errors.New("invalid host request")
	}
	held := work.held
	asked := work.since
	if asked.IsZero() {
		asked = self.clock.Now()
	}
	request := &harnessHostRequest{work: work, asked: asked, until: asked.Add(pool.settings.LocalityWait)}
	pool.stateLock.Lock()
	pool.next++
	request.ordinal = pool.next
	index, _ := slices.BinarySearchFunc(pool.queue, request, func(a, b *harnessHostRequest) int {
		if n := cmp.Compare(a.work.rank, b.work.rank); n != 0 {
			return n
		}
		return cmp.Compare(a.ordinal, b.ordinal)
	})
	pool.queue = slices.Insert(pool.queue, index, request)
	pool.stateLock.Unlock()
	defer func() {
		pool.stateLock.Lock()
		pool.queue = slices.DeleteFunc(pool.queue, func(item *harnessHostRequest) bool { return item == request })
		pool.changedWithLock()
		pool.stateLock.Unlock()
	}()
	answer, err := self.tryHost(ctx, pool, request)
	for err == nil && answer.lease == nil {
		if work.readAhead > 0 {
			// This optional optimization never queues a wait or displaces
			// work. The active command can proceed with a cold cache.
			return nil, errors.New("no spare capacity for cache hints")
		}
		if work.optional {
			return nil, errors.New("no host has room now")
		}
		if held != nil {
			if err := held(); err != nil {
				return nil, err
			}
			held = nil
		}
		waiting := answer
		on := work.on
		on.Cause, on.Row, on.On = HarnessWaitHost, "K-97", waiting.on
		var atDeadline func() error
		if waiting.locality {
			on.Row, on.Deadline = "K-98", request.until
			atDeadline = func() error { return nil }
		}
		// Each start, end and sample wakes the whole queue. Whoever still
		// waits for the same thing goes on with the wait already shown.
		on.again = func() <-chan struct{} {
			answer, err = self.tryHost(ctx, pool, request)
			if ctx.Err() != nil {
				// Given up as it woke, so this wait ends as canceled and not as if there was room.
				return make(chan struct{})
			}
			if err != nil || answer.lease != nil || answer.locality != waiting.locality || answer.on != waiting.on && !answer.behind {
				return nil
			}
			return answer.changed
		}
		if waitErr := self.Wait(ctx, &on, waiting.changed, atDeadline); waitErr != nil {
			answer.lease.close()
			return nil, waitErr
		}
		if err == nil && answer.lease == nil {
			answer, err = self.tryHost(ctx, pool, request)
		}
	}
	if err != nil {
		return nil, err
	}
	return answer.lease, nil
}

// One look at the hosts for a queued request: its lease, or what it waits
// for and the change to look again at.
type harnessHostAnswer struct {
	lease    *harnessHostLease
	on       string
	locality bool
	// There is room, and the requests ahead of this one take it.
	behind  bool
	changed <-chan struct{}
}

// Grant the request where a host has room, and otherwise say what it lacks.
// The first pass may take capacity back from later work on the way.
func (self *Harness) tryHost(ctx context.Context, pool *HarnessHostPool, request *harnessHostRequest) (harnessHostAnswer, error) {
	work := request.work
	if err := ctx.Err(); err != nil {
		return harnessHostAnswer{}, err
	}
	// Taken before what is asked outside the scheduler's lock. A change that comes after one of those answers may be
	// the only one that tells of it, so it ends the wait this look leads to.
	pool.stateLock.Lock()
	changed := pool.changed
	pool.stateLock.Unlock()
	if work.allowed != nil && !work.allowed() {
		return harnessHostAnswer{}, errHarnessNoHost
	}
	sources := pool.sourceSnapshot()
	for _, target := range work.targets {
		source, ok := sources[target.id]
		if ok && source.Local {
			// A wake from sleep or a late report leaves no fresh sample
			// of this machine, and reading one costs a few counters.
			if stale, reachable := pool.stale(source); stale && reachable {
				_, _ = pool.refresh(ctx, source, false)
			}
		}
		if ok && !source.Allowed(ctx) && ctx.Err() == nil {
			pool.stateLock.Lock()
			if request.holder == target.id {
				// it waits on through a lost report, never for a host it may no longer go to
				request.holder = Id{}
			}
			if current := pool.activeHostWithLock(source); current != nil && current.reachable {
				current.reachable = false
				pool.changedWithLock()
			}
			pool.stateLock.Unlock()
		}
	}
	pool.stateLock.Lock()
	now := self.clock.Now()
	fit, locality, err := pool.chooseWithLock(request, now)
	if err != nil {
		pool.stateLock.Unlock()
		return harnessHostAnswer{}, err
	}
	host := fit.host
	behind := fit.resource == "" && pool.aheadWithLock(request, host, now)
	if behind {
		fit.resource = "ready first-pass work"
	}
	if fit.resource == "" {
		var yield []context.CancelFunc
		if fit.over {
			// It starts at once, and later work still gives its cores back.
			held, short := *request, *fit
			held.work.quick, short.resource = false, "CPU"
			yield = pool.yieldWithLock(&held, &short, now)
		}
		run, cancel := context.WithCancel(ctx)
		lease := &harnessHostLease{admitted: now, pool: pool, host: host, request: request, memory: fit.memory, cpu: fit.cpu, volume: fit.volume, ctx: run, cancel: cancel,
			firstPending: work.localEngine && work.rank == harnessHostFirst}
		// An overlap ends an isolated speed sample even if the other
		// call completes before this one produces its next token.
		for other := range host.active {
			if !other.retained {
				lease.shared = true
				other.shared = true
			}
		}
		host.active[lease] = true
		// it holds its room now, and is not also ahead of who still asks
		pool.queue = slices.DeleteFunc(pool.queue, func(item *harnessHostRequest) bool { return item == request })
		pool.stateLock.Unlock()
		for _, stop := range yield {
			stop()
		}
		if !host.source.Allowed(ctx) || ctx.Err() != nil {
			lease.close()
			return harnessHostAnswer{}, errors.New("host access ended")
		}
		return harnessHostAnswer{lease: lease}, nil
	}
	answer := harnessHostAnswer{on: fmt.Sprintf("host %s: %s", host.source.SidecarId, fit.resource), locality: locality, behind: behind, changed: changed}
	if locality {
		request.holder, request.lacked = host.source.SidecarId, fit.resource
	}
	var yield []context.CancelFunc
	if !locality && work.readAhead == 0 && !work.optional {
		yield = pool.yieldWithLock(request, fit, now)
	}
	pool.stateLock.Unlock()
	for _, stop := range yield {
		stop()
	}
	return answer, nil
}
