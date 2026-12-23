//go:build !ios_extension && !sidecar_http

// Pass-one work may reclaim capacity from interruptible later calls
// (§35.18). A stopped request owns its reservation until it really exits.
package sidecar

import (
	"cmp"
	"context"
	"slices"
	"time"
)

// Simulate releasing only the youngest, lowest-priority restartable
// calls. Do not cancel any work if it would not admit this request, or
// if the actual shortage is a device limit, cooling or another process.
func (self *HarnessHostPool) yieldWithLock(request *harnessHostRequest, fit *harnessHostFit, now time.Time) []context.CancelFunc {
	if request.work.rank > harnessHostCheck || fit.resource != "CPU" && fit.resource != "memory" && fit.resource != "storage" {
		return nil
	}
	host := fit.host
	if host.sample.Pressure {
		return nil
	}
	index := slices.IndexFunc(request.work.targets, func(target harnessHostTarget) bool { return target.id == host.source.SidecarId })
	if index < 0 {
		return nil
	}
	simulated := *host
	simulated.active = make(map[*harnessHostLease]bool, len(host.active))
	var candidates []*harnessHostLease
	for lease := range host.active {
		work := lease.request.work
		if lease.stopped {
			continue
		}
		simulated.active[lease] = true
		if work.rank >= harnessHostLater && work.restartable && !lease.retained && !work.writer && !work.model {
			candidates = append(candidates, lease)
		}
	}
	slices.SortFunc(candidates, func(a, b *harnessHostLease) int {
		if n := cmp.Compare(b.request.work.rank, a.request.work.rank); n != 0 {
			return n
		}
		return cmp.Compare(b.request.ordinal, a.request.ordinal)
	})
	target := request.work.targets[index]
	for count := 0; count <= len(candidates); count++ {
		if count > 0 {
			// the sample counts this call's cores as busy, and it would give them back
			delete(simulated.active, candidates[count-1])
			simulated.giveBackWithLock(candidates[count-1])
		}
		if self.fitWithLock(&simulated, request.work, target, now).resource != "" {
			continue
		}
		var cancel []context.CancelFunc
		for _, lease := range candidates[:count] {
			lease.stopped = true
			cancel = append(cancel, lease.cancel)
		}
		return cancel
	}
	return nil
}

// Count spare equivalent cores on authorized, fresh targets of work
// already queued for this run. Never expose another run's queue.
func (self *HarnessHostPool) idleReady(run Id, samples []HarnessHostSample) int {
	if run == (Id{}) {
		return 0
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	eligible := make(map[Id]bool)
	for _, request := range self.queue {
		if request.work.on.RunId != run {
			continue
		}
		for _, target := range request.work.targets {
			eligible[target.id] = true
		}
	}
	var spare float64
	for _, sample := range samples {
		host := self.hosts[sample.SidecarId]
		if !eligible[sample.SidecarId] || host == nil || !host.reachable || now.Sub(sample.At) > self.settings.MaximumAge ||
			!host.sample.At.Equal(sample.At) || host.source.Phone && !sample.Foreground || sample.Load >= sample.target(host.source.classSettings(self.settings)) {
			continue
		}
		delete(eligible, sample.SidecarId)
		spare += sample.cores(self.settings) * (1 - sample.Load)
	}
	return max(0, int(spare))
}
