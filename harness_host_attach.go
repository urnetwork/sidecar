//go:build !ios_extension && !sidecar_http

// A live peer contributes capacity for the lifetime of its authenticated
// session. A new tab for the same device has independent ownership of its
// link. No status file or host id can create this access.
package sidecar

import (
	"context"
	"errors"
	"slices"
)

// A unique cancellation scope for one local registration.
type harnessHostAttachment struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// Copy callbacks under the scheduler lock. Authorization and I/O run only
// after the lock is released.
func (self *HarnessHostPool) sourceSnapshot() map[Id]HarnessHostSource {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sources := make(map[Id]HarnessHostSource, len(self.hosts))
	for id, host := range self.hosts {
		sources[id] = host.source
	}
	return sources
}

// Activate the newest attached session. Forget every old observation,
// including the foreground flag, and cancel leases before they are reused.
func (self *HarnessHostPool) activateWithLock(id Id) []context.CancelFunc {
	var stop []context.CancelFunc
	if host := self.hosts[id]; host != nil {
		for lease := range host.active {
			stop = append(stop, lease.cancel)
		}
		delete(self.hosts, id)
	}
	links := self.links[id]
	if len(links) > 0 {
		source := links[len(links)-1]
		self.hosts[id] = &harnessHost{source: source, active: map[*harnessHostLease]bool{}, history: map[string]*harnessHostHistory{}}
	} else {
		delete(self.links, id)
	}
	self.changedWithLock()
	return stop
}

// Attach only named remote sources. A peer cannot claim a locally owned
// signer or publish through the local device's vault writer.
func (self *HarnessHostPool) attach(source HarnessHostSource) (func(), error) {
	if self == nil || source.SidecarId == (Id{}) || source.Local || source.Save != nil || source.Sample == nil || source.Allowed == nil || source.attachment != nil {
		return nil, errors.New("invalid attached host")
	}
	id := source.SidecarId
	if _, exists := self.sources[id]; exists {
		return nil, errors.New("this host already has a fixed source")
	}
	active, cancel := context.WithCancel(context.Background())
	link := &harnessHostAttachment{ctx: active, cancel: cancel}
	source.attachment = link
	check, sample := source.Allowed, source.Sample
	source.Allowed = func(ctx context.Context) bool {
		if active.Err() != nil || ctx.Err() != nil || !check(ctx) {
			return false
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.activeHostWithLock(source) != nil
	}
	source.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
		call, end := context.WithCancel(ctx)
		defer end()
		stop := context.AfterFunc(active, end)
		defer stop()
		timer := ClockAfterFuncAtAsync(self.clock, self.clock.Now().Add(self.settings.SampleInterval), end)
		defer timer()
		asked := self.clock.Now()
		result, err := sample(call)
		if call.Err() != nil {
			return nil, call.Err()
		}
		if err != nil || result == nil || result.At.IsZero() {
			return result, err
		}
		// The host measured between the question and this answer, and dated it by its own clock. One a second ahead or
		// ten behind was out of date on every read, so nothing was ever placed there.
		dated := result.clone()
		if answered := self.clock.Now(); dated.At.After(answered) {
			dated.At = answered
		} else if dated.At.Before(asked) {
			dated.At = asked
		}
		return &dated, nil
	}
	self.stateLock.Lock()
	if self.links == nil {
		self.links = map[Id][]HarnessHostSource{}
	}
	var stop []context.CancelFunc
	if (source.run != (Id{}) || source.commands) && len(self.links[id]) > 0 {
		// The person's session stays the host's active link, with the work
		// placed over it. The run's own link takes over once it closes.
		self.links[id] = slices.Insert(self.links[id], 0, source)
	} else {
		self.links[id] = append(self.links[id], source)
		stop = self.activateWithLock(id)
	}
	self.stateLock.Unlock()
	for _, end := range stop {
		end()
	}
	return func() {
		link.cancel()
		var stop []context.CancelFunc
		self.stateLock.Lock()
		links := self.links[id]
		index := slices.IndexFunc(links, func(item HarnessHostSource) bool { return item.attachment == link })
		if index >= 0 {
			self.links[id] = slices.Delete(links, index, index+1)
			if index == len(links)-1 {
				stop = self.activateWithLock(id)
			}
		}
		self.stateLock.Unlock()
		for _, end := range stop {
			end()
		}
	}, nil
}

// The link that read the data must still be the active one. Check this
// again after I/O so an old reply cannot authorize its successor.
func (self *HarnessHostPool) activeHostWithLock(source HarnessHostSource) *harnessHost {
	host := self.hosts[source.SidecarId]
	if host == nil || host.source.attachment != source.attachment {
		return nil
	}
	if link := source.attachment; link != nil && link.ctx.Err() != nil {
		return nil
	}
	return host
}
