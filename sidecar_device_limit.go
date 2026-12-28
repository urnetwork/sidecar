//go:build !sidecar_http

// A device that its network's number of connected devices holds off (concurrent_clients, §20.8): api's numbers beside
// the hold, so its person reads how many of how many are connected, and the end of the hold once there is room, so that
// disconnecting another device helps within DeviceLimitRoomInterval and not only when the hold ends by itself.
//
// The device that holds the network's own storage gets in at the limit too (decision 1560): the platform lets it in
// once api lists it as the one that serves the storage, which it registers over HTTPS while it is held off. So its hold
// ends as soon as that registration stands, and after each interval while it does, whatever the count.

package sidecar

import (
	"time"
)

// Whether this device serves its network's own storage, registered with api, and a channel that closes as that changes.
// Set by the leg that can hold it (storage_join.go), nil on the others.
var servesNetworkStore func(sidecar *Sidecar) (serves bool, changed <-chan struct{})

// Whether this device serves its network's own storage, and a channel that closes as that changes. Never where this
// build can't.
func (self *sidecarConnectGeneration) servesNetworkStore() (serves bool, changed <-chan struct{}) {
	if servesNetworkStore == nil {
		return false, nil
	}
	return servesNetworkStore(self.leg.sidecar)
}

// Follows the platform's hold until the generation ends.
func (self *sidecarConnectGeneration) watchDeviceLimit() {
	defer close(self.deviceLimitDone)
	core := self.leg.sidecar
	// the hold's first look ends nothing: the platform counted at the connection, and one that it refused a moment ago
	// is not tried again at once
	looked := false
	for {
		_, held, changed := self.platformClient.DeviceLimitHold()
		if !held {
			looked = false
			self.setDeviceLimit(nil)
			select {
			case <-self.generation.ctx.Done():
				return
			case <-changed:
			}
			continue
		}
		serves, servesChanged := self.servesNetworkStore()
		if looked && serves {
			self.platformClient.EndDeviceLimitHold()
			continue
		}
		if limits, err := core.sidecarApi.Limits(self.generation.ctx); err == nil {
			limit, known := limits.Limits[QuotaLimitKeyConcurrentClients]
			// below 0 is no limit, also where api could not count: it refuses nobody then, and says no count
			lifted := known && limit < 0
			full := QuotaDeviceRoom(limits, 1)
			if looked && (lifted || full == nil && limits.DevicesConnected != nil) {
				self.platformClient.EndDeviceLimitHold()
				continue
			}
			switch {
			case lifted:
				self.setDeviceLimit(nil)
			case full != nil:
				self.setDeviceLimit(full)
			case limits.DevicesConnected != nil && 0 < limit:
				// a device left since the platform counted
				self.setDeviceLimit(&QuotaRefusal{LimitKey: QuotaLimitKeyConcurrentClients, Limit: limit, Used: limit, Upgrade: limits.Tier == "free"})
			}
		}
		looked = true
		// a second refusal moves the hold's end, and is no reason to look before the interval is over
		for next := core.clock.After(core.settings.DeviceLimitRoomInterval); held && next != nil; {
			select {
			case <-self.generation.ctx.Done():
				return
			case <-changed:
				_, held, changed = self.platformClient.DeviceLimitHold()
			case <-servesChanged:
				if serves, servesChanged = self.servesNetworkStore(); serves {
					next = nil
				}
			case <-next:
				next = nil
			}
		}
	}
}

// Keeps what a person reads of the hold, nil for none, and tells the host each time that is another.
func (self *sidecarConnectGeneration) setDeviceLimit(refusal *QuotaRefusal) {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		before := self.deviceLimit
		self.deviceLimit = refusal
		return (before == nil) != (refusal == nil) || before != nil && *before != *refusal
	}()
	if changed {
		self.leg.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventDeviceLimit, Generation: self.generation.generation})
	}
}

// The platform's hold, as it stands. See sidecarLegGeneration.
func (self *sidecarConnectGeneration) deviceLimitHold() (retryTime time.Time, refusal *QuotaRefusal) {
	if self.platformClient.DeviceLimitHold == nil {
		return time.Time{}, nil
	}
	retryTime, held, _ := self.platformClient.DeviceLimitHold()
	if !held {
		return time.Time{}, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return retryTime, self.deviceLimit
}

// The running generation's. See sidecarLeg.
func (self *sidecarConnectLeg) deviceLimitHold() (retryTime time.Time, refusal *QuotaRefusal) {
	generation := self.sidecar.runningGeneration()
	if generation == nil || generation.leg == nil {
		return time.Time{}, nil
	}
	return generation.leg.deviceLimitHold()
}
