//go:build !sidecar_http

// A device that its network's number of connected devices holds off (concurrent_clients, §20.8): api's numbers beside
// the hold, so its person reads how many of how many are connected, and the end of the hold once there is room, so that
// disconnecting another device helps within DeviceLimitRoomInterval and not only when the hold ends by itself.

package sidecar

import (
	"time"
)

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
		if limits, err := core.sidecarApi.Limits(self.generation.ctx); err == nil && limits.DevicesConnected != nil {
			full := QuotaDeviceRoom(limits, 1)
			if full == nil && looked {
				self.platformClient.EndDeviceLimitHold()
				continue
			}
			if limit := limits.Limits[QuotaLimitKeyConcurrentClients]; full == nil && 0 < limit {
				// a device left since the platform counted
				full = &QuotaRefusal{LimitKey: QuotaLimitKeyConcurrentClients, Limit: limit, Used: limit, Upgrade: limits.Tier == "free"}
			}
			self.setDeviceLimit(full)
		}
		looked = true
		select {
		case <-self.generation.ctx.Done():
			return
		case <-changed:
		case <-core.clock.After(core.settings.DeviceLimitRoomInterval):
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
