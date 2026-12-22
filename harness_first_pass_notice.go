//go:build !ios_extension && !sidecar_http

// "First pass ready" on the person's other devices (DESIGN-COMPUTE §35.7, §35.22). A run that delivered its first pass
// summons the member's other devices with POST /sidecar/wake, a wake with nothing of the run in it. Api pushes only to
// a device that holds a wake token, which phones alone hold, and at most once an hour to each. The result is in the
// person's vault before the summons goes, so the phone that wakes finds it there and writes its own words.

package sidecar

import (
	"context"
	"sync"
	"time"
)

// Sends one run's notice. Its calls are best effort: a phone that heard nothing still finds the result when opened.
type harnessFirstPassNotice struct {
	// The member's other standing devices now.
	devices func() []Id
	// Puts what the device recorded so far into the person's vault.
	publish func(ctx context.Context) error
	// Bounds the publication and the summonses together.
	timeout time.Duration
	log     Logger

	stateLock sync.Mutex
	// the client generation's own, nil before the first one
	ctx  context.Context
	wake func(ctx context.Context, sidecarId Id) error
}

// Takes the generation's client, whose end ends every notice under way.
func (self *harnessFirstPassNotice) attach(ctx context.Context, wake func(ctx context.Context, sidecarId Id) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ctx, self.wake = ctx, wake
}

// Called by the agent's loop once its first pass is delivered. Returns at once.
func (self *harnessFirstPassNotice) send() {
	self.stateLock.Lock()
	generation, wake := self.ctx, self.wake
	self.stateLock.Unlock()
	if generation == nil || wake == nil || generation.Err() != nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(generation, self.timeout)
		defer cancel()
		if err := self.publish(ctx); err != nil {
			self.log.Warningf("[harness]a first pass was not published, so no device was summoned")
			return
		}
		for _, sidecarId := range self.devices() {
			if err := wake(ctx, sidecarId); err != nil && self.log.V(1).Enabled() {
				self.log.Infof("[harness]the summons of %s: %s", sidecarId, err)
			}
		}
	}()
}

// The member's other devices that stand in the network's verified state, none where it is not known.
func (self *Sidecar) otherDevices() []Id {
	follower, identity := self.ConfigFollower(), self.Identity()
	if follower == nil || identity == nil || follower.Client() == nil {
		return nil
	}
	state := follower.Client().State()
	if state == nil || state.NetworkId() != identity.NetworkId {
		return nil
	}
	now := self.settings.ClockOrReal().Now().UnixMilli()
	own, stands := state.standingSidecar(identity.SidecarId, now)
	if !stands || !configRowMemberDevice(own) {
		return nil
	}
	var devices []Id
	for _, sidecarId := range state.SidecarIds() {
		row, stands := state.standingSidecar(sidecarId, now)
		if stands && sidecarId != identity.SidecarId && configRowMemberDevice(row) && string(row.GetMemberId()) == string(own.GetMemberId()) {
			devices = append(devices, sidecarId)
		}
	}
	return devices
}
