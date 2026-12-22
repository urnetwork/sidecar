// Who hears an accepted core answer (§6.8's core topic), and the devices one named (DESIGN §5.6; START-2). Every leg
// reads core (push_poll.go), and the files that act on an answer link on some legs alone, so each registers here.

package sidecar

import (
	"slices"
	"sync"
)

// One device a core answer names as bound under a member: where to look, never authority.
type SidecarSyncCoreDevice struct {
	SidecarId Id
	MemberId  Id
}

// The listeners an accepted core answer runs, on the reader's goroutine: each must return promptly.
var sidecarCoreListeners = []func(sidecar *Sidecar, core *SidecarSyncCore){}

// Adds a listener for accepted core answers, from an init function in the listener's own file. Listeners run in
// registration order.
func registerSidecarCoreListener(listener func(sidecar *Sidecar, core *SidecarSyncCore)) {
	sidecarCoreListeners = append(sidecarCoreListeners, listener)
}

// Tells the listeners of an accepted answer.
func (self *Sidecar) notifySidecarCoreListeners(core *SidecarSyncCore) {
	for _, listener := range sidecarCoreListeners {
		listener(self, core)
	}
}

// The devices the newest core answer named, and the one pass over them that runs at a time
// (identity_waiting_devices.go).
type sidecarWaitingDevices struct {
	stateLock sync.Mutex
	devices   []SidecarSyncCoreDevice
	running   bool
	// asked for during the running pass, which one more pass answers
	pending bool
}

// Keeps the devices of the newest answer in place of the last one's.
func (self *sidecarWaitingDevices) set(devices []SidecarSyncCoreDevice) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.devices = slices.Clone(devices)
}

// The devices of the newest answer.
func (self *sidecarWaitingDevices) get() []SidecarSyncCoreDevice {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.devices)
}

// Whether the caller is to run a pass: false while one runs, which then runs once more.
func (self *sidecarWaitingDevices) start() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.running {
		self.pending = true
		return false
	}
	self.running = true
	return true
}

// Whether the pass that just ended is to run again; false ends the run.
func (self *sidecarWaitingDevices) again() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.running = self.pending
	self.pending = false
	return self.running
}
