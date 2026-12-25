//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The computer's own unlock on ur daemon (person_unlock.go; §15.8, D-CORE-13; owner decision 1102): what cli/ sets for the
// system, and the one desk that every method of the daemon asks at.

package sidecar

import "context"

// A request's bound stands still while a person is asked (QD-518).
func init() {
	personUnlockWait = daemonPersonWait
}

// Sets the computer's unlock, nil for none, which every asking then refuses: what cli/ sets at start.
func (self *Daemon) SetPersonUnlock(unlock PersonUnlock) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.personUnlock = unlock
}

// The computer's unlock, nil for none.
func (self *Daemon) PersonUnlock() PersonUnlock {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.personUnlock
}

// The daemon's one desk: whatever a method asks a person to unlock for, it is one prompt at a time and one limit.
func (self *Daemon) sharedUnlockDesk() *PersonUnlockDesk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unlockDesk == nil {
		self.unlockDesk = newPersonUnlockDesk(self.PersonUnlock, self.clock, self.log, nil)
	}
	return self.unlockDesk
}

// Asks the person at this computer to unlock for prompt: nil once they did, a *PersonUnlockRefusal otherwise. ctx ends
// it, so a handler gives one that ends with its caller's session too, and judges again after the answer what it judged
// before, since a prompt may stand for PromptTimeout. The unlock is for this asking alone.
func (self *Daemon) askPerson(ctx context.Context, prompt *PersonUnlockPrompt) error {
	return self.sharedUnlockDesk().ask(ctx, prompt)
}

// The daemon's process id as the system says it, 0 where it does not: who a terminal that shows the prompt itself shows
// it for.
func (self *DaemonClient) DaemonPid() int {
	return daemonPeerPid(self.conn)
}
