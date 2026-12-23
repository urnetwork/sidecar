//go:build !sidecar_http && !ios_extension

// What a device judges of itself on a network whose log is in its own store (§9.10's Community clause, D-SOCK-14;
// owner decision 816). There api holds no log, so the sockets service checks only that both ends are the network's:
// a Find it would refuse on Pro is answered with tickets where a listener lives and with no listener where none does,
// and a registration it would end at its grant's end stays. The device holds the config, so it asks the same questions
// of its own evaluation:
//
//   - A dial on an application name it holds no dial grant for is denied before any Find, so the person who may not
//     dial learns nothing of whether a listener lives.
//   - A listen on an application name it holds no listen grant for is denied before it registers. The other devices'
//     dials would never open to it (owner decision 3).
//   - A listener whose grant ends or is taken back ends with its streams, as the service ends one it has revoked.
//
// None of it replaces what the other end checks, which holds against a device that skips these. A device whose verified
// config is not standing judges nothing here: its dial opens to nobody, and its listener is judged once it stands. On a
// network whose log api holds, the service judges each on its projection of the same log, and this says nothing.

package sidecar

import (
	"time"
)

// Whether this device's network keeps its log in its own store.
func (self *SocketComponent) judgesOwnPolicy() bool {
	if self.ownPolicyIgnored.Load() {
		return false
	}
	if self.ownPolicy != nil {
		return self.ownPolicy()
	}
	return self.host != nil && self.host.StorageMode() != StorageModeHosted
}

// Whether this device's own config refuses its dial on target. A paired island's name is judged by that island.
func (self *socketDialer) ownPolicyDenies(target *socketDialTarget) bool {
	if !self.ownPolicy || self.skipListenGrant || self.policy == nil || target.namespace != SocketNamespaceApplication {
		return false
	}
	return !self.policy.MayDial(AclSidecarSubject(self.sidecarId), target.nameToken, self.clock.Now()).Allowed
}

// ErrSocketDenied where this device's own config gives it no listen on the application name.
func (self *SocketComponent) ownPolicyListenError(namespace SocketNamespace, name string, generation *socketGeneration, policy SocketPolicy) error {
	if namespace != SocketNamespaceApplication || policy == nil || generation == nil || generation.identity == nil || !self.judgesOwnPolicy() {
		return nil
	}
	decision, ok := self.ownListenDecision(name, generation, policy)
	if ok && !decision.Allowed {
		return &SocketCodeError{Err: ErrSocketDenied}
	}
	return nil
}

// This device's own evaluation of its listen on name now, false where it holds no key to name it by.
func (self *SocketComponent) ownListenDecision(name string, generation *socketGeneration, policy SocketPolicy) (AclDecision, bool) {
	ring := func() *SocketKeyRing {
		self.registrar.stateLock.Lock()
		defer self.registrar.stateLock.Unlock()
		return self.registrar.state.ring
	}()
	if ring == nil {
		return AclDecision{}, false
	}
	nameToken, err := ring.Current().TokenPath(name)
	if err != nil {
		return AclDecision{}, false
	}
	return policy.MayListen(AclSidecarSubject(generation.identity.SidecarId), AclSocketName{NameToken: nameToken}, self.clock.Now()), true
}

// Holds an application listener to its listen grant as policy reads it now: one that is gone ends the listener with its
// streams, and one that ends is judged again then.
func (self *SocketListener) holdListenGrant(policy SocketPolicy) {
	if self.namespace != SocketNamespaceApplication || policy == nil || !self.component.judgesOwnPolicy() {
		return
	}
	generation, _, _ := self.component.current()
	if generation == nil || generation.identity == nil {
		return
	}
	decision, ok := self.component.ownListenDecision(self.name, generation, policy)
	if !ok {
		return
	}
	if !decision.Allowed {
		self.ended(SocketRegistrationStatusRevoked)
		return
	}
	expireMillis := decision.Rule.GetExpires()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopListenGrant != nil {
		self.stopListenGrant()
		self.stopListenGrant = nil
	}
	if self.closing || expireMillis <= 0 {
		return
	}
	// for the grant's end itself, and never on this goroutine, which holds the lock the check takes
	self.stopListenGrant = ClockAfterFuncAtAsync(self.clock, time.UnixMilli(expireMillis), func() {
		_, current, _ := self.component.current()
		self.holdListenGrant(current)
	})
}
