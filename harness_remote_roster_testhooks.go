//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// A source-build test reaches a person's other device over a pipe of its own.
// The roster, both SSH identities and every check on them stay as shipped.
package sidecar

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Dials this member's devices over dial in place of the app's overlay window,
// which needs the platform's VPN component, and restores the app's at cleanup.
func (self *Sidecar) UseDeviceSshDialForTest(t testing.TB, dial SshDeviceDial) {
	t.Helper()
	self.useSshDialsForTest(t, dial, nil)
}

// The same for this member's agents' enclaves. No other device answers.
func (self *Sidecar) UseEnclaveSshDialForTest(t testing.TB, dial SshDeviceDial) {
	t.Helper()
	self.useSshDialsForTest(t, func(context.Context, Id, Id) (net.Conn, error) { return nil, ErrRemoteHarnessUnavailable }, dial)
}

// Gives a computer that runs ur daemon an app's member replica, over the daemon's own follower and files, until end is called
// or the test ends. What an app that runs its own core is refused is then refused for what the other side allows, and not
// for want of a replica. A core that has a replica keeps its own.
func (self *Sidecar) UseMemberReplicaForTest(t testing.TB) (end func()) {
	t.Helper()
	if !testing.Testing() {
		panic("a test's own replica stands only in a test binary")
	}
	identity, follower, evs := self.Identity(), self.ConfigFollower(), self.EvsClient()
	if identity == nil || follower == nil {
		t.Fatal("a device that follows no network stands for no app")
	}
	if self.MemberReplica() != nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(self.ctx)
	replica := &MemberReplica{running: self, identity: *identity, ctx: ctx, hostCtx: ctx, cancel: cancel, evs: evs, follower: follower}
	func() {
		self.memberReplicaLock.Lock()
		defer self.memberReplicaLock.Unlock()
		self.memberReplica = replica
		self.notifyMemberReplicaWithLock()
	}()
	// never its Close, which would end the daemon's own follower
	end = func() {
		defer cancel()
		self.memberReplicaLock.Lock()
		defer self.memberReplicaLock.Unlock()
		if self.memberReplica == replica {
			self.memberReplica = nil
			self.notifyMemberReplicaWithLock()
		}
	}
	t.Cleanup(end)
	return end
}

// Puts both dials in place of the member's own, until the test ends.
func (self *Sidecar) useSshDialsForTest(t testing.TB, dial, dialEnclave SshDeviceDial) {
	t.Helper()
	if !testing.Testing() {
		panic("a test's own dials run only in a test binary")
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	swap := func(host *RemoteHarnessHost) *RemoteHarnessHost {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		previous := component.host
		if !component.closed {
			component.host = host
		}
		return previous
	}
	previous := swap(nil)
	remove, err := self.InstallSshRoster(dial, dialEnclave, func(func()) func() { return func() {} })
	if errors.Is(err, ErrRemoteHarnessUnavailable) {
		// the app bound its own between the two steps, which it does once
		previous = swap(nil)
		remove, err = self.InstallSshRoster(dial, dialEnclave, func(func()) func() { return func() {} })
	}
	if err != nil {
		swap(previous)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		remove()
		swap(previous)
	})
}
