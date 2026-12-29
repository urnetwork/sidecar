//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// A source-build test's device follows its network as ur daemon's does and opens no member replica, so a call that only
// an app may make is refused on it (member_team_scope.go). A test that makes such a call as the device's app takes the
// replica's place with the follower the device runs already.
package sidecar

import (
	"context"
	"testing"
)

// Has this device's core stand for its person's app, over the follower and the evs client it uses, until the function it
// returns is called. A core that has a replica keeps its own.
func (self *Sidecar) UseMemberReplicaForTest(t testing.TB) func() {
	t.Helper()
	if !testing.Testing() {
		panic("a test's own replica runs only in a test binary")
	}
	identity, follower, evs := self.Identity(), self.ConfigFollower(), self.EvsClient()
	if identity == nil || follower == nil {
		t.Fatal("a device that follows no network stands for no app")
	}
	self.memberReplicaLock.Lock()
	defer self.memberReplicaLock.Unlock()
	if self.memberReplica != nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(follower.ctx)
	replica := &MemberReplica{running: self, ctx: ctx, hostCtx: follower.ctx, cancel: cancel, identity: *identity, evs: evs, follower: follower}
	self.memberReplica = replica
	self.notifyMemberReplicaWithLock()
	return func() {
		self.memberReplicaLock.Lock()
		defer self.memberReplicaLock.Unlock()
		// the replica alone ends: the follower stays the device's own
		cancel()
		if self.memberReplica == replica {
			self.memberReplica = nil
			self.notifyMemberReplicaWithLock()
		}
	}
}
