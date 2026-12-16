//go:build !ios_extension

package sidecar

// Checks the managed follower before cloud cleanup, including a refused genesis before its alarm finishes.
func (self *SidecarConfigFollower) cloudRevokeStanding(client *ConfigClient, state *ConfigState, networkId Id, wait bool) bool {
	if self == nil {
		return false
	}
	if wait {
		testHookBarrier("identity.revoke.cloud.follower.before", networkId.String())
		self.stateLock.Lock()
	} else if !self.stateLock.TryLock() {
		return false
	}
	defer self.stateLock.Unlock()
	return self.state != nil && self.state.Value() == SidecarConfigFollowerStanding && !self.genesisRefused &&
		self.client == client && self.networkId != nil && *self.networkId == networkId &&
		cloudRevokeClientLive(client, state, networkId, wait) && self.ctx != nil && self.ctx.Err() == nil
}
