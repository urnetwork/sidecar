//go:build !ios_extension

package sidecar

// Checks the managed follower before cloud cleanup, including a refused genesis before its alarm finishes.
func (self *SidecarConfigFollower) cloudRevokeStanding(client *ConfigClient, state *ConfigState, networkId Id) bool {
	if self == nil {
		return false
	}
	testHookBarrier("identity.revoke.cloud.follower.before", networkId.String())
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.state != nil && self.state.Value() == SidecarConfigFollowerStanding && !self.genesisRefused &&
		self.client == client && self.networkId != nil && *self.networkId == networkId &&
		cloudRevokeClientLive(client, state, networkId) && self.ctx != nil && self.ctx.Err() == nil
}
