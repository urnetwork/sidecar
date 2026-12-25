//go:build !ios_extension

package sidecar

// Checks the managed follower before cloud cleanup, including a refused genesis before its alarm finishes. It waits for
// the follower's and the log's locks where crossed is nil, and else gives up at one held and notes it.
func (self *SidecarConfigFollower) cloudRevokeStanding(client *ConfigClient, state *ConfigState, networkId Id, crossed *cloudRevokeCrossed) bool {
	if self == nil {
		return false
	}
	if crossed == nil {
		testHookBarrier("identity.revoke.cloud.follower.before", networkId.String())
	}
	if !crossed.take(&self.stateLock) {
		return false
	}
	defer self.stateLock.Unlock()
	return self.state != nil && self.state.Value() == SidecarConfigFollowerStanding && !self.genesisRefused &&
		self.client == client && self.networkId != nil && *self.networkId == networkId &&
		cloudRevokeClientLive(client, state, networkId, crossed) && self.ctx != nil && self.ctx.Err() == nil
}
