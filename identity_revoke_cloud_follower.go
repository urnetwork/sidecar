//go:build !ios_extension

package sidecar

// Checks the managed follower before cloud cleanup, including a refused genesis before its alarm finishes.
func (self *SidecarConfigFollower) cloudRevokeStanding(client *ConfigClient, networkId Id) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ctx != nil && self.ctx.Err() == nil && self.state.Value() == SidecarConfigFollowerStanding &&
		!self.genesisRefused && self.client == client && self.networkId != nil && *self.networkId == networkId
}
