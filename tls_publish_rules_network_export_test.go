//go:build !sidecar_http && !ios_extension

// The bridge the tests of a sign-in save whose network moves (tls_publish_rules_network_hooks_test.go) reach the save's
// network barrier and a Sidecar's enrolled network through: the barrier's name, which a schedule under
// sidecar_testhooks holds, and a move of the network as an enrollment elsewhere or a logout makes it first. Tests only.

package sidecar

// The barrier a save in a named network passes once it planned, keyed by that network (aclTlsBlockSaveBarrierNetwork).
const AclTlsBlockSaveBarrierNetwork = aclTlsBlockSaveBarrierNetwork

// Points the network this Sidecar is enrolled in at networkId, at none for nil, and answers what puts the one before
// back.
func (self *Sidecar) MoveNetworkForTest(networkId *Id) func() {
	move := func(to *Id) *Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		before := self.networkId
		self.networkId = nil
		if to != nil {
			id := *to
			self.networkId = &id
		}
		return before
	}
	before := move(networkId)
	return func() {
		move(before)
	}
}
