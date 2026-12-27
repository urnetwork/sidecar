//go:build !sidecar_http

package sidecar

// An authority that shows the network's direct_links, as ConfigAuthority does (config_direct_links.go).
type subprotocolDirectLinks interface {
	DirectLinksOn() bool
}

// Without it every device would reach the others over the relay alone, and nothing would say so.
var _ subprotocolDirectLinks = (*ConfigAuthority)(nil)

// Whether the network's setting lets its devices reach each other directly, as this side's state stands now. A
// dispatcher with no state behind it has its settings alone (§2.8 EX6), and an authority that shows none allows none.
func (self *Subprotocol) directLinksOn() bool {
	if self.admissions == nil {
		return true
	}
	directLinks, ok := self.admissions.Authority().(subprotocolDirectLinks)
	return ok && directLinks.DirectLinksOn()
}

// Whether a verified peer may be reached directly, which shows this device's address to it: a standing device of this
// network, and not one paired from another (D-PROTO-10).
func (self *Subprotocol) peerMayGoDirect(peer *SubprotocolPeerIdentity) bool {
	if peer.Restricted || peer.Admission != nil && configRowPaired(peer.Admission.Row) || self.peerSuspended(peer) {
		return false
	}
	return self.directLinksOn()
}
