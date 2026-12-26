//go:build !ios_extension && !sidecar_http

package sidecar

// The component that serves the member's shares from this device (program_share_serve.go).
const programShareServerComponentName = "program-shares"

// Whether this device serves the links of its member's shared programs now: ur's daemon does, and a Mac's app that runs
// its Sidecar itself. The builds of a phone and the page hold no such component, so there it is always false.
func (self *Sidecar) ServesProgramShares() bool {
	leg, ok := self.leg.(*sidecarConnectLeg)
	return ok && !self.isClosed() && leg.listed(programShareServerComponentName)
}
