//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// Gives the Harness of a Sidecar built with these settings an agents' container, as an enclave's daemon does, so it
// serves the enclave profile. Set it before the Sidecar is made.
func (self *HarnessSettings) SetContainerForTest(container HarnessContainer) {
	self.container = container
}
