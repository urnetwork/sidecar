package sidecar

// A refusal of the identity the Sidecar holds now, for a test that ends a generation itself.

// tokenRefusedOf for whatever identity the Sidecar holds, none included.
func (self *Sidecar) tokenRefused(generation int64, reason SidecarStateReason) {
	self.tokenRefusedOf(nil, generation, reason)
}

// generationRefusedOf for the identity the Sidecar holds.
func (self *Sidecar) generationRefused(generation int64) {
	self.generationRefusedOf(self.currentIdentity().SidecarId, generation)
}
