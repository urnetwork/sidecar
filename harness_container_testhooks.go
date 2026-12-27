//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

// Gives a test device's Harness the enclave profile over container, as the measured boot of an enclave does with the
// agents' own (HarnessSettings.ReserveEnclaveProfile): its agents run bash there, and its component, journal, record
// and daemon methods are the release's. Set before the Sidecar opens. Only the sidecar_testhooks build has it, and a
// release leg built with that tag fails make check.
func (self *HarnessSettings) SetContainerForTest(container HarnessContainer) error {
	if self == nil || self.container != nil || container == nil {
		return ErrHarnessContainerUnavailable
	}
	self.container, self.unmeasuredContainer = container, true
	return nil
}
