//go:build ios_extension

// The extension opens the app's instance and never erases from it: a network the app marked (identity_erase.go) does
// not open here, and the app's next start goes on with it.

package sidecar

// No erase is taken up again in this build.
func (self *SidecarInstance) resumeNetworkErases() {}

// There are no left stores to take up again in this build.
func (self *SidecarInstance) resumeLeftStores(elsewhere func(networkId Id, inUse []Id) error) {}

// There are no kept removals to take up again in this build.
func (self *SidecarInstance) resumeKeptRemovals(elsewhere func(networkId Id, placeId Id) error) {}

// What a start over kept goes in the app, which holds it.
func (self *SidecarInstance) keepsForAdmission(networkId Id) bool { return false }

// Reports a pending erase, which this build doesn't finish itself.
func (self *SidecarInstance) finishNetworkEraseWithLock(networkId Id) error {
	if self.networkErasePending(networkId) {
		return ErrSidecarErasePending
	}
	return nil
}
