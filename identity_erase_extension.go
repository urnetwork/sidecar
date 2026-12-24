//go:build ios_extension

// The extension opens the app's instance and never erases from it: a network the app marked (identity_erase.go) does
// not open here, and the app's next start goes on with it.

package sidecar

func (self *SidecarInstance) resumeNetworkErases() {}

func (self *SidecarInstance) resumeLeftStores(elsewhere func(networkId Id, inUse []Id) error) {}

func (self *SidecarInstance) resumeKeptRemovals(elsewhere func(networkId Id, placeId Id) error) {}

// What a start over kept goes in the app, which holds it.
func (self *SidecarInstance) keepsForAdmission(networkId Id) bool { return false }

func (self *SidecarInstance) finishNetworkEraseWithLock(networkId Id) error {
	if self.networkErasePending(networkId) {
		return ErrSidecarErasePending
	}
	return nil
}
