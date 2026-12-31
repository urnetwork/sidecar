//go:build ios_extension

// The forwarding host owns a forwarding delegation. It never opens the sidecar's
// identity store, admits a device or releases a contingent browser statement.

package sidecar

import "context"

// An open host store gives the VPN component no sidecar client generation, and no binding to judge.
func (self *Sidecar) reconcileOpen() (bindingWaits bool) {
	self.stopGeneration()
	self.leaveForUnenrolled("")
	return false
}

// The forwarding host is told of no foreground (search_foreground.go), and runs no client generation that would ask.
func (self *Sidecar) SearchForeground() (bool, chan struct{}) {
	return false, nil
}

// The forwarding delegation cannot sign another device's admission.
func sidecarDecideAdmission(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	return ErrSidecarApprovalAuthority
}

// The forwarding role lets no person in: it keeps no invite, so an item that came with one is no approval of its.
func (self *Sidecar) memberJoinRefusal(authority SidecarAuthority, item *sidecarApprovalRecord) error {
	return ErrSidecarFirstDeviceProof
}

// See memberJoinRefusal.
func (self *Sidecar) memberJoinSigning(authority SidecarAuthority, item *sidecarApprovalRecord) SidecarAdmissionSigning {
	return SidecarAdmissionSigning{}
}

// See memberJoinRefusal.
func (self *Sidecar) approvalInvite(authority SidecarAuthority, item *sidecarApprovalRecord) *SidecarApprovalInvite {
	return nil
}

// See memberJoinRefusal.
func sidecarAdmissionEntryApplied(self *Sidecar, authority SidecarAuthority, entry *SidecarAuthorityEntry) {
}

// The forwarding role admits no device, so it keeps none that waits (sidecar_core_listener.go).
type sidecarWaitingDevices struct{}

// Nothing here acts on an accepted core answer but the poll that read it.
func (self *Sidecar) notifySidecarCoreListeners(core *SidecarSyncCore) {}

// A pending mailbox share or owner confirmation cannot be released by the forwarding role.
func (self *Sidecar) checkBrowserAdmissionDependency(ctx context.Context, dependency *browserAdmissionDependency) error {
	return ErrSidecarActRefused
}

// The forwarding delegation cannot retain or replace a device's identity store.
func (self *SidecarInstance) confirmNewNetworkDevice(networkId Id, signIn SidecarSignIn, check func() error) (Id, error) {
	return Id{}, ErrSidecarStartOverStore
}

// The enrolling host finishes a start over that was taken back.
func (self *SidecarInstance) finishStartOverReturnWithLock(networkId Id) error {
	return nil
}

// The same for every network.
func (self *SidecarInstance) finishStartOverReturnsWithLock() error {
	return nil
}

// Only the enrolling host can commit a replacement to sidecar.json.
func (self *SidecarInstance) writeStartOverDocumentWithLock(document *sidecarStateDocument, check func() error) error {
	return ErrSidecarStartOverStore
}

// The forwarding role pairs with no island.
func (self *Sidecar) pairingAdmissionPosted(pending *sidecarPendingStatement, landed bool) {}

// See pairingAdmissionPosted.
func (self *Sidecar) pairingAdmissionDropping(pending *sidecarPendingStatement) error { return nil }
