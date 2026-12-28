//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// A person's links to their own agents' enclaves from an app or a terminal attached to ur daemon (owner decisions 1681
// and 1682; DESIGN-COMPUTE §7.10): they follow a session there, answer it and open its files as from their phone, and
// no unlock of this computer is asked, as none is for a command there (owner decision 1664). A program of the same
// user could do so too. The owner knew that and said yes.
//
//	whose         the member's own agents' enclaves alone, as their vault's settings name them and the signed config admits
//	              them. An enclave of another member or of another network keeps the refusal it had, and so does every
//	              device, which asks for the unlock (harness_device_link.go)
//	a permission  of one control connection, for all of them. It ends with the connection, a lock and a sign-out, and its
//	              links end with it. One link ends too once this device, its member or the enclave is not what it was
//	              opened for, as an app's does
//	who           the person's control session, with no agent among its ancestors, looked at anew for each link
//	the files     of an attached session are open while it is attached, to the person's calls of the daemon and by the
//	              enclave's own bounds for that session (file_open_remote.go). A joined one has none
//	a place       for the steps of this computer's own agents, while a session there is attached, as a device is one and as
//	              in an app. A step that starts there has the approvals and the limits of any agent started there
//	the record    a link that opens is written into this device's record, as a link to a device is
//
// What proves the enclave, what a session there may ask for and what needs an approval is the link's and the enclave's own,
// the same as for an app with its own core.

package sidecar

import "context"

// The permission of this connection for the member's own agents' enclaves.
func (self *harnessDeviceLinks) enclavePermit(ctx context.Context) (*harnessLinkPermit, error) {
	if !self.admitted(ctx) {
		return nil, ErrHarnessPersonOnly
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.enclaves != nil && self.enclaves.current() {
		return self.enclaves, nil
	}
	life, end := self.whileOpen(self.life)
	permit := &harnessLinkPermit{
		life:        life,
		capture:     self.core.captureEnclaveCommandScope,
		current:     func() bool { return life.Err() == nil },
		opened:      self.recordLink,
		ownEnclaves: true,
	}
	if !permit.current() {
		end()
		return nil, ErrHarnessRpcClosed
	}
	self.enclaves = permit
	return permit, nil
}

// Whether the signed config admits sidecarId as an agents' enclave of this device's own member. A session names its
// holder by that id, so a join of one in an enclave does too. Whether it runs, the listing says.
func (self *Sidecar) isOwnAgentsEnclave(sidecarId Id) bool {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if err != nil || identity == nil {
		return false
	}
	memberId, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	admission, enclave := ConfigRowEnclaveAdmission(state.SidecarRow(sidecarId))
	return ok && enclave && admission.Agents && admission.MemberId == memberId
}
