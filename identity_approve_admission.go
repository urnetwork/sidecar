//go:build !ios_extension

// The app and daemon open admission requests and act on the member's confirmed decision.

package sidecar

import (
	"bytes"
	"context"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// approve: the member's consented device admits its member's new device alone, the scoped case (§7.9's signers row), and
// an Owner's, Admin's or IT admin's device admits another member's (owner decision 110). An AdminSet member's new device
// at k > 1 needs a proposal and its cosigns, which this does not file.
func sidecarDecideAdmission(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if decision != SidecarDecisionApprove {
		return nil
	}
	request, err := item.admissionRequest()
	if err != nil {
		return err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	if !self.clientLive() {
		// api ended this device's client, so a statement it signs now would wait for a post that never lands
		return fmt.Errorf("%w: the network ended this device's sign-in, so it takes no approval of its own: approve on another of the network's devices",
			ErrSidecarDevicesPrecondition)
	}
	if !self.admitsFor(authority, request.SidecarId, request.MemberId, request.browser) &&
		(request.inviteId == nil || !self.admitsInvitee(authority, request.MemberId)) {
		return self.admissionRefusal(authority, request.MemberId)
	}
	if request.inviteId != nil {
		return self.admitInvitedDevice(ctx, request, origin, check)
	}
	if request.browser != nil {
		confirmed, _ := ctx.Value(browserAdmissionConfirmation{}).(*BrowserAdmissionTerms)
		if confirmed == nil || *confirmed != *request.browser {
			return ErrBrowserAdmissionConfirmation
		}
		if confirmed.Mode == BrowserAdmissionBurner {
			return self.admitBrowserBurner(ctx, request, origin, check)
		}
	}
	// a page Worker's admission carries §7.10's stale revocations of its member's other Workers (D-TEAM-29)
	var workerId *Id
	if sidecarIsPageWorker(request.Capabilities) || request.browser != nil && request.browser.Mode == BrowserAdmissionMemberPage {
		workerId = &request.SidecarId
	}
	var confirm *protocol.OwnerConfirm
	if request.browser != nil {
		// A pre-existing personal vault's consent list grows on OwnerConfirm.
		confirm = &protocol.OwnerConfirm{SidecarId: request.SidecarId.Bytes()}
	}
	// after an admission the signer commits the device's Add or first wrap in the config group (§5.6's reads row),
	// which GkmClient's config-group commit does once KEYS lands it: any writer leaf commits it meanwhile
	return self.runAdmissionAct(ctx, origin, check, request.MemberId, workerId, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		NetworkId:         identity.NetworkId.Bytes(),
		SidecarId:         request.SidecarId.Bytes(),
		IdentityPublicKey: request.IdentityPublicKey,
		IdentityAlg:       configIdentityAlgDouble,
		MemberId:          request.MemberId.Bytes(),
		Capabilities:      request.Capabilities,
	}, confirm)
}

// Opens an admission item for a new device of this device's member, or of another member's for an admin's device, which
// PendingApprovals lists with its safety number, over the request's identity key's hash, until a person decides it. A
// request's key must have a signing key's length, so the number is never missing from an item a person may approve.
// Answers its id, the newer one of an item asked again.
func (self *Sidecar) OpenAdmission(request *SidecarAdmissionRequest) (Id, error) {
	if request == nil || !isSigningKeyLength(request.IdentityPublicKey) {
		return Id{}, ErrSidecarApprovalUnknown
	}
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err := self.loadAlarmRecord()
	if err != nil {
		return Id{}, err
	}
	subject := append(request.SidecarId.Bytes(), request.IdentityPublicKey...)
	if request.browser != nil {
		if previous := record.browserItem(request.SidecarId, request.MemberId, request.IdentityPublicKey); previous != nil && *previous.Browser != *request.browser {
			return Id{}, ErrSidecarApprovalAuthority
		}
		subject = append(subject, request.browser.identityBytes()...)
	}
	sidecarId := request.SidecarId
	memberId := request.MemberId
	itemId := record.open(&sidecarApprovalRecord{
		ItemId:            sidecarApprovalItemId(SidecarApprovalAdmission, subject, 0),
		Kind:              SidecarApprovalAdmission,
		SidecarId:         &sidecarId,
		MemberId:          &memberId,
		IdentityPublicKey: bytes.Clone(request.IdentityPublicKey),
		Capabilities:      request.Capabilities,
		Browser:           request.browser,
		InviteId:          request.inviteId,
		JoinsAs:           request.joinsAs,
		RaisedAtMs:        self.clock.Now().UnixMilli(),
	})
	return itemId, self.persistAlarmRecord(record)
}
