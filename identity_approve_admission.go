//go:build !ios_extension

// The app and daemon open admission requests and act on the person's confirmed decision.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether the signature under a device's admission takes the person's key though the log may ask none: in ur.io's page Worker,
// inPage, for a device that a recovery code brings. A page that holds no key signs none, so no script of ur.io's lets one in.
func (self *sidecarApprovalRecord) recoveryKeyed(inPage bool) bool {
	return inPage && self.windowTimeMs != 0
}

// approve signs the new device's SidecarAdmit where one signature admits it, and for an AdminSet member's device files
// the AuthorityProposal of it, or cosigns the one that is open already (identity_admission_signing.go).
func sidecarDecideAdmission(ctx context.Context, self *Sidecar, authority SidecarAuthority, item *sidecarApprovalRecord, decision string, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if item.Join != nil {
		return self.decideMemberJoin(ctx, item, decision, origin, check)
	}
	if decision != SidecarDecisionApprove {
		return nil
	}
	if item.SidecarId != nil && item.MemberId != nil {
		// it may have been said whose the device is only after its item was opened
		if err := self.anothersDeviceRefusal(*item.SidecarId, *item.MemberId); err != nil {
			return err
		}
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
	if err := self.admissionRefusal(authority, item); err != nil {
		return err
	}
	signing := self.admissionSigning(authority, item)
	if item.ProposalId != "" {
		proposalId, err := hex.DecodeString(item.ProposalId)
		if err != nil || len(proposalId) != sha256.Size {
			return ErrSidecarApprovalUnknown
		}
		act, err := self.newAct(origin)
		if err != nil {
			return err
		}
		act.keyed = item.recoveryKeyed(sidecarEnrolledPageLeg)
		if err := act.Add(bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{ProposalId: proposalId}); err != nil {
			return err
		}
		_, err = act.Run(ctx, check)
		return err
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
	if item.letsInBrowser(authority) {
		workerId = &request.SidecarId
	}
	var confirm *protocol.OwnerConfirm
	if request.browser != nil {
		// A pre-existing personal vault's consent list grows on OwnerConfirm.
		confirm = &protocol.OwnerConfirm{SidecarId: request.SidecarId.Bytes()}
	}
	admit := &protocol.SidecarAdmit{
		NetworkId:         identity.NetworkId.Bytes(),
		SidecarId:         request.SidecarId.Bytes(),
		IdentityPublicKey: request.IdentityPublicKey,
		IdentityAlg:       configIdentityAlgDouble,
		MemberId:          request.MemberId.Bytes(),
		Capabilities:      request.Capabilities,
	}
	if 1 < signing.SignaturesNeeded {
		act, err := self.newAct(origin)
		if err != nil {
			return err
		}
		if err := act.addProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, nil); err != nil {
			return err
		}
		return self.runWorkerAct(ctx, act, check, request.MemberId, workerId, nil)
	}
	// after an admission the signer delivers the device its first wrap of the config's key (§5.6's reads row): any
	// other writer does it where this device can't
	return self.runAdmissionAct(ctx, origin, check, request.MemberId, workerId, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, confirm)
}

var (
	// The device is in the log already, admitted or revoked: there is nothing to approve.
	ErrSidecarAdmissionSettled = errors.New("the device is admitted or revoked already")
	// What api answers about the device does not prove it a device of this network waiting to be admitted.
	ErrSidecarAdmissionIdentity = errors.New("the device's identity could not be verified")
	// The device was to be let in as this device's own person's, and it is somebody else's.
	ErrSidecarAdmissionMember = errors.New("the device is another person's: it is let in under their name, from the list of what waits")
)

// Opens the admission item of a device that enrolled in this network and that no SidecarAdmit names, under the member
// it is said to be a device of: how a member's or an admin's device takes up one api lists. api's word for the member
// and for the device is not trusted: the item carries the key the device's own binding signed, whose safety number the
// person compares with the one the device shows, and the member it names is theirs to know. Refused before it is read
// where this device's signature would not count, and where no one could consent the device for its member, saying which
// (identity_first_device.go). A browser of this device's own member is refused where api doesn't name it as one that
// stays, and any other device of theirs where api doesn't name it as one that this person set up (ownDeviceRefusal).
// Answers the item's id, or the open proposal's of the same device.
func (self *Sidecar) OpenDeviceAdmission(ctx context.Context, sidecarId Id, memberId Id) (Id, error) {
	ready := func() (*SidecarIdentity, SidecarAuthority, error) {
		identity, authority := self.currentIdentity(), self.authority()
		if identity == nil || authority == nil || authority.Pin() == nil {
			return nil, nil, ErrSidecarActNoAuthority
		}
		item := &sidecarApprovalRecord{Kind: SidecarApprovalAdmission, SidecarId: &sidecarId, MemberId: &memberId}
		if sidecarAdmissionSettled(authority, item) {
			return nil, nil, ErrSidecarAdmissionSettled
		}
		if !self.admissionWorth(authority, item).Counts {
			return nil, nil, ErrSidecarApprovalNotEligible
		}
		if err := self.anothersDeviceRefusal(sidecarId, memberId); err != nil {
			return nil, nil, err
		}
		if err := self.firstDeviceRefusal(authority, item); err != nil {
			return nil, nil, err
		}
		return identity, authority, nil
	}
	identity, _, err := ready()
	if err != nil {
		return Id{}, err
	}
	binding, err := self.waitingDeviceBinding(ctx, identity, sidecarId)
	if err != nil {
		return Id{}, err
	}
	if !binding.Browser {
		if err := self.ownDeviceRefusal(ctx, sidecarId, memberId); err != nil {
			return Id{}, err
		}
	} else if own, ok := self.OwnMemberId(); !ok || own == memberId {
		// a quick burner is a browser too, and asks for one mailbox for a while: only ur approve burner gives it that, and
		// a yes here is for a browser that stays. api answers this of the caller's own devices alone
		page, err := self.sidecarApi.browserAdmissionBinding(ctx, identity.NetworkId, sidecarId, BrowserAdmissionPage)
		if err != nil {
			return Id{}, err
		}
		if !bytes.Equal(page.IdentityPublicKey, binding.IdentityPublicKey) {
			return Id{}, ErrSidecarAdmissionIdentity
		}
	}
	// the state may have moved while api answered
	current, authority, err := ready()
	if err != nil {
		return Id{}, err
	}
	if current.SidecarId != identity.SidecarId || current.NetworkId != identity.NetworkId {
		return Id{}, ErrSidecarActNoAuthority
	}
	request := &SidecarAdmissionRequest{SidecarId: sidecarId, MemberId: memberId, IdentityPublicKey: binding.IdentityPublicKey,
		Capabilities: binding.browserCapability()}
	if admissions, ok := authority.(SidecarAdmissionAuthority); ok {
		for _, proposal := range admissions.AdmissionProposals() {
			if proposal.SidecarId == sidecarId && proposal.MemberId == memberId && proposal.Capabilities == request.Capabilities &&
				bytes.Equal(proposal.IdentityPublicKey, request.IdentityPublicKey) {
				return sidecarApprovalItemId(SidecarApprovalAdmission, proposal.ProposalId, 0), nil
			}
		}
	}
	return self.OpenAdmission(request)
}

// Refuses sidecarId as one of memberId's devices, where memberId is this device's own person and an invitation that this
// device verified, or api, names another one: let in so, somebody else's device would have all that this person's have. Api's
// word lets nothing in here, it only keeps out.
func (self *Sidecar) anothersDeviceRefusal(sidecarId Id, memberId Id) error {
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil {
		return nil
	}
	if own := authority.Admission(identity.SidecarId); own == nil || own.MemberId != memberId {
		return nil
	}
	record, err := self.readAlarmRecord()
	if err != nil {
		return err
	}
	joins := slices.ContainsFunc(record.Items, func(item *sidecarApprovalRecord) bool {
		return item.Join != nil && item.SidecarId != nil && *item.SidecarId == sidecarId && item.MemberId != nil && *item.MemberId != memberId
	})
	if joins || slices.ContainsFunc(self.waitingDevices.get(), func(device SidecarSyncCoreDevice) bool {
		return device.SidecarId == sidecarId && device.MemberId != memberId
	}) {
		return ErrSidecarAdmissionMember
	}
	return nil
}

// Refuses sidecarId as one of memberId's devices, where memberId is this device's own person and nobody says that they set
// it up: neither the log, which has a device paired for reach alone under its member already, nor api, whose list of the
// devices that wait is of the caller's own person's. anothersDeviceRefusal knows only the devices that something named
// as another's, and nothing names a colleague's later device while each member lets in their own. No answer is a refusal.
// Api's word lets nothing in here either: the person still compares the device's number.
func (self *Sidecar) ownDeviceRefusal(ctx context.Context, sidecarId Id, memberId Id) error {
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil {
		return ErrSidecarActNoAuthority
	}
	if own := authority.Admission(identity.SidecarId); own == nil {
		return ErrSidecarActNoAuthority
	} else if own.MemberId != memberId {
		return nil
	}
	if admitted := authority.Admission(sidecarId); admitted != nil && admitted.MemberId == memberId {
		return nil
	}
	devices, err := self.sidecarApi.Waiting(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(devices, func(device *SidecarWaitingDevice) bool { return device.SidecarId == sidecarId }) {
		return ErrSidecarAdmissionMember
	}
	return nil
}

// The binding of a device that enrolled in identity's network, with the identity key that signed it and whether the
// device runs in a browser: api names the binding, and nothing api says of the device counts without it.
func (self *Sidecar) waitingDeviceBinding(ctx context.Context, identity *SidecarIdentity, sidecarId Id) (*SidecarIdentityBinding, error) {
	record, err := self.sidecarApi.GetIdentity(ctx, sidecarId, 0)
	if err != nil {
		return nil, err
	}
	if record.Status != "active" || record.IdentityAlg != configIdentityAlgDouble {
		return nil, ErrSidecarAdmissionIdentity
	}
	binding, err := VerifySidecarIdentityBinding(record.Binding)
	if err != nil || binding.NetworkId != identity.NetworkId || binding.SidecarId != sidecarId ||
		!bytes.Equal(record.IdentityPublicKey, binding.IdentityPublicKey) {
		return nil, ErrSidecarAdmissionIdentity
	}
	return binding, nil
}

// Opens an admission item for a member's new device, which PendingApprovals lists with its safety number, over the
// request's identity key's hash, until a person decides it. A request's key must have a signing key's length, so the
// number is never missing from an item a person may approve. Answers its id, the newer one of an item asked again.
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
		RaisedAtMs:        self.clock.Now().UnixMilli(),
	})
	return itemId, self.persistAlarmRecord(record)
}
