// Who may admit a new device, and which admissions wait for this one's signature (owner decisions 110, 112; §5.6's
// signers row; §7.9's counted row). The verified state answers both (SidecarAdmissionAuthority), and every verifier
// judges the statement again, so nothing here decides a right: it decides what a person is asked.
//
//	one signature   a device of a member outside the AdminSet: an Owner's, Admin's or IT admin's device, or the
//	                member's own consented one while self_admit is on
//	k of n          an AdminSet member's device: approve files an AuthorityProposal, or cosigns the one that is open.
//	                It is an admission item on every device whose member may still count, read from the state at each
//	                read, so one filed before this device enrolled is there too
//	one cosign      a device its member's recovery key proposed while self_admit is off
//	k and a wait    a device that an AdminSet member's own recovery key proposed: the cosigns that it takes, and the 72 h
//	                in which it can be stopped (config_recovery.go)
//	an invite       an invited person's first device: the inviting device alone, which holds the invite's join secret, and
//	                with it the person (identity_member_invite.go)
//
// On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What this device may sign on the item's admission: what its signature is worth, and nothing where the admission would
// leave the member a device no one can consent (identity_first_device.go).
func (self *Sidecar) admissionSigning(authority SidecarAuthority, item *sidecarApprovalRecord) SidecarAdmissionSigning {
	signing := SidecarAdmissionSigning{}
	if item.Join != nil {
		signing = self.memberJoinSigning(authority, item)
	} else {
		signing = self.admissionWorth(authority, item)
	}
	if signing.Counts && self.firstDeviceRefusal(authority, item) != nil {
		signing.Counts = false
	}
	return signing
}

// What this device's signature is worth on the item's admission, as the verified state counts it. A browser's
// admission, and any under an authority that does not say, is the member's own consented device's alone (§8.5), and with
// self_admit off a browser's too takes one signature that the log counts. A device that its member has not consented to
// lets in no other of that member's.
func (self *Sidecar) admissionWorth(authority SidecarAuthority, item *sidecarApprovalRecord) SidecarAdmissionSigning {
	identity := self.currentIdentity()
	if identity == nil || item.SidecarId == nil || item.MemberId == nil {
		return SidecarAdmissionSigning{}
	}
	consented := self.consentedFor(authority, *item.MemberId)
	admissions, ok := authority.(SidecarAdmissionAuthority)
	if !ok {
		return SidecarAdmissionSigning{Counts: consented, SignaturesNeeded: 1}
	}
	signing := admissions.AdmissionSigning(identity.SidecarId, *item.SidecarId, *item.MemberId)
	if item.Browser != nil {
		return SidecarAdmissionSigning{Counts: consented && (sidecarSelfAdmits(authority) || signing.Counts && signing.SignaturesNeeded == 1), SignaturesNeeded: 1}
	}
	if item.windowTimeMs != 0 {
		signing.SignaturesNeeded = item.signaturesNeeded
	}
	own, capable := self.approvalCapableAdmission(authority)
	if !capable || *item.SidecarId == identity.SidecarId || own.MemberId == *item.MemberId && !consented {
		signing.Counts = false
	}
	return signing
}

// Whether the log answered an admission request without this device: the device is admitted, by another approver or
// before the request was opened, or was revoked, after which only a paired device's id is admitted again (§7.9). A
// browser's request stays, since its own flow finishes it (identity_browser_admission.go).
func sidecarAdmissionSettled(authority SidecarAuthority, item *sidecarApprovalRecord) bool {
	if item.Kind != SidecarApprovalAdmission || item.Browser != nil || item.SidecarId == nil {
		return false
	}
	admission := authority.Admission(*item.SidecarId)
	return admission != nil && admission.Row != nil && !configPairedAdmissionRow(admission.Row, *item.SidecarId)
}

// The item an admission proposal is on this device, whose member is memberId.
func admissionProposalItem(proposal *SidecarAdmissionProposal, memberId Id, raisedAt time.Time) *sidecarApprovalRecord {
	sidecarId, proposedMemberId := proposal.SidecarId, proposal.MemberId
	return &sidecarApprovalRecord{
		ItemId:            sidecarApprovalItemId(SidecarApprovalAdmission, proposal.ProposalId, 0),
		Kind:              SidecarApprovalAdmission,
		SidecarId:         &sidecarId,
		MemberId:          &proposedMemberId,
		ProposalId:        hex.EncodeToString(proposal.ProposalId),
		Position:          proposal.ProposedAt,
		RaisedAtMs:        raisedAt.UnixMilli(),
		IdentityPublicKey: bytes.Clone(proposal.IdentityPublicKey),
		Capabilities:      proposal.Capabilities,
		signatureCount:    len(proposal.CountedMemberIds),
		signaturesNeeded:  proposal.SignaturesNeeded,
		windowTimeMs:      proposal.WindowTimeMs,
		signed:            slices.Contains(proposal.CountedMemberIds, memberId),
	}
}

// The items open on this device: record's undecided ones, less each admission the log settled, and the admission
// proposals its member signed or may still sign, each in place of a request for the same device. authority is read
// here, so the alarm lock is not held.
func (self *Sidecar) openApprovals(authority SidecarAuthority, record *sidecarAlarmRecord) []*sidecarApprovalRecord {
	proposed := []*sidecarApprovalRecord{}
	admissions, ok := authority.(SidecarAdmissionAuthority)
	if own, capable := self.approvalCapableAdmission(authority); ok && capable {
		for _, proposal := range admissions.AdmissionProposals() {
			raisedAt := time.UnixMilli(0)
			if entries, ok := authority.(SidecarRevokeAuthority); ok {
				if at, known := entries.EntryTime(proposal.ProposedAt); known {
					raisedAt = at
				}
			}
			item := admissionProposalItem(proposal, own.MemberId, raisedAt)
			if !item.signed && !self.admissionSigning(authority, item).Counts {
				continue
			}
			proposed = append(proposed, item)
		}
	}
	items := []*sidecarApprovalRecord{}
	for _, item := range record.Items {
		if item.Decided || sidecarAdmissionSettled(authority, item) {
			continue
		}
		if item.Kind == SidecarApprovalAdmission && item.Browser == nil && slices.ContainsFunc(proposed, item.sameAdmission) {
			continue
		}
		items = append(items, item)
	}
	for _, item := range proposed {
		// one dismissed here stays dismissed; one approved here stays, waiting for the others
		if !slices.ContainsFunc(record.Items, func(held *sidecarApprovalRecord) bool {
			return held.ItemId == item.ItemId && held.Decision == SidecarDecisionDeny
		}) {
			items = append(items, item)
		}
	}
	return items
}

// Whether two items admit the same device alike: its id, member, identity key and capabilities.
func (self *sidecarApprovalRecord) sameAdmission(other *sidecarApprovalRecord) bool {
	return self.SidecarId != nil && other.SidecarId != nil && *self.SidecarId == *other.SidecarId &&
		self.MemberId != nil && other.MemberId != nil && *self.MemberId == *other.MemberId &&
		self.Capabilities == other.Capabilities && bytes.Equal(self.IdentityPublicKey, other.IdentityPublicKey)
}

// The item of an admission proposal entry carried, which this device's member may sign: what approval_pending names,
// so a listener reads what waits at once. Nil for any other entry.
func (self *Sidecar) admissionProposedAt(authority SidecarAuthority, entry *SidecarAuthorityEntry) *sidecarApprovalRecord {
	if !entry.Applied || entry.Signed == nil || bridge.SignedType(entry.Signed.GetType()) != bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		return nil
	}
	admissions, ok := authority.(SidecarAdmissionAuthority)
	own, capable := self.approvalCapableAdmission(authority)
	if !ok || !capable {
		return nil
	}
	for _, proposal := range admissions.AdmissionProposals() {
		if proposal.ProposedAt != entry.Pin.GetVersion() {
			continue
		}
		item := admissionProposalItem(proposal, own.MemberId, time.UnixMilli(entry.TimeMs))
		if !item.signed && self.admissionSigning(authority, item).Counts {
			return item
		}
	}
	return nil
}
