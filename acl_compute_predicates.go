// DESIGN-COMPUTE §16.6's "Who may do what" (R2-02, CO-43; D-CACL-7, IC-22, IC-23; CACL-M13-01): each right a device's
// row gives is a predicate of its own, read from that row (its member, tags and capability bits), so that an agents'
// enclave, consented for its sponsor and one of their devices (§11.4), never takes its sponsor's approvals or signatures
// by consent alone or by the member-device test alone:
//
//	config_signer(d, M)  d's signature counts for M wherever DESIGN §7.9 and §8.5 count a device's: consented(d, M), d
//	                     untagged, neither read_only nor ephemeral, not suspended, and no bit 3 (ConfigSigner)
//	approval_capable(d)  d approves as a person's device on channels device, presence and harness: config_signer(d, M),
//	                     M its member (ApprovalCapable, acl_consent.go)
//	auto_capable(d, M)   d signs channel-4 decisions on its own runs' requests under auto_ok (§27.9):
//	                     approval_capable(d) with M its member, or d the running incarnation of M's agents' enclave: bit
//	                     3, its admission naming M, standing, under the network's enclaves feature (AutoCapable)
//
// config_signer's half the row alone shows, an untagged member device that is neither read_only nor ephemeral and
// carries no bit 3 (aclConfigSignerAdmission, and configRowSigner over §7.9's rows in config_authority.go), is what each
// signer check below shares, and each keeps its own reading of time and consent, so nothing changes for a row without
// bit 3:
//
//	approval capability   the half, consented now and standing, not suspended (ApprovalCapable)
//	consent signers       the half, consented before the signed position, outside every cascade (consentSignerCounts):
//	                      consent rests on what was signed when it was signed, so a later suspension voids none of it
//	tag owners            the half and standing (CanApplyTag)
//	admission signers,    the half and standing as §7.9's rows give them (ConfigState.anyMemberDevice, countedMember and
//	k of n, config heads  IsConfigWriter)
//
// The literal §16.6 text has the last two test consented(d, M) as well, which today's checks do not, so a release would
// otherwise change who signs in every existing network without a feature (§16.6's turning on): the question
// cacl-m13-01-config-signer-consent holds that reading, and until it is answered these checks add bit 3 alone.
//
// auto_capable's enclave half reads bit 3 and the admission's member from the row, never consented, and the enclaves
// feature from the view where the view can tell it (ConfigState can): a view that cannot, or a state before the
// feature, answers no, so none of it holds before the network turns enclaves on (§16.6's feature table). Until ENC's
// admission accepts bit 3 under that feature, every admission refuses the bit (config_admit.go), this build implements
// no enclaves feature, and the half is inert. evs_member, network_tags and mailbox_seat are CACL-M14-01's.
//
// Pure, on every leg, the page Worker's included: root Id, no connect type. Nothing here creates, derives or unwraps a
// key, and nothing linearizes.

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a view answers of the network's authorization features, where it can (ConfigState does).
type aclAuthFeatureView interface {
	AuthFeatureOn(feature AuthFeature) bool
}

// config_signer's half the row alone shows: a valid untagged admission, neither read_only nor ephemeral, with no bit 3.
func aclConfigSignerAdmission(sidecar *aclSidecarState) bool {
	return sidecar != nil && sidecar.valid && !sidecar.tagged && !sidecar.ephemeral && !sidecar.readOnly &&
		!sidecar.facts.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
}

// config_signer(d, M) for the member d's admission names: its row's half, consented now and not suspended.
func (self *AclState) sidecarConfigSigner(sidecar *aclSidecarState) bool {
	return aclConfigSignerAdmission(sidecar) && self.sidecarConsented(sidecar) && !sidecar.suspended
}

// §16.6's config_signer(d, M): d's signature counts for memberId wherever DESIGN §7.9 and §8.5 count a device's.
func (self *AclState) ConfigSigner(sidecarId Id, memberId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && sidecar.memberId == memberId && self.sidecarConfigSigner(sidecar)
}

// §16.6's auto_capable(d, M) at nowMs: d may sign a channel-4 decision for memberId on its own runs' requests. An
// approval-capable device of that member, or the running incarnation of the member's agents' enclave: bit 3, its
// admission naming the member, admitted and standing at nowMs (not revoked, parked, suspended or past its not_after,
// its member still a member), neither read_only nor ephemeral, under the network's enclaves feature. That the decision
// is on its own request, and is spent by it alone, is the spend check's (approval_compute_auto.go).
func (self *AclState) AutoCapable(sidecarId Id, memberId Id, nowMs int64) bool {
	sidecar := self.sidecarState(sidecarId)
	if sidecar == nil || memberId == (Id{}) || sidecar.memberId != memberId {
		return false
	}
	if self.sidecarConfigSigner(sidecar) {
		return true
	}
	// the enclave half, read from the row alone: an admission valid or not, since one naming its sponsor beside its
	// tags is no valid row until CACL-M14-01 reads bit-3 rows, never by consent
	if !sidecar.facts.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE) || self.view.Member(memberId) == nil {
		return false
	}
	if features, tells := self.view.(aclAuthFeatureView); !tells || !features.AuthFeatureOn(AuthFeatureEnclaves) {
		return false
	}
	return !sidecar.revoked && !sidecar.parked && !sidecar.suspended && !sidecar.ephemeral && !sidecar.readOnly &&
		(sidecar.notAfterMs == 0 || nowMs < sidecar.notAfterMs)
}
