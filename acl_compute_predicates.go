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
//	                     approval_capable(d) with M its member, or d an incarnation of M's agents' enclave with a
//	                     well-formed, standing admission under the network's enclaves feature (AutoCapable)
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
// auto_capable's enclave half reads the identity, sponsor, bit 3 and enclave tags from the admission row. It applies
// only where the view reports the enclaves feature on (§16.6's feature table). evs_member uses that same admission
// shape and the sponsor's scoped consent to decide whose device the incarnation is for repo access. Both hold only
// inside the admission's interval, from its entry's time to its not_after (agentsEnclaveAdmitted).
//
// Pure, on every leg, the page Worker's included: root Id, no connect type. Nothing here creates, derives or unwraps a
// key, and nothing linearizes.

package sidecar

import (
	"bytes"
	"slices"
	"time"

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
// approval-capable device of that member, or the member's agents' enclave with a well-formed admission for d and M,
// standing at nowMs, inside its admission interval, under the network's enclaves feature. The spend check binds the
// decision to its own request and spender (approval_compute_auto.go).
func (self *AclState) AutoCapable(sidecarId Id, memberId Id, nowMs int64) bool {
	sidecar := self.sidecarState(sidecarId)
	if sidecar == nil || memberId == (Id{}) || sidecar.memberId != memberId {
		return false
	}
	if self.sidecarConfigSigner(sidecar) {
		return true
	}
	return self.agentsEnclaveAdmission(sidecar) && !sidecar.revoked && !sidecar.parked && !sidecar.suspended &&
		agentsEnclaveAdmitted(sidecar, nowMs)
}

// Whether the row names a well-formed agents' enclave under the network's enclaves feature. Standing and the purpose
// for which the admission counts are decided by the caller.
func (self *AclState) agentsEnclaveAdmission(sidecar *aclSidecarState) bool {
	row := sidecar.facts.Row
	if row.GetCapabilities() != configCapabilityEnclave || self.view.Member(sidecar.memberId) == nil {
		return false
	}
	if features, tells := self.view.(aclAuthFeatureView); !tells || !features.AuthFeatureOn(AuthFeatureEnclaves) {
		return false
	}
	enclave, ok := ConfigRowEnclaveAdmission(row)
	if !ok || !enclave.Agents || enclave.MemberId != sidecar.memberId || !bytes.Equal(row.GetSidecarId(), sidecar.id.Bytes()) {
		return false
	}
	// a nonempty admission interval with a start: only the genesis device has no admission time
	admittedMs := row.GetAdmittedTimeMs()
	return !sidecar.ephemeral && !row.GetEphemeral() && 0 < admittedMs && admittedMs < row.GetNotAfter()
}

// Whether nowMs lies in the incarnation's admission interval. The signed admission takes effect at its entry's time,
// admitted_time_ms, and ends at its not_after, exclusive, so an incarnation holds nothing before its admission's entry,
// whatever its row's position.
func agentsEnclaveAdmitted(sidecar *aclSidecarState, nowMs int64) bool {
	admittedMs := sidecar.facts.Row.GetAdmittedTimeMs()
	return 0 < admittedMs && admittedMs <= nowMs && nowMs < sidecar.notAfterMs
}

// The consent that counts for an owner's repo at this position. An agents' enclave counts through the sponsor's
// consented admission signer at the admission's position, outside every compromise cascade.
func (self *AclState) sidecarEvsConsented(sidecar *aclSidecarState) bool {
	if !configRowEnclave(sidecar.facts.Row) {
		return self.sidecarConsented(sidecar)
	}
	if !sidecar.tagged || sidecar.revoked || sidecar.parked || !self.agentsEnclaveAdmission(sidecar) {
		return false
	}
	row := sidecar.facts.Row
	if !bytes.Equal(row.GetSponsor(), sidecar.memberId.Bytes()) {
		return false
	}
	return slices.ContainsFunc(row.GetAdmissionSigners(), func(signer []byte) bool {
		return self.consentSignerCounts(signer, sidecar.memberId, row.GetAdmittedAt())
	})
}

// Whether the sidecar is a standing, consented device of memberId for evs at now. This establishes its member identity
// for repo access. Each repo's rights are evaluated at the operation's authorization check. An agents' enclave is one
// only inside its admission interval (agentsEnclaveAdmitted), as for auto_capable.
func (self *AclState) EvsMember(sidecarId Id, memberId Id, now time.Time) bool {
	sidecar := self.sidecarState(sidecarId)
	if sidecar == nil || memberId == (Id{}) || sidecar.memberId != memberId || sidecar.suspended {
		return false
	}
	nowMs := now.UnixMilli()
	if configRowEnclave(sidecar.facts.Row) && !agentsEnclaveAdmitted(sidecar, nowMs) {
		return false
	}
	return (sidecar.notAfterMs == 0 || nowMs < sidecar.notAfterMs) && self.sidecarEvsConsented(sidecar)
}
