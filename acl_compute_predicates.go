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
	return self.sidecarLogSigner(sidecar) && !sidecar.suspended
}

// sidecarConfigSigner as a check of the log takes it: a Suspend of the person as logSuspended counts it.
func (self *AclState) sidecarLogSigner(sidecar *aclSidecarState) bool {
	return aclConfigSignerAdmission(sidecar) && self.sidecarConsented(sidecar) && !self.logSuspended(sidecar)
}

// §16.6's config_signer(d, M): d's signature counts for memberId wherever DESIGN §7.9 and §8.5 count a device's. What a
// device or a service asks; a check of the log asks logSigner.
func (self *AclState) ConfigSigner(sidecarId Id, memberId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && sidecar.memberId == memberId && self.sidecarConfigSigner(sidecar)
}

// ConfigSigner for a check of the log (sidecarLogSigner).
func (self *AclState) logSigner(sidecarId Id, memberId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && sidecar.memberId == memberId && self.sidecarLogSigner(sidecar)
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
	return self.AgentsEnclaveStanding(sidecarId, nowMs)
}

// Whether the sidecar is an agents' enclave's incarnation in standing at nowMs: a well-formed admission under the
// network's enclaves feature, inside its interval, neither revoked, parked nor suspended. Admitted never answers for
// one, whose row names its sponsor and its tags at once, so a gate that serves an incarnation as itself asks this, as
// the broker does for the incarnation's read of its own row (DESIGN-COMPUTE §11.11, QD-1808).
func (self *AclState) AgentsEnclaveStanding(sidecarId Id, nowMs int64) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && self.agentsEnclaveAdmission(sidecar) && !sidecar.revoked && !sidecar.parked &&
		!sidecar.suspended && agentsEnclaveAdmitted(sidecar, nowMs)
}

// The sponsor an agents' enclave's incarnation in standing at nowMs spends for (DESIGN-COMPUTE §9.4, §11.4): the member
// its row names beside its tags, who must also be the row's sponsor and not suspended. False for any other sidecar.
func (self *AclState) AgentsEnclaveSponsor(sidecarId Id, nowMs int64) (Id, bool) {
	if !self.AgentsEnclaveStanding(sidecarId, nowMs) {
		return Id{}, false
	}
	memberId := self.sidecarState(sidecarId).memberId
	sponsorId, ok := self.view.Sponsor(sidecarId)
	if !ok || sponsorId != memberId || self.suspended[sponsorId] {
		return Id{}, false
	}
	return sponsorId, true
}

// Whether the row names a well-formed agents' enclave under the network's enclaves feature. Standing and the purpose
// for which the admission counts are decided by the caller.
func (self *AclState) agentsEnclaveAdmission(sidecar *aclSidecarState) bool {
	row := sidecar.facts.Row
	if !configRowAgentsShape(row) || self.view.Member(sidecar.memberId) == nil {
		return false
	}
	if !self.enclavesFeatureOn() {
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

// Whether the enclaves feature is on where this view was read. A check of the log asks it too, for an agents' enclave's
// RepoCreate, so a replay of the head's records gives what it knows of the feature (ConfigState.recordedFeatureOn).
func (self *AclState) enclavesFeatureOn() bool {
	if view, tells := self.view.(aclRecordedFeatureView); tells {
		return view.recordedFeatureOn(AuthFeatureEnclaves)
	}
	view, tells := self.view.(aclAuthFeatureView)
	return tells && view.AuthFeatureOn(AuthFeatureEnclaves)
}

// Whether nowMs lies in the incarnation's admission interval. The signed admission takes effect at its entry's time,
// admitted_time_ms, and ends at its not_after, exclusive, so an incarnation holds nothing before its admission's entry,
// whatever its row's position.
func agentsEnclaveAdmitted(sidecar *aclSidecarState, nowMs int64) bool {
	admittedMs := sidecar.facts.Row.GetAdmittedTimeMs()
	return 0 < admittedMs && admittedMs <= nowMs && nowMs < sidecar.notAfterMs
}

// The sponsor's scoped admission predates the operation and stands outside every compromise cascade. When checking
// a particular vault the same signer must figure in its current owner consent list.
func (self *AclState) sidecarEvsConsented(sidecar *aclSidecarState, vault *aclRepoState) bool {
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
		if !self.consentSignerCounts(signer, sidecar.memberId, row.GetAdmittedAt()) {
			return false
		}
		// consentSignerCounts verified the signer's id and its device row.
		return vault == nil || vault.consents[Id(signer)] && self.sidecarConsented(self.sidecarState(Id(signer)))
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
	return (sidecar.notAfterMs == 0 || nowMs < sidecar.notAfterMs) && self.sidecarEvsConsented(sidecar, nil)
}

// Resolve the separate §11.4 vault grant after consent replay. The incarnation takes no ordinary subject class,
// device consent, rule atoms or admin rows. A new snapshot evaluates the sponsor and the live vault again.
func (self *AclState) indexAgentsVaults() {
	for i := range self.sidecars {
		sidecar := &self.sidecars[i]
		if !sidecar.tagged || !configRowEnclave(sidecar.facts.Row) || sidecar.suspended {
			continue
		}
		vaultId, found := self.memberVaultIds[sidecar.memberId]
		if !found {
			continue
		}
		sponsor, ok := self.view.Sponsor(sidecar.id)
		if ok && sponsor == sidecar.memberId && self.sidecarEvsConsented(sidecar, self.repos[vaultId]) {
			sidecar.agentsVaultId = vaultId
		}
	}
}

// Whether the current agents' incarnation can use its sponsor's vault at the service check. The signed interval
// also bounds a cached snapshot. Each requested scope still goes through EvsAccess.
func (self *AclState) HoldsSponsorVault(sidecarId Id, now time.Time) bool {
	return self.sidecarState(sidecarId).holdsSponsorVault(now.UnixMilli())
}

// A verified grant counts only within this incarnation's signed interval.
func (self *aclSidecarState) holdsSponsorVault(nowMs int64) bool {
	return self != nil && self.agentsVaultId != (Id{}) && agentsEnclaveAdmitted(self, nowMs)
}
