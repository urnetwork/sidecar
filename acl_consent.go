// §8.5's one consent predicate, consented(d, M), which §5.6, §7.9, §10.9, §11.14 and §16.6 all call and none
// re-derives (D-ACL-22), with §16.6's approval capability and §7.9's tag right, each through DESIGN-COMPUTE §16.6's
// config_signer (acl_compute_predicates.go).
//
// d is consented for M when its admission names M, it is neither ephemeral, paired (bit 5, D-ACL-29) nor parked, and
// one clause holds
// on a signature by neither a sidecar then in a compromise cascade's set P nor a recovery key whose binding
// one signed:
//
//	scoped     M's consented device or M's recovery key signed d's SidecarAdmit, alone or as one of k
//	invited    d's SidecarAdmit carries SIDECAR_CAPABILITY_INVITED and d is M's first admission, revoked
//	           ones included, that is neither ephemeral nor read_only (plan-ACL-invited-consent-evidence)
//	genesis    d signed the network's Genesis
//	confirmed  M's consented device signed an OwnerConfirm{d} or an AdmissionConfirm{d} the rows keep
//
// Consent rests on what M's consented devices signed when they signed it, so the build replays every
// clause in log order: a signer counts at position p only if it was consented for M before p, passes
// config_signer's row half (DESIGN-COMPUTE §16.6, acl_compute_predicates.go: neither read_only nor ephemeral,
// so read-only devices are never consent signers, and no bit 3, so an agents' enclave consents no device), and
// the view's cascade does not void what it signed at p. A consent resting on what P signed therefore returns only through M's own OwnerConfirm or
// AdmissionConfirm from a consented device outside P, and an admin's AdmissionConfirm restores all but
// owner-bound reads (§7.9's lift).
//
// The confirmed clause reads the row's history, SidecarRow.confirmations, never its newest-of-each fields: each
// confirmation that took effect is an event of its own at its own entry, lifting a park or not (QD-1208), so a later
// confirmation of the same kind, an admin's AdmissionConfirm or one P voids, hides no earlier one that still counts,
// and only the owner's consent moves owner-bound access (owner decision 126). A confirmation of a kind no rule writes
// consents nothing.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"bytes"
	"cmp"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a replayed consent event is.
type aclConsentClause int

const (
	aclConsentGenesis aclConsentClause = iota + 1
	aclConsentInvited
	aclConsentScoped
	// one ConfirmationRow, an OwnerConfirm or an AdmissionConfirm alike
	aclConsentConfirmed
)

// One clause that may consent a sidecar, at the position of the entry that carried it.
type aclConsentEvent struct {
	sidecarIndex int32
	position     uint64
	clause       aclConsentClause
	// a confirmed event's signer, as its ConfirmationRow keeps it; empty for the other clauses
	signer []byte
}

// A consent that ended with the entry by which the network's store left the device.
type aclConsentSpan struct {
	from  uint64
	until uint64
}

// Whether a consent of the sidecar's stood once the entry at position was applied.
func (self *aclSidecarState) consentedAsOf(position uint64) bool {
	if self.hasConsent && self.consentedAt <= position {
		return true
	}
	return slices.ContainsFunc(self.formerConsents, func(span aclConsentSpan) bool {
		return span.from <= position && position < span.until
	})
}

// Whether a sidecar_id signer was M's config_signer at position as the replay can tell it (DESIGN-COMPUTE §16.6;
// acl_compute_predicates.go): its row's half, an untagged device of M neither read_only nor ephemeral with no bit 3, and
// consented before position, with what it signed there outside every cascade.
func (self *AclState) consentSignerCounts(signer []byte, memberId Id, position uint64) bool {
	signerId, err := IdFromBytes(signer)
	if err != nil {
		return false
	}
	signerState := self.sidecarState(signerId)
	if signerState == nil || !signerState.former && !aclConfigSignerAdmission(signerState) || signerState.readOnly ||
		signerState.memberId != memberId || position == 0 || !signerState.consentedAsOf(position-1) {
		return false
	}
	return !self.view.CascadeVoids(signer, position)
}

// Whether a 32-byte signer was M's recovery key at position, the binding then current, with what it
// signed there outside every cascade.
func (self *AclState) recoverySignerCounts(signer []byte, memberId Id, position uint64) bool {
	member := self.view.Member(memberId)
	if member == nil || len(signer) == len(Id{}) {
		return false
	}
	// bindings run newest first: the one in force at position is the first carried before it, and with no
	// binding rows the row's own key is the one in effect
	current := member.GetRecoveryKeySha256()
	if 0 < len(member.GetBindings()) {
		current = nil
		for _, binding := range member.GetBindings() {
			if binding.GetAt() < position {
				current = binding.GetKeySha256()
				break
			}
		}
	}
	if len(current) == 0 || !bytes.Equal(current, signer) {
		return false
	}
	return !self.view.CascadeVoids(signer, position)
}

// Whether one event consents its sidecar, given the consents replayed before it.
func (self *AclState) consentEventHolds(event aclConsentEvent) bool {
	sidecar := &self.sidecars[event.sidecarIndex]
	row := sidecar.facts.Row
	switch event.clause {
	case aclConsentGenesis:
		return true
	case aclConsentInvited:
		// the admitting device's signature must stand outside every cascade
		for at, signer := range configRowAdmissions(row) {
			if at == event.position && !self.view.CascadeVoids(signer, event.position) {
				return true
			}
		}
		return false
	case aclConsentScoped:
		for at, signer := range configRowAdmissions(row) {
			if at != event.position {
				continue
			}
			if self.consentSignerCounts(signer, sidecar.memberId, event.position) ||
				self.recoverySignerCounts(signer, sidecar.memberId, event.position) {
				return true
			}
		}
		return false
	case aclConsentConfirmed:
		// either kind counts alike: its signer M's consented device before its entry, outside every cascade
		return self.consentSignerCounts(event.signer, sidecar.memberId, event.position)
	}
	return false
}

// Replays every consent clause in log order, recording where each sidecar was first consented.
func (self *AclState) replayConsent() {
	genesis := self.view.Genesis()
	// each member's first admission that is neither ephemeral nor read_only, revoked ones included
	firstDevices := map[Id]int32{}
	for i := range self.sidecars {
		sidecar := &self.sidecars[i]
		if !sidecar.former && (!sidecar.valid || sidecar.paired) || sidecar.tagged || sidecar.ephemeral || sidecar.readOnly {
			continue
		}
		first, found := firstDevices[sidecar.memberId]
		if !found {
			firstDevices[sidecar.memberId] = int32(i)
			continue
		}
		firstRow := self.sidecars[first].facts.Row
		if sidecar.facts.Row.GetAdmittedAt() < firstRow.GetAdmittedAt() {
			firstDevices[sidecar.memberId] = int32(i)
		}
	}

	events := []aclConsentEvent{}
	for i := range self.sidecars {
		sidecar := &self.sidecars[i]
		// a paired device (bit 5) is consented for no one, so it signs no clause either (D-ACL-29); one that was a
		// member device before the pairing keeps the consent it had then, for what it signed then alone
		if !sidecar.former && (!sidecar.valid || sidecar.paired) || sidecar.tagged || sidecar.ephemeral {
			continue
		}
		row := sidecar.facts.Row
		index := int32(i)
		admittedAt := row.GetAdmittedAt()
		if genesis != nil && Id(genesis.GetOwnerSidecarId()) == sidecar.id && Id(genesis.GetOwnerMemberId()) == sidecar.memberId {
			events = append(events, aclConsentEvent{sidecarIndex: index, position: admittedAt, clause: aclConsentGenesis})
		}
		if sidecar.facts.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED) && !sidecar.readOnly &&
			firstDevices[sidecar.memberId] == index {
			events = append(events, aclConsentEvent{sidecarIndex: index, position: admittedAt, clause: aclConsentInvited})
		}
		if 0 < len(row.GetAdmissionSigners()) {
			events = append(events, aclConsentEvent{sidecarIndex: index, position: admittedAt, clause: aclConsentScoped})
			for at := range configRowAdmissions(row) {
				if admittedAt < at && events[len(events)-1].position != at {
					// admitted again to the store that had left it on an island of its own
					events = append(events, aclConsentEvent{sidecarIndex: index, position: at, clause: aclConsentScoped})
				}
			}
		}
		// every confirmation the history keeps, not only the newest of each kind (QD-1208)
		for _, confirmation := range row.GetConfirmations() {
			// A former pairing's confirmation cannot consent the full admission that replaced it.
			if confirmation.GetAt() < admittedAt {
				continue
			}
			switch confirmation.GetKind() {
			case configConfirmAdmission, configConfirmOwner:
				events = append(events, aclConsentEvent{
					sidecarIndex: index, position: confirmation.GetAt(), clause: aclConsentConfirmed, signer: confirmation.GetSigner(),
				})
			}
		}
	}
	slices.SortStableFunc(events, func(a aclConsentEvent, b aclConsentEvent) int {
		return cmp.Compare(a.position, b.position)
	})
	for _, event := range events {
		sidecar := &self.sidecars[event.sidecarIndex]
		if sidecar.hasConsent {
			continue
		}
		until, member := configRowMemberSpan(sidecar.facts.Row, event.position)
		if last := len(sidecar.formerConsents) - 1; !member || until != 0 && 0 <= last && sidecar.formerConsents[last].until == until {
			// signed for a device that was no member device then, or consented in that time already
			continue
		}
		if !self.consentEventHolds(event) {
			continue
		}
		if until != 0 {
			sidecar.formerConsents = append(sidecar.formerConsents, aclConsentSpan{from: event.position, until: until})
			continue
		}
		sidecar.hasConsent = true
		sidecar.consentedAt = event.position
	}
}

// Judges each EvsShare once: its signer a consented device of the repo's owner, not read_only, when it
// signed, and what it signed outside every cascade, which voids a share signed in P (§7.9). Every reader
// refuses an admin's share of an owner-bound repo, so one the rows hold anyway opens nothing.
func (self *AclState) judgeShares() {
	for _, repo := range self.repos {
		for i := range repo.shares {
			share := &repo.shares[i]
			share.valid = aclRepoKindOwnerBound(repo.kind) && repo.ownerId != (Id{}) &&
				self.consentSignerCounts(share.row.GetSigner(), repo.ownerId, share.row.GetAt())
		}
	}
}

// §8.5's consented(d, M) now, M being the member d's admission names: the replayed consent, d admitted and
// neither revoked, ephemeral nor parked, and its member still a member.
func (self *AclState) sidecarConsented(sidecar *aclSidecarState) bool {
	return sidecar.consented()
}

// See sidecarConsented; for a caller that holds the device's own state alone.
// sidecarConsented's predicate, read from the device's own row.
func (self *aclSidecarState) consented() bool {
	return self.hasConsent && self.valid && !self.paired && !self.tagged && !self.ephemeral && !self.parked &&
		!self.revoked && !self.memberGone
}

// §8.5's consented(d, M) for the member d's admission names, the one predicate every caller uses (D-ACL-22).
func (self *AclState) Consented(sidecarId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && self.sidecarConsented(sidecar)
}

// Whether d is consented for this member: Consented, with d's admission naming memberId.
func (self *AclState) ConsentedFor(sidecarId Id, memberId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && sidecar.memberId == memberId && self.sidecarConsented(sidecar)
}

// Whether d was this member's config_signer when it signed at authPosition and has been removed or lost since: what it
// signed then stands where a store takes the newest fact a device of the member left, never a setting (QD-1392). False
// for a compromised device, whose cascade answers for what it signed, and for any other revocation.
func (self *AclState) ConsentedForBeforeRemoval(sidecarId Id, memberId Id, authPosition uint64) bool {
	sidecar := self.sidecarState(sidecarId)
	if sidecar == nil || !sidecar.revoked || sidecar.parked || sidecar.facts.Row.GetRevokedAt() <= authPosition {
		return false
	}
	switch sidecar.facts.Row.GetRevokeReason() {
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED:
		// signed on the state at authPosition, so where the next entry would stand
		return self.consentSignerCounts(sidecarId.Bytes(), memberId, authPosition+1)
	default:
		return false
	}
}

// §16.6's approval_capable(d): config_signer(d, M), M its member (DESIGN-COMPUTE §16.6): consented, untagged, neither
// ephemeral nor read_only, with no bit 3, so an agents' enclave approves nothing on a person's channel. A suspended one
// approves nothing either, since a Suspend removes its activations (§8.6).
func (self *AclState) ApprovalCapable(sidecarId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && self.sidecarConfigSigner(sidecar)
}

// Whether the signing sidecar may apply a tag, for §7.9's scoped row: config_signer's row half (an untagged member
// device, neither read_only nor ephemeral, with no bit 3; DESIGN-COMPUTE §16.6) and standing (not revoked, parked or
// suspended), of a member the tag atom's tagOwners name, as the rows carry them expanded to member_ids
// (plan-ACL-atom-and-rule-ids #4). A tag no row holds has no owner. Consent is not read here, as it never was
// (acl_compute_predicates.go's file comment).
func (self *AclState) CanApplyTag(signerSidecarId Id, tagId Id) bool {
	signer := self.sidecarState(signerSidecarId)
	if !aclConfigSignerAdmission(signer) || signer.revoked || signer.parked || self.logSuspended(signer) || signer.memberGone {
		return false
	}
	atomIndex, found := self.atomIndexes[tagId]
	if !found {
		return false
	}
	atomRow := self.atomRow(atomIndex)
	if atomRow == nil {
		return false
	}
	for _, ownerBytes := range atomRow.GetTagOwnerMemberIds() {
		if Id(ownerBytes) == signer.memberId {
			return true
		}
	}
	return false
}
