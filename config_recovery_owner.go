// An Owner's own recovery (owner decisions 1343, 1350 and 1355; DESIGN §7.9's Recovery). An Owner who lost every device
// comes back by their recovery code, and no Admin can keep them out:
//
//	alone     their recovery key alone lets in one new device of theirs, 72 h after it signed, without a second signature.
//	          Every other statement that a recovery key signs still takes its k of n, and so does every other member's
//	          recovery
//	veto      only an Owner's device stops it, the person's own among them, each one its person agreed to
//	          (config_recovery_veto.go)
//	newest    of several that wait with one Owner's code, the last signed goes in alone and closes the others: a person
//	          who starts again on another device gets in with that one, and somebody else with the code is held off for as
//	          long as its owner signs after them. An older one goes in by its k signatures, and only with another
//	          person's among them, also where one signature is enough: the code itself says nothing of who holds it
//	contest   a device that the same code let in can't stop the next recovery by it: its veto only takes away "alone"
//	          (ProposalRow.contested_at). So a thief who got in with the code can't keep its owner out: that person asks
//	          an admin, who signs, and the two take the thief's device out. The same goes for a compromise that no Owner
//	          signed, of the device on which the code was made less than 14 days before
//	          (RecoveryBindingRow.contested_at): the code may be the thief's own. A recovery whose 72 h begin 28 days or
//	          more after the code was made goes in alone again, however many reports came, so no admin keeps an Owner out
//	          for good by it. One that began earlier takes its signatures to its end (owner decision 1392): what its
//	          person was told when it began stays true, and they can begin another. A contest that waits off the log
//	          counts for nothing, since its device could then stop every reader (ConfigLog.HoldVeto)
//	voids     a changed set of admins leaves it open while they are an Owner before and after. A rebind of the code, which
//	          takes the person's own device, and their removal or their leaving the role, which takes an Owner's signature,
//	          close it
//	beside    nobody else's recovery key signs it. That would start its 72 h again, and a change of that person's code
//	          would close it. Whoever helps signs with a device, which does neither
//	cascade   a compromise that no Owner signed voids no Owner's recovery code, whatever its since_n, and parks no device
//	          that one let in (config_cascade.go)
//	after     the device it let in is revoked or suspended only with an Owner's signature, as long as that person is an
//	          Owner: otherwise the admins would end each recovery an hour late instead. That holds from the proposal on
//	          for the device it names, one that isn't in the network yet, whose id nobody else admits meanwhile, and for a
//	          suspension of an Owner as a person. A device that the code let in suspends neither its person nor their
//	          next device by the same way in, alone
//	suspended while an Owner is suspended as a person their code signs nothing that counts, as their devices don't
//	          (recoveryKeySigns), so whoever stole it gets nothing in by it
//
// Everything here holds from the team_roles feature on, since older readers judge a recovery by the old rules. In a
// network without it an Owner's recovery takes its k signatures as before; there whoever keeps the log takes, and a device
// signs, none of what this file keeps from the admins (ConfigState.CheckOwnerSigned).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How new an Owner's code is when a compromise that no Owner signed makes its recoveries take their signatures, and how
// old it is once that ends. By the entry times of the binding, and of the report or of the start of a recovery's 72 h:
// the log's keeper sets them, so no signer picks one.
const (
	configFreshCodeMs     = int64(14 * 24 * 60 * 60 * 1000)
	configContestedCodeMs = int64(28 * 24 * 60 * 60 * 1000)
)

// Who may stop a recovery, as SidecarApprovalItem.StopBy and TeamAccessProposal.StopBy say it.
const (
	// an Owner's device, the person's own among them
	SidecarStopByOwner = "owner"
	// an Owner's or Admin's device, or another member's of the AdminSet
	SidecarStopByAdmin = "admin"
)

// Whose device the proposal lets back in by their own recovery key, where that person is an Owner at this state. False
// for every other proposal, one that an Owner's key only helped sign among them.
func (self *ConfigState) ownerRecovery(proposal *configProposal) (Id, bool) {
	if proposal == nil || proposal.statement == nil || !proposal.windowed() {
		return Id{}, false
	}
	admit, ok := proposal.statement.body.(*protocol.SidecarAdmit)
	if !ok {
		return Id{}, false
	}
	admission, err := configSidecarAdmission(admit)
	if err != nil || admission.tagged || admission.ephemeral || !self.isOwner(admission.memberId) {
		return Id{}, false
	}
	return admission.memberId, slices.ContainsFunc(proposal.statement.signers, func(signer ConfigSigner) bool {
		return signer.Kind == ConfigSignerRecovery && signer.MemberId == admission.memberId
	})
}

// Whether the member is an Owner at this state.
func (self *ConfigState) isOwner(memberId Id) bool {
	return self.members[memberId].GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER
}

// Whether the proposal's recovery key alone lets its device in, once the window ran: an Owner's own recovery, under their
// code in effect, contested by none, and the last one signed of those of theirs that wait at timeMs. How old the code is
// counts at the window's start, never at timeMs, so one that began short of it doesn't come to go in alone later.
func (self *ConfigState) recoversAlone(proposal *configProposal, timeMs int64) bool {
	memberId, owners := self.ownerRecovery(proposal)
	if !owners || !self.recordedFeatureOn(AuthFeatureTeamRoles) {
		return false
	}
	if !slices.ContainsFunc(proposal.statement.signers, func(signer ConfigSigner) bool {
		return signer.Kind == ConfigSignerRecovery && signer.MemberId == memberId && self.recoveryKeySigns(signer)
	}) {
		return false
	}
	if proposal.row.GetContestedAt() != 0 {
		return false
	}
	if self.codeContested(memberId, proposal.row.GetWindowTimeMs()) {
		return false
	}
	for proposalId, other := range self.proposals {
		if proposalId == proposal.id || !other.open(timeMs) || other.row.GetWindowEntry() <= proposal.row.GetWindowEntry() {
			continue
		}
		if otherId, owners := self.ownerRecovery(other); owners && otherId == memberId {
			return false
		}
	}
	return true
}

// Whether a report contested the member's code in effect, for a recovery whose window begins at windowTimeMs.
func (self *ConfigState) codeContested(memberId Id, windowTimeMs int64) bool {
	binding := self.CurrentBinding(memberId)
	return binding.GetContestedAt() != 0 && windowTimeMs < binding.GetTimeMs()+configContestedCodeMs
}

// Whether the code in effect of a member who holds rights is enough for a new device of theirs, once the window ran, for a
// recovery that begins at this state: an Owner's, as recoversAlone says, and anybody's where one signature is enough.
func (self *ConfigState) codeAlone(memberId Id) bool {
	if self.isOwner(memberId) && self.recordedFeatureOn(AuthFeatureTeamRoles) {
		return !self.codeContested(memberId, self.timeMs)
	}
	needed, _ := self.Threshold()
	return needed == 1
}

// Whether a waiting recovery holds the signatures it takes where it doesn't go in alone: k that count, and for an
// Owner's own another person's among them.
func (self *ConfigState) recoverySigned(proposal *configProposal, signers []ConfigSigner, targets ConfigTargets, timeMs int64) bool {
	if !self.authorityAt(signers, targets, timeMs) {
		return false
	}
	memberId, owners := self.ownerRecovery(proposal)
	return !owners || !self.recordedFeatureOn(AuthFeatureTeamRoles) ||
		slices.ContainsFunc(self.countedAt(signers, targets, timeMs), func(countedId Id) bool { return countedId != memberId })
}

// How many signatures a waiting recovery takes at this state, the recovery key's own among them.
func (self *ConfigState) recoveryNeeds(proposal *configProposal) int {
	needed, _ := self.Threshold()
	if _, owners := self.ownerRecovery(proposal); !owners || !self.recordedFeatureOn(AuthFeatureTeamRoles) {
		return needed
	}
	if self.recoversAlone(proposal, self.timeMs) {
		return 1
	}
	return max(needed, 2)
}

// Whether the signers may veto the proposal as far as an Owner's recovery asks it: one is an Owner's device that its
// person agreed to. True for every other proposal.
func (self *ConfigState) ownerVetoes(proposal *configProposal, signers []ConfigSigner, timeMs int64) bool {
	if _, owners := self.ownerRecovery(proposal); !owners {
		return true
	}
	acl, err := self.aclOf(signers)
	if err != nil {
		return false
	}
	_, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return role == bridge.MemberRole_MEMBER_ROLE_OWNER && acl.ConsentedFor(signerId, memberId)
	})
	return ok
}

// Whether a veto by these signers only contests the Owner's recovery: each is a device that the same code let in.
func (self *ConfigState) contests(proposal *configProposal, signers []ConfigSigner) bool {
	memberId, owners := self.ownerRecovery(proposal)
	if !owners || len(signers) == 0 {
		return false
	}
	return !slices.ContainsFunc(signers, func(signer ConfigSigner) bool {
		return signer.Kind != ConfigSignerSidecar || !slices.ContainsFunc(proposal.statement.signers, func(proposer ConfigSigner) bool {
			return proposer.Kind == ConfigSignerRecovery && proposer.MemberId == memberId &&
				slices.ContainsFunc(self.sidecars[signer.SidecarId].GetAdmissionSigners(), func(admitted []byte) bool {
					return bytes.Equal(admitted, proposer.RecoveryKeySha256)
				})
		})
	})
}

// Whether the veto is by a device that an Owner's code let in, of its own removal, which an Owner's other device signed.
func (self *ConfigState) vetoesOwnRemoval(proposal *configProposal, signers []ConfigSigner, timeMs int64) bool {
	revoke, ok := proposal.statement.body.(*bridge.SidecarRevoke)
	if !ok || len(signers) != 1 || signers[0].Kind != ConfigSignerSidecar || !bytes.Equal(revoke.GetSidecarId(), signers[0].SidecarId[:]) ||
		!self.ownerRecovered(self.sidecars[signers[0].SidecarId]) {
		return false
	}
	acl, err := self.aclOf(proposal.statement.signers)
	if err != nil {
		return false
	}
	_, ok = self.anyMemberDevice(proposal.statement.signers, timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return signerId != signers[0].SidecarId && role == bridge.MemberRole_MEMBER_ROLE_OWNER && acl.ConsentedFor(signerId, memberId)
	})
	return ok
}

// Whether the statement is a suspension by which devices that an Owner's code let in, and nobody else, would stop that
// Owner's next recovery: of the Owner as a person, of the device a waiting one names, or of one that came in after them.
func (self *ConfigState) stopsNextRecovery(statement *configStatement) bool {
	suspend, ok := statement.body.(*bridge.Suspend)
	if !ok || len(statement.signers) == 0 {
		return false
	}
	subjectId := configIdOrZero(suspend.GetSubject())
	subject := self.sidecars[subjectId]
	subjectMemberId, _ := configRowMember(subject)
	waitingId, waits := self.ownerRecovering(subjectId, statement.timeMs)
	return !slices.ContainsFunc(statement.signers, func(signer ConfigSigner) bool {
		row := self.sidecars[signer.SidecarId]
		if signer.Kind != ConfigSignerSidecar || !self.ownerRecovered(row) {
			return true
		}
		memberId, _ := configRowMember(row)
		return !(subjectId == memberId || waits && waitingId == memberId ||
			subjectMemberId == memberId && self.ownerRecovered(subject) && row.GetAdmittedAt() < subject.GetAdmittedAt())
	})
}

// Whether the signer is a recovery key that would sign beside the Owner's own on their recovery.
func (self *ConfigState) cosignsOwnerRecovery(proposal *configProposal, signer ConfigSigner) bool {
	_, owners := self.ownerRecovery(proposal)
	return owners && signer.Kind == ConfigSignerRecovery
}

// Whose waiting recovery names the device, where they are an Owner. A device the network already holds is nobody's: a
// proposal names any id, so it would keep a stolen device from being revoked.
func (self *ConfigState) ownerRecovering(sidecarId Id, timeMs int64) (Id, bool) {
	if self.sidecars[sidecarId] != nil {
		return Id{}, false
	}
	for _, proposal := range self.proposals {
		if !proposal.open(timeMs) {
			continue
		}
		memberId, owners := self.ownerRecovery(proposal)
		if owners && bytes.Equal(proposal.statement.body.(*protocol.SidecarAdmit).GetSidecarId(), sidecarId[:]) {
			return memberId, true
		}
	}
	return Id{}, false
}

// Whether the row is a device of an Owner's that their own recovery key let in, and it wasn't revoked since.
func (self *ConfigState) ownerRecovered(row *bridge.SidecarRow) bool {
	memberId, untagged := configRowMember(row)
	if !untagged || row.GetEphemeral() || row.GetRevokedAt() != 0 || !self.isOwner(memberId) {
		return false
	}
	return slices.ContainsFunc(row.GetAdmissionSigners(), func(signer []byte) bool {
		return len(signer) == sha256.Size && slices.ContainsFunc(self.members[memberId].GetBindings(), func(binding *bridge.RecoveryBindingRow) bool {
			return bytes.Equal(binding.GetKeySha256(), signer)
		})
	})
}

// Whether a revocation or suspension of the subject would end an Owner's recovery: the device it let in or is about to,
// or an Owner as a person, whose devices then stand no more.
func (self *ConfigState) endsOwnerRecovery(subjectId Id) bool {
	if self.isOwner(subjectId) || self.ownerRecovered(self.sidecars[subjectId]) {
		return true
	}
	_, recovering := self.ownerRecovering(subjectId, self.timeMs)
	return recovering
}

// Whether the statement would let in, otherwise than by that recovery itself, the device that an Owner's waiting one
// names. The log admits a sidecar_id once, so whoever read it there could end the recovery by admitting it themselves.
func (self *ConfigState) admitsRecovering(statement *configStatement) bool {
	admit, ok := statement.body.(*protocol.SidecarAdmit)
	if !ok {
		return false
	}
	memberId, recovering := self.ownerRecovering(configIdOrZero(admit.GetSidecarId()), statement.timeMs)
	return recovering && !(statement.activated && bytes.Equal(admit.GetMemberId(), memberId[:]))
}

// Closes, as voided at n, the other recoveries that wait with the code of the Owner whose device it just let in.
func configVoidOwnerRecoveries(next *configStateBuilder, memberId Id, n uint64) {
	if !next.state.recordedFeatureOn(AuthFeatureTeamRoles) {
		return
	}
	configVoidProposals(next, n, func(proposal *configProposal) bool {
		otherId, owners := next.state.ownerRecovery(proposal)
		return owners && otherId == memberId
	})
}

// What decides a recovery that waits, for the pages that show it.
type SidecarRecoveryRule struct {
	// Who may stop it, one of the values above.
	StopBy string
	// Whether it needs no signature beside the recovery key's. The activation asks the same (recoversAlone). A contest
	// takes it away for good; a newer recovery by the same code does while that one waits. One that never had it doesn't
	// get it: the age of the code counts when the window begins.
	Alone bool
	// Whether it still lacks signatures: as it stands it doesn't go in when its window ends. An admin's or another
	// Owner's signature ends that, and a contest or a newer recovery by the same code begins it.
	NeedsSignature bool
	// When its window began, unix milliseconds.
	WindowTimeMs int64
}

// The rule of a proposal by its id, zero for one that this state doesn't hold or no window holds.
func (self *ConfigState) RecoveryRule(proposalId []byte) SidecarRecoveryRule {
	if len(proposalId) != sha256.Size {
		return SidecarRecoveryRule{}
	}
	return self.recoveryRule(self.proposals[[sha256.Size]byte(proposalId)])
}

// RecoveryRule of a held proposal.
func (self *ConfigState) recoveryRule(proposal *configProposal) SidecarRecoveryRule {
	if proposal == nil || proposal.statement == nil || !proposal.windowed() {
		return SidecarRecoveryRule{}
	}
	rule := SidecarRecoveryRule{StopBy: SidecarStopByAdmin, WindowTimeMs: proposal.row.GetWindowTimeMs()}
	if _, owners := self.ownerRecovery(proposal); owners {
		rule.StopBy, rule.Alone = SidecarStopByOwner, self.recoversAlone(proposal, self.timeMs)
	}
	targets, _ := configStatementTargets(self, proposal.statement)
	rule.NeedsSignature = !rule.Alone && !self.recoverySigned(proposal, proposal.statement.signers, targets, self.timeMs)
	return rule
}
