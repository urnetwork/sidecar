// Asking for a recovery code (DESIGN §7.5, §7.9; owner decision 1406). Somebody who holds rights by one of the network's own
// roles and is no Owner or Admin is protected as an AdminSet member is and counts toward no k, so their device alone can't
// bind their recovery code. They ask: their consented device proposes their own RecoveryBind or RecoveryRebind, and it takes
// effect once the k that memberProtected asks for have signed it (config_recovery.go's rule, unchanged). Somebody who
// doesn't count proposes nothing else.
//
//	until then  the binding in effect stays, and the one that waits admits nothing and opens nothing
//	one waits   a newer one closes the older, so what an admin signs is the last code that the person made
//	it closes   when their built-in role or their rights by own roles change, they are removed or suspended, the device
//	            that asked is revoked, parked or suspended, or another binding of theirs takes effect or is voided
//
// It stands where a right by an own role does, so from the team_roles feature on, and reads the rows for that and never the
// feature (config_rights.go). What closes is judged by what an entry changed and never by the time, so the log, a base's
// re-application, a state built again and a replay of the records come to the same.
//
// On every leg.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether the member asks for their recovery code: they hold a right by an own role and count toward no k themself.
func (self *ConfigState) asksForCode(memberId Id) bool {
	return self.GivenRights(memberId) != 0 && !configRoleAdmitsMembers(self.members[memberId].GetRole())
}

// Refuses the proposal of a device that doesn't count, but the one by which its person asks for their own code: the
// binding's whole rule already holds, only the k signatures are missing.
func (self *ConfigState) checkCodeAsk(proposed *configStatement) error {
	memberBytes, _, _, _, _ := configRecoveryBindingFields(proposed.body)
	if !self.asksForCode(configIdOrZero(memberBytes)) {
		return fmt.Errorf("%w: the proposer is no counted signer for %s", ErrConfigAuthority, proposed.signedType)
	}
	_, _, err := self.checkBinding(proposed)
	return err
}

// A recovery code that its own person's device proposed and that waits for signatures, with what its person was then.
type configWaitingCode struct {
	proposalId [sha256.Size]byte
	proposedAt uint64
	memberId   Id
	sidecarId  Id
	prevSha256 []byte
	keySha256  []byte
	role       bridge.MemberRole
	rights     MemberRights
}

// Every such code of this state, in no order. An entry's effect may write into the state it started from
// (configStateBuilder.takeMaps), so they are read before it.
func (self *ConfigState) waitingCodes() []configWaitingCode {
	codes := []configWaitingCode{}
	for proposalId, proposal := range self.proposals {
		if proposal.closedAt != 0 || proposal.statement == nil || len(proposal.statement.signers) == 0 {
			continue
		}
		memberBytes, prevSha256, keySha256, _, _ := configRecoveryBindingFields(proposal.statement.body)
		memberId, proposer := configIdOrZero(memberBytes), proposal.statement.signers[0]
		if self.members[memberId] == nil || proposer.Kind != ConfigSignerSidecar {
			continue
		}
		if proposerId, untagged := configRowMember(self.sidecars[proposer.SidecarId]); !untagged || proposerId != memberId {
			continue
		}
		codes = append(codes, configWaitingCode{proposalId: proposalId, proposedAt: proposal.row.GetProposedAt(), memberId: memberId,
			sidecarId: proposer.SidecarId, prevSha256: prevSha256, keySha256: keySha256, role: self.members[memberId].GetRole(), rights: self.GivenRights(memberId)})
	}
	return codes
}

// Closes, as voided, each code of before that the entry built on next ends by the file header's rules. A code of somebody who
// held no right by an own role, and holds none now, stays as it always did.
func configCloseWaitingCodes(next *configStateBuilder, before []configWaitingCode) {
	if len(before) == 0 {
		return
	}
	newest := map[Id]uint64{}
	for _, code := range next.state.waitingCodes() {
		newest[code.memberId] = max(newest[code.memberId], code.proposedAt)
	}
	for _, code := range before {
		rights := next.state.GivenRights(code.memberId)
		if code.rights|rights == 0 {
			continue
		}
		member, row := next.member(code.memberId), next.sidecar(code.sidecarId)
		if member == nil || member.GetRole() != code.role || rights != code.rights || code.proposedAt < newest[code.memberId] ||
			row == nil || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 || !configRowSigner(row) || next.state.suspendedSidecar(code.sidecarId, row) ||
			!bytes.Equal(code.prevSha256, member.GetRecoveryKeySha256()) {
			next.closeProposal(code.proposalId, next.state.n, ConfigProposalVoided)
		}
	}
}

// The hash of the signing key of the newest recovery code that a device of the member's own proposed and that others still
// have to sign, nil for none. One against another binding than the one in effect takes effect no more.
func (self *ConfigState) WaitingRecoveryKey(memberId Id) []byte {
	newest := configWaitingCode{}
	for _, code := range self.waitingCodes() {
		if code.memberId == memberId && newest.proposedAt < code.proposedAt && self.proposals[code.proposalId].open(self.timeMs) &&
			bytes.Equal(code.prevSha256, self.members[memberId].GetRecoveryKeySha256()) {
			newest = code
		}
	}
	return bytes.Clone(newest.keySha256)
}
