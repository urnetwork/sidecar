//go:build !ios_extension

// What a vault's sidecar could do there at a position before the ones the state keeps (RECORD.md section 5.5's old pin
// row; owner decision 1125). The config log keeps its states from the previous base on, and a device that starts keeps
// them from the newest base alone (§7.9), so an entry written a few saved settings ago names a position no state answers
// for any more. The rows still do: each sidecar's keeps its admission, every confirmation, its revocation, its park and
// its cascades with their positions for the network's life. So a vault's right is read from them at the position itself,
// never from what the sidecar may do now. Three questions, each answered yes, no or not known:
//
//	writes    its own stream there: the owner's member device, consented by the position and not read_only
//	deposits  any entry: the owner's other device, or a tagged sidecar the owner sponsored
//	receipts  its read receipts alone: the owner's consented read_only device (ReceiptOnly)
//
// All three are no before the admission and from the revocation on, while parked, a park since lifted included, while
// suspended by a Suspend that still stands, while the vault was deleted, and for a paired device (D-ACL-29). A
// compromise is not judged here: CompromisedSince reaches back into a writer's entries whatever its right was.
//
// Not known is what the rows leave out, and it is never a no, which would hide what an honest device wrote: a log that
// is no vault, a position before the vault's first admin row, an agents' enclave, a sidecar with no row, a deposit a
// rule may have granted, a share's reader, a sponsor the admission did not name, an agent past its not_after, whose
// time the position does not tell, and a consent only a compromised signer gave.
//
// Three things leave no row at all, and a position inside one reads as it did around it: a lifted Suspend, a deletion
// of the vault that a later one replaced, and a SponsorSet away from the owner and back. evs refused the pushes there.
// Every leg.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	_ recordPastRights     = (*configRecordAuth)(nil)
	_ recordRemovedDevices = (*configRecordAuth)(nil)
)

// The member's untagged devices whose revocation the rows keep, a paired one never having written.
func (self *configRecordAuth) removedDevices(memberId Id) []*recordRemovedDevice {
	removed := []*recordRemovedDevice{}
	for i := range self.acl.sidecars {
		sidecar := &self.acl.sidecars[i]
		if sidecar.tagged || sidecar.paired || sidecar.memberId != memberId {
			continue
		}
		if row := self.state.SidecarRow(sidecar.id); row.GetRevokedAt() != 0 && !configRowEnclave(row) {
			removed = append(removed, &recordRemovedDevice{
				sidecarId: sidecar.id, revokedAt: row.GetRevokedAt(), reason: uint32(row.GetRevokeReason()),
			})
		}
	}
	slices.SortFunc(removed, func(a *recordRemovedDevice, b *recordRemovedDevice) int {
		return cmp.Or(cmp.Compare(a.revokedAt, b.revokedAt), a.sidecarId.Cmp(b.sidecarId))
	})
	return removed
}

// The log position and the time at which the device was admitted.
func (self *configRecordAuth) deviceAdmitted(sidecarId Id) (uint64, int64) {
	row := self.state.SidecarRow(sidecarId)
	return row.GetAdmittedAt(), row.GetAdmittedTimeMs()
}

// Whether logId is the vault of the device's own member, where the state can tell.
func (self *configRecordAuth) ownVault(logId Id, sidecarId Id) recordPastAnswer {
	repo, sidecar := self.acl.repos[logId], self.acl.sidecarState(sidecarId)
	if repo == nil || repo.kind != protocol.RepoKind_REPO_KIND_VAULT || sidecar == nil || configRowEnclave(self.state.SidecarRow(sidecarId)) {
		return recordPastUnknown
	}
	if sidecar.tagged || sidecar.memberId != repo.ownerId {
		return recordPastNo
	}
	if vaultId, ok := self.Vault(repo.ownerId); ok && vaultId == logId {
		return recordPastYes
	}
	return recordPastUnknown
}

// What sidecarId held in the vault logId at position, from this state's rows (the file header).
func (self *configRecordAuth) vaultRightAt(logId Id, sidecarId Id, position uint64) recordPastRight {
	repo := self.acl.repos[logId]
	if repo == nil || repo.deleted || repo.kind != protocol.RepoKind_REPO_KIND_VAULT || self.state.n < position ||
		position < directoryRepoCreatedAt(repo.row) {
		return recordPastRight{}
	}
	row := self.state.SidecarRow(sidecarId)
	sidecar := self.acl.sidecarState(sidecarId)
	if row == nil || sidecar == nil || configRowEnclave(row) {
		return recordPastRight{}
	}
	if configRowPaired(row) || !self.stoodAt(row, position) || recordDeletedAt(repo.row.GetDeletion(), position) {
		return recordPastNone()
	}
	if !sidecar.valid {
		return recordPastRight{}
	}
	ownerSidecar := !sidecar.tagged && sidecar.memberId == repo.ownerId
	if ownerSidecar && !sidecar.ephemeral {
		return self.ownerDeviceRightAt(repo, sidecar, position)
	}
	right := recordPastRight{writes: recordPastNo}
	switch {
	case recordVaultShared(repo):
		// a share's reader deposits its receipts alone, and the rows do not say who read when
	case sidecar.readOnly:
		// it deposits what it reads, and here it reads nothing
		right = recordPastNone()
	case sidecar.notAfterMs != 0 && sidecar.notAfterMs <= self.at.UnixMilli():
		// past its not_after now, and the position does not say whether it was then
	case ownerSidecar, sidecar.tagged && sidecar.hasOwner && sidecar.owner == repo.ownerId && self.admittedUnder(row, repo.ownerId):
		right.deposits, right.receipts = recordPastYes, recordPastNo
	}
	return right
}

// The right of the vault owner's own member device, which stood at position.
func (self *configRecordAuth) ownerDeviceRightAt(repo *aclRepoState, sidecar *aclSidecarState, position uint64) recordPastRight {
	right := recordPastRight{}
	switch {
	case sidecar.hasConsent && sidecar.consentedAt <= position:
		if sidecar.readOnly {
			return recordPastRight{writes: recordPastNo, deposits: recordPastNo, receipts: recordPastYes}
		}
		return recordPastRight{writes: recordPastYes, deposits: recordPastNo, receipts: recordPastNo}
	case self.mayHaveConsented(sidecar, position):
	case recordVaultShared(repo):
		right.writes = recordPastNo
	case sidecar.readOnly:
		// it reads nothing yet, so it deposits nothing
		right = recordPastNone()
	default:
		right = recordPastRight{writes: recordPastNo, deposits: recordPastYes, receipts: recordPastNo}
	}
	return right
}

// Whether the vault is or was shared, as far as its rows still say: an EvsShare's row, or a revocation of one.
func recordVaultShared(repo *aclRepoState) bool {
	return len(repo.shares) != 0 || len(repo.row.GetRevokes()) != 0
}

// Whether the state of position may have called the device consented on a signature that counts no longer, a cascade
// having voided it since: any admission or confirmation by then that the device's own member's sidecar or a recovery
// key signed. Another member's signature consented it to nothing (§8.5).
func (self *configRecordAuth) mayHaveConsented(sidecar *aclSidecarState, position uint64) bool {
	row := sidecar.facts.Row
	memberSigned := func(signer []byte) bool {
		if len(signer) == sha256.Size {
			return true
		}
		signerId, err := IdFromBytes(signer)
		if err != nil {
			return false
		}
		signerState := self.acl.sidecarState(signerId)
		return signerState != nil && !signerState.tagged && signerState.memberId == sidecar.memberId && signerId != sidecar.id
	}
	if sidecar.facts.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED) {
		return true
	}
	for _, signer := range row.GetAdmissionSigners() {
		if memberSigned(signer) {
			return true
		}
	}
	for _, confirmation := range row.GetConfirmations() {
		if row.GetAdmittedAt() <= confirmation.GetAt() && confirmation.GetAt() <= position && memberSigned(confirmation.GetSigner()) {
			return true
		}
	}
	return false
}

// Whether the tagged sidecar's admission itself gave it memberId as sponsor: the member whose device signed it, or
// signed the Delegation it came by. A later SponsorSet leaves no position.
func (self *configRecordAuth) admittedUnder(row *bridge.SidecarRow, memberId Id) bool {
	signers := row.GetAdmissionSigners()
	if delegationId := row.GetDelegationId(); 0 < len(delegationId) {
		delegation := self.state.delegations[string(delegationId)]
		if delegation == nil {
			return false
		}
		signers = [][]byte{delegation.GetSigner()}
	}
	for _, signer := range signers {
		signerId, err := IdFromBytes(signer)
		if err != nil {
			return false
		}
		if signerMemberId, untagged := configRowMember(self.state.SidecarRow(signerId)); !untagged || signerMemberId != memberId {
			return false
		}
	}
	return 0 < len(signers)
}

// Whether the row's sidecar was admitted by position and there neither revoked, parked nor under a Suspend that still
// stands.
func (self *configRecordAuth) stoodAt(row *bridge.SidecarRow, position uint64) bool {
	if position < row.GetAdmittedAt() || (row.GetRevokedAt() != 0 && row.GetRevokedAt() <= position) ||
		(row.GetParkedAt() != 0 && row.GetParkedAt() <= position) {
		return false
	}
	for _, confirmation := range row.GetConfirmations() {
		if !confirmation.GetLiftedPark() || confirmation.GetAt() <= position {
			continue
		}
		// the park this confirmation lifted began at the end of the first cascade since the lift before it
		if parkedAt, ok := recordParkedBefore(row, confirmation.GetAt()); ok && parkedAt <= position {
			return false
		}
	}
	for _, suspension := range self.acl.Rows().GetSuspensions() {
		if bytes.Equal(suspension.GetSubject(), row.GetSidecarId()) && suspension.GetAt() <= position {
			return false
		}
	}
	return true
}

// Where the park that ended at liftedAt began: a cascade parks at its span's end, unless the sidecar was parked
// already, so it is the first span's end since the lift before.
func recordParkedBefore(row *bridge.SidecarRow, liftedAt uint64) (uint64, bool) {
	var previousLift, parkedAt uint64
	for _, confirmation := range row.GetConfirmations() {
		if confirmation.GetLiftedPark() && confirmation.GetAt() < liftedAt {
			previousLift = max(previousLift, confirmation.GetAt())
		}
	}
	for _, span := range row.GetCascades() {
		if until := span.GetUntil(); previousLift < until && until < liftedAt && (parkedAt == 0 || until < parkedAt) {
			parkedAt = until
		}
	}
	return parkedAt, parkedAt != 0
}

// Whether the newest deletion the row keeps held the repo at position.
func recordDeletedAt(deletion *protocol.AclRepoDeletionRow, position uint64) bool {
	return deletion.GetDeletedAt() != 0 && deletion.GetDeletedAt() <= position &&
		(deletion.GetRestoredAt() == 0 || position < deletion.GetRestoredAt())
}
