// What a device missed of the log, read from the rows of a state past it: the entries whose callbacks it never had, each
// with what §5.6's alarms read of an entry (identity_alarms.go). A device that was off reads what landed meanwhile
// before anything of it listens, one past api's retention point never reads it (§7.9's retain row), and a kill can come
// between an entry and its alarm. The rows keep the position and the signers of every admission and recovery binding, so
// an entry built here names the same position as the log's own, and an alarm raised from either is one alarm.
//
// Read from the rows alone: an admission or a rebind that another replaced since, and a device revoked since, are not
// shown, and need no answer any more.

package sidecar

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"maps"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The entries after since and up to through that this state's rows still show, in log order, as far as they concern
// memberId: the admissions of its devices, the rebinds of its recovery code and the binding a cascade voided. The last
// one is always through's, with the recovery windows of the whole network, open ones and those closed since, and the
// admissions and the AdminSet of this state. Pin carries no chain but at this state's own position.
func (self *ConfigState) missedEntries(memberId Id, since uint64, through uint64) []*SidecarAuthorityEntry {
	entries := map[uint64]*SidecarAuthorityEntry{}
	entryAt := func(n uint64) *SidecarAuthorityEntry {
		entry := entries[n]
		if entry == nil {
			entry = &SidecarAuthorityEntry{Pin: &bridge.AuthPin{Version: n}, Kind: bridge.AuthEntryKindStatement, Applied: true}
			if n == self.n {
				entry.Pin = self.Pin()
			}
			entry.standAt(self)
			entries[n] = entry
		}
		return entry
	}
	missed := func(n uint64) bool { return since < n && n <= through }
	effect := func(n uint64, signedType bridge.SignedType, statement proto.Message, signers []ConfigSigner) {
		body, err := proto.Marshal(statement)
		if err != nil {
			return
		}
		entry := entryAt(n)
		entry.Effects = append(entry.Effects, &SidecarAuthorityEffect{Type: signedType, Body: body, Signers: signers})
	}

	for _, sidecarId := range self.SidecarIds() {
		row := self.sidecars[sidecarId]
		if row.GetRevokedAt() != 0 || !bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
			continue
		}
		if n, signers := self.rowAdmission(row); missed(n) {
			effect(n, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
				SidecarId:    row.GetSidecarId(),
				MemberId:     row.GetMemberId(),
				TagIds:       row.GetTagIds(),
				Ephemeral:    row.GetEphemeral(),
				Capabilities: row.GetCapabilities(),
			}, signers)
		}
	}

	bindings := self.members[memberId].GetBindings()
	for _, binding := range bindings {
		// a first binding, which replaced none, carries no reason
		if binding.GetReason() != bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_UNSPECIFIED && missed(binding.GetAt()) {
			effect(binding.GetAt(), bridge.SignedType_SIGNED_RECOVERY_REBIND, &protocol.RecoveryRebind{
				MemberId:         memberId.Bytes(),
				SigningKeySha256: binding.GetKeySha256(),
				Reason:           binding.GetReason(),
			}, []ConfigSigner{self.rowsSignerOf(binding.GetSigner())})
		}
	}
	if 0 < len(bindings) {
		if n := self.cascadeVoidedAt(bindings[0].GetSigner(), bindings[0].GetAt()); missed(n) {
			entry := entryAt(n)
			entry.VoidedBindings = append(entry.VoidedBindings, SidecarVoidedBinding{
				MemberId: memberId, KeySha256: bytes.Clone(bindings[0].GetKeySha256()), Signer: bytes.Clone(bindings[0].GetSigner())})
		}
	}

	last := entryAt(through)
	for _, proposalId := range self.proposalIds() {
		window, ok := self.RecoveryWindow(proposalId[:])
		if !ok || through < window.Row.GetWindowEntry() || window.ClosedAt != 0 && !missed(window.ClosedAt) {
			continue
		}
		moved := configMovedWindow(proposalId[:], window)
		moved.Reversed = self.recoveredRevoked(moved)
		last.Windows = append(last.Windows, moved)
	}
	return slices.SortedFunc(maps.Values(entries), func(a *SidecarAuthorityEntry, b *SidecarAuthorityEntry) int {
		return cmp.Compare(a.Pin.GetVersion(), b.Pin.GetVersion())
	})
}

// How the windows of held that this state names no more ended by through: a base's rows carry open proposals alone, so
// where this reader retains no state that still held one, its device tells, admitted since the window began or not.
func (self *ConfigState) foldedWindows(held []*sidecarAlarmWindow, through uint64) []SidecarRecoveryWindow {
	windows := []SidecarRecoveryWindow{}
	for _, window := range held {
		proposalId, err := hex.DecodeString(window.ProposalId)
		if err != nil || window.Closed || through < window.Start {
			continue
		}
		if _, named := self.RecoveryWindow(proposalId); named {
			continue
		}
		folded := SidecarRecoveryWindow{ProposalId: proposalId, State: SidecarRecoveryWindowExpired, Start: window.Start,
			MemberId: window.MemberId, SidecarId: window.SidecarId, RecoverySigned: true}
		if ended, ok := self.recoveryWindowOf(self.retainedProposal(proposalId)); ok && ended.ClosedAt != 0 {
			folded.State = configMovedWindow(proposalId, ended).State
		} else if window.SidecarId != nil {
			if n, _ := self.rowAdmission(self.sidecars[*window.SidecarId]); window.Start < n && n <= through {
				folded.State = SidecarRecoveryWindowActivated
			}
		}
		if folded.State == SidecarRecoveryWindowActivated && window.ActivatedAtMs != 0 {
			// told when it did, and nothing is left to come of it
			folded.State = SidecarRecoveryWindowExpired
		}
		folded.Reversed = self.recoveredRevoked(folded)
		windows = append(windows, folded)
	}
	return windows
}

// Whether window let a device in that is revoked by now, which leaves nothing for a person to answer.
func (self *ConfigState) recoveredRevoked(window SidecarRecoveryWindow) bool {
	return window.State == SidecarRecoveryWindowActivated && window.SidecarId != nil && self.sidecars[*window.SidecarId].GetRevokedAt() != 0
}

// The position and the signers of the admission row stands by, 0 and none for a device the genesis admitted or no row.
func (self *ConfigState) rowAdmission(row *bridge.SidecarRow) (uint64, []ConfigSigner) {
	n, signers := uint64(0), []ConfigSigner{}
	for at, signer := range configRowAdmissions(row) {
		if n < at {
			n, signers = at, signers[:0]
		}
		if at == n {
			signers = append(signers, self.rowsSignerOf(signer))
		}
	}
	return n, signers
}

// The signer a row names (RowsSigner's inverse): a sidecar by 16 bytes, by 32 the recovery key of the one member whose
// bindings hold it, or a Delegation.
func (self *ConfigState) rowsSignerOf(signer []byte) ConfigSigner {
	if sidecarId, err := IdFromBytes(signer); err == nil {
		return ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: sidecarId}
	}
	if memberId, found := self.recoveryKeyMember(signer); found {
		return ConfigSigner{Kind: ConfigSignerRecovery, MemberId: memberId, RecoveryKeySha256: bytes.Clone(signer)}
	}
	return ConfigSigner{Kind: ConfigSignerDelegation, DelegationId: bytes.Clone(signer)}
}

// The entry whose compromise cascade voids what the sidecar signer signed at at, the first of several, 0 for none.
func (self *ConfigState) cascadeVoidedAt(signer []byte, at uint64) uint64 {
	sidecarId, err := IdFromBytes(signer)
	if err != nil {
		return 0
	}
	voidedAt := uint64(0)
	for _, span := range self.sidecars[sidecarId].GetCascades() {
		if span.GetFrom() <= at && at < span.GetUntil() && (voidedAt == 0 || span.GetUntil() < voidedAt) {
			voidedAt = span.GetUntil()
		}
	}
	return voidedAt
}
