//go:build !ios_extension

// Whose signatures a statement or an activation rests on, for whoever keeps the log: api counts nobody it suspended,
// though the log, whose rules every reader applies, knows nothing of that (DESIGN §7.10).

package sidecar

import (
	"crypto/sha256"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The members by whose signatures signedBytes, a Signed statement appended to this state, takes effect: its signer's,
// and for a cosign everybody's who signed its proposal before. A device counts as its member's, a tagged device and a
// delegation as nobody's. Unverified: for bytes the log's own check takes, and none for bytes that don't parse.
func (self *ConfigState) SignatureMemberIds(signedBytes []byte) []Id {
	signed := &bridge.Signed{}
	if proto.Unmarshal(signedBytes, signed) != nil {
		return nil
	}
	memberIds := []Id{}
	if signerId, err := IdFromBytes(signed.GetSignerId()); err == nil {
		signer := ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: signerId}
		if len(signed.GetKeyId()) != 0 {
			// a recovery key signs under its member's id
			signer = ConfigSigner{Kind: ConfigSignerRecovery, MemberId: signerId}
		}
		memberIds = self.addSignerMember(memberIds, signer)
	}
	if bridge.SignedType(signed.GetType()) == bridge.SignedType_SIGNED_AUTHORITY_COSIGN {
		cosign := &protocol.AuthorityCosign{}
		if proto.Unmarshal(signed.GetBody(), cosign) == nil {
			memberIds = self.addProposalMembers(memberIds, cosign.GetProposalId())
		}
	}
	return memberIds
}

// The members who signed the proposal, none for a proposal this state doesn't hold.
func (self *ConfigState) ProposalMemberIds(proposalId []byte) []Id {
	return self.addProposalMembers([]Id{}, proposalId)
}

// memberIds with those of the proposal's signers that it lacks.
func (self *ConfigState) addProposalMembers(memberIds []Id, proposalId []byte) []Id {
	if len(proposalId) != sha256.Size {
		return memberIds
	}
	proposal := self.proposals[[sha256.Size]byte(proposalId)]
	if proposal == nil || proposal.statement == nil {
		return memberIds
	}
	for _, signer := range proposal.statement.signers {
		memberIds = self.addSignerMember(memberIds, signer)
	}
	return memberIds
}

// memberIds with signer's member, unless it is there already or signer is nobody's.
func (self *ConfigState) addSignerMember(memberIds []Id, signer ConfigSigner) []Id {
	memberId := signer.MemberId
	if signer.Kind == ConfigSignerSidecar {
		row := self.sidecars[signer.SidecarId]
		if row == nil {
			return memberIds
		}
		memberId, _ = configRowMember(row)
	}
	if memberId == (Id{}) || slices.Contains(memberIds, memberId) {
		return memberIds
	}
	return append(memberIds, memberId)
}
