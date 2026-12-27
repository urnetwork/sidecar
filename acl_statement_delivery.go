// §8.8's ApprovalDelivery (owner decision 447; §16.8): an approver's answer to a request, or its cancel, sealed to the
// sidecar that asked, for a requester that reads no log the answer is in. This file is what every verifier of the log
// judges of one, api, the gates and every device alike, with no key: who signed it, whom it names and the length sealed.
//
//	signer      an approval-capable device consented for its member (§16.6's approval_capable, §8.5), since no other
//	            sidecar answers a request. Whether that member approves the request inside is the requester's to judge,
//	            which alone opens it
//	requester   another sidecar the rows admit and nobody revoked, a suspended one among them: a refusal still reaches it
//	sealed      within the settings below, its length alone
//	fold        none: it moves no row and authorizes nothing (§16.6's spend check is the requester's)
//
// Sealing one, opening one and what a requester does with it is record_approval_deliver.go's.
//
// On every leg. Pure functions of the state and the statement. Nothing here creates, derives or unwraps a key, so
// nothing calls testHookSecret.

package sidecar

import (
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// AES-128-GCM's tag, which with X-Wing's encapsulation is what ApprovalDelivery.sealed holds beside its padded plaintext
// (§10.5).
const aclDeliveryTagByteCount = 16

// An ApprovalDelivery's limits, which every verifier of the log holds alike, so changing one is a protocol change no
// deployment makes on one side alone. Read as DefaultAclAccessLogSettings() is.
type AclApprovalDeliverySettings struct {
	// The sealed answer pads to a multiple of this, so its length does not say whether it approves, denies or cancels:
	// 1,024 B. The two signatures alone are 3,373 B.
	SealedPadByteCount int
	// The longest ApprovalDelivery.sealed: 65,536 B (64 KiB), as every other sealed field of a log statement.
	SealedMaxByteCount int
}

// The limits as released.
func DefaultAclApprovalDeliverySettings() *AclApprovalDeliverySettings {
	return &AclApprovalDeliverySettings{
		SealedPadByteCount: 1024,
		SealedMaxByteCount: 64 * 1024,
	}
}

// The length of a sealed answer whose padded plaintext is blockCount blocks.
func (self *AclApprovalDeliverySettings) SealedByteCount(blockCount int) int {
	return gkmXWingEncapsulationByteCount + blockCount*self.SealedPadByteCount + aclDeliveryTagByteCount
}

// Whether byteCount is a sealed answer's: at least one whole block, within SealedMaxByteCount.
func (self *AclApprovalDeliverySettings) SealedByteCountFits(byteCount int) bool {
	padded := byteCount - self.SealedByteCount(0)
	return 0 < padded && 0 < self.SealedPadByteCount && padded%self.SealedPadByteCount == 0 && byteCount <= self.SealedMaxByteCount
}

// ApprovalDelivery{requester_sidecar_id, sealed}: the file header's rules.
func (self *AclState) checkApprovalDelivery(statement *AclStatement, delivery *protocol.ApprovalDelivery) (*AclStatementVerdict, error) {
	signer, err := self.statementSigner(statement)
	if err != nil {
		return nil, err
	}
	if !self.ApprovalCapable(signer.id) || !self.consentedSignerAt(signer, signer.memberId, statement.N) {
		return nil, fmt.Errorf("%w: an ApprovalDelivery from a sidecar that answers no request", ErrConfigAuthority)
	}
	requesterId, err := IdFromBytes(delivery.GetRequesterSidecarId())
	if err != nil {
		return nil, fmt.Errorf("%w: a requester_sidecar_id of %d bytes", ErrConfigRule, len(delivery.GetRequesterSidecarId()))
	}
	if requesterId == signer.id {
		return nil, fmt.Errorf("%w: an ApprovalDelivery to its own signer", ErrConfigRule)
	}
	if requester := self.sidecarState(requesterId); requester == nil || requester.revoked {
		return nil, fmt.Errorf("%w: an ApprovalDelivery to a sidecar this state does not admit", ErrConfigRule)
	}
	settings := DefaultAclApprovalDeliverySettings()
	if byteCount := len(delivery.GetSealed()); !settings.SealedByteCountFits(byteCount) {
		return nil, fmt.Errorf("%w: a sealed answer of %d bytes, not %d and a positive multiple of %d within %d", ErrConfigRule,
			byteCount, settings.SealedByteCount(0), settings.SealedPadByteCount, settings.SealedMaxByteCount)
	}
	return &AclStatementVerdict{Signer: signer.id}, nil
}
