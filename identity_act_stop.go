package sidecar

// What a device whose verified log stopped still signs. A fork (DESIGN §6.4) and a hold (DESIGN-COMPUTE §16.6) both
// leave it on a state the network may have moved past, so it admits, grants and confirms nothing that a newer entry
// may have forbidden. What only takes rights away goes on, since removes and revocations never stop (owner decision
// 129). At a fork that includes a veto of a recovery and the withdrawal of a public name: whoever signed the entry that
// stopped the device must not gain by it.

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The stop of the log authority answers from (the client's Fork): a fork, a hold or a re-derivation's wait. Nil while
// it follows, and for an authority that follows no log of this build's, as a test's fake does.
func sidecarAuthorityStop(authority SidecarAuthority) *ConfigForkError {
	configAuthority, ok := authority.(*ConfigAuthority)
	if !ok || configAuthority == nil || configAuthority.client == nil {
		return nil
	}
	return configAuthority.client.Fork()
}

// The stop of sidecarAuthorityStop where it is a hold at a feature this release lacks, nil for every other.
func sidecarAuthorityHold(authority SidecarAuthority) *ConfigForkError {
	if stop := sidecarAuthorityStop(authority); stop.Held() {
		return stop
	}
	return nil
}

// Whether a statement of the type only takes rights away.
func signedTypeTakesRightsAway(signedType bridge.SignedType) bool {
	switch signedType {
	case bridge.SignedType_SIGNED_RECOVERY_VETO, bridge.SignedType_SIGNED_BRIDGE_WITHDRAW:
		return true
	}
	return authFeatureHoldSignedTypes[signedType]
}

// Whether a device stopped at a fork signs the statement: one that takes rights away, alone, or as the proposal or the
// cosign that the log asks of several signers, or a recovery key's rebind after a compromise.
func (self *sidecarAct) signedAtFork(signedType bridge.SignedType, statement proto.Message) bool {
	switch signed := statement.(type) {
	case *protocol.AuthorityProposal:
		return signedTypeTakesRightsAway(bridge.SignedType(signed.GetStatementType()))
	case *protocol.AuthorityCosign:
		proposals, ok := self.authority.(SidecarAuthorityProposals)
		if !ok {
			return false
		}
		proposal := proposals.PendingProposal(signed.GetProposalId())
		return proposal != nil && signedTypeTakesRightsAway(bridge.SignedType(proposal.GetStatementType()))
	case *protocol.RecoveryRebind:
		return signed.GetReason() == bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE
	}
	return signedTypeTakesRightsAway(signedType)
}

// Refuses a statement that this device does not sign while its log is stopped.
func (self *sidecarAct) checkStop(signedType bridge.SignedType, atFork bool) error {
	stop := sidecarAuthorityStop(self.authority)
	switch {
	case stop == nil:
		return nil
	case stop.Held():
		if !authFeatureHoldSignedTypes[signedType] {
			return fmt.Errorf("a held sidecar signs no %s until it is updated: %w", signedType, stop)
		}
	case !atFork:
		return fmt.Errorf("a sidecar stopped at a fork signs no %s until it follows the log again: %w", signedType, stop)
	}
	return nil
}

// The type that a stopped log judges the statement by. One for api (identity_member_act.go) is judged as the log's own
// that it stands for: what takes access away goes out all the same.
func (self *sidecarActStatement) stopType() bridge.SignedType {
	if self.forApi && self.atFork {
		return bridge.SignedType_SIGNED_MEMBER_REVOKE
	}
	return self.signedType
}

// checkStop for the act's statements, asked again as they are signed and as a held act is filed, since the log can stop
// while the person confirms or while the act waits.
func (self *sidecarAct) checkStops() error {
	for _, statement := range self.statements {
		if err := self.checkStop(statement.stopType(), statement.atFork); err != nil {
			return err
		}
	}
	return nil
}
