// What takes an Owner's signature (DESIGN §7.5, §7.9; owner decision 1315). Beside the authority a statement takes
// anyway (config_authority.go), one of the signatures that count is an Owner's for
//
//	owner     an AdminSet, MemberAdmit or MemberRevoke that makes somebody an Owner or takes one, while the network has
//	          an Owner
//	billing   an AdminSet or MemberAdmit that gives or takes Billing admin, and a RoleRights under which anybody gains or
//	          loses billing: no other built-in role that signs holds it
//
// An Owner signs by a device they agreed to (§8.5's consented) or by their recovery key in effect. A device that admins
// let in under an Owner's name is no Owner's here until one of the Owner's own confirms it: otherwise the admins could
// make that signature themselves. Whom a statement is about never counts toward it, so an Owner leaves, or takes another
// role, by another Owner's signature, and the last one stays. Taking an Owner's devices out, or suspending them, takes k
// of n as ever: it makes nobody an Owner, and a stolen device has to go without waiting for its owner.
//
// A proposal that has its k signatures and lacks an Owner's stays open for one.
//
// The rule holds from the team_roles feature on. Before it a reader takes such a statement as it always did, since older
// readers do; there this device signs none that would complete without an Owner, and api puts none into the log
// (CheckOwnerSigned).

package sidecar

import (
	"crypto/sha256"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A statement of the file header's kinds that no Owner signed: an ErrConfigAuthority too.
var ErrConfigNeedsOwner = fmt.Errorf("%w: this takes an Owner's signature", ErrConfigAuthority)

func (self *ConfigState) hasOwner() bool {
	for _, member := range self.members {
		if member.GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER {
			return true
		}
	}
	return false
}

// Whether a statement of this body, landing on this state, is of the file header's kinds.
func (self *ConfigState) takesOwner(body proto.Message) bool {
	role := func(memberId []byte) bridge.MemberRole { return self.members[configIdOrZero(memberId)].GetRole() }
	switch body := body.(type) {
	case *protocol.AdminSet:
		roles, err := configAdminSetRoles(body)
		if err != nil {
			return false
		}
		hasOwner := self.hasOwner()
		for memberId, member := range self.members {
			before := member.GetRole()
			after, listed := roles[memberId]
			switch {
			case listed:
			case configRoleInAdminSet(before):
				after = bridge.MemberRole_MEMBER_ROLE_MEMBER
			default:
				after = before
			}
			if configGivesBilling(before, after) || hasOwner && (before == bridge.MemberRole_MEMBER_ROLE_OWNER) != (after == bridge.MemberRole_MEMBER_ROLE_OWNER) {
				return true
			}
		}
	case *protocol.MemberAdmit:
		// it makes nobody an Owner
		return role(body.GetMemberId()) == bridge.MemberRole_MEMBER_ROLE_OWNER || configGivesBilling(role(body.GetMemberId()), body.GetRole())
	case *bridge.MemberRevoke:
		return role(body.GetMemberId()) == bridge.MemberRole_MEMBER_ROLE_OWNER
	case *bridge.RoleRights:
		_, changed, err := configRoleRightsChange(self, body)
		return err == nil && changed.Has(MemberRightBilling)
	}
	return false
}

// Whether one of signers that counts for a statement acting on targets is an Owner's own.
func (self *ConfigState) ownerSigns(signers []ConfigSigner, targets ConfigTargets, timeMs int64) bool {
	for _, signer := range signers {
		memberId, counted := self.countedMember(signer, targets, timeMs)
		if !counted || self.members[memberId].GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
			continue
		}
		if signer.Kind == ConfigSignerRecovery {
			return true
		}
		if acl, err := self.aclOf(signers); err == nil && acl.ConsentedFor(signer.SidecarId, memberId) {
			return true
		}
	}
	return false
}

// Whether the statement takes an Owner's signature and has none, whatever feature is on.
func (self *ConfigState) lacksOwner(statement *configStatement) bool {
	if !self.takesOwner(statement.body) {
		return false
	}
	targets, _ := configStatementTargets(self, statement)
	return !self.ownerSigns(statement.signers, targets, statement.timeMs)
}

// The rule at state, from the feature on.
func configCheckOwnerSigned(state *ConfigState, statement *configStatement) error {
	if state.recordedFeatureOn(AuthFeatureTeamRoles) && state.lacksOwner(statement) {
		return fmt.Errorf("%w: %s", ErrConfigNeedsOwner, statement.signedType)
	}
	return nil
}

// Whether a proposed statement takes effect with the signatures it has: k of them count, and one is an Owner's where it
// takes that. Until then it stays open.
func (self *ConfigState) completesAt(proposed *configStatement, targets ConfigTargets) bool {
	return self.authorityAt(proposed.signers, targets, proposed.timeMs) &&
		!(self.recordedFeatureOn(AuthFeatureTeamRoles) && self.lacksOwner(proposed))
}

// The rule for a network without the feature, whose readers take the statement: ErrConfigNeedsOwner where signed, a
// statement that would land on this state at timeMs, or the proposal it completes, takes an Owner's signature and has
// none. api asks it of every statement before its log takes one, and every signer of itself. Any other statement
// passes, and so does one that doesn't parse, which the log's own check refuses.
func (self *ConfigState) CheckOwnerSigned(signedBytes []byte, timeMs int64) error {
	signed := &bridge.Signed{}
	if proto.Unmarshal(signedBytes, signed) != nil {
		return nil
	}
	signedType := bridge.SignedType(signed.GetType())
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok {
		return nil
	}
	switch signedType {
	case bridge.SignedType_SIGNED_ADMIN_SET, bridge.SignedType_SIGNED_MEMBER_ADMIT, bridge.SignedType_SIGNED_MEMBER_REVOKE,
		bridge.SignedType_SIGNED_ROLE_RIGHTS, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
	default:
		return nil
	}
	body, err := ParseConfigStatement(purpose, signedType, signed.GetBody())
	if err != nil {
		return nil
	}
	signer, err := self.verifySigner(signed, purpose, signedType, timeMs)
	if err != nil {
		return nil
	}
	return self.checkOwnerSignedBy(&configStatement{signedType: signedType, purpose: purpose, body: body, n: self.n + 1, timeMs: timeMs}, signer)
}

// CheckOwnerSigned of a statement that signer signs.
func (self *ConfigState) checkOwnerSignedBy(statement *configStatement, signer ConfigSigner) error {
	statement.signers = []ConfigSigner{signer}
	effective := statement
	switch body := statement.body.(type) {
	case *protocol.AuthorityProposal:
		proposed, err := configProposedStatement(body, statement.signers, statement.n, statement.timeMs)
		if err != nil {
			return nil
		}
		effective = proposed
	case *protocol.AuthorityCosign:
		if len(body.GetProposalId()) != sha256.Size {
			return nil
		}
		proposal := self.proposals[[sha256.Size]byte(body.GetProposalId())]
		if proposal == nil {
			return nil
		}
		proposed := *proposal.statement
		proposed.signers = append(append([]ConfigSigner{}, proposed.signers...), signer)
		proposed.n, proposed.timeMs = statement.n, statement.timeMs
		effective = &proposed
	}
	if !self.lacksOwner(effective) {
		return nil
	}
	if effective != statement {
		// one that stays open may still get its Owner's signature
		if targets, _ := configStatementTargets(self, effective); !self.authorityAt(effective.signers, targets, effective.timeMs) {
			return nil
		}
		if self.AuthFeatureOn(AuthFeatureTeamRoles) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrConfigNeedsOwner, effective.signedType)
}
