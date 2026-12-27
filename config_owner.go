// What takes an Owner's signature (DESIGN §7.5, §7.9; owner decision 1315). Beside the authority a statement takes
// anyway (config_authority.go), one of the signatures that count is an Owner's for
//
//	owner     an AdminSet, MemberAdmit or MemberRevoke that makes somebody an Owner or takes one, while the network has
//	          an Owner
//	billing   an AdminSet or MemberAdmit that gives or takes Billing admin, and a RoleRights under which anybody gains or
//	          loses billing: no other built-in role that signs holds it
//	store     an IndexerSet that names the device whose store the network uses (config_indexer.go)
//	recovery  a SidecarRevoke or Suspend that would end an Owner's own recovery, and its RecoveryVeto
//	          (config_recovery_owner.go)
//
// An Owner signs by a device they agreed to (§8.5's consented) or by their recovery key in effect. A device that admins
// let in under an Owner's name is no Owner's here until one of the Owner's own confirms it: otherwise the admins could
// make that signature themselves. Whom a statement is about never counts toward it, so an Owner leaves, or takes another
// role, by another Owner's signature, and the last one stays. Taking an Owner's other devices out, or suspending them,
// takes k of n as ever: it makes nobody an Owner, and a stolen device has to go without waiting for its owner.
//
// Nobody becomes an Owner, or gains a right by an own role, before a device they agreed to stands (memberStands): the
// first device ever let in under a name counts as agreed to, so admins could otherwise let in one of their own after the
// Owner had signed.
//
// A proposal that has its k signatures and lacks an Owner's stays open for one.
//
// The rules hold from the team_roles feature on. Before it a reader takes such a statement as it always did, since older
// readers do. There this device signs none that would complete without an Owner (checkOwnerSign), and api and a network's
// own store ask CheckOwnerSigned before the log they keep takes one.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A statement of the file header's kinds that no Owner signed: an ErrConfigAuthority too.
var ErrConfigNeedsOwner = fmt.Errorf("%w: this takes an Owner's signature", ErrConfigAuthority)

// Whether a member of the network is an Owner.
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
	case *bridge.RoleFollow:
		return self.roleFollowTakesOwner(body)
	case *protocol.IndexerSet:
		return body.GetStore() && !body.GetRetire()
	case *protocol.SidecarAdmit:
		return body.GetCapabilities() == configCapabilityPaired
	case *bridge.SidecarRevoke:
		return self.endsOwnerRecovery(configIdOrZero(body.GetSidecarId()))
	case *bridge.Suspend:
		return self.endsOwnerRecovery(configIdOrZero(body.GetSubject()))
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

// Whether a device of the member's own stands at timeMs: one they agreed to, and not read_only.
func (self *ConfigState) memberStands(memberId Id, timeMs int64) bool {
	for sidecarId, row := range self.sidecars {
		if rowMemberId, untagged := configRowMember(row); !untagged || rowMemberId != memberId || !configRowSigner(row) {
			continue
		}
		if _, signs := self.signingSidecar(sidecarId, timeMs); !signs {
			continue
		}
		acl, err := self.aclOf([]ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}})
		if err == nil && acl.ConsentedFor(sidecarId, memberId) {
			return true
		}
	}
	return false
}

// Those whom a statement of this body would make an Owner, or give a right by an own role, while no device of their own
// stands: it is refused as long as there is one.
func (self *ConfigState) deviceless(body proto.Message, timeMs int64) []Id {
	memberIds := []Id{}
	switch body := body.(type) {
	case *protocol.AdminSet:
		for _, memberBytes := range body.GetOwners() {
			if memberId := configIdOrZero(memberBytes); self.members[memberId].GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
				memberIds = append(memberIds, memberId)
			}
		}
	case *bridge.RoleRights:
		row := self.roleRights[configIdOrZero(body.GetRoleId())]
		for _, memberBytes := range body.GetMemberIds() {
			if had := row.GetRights(); !row.Holds(memberBytes) || body.GetRights()&^had != 0 {
				memberIds = append(memberIds, configIdOrZero(memberBytes))
			}
		}
	}
	return slices.DeleteFunc(memberIds, func(memberId Id) bool { return self.memberStands(memberId, timeMs) })
}

// Whether the statement takes an Owner's signature and has none, whatever feature is on. A device takes itself out alone.
func (self *ConfigState) lacksOwner(statement *configStatement) bool {
	if !self.takesOwner(statement.body) || configRevokesItself(statement) {
		return false
	}
	targets, _ := configStatementTargets(self, statement)
	return !self.ownerSigns(statement.signers, targets, statement.timeMs)
}

// Whether the statement is the revocation of the one device that signed it.
func configRevokesItself(statement *configStatement) bool {
	revoke, ok := statement.body.(*bridge.SidecarRevoke)
	return ok && len(statement.signers) == 1 && statement.signers[0].Kind == ConfigSignerSidecar &&
		statement.signers[0].SidecarId == configIdOrZero(revoke.GetSidecarId())
}

// The rules at state, from the feature on.
func configCheckOwnerSigned(state *ConfigState, statement *configStatement) error {
	if !state.recordedFeatureOn(AuthFeatureTeamRoles) {
		return nil
	}
	if state.lacksOwner(statement) {
		return fmt.Errorf("%w: %s", ErrConfigNeedsOwner, statement.signedType)
	}
	if state.stopsNextRecovery(statement) {
		return fmt.Errorf("%w: a suspension that would stop an Owner's next recovery takes another person's signature", ErrConfigAuthority)
	}
	if state.suspendsPersonShort(statement) {
		return fmt.Errorf("%w: a suspension of somebody who manages the network or of their waiting device, or its end, takes k signatures", ErrConfigAuthority)
	}
	if state.suspendsForGood(statement) {
		return errConfigSuspendsForGood
	}
	if memberIds := state.deviceless(statement.body, statement.timeMs); len(memberIds) != 0 {
		return fmt.Errorf("%w: %s gives %d people more who have no device of their own", ErrConfigRule, statement.signedType, len(memberIds))
	}
	return nil
}

// Whether the statement suspends somebody who manages the network, as a person or by a device of theirs that waits to be let
// in, or ends that, without the k signatures that it takes for a device of theirs that is in. Nothing that person signs
// counts meanwhile, nor their recovery code, so somebody with one stolen device could shut out everybody else.
func (self *ConfigState) suspendsPersonShort(statement *configStatement) bool {
	var subject []byte
	switch body := statement.body.(type) {
	case *bridge.Suspend:
		subject = body.GetSubject()
	case *bridge.Unsuspend:
		subject = body.GetSubject()
	default:
		return false
	}
	subjectId := configIdOrZero(subject)
	if !self.memberManages(subjectId) && !self.waitsForManaging(subjectId, statement.timeMs) {
		return false
	}
	targets, _ := configStatementTargets(self, statement)
	return !self.authorityAt(statement.signers, targets, statement.timeMs)
}

// A suspension of a person after which nobody could end it.
var errConfigSuspendsForGood = fmt.Errorf("%w: nobody would be left whose signatures end this suspension", ErrConfigRule)

// Whether the statement suspends somebody who manages the network, as a person, while everybody else together is short of
// the k signatures that end it. The person's devices and code sign nothing meanwhile, so the network would stay shut for
// good: an only Owner's by one signature of theirs, a stolen device's too, since one is enough where up to two manage it.
func (self *ConfigState) suspendsForGood(statement *configStatement) bool {
	suspend, ok := statement.body.(*bridge.Suspend)
	if !ok {
		return false
	}
	subjectId := configIdOrZero(suspend.GetSubject())
	if !self.memberManages(subjectId) {
		return false
	}
	others := []ConfigSigner{}
	for sidecarId, row := range self.sidecars {
		if memberId, _ := configRowMember(row); memberId != subjectId {
			others = append(others, ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: sidecarId})
		}
	}
	for memberId, member := range self.members {
		if memberId != subjectId {
			others = append(others, ConfigSigner{Kind: ConfigSignerRecovery, MemberId: memberId, RecoveryKeySha256: member.GetRecoveryKeySha256()})
		}
	}
	return !self.authorityAt(others, ConfigTargets{}, statement.timeMs)
}

// Whether an open proposal would let the device in for somebody who manages the network. A device the network holds already
// is judged by its own row, since a proposal names any id.
func (self *ConfigState) waitsForManaging(sidecarId Id, timeMs int64) bool {
	if self.sidecars[sidecarId] != nil {
		return false
	}
	for _, proposal := range self.proposals {
		if proposal.statement == nil || !proposal.open(timeMs) {
			continue
		}
		admit, ok := proposal.statement.body.(*protocol.SidecarAdmit)
		if ok && bytes.Equal(admit.GetSidecarId(), sidecarId[:]) && self.memberManages(configIdOrZero(admit.GetMemberId())) {
			return true
		}
	}
	return false
}

// Whether a proposed statement takes effect with the signatures it has: k of them count, and one is an Owner's where it
// takes that. Until then it stays open.
func (self *ConfigState) completesAt(proposed *configStatement, targets ConfigTargets) bool {
	return self.authorityAt(proposed.signers, targets, proposed.timeMs) &&
		!(self.recordedFeatureOn(AuthFeatureTeamRoles) && self.lacksOwner(proposed))
}

// The rule for a network without the feature, whose readers take the statement: ErrConfigNeedsOwner where signed, a
// statement that would land on this state at timeMs, or the proposal it completes, takes an Owner's signature and has
// none, or is one that config_recovery_owner.go keeps from the admins. Whoever keeps the log asks it of every statement
// before the log takes one: api, and a network's own store (storage_service.go). Any other statement passes, and so does
// one that doesn't parse, which the log's own check refuses.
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
	if err := self.checkSignerSuspended(signed, signedType); err != nil {
		return err
	}
	if !configMayTakeOwner(signedType) {
		return nil
	}
	signer, err := self.verifySigner(signed, purpose, signedType, timeMs)
	if err != nil {
		return nil
	}
	return self.checkOwnerSignedBy(signedType, signed.GetBody(), signer, timeMs)
}

// Refuses what a suspended device signs, its own removal excepted. From team_roles on every reader does (signingSidecar).
func (self *ConfigState) checkSignerSuspended(signed *bridge.Signed, signedType bridge.SignedType) error {
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return nil
	}
	// a recovery key signs under its member's id, which names no sidecar
	if row := self.sidecars[signerId]; row == nil || !self.suspendedSidecar(signerId, row) {
		return nil
	}
	if signedType == bridge.SignedType_SIGNED_SIDECAR_REVOKE {
		revoke := &bridge.SidecarRevoke{}
		if proto.Unmarshal(signed.GetBody(), revoke) == nil && configIdOrZero(revoke.GetSidecarId()) == signerId {
			return nil
		}
	}
	return fmt.Errorf("%w: a suspended device signs no %s", ErrConfigAuthority, signedType)
}

// Whether a statement of this body about memberIds, once sidecarId signed it, still lacks an Owner's signature.
func (self *ConfigState) needsOwnerBeside(body proto.Message, sidecarId Id, memberIds []Id, timeMs int64) bool {
	return self.takesOwner(body) && !self.ownerSigns([]ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: sidecarId}}, ConfigTargets{MemberIds: memberIds}, timeMs)
}

// Whether an Owner beside memberIds could still sign for one: by a device of their own that stands.
func (self *ConfigState) ownerLeft(memberIds []Id, timeMs int64) bool {
	for memberId, member := range self.members {
		if member.GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER && !slices.Contains(memberIds, memberId) && self.memberStands(memberId, timeMs) {
			return true
		}
	}
	return false
}

// The types that takesOwner reads, those that carry one, and the two that config_recovery_owner.go keeps from the admins.
func configMayTakeOwner(signedType bridge.SignedType) bool {
	switch signedType {
	case bridge.SignedType_SIGNED_ADMIN_SET, bridge.SignedType_SIGNED_MEMBER_ADMIT, bridge.SignedType_SIGNED_MEMBER_REVOKE,
		bridge.SignedType_SIGNED_ROLE_RIGHTS, bridge.SignedType_SIGNED_ROLE_FOLLOW, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, bridge.SignedType_SIGNED_AUTHORITY_COSIGN,
		bridge.SignedType_SIGNED_INDEXER_SET,
		bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_SUSPEND, bridge.SignedType_SIGNED_UNSUSPEND, bridge.SignedType_SIGNED_RECOVERY_VETO,
		bridge.SignedType_SIGNED_SIDECAR_ADMIT:
		return true
	}
	return false
}

// CheckOwnerSigned as this device asks it of itself, before any key is read. Nil where it holds no verified state: no
// verifier takes a statement that was made without one.
func (self *Sidecar) checkOwnerSign(signedType bridge.SignedType, body []byte) error {
	if !configMayTakeOwner(signedType) {
		return nil
	}
	state, err := self.memberRevokeState()
	identity := self.currentIdentity()
	if err != nil || identity == nil {
		return nil
	}
	return state.checkOwnerSignedBy(signedType, body, ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: identity.SidecarId},
		max(state.timeMs, self.statementTime().UnixMilli()))
}

// CheckOwnerSigned of a statement of these bytes that signer signs.
func (self *ConfigState) checkOwnerSignedBy(signedType bridge.SignedType, bodyBytes []byte, signer ConfigSigner, timeMs int64) error {
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok {
		return nil
	}
	message, err := ParseConfigStatement(purpose, signedType, bodyBytes)
	if err != nil {
		return nil
	}
	statement := &configStatement{signedType: signedType, purpose: purpose, body: message, signers: []ConfigSigner{signer}, n: self.n + 1, timeMs: timeMs}
	effective := statement
	switch body := statement.body.(type) {
	case *protocol.RecoveryVeto:
		proposal, _, err := self.vetoedProposal(body, timeMs)
		if err != nil {
			return nil
		}
		// without the feature nothing marks a contested recovery, which takes its signatures there anyway
		if !self.ownerVetoes(proposal, statement.signers, timeMs) || !self.recordedFeatureOn(AuthFeatureTeamRoles) && self.contests(proposal, statement.signers) {
			return fmt.Errorf("%w: a veto of an Owner's recovery", ErrConfigNeedsOwner)
		}
		if self.vetoesOwnRemoval(proposal, statement.signers, timeMs) {
			return fmt.Errorf("%w: a veto by the device to remove", ErrConfigAuthority)
		}
		return nil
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
		if self.cosignsOwnerRecovery(proposal, signer) {
			return fmt.Errorf("%w: a recovery key's cosign of an Owner's recovery", ErrConfigNeedsOwner)
		}
		proposed := *proposal.statement
		proposed.signers = append(append([]ConfigSigner{}, proposed.signers...), signer)
		proposed.n, proposed.timeMs = statement.n, statement.timeMs
		effective = &proposed
	}
	if effective == statement && self.suspendsPersonShort(statement) {
		return fmt.Errorf("%w: %s of somebody who manages the network takes k signatures", ErrConfigAuthority, statement.signedType)
	}
	if targets, _ := configStatementTargets(self, effective); self.suspendsForGood(effective) && self.authorityAt(effective.signers, targets, effective.timeMs) {
		return errConfigSuspendsForGood
	}
	if !self.lacksOwner(effective) && !self.stopsNextRecovery(effective) && (signer.Kind == ConfigSignerRecovery || !self.admitsRecovering(effective)) {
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

// Whether the member stands as an Owner at timeMs: the newest AdminSet names them as one, no Suspend names them, and no
// open proposal would remove them, change who manages the network with them in it, or suspend them. For what a server
// gives an Owner on their word alone, which it gives nobody whose place in the network is being decided.
func (self *ConfigState) OwnerStands(memberId Id, timeMs int64) bool {
	// a state whose access rows do not read tells nothing of a Suspend
	if acl, err := self.Acl(); err != nil || acl.Suspended(memberId) || !self.isOwner(memberId) {
		return false
	}
	for _, proposal := range self.proposals {
		if !proposal.open(timeMs) {
			continue
		}
		if suspend, ok := proposal.statement.body.(*bridge.Suspend); ok && configIdOrZero(suspend.GetSubject()) == memberId {
			return false
		}
		if targets, _ := configStatementTargets(self, proposal.statement); slices.Contains(targets.MemberIds, memberId) {
			return false
		}
	}
	return true
}
