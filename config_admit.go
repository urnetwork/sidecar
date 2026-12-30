// §7.9's admission and removal records as rules of the log: AdminSet, MemberAdmit, MemberRevoke, SidecarAdmit,
// SidecarRevoke (lost, removed, reaped) and AdmissionConfirm, each with its signer row.
//
//	AdminSet          authority, its changed members never counting
//	MemberAdmit,      an Owner's or Admin's device; authority, the member never counting, if the member is in
//	  MemberRevoke      the AdminSet; a MemberRevoke outside the AdminSet also by the standing sidecar
//	                    ServiceSettings.scim_signer names (D-TEAM-25, TEAM-M6-07)
//	SidecarAdmit      for a device of a member outside the AdminSet, one admin's device (an Owner, Admin or IT
//	                    admin) or, while self_admit is on, the member's consented device (§8.5); for an AdminSet
//	                    member's device, authority, its existing device counting as one; for a tagged one, a
//	                    device of a member who owns each of its tags (§8's tagOwners), or under implicit_tag_owners
//	                    with no document, each tag in the rows' direct-admission list, its sole signer an Owner's or
//	                    Admin's standing device (QD-1754; implicitTagAdmitSigner)
//	SidecarRevoke     the device itself (sign-out), or whoever may admit it but that the member's consented device
//	                    revokes whatever self_admit says (§7.10)
//	AdmissionConfirm  any signer allowed to admit the device, never the device itself
//
// Only the two same-key transitions of a paired row reuse an id. Tagged and ephemeral admissions carry a not_after and a
// member device's admission carrying one is refused, so leaves' rank depends on the log alone; revocations are
// idempotent. A Delegation's admissions and confirmations are config_delegation.go's scoped row, a compromise
// revocation config_cascade.go's cascade, and a confirmation of a parked device lifts its park there; a recovery key's
// admissions are TEAM-M2-05's, refused at the signer until they land.
//
// admission_sha256 is the SidecarAdmit's signed bytes' hash, whether it rides its own entry or a proposal's statement
// (protos-bridge-statement-id-wrapper, team-records-admission-sha256-under-proposal).
//
// Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"iter"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The capability bits a SidecarAdmit may carry; any other is refused, so a bit an older reader cannot read grants
// nothing it would miss.
const configKnownCapabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) |
	uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED) | configCapabilityBrowser

// Capability bit 6, browser: a member's device that runs in a browser (owner decision 1436). It only takes away: no rule
// allows anything for it, a device without it stands as it did before the bit, and only a member device's admission
// carries it (config_admit.go's member device rules, configVerifyGenesis). A browser says it of itself in its signed
// binding, which whoever admits the device reads.
const configCapabilityBrowser = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_BROWSER)

// Whether an admission's capabilities are those of a page that is a full device of its member: none, or the mark of a
// browser alone, which is what such a page is. The checks that let a page act as its member's device ask this, never a
// comparison with 0, and nothing else asks it.
func PageMemberCapabilities(capabilities uint32) bool {
	return capabilities&^configCapabilityBrowser == 0
}

// The bit that an admission of the device carries for what its binding says of it, 0 for a device that runs in no browser.
func (self *SidecarIdentityBinding) browserCapability() uint32 {
	if self != nil && self.Browser {
		return configCapabilityBrowser
	}
	return 0
}

// SidecarIdentityBinding's, for this device's own identity.
func (self *SidecarIdentity) browserCapability() uint32 {
	if self != nil && self.Browser {
		return configCapabilityBrowser
	}
	return 0
}

// Capability bit 4, persistent_disk: an enclave incarnation whose data disk outlives it (Enclave admissions, Indexers;
// owner decisions 816, 817). Only an enclave admission carries it, bit 3's or one under tag:enclave-<id>, so it rides
// the enclaves feature's hold (config_enclave.go); anywhere else it is refused.
const configCapabilityPersistentDisk = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PERSISTENT_DISK)

// Capability bit 5, paired: a Community island's admission of a member device it is paired with, for reach alone (§7.9's
// pair row; D-TEAM-42, D-ACL-29). It needs no feature, so M2's readers hold its rules: the row is no member device
// (configRowMemberDevice) for leaves, keys, consent, signatures, k of n, live_since, the directory or remote search
// (configRowSigner, config_leaves.go, gkm_holders.go, acl_consent.go, directory_auth.go, search_remote_eligible.go),
// and acl_state.go classes it for reach rules alone.
const configCapabilityPaired = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)

// Whether a row carries capability bit 5, paired.
func configRowPaired(row *bridge.SidecarRow) bool {
	return row.GetCapabilities()&configCapabilityPaired != 0
}

// Registers the admission and removal rules.
func init() {
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_ADMIN_SET,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckAdminSet,
		apply:      configApplyAdminSet,
		targets:    configAdminSetTargets,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_MEMBER_ADMIT,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckMemberAdmit,
		apply:      configApplyMemberAdmit,
		targets:    configMemberAdmitTargets,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_MEMBER_REVOKE,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckMemberRevoke,
		apply:      configApplyMemberRevoke,
		targets:    configMemberRevokeTargets,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckSidecarAdmit,
		apply:      configApplySidecarAdmit,
		targets:    configSidecarAdmitTargets,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckSidecarRevoke,
		apply:      configApplySidecarRevoke,
		targets:    configSidecarRevokeTargets,
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_ADMISSION_CONFIRM,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckAdmissionConfirm,
		apply:      configApplyAdmissionConfirm,
		targets:    configAdmissionConfirmTargets,
	})
}

// An AdminSet's role for each member it lists, refusing an id that is not 16 bytes or a member listed twice, since a
// member holds one role (§7.5).
func configAdminSetRoles(adminSet *protocol.AdminSet) (map[Id]bridge.MemberRole, error) {
	roles := map[Id]bridge.MemberRole{}
	lists := []struct {
		memberIds [][]byte
		role      bridge.MemberRole
	}{
		{memberIds: adminSet.GetOwners(), role: bridge.MemberRole_MEMBER_ROLE_OWNER},
		{memberIds: adminSet.GetAdmins(), role: bridge.MemberRole_MEMBER_ROLE_ADMIN},
		{memberIds: adminSet.GetNetworkAdmins(), role: bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN},
		{memberIds: adminSet.GetItAdmins(), role: bridge.MemberRole_MEMBER_ROLE_IT_ADMIN},
	}
	for _, list := range lists {
		for _, memberBytes := range list.memberIds {
			memberId, err := IdFromBytes(memberBytes)
			if err != nil {
				return nil, fmt.Errorf("%w: an AdminSet member_id of %d bytes", ErrConfigRule, len(memberBytes))
			}
			if _, found := roles[memberId]; found {
				return nil, fmt.Errorf("%w: an AdminSet lists a member twice", ErrConfigRule)
			}
			roles[memberId] = list.role
		}
	}
	return roles, nil
}

// The members whose role an AdminSet changes at state: those it adds or moves, and those it drops.
func configAdminSetTargets(state *ConfigState, statement *configStatement) ConfigTargets {
	roles, err := configAdminSetRoles(statement.body.(*protocol.AdminSet))
	if err != nil {
		return ConfigTargets{}
	}
	targets := ConfigTargets{}
	for memberId, role := range roles {
		if state.members[memberId].GetRole() != role {
			targets.MemberIds = append(targets.MemberIds, memberId)
		}
	}
	for memberId, member := range state.members {
		if _, listed := roles[memberId]; !listed && configRoleInAdminSet(member.GetRole()) {
			targets.MemberIds = append(targets.MemberIds, memberId)
		}
	}
	slices.SortFunc(targets.MemberIds, Id.Cmp)
	return targets
}

// An AdminSet: every member it names a member, at least one Owner or Admin, a threshold k with 2 <= k <= n when n >=
// 3 (0 for the default 2) and 0 or 1 when n <= 2, and authority at the current AdminSet, its changed members never
// counting, an Owner's signature among it where the Owners change (config_owner.go).
func configCheckAdminSet(state *ConfigState, statement *configStatement) error {
	adminSet := statement.body.(*protocol.AdminSet)
	roles, err := configAdminSetRoles(adminSet)
	if err != nil {
		return err
	}
	counted := 0
	for memberId, role := range roles {
		if state.members[memberId] == nil {
			return fmt.Errorf("%w: an AdminSet names one who is no member", ErrConfigRule)
		}
		if role == bridge.MemberRole_MEMBER_ROLE_OWNER || role == bridge.MemberRole_MEMBER_ROLE_ADMIN {
			counted += 1
		}
	}
	threshold := int(adminSet.GetThreshold())
	switch {
	case counted == 0:
		return fmt.Errorf("%w: an AdminSet with no Owner or Admin", ErrConfigRule)
	case counted <= 2 && 1 < threshold:
		return fmt.Errorf("%w: threshold %d with %d Owners and Admins, which forces 1", ErrConfigRule, threshold, counted)
	case 2 < counted && threshold != 0 && (threshold < 2 || counted < threshold):
		return fmt.Errorf("%w: threshold %d with %d Owners and Admins", ErrConfigRule, threshold, counted)
	}
	if !state.authorityAt(statement.signers, configAdminSetTargets(state, statement), statement.timeMs) {
		return fmt.Errorf("%w: an AdminSet without authority", ErrConfigAuthority)
	}
	return configCheckOwnerSigned(state, statement)
}

// An AdminSet's effect: each member it names takes its role, each it drops falls to member, and its threshold holds;
// every proposal Recovery's window holds is void (§7.9's voiding row), but for the own recovery of an Owner who stays
// one: the admins could otherwise end it by a set that changes nothing (config_recovery_owner.go).
func configApplyAdminSet(next *configStateBuilder, statement *configStatement) error {
	adminSet := statement.body.(*protocol.AdminSet)
	roles, err := configAdminSetRoles(adminSet)
	if err != nil {
		return err
	}
	// those of who is an Owner before it, by proposal
	kept := map[[sha256.Size]byte]bool{}
	if next.state.recordedFeatureOn(AuthFeatureTeamRoles) {
		for proposalId, proposal := range next.state.proposals {
			if _, owners := next.state.ownerRecovery(proposal); owners {
				kept[proposalId] = true
			}
		}
	}
	for memberId, member := range next.state.members {
		if _, listed := roles[memberId]; !listed && configRoleInAdminSet(member.GetRole()) {
			next.memberForWrite(memberId).Role = bridge.MemberRole_MEMBER_ROLE_MEMBER
		}
	}
	for memberId, role := range roles {
		if member := next.memberForWrite(memberId); member != nil {
			member.Role = role
		}
	}
	next.state.threshold = adminSet.GetThreshold()
	configVoidProposals(next, statement.n, func(proposal *configProposal) bool {
		_, owners := next.state.ownerRecovery(proposal)
		return !kept[proposal.id] || !owners
	})
	return nil
}

// A MemberAdmit's member, which never counts toward it.
func configMemberAdmitTargets(state *ConfigState, statement *configStatement) ConfigTargets {
	memberId, err := IdFromBytes(statement.body.(*protocol.MemberAdmit).GetMemberId())
	if err != nil {
		return ConfigTargets{}
	}
	return ConfigTargets{MemberIds: []Id{memberId}}
}

// A MemberAdmit: a role outside the AdminSet's four (billing_admin, auditor or member), signed by an Owner's or
// Admin's device, with authority when it moves a member out of the AdminSet or changes the role of one who holds a right
// that changes the network, and for a person's first admission as a member also by one with people (config_rights.go).
// An Owner's role and Billing admin take an Owner's signature (config_owner.go).
func configCheckMemberAdmit(state *ConfigState, statement *configStatement) error {
	admit := statement.body.(*protocol.MemberAdmit)
	memberId, err := IdFromBytes(admit.GetMemberId())
	if err != nil {
		return fmt.Errorf("%w: a member_id of %d bytes", ErrConfigRule, len(admit.GetMemberId()))
	}
	switch admit.GetRole() {
	case bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, bridge.MemberRole_MEMBER_ROLE_AUDITOR, bridge.MemberRole_MEMBER_ROLE_MEMBER:
	default:
		return fmt.Errorf("%w: a MemberAdmit of role %s, which only an AdminSet signs", ErrConfigRule, admit.GetRole())
	}
	if state.memberManages(memberId) {
		targets := ConfigTargets{MemberIds: []Id{memberId}}
		if !state.authorityAt(statement.signers, targets, statement.timeMs) {
			return fmt.Errorf("%w: a MemberAdmit of an AdminSet member, or of one who holds rights, without authority", ErrConfigAuthority)
		}
		return configCheckOwnerSigned(state, statement)
	}
	if _, ok := state.anyMemberDevice(statement.signers, statement.timeMs, func(_ Id, signerMemberId Id, _ bridge.MemberRole) bool {
		return state.roleGives(signerMemberId, memberId, admit.GetRole())
	}); !ok {
		return fmt.Errorf("%w: a MemberAdmit needs an Owner's or Admin's device, or one with people for a new member", ErrConfigAuthority)
	}
	return configCheckOwnerSigned(state, statement)
}

// A MemberAdmit's effect: the member, with its role.
func configApplyMemberAdmit(next *configStateBuilder, statement *configStatement) error {
	admit := statement.body.(*protocol.MemberAdmit)
	memberId, err := IdFromBytes(admit.GetMemberId())
	if err != nil {
		return err
	}
	if member := next.memberForWrite(memberId); member != nil {
		member.Role = admit.GetRole()
		return nil
	}
	next.putMember(memberId, &bridge.MemberRow{MemberId: memberId.Bytes(), Role: admit.GetRole()})
	return nil
}

// A MemberRevoke's member, which never counts toward it.
func configMemberRevokeTargets(state *ConfigState, statement *configStatement) ConfigTargets {
	memberId, err := IdFromBytes(statement.body.(*bridge.MemberRevoke).GetMemberId())
	if err != nil {
		return ConfigTargets{}
	}
	return ConfigTargets{MemberIds: []Id{memberId}}
}

// A MemberRevoke: a member of this state, by an Owner's or Admin's device, by one with people for a Member who holds no
// right, or with authority for an AdminSet member and one who holds a right that changes the network, an Owner by an
// Owner's signature among them (config_owner.go).
func configCheckMemberRevoke(state *ConfigState, statement *configStatement) error {
	revoke := statement.body.(*bridge.MemberRevoke)
	memberId, err := IdFromBytes(revoke.GetMemberId())
	if err != nil {
		return fmt.Errorf("%w: a member_id of %d bytes", ErrConfigRule, len(revoke.GetMemberId()))
	}
	member := state.members[memberId]
	if member == nil {
		return fmt.Errorf("%w: no such member", ErrConfigRule)
	}
	if state.memberManages(memberId) {
		if !state.authorityAt(statement.signers, ConfigTargets{MemberIds: []Id{memberId}}, statement.timeMs) {
			return fmt.Errorf("%w: a MemberRevoke of an AdminSet member, or of one who holds rights, without authority", ErrConfigAuthority)
		}
		return configCheckOwnerSigned(state, statement)
	}
	// the indexer ServiceSettings.scim_signer names signs SCIM's removals outside the AdminSet at once (D-TEAM-25)
	if configScimSignerSigns(state, statement.signers, statement.timeMs) {
		return nil
	}
	if _, ok := state.anyMemberDevice(statement.signers, statement.timeMs, func(_ Id, signerMemberId Id, _ bridge.MemberRole) bool {
		return state.roleRemoves(signerMemberId, memberId)
	}); !ok {
		return fmt.Errorf("%w: a MemberRevoke needs an Owner's or Admin's device, or outside the AdminSet the scim_signer's", ErrConfigAuthority)
	}
	return nil
}

// Whether one of signers is the sidecar ServiceSettings.scim_signer names, standing at timeMs: admitted, not revoked,
// parked or expired, its member still a member where it is a member device, and neither suspended nor read_only. The
// caller has established that the MemberRevoke's member is outside the AdminSet.
func configScimSignerSigns(state *ConfigState, signers []ConfigSigner, timeMs int64) bool {
	return slices.ContainsFunc(signers, func(signer ConfigSigner) bool {
		if signer.Kind != ConfigSignerSidecar {
			return false
		}
		row, standing := state.standingSidecar(signer.SidecarId, timeMs)
		return standing && !configRowReadOnly(row) && !state.suspendNames(signer.SidecarId) && state.isScimSigner(signer.SidecarId)
	})
}

// A MemberRevoke's effect: the member's row goes, and each of its untagged devices is revoked at this position, its
// forwarding Delegations ending with it (D-TEAM-33), its
// tagged agents keeping their tags with autogroup:admin as their sponsor (§7.10's Sponsors); a recovery window whose
// subject the member is is void (§7.9's voiding row).
func configApplyMemberRevoke(next *configStateBuilder, statement *configStatement) error {
	memberId, err := IdFromBytes(statement.body.(*bridge.MemberRevoke).GetMemberId())
	if err != nil {
		return err
	}
	if next.member(memberId) == nil {
		return fmt.Errorf("%w: no such member", ErrConfigRule)
	}
	configVoidProposals(next, statement.n, func(proposal *configProposal) bool {
		return slices.Contains(configProposalSubjects(next.state, proposal), memberId)
	})
	next.deleteMember(memberId)
	configRoleRightsRemoveMember(next, memberId)
	// collected first: revoking a row replaces the map being ranged
	revokedIds := []Id{}
	for sidecarId, row := range next.state.sidecars {
		if rowMemberId, untagged := configRowMember(row); untagged && rowMemberId == memberId && (row.GetRevokedAt() == 0 || row.GetRevokeReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED) {
			revokedIds = append(revokedIds, sidecarId)
		}
	}
	// and the member's agents' enclaves' incarnations, their devices too (DESIGN-COMPUTE §11.4)
	revokedIds = append(revokedIds, configEnclaveIncarnationsOf(next.state, memberId)...)
	slices.SortFunc(revokedIds, Id.Cmp)
	for _, sidecarId := range revokedIds {
		configRevokeRow(next.sidecarForWrite(sidecarId), statement.n, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)
		configEndForwarding(next, sidecarId, statement.n)
	}
	return nil
}

// What an admission names, from a SidecarAdmit or a row: the device, its member or tags, and whether it is
// ephemeral.
type configAdmission struct {
	sidecarId Id
	memberId  Id
	tagged    bool
	tagIds    []Id
	ephemeral bool
}

// The targets of a statement acting on one admitted or admitting device.
func (self *configAdmission) targets() ConfigTargets {
	targets := ConfigTargets{SidecarId: self.sidecarId, HasSidecar: true}
	if !self.tagged {
		targets.SidecarMemberId, targets.HasSidecarMember = self.memberId, true
	}
	return targets
}

// A SidecarAdmit's admission, refusing malformed ids, an admission naming both a member and tags without capability
// bit 3 or neither, and a tag named twice. With bit 3, an agents' enclave's incarnation names its sponsor beside its
// tags (§11.4), a tagged admission whose memberId is that sponsor; the enclave rules judge its shape
// (config_enclave.go).
func configSidecarAdmission(admit *protocol.SidecarAdmit) (*configAdmission, error) {
	sidecarId, err := IdFromBytes(admit.GetSidecarId())
	if err != nil {
		return nil, fmt.Errorf("%w: a sidecar_id of %d bytes", ErrConfigRule, len(admit.GetSidecarId()))
	}
	admission := &configAdmission{sidecarId: sidecarId, ephemeral: admit.GetEphemeral()}
	if len(admit.GetMemberId()) != 0 && len(admit.GetTagIds()) != 0 && !configAdmitEnclave(admit) {
		return nil, fmt.Errorf("%w: an admission naming a member and tags", ErrConfigRule)
	}
	if len(admit.GetMemberId()) != 0 {
		if admission.memberId, err = IdFromBytes(admit.GetMemberId()); err != nil {
			return nil, fmt.Errorf("%w: a member_id of %d bytes", ErrConfigRule, len(admit.GetMemberId()))
		}
	}
	if len(admit.GetTagIds()) != 0 {
		admission.tagged = true
		for _, tagBytes := range admit.GetTagIds() {
			tagId, err := IdFromBytes(tagBytes)
			if err != nil || slices.Contains(admission.tagIds, tagId) {
				return nil, fmt.Errorf("%w: a malformed or repeated tag id", ErrConfigRule)
			}
			admission.tagIds = append(admission.tagIds, tagId)
		}
	}
	if len(admit.GetMemberId()) == 0 && !admission.tagged {
		return nil, fmt.Errorf("%w: an admission naming neither a member nor tags", ErrConfigRule)
	}
	return admission, nil
}

// A row's admission.
func configRowAdmission(sidecarId Id, row *bridge.SidecarRow) *configAdmission {
	admission := &configAdmission{sidecarId: sidecarId, ephemeral: row.GetEphemeral()}
	if memberId, untagged := configRowMember(row); untagged {
		admission.memberId = memberId
		return admission
	}
	admission.tagged = true
	for _, tagBytes := range row.GetTagIds() {
		if tagId, err := IdFromBytes(tagBytes); err == nil {
			admission.tagIds = append(admission.tagIds, tagId)
		}
	}
	return admission
}

// Whether signers may admit the device admission names at state (§7.9's SidecarAdmit signers and scoped row), and
// the first signer the row keeps as the one that did. The device itself never signs its own admission.
func (self *ConfigState) admitSigners(signers []ConfigSigner, admission *configAdmission, timeMs int64) (ConfigSigner, error) {
	notTarget := func(signerId Id) bool {
		return signerId != admission.sidecarId
	}
	if admission.tagged {
		acl, err := self.aclOf(signers)
		if err != nil {
			return ConfigSigner{}, fmt.Errorf("%w: %w", ErrConfigRule, err)
		}
		signer, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
			if !notTarget(signerId) {
				return false
			}
			for _, tagId := range admission.tagIds {
				if !self.canApplyTag(acl, signerId, tagId) {
					return false
				}
			}
			return true
		})
		if !ok {
			return ConfigSigner{}, fmt.Errorf("%w: a tagged admission needs a device of an owner of each of its tags", ErrConfigAuthority)
		}
		return signer, nil
	}

	member := self.members[admission.memberId]
	if member == nil {
		return ConfigSigner{}, fmt.Errorf("%w: an admission naming one who is no member", ErrConfigRule)
	}
	if self.memberProtected(admission.memberId) {
		targets := admission.targets()
		if !self.authorityAt(signers, targets, timeMs) {
			return ConfigSigner{}, fmt.Errorf("%w: the device of an AdminSet member, or of one who holds rights, without authority", ErrConfigAuthority)
		}
		signer, _ := self.anyMemberDevice(signers, timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
			_, counted := self.countedMember(ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: signerId}, targets, timeMs)
			return counted
		})
		return signer, nil
	}
	if signer, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, memberId Id, _ bridge.MemberRole) bool {
		return notTarget(signerId) && self.rightAdmitsDevice(memberId, admission.memberId)
	}); ok {
		return signer, nil
	}
	acl, err := self.aclOf(signers)
	if err != nil {
		return ConfigSigner{}, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	signer, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return notTarget(signerId) && memberId == admission.memberId && acl.ConsentedFor(signerId, memberId)
	})
	if !ok {
		return ConfigSigner{}, fmt.Errorf("%w: a device of a member outside the AdminSet needs an admin's device or the member's consented one", ErrConfigAuthority)
	}
	if !self.SelfAdmit() {
		return ConfigSigner{}, fmt.Errorf("%w: self_admit is off", ErrConfigAuthority)
	}
	return signer, nil
}

// Whether sidecarId approves for its person: a device of theirs that they agreed to, standing and not suspended (§16.6's
// approval_capable). The log counts a device's signature without asking whether its person agreed to it (§7.9;
// configRowSigner), so whatever has a person sign or cosign asks this first.
func (self *ConfigState) approvalCapable(sidecarId Id) bool {
	acl, err := self.Acl()
	return err == nil && acl.ApprovalCapable(sidecarId)
}

// What signerId's signature is worth on an admission of the untagged device sidecarId under memberId at this state:
// admitSigners' own answer where one signer admits it, and the counted rule's for an AdminSet member's device, which
// needs k. The signer must also be approval-capable (§16.6): the verifier does not ask that of a signature, but a
// person's approval does.
func (self *ConfigState) AdmissionSigning(signerId Id, sidecarId Id, memberId Id) SidecarAdmissionSigning {
	signing := SidecarAdmissionSigning{SignaturesNeeded: 1}
	member := self.members[memberId]
	if member == nil {
		return signing
	}
	if self.memberProtected(memberId) {
		signing.SignaturesNeeded, _ = self.Threshold()
	}
	if !self.approvalCapable(signerId) {
		return signing
	}
	signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signerId}}
	admission := &configAdmission{sidecarId: sidecarId, memberId: memberId}
	if 1 < signing.SignaturesNeeded {
		signing.Counts = 0 < len(self.countedAt(signers, admission.targets(), self.timeMs))
		return signing
	}
	_, err := self.admitSigners(signers, admission, self.timeMs)
	signing.Counts = err == nil
	return signing
}

// What signerId's signature is worth on a MemberAdmit that gives memberId role, as configCheckMemberAdmit counts it at
// this state: one device that may give it (roleGives), or k where the member is in the AdminSet or holds a right that
// changes the network. As AdmissionSigning's, the signer must be approval-capable.
func (self *ConfigState) MemberAdmitSigning(signerId Id, memberId Id, role bridge.MemberRole) SidecarAdmissionSigning {
	signing := SidecarAdmissionSigning{SignaturesNeeded: 1}
	if !self.approvalCapable(signerId) {
		return signing
	}
	signers, targets := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signerId}}, ConfigTargets{MemberIds: []Id{memberId}}
	// alone it is worth nothing where an Owner has to sign, in a network without the feature too
	needsOwner := self.takesOwner(&protocol.MemberAdmit{MemberId: memberId.Bytes(), Role: role}) && !self.ownerSigns(signers, targets, self.timeMs)
	if self.memberManages(memberId) {
		signing.SignaturesNeeded, _ = self.Threshold()
		signing.Counts = 0 < len(self.countedAt(signers, targets, self.timeMs)) && (1 < signing.SignaturesNeeded || !needsOwner)
		return signing
	}
	if needsOwner {
		return signing
	}
	_, signing.Counts = self.anyMemberDevice(signers, self.timeMs, func(_ Id, signerMemberId Id, _ bridge.MemberRole) bool {
		return self.roleGives(signerMemberId, memberId, role)
	})
	return signing
}

// The open proposals admitting an untagged device that a further signer's cosign counts for (configCheckCosign), by the
// entry that carried each: the k of n of an AdminSet member's device, and a recovery-scoped one, which one admission
// signer completes. One in Recovery's window is there while it is short of the signatures it takes beside the wait
// (recoveryNeeds), so none that a recovery key lets in alone; an agents' enclave's is its own kind's.
func (self *ConfigState) AdmissionProposals() []*SidecarAdmissionProposal {
	proposals := []*SidecarAdmissionProposal{}
	for _, proposal := range self.proposals {
		if !proposal.open(self.timeMs) || proposal.statement == nil {
			continue
		}
		kind := bridge.ProposalKind(proposal.row.GetKind())
		scoped := kind == bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED
		if !scoped && kind != bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY {
			continue
		}
		admit, ok := proposal.statement.body.(*protocol.SidecarAdmit)
		if !ok {
			continue
		}
		admission, err := configSidecarAdmission(admit)
		if err != nil || admission.tagged {
			continue
		}
		waiting := &SidecarAdmissionProposal{
			ProposalId:        bytes.Clone(proposal.row.GetProposalId()),
			SidecarId:         admission.sidecarId,
			MemberId:          admission.memberId,
			IdentityPublicKey: bytes.Clone(admit.GetIdentityPublicKey()),
			Capabilities:      admit.GetCapabilities(),
			ProposedAt:        proposal.row.GetProposedAt(),
			RecoverySigned:    scoped || proposal.windowed(),
			CountedMemberIds:  []Id{},
			SignaturesNeeded:  1,
		}
		if !scoped {
			waiting.CountedMemberIds = self.countedAt(proposal.statement.signers, admission.targets(), self.timeMs)
			waiting.SignaturesNeeded, _ = self.Threshold()
			if proposal.windowed() {
				waiting.SignaturesNeeded, waiting.WindowTimeMs = self.recoveryNeeds(proposal), proposal.row.GetWindowTimeMs()
				if waiting.SignaturesNeeded <= len(waiting.CountedMemberIds) {
					continue
				}
			}
		}
		proposals = append(proposals, waiting)
	}
	slices.SortFunc(proposals, func(a *SidecarAdmissionProposal, b *SidecarAdmissionProposal) int {
		if order := cmp.Compare(a.ProposedAt, b.ProposedAt); order != 0 {
			return order
		}
		return bytes.Compare(a.ProposalId, b.ProposalId)
	})
	return proposals
}

// A SidecarAdmit's device and its member's AdminSet standing.
func configSidecarAdmitTargets(state *ConfigState, statement *configStatement) ConfigTargets {
	admission, err := configSidecarAdmission(statement.body.(*protocol.SidecarAdmit))
	if err != nil {
		return ConfigTargets{}
	}
	return admission.targets()
}

// Whether a verified row can be considered for one of §7.9's same-key transitions. A parked,
// tagged or expired device, a missing identity or a malformed admission never allows a replacement.
func configSameKeyAdmissionRow(row *bridge.SidecarRow, sidecarId Id) bool {
	_, member := configRowMember(row)
	return member && bytes.Equal(row.GetSidecarId(), sidecarId.Bytes()) &&
		!row.GetEphemeral() && row.GetNotAfter() == 0 &&
		len(row.GetSponsor()) == 0 && len(row.GetDelegationId()) == 0 &&
		row.GetLiveSince() >= row.GetAdmittedAt() && row.GetParkedAt() == 0 &&
		(row.GetRevokedAt() != 0 || row.GetRevokeReason() == 0) &&
		row.GetIdentityAlg() == configIdentityAlgDouble && len(row.GetIdentityKeySha256()) == bridge.SigningKeyHashSize
}

// A paired admission's row, one that replaced a member device's own admission included (configFormerMemberDevice), which
// keeps the invited bit its consent was replayed from.
func configPairedAdmissionRow(row *bridge.SidecarRow, sidecarId Id) bool {
	capabilities := row.GetCapabilities()
	if configFormerMemberDevice(row) {
		capabilities &^= configCapabilityFormer
	}
	return configSameKeyAdmissionRow(row, sidecarId) && capabilities == configCapabilityPaired && row.GetLiveSince() != 0
}

// The capabilities a member device's row keeps under the pairing that replaces its admission: whether it came by an
// invitation, which its member's consents rest on (acl_consent.go).
const configCapabilityFormer = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED)

// Whether a paired row is of a device that was this log's member device before: the store left it on an island of its
// own (SidecarRevokeReason UNPAIRED), and it paired again. Its row keeps where and by whom it was first admitted, since
// what it signed then stands, and LiveSince says where the pairing began; an ordinary pairing begins at its admission.
func configFormerMemberDevice(row *bridge.SidecarRow) bool {
	return configRowPaired(row) && slices.ContainsFunc(row.GetConfirmations(), func(record *bridge.ConfirmationRow) bool {
		return record.GetKind() == configRecordLeft
	})
}

// Keeps on row, a new admission of a device whose present row prior is one the store left or a pairing after it, when
// and by whom the device was a member device before, and, unless row is a pairing, that it is one again from n on, by
// signers.
func configRecordReadmission(row *bridge.SidecarRow, prior *bridge.SidecarRow, n uint64, signers []ConfigSigner) {
	record := func(kind uint32, signer []byte, at uint64) {
		row.Confirmations = append(row.Confirmations, &bridge.ConfirmationRow{Kind: kind, Signer: bytes.Clone(signer), At: at})
	}
	if configLeftMemberDevice(prior) {
		if !slices.ContainsFunc(row.Confirmations, func(kept *bridge.ConfirmationRow) bool { return kept.GetKind() == configRecordAdmitted }) {
			for _, signer := range prior.GetAdmissionSigners() {
				record(configRecordAdmitted, signer, prior.GetAdmittedAt())
			}
			if len(prior.GetAdmissionSigners()) == 0 {
				record(configRecordAdmitted, nil, prior.GetAdmittedAt())
			}
		}
		record(configRecordLeft, nil, prior.GetRevokedAt())
	}
	if !configRowPaired(row) {
		for _, signer := range signers {
			record(configRecordAdmitted, signer.RowsSigner(), n)
		}
	}
}

// Each signer of each of the row's admissions as a member device or a tagged one, with the admission's position: the one
// its row holds, or where the store left the device since every one it had (configRecordReadmission).
func configRowAdmissions(row *bridge.SidecarRow) iter.Seq2[uint64, []byte] {
	return func(yield func(uint64, []byte) bool) {
		recorded := false
		for _, record := range row.GetConfirmations() {
			if record.GetKind() != configRecordAdmitted {
				continue
			}
			recorded = true
			if len(record.GetSigner()) != 0 && !yield(record.GetAt(), record.GetSigner()) {
				return
			}
		}
		if recorded {
			return
		}
		for _, signer := range row.GetAdmissionSigners() {
			if !yield(row.GetAdmittedAt(), signer) {
				return
			}
		}
	}
}

// Whether the device was a member device of this log at position, and the entry by which the store left it since, 0
// where the admission of then is the present one.
func configRowMemberSpan(row *bridge.SidecarRow, position uint64) (until uint64, member bool) {
	since, open, recorded := uint64(0), false, false
	for _, record := range row.GetConfirmations() {
		switch record.GetKind() {
		case configRecordAdmitted:
			recorded = true
			if !open {
				since, open = record.GetAt(), true
			}
		case configRecordLeft:
			if open && since <= position && position <= record.GetAt() {
				return record.GetAt(), true
			}
			open = false
		}
	}
	if !recorded {
		return 0, row.GetAdmittedAt() <= position
	}
	return 0, open && since <= position
}

// The position from which the row's present admission stands: a replaced admission's row keeps the first one's.
func configAdmissionSince(row *bridge.SidecarRow) uint64 {
	return max(row.GetAdmittedAt(), row.GetLiveSince())
}

// A device whose store became an island of its own again: a pairing that ended, or a member device the store indexer
// left when it took the store into its island (configStoreLeavesDevice). A missing reason on an older revoked row does
// not identify one.
func configUnpairedAdmission(row *bridge.SidecarRow, sidecarId Id) bool {
	return configSameKeyAdmissionRow(row, sidecarId) && (configPairedAdmissionRow(row, sidecarId) || configLeftMemberDevice(row)) &&
		row.GetLiveSince() < row.GetRevokedAt() &&
		row.GetRevokeReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED
}

// Whether the row is of a member device the store indexer left (configStoreLeavesDevice), its own admission not
// replaced since.
func configLeftMemberDevice(row *bridge.SidecarRow) bool {
	return configRowMemberDevice(row) && row.GetRevokedAt() != 0 &&
		row.GetRevokeReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED
}

// Whether these signers may leave a member device on an island of its own: one of them is the store indexer, which has
// the store and keeps it as its own island (§11.13.1's move back into one device's island; D-TEAM-35). Anyone else
// who may revoke the device removes it instead.
func (self *ConfigState) configStoreLeavesDevice(signers []ConfigSigner, row *bridge.SidecarRow) bool {
	if !configRowMemberDevice(row) {
		return false
	}
	indexer, ok := self.StoreIndexer()
	return ok && !bytes.Equal(row.GetSidecarId(), indexer.SidecarId.Bytes()) && slices.ContainsFunc(signers, func(signer ConfigSigner) bool {
		return signer.Kind == ConfigSignerSidecar && signer.SidecarId == indexer.SidecarId
	})
}

// A fresh admission must refer to the pair (or its unpairing) on this chain. This check runs again at
// application in case a proposal came to take effect later. The ordinary admission's signers and all of
// its other restrictions still apply, including the Owner signature for pairing.
func (self *ConfigState) canAdmitSidecar(admit *protocol.SidecarAdmit, admission *configAdmission) bool {
	id := admission.sidecarId
	row := self.sidecars[id]
	if row == nil {
		return !bytes.Equal(self.genesis.GetOwnerSidecarId(), id.Bytes())
	}
	left := configLeftMemberDevice(row)
	if !left && !configPairedAdmissionRow(row, id) || !configSameKeyAdmissionRow(row, id) ||
		row.GetLiveSince() > self.n || admission.tagged || admission.ephemeral ||
		admit.GetNotAfter() != 0 || !self.IdentityKeyMatches(id, admit.GetIdentityPublicKey()) ||
		admit.GetIdentityAlg() != row.GetIdentityAlg() {
		return false
	}
	memberId, _ := configRowMember(row)
	acl, err := self.aclOf(nil)
	if err != nil || self.members[memberId] == nil || acl.suspendNames(id) || acl.suspendNames(memberId) || acl.suspendNames(admission.memberId) {
		return false
	}
	at := admit.GetHeader().GetAt().GetVersion()
	if (left || configFormerMemberDevice(row)) && memberId != admission.memberId {
		// the row keeps what this member's device signed before, so it stays that member's
		return false
	}
	if admit.GetCapabilities() == configCapabilityPaired {
		// Only a later pairing may lift an explicit unpairing. Never turn a full admission into a pair.
		return configUnpairedAdmission(row, id) && row.GetRevokedAt() <= at && memberId == admission.memberId
	}
	if left {
		// a device left on an island of its own joins the network's store again as it did the first time
		return configUnpairedAdmission(row, id) && row.GetRevokedAt() <= at && admit.GetCapabilities()&^configKnownCapabilities == 0 &&
			configKeepsBrowser(row, admit)
	}
	// The ordinary member admission at a join replaces a standing bit-5 admission under the same key. As whose device it
	// may, checkAdmissionPosition says: an entry's effect reads no feature.
	return row.GetRevokedAt() == 0 && row.GetRevokeReason() == 0 && configAdmissionSince(row) <= at &&
		admit.GetCapabilities()&^configKnownCapabilities == 0 && configKeepsBrowser(row, admit)
}

// Whether an admission that replaces row leaves a browser marked as one.
func configKeepsBrowser(row *bridge.SidecarRow, admit *protocol.SidecarAdmit) bool {
	return row.GetCapabilities()&configCapabilityBrowser&^admit.GetCapabilities() == 0
}

// Judge a replacement at the signed pin and at the position carrying the admission, including when a
// proposal completes (QD-2048). The current base bounds what even a freshly restored reader can check.
// A fold or StateAt reconstruction applies the kept verdict, never a new judgment against a later store.
func (self *ConfigState) checkAdmissionPosition(admit *protocol.SidecarAdmit, admission *configAdmission, timeMs int64) bool {
	if !self.canAdmitSidecar(admit, admission) {
		return false
	}
	id := admission.sidecarId
	row := self.sidecars[id]
	if row == nil {
		return true
	}
	pin := admit.GetHeader().GetAt()
	if !self.OnChain(pin) {
		return false
	}
	if admit.GetCapabilities() == configCapabilityPaired {
		return true
	}
	if self.base == nil || pin.GetVersion() < self.Base().GetVersion() {
		return false
	}
	then, err := self.StateAt(pin)
	if err != nil || then.sidecars[id] == nil || !then.canAdmitSidecar(admit, admission) {
		return false
	}
	paired := then.sidecars[id]
	if configAdmissionSince(paired) != configAdmissionSince(row) || !bytes.Equal(paired.GetMemberId(), row.GetMemberId()) {
		return false
	}
	// as the member that paired it, from the team_roles feature on: a log without it may hold another's
	samePerson := bytes.Equal(row.GetMemberId(), admission.memberId.Bytes())
	if !samePerson && self.recordedFeatureOn(AuthFeatureTeamRoles) {
		return false
	}
	if prior, held := then.communityStoreIndexerAt(then.timeMs); held {
		current, standing := self.communityStoreIndexerAt(timeMs)
		return standing && configSameDesignation(then, prior, current)
	}
	// a network whose storage moves to the hosted store has no store indexer to join (owner decision 1322): its hosted
	// designation stands in for one, for that member's device alone
	return samePerson && slices.ContainsFunc(then.HostedStorageSources(), func(prior ConfigIndexer) bool {
		current, standing := self.hostedStorageSourceOf(prior.SidecarId)
		return standing && configSameDesignation(then, prior, current)
	})
}

// Whether current is the designation prior that stood at then.
func configSameDesignation(then *ConfigState, prior ConfigIndexer, current ConfigIndexer) bool {
	return prior.At <= then.n && prior.At == current.At && prior.SidecarId == current.SidecarId &&
		len(prior.Nonce) == configNonceByteCount && bytes.Equal(prior.Nonce, current.Nonce)
}

// The signers of a full admission that takes a paired device's place under a hosted designation, beside an ordinary
// admission's: a device that an Owner agreed to among them (config_owner.go), since the person compared that device's
// number for reach alone; no Delegation's key and no recovery key.
func (self *ConfigState) checkPairReplacementSigners(statement *configStatement, admit *protocol.SidecarAdmit, admission *configAdmission) error {
	if row := self.sidecars[admission.sidecarId]; row == nil || admit.GetCapabilities() == configCapabilityPaired {
		return nil
	}
	if _, moving := self.HostedStorageSource(); !moving {
		return nil
	}
	if slices.ContainsFunc(statement.signers, func(signer ConfigSigner) bool { return signer.Kind != ConfigSignerSidecar }) {
		return fmt.Errorf("%w: a paired device's full admission takes devices' signatures", ErrConfigSigner)
	}
	acl, err := self.aclOf(statement.signers)
	if err != nil {
		return err
	}
	if _, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return signerId != admission.sidecarId && role == bridge.MemberRole_MEMBER_ROLE_OWNER && acl.ConsentedFor(signerId, memberId) &&
			!acl.suspendNames(signerId) && !acl.suspendNames(memberId)
	}); !ok {
		return fmt.Errorf("%w: a paired device's full admission needs an Owner's device", ErrConfigAuthority)
	}
	return nil
}

// A SidecarAdmit: this network; a new sidecar_id or one of the same-key transitions above; a double identity key; a
// member of this state or tags; a not_after above the entry's time for a tagged or ephemeral admission and none for a
// member device; only known capability bits; and its signers' row.
func configCheckSidecarAdmit(state *ConfigState, statement *configStatement) error {
	admit := statement.body.(*protocol.SidecarAdmit)
	if !bytes.Equal(admit.GetNetworkId(), state.networkId.Bytes()) {
		return fmt.Errorf("%w: another network's admission", ErrConfigRule)
	}
	admission, err := configSidecarAdmission(admit)
	if err != nil {
		return err
	}
	if !state.checkAdmissionPosition(admit, admission, statement.timeMs) {
		return fmt.Errorf("%w: a sidecar_id admitted before", ErrConfigRule)
	}
	if err := state.checkPairReplacementSigners(statement, admit, admission); err != nil {
		return err
	}
	if !configIdentityKeyValid(admit.GetIdentityPublicKey()) || admit.GetIdentityAlg() != configIdentityAlgDouble {
		return fmt.Errorf("%w: the identity key", ErrConfigRule)
	}
	if state.recordedFeatureOn(AuthFeatureTeamRoles) && state.admitsRecovering(statement) {
		return fmt.Errorf("%w: the device an Owner's waiting recovery names", ErrConfigNeedsOwner)
	}
	// capability bit 3, tag:enclave or a claimed enclave tag: the enclave rules alone judge it, under the enclaves
	// feature (config_enclave.go)
	if configAdmitEnclave(admit) || (admission.tagged && state.configNamesEnclaveTag(admission)) {
		statement.rowSigner, err = state.checkEnclaveAdmission(statement, admit, admission)
		return err
	}
	if admit.GetCapabilities()&configCapabilityPaired != 0 {
		statement.rowSigner, err = state.checkPairedAdmission(statement, admit, admission)
		return err
	}
	memberDevice := !admission.tagged && !admission.ephemeral
	switch {
	case admit.GetCapabilities()&configCapabilityPersistentDisk != 0:
		return fmt.Errorf("%w: bit 4 on an admission that is neither bit 3's nor under tag:enclave-<id>", ErrConfigRule)
	case memberDevice && admit.GetNotAfter() != 0:
		return fmt.Errorf("%w: a member device's admission carrying not_after", ErrConfigRule)
	case !memberDevice && admit.GetNotAfter() <= statement.timeMs:
		return fmt.Errorf("%w: a tagged or ephemeral admission needs a not_after to come", ErrConfigRule)
	case admit.GetCapabilities()&^configKnownCapabilities != 0:
		return fmt.Errorf("%w: unknown capability bits %#x", ErrConfigRule, admit.GetCapabilities()&^configKnownCapabilities)
	case !memberDevice && admit.GetCapabilities()&configCapabilityBrowser != 0:
		return fmt.Errorf("%w: bit 6 on an admission that is no member device's", ErrConfigRule)
	}
	if configSignedByDelegation(statement.signers) {
		if err := state.checkDelegationAdmission(statement, admit, admission); err != nil {
			return err
		}
		statement.rowSigner = statement.signers[0]
		return nil
	}
	if slices.ContainsFunc(statement.signers, func(signer ConfigSigner) bool { return signer.Kind == ConfigSignerRecovery }) {
		statement.rowSigner, err = state.checkRecoveryAdmission(statement, admission)
		return err
	}
	statement.rowSigner, err = state.admitSigners(statement.signers, admission, statement.timeMs)
	if err != nil && admission.tagged && errors.Is(err, ErrConfigAuthority) {
		if signer, ok := state.implicitTagAdmitSigner(statement, admission); ok {
			statement.rowSigner = signer
			return nil
		}
	}
	return err
}

// QD-1754's direct admission (QD-1587, QD-1801): under implicit_tag_owners, on at a base before the statement, and with
// no document, a tagged SidecarAdmit each of whose tags the rows list in implicit_admission_tag_ids, signed by exactly
// one signer, a standing, unsuspended config_signer device of a member whose role at this position is Owner or Admin,
// never the device itself. The signer the row keeps, and whether this path admits. Only this check reads the list:
// AdmissionConfirm, every revocation, CanApplyTag and every Delegation path never do, so an implicit owner confirms,
// revokes and delegates nothing as one, and an IT admin, two signers, a Delegation's key or a recovery key admit
// nothing by it.
func (self *ConfigState) implicitTagAdmitSigner(statement *configStatement, admission *configAdmission) (ConfigSigner, bool) {
	if self.RequireAuthFeature(AuthFeatureImplicitTagOwners, statement.n) != nil {
		return ConfigSigner{}, false
	}
	rows := self.policyRows()
	if rows == nil || rows.GetHasDocument() || !admission.tagged || len(admission.tagIds) == 0 ||
		len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar {
		return ConfigSigner{}, false
	}
	listed, ok := configImplicitAdmissionTagIds(rows)
	if !ok {
		return ConfigSigner{}, false
	}
	for _, tagId := range admission.tagIds {
		if _, found := slices.BinarySearchFunc(listed, tagId, Id.Cmp); !found {
			return ConfigSigner{}, false
		}
	}
	acl, err := self.aclOf(statement.signers)
	if err != nil {
		return ConfigSigner{}, false
	}
	return self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return signerId != admission.sidecarId && !acl.suspendNames(signerId) &&
			(role == bridge.MemberRole_MEMBER_ROLE_OWNER || role == bridge.MemberRole_MEMBER_ROLE_ADMIN)
	})
}

// The rows' direct-admission list as ids: each 16 bytes, in strictly ascending byte order, as the compile projects it.
// False for a list that is not, which admits nothing.
func configImplicitAdmissionTagIds(rows *protocol.AclRows) ([]Id, bool) {
	listed := make([]Id, 0, len(rows.GetImplicitAdmissionTagIds()))
	for _, raw := range rows.GetImplicitAdmissionTagIds() {
		tagId, err := IdFromBytes(raw)
		if err != nil || (0 < len(listed) && tagId.Cmp(listed[len(listed)-1]) <= 0) {
			return nil, false
		}
		listed = append(listed, tagId)
	}
	return listed, true
}

// A SidecarAdmit carrying bit 5 (§7.9's pair row; D-TEAM-41, D-TEAM-42): an untagged, non-ephemeral device of a member
// of this state, with no not_after and bit 5 alone, signed by one standing config_signer device of an Owner, k = 1, on
// the person's comparison of the pairing number and no server's word, never by a Delegation or a recovery key, that
// device one its Owner agreed to where the team_roles feature is on (config_owner.go); refused
// while a store indexer's designation stands, since no device pairs while its network has a network store (retire).
// Readers know no tier: a Pro or Team network has no island, and its log takes the admission by the same rule, which
// grants nothing there but reach.
func (self *ConfigState) checkPairedAdmission(statement *configStatement, admit *protocol.SidecarAdmit, admission *configAdmission) (ConfigSigner, error) {
	switch {
	case admission.tagged || admission.ephemeral:
		return ConfigSigner{}, fmt.Errorf("%w: bit 5 admits an untagged member device alone", ErrConfigRule)
	case admit.GetCapabilities() != configCapabilityPaired:
		return ConfigSigner{}, fmt.Errorf("%w: bit 5 is carried alone", ErrConfigRule)
	case admit.GetNotAfter() != 0:
		return ConfigSigner{}, fmt.Errorf("%w: a member device's admission carrying not_after", ErrConfigRule)
	case self.members[admission.memberId] == nil:
		return ConfigSigner{}, fmt.Errorf("%w: an admission naming one who is no member", ErrConfigRule)
	case len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar:
		return ConfigSigner{}, fmt.Errorf("%w: a paired admission takes one device's signature", ErrConfigSigner)
	}
	if _, standing := self.StoreIndexer(); standing {
		return ConfigSigner{}, fmt.Errorf("%w: no device pairs while a store indexer's designation stands", ErrConfigRule)
	}
	signer, ok := self.anyMemberDevice(statement.signers, statement.timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		return signerId != admission.sidecarId && role == bridge.MemberRole_MEMBER_ROLE_OWNER
	})
	if !ok {
		return ConfigSigner{}, fmt.Errorf("%w: a paired admission is an Owner's device's own", ErrConfigAuthority)
	}
	return signer, configCheckOwnerSigned(self, statement)
}

// Whether a Delegation's key signed among signers.
func configSignedByDelegation(signers []ConfigSigner) bool {
	return slices.ContainsFunc(signers, func(signer ConfigSigner) bool {
		return signer.Kind == ConfigSignerDelegation
	})
}

// A SidecarAdmit's effect: the device's row, admitted here, its signers kept for the cascade, a tagged one's
// admitting member its sponsor, and a member device live from here (§7.9's leaves row). A Delegation's admission
// counts against its max_admits for its life, names it, and takes as sponsor the member whose device signed it.
//
// The row's admission position and time are the entry's the admission takes effect at, statement.n and
// statement.timeMs: its SidecarAdmit's own, or for a proposal the completing cosign's or the activating tick's, which
// the proposed statement carries (QD-646). Both come from the entry, never a reader's clock, so every reader writes
// the same row, a rows-only gate and a base's re-application included.
func configApplySidecarAdmit(next *configStateBuilder, statement *configStatement) error {
	admit := statement.body.(*protocol.SidecarAdmit)
	admission, err := configSidecarAdmission(admit)
	if err != nil {
		return err
	}
	prior := next.sidecar(admission.sidecarId)
	if prior != nil && !next.snapshot().canAdmitSidecar(admit, admission) {
		return fmt.Errorf("%w: a sidecar_id admitted before", ErrConfigRule)
	}
	row := &bridge.SidecarRow{
		SidecarId:         admission.sidecarId.Bytes(),
		AdmissionSha256:   bytes.Clone(statement.id[:]),
		AdmittedAt:        statement.n,
		AdmittedTimeMs:    statement.timeMs,
		Capabilities:      admit.GetCapabilities(),
		NotAfter:          admit.GetNotAfter(),
		IdentityKeySha256: next.state.keepSigningKey(admit.GetIdentityPublicKey()),
		IdentityAlg:       admit.GetIdentityAlg(),
		Ephemeral:         admission.ephemeral,
	}
	if prior != nil {
		// Confirmations and cascades belong to the identity's history, even as the admission changes.
		row.Confirmations = slices.Clone(prior.GetConfirmations())
		row.ConfirmSigner, row.ConfirmedAt = bytes.Clone(prior.GetConfirmSigner()), prior.GetConfirmedAt()
		row.OwnerConfirmSigner, row.OwnerConfirmedAt = bytes.Clone(prior.GetOwnerConfirmSigner()), prior.GetOwnerConfirmedAt()
		row.Cascades = slices.Clone(prior.GetCascades())
		if configLeftMemberDevice(prior) || configFormerMemberDevice(prior) {
			// what the device signed while it was this log's member device still stands, so its row keeps where and by
			// whom it was admitted then; LiveSince is where the present admission begins
			row.AdmittedAt, row.AdmittedTimeMs = prior.GetAdmittedAt(), prior.GetAdmittedTimeMs()
			row.Capabilities |= prior.GetCapabilities() & configCapabilityFormer
			for _, signer := range prior.GetAdmissionSigners() {
				row.AdmissionSigners = append(row.AdmissionSigners, bytes.Clone(signer))
			}
			configRecordReadmission(row, prior, statement.n, statement.signers)
		}
	}
	for _, signer := range statement.signers {
		rowsSigner := signer.RowsSigner()
		if !slices.ContainsFunc(row.AdmissionSigners, func(other []byte) bool { return bytes.Equal(other, rowsSigner) }) {
			row.AdmissionSigners = append(row.AdmissionSigners, rowsSigner)
		}
	}
	if admission.tagged {
		for _, tagId := range admission.tagIds {
			row.TagIds = append(row.TagIds, tagId.Bytes())
		}
		if statement.rowSigner.Kind == ConfigSignerSidecar {
			if memberId, untagged := configRowMember(next.sidecar(statement.rowSigner.SidecarId)); untagged {
				row.Sponsor = memberId.Bytes()
			}
		}
		for _, signer := range statement.signers {
			if signer.Kind != ConfigSignerDelegation {
				continue
			}
			delegation := next.delegationForWrite(signer.DelegationId)
			if delegation == nil {
				return fmt.Errorf("%w: no such Delegation", ErrConfigRule)
			}
			delegation.Admissions += 1
			row.DelegationId = bytes.Clone(signer.DelegationId)
			if len(delegation.GetSigner()) == len(Id{}) {
				if memberId, untagged := configRowMember(next.sidecar(Id(delegation.GetSigner()))); untagged {
					row.Sponsor = memberId.Bytes()
				}
			}
			break
		}
		// an enclave's admission: its sponsor beside its tags, and its tag's claim (config_enclave.go)
		if err := configApplyEnclaveAdmission(next, statement, admission, row); err != nil {
			return err
		}
	} else {
		row.MemberId = admission.memberId.Bytes()
		if !admission.ephemeral {
			row.LiveSince = statement.n
		}
	}
	next.putSidecar(admission.sidecarId, row)
	if next.state.ownerRecovered(row) {
		configVoidOwnerRecoveries(next, admission.memberId, statement.n)
	}
	return nil
}

// A SidecarRevoke's device and its member.
func configSidecarRevokeTargets(state *ConfigState, statement *configStatement) ConfigTargets {
	sidecarId, err := IdFromBytes(statement.body.(*bridge.SidecarRevoke).GetSidecarId())
	if err != nil {
		return ConfigTargets{}
	}
	row := state.sidecars[sidecarId]
	if row == nil {
		return ConfigTargets{SidecarId: sidecarId, HasSidecar: true}
	}
	return configRowAdmission(sidecarId, row).targets()
}

// A SidecarRevoke: a device this state admitted, for lost, removed or reaped (reaped only for an ephemeral one) with
// no since_n, by the device itself or by whoever may admit it, the member's consented device included whatever
// self_admit says (§7.10); for compromise, config_cascade.go's cascade. A device revoked already takes it again as
// nothing (§7.9's replay row: revocations are idempotent), and a compromise revocation of one parks its cascade. The
// device an Owner's recovery let in takes an Owner's signature beside the k (config_recovery_owner.go).
func configCheckSidecarRevoke(state *ConfigState, statement *configStatement) error {
	revoke := statement.body.(*bridge.SidecarRevoke)
	sidecarId, err := IdFromBytes(revoke.GetSidecarId())
	if err != nil {
		return fmt.Errorf("%w: a sidecar_id of %d bytes", ErrConfigRule, len(revoke.GetSidecarId()))
	}
	row := state.sidecars[sidecarId]
	if row == nil {
		return fmt.Errorf("%w: no such sidecar", ErrConfigRule)
	}
	if err := configCheckOwnerSigned(state, statement); err != nil {
		return err
	}
	switch revoke.GetReason() {
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED:
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED:
		// §7.9's unpair row, read as removed: a bit-5 admission's, which rotates nothing, the device having held no key
		// (config_leaves.go's MayCommit, gkm_holders.go); or a member device's, which the store indexer leaves on an
		// island of its own as it takes the store into one, and whose keys rotate as any removed device's do
		if !(configRowPaired(row) || state.configStoreLeavesDevice(statement.signers, row)) ||
			revoke.GetHeader().GetAt().GetVersion() < configAdmissionSince(row) {
			return fmt.Errorf("%w: unpaired names no paired admission, nor a device its store indexer leaves", ErrConfigRule)
		}
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED:
		if !row.GetEphemeral() {
			return fmt.Errorf("%w: reaped names no ephemeral admission", ErrConfigRule)
		}
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE:
		return configCheckCompromise(state, statement, sidecarId, row)
	default:
		return fmt.Errorf("%w: reason %d", ErrConfigRule, revoke.GetReason())
	}
	if revoke.GetSinceN() != 0 {
		return fmt.Errorf("%w: since_n outside a compromise revocation", ErrConfigRule)
	}
	if len(statement.signers) == 1 && statement.signers[0].Kind == ConfigSignerSidecar && statement.signers[0].SidecarId == sidecarId {
		return nil
	}
	// a bit-3 incarnation lost without its own revocation: its sponsor's config_signer device (DESIGN-COMPUTE §11.4)
	if state.configEnclaveSponsorRevokes(statement.signers, row, statement.timeMs) {
		return nil
	}
	return state.revokeSigners(statement.signers, configRowAdmission(sidecarId, row), statement.timeMs)
}

// Whether signers may revoke the device admission names: authority for an AdminSet member's device; else an admin's
// device, the member's consented device whatever self_admit says, or for a tagged one a device of an owner of each
// of its tags.
func (self *ConfigState) revokeSigners(signers []ConfigSigner, admission *configAdmission, timeMs int64) error {
	member := self.members[admission.memberId]
	if !admission.tagged && self.memberManages(admission.memberId) {
		if !self.authorityAt(signers, admission.targets(), timeMs) {
			return fmt.Errorf("%w: revoking the device of an AdminSet member, or of one who holds rights, without authority", ErrConfigAuthority)
		}
		return nil
	}
	notTarget := func(signerId Id) bool {
		return signerId != admission.sidecarId
	}
	if _, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, memberId Id, _ bridge.MemberRole) bool {
		return notTarget(signerId) && self.Rights(memberId).Has(MemberRightDevices)
	}); ok {
		return nil
	}
	acl, err := self.aclOf(signers)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if _, ok := self.anyMemberDevice(signers, timeMs, func(signerId Id, memberId Id, role bridge.MemberRole) bool {
		if !notTarget(signerId) {
			return false
		}
		if admission.tagged {
			for _, tagId := range admission.tagIds {
				if !self.canApplyTag(acl, signerId, tagId) {
					return false
				}
			}
			return 0 < len(admission.tagIds)
		}
		return member != nil && memberId == admission.memberId && acl.ConsentedFor(signerId, memberId)
	}); ok {
		return nil
	}
	return fmt.Errorf("%w: no signer may revoke this device", ErrConfigAuthority)
}

// Orders a sidecar revocation's reasons, so a repeated revocation lands only
// when its reason is stronger: compromise 4, lost and removed 3, unpaired 2,
// reaped 1, any other 0.
func ConfigRevokeReasonStrength(reason bridge.SidecarRevokeReason) int {
	switch reason {
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE:
		return 4
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED:
		return 3
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED:
		return 2
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED:
		return 1
	default:
		return 0
	}
}

// Keep the first revocation position and the strongest reason. An older tombstone without a known
// reason never becomes liftable through a later unpairing.
func configRevokeRow(row *bridge.SidecarRow, n uint64, reason bridge.SidecarRevokeReason) {
	if row.GetRevokedAt() == 0 {
		row.RevokedAt = n
		row.RevokeReason = reason
		return
	}
	prior := ConfigRevokeReasonStrength(row.GetRevokeReason())
	if prior == 0 && reason == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED {
		return
	}
	if prior < ConfigRevokeReasonStrength(reason) {
		row.RevokeReason = reason
	}
}

// A SidecarRevoke's effect: the device revoked here unless it was already, its forwarding Delegations ending with it
// whatever the reason (D-TEAM-33); and for lost or removed, a Delegation that admitted it drops its key here, the
// Delegation admitting on (§10.5, D-TEAM-30).
func configApplySidecarRevoke(next *configStateBuilder, statement *configStatement) error {
	revoke := statement.body.(*bridge.SidecarRevoke)
	sidecarId, err := IdFromBytes(revoke.GetSidecarId())
	if err != nil {
		return err
	}
	row := next.sidecar(sidecarId)
	if row == nil {
		return fmt.Errorf("%w: no such sidecar", ErrConfigRule)
	}
	if revoke.GetReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED &&
		(!(configRowPaired(row) || next.snapshot().configStoreLeavesDevice(statement.signers, row)) ||
			revoke.GetHeader().GetAt().GetVersion() < configAdmissionSince(row)) {
		return fmt.Errorf("%w: unpaired no longer names this pairing", ErrConfigRule)
	}
	if revoke.GetReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE {
		return configApplyCompromise(next, statement, sidecarId)
	}
	configRevokeRow(next.sidecarForWrite(sidecarId), statement.n, revoke.GetReason())
	configEndForwarding(next, sidecarId, statement.n)
	switch revoke.GetReason() {
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED:
		if delegationId := row.GetDelegationId(); len(delegationId) != 0 {
			if delegation := next.delegationForWrite(delegationId); delegation != nil && delegation.GetKeyDroppedAt() == 0 {
				delegation.KeyDroppedAt = statement.n
			}
		}
	}
	return nil
}

// An AdmissionConfirm's device and its member.
func configAdmissionConfirmTargets(state *ConfigState, statement *configStatement) ConfigTargets {
	sidecarId, err := IdFromBytes(statement.body.(*protocol.AdmissionConfirm).GetSidecarId())
	if err != nil {
		return ConfigTargets{}
	}
	row := state.sidecars[sidecarId]
	if row == nil {
		return ConfigTargets{SidecarId: sidecarId, HasSidecar: true}
	}
	return configRowAdmission(sidecarId, row).targets()
}

// An AdmissionConfirm: a device this state admitted and has not revoked, by any signer allowed to admit it, never the
// device itself; by a Delegation's key, of an agent it admitted while it still signs.
func configCheckAdmissionConfirm(state *ConfigState, statement *configStatement) error {
	confirm := statement.body.(*protocol.AdmissionConfirm)
	sidecarId, err := IdFromBytes(confirm.GetSidecarId())
	if err != nil {
		return fmt.Errorf("%w: a sidecar_id of %d bytes", ErrConfigRule, len(confirm.GetSidecarId()))
	}
	row := state.sidecars[sidecarId]
	if row == nil || row.GetRevokedAt() != 0 {
		return fmt.Errorf("%w: no admitted sidecar to confirm", ErrConfigRule)
	}
	if configSignedByDelegation(statement.signers) {
		if err := state.checkDelegationConfirm(statement, row); err != nil {
			return err
		}
		statement.rowSigner = statement.signers[0]
		return nil
	}
	statement.rowSigner, err = state.admitSigners(statement.signers, configRowAdmission(sidecarId, row), statement.timeMs)
	return err
}

// An AdmissionConfirm's effect: its signer and position, the newest AdmissionConfirm the row keeps and one more in its
// history, and the lift of a park (config_cascade.go), since a signer that may sign stands outside every P.
func configApplyAdmissionConfirm(next *configStateBuilder, statement *configStatement) error {
	sidecarId, err := IdFromBytes(statement.body.(*protocol.AdmissionConfirm).GetSidecarId())
	if err != nil {
		return err
	}
	if next.sidecar(sidecarId) == nil {
		return fmt.Errorf("%w: no such sidecar", ErrConfigRule)
	}
	signer := statement.rowSigner
	if signer.Kind == 0 && 0 < len(statement.signers) {
		signer = statement.signers[0]
	}
	configConfirmSidecar(next, statement.n, configConfirmAdmission, signer.RowsSigner(), sidecarId)
	return nil
}
