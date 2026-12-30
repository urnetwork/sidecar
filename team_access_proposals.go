//go:build !ios_extension && !sidecar_http

// Every statement waiting for more signatures, as an app shows it (DESIGN-UI TM7; DESIGN §7.9's several row, Recovery and
// DESIGN-COMPUTE §11.4): what it would change against this state, whom it is about, who signed, and whether this
// device's signature would count, by the log's own cosign rule.
//
// Shown is whether the core can say what the statement does. One it cannot is listed with its type alone and an app
// offers no signature on it, since nobody signs what they could not read. An AdminSet states the whole set, so its
// changes are the difference to this state's: two that wait can undo each other, and the difference has to be read again
// when one is signed.

package sidecar

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How a waiting statement completes.
const (
	// k of the Owners and Admins (§7.9)
	TeamAccessProposalAuthority = "authority"
	// one admission signer's, for a device a recovery key admits
	TeamAccessProposalRecovery = "recovery"
	// one admission signer's, for an agents' enclave
	TeamAccessProposalEnclave = "enclave"
)

// What a waiting statement does, for each kind the core can say it of.
const (
	TeamAccessChangeRoles        = "roles"
	TeamAccessChangeMemberAdmit  = "member_admit"
	TeamAccessChangeMemberRemove = "member_remove"
	TeamAccessChangeDeviceAdmit  = "device_admit"
	// an agents' enclave, which becomes one of its sponsor's devices (enclave_admit_cosign.go)
	TeamAccessChangeEnclaveAdmit = "enclave_admit"
	TeamAccessChangeDeviceRevoke = "device_revoke"
	TeamAccessChangeSuspend      = "suspend"
	TeamAccessChangeUnsuspend    = "unsuspend"
	// the rights of one of the network's own roles, and who holds them
	TeamAccessChangeRoleRights = "role_rights"
	// that a role follows a group at the company's sign-in provider, or no longer does (config_role_follow.go)
	TeamAccessChangeRoleFollow = "role_follow"
	// a person's recovery code, which the first one or another in its place opens their account with
	TeamAccessChangeRecoveryCode = "recovery_code"
	// every other type, which Shown is false for
	TeamAccessChangeOther = "other"
)

// One waiting statement.
type TeamAccessProposal struct {
	// SHA-256 of the signed proposal, in hex.
	ProposalId string `json:"proposal_id"`
	Kind       string `json:"kind"`
	Change     string `json:"change"`
	Shown      bool   `json:"shown"`
	// The entry that proposed it, and when it lapses, ms since the epoch.
	ProposedAt uint64 `json:"proposed_at"`
	NotAfterMs int64  `json:"not_after_ms"`
	// Whether a recovery key signed it, so §7.9's window holds it however many sign.
	Window bool `json:"window,omitempty"`
	// With Window: who may stop it, SidecarStopByOwner or SidecarStopByAdmin, and whether nobody else has to sign it, as an
	// Owner's own recovery (config_recovery_owner.go).
	StopBy  string              `json:"stop_by,omitempty"`
	Alone   bool                `json:"alone,omitempty"`
	Signers []*TeamAccessSigner `json:"signers"`
	// How many signatures count now, and how many it takes.
	Counted int `json:"counted"`
	Needed  int `json:"needed"`
	// One of them has to be an Owner's (config_owner.go), and is none yet, this device's counted in: Completes is false
	// then, however many signed.
	NeedsOwner bool `json:"needs_owner,omitempty"`
	// Whether this device signed it; whether it may, its signature counting and the statement Shown; and whether that
	// would put it into effect.
	Signed    bool `json:"signed,omitempty"`
	MaySign   bool `json:"may_sign,omitempty"`
	Completes bool `json:"completes,omitempty"`
	// Whom or what it is about, and the role a member would hold.
	MemberId  *Id    `json:"member_id,omitempty"`
	SidecarId *Id    `json:"sidecar_id,omitempty"`
	Role      string `json:"role,omitempty"`
	// The role they hold now, empty for one who is no member yet.
	RoleBefore string `json:"role_before,omitempty"`
	// The keys of the tags a device would carry.
	Tags []string `json:"tags,omitempty"`
	// An agents' enclave's, whose sponsor is MemberId and whose machine is SidecarId.
	Enclave *TeamAccessEnclave `json:"enclave,omitempty"`
	// A device's revocation as compromised, which also parks what it signed; or a recovery code in the place of one that
	// somebody else may have.
	Compromised bool `json:"compromised,omitempty"`
	// A recovery code's: another code of theirs counts now, and no more once this one does.
	Replaces bool `json:"replaces,omitempty"`
	// An AdminSet's differences to this state, and the threshold it sets where that differs.
	Roles        []*TeamAccessRoleChange `json:"roles,omitempty"`
	NeededBefore int                     `json:"needed_before,omitempty"`
	NeededAfter  int                     `json:"needed_after,omitempty"`
	// A later set of roles waits, so this one is not to be signed (identity_admin_set_sign.go).
	Superseded bool `json:"superseded,omitempty"`
	// Every Owner and Admin would have to sign from then on, so none could be removed against their will: not to be
	// signed either.
	Locking bool `json:"locking,omitempty"`
	// Somebody it makes an Owner, or gives a right, has no device of their own yet, so the log would refuse it: not to be
	// signed.
	NoDevice bool `json:"no_device,omitempty"`
	// This device's signature would put it into effect without the Owner's it lacks, in a network without the feature
	// that waits for one: an Owner signs first.
	OwnerFirst bool `json:"owner_first,omitempty"`
	// A RoleRights' role, its rights before and after, and everybody whose rights in it change.
	RoleId *Id `json:"role_id,omitempty"`
	// A RoleFollow's: the role, by RoleId or as Role, the group it follows by the policy, and whether it does from then on.
	FollowGroup  string                    `json:"follow_group,omitempty"`
	Follows      bool                      `json:"follows,omitempty"`
	RightsBefore []string                  `json:"rights_before,omitempty"`
	RightsAfter  []string                  `json:"rights_after,omitempty"`
	People       []*TeamAccessRightsChange `json:"people,omitempty"`
	// Those whom the change gives more, a new member among them: a signature carries the address that was shown for each
	// (identity_team_address.go).
	Gaining []Id `json:"gaining,omitempty"`
	// The shared inboxes and the Team's record that may lose their keys once a removal or a role change lands, and the
	// repos that may lose what was moved into them, as this device sees them: ReadTeamAccess' alone. Shown and never held,
	// since whoever proposed it was asked. No part of Digest, as in SidecarRolePlan.
	Inboxes []*InboxKeysAnswer `json:"inboxes,omitempty"`
	// What refuses a change that takes a paid seat where the Team has none free, ReadTeamAccess' alone and no part of
	// Digest: nobody signs it until a seat is bought.
	Seats *TeamSeatsAnswer `json:"seats,omitempty"`
	// SHA-256 of what this says the statement does and whether this device's signature puts it into effect, in hex:
	// what a signature names, so nobody signs another change than the one they read.
	Digest string `json:"digest"`
}

// The agents' enclave that a waiting admission lets in: it reads and writes what its sponsor's devices reach and holds
// none of their authority.
type TeamAccessEnclave struct {
	// The enclave's own tag, which every grant to it names.
	TagId Id `json:"tag_id"`
	// Until when it is let in, ms since the epoch.
	NotAfterMs int64 `json:"not_after_ms"`
	// SHA-256 of the machine's identity key, in hex.
	IdentityKeySha256 string `json:"identity_key_sha256"`
}

// One signature on a waiting statement.
type TeamAccessSigner struct {
	MemberId  *Id `json:"member_id,omitempty"`
	SidecarId *Id `json:"sidecar_id,omitempty"`
	// A recovery key's, which has no device.
	Recovery bool `json:"recovery,omitempty"`
}

// One member's role before and after an AdminSet.
type TeamAccessRoleChange struct {
	MemberId Id     `json:"member_id"`
	Before   string `json:"before"`
	After    string `json:"after"`
}

// What one person gains or loses in one own role's row (config_rights.go): they may have the same right by another role.
type TeamAccessRightsChange struct {
	MemberId Id       `json:"member_id"`
	Gains    []string `json:"gains,omitempty"`
	Loses    []string `json:"loses,omitempty"`
	// A plan's alone: the address that was shown for one who gains, and NoAddress where they have none.
	Address   string `json:"address,omitempty"`
	NoAddress bool   `json:"no_address,omitempty"`
}

// What body changes in its role's row at state, by person.
func teamAccessRightsChanges(state *ConfigState, body *bridge.RoleRights) []*TeamAccessRightsChange {
	memberIds, _, err := configRoleRightsChange(state, body)
	if err != nil {
		return nil
	}
	row := state.roleRights[configIdOrZero(body.GetRoleId())]
	next := &bridge.RoleRightsRow{MemberIds: body.GetMemberIds()}
	changes := []*TeamAccessRightsChange{}
	for _, memberId := range memberIds {
		before, after := MemberRights(0), MemberRights(0)
		if row.Holds(memberId[:]) {
			before = MemberRights(row.GetRights())
		}
		if next.Holds(memberId[:]) {
			after = MemberRights(body.GetRights())
		}
		changes = append(changes, &TeamAccessRightsChange{MemberId: memberId, Gains: (after &^ before).Names(), Loses: (before &^ after).Names()})
	}
	return changes
}

// Those whom the change gives more, who need the address that was shown for them (identity_team_address.go).
func (self *TeamAccessProposal) gaining() []Id {
	memberIds := []Id{}
	for _, change := range self.Roles {
		if configRoleGivesMore(TeamAccessRoleOf(change.Before), TeamAccessRoleOf(change.After)) {
			memberIds = append(memberIds, change.MemberId)
		}
	}
	for _, change := range self.People {
		if len(change.Gains) != 0 {
			memberIds = append(memberIds, change.MemberId)
		}
	}
	if self.Change == TeamAccessChangeEnclaveAdmit && self.MemberId != nil {
		// the sponsor, whom the new device acts for
		memberIds = append(memberIds, *self.MemberId)
	}
	if self.Change == TeamAccessChangeMemberAdmit && self.MemberId != nil &&
		(self.RoleBefore == "" || configRoleGivesMore(TeamAccessRoleOf(self.RoleBefore), TeamAccessRoleOf(self.Role))) {
		memberIds = append(memberIds, *self.MemberId)
	}
	return memberIds
}

// Whether the change may take keys along: whoever is removed or gets another role may be the last who holds them.
func (self *TeamAccessProposal) takesKeys() bool {
	return self.Change == TeamAccessChangeRoles || self.Change == TeamAccessChangeMemberRemove || self.Change == TeamAccessChangeMemberAdmit && self.RoleBefore != ""
}

// Whether the change may take a paid seat: whoever is let in or gets another role may take one.
func (self *TeamAccessProposal) takesSeat() bool {
	return self.Change == TeamAccessChangeRoles || self.Change == TeamAccessChangeMemberAdmit
}

// The statements waiting at this state that have not lapsed by now, the first to lapse first.
func (self *TeamAccessView) proposals() []*TeamAccessProposal {
	proposals := []*TeamAccessProposal{}
	for _, proposal := range self.source.State.proposals {
		if proposal.open(max(self.source.State.TimeMs(), self.nowMs)) {
			proposals = append(proposals, self.proposal(proposal))
		}
	}
	slices.SortFunc(proposals, func(a *TeamAccessProposal, b *TeamAccessProposal) int {
		return cmp.Or(cmp.Compare(a.NotAfterMs, b.NotAfterMs), cmp.Compare(a.ProposalId, b.ProposalId))
	})
	return proposals
}

// A held proposal as the Team access view shows it, with how many signers it needs and has.
func (self *TeamAccessView) proposal(held *configProposal) *TeamAccessProposal {
	state := self.source.State
	proposal := &TeamAccessProposal{
		ProposalId: hex.EncodeToString(held.id[:]), ProposedAt: held.row.GetProposedAt(), NotAfterMs: held.row.GetNotAfterMs(),
		Window: held.windowed(),
	}
	targets, _ := configStatementTargets(state, held.statement)
	switch bridge.ProposalKind(held.row.GetKind()) {
	case bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED:
		proposal.Kind, proposal.Needed = TeamAccessProposalRecovery, 1
	case bridge.ProposalKind_PROPOSAL_KIND_ENCLAVE:
		proposal.Kind, proposal.Needed = TeamAccessProposalEnclave, 1
	default:
		proposal.Kind = TeamAccessProposalAuthority
		proposal.Needed, _ = state.Threshold()
		proposal.Counted = len(state.countedAt(held.statement.signers, targets, self.nowMs))
		if held.windowed() {
			rule := state.recoveryRule(held)
			proposal.StopBy, proposal.Alone, proposal.Needed = rule.StopBy, rule.Alone, state.recoveryNeeds(held)
		}
	}
	for _, signer := range held.statement.signers {
		proposal.Signers = append(proposal.Signers, self.signer(signer))
		proposal.Signed = proposal.Signed || signer.Kind == ConfigSignerSidecar && signer.SidecarId == self.source.SidecarId
	}
	self.describe(proposal, held.statement)
	proposal.Gaining = proposal.gaining()
	timeMs := max(state.TimeMs(), self.nowMs)
	signed := *held.statement
	signed.timeMs = timeMs
	proposal.NoDevice = len(state.deviceless(held.statement.body, timeMs)) != 0
	proposal.NeedsOwner = state.lacksOwner(&signed)
	if held.statement.signedType == bridge.SignedType_SIGNED_ADMIN_SET {
		proposal.Superseded = configAdminSetSuperseded(state, held, self.nowMs)
		proposal.Locking = configAdminSetLocks(held.statement.body.(*protocol.AdminSet))
	}
	if !proposal.Signed && self.acl.ApprovalCapable(self.source.SidecarId) {
		// a device that its person agreed to, and the log's own rule over the signature that it would add
		cosign := &configStatement{
			signedType: bridge.SignedType_SIGNED_AUTHORITY_COSIGN, purpose: bridge.SignedPurposeAuthority,
			body:    &protocol.AuthorityCosign{ProposalId: held.id[:]},
			signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: self.source.SidecarId}},
			n:       state.Pin().GetVersion() + 1, timeMs: max(state.TimeMs(), self.nowMs),
		}
		if configCheckCosign(state, cosign) == nil {
			with := signed
			with.signers = append(slices.Clone(signed.signers), cosign.signers...)
			proposal.NeedsOwner = state.lacksOwner(&with)
			proposal.OwnerFirst = proposal.NeedsOwner && cosign.completes != nil
			proposal.MaySign = proposal.Shown && !proposal.Alone && !proposal.Superseded && !proposal.Locking && !proposal.NoDevice && !proposal.OwnerFirst
			proposal.Completes = proposal.MaySign && cosign.completes != nil
		}
	}
	if state.lacksOwner(&signed) && proposal.Needed <= proposal.Counted {
		// enough of them, and an Owner's still to come
		proposal.Needed = proposal.Counted + 1
	}
	proposal.Digest = teamAccessProposalDigest(proposal)
	return proposal
}

// See TeamAccessProposal.Digest. Further signatures that leave this device's one short change nothing a person read.
func teamAccessProposalDigest(proposal *TeamAccessProposal) string {
	said := *proposal
	said.Digest, said.Signers, said.Counted, said.Signed, said.MaySign, said.Inboxes, said.Seats = "", nil, 0, false, false, nil, nil
	return teamAccessDigest(&said)
}

// A signer as the view shows it: a device, a recovery, or neither.
func (self *TeamAccessView) signer(signer ConfigSigner) *TeamAccessSigner {
	switch signer.Kind {
	case ConfigSignerSidecar:
		answer := &TeamAccessSigner{SidecarId: &signer.SidecarId}
		if memberId, untagged := configRowMember(self.source.State.sidecars[signer.SidecarId]); untagged {
			answer.MemberId = &memberId
		}
		return answer
	case ConfigSignerRecovery:
		answer := &TeamAccessSigner{Recovery: true}
		if signer.MemberId != (Id{}) {
			answer.MemberId = &signer.MemberId
		}
		return answer
	}
	return &TeamAccessSigner{}
}

// What the statement changes against this state.
func (self *TeamAccessView) describe(proposal *TeamAccessProposal, statement *configStatement) {
	state := self.source.State
	proposal.Change = TeamAccessChangeOther
	shown := func(change string, field **Id, idBytes []byte) {
		if id, err := IdFromBytes(idBytes); err == nil {
			proposal.Change, proposal.Shown, *field = change, true, &id
		}
	}
	switch body := statement.body.(type) {
	case *protocol.AdminSet:
		roles, err := configAdminSetRoles(body)
		if err != nil {
			return
		}
		proposal.Change, proposal.Shown = TeamAccessChangeRoles, true
		for _, memberId := range configAdminSetTargets(state, statement).MemberIds {
			after, listed := roles[memberId]
			if !listed {
				after = bridge.MemberRole_MEMBER_ROLE_MEMBER
			}
			before := state.Member(memberId)
			if before == nil {
				// one who is no member any more, so the log refuses the set
				proposal.Shown = false
			}
			proposal.Roles = append(proposal.Roles, &TeamAccessRoleChange{MemberId: memberId, Before: teamAccessRoleName(before.GetRole()),
				After: teamAccessRoleName(after)})
		}
		before, _ := state.Threshold()
		if after := configAdminSetThreshold(configAdminCount(roles), body.GetThreshold()); before != after {
			proposal.NeededBefore, proposal.NeededAfter = before, after
		}
	case *protocol.MemberAdmit:
		shown(TeamAccessChangeMemberAdmit, &proposal.MemberId, body.GetMemberId())
		proposal.Role = teamAccessRoleName(body.GetRole())
		if proposal.MemberId != nil {
			proposal.RoleBefore = teamAccessRoleName(state.Member(*proposal.MemberId).GetRole())
		}
	case *bridge.MemberRevoke:
		shown(TeamAccessChangeMemberRemove, &proposal.MemberId, body.GetMemberId())
	case *bridge.RoleRights:
		if _, _, err := state.checkRoleRightsBody(body, state.Pin().GetVersion()+1); err != nil {
			// one the log refuses by now, as after another change of the role
			shown(TeamAccessChangeRoleRights, &proposal.RoleId, body.GetRoleId())
			proposal.Shown = false
			return
		}
		shown(TeamAccessChangeRoleRights, &proposal.RoleId, body.GetRoleId())
		proposal.RightsBefore = MemberRights(state.roleRights[configIdOrZero(body.GetRoleId())].GetRights()).Names()
		proposal.RightsAfter = MemberRights(body.GetRights()).Names()
		proposal.People = teamAccessRightsChanges(state, body)
	case *bridge.RoleFollow:
		role, err := state.checkRoleFollowBody(body, state.Pin().GetVersion()+1)
		if err != nil {
			// one the log refuses by now
			proposal.Change = TeamAccessChangeRoleFollow
			return
		}
		proposal.Change, proposal.Shown, proposal.Follows = TeamAccessChangeRoleFollow, true, len(body.GetGroupSha256()) != 0
		if role.BuiltIn != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
			proposal.Role = teamAccessRoleName(role.BuiltIn)
		} else {
			proposal.RoleId = &role.RoleId
		}
		if proposal.FollowGroup = self.followedGroup(role); proposal.Follows && !bytes.Equal(body.GetGroupSha256(), ConfigFollowGroupSha256(proposal.FollowGroup)) {
			// the policy names another group for it, or none, so nobody can say what it would follow
			proposal.FollowGroup, proposal.Shown = "", false
		}
	case *protocol.SidecarAdmit:
		if configAdmitEnclave(body) {
			self.describeEnclave(proposal, body)
			return
		}
		shown(TeamAccessChangeDeviceAdmit, &proposal.SidecarId, body.GetSidecarId())
		if memberId, err := IdFromBytes(body.GetMemberId()); err == nil {
			proposal.MemberId = &memberId
		}
		for _, tagBytes := range body.GetTagIds() {
			key := self.tagKey(tagBytes)
			if key == "" {
				// a tag the policy does not name, so its reach cannot be said
				proposal.Shown = false
				continue
			}
			proposal.Tags = append(proposal.Tags, key)
		}
	case *bridge.SidecarRevoke:
		shown(TeamAccessChangeDeviceRevoke, &proposal.SidecarId, body.GetSidecarId())
		proposal.Compromised = body.GetReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE
	case *protocol.RecoveryBind, *protocol.RecoveryRebind:
		memberBytes, prevSha256, _, reason, _ := configRecoveryBindingFields(body)
		shown(TeamAccessChangeRecoveryCode, &proposal.MemberId, memberBytes)
		proposal.Replaces, proposal.Compromised = len(prevSha256) != 0, reason == bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE
		if member := state.Member(configIdOrZero(memberBytes)); member == nil || !bytes.Equal(prevSha256, member.GetRecoveryKeySha256()) {
			// one the log refuses by now, as after another code of theirs
			proposal.Shown = false
		}
	case *bridge.Suspend:
		shown(TeamAccessChangeSuspend, &proposal.SidecarId, body.GetSubject())
	case *bridge.Unsuspend:
		shown(TeamAccessChangeUnsuspend, &proposal.SidecarId, body.GetSubject())
	}
}

// An agents' enclave's admission. The log gives its two tags their meaning, so one that the policy doesn't name leaves
// nothing unsaid: no rule is written to it.
func (self *TeamAccessView) describeEnclave(proposal *TeamAccessProposal, admit *protocol.SidecarAdmit) {
	admission, err := configSidecarAdmission(admit)
	if err != nil {
		return
	}
	enclave, ok, err := configEnclaveAdmission(admission, admit.GetCapabilities())
	if err != nil || !ok || !enclave.Agents {
		return
	}
	identityKeySha256 := bridge.SigningKeyHash(admit.GetIdentityPublicKey())
	proposal.Change, proposal.Shown = TeamAccessChangeEnclaveAdmit, true
	proposal.SidecarId, proposal.MemberId = &admission.sidecarId, &enclave.MemberId
	proposal.Enclave = &TeamAccessEnclave{TagId: enclave.EnclaveTagId, NotAfterMs: admit.GetNotAfter(), IdentityKeySha256: hex.EncodeToString(identityKeySha256[:])}
	for _, tagId := range admission.tagIds {
		if key := self.tagKey(tagId.Bytes()); key != "" {
			proposal.Tags = append(proposal.Tags, key)
		}
	}
}
