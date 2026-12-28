// Roles that people lose by themselves (DESIGN §7.5, §7.6): RoleFollow, by which the network's Owners and Admins say
// that a role follows a group at the company's sign-in provider, and RoleLeave, which takes one person out of it as they
// leave that group. Which group it is stands in the policy's roles block, for people and their devices to read; the log
// knows only that the role follows one.
//
//	gain       no statement here gives anybody anything. What a provider says of a group reaches the network through the
//	           server, which could say anything, so a person gets a role by a RoleRights, an AdminSet, a MemberAdmit or the
//	           policy, as ever, each signed by people who saw the name
//	follow     RoleFollow: k of the Owners and Admins, a person's own device each, never a recovery key. Billing admin and
//	           a role with billing take an Owner. Covered by the presence row, as a RoleRights is
//	leave      RoleLeave: one signature, a standing device of an Owner or Admin other than the person, or the sidecar that
//	           ServiceSettings.scim_signer names. It stands on the RoleFollow row whose position it names
//	group      the statement names the group by its hash, so whoever may edit the policy alone can't point the role at
//	           another one, whose people the provider says are gone
//	owner      Owner is no role that a RoleFollow can name, so no RoleLeave takes it from anybody, and a network's last
//	           Owner stays, whatever the provider or the server says
//	threshold  a RoleLeave that would change how many signatures the network asks, or leave fewer Owners and Admins than
//	           that, is refused. Such an Admin goes by an AdminSet, which people sign
//	stale      it moves the role's row on (RoleRightsRow.left_at) and voids what waits and would give the role back
//	compromise a RoleFollow that a parked or revoked device helped sign while it was in the cascade ends. What a RoleLeave
//	           took stays taken: it is given again by people
//
// So a server that lies, or one Owner's or Admin's stolen device, can take these roles from people and no more. All of it
// stands only where the team_roles feature is on, as config_rights.go's.

package sidecar

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The most rows of roles that follow a group, ended ones among them, which every reader refuses past.
const configRoleFollowRowMaxCount = 1024

// A role as RoleFollow names it: an own role's id, or a built-in role.
type ConfigFollowRole struct {
	RoleId  Id
	BuiltIn bridge.MemberRole
}

// Orders roles that follow a group, built-in ones by their number and then by role id.
func (self ConfigFollowRole) compare(other ConfigFollowRole) int {
	return cmp.Or(cmp.Compare(self.BuiltIn, other.BuiltIn), self.RoleId.Cmp(other.RoleId))
}

// The role's id as a statement and a row carry it, empty for a built-in one.
func (self ConfigFollowRole) roleIdBytes() []byte {
	if self.BuiltIn != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return nil
	}
	return self.RoleId.Bytes()
}

// Whether a built-in role can follow a group. Owner never can, and Member is what everybody is.
func ConfigRoleCanFollow(role bridge.MemberRole) bool {
	switch role {
	case bridge.MemberRole_MEMBER_ROLE_ADMIN, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, bridge.MemberRole_MEMBER_ROLE_AUDITOR:
		return true
	}
	return false
}

// The role that a statement's or a row's two fields name: one of the two, and one that can follow a group.
func configFollowRoleOf(roleIdBytes []byte, builtIn bridge.MemberRole) (ConfigFollowRole, error) {
	if builtIn != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		if len(roleIdBytes) != 0 || !ConfigRoleCanFollow(builtIn) {
			return ConfigFollowRole{}, fmt.Errorf("%w: no role that can follow a group", ErrConfigRule)
		}
		return ConfigFollowRole{BuiltIn: builtIn}, nil
	}
	roleId, err := IdFromBytes(roleIdBytes)
	if err != nil || roleId == (Id{}) {
		return ConfigFollowRole{}, fmt.Errorf("%w: a role id of %d bytes", ErrConfigRule, len(roleIdBytes))
	}
	return ConfigFollowRole{RoleId: roleId}, nil
}

// Registers the two statements' rules. A RoleLeave has no targets rule, so that no proposal carries one.
func init() {
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_ROLE_FOLLOW,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckRoleFollow,
		apply:      configApplyRoleFollow,
		targets:    func(state *ConfigState, statement *configStatement) ConfigTargets { return ConfigTargets{} },
	})
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_ROLE_LEAVE,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckRoleLeave,
		apply:      configApplyRoleLeave,
	})
}

// Each role's row, by built-in role and role id, the ended ones too. The caller must not change them.
func (self *ConfigState) RoleFollows() []*bridge.RoleFollowRow {
	roles := make([]ConfigFollowRole, 0, len(self.roleFollows))
	for role := range self.roleFollows {
		roles = append(roles, role)
	}
	slices.SortFunc(roles, ConfigFollowRole.compare)
	rows := make([]*bridge.RoleFollowRow, 0, len(roles))
	for _, role := range roles {
		rows = append(rows, self.roleFollows[role])
	}
	return rows
}

// The hash by which a RoleFollow names a group, "group:<name>@<domain>" as the policy writes it. Empty for none.
func ConfigFollowGroupSha256(group string) []byte {
	if group == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(group))
	return sum[:]
}

// Whether a RoleLeave may take people out of the role as they leave this group.
func (self *ConfigState) RoleFollowsGroup(role ConfigFollowRole, group string) bool {
	return group != "" && bytes.Equal(self.roleFollows[role].GetGroupSha256(), ConfigFollowGroupSha256(group))
}

// Whether the member has the role: by their own built-in one, or by an own role's row.
func (self *ConfigState) followRoleHeld(role ConfigFollowRole, memberId Id) bool {
	member := self.members[memberId]
	if member == nil {
		return false
	}
	if role.BuiltIn != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return member.GetRole() == role.BuiltIn
	}
	return self.roleRights[role.RoleId].Holds(memberId[:])
}

// The position that a RoleRights for the row's role has to name: the newest entry that changed who has it. 0 for no row.
func configRoleRightsRowAt(row *bridge.RoleRightsRow) uint64 {
	return max(row.GetAt(), row.GetLeftAt())
}

// A RoleFollow but its signers, at position n.
func (self *ConfigState) checkRoleFollowBody(body *bridge.RoleFollow, n uint64) (ConfigFollowRole, error) {
	if err := self.RequireAuthFeature(AuthFeatureTeamRoles, n); err != nil {
		return ConfigFollowRole{}, err
	}
	role, err := configFollowRoleOf(body.GetRoleId(), body.GetBuiltIn())
	if err != nil {
		return ConfigFollowRole{}, err
	}
	row := self.roleFollows[role]
	switch {
	case body.GetReplacesAt() != row.GetAt():
		return ConfigFollowRole{}, fmt.Errorf("%w: whether the role follows a group changed since this was written", ErrConfigRule)
	case len(body.GetGroupSha256()) != 0 && len(body.GetGroupSha256()) != sha256.Size:
		return ConfigFollowRole{}, fmt.Errorf("%w: a group's hash of %d bytes", ErrConfigRule, len(body.GetGroupSha256()))
	case bytes.Equal(body.GetGroupSha256(), row.GetGroupSha256()):
		return ConfigFollowRole{}, fmt.Errorf("%w: a RoleFollow that changes nothing", ErrConfigRule)
	case row == nil && configRoleFollowRowMaxCount <= len(self.roleFollows):
		return ConfigFollowRole{}, fmt.Errorf("%w: more roles that follow a group than a network has", ErrConfigRule)
	}
	return role, nil
}

// Refuses a RoleFollow whose body is wrong, or whose signers have no authority over roles.
func configCheckRoleFollow(state *ConfigState, statement *configStatement) error {
	if _, err := state.checkRoleFollowBody(statement.body.(*bridge.RoleFollow), statement.n); err != nil {
		return err
	}
	for _, signer := range statement.signers {
		if err := configCheckRoleRightsSigner(statement, signer); err != nil {
			return err
		}
	}
	if !state.authorityAt(statement.signers, ConfigTargets{}, statement.timeMs) {
		return fmt.Errorf("%w: a RoleFollow without authority", ErrConfigAuthority)
	}
	return configCheckOwnerSigned(state, statement)
}

// Whether a role that this body names gives billing, which only an Owner says anything about.
func (self *ConfigState) roleFollowTakesOwner(body *bridge.RoleFollow) bool {
	return body.GetBuiltIn() == bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN ||
		MemberRights(self.roleRights[configIdOrZero(body.GetRoleId())].GetRights()).Has(MemberRightBilling)
}

// Records which group a role follows, and who signed for it, at the statement's position in the log.
func configApplyRoleFollow(next *configStateBuilder, statement *configStatement) error {
	body := statement.body.(*bridge.RoleFollow)
	role, err := configFollowRoleOf(body.GetRoleId(), body.GetBuiltIn())
	if err != nil {
		return err
	}
	row := &bridge.RoleFollowRow{RoleId: role.roleIdBytes(), BuiltIn: role.BuiltIn, GroupSha256: bytes.Clone(body.GetGroupSha256()), At: statement.n}
	for _, signer := range statement.signers {
		row.Signers = append(row.Signers, signer.RowsSigner())
	}
	next.putRoleFollow(row)
	return nil
}

// Whether the network would ask as many signatures without this Admin, and have as many people to give them.
func (self *ConfigState) thresholdKeptWithout(memberId Id) bool {
	k, n := self.Threshold()
	switch self.members[memberId].GetRole() {
	case bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN:
		n -= 1
	default:
		return true
	}
	after := int(self.threshold)
	switch {
	case n <= 2:
		after = 1
	case self.threshold == 0:
		after = 2
	}
	return after == k && k <= n
}

// A RoleLeave but its signer, at position n.
func (self *ConfigState) checkRoleLeaveBody(body *bridge.RoleLeave, n uint64) (role ConfigFollowRole, memberId Id, err error) {
	if err := self.RequireAuthFeature(AuthFeatureTeamRoles, n); err != nil {
		return ConfigFollowRole{}, Id{}, err
	}
	if role, err = configFollowRoleOf(body.GetRoleId(), body.GetBuiltIn()); err != nil {
		return ConfigFollowRole{}, Id{}, err
	}
	if memberId, err = IdFromBytes(body.GetMemberId()); err != nil {
		return ConfigFollowRole{}, Id{}, fmt.Errorf("%w: a member_id of %d bytes", ErrConfigRule, len(body.GetMemberId()))
	}
	row := self.roleFollows[role]
	switch {
	case len(row.GetGroupSha256()) == 0 || body.GetFollowAt() != row.GetAt():
		return ConfigFollowRole{}, Id{}, fmt.Errorf("%w: the role follows no group, or another one since", ErrConfigRule)
	case !self.followRoleHeld(role, memberId):
		return ConfigFollowRole{}, Id{}, fmt.Errorf("%w: a RoleLeave of one who doesn't have the role", ErrConfigRule)
	case role.BuiltIn == bridge.MemberRole_MEMBER_ROLE_ADMIN && !self.thresholdKeptWithout(memberId):
		return ConfigFollowRole{}, Id{}, fmt.Errorf("%w: a RoleLeave that changes how many signatures the network asks", ErrConfigRule)
	}
	return role, memberId, nil
}

// Refuses a RoleLeave that isn't signed by exactly one device that may take this person out of the role.
func configCheckRoleLeave(state *ConfigState, statement *configStatement) error {
	_, memberId, err := state.checkRoleLeaveBody(statement.body.(*bridge.RoleLeave), statement.n)
	if err != nil {
		return err
	}
	if len(statement.signers) != 1 || statement.signers[0].Kind != ConfigSignerSidecar {
		return fmt.Errorf("%w: one device signs a RoleLeave", ErrConfigAuthority)
	}
	if !configScimSignerSigns(state, statement.signers, statement.timeMs) &&
		len(state.countedAt(statement.signers, ConfigTargets{MemberIds: []Id{memberId}}, statement.timeMs)) != 1 {
		return fmt.Errorf("%w: a RoleLeave without authority", ErrConfigAuthority)
	}
	return nil
}

// Takes the person out of the role that they left the group of, which fails if they don't hold it.
func configApplyRoleLeave(next *configStateBuilder, statement *configStatement) error {
	body := statement.body.(*bridge.RoleLeave)
	role, err := configFollowRoleOf(body.GetRoleId(), body.GetBuiltIn())
	if err != nil {
		return err
	}
	memberId, err := IdFromBytes(body.GetMemberId())
	if err != nil {
		return err
	}
	if !next.state.followRoleHeld(role, memberId) {
		return fmt.Errorf("%w: a RoleLeave of one who doesn't have the role", ErrConfigRule)
	}
	protectedBefore := map[Id]bool{memberId: next.state.memberProtected(memberId)}
	if role.BuiltIn != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		next.memberForWrite(memberId).Role = bridge.MemberRole_MEMBER_ROLE_MEMBER
	} else {
		row := proto.Clone(next.state.roleRights[role.RoleId]).(*bridge.RoleRightsRow)
		row.MemberIds = slices.DeleteFunc(row.MemberIds, func(memberBytes []byte) bool { return bytes.Equal(memberBytes, memberId[:]) })
		if len(row.MemberIds) == 0 {
			row.Rights = 0
		}
		row.LeftAt = statement.n
		next.putRoleRights(row)
	}
	configCloseRecoveries(next, statement.n, protectedBefore)
	for _, proposalId := range next.state.proposalIds() {
		proposal := next.proposal(proposalId)
		if proposal.closedAt == 0 && configGivesBuiltIn(proposal.statement.body, role.BuiltIn, memberId) {
			next.closeProposal(proposalId, statement.n, ConfigProposalVoided)
		}
	}
	return nil
}

// Whether a waiting statement of this body gives the member that built-in role. An own role's is refused by its
// replaces_at instead.
func configGivesBuiltIn(body proto.Message, role bridge.MemberRole, memberId Id) bool {
	if role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		return false
	}
	switch body := body.(type) {
	case *protocol.AdminSet:
		roles, err := configAdminSetRoles(body)
		return err == nil && roles[memberId] == role
	case *protocol.MemberAdmit:
		return bytes.Equal(body.GetMemberId(), memberId[:]) && body.GetRole() == role
	}
	return false
}

// The rows that stand and that closure's P helped sign.
func configRoleFollowsVoided(state *ConfigState, closure *ConfigCascadeClosure) []*bridge.RoleFollowRow {
	return slices.DeleteFunc(state.RoleFollows(), func(row *bridge.RoleFollowRow) bool {
		return len(row.GetGroupSha256()) == 0 || !slices.ContainsFunc(row.GetSigners(), func(signer []byte) bool {
			return closure.voidsRecord(state, signer, row.GetAt())
		})
	})
}

// Ends, at n, each RoleFollow that closure's P helped sign.
func configRoleFollowVoid(next *configStateBuilder, closure *ConfigCascadeClosure, n uint64) {
	for _, row := range configRoleFollowsVoided(next.state, closure) {
		next.putRoleFollow(&bridge.RoleFollowRow{RoleId: bytes.Clone(row.GetRoleId()), BuiltIn: row.GetBuiltIn(), At: n})
	}
}

// Indexes a base's rows into state, refusing one no log gives.
func configLoadRoleFollows(state *ConfigState, rows []*bridge.RoleFollowRow) error {
	state.roleFollows = nil
	if len(rows) == 0 {
		return nil
	}
	if configRoleFollowRowMaxCount < len(rows) {
		return fmt.Errorf("rows: %d role_follows", len(rows))
	}
	state.roleFollows = make(map[ConfigFollowRole]*bridge.RoleFollowRow, len(rows))
	for i, row := range rows {
		role, err := configFollowRoleOf(row.GetRoleId(), row.GetBuiltIn())
		switch {
		case err != nil:
			return fmt.Errorf("rows: role_follows[%d]: %w", i, err)
		case state.roleFollows[role] != nil:
			return fmt.Errorf("rows: role_follows[%d] repeats a role", i)
		case len(row.GetGroupSha256()) != 0 && len(row.GetGroupSha256()) != sha256.Size:
			return fmt.Errorf("rows: role_follows[%d].group_sha256", i)
		case row.GetAt() == 0 || len(row.GetGroupSha256()) != 0 && len(row.GetSigners()) == 0:
			return fmt.Errorf("rows: role_follows[%d] names no entry or no signer", i)
		}
		for _, signer := range row.GetSigners() {
			if len(signer) != len(Id{}) {
				return fmt.Errorf("rows: role_follows[%d].signers", i)
			}
		}
		state.roleFollows[role] = row
	}
	return nil
}

// The rows as a base carries them: copies, in RoleFollows' order.
func (self *ConfigState) roleFollowRows() []*bridge.RoleFollowRow {
	rows := self.RoleFollows()
	for i, row := range rows {
		rows[i] = proto.Clone(row).(*bridge.RoleFollowRow)
	}
	if len(rows) == 0 {
		return nil
	}
	return rows
}

// Orders a base's rows as RoleFollows does: the built-in role's byte, then the role id.
func configRoleFollowRowKey(row *bridge.RoleFollowRow) []byte {
	return append([]byte{byte(row.GetBuiltIn())}, row.GetRoleId()...)
}

// Sets whether a role follows a group, whole.
func (self *configStateBuilder) putRoleFollow(row *bridge.RoleFollowRow) {
	if !self.roleFollowsOwned {
		self.state.roleFollows = configCloneMap(self.state.roleFollows)
		self.roleFollowsOwned = true
	}
	self.state.roleFollows[ConfigFollowRole{RoleId: configIdOrZero(row.GetRoleId()), BuiltIn: row.GetBuiltIn()}] = row
}
