// The management rights of a network's own roles (DESIGN §7.5, §7.9): RoleRights, one statement for one role that sets
// its rights and everybody who holds them, and the rows it leaves (RoleRightsRow).
//
//	source     a person's rights are their built-in role's together with those of every row that names them
//	           (ConfigState.Rights). Nothing else gives one: no policy, group, tag, directory, invite or server's word
//	signers    k of the Owners and Admins, as for an AdminSet, a person's own device each; never a recovery key, a
//	           Delegation, or anybody whose rights in this row change. Each right that somebody gains or loses is one
//	           that a counted signer's built-in role holds, so billing takes an Owner. What a signer holds through a row
//	           never counts
//	when       every signature is judged at the completing entry
//	replaces   replaces_at is the row's position, so a statement written against an older row is refused. The row stays
//	           when its rights are taken and when its last person is removed
//	holder     protected as an AdminSet member is: with any right, their next device and their recovery; with policy,
//	           devices or people also their removal, a suspension and a change of their built-in role
//	compromise a row that a parked or revoked device helped sign while it was in the cascade is emptied
//
// All of it stands only where the team_roles feature is on (acl_compute_features.go), so a reader that lacks it holds
// at the base that turns it on and reads no right as more or fewer. No RoleRights takes effect and no base's row loads
// before that, so a row that a state holds says that it is on. A replay of the records, which does not know when a
// feature turned on (config_unrecorded.go), reads the rows for that reason and never the feature.

package sidecar

import (
	"bytes"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a person may manage, as bits (bridge.MemberRights).
type MemberRights = bridge.MemberRights

const (
	MemberRightRead    = bridge.MemberRightRead
	MemberRightPolicy  = bridge.MemberRightPolicy
	MemberRightDevices = bridge.MemberRightDevices
	MemberRightPeople  = bridge.MemberRightPeople
	MemberRightKeys    = bridge.MemberRightKeys
	MemberRightBilling = bridge.MemberRightBilling
	MemberRightsKnown  = bridge.MemberRightsKnown
)

var ErrMemberRightUnknown = bridge.ErrMemberRightUnknown

// The right named name: read, policy, devices, people, keys or billing.
func ParseMemberRight(name string) (MemberRights, error) { return bridge.ParseMemberRight(name) }

// The rights bits carry, every bit known and read beside any other.
func ParseMemberRights(bits uint32) (MemberRights, error) { return bridge.ParseMemberRights(bits) }

// What a built-in role may manage.
func BuiltInRights(role bridge.MemberRole) MemberRights { return bridge.BuiltInRights(role) }

// Bounds every reader refuses past, so never a setting: the roles with rights, the rows with those emptied, and the
// people one role gives its rights to.
const (
	ConfigRoleRightsRoleMaxCount   = 64
	configRoleRightsRowMaxCount    = 1024
	ConfigRoleRightsMemberMaxCount = 1024
)

func init() {
	registerAuthFeature(AuthFeatureTeamRoles, nil)
	registerConfigStatementRule(configStatementRule{
		signedType: bridge.SignedType_SIGNED_ROLE_RIGHTS,
		purpose:    bridge.SignedPurposeAuthority,
		check:      configCheckRoleRights,
		apply:      configApplyRoleRights,
		targets:    configRoleRightsTargets,
	})
}

// Everything the member may manage: their built-in role's rights and what the network's own roles give them. None for
// one who is no member.
func (self *ConfigState) Rights(memberId Id) MemberRights {
	member := self.members[memberId]
	if member == nil {
		return 0
	}
	return bridge.BuiltInRights(member.GetRole()) | self.GivenRights(memberId)
}

// What the network's own roles give the member, their built-in role's aside: none before the feature is on, when no
// state holds a row.
func (self *ConfigState) GivenRights(memberId Id) MemberRights {
	if len(self.roleRights) == 0 || self.members[memberId] == nil {
		return 0
	}
	rights := MemberRights(0)
	for _, row := range self.roleRights {
		if row.GetRights() != 0 && row.Holds(memberId[:]) {
			rights |= MemberRights(row.GetRights())
		}
	}
	return rights
}

// Each own role's row, by role id, those with neither rights nor people too. The caller must not change them.
func (self *ConfigState) RoleRights() []*bridge.RoleRightsRow {
	roleIds := make([]Id, 0, len(self.roleRights))
	for roleId := range self.roleRights {
		roleIds = append(roleIds, roleId)
	}
	slices.SortFunc(roleIds, Id.Cmp)
	rows := make([]*bridge.RoleRightsRow, 0, len(roleIds))
	for _, roleId := range roleIds {
		rows = append(rows, self.roleRights[roleId])
	}
	return rows
}

// The members whom the network's own roles give other rights at after than at before, in id order: what a server's
// copy of the rights has to write. before is nil at a start, where everybody who holds any is one. A member whom after
// no longer has is none, since their row goes with them.
func ConfigRightsChanged(before *ConfigState, after *ConfigState) []Id {
	memberIds := []Id{}
	for _, memberId := range after.MemberIds() {
		had := MemberRights(0)
		if before != nil {
			had = before.GivenRights(memberId)
		}
		if after.GivenRights(memberId) != had {
			memberIds = append(memberIds, memberId)
		}
	}
	return memberIds
}

// Whether another device in the member's name, and their recovery, take an AdminSet member's signatures: an AdminSet
// member's, and anybody's who holds a right by an own role, since whoever lets a device in under their name uses it.
func (self *ConfigState) memberProtected(memberId Id) bool {
	member := self.members[memberId]
	return member != nil && (configRoleInAdminSet(member.GetRole()) || self.GivenRights(memberId) != 0)
}

// Whether the member's removal, their devices', a suspension and a change of their built-in role take them too: an
// AdminSet member's, and a holder's of a right that changes the network.
func (self *ConfigState) memberManages(memberId Id) bool {
	member := self.members[memberId]
	return member != nil && (configRoleInAdminSet(member.GetRole()) || self.GivenRights(memberId)&bridge.MemberRightsManaging != 0)
}

// Whether the network ever let in a device in the member's name, one removed or parked since among them: a removed
// device's row stays.
func (self *ConfigState) memberHadDevice(memberId Id) bool {
	for _, row := range self.sidecars {
		if rowMemberId, untagged := configRowMember(row); untagged && rowMemberId == memberId {
			return true
		}
	}
	return false
}

// Whether a device of signerMemberId's may let in this member's device by one signature: with devices anybody's who is
// not protected (the caller has checked), and with people alone the first device a Member without rights ever has. A
// later one would let its holder wait for somebody's last device to go and let in one of their own under that name.
func (self *ConfigState) rightAdmitsDevice(signerMemberId Id, memberId Id) bool {
	rights := self.Rights(signerMemberId)
	if rights.Has(MemberRightDevices) {
		return true
	}
	return rights.Has(MemberRightPeople) && signerMemberId != memberId &&
		self.members[memberId].GetRole() == bridge.MemberRole_MEMBER_ROLE_MEMBER && self.GivenRights(memberId) == 0 && !self.memberHadDevice(memberId)
}

// Whether signerMemberId's device alone may give memberId, in the network or not yet, this role outside the AdminSet:
// an Owner's or Admin's, and with people alone a new person's as a Member. Billing admin is an Owner's to give and to
// take from the feature on, since no other built-in role that signs holds billing.
func (self *ConfigState) roleGives(signerMemberId Id, memberId Id, role bridge.MemberRole) bool {
	signer, member := self.members[signerMemberId], self.members[memberId]
	if signer == nil || signerMemberId == memberId {
		return false
	}
	if signer.GetRole() == bridge.MemberRole_MEMBER_ROLE_ADMIN && configGivesBilling(member.GetRole(), role) && self.billingTakesOwner() {
		return false
	}
	if configRoleAdmitsMembers(signer.GetRole()) {
		return true
	}
	return self.Rights(signerMemberId).Has(MemberRightPeople) && member == nil && role == bridge.MemberRole_MEMBER_ROLE_MEMBER
}

// Whether giving and taking Billing admin takes an Owner: from the feature on. A replay of the records asks the base
// being checked whether an Admin's signature did it.
func (self *ConfigState) billingTakesOwner() bool {
	if unrecorded := self.asksUnrecorded(); unrecorded != nil {
		if !unrecorded.base.AuthFeatureOn(AuthFeatureTeamRoles) {
			unrecorded.rested = true
			return false
		}
		return !unrecorded.lets(func(base *ConfigState) bool { return false })
	}
	return self.AuthFeatureOn(AuthFeatureTeamRoles)
}

// Whether a change of role gives or takes Billing admin.
func configGivesBilling(before bridge.MemberRole, after bridge.MemberRole) bool {
	return (before == bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN) != (after == bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN)
}

// Whether signerMemberId's device alone may remove memberId, whom memberManages does not protect: an Owner's or
// Admin's, and with people alone a Member who holds no right at all.
func (self *ConfigState) roleRemoves(signerMemberId Id, memberId Id) bool {
	signer := self.members[signerMemberId]
	if signer == nil || signerMemberId == memberId {
		return false
	}
	if configRoleAdmitsMembers(signer.GetRole()) {
		return true
	}
	return self.Rights(signerMemberId).Has(MemberRightPeople) &&
		self.members[memberId].GetRole() == bridge.MemberRole_MEMBER_ROLE_MEMBER && self.GivenRights(memberId) == 0
}

// What a RoleRights would change in its role's row at state: everybody added, taken out, or whose rights in the row
// differ, and every right that one of them gains or loses there. The rows are compared and not what a person may do in
// all, so an Admin who puts themselves into a role with rights they have as Admin is changed.
func configRoleRightsChange(state *ConfigState, body *bridge.RoleRights) (memberIds []Id, changed MemberRights, err error) {
	after, err := bridge.CheckRoleRights(body.GetRoleId(), body.GetRights(), body.GetMemberIds())
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	row := state.roleRights[Id(body.GetRoleId())]
	before := MemberRights(row.GetRights())
	next := &bridge.RoleRightsRow{MemberIds: body.GetMemberIds()}
	add := func(memberBytes []byte, rights MemberRights) {
		if rights != 0 {
			memberIds, changed = append(memberIds, Id(memberBytes)), changed|rights
		}
	}
	for _, memberBytes := range body.GetMemberIds() {
		if row.Holds(memberBytes) {
			add(memberBytes, before^after)
		} else {
			add(memberBytes, after)
		}
	}
	for _, memberBytes := range row.GetMemberIds() {
		if !next.Holds(memberBytes) {
			add(memberBytes, before)
		}
	}
	slices.SortFunc(memberIds, Id.Cmp)
	return memberIds, changed, nil
}

// Everybody whose rights a RoleRights changes, none of whom counts toward it.
func configRoleRightsTargets(state *ConfigState, statement *configStatement) ConfigTargets {
	memberIds, _, err := configRoleRightsChange(state, statement.body.(*bridge.RoleRights))
	if err != nil {
		return ConfigTargets{}
	}
	return ConfigTargets{MemberIds: memberIds}
}

// A RoleRights but its signers (the file header's rules), at position n: its feature on before it, well formed, about
// people who are members, written against the row that stands, with something to change, within the bounds. Returns what
// it changes.
func (self *ConfigState) checkRoleRightsBody(body *bridge.RoleRights, n uint64) (memberIds []Id, changed MemberRights, err error) {
	if err := self.RequireAuthFeature(AuthFeatureTeamRoles, n); err != nil {
		return nil, 0, err
	}
	if memberIds, changed, err = configRoleRightsChange(self, body); err != nil {
		return nil, 0, err
	}
	row := self.roleRights[Id(body.GetRoleId())]
	switch {
	case body.GetReplacesAt() != row.GetAt():
		return nil, 0, fmt.Errorf("%w: the role's rights changed since this was written", ErrConfigRule)
	case len(memberIds) == 0:
		return nil, 0, fmt.Errorf("%w: a RoleRights that changes nothing", ErrConfigRule)
	case ConfigRoleRightsMemberMaxCount < len(body.GetMemberIds()):
		return nil, 0, fmt.Errorf("%w: a RoleRights of %d people", ErrConfigRule, len(body.GetMemberIds()))
	}
	for _, memberBytes := range body.GetMemberIds() {
		if self.members[Id(memberBytes)] == nil {
			return nil, 0, fmt.Errorf("%w: a RoleRights names one who is no member", ErrConfigRule)
		}
	}
	if row.GetRights() == 0 && body.GetRights() != 0 {
		standing := 0
		for _, other := range self.roleRights {
			if other.GetRights() != 0 {
				standing += 1
			}
		}
		if ConfigRoleRightsRoleMaxCount <= standing || (row == nil && configRoleRightsRowMaxCount <= len(self.roleRights)) {
			return nil, 0, fmt.Errorf("%w: more roles with rights than a network has", ErrConfigRule)
		}
	}
	return memberIds, changed, nil
}

// A RoleRights at state: checkRoleRightsBody's rules, and signed as an AdminSet is, by devices alone, each changed right
// held by the built-in role of one who counts.
func configCheckRoleRights(state *ConfigState, statement *configStatement) error {
	memberIds, changed, err := state.checkRoleRightsBody(statement.body.(*bridge.RoleRights), statement.n)
	if err != nil {
		return err
	}
	for _, signer := range statement.signers {
		if err := configCheckRoleRightsSigner(statement, signer); err != nil {
			return err
		}
	}
	countedIds := state.countedAt(statement.signers, ConfigTargets{MemberIds: memberIds}, statement.timeMs)
	if k, _ := state.Threshold(); len(countedIds) < k {
		return fmt.Errorf("%w: a RoleRights without authority", ErrConfigAuthority)
	}
	held := MemberRights(0)
	for _, memberId := range countedIds {
		held |= bridge.BuiltInRights(state.members[memberId].GetRole())
	}
	if lacking := changed &^ held; lacking != 0 {
		return fmt.Errorf("%w: no signer's own role holds %v", ErrConfigAuthority, lacking.Names())
	}
	return nil
}

// Refuses a recovery key's hand in a RoleRights, as its proposer or cosigner: the key counts for its member in an
// AdminSet member's recovery and gives nobody a right. Nil for every other statement.
func configCheckRoleRightsSigner(proposed *configStatement, signer ConfigSigner) error {
	if proposed.signedType == bridge.SignedType_SIGNED_ROLE_RIGHTS && signer.Kind != ConfigSignerSidecar {
		return fmt.Errorf("%w: only people's devices sign a RoleRights", ErrConfigAuthority)
	}
	return nil
}

// A RoleRights' effect: the role's row, whole. Whoever is protected from here and was not, or no longer is, has their
// waiting recovery closed: how it completes depends on that, and a reader that starts at the next base would work its
// kind out from the state alone (configReapplyProposalKind).
func configApplyRoleRights(next *configStateBuilder, statement *configStatement) error {
	body := statement.body.(*bridge.RoleRights)
	memberIds, _, err := configRoleRightsChange(next.state, body)
	if err != nil {
		return err
	}
	for _, memberBytes := range body.GetMemberIds() {
		if next.member(Id(memberBytes)) == nil {
			return fmt.Errorf("%w: a RoleRights names one who is no member", ErrConfigRule)
		}
	}
	protectedBefore := map[Id]bool{}
	for _, memberId := range memberIds {
		protectedBefore[memberId] = next.state.memberProtected(memberId)
	}
	row := &bridge.RoleRightsRow{RoleId: bytes.Clone(body.GetRoleId()), Rights: body.GetRights(), At: statement.n}
	for _, memberBytes := range body.GetMemberIds() {
		row.MemberIds = append(row.MemberIds, bytes.Clone(memberBytes))
	}
	for _, signer := range statement.signers {
		row.Signers = append(row.Signers, signer.RowsSigner())
	}
	next.putRoleRights(row)
	configCloseRecoveries(next, statement.n, protectedBefore)
	return nil
}

// Closes, as voided at n, every open proposal a recovery key signed for a member whose protection is no longer what
// before says, whatever the proposal's kind.
func configCloseRecoveries(next *configStateBuilder, n uint64, before map[Id]bool) {
	for _, proposalId := range next.state.proposalIds() {
		proposal := next.proposal(proposalId)
		if proposal.closedAt == 0 && slices.ContainsFunc(proposal.statement.signers, func(signer ConfigSigner) bool {
			protected, held := before[signer.MemberId]
			return signer.Kind == ConfigSignerRecovery && held && protected != next.state.memberProtected(signer.MemberId)
		}) {
			next.closeProposal(proposalId, n, ConfigProposalVoided)
		}
	}
}

// Takes a removed member out of every role's row. A row that names nobody any more has no rights either, and stays at
// its position. A person who comes back has a new member id, so nothing returns to them.
func configRoleRightsRemoveMember(next *configStateBuilder, memberId Id) {
	for _, row := range next.state.RoleRights() {
		if !row.Holds(memberId[:]) {
			continue
		}
		kept := proto.Clone(row).(*bridge.RoleRightsRow)
		kept.MemberIds = slices.DeleteFunc(kept.MemberIds, func(memberBytes []byte) bool { return bytes.Equal(memberBytes, memberId[:]) })
		if len(kept.MemberIds) == 0 {
			kept.Rights = 0
		}
		next.putRoleRights(kept)
	}
}

// Empties, at n, each role's row that closure's P helped sign: a stolen device's signature gave those rights, so they
// are given again or not at all. It keeps no signer, by which a page tells it from one whose rights were taken. Whoever
// is no longer protected by it has their waiting recovery closed, as by a RoleRights.
func configRoleRightsVoid(next *configStateBuilder, closure *ConfigCascadeClosure, n uint64) {
	protectedBefore := map[Id]bool{}
	voided := configRoleRightsVoided(next.state, closure)
	for _, row := range voided {
		for _, memberBytes := range row.GetMemberIds() {
			protectedBefore[Id(memberBytes)] = next.state.memberProtected(Id(memberBytes))
		}
	}
	for _, row := range voided {
		next.putRoleRights(&bridge.RoleRightsRow{RoleId: bytes.Clone(row.GetRoleId()), At: n})
	}
	configCloseRecoveries(next, n, protectedBefore)
}

// The rows with rights that closure's P helped sign.
func configRoleRightsVoided(state *ConfigState, closure *ConfigCascadeClosure) []*bridge.RoleRightsRow {
	return slices.DeleteFunc(state.RoleRights(), func(row *bridge.RoleRightsRow) bool {
		return row.GetRights() == 0 || !slices.ContainsFunc(row.GetSigners(), func(signer []byte) bool {
			return closure.voidsRecord(state, signer, row.GetAt())
		})
	})
}

// Indexes a base's rows into state, whose members are loaded, refusing one no log gives: malformed, repeated, over a
// bound, about somebody who is no member, or with rights nobody signed.
func configLoadRoleRights(state *ConfigState, rows []*bridge.RoleRightsRow) error {
	state.roleRights = nil
	if len(rows) == 0 {
		return nil
	}
	if configRoleRightsRowMaxCount < len(rows) {
		return fmt.Errorf("rows: %d role_rights", len(rows))
	}
	state.roleRights = make(map[Id]*bridge.RoleRightsRow, len(rows))
	standing := 0
	for i, row := range rows {
		rights, err := bridge.CheckRoleRights(row.GetRoleId(), row.GetRights(), row.GetMemberIds())
		if err != nil {
			return fmt.Errorf("rows: role_rights[%d]: %w", i, err)
		}
		roleId := Id(row.GetRoleId())
		switch {
		case state.roleRights[roleId] != nil:
			return fmt.Errorf("rows: role_rights[%d] repeats a role", i)
		case row.GetAt() == 0 || (rights != 0 && len(row.GetSigners()) == 0):
			return fmt.Errorf("rows: role_rights[%d] names no entry or no signer", i)
		case ConfigRoleRightsMemberMaxCount < len(row.GetMemberIds()):
			return fmt.Errorf("rows: role_rights[%d] of %d people", i, len(row.GetMemberIds()))
		}
		for _, memberBytes := range row.GetMemberIds() {
			if state.members[Id(memberBytes)] == nil {
				return fmt.Errorf("rows: role_rights[%d] names one who is no member", i)
			}
		}
		for _, signer := range row.GetSigners() {
			if len(signer) != len(Id{}) {
				return fmt.Errorf("rows: role_rights[%d].signers", i)
			}
		}
		if rights != 0 {
			standing += 1
		}
		state.roleRights[roleId] = row
	}
	if ConfigRoleRightsRoleMaxCount < standing {
		return fmt.Errorf("rows: %d roles with rights", standing)
	}
	return nil
}

// The rows as a base carries them: copies, by role id.
func (self *ConfigState) roleRightsRows() []*bridge.RoleRightsRow {
	rows := self.RoleRights()
	for i, row := range rows {
		rows[i] = proto.Clone(row).(*bridge.RoleRightsRow)
	}
	if len(rows) == 0 {
		return nil
	}
	return rows
}
