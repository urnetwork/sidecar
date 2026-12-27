// Roles that follow a group at the company's sign-in provider (config_role_follow.go), on the test network: who says that a
// role does, whom one signature takes out of it, and that no such statement gives anybody anything or touches an Owner.

package sidecar

import (
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testFollowGroup = "group:support@team.example"

// A RoleFollow at the tip, written against the role's row as it stands.
func (self *testConfigNet) roleFollow(role ConfigFollowRole, group string) *bridge.RoleFollow {
	return &bridge.RoleFollow{Header: self.header(), RoleId: role.roleIdBytes(), BuiltIn: role.BuiltIn,
		GroupSha256: ConfigFollowGroupSha256(group), ReplacesAt: self.log.State().roleFollows[role].GetAt()}
}

// A RoleLeave at the tip, on the role's row as it stands.
func (self *testConfigNet) roleLeave(role ConfigFollowRole, memberId Id) *bridge.RoleLeave {
	return &bridge.RoleLeave{Header: self.header(), RoleId: role.roleIdBytes(), BuiltIn: role.BuiltIn, MemberId: memberId.Bytes(),
		FollowAt: self.log.State().roleFollows[role].GetAt()}
}

// k of the Owners and Admins say that a role follows a group, an Owner among them where it has billing. Owner and Member
// follow none.
func TestWhoSaysThatARoleFollowsAGroup(t *testing.T) {
	net := &testRoleRights{testOwnerRecovery: &testOwnerRecovery{testConfigTeam: newTestConfigTeam(t)}, roleId: testConfigId("own role")}
	_, net.holder = net.consentedMember("holder")
	follow := bridge.SignedType_SIGNED_ROLE_FOLLOW
	own, auditor := ConfigFollowRole{RoleId: net.roleId}, ConfigFollowRole{BuiltIn: bridge.MemberRole_MEMBER_ROLE_AUDITOR}
	billing := ConfigFollowRole{BuiltIn: bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN}
	net.signedInVain(follow, net.roleFollow(own, testFollowGroup), net.owner, net.adminB)
	net.turnTeamRolesOn()

	net.mustRefuse(net.owner, follow, net.roleFollow(own, testFollowGroup), ErrConfigAuthority)
	net.signedInVain(follow, net.roleFollow(own, testFollowGroup), net.holder, net.adminB)
	for _, never := range []bridge.MemberRole{bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_MEMBER} {
		net.signedInVain(follow, net.roleFollow(ConfigFollowRole{BuiltIn: never}, testFollowGroup), net.owner, net.adminB)
	}
	key := testConfigRecovery(net.adminB.memberId, "admin b")
	net.signed(bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key), net.adminB, net.owner)
	if net.postByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, net.longProposal(follow, net.roleFollow(own, testFollowGroup))).Accepted() {
		t.Error("a recovery key proposes that a role follows a group")
	}

	for _, role := range []ConfigFollowRole{own, auditor} {
		net.signed(follow, net.roleFollow(role, testFollowGroup), net.adminB, net.adminC)
	}
	_, proposalId := net.propose(net.adminB, follow, net.roleFollow(billing, testFollowGroup))
	if net.cosign(net.adminC, proposalId).Completed() || net.log.State().RoleFollowsGroup(billing, testFollowGroup) {
		t.Error("two Admins say that Billing admin follows a group")
	}
	if verdict := net.cosign(net.owner, proposalId); !verdict.Completed() {
		t.Errorf("an Owner beside two Admins: %v", verdict.Refusal)
	}

	// one that says the same again, one written before the row stood, and a hash that is none
	net.signedInVain(follow, net.roleFollow(own, testFollowGroup), net.owner, net.adminB)
	stale := net.roleFollow(own, "group:other@team.example")
	stale.ReplacesAt = 0
	net.signedInVain(follow, stale, net.owner, net.adminB)
	short := net.roleFollow(own, testFollowGroup)
	short.GroupSha256 = short.GroupSha256[:sha256.Size-1]
	net.signedInVain(follow, short, net.owner, net.adminB)
	net.foldAll()
	for _, role := range []ConfigFollowRole{own, auditor, billing} {
		if state := net.log.State(); !state.RoleFollowsGroup(role, testFollowGroup) || state.RoleFollowsGroup(role, "group:other@team.example") {
			t.Errorf("%+v after a base", role)
		}
	}
	if rights := net.log.State().Rights(net.holder.memberId); rights != 0 {
		t.Errorf("a role that follows a group gave rights: %v", rights.Names())
	}

	net.signed(follow, net.roleFollow(own, ""), net.adminB, net.adminC)
	if net.log.State().RoleFollowsGroup(own, testFollowGroup) {
		t.Error("a role that no longer follows its group")
	}
	net.foldAll()
}

// One Owner's or Admin's device, or the scim_signer, takes a person out of a role that follows a group, and nobody does
// before it follows, on an older row, or for somebody who doesn't have it.
func TestSomebodyLeavesARoleThatFollowsAGroup(t *testing.T) {
	net := newTestRoleRights(t)
	own, leave := ConfigFollowRole{RoleId: net.roleId}, bridge.SignedType_SIGNED_ROLE_LEAVE
	second, secondDevice := net.person("second")
	third, _ := net.person("third")
	rights := MemberRightRead | MemberRightPolicy
	net.give(net.roleId, rights, net.holder.memberId, second, third)

	net.mustRefuse(net.adminB, leave, net.roleLeave(own, net.holder.memberId), ErrConfigRule)
	net.signed(bridge.SignedType_SIGNED_ROLE_FOLLOW, net.roleFollow(own, testFollowGroup), net.owner, net.adminB)
	older := net.roleLeave(own, net.holder.memberId)
	older.FollowAt -= 1
	net.mustRefuse(net.adminB, leave, older, ErrConfigRule)
	net.mustRefuse(net.adminB, leave, net.roleLeave(own, net.adminC.memberId), ErrConfigRule)
	net.mustRefuse(net.holder, leave, net.roleLeave(own, second), ErrConfigAuthority)
	if net.postInProposal(net.adminB, leave, net.roleLeave(own, net.holder.memberId)) {
		t.Error("a RoleLeave that waits for signatures")
	}

	// what waits and would give it back is refused once somebody left
	_, waiting := net.propose(net.adminB, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, rights|MemberRightDevices, net.holder.memberId, second, third))
	net.mustPost(net.adminB, leave, net.roleLeave(own, net.holder.memberId))
	if state := net.log.State(); state.Rights(net.holder.memberId) != 0 || state.Rights(second) != rights || state.Member(net.holder.memberId) == nil {
		t.Errorf("after one left: %v, %v", state.Rights(net.holder.memberId).Names(), state.Rights(second).Names())
	}
	if net.cosign(net.adminC, waiting).Completed() || net.log.State().Rights(net.holder.memberId) != 0 {
		t.Error("a change that was written before somebody left gives them the role back")
	}
	net.mustRefuse(net.adminB, leave, net.roleLeave(own, net.holder.memberId), ErrConfigRule)
	net.foldAll()

	// the scim_signer, named in the same settings, and no other member's device
	net.nameScimSigner(secondDevice.sidecarId)
	net.mustPost(secondDevice, leave, net.roleLeave(own, third))
	net.mustRefuse(net.holder, leave, net.roleLeave(own, second), ErrConfigAuthority)
	if state := net.log.State(); state.Rights(third) != 0 || state.Rights(second) != rights {
		t.Errorf("after the scim_signer: %v, %v", state.Rights(third).Names(), state.Rights(second).Names())
	}
	net.everyReaderAgrees()

	// the last one out leaves a role without rights, which people give again by a statement of their own
	net.mustPost(net.adminC, leave, net.roleLeave(own, second))
	if row := net.log.State().roleRights[net.roleId]; row.GetRights() != 0 || len(row.GetMemberIds()) != 0 {
		t.Errorf("a role that everybody left: %+v", row)
	}
	net.give(net.roleId, rights, second)
	if net.log.State().Rights(second) != rights {
		t.Error("a role that was given again by people")
	}
	net.foldAll()
}

// An Admin loses the role by the group only where the network asks as many signatures after it, nobody takes their own
// away by it, and an Owner is never touched.
func TestAnAdminLeavesByTheGroup(t *testing.T) {
	net := newTestRoleRights(t)
	admin, leave := ConfigFollowRole{BuiltIn: bridge.MemberRole_MEMBER_ROLE_ADMIN}, bridge.SignedType_SIGNED_ROLE_LEAVE
	net.signed(bridge.SignedType_SIGNED_ROLE_FOLLOW, net.roleFollow(admin, testFollowGroup), net.adminB, net.adminC)

	// three people ask two signatures, and two people one
	net.mustRefuse(net.owner, leave, net.roleLeave(admin, net.adminC.memberId), ErrConfigRule)
	fourth, _ := net.person("fourth")
	net.signed(bridge.SignedType_SIGNED_ADMIN_SET, net.adminSet(0, fourth), net.owner, net.adminB)
	net.mustRefuse(net.adminC, leave, net.roleLeave(admin, net.adminC.memberId), ErrConfigAuthority)
	net.mustRefuse(net.adminB, leave, net.roleLeave(admin, net.ownerMemberId), ErrConfigRule)
	owner := net.roleLeave(ConfigFollowRole{BuiltIn: bridge.MemberRole_MEMBER_ROLE_OWNER}, net.ownerMemberId)
	net.mustRefuse(net.adminB, leave, owner, ErrConfigRule)

	// an AdminSet that waits and keeps them an Admin is void once they left
	_, waiting := net.propose(net.adminC, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(),
		Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{net.adminB.memberId.Bytes(), net.adminC.memberId.Bytes(), fourth.Bytes()}, Threshold: 3})
	net.mustPost(net.adminB, leave, net.roleLeave(admin, fourth))
	k, n := net.log.State().Threshold()
	if role := net.log.State().Member(fourth).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_MEMBER || k != 2 || n != 3 {
		t.Errorf("after the fourth left: %v, %d of %d", role, k, n)
	}
	if net.cosign(net.adminB, waiting).Completed() || net.log.State().Member(fourth).GetRole() != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Error("a set of admins that waited makes them one again")
	}
	net.foldAll()
	if role := net.log.State().Member(net.ownerMemberId).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_OWNER {
		t.Errorf("the Owner is %v", role)
	}
}

// Where a stolen device helped say that a role follows a group, it no longer does, and who left stays out.
func TestAStolenDevicesRoleFollowEnds(t *testing.T) {
	net := newTestRoleRights(t)
	own, auditor := ConfigFollowRole{RoleId: net.roleId}, ConfigFollowRole{BuiltIn: bridge.MemberRole_MEMBER_ROLE_AUDITOR}
	second, _ := net.person("second")
	net.give(net.roleId, MemberRightRead, net.holder.memberId, second)
	net.signed(bridge.SignedType_SIGNED_ROLE_FOLLOW, net.roleFollow(auditor, testFollowGroup), net.owner, net.adminC)
	stolenSince := net.n + 1
	net.signed(bridge.SignedType_SIGNED_ROLE_FOLLOW, net.roleFollow(own, testFollowGroup), net.adminB, net.adminC)
	net.mustPost(net.adminB, bridge.SignedType_SIGNED_ROLE_LEAVE, net.roleLeave(own, net.holder.memberId))
	net.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.compromise(net.adminB, stolenSince), net.owner, net.adminC)
	state := net.log.State()
	if state.RoleFollowsGroup(own, testFollowGroup) || !state.RoleFollowsGroup(auditor, testFollowGroup) {
		t.Errorf("which roles follow after it: %+v", state.RoleFollows())
	}
	if state.Rights(net.holder.memberId) != 0 || state.Rights(second) != MemberRightRead {
		t.Errorf("who has the role after it: %v, %v", state.Rights(net.holder.memberId).Names(), state.Rights(second).Names())
	}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_ROLE_LEAVE, net.roleLeave(own, second), ErrConfigRule)
	net.everyReaderAgrees()
}

// Whether the network takes a proposal of the body.
func (self *testRoleRights) postInProposal(signer testConfigDevice, signedType bridge.SignedType, body *bridge.RoleLeave) bool {
	self.t.Helper()
	verdict, _ := self.propose(signer, signedType, body)
	return verdict.Accepted()
}

// Names the scim_signer in settings that keep team_roles on.
func (self *testRoleRights) nameScimSigner(sidecarId Id) {
	self.t.Helper()
	configVersion := self.log.State().Base().GetConfigVersion() + 1
	self.source.settings[[sha256.Size]byte(testConfigHeadSha256(configVersion))] = &protocol.ServiceSettings{
		AuthFeatures: uint32(AuthFeatureTeamRoles), ScimSigner: sidecarId.Bytes(),
	}
	if verdict := self.fold(self.owner, self.n, configVersion); !verdict.Accepted() {
		self.t.Fatalf("the base that names the scim_signer: %v", verdict.Refusal)
	}
}
