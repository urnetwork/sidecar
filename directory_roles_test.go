//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"maps"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person of a group waits for its built-in role only where they lack it, and is offered none that would take from them
// what they have by an earlier one: an Owner none at all, an Admin by a person's hand none that comes after it, and of
// several of their groups the first of Admin, Billing admin and Auditor. Nobody is offered one that waits for its
// signatures or that no device of theirs could use.
func TestDirectoryRolesOfferNobodyALesserRole(t *testing.T) {
	team := newTestConfigTeam(t)
	member, _ := team.consentedMember("member")
	clerk, _ := team.consentedMember("clerk")
	bare := testConfigId("no device")
	team.admitMember(team.owner, bare, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	stranger := testConfigId("in the directory alone")

	groups := &DirectoryGroups{Connected: true}
	read := &directoryRolesRead{groups: groups, view: &TeamAccessView{compiler: &aclCompiler{}}, state: team.log.State(), nowMs: team.timeMs}
	for i, each := range []struct {
		builtIn bridge.MemberRole
		people  []Id
	}{
		{builtIn: bridge.MemberRole_MEMBER_ROLE_ADMIN, people: []Id{team.ownerMemberId, team.adminB.memberId, member, stranger}},
		{builtIn: bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, people: []Id{team.ownerMemberId, team.adminB.memberId, team.adminC.memberId, member, clerk, bare}},
		{builtIn: bridge.MemberRole_MEMBER_ROLE_AUDITOR, people: []Id{team.ownerMemberId, team.adminB.memberId, team.adminC.memberId, member, clerk, bare}},
	} {
		group := &DirectoryGroup{GroupId: Id{byte(i + 1)}, Name: "the " + teamAccessRoleName(each.builtIn) + " group"}
		for _, memberId := range each.people {
			group.People = append(group.People, &DirectoryGroupPerson{MemberId: memberId, Email: memberId.String() + "@team.example", In: true})
		}
		groups.Groups = append(groups.Groups, group)
		read.roles = append(read.roles, &DirectoryRole{Key: teamAccessBuiltInKey(each.builtIn), Kind: TeamAccessRoleBuiltIn,
			Name: teamAccessRoleName(each.builtIn), Group: group.Selector(""), Signed: true, Manages: true, role: ConfigFollowRole{BuiltIn: each.builtIn}})
	}
	offers := func(at string, wants ...map[Id]string) {
		t.Helper()
		for i, want := range wants {
			waiting, leaving := read.differ(read.roles[i], groups.Groups[i])
			got := map[Id]string{}
			for _, person := range waiting {
				got[person.MemberId] = person.Reason
			}
			if len(waiting) != len(got) || len(leaving) != 0 || !maps.Equal(got, want) {
				t.Errorf("%s, %s waits for %v and not %v, %d leave", at, read.roles[i].Name, got, want, len(leaving))
			}
		}
	}
	billing := map[Id]string{team.ownerMemberId: DirectoryRoleOwner, team.adminB.memberId: DirectoryRoleOther, team.adminC.memberId: DirectoryRoleOther,
		member: DirectoryRoleOther, clerk: "", bare: DirectoryRoleNoDevice}
	auditor := map[Id]string{team.ownerMemberId: DirectoryRoleOwner, team.adminB.memberId: DirectoryRoleOther, team.adminC.memberId: DirectoryRoleOther,
		member: DirectoryRoleOther, clerk: DirectoryRoleOther, bare: DirectoryRoleOther}
	offers("at first", map[Id]string{team.ownerMemberId: DirectoryRoleOwner, member: ""}, billing, auditor)

	verdict, _ := team.propose(team.adminB, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, clerk))
	if !verdict.Accepted() || verdict.Completed() {
		t.Fatalf("a change of the Admins: %v", verdict.Refusal)
	}
	read.state = team.log.State()
	offers("while the Admins change", map[Id]string{team.ownerMemberId: DirectoryRoleOwner, member: DirectoryRoleWaits}, billing, auditor)
}
