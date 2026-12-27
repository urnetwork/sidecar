// The management rights of a network's own roles (config_rights.go) and what takes an Owner's signature (config_owner.go),
// on the test network: who gives a right, what each one lets its holder do, who is protected by one, and who makes or takes
// an Owner.

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A RoleRights at the tip, written against the role's row as it stands.
func (self *testConfigNet) roleRights(roleId Id, rights MemberRights, memberIds ...Id) *bridge.RoleRights {
	body := &bridge.RoleRights{
		Header: self.header(), RoleId: roleId.Bytes(), Rights: uint32(rights), ReplacesAt: configRoleRightsRowAt(self.log.State().roleRights[roleId]),
	}
	slices.SortFunc(memberIds, Id.Cmp)
	for _, memberId := range memberIds {
		body.MemberIds = append(body.MemberIds, memberId.Bytes())
	}
	return body
}

// A Team with team_roles on, and the people that a holder's acts are tried on.
type testRoleRights struct {
	*testOwnerRecovery
	roleId Id
	holder testConfigDevice
}

func newTestRoleRights(t testing.TB) *testRoleRights {
	team := newTestConfigTeam(t)
	team.turnTeamRolesOn()
	_, holder := team.consentedMember("holder")
	return &testRoleRights{testOwnerRecovery: &testOwnerRecovery{testConfigTeam: team}, roleId: testConfigId("own role"), holder: holder}
}

// Has the Owner and an Admin give the role these rights and holders.
func (self *testRoleRights) give(roleId Id, rights MemberRights, memberIds ...Id) {
	self.t.Helper()
	self.signed(bridge.SignedType_SIGNED_ROLE_RIGHTS, self.roleRights(roleId, rights, memberIds...), self.owner, self.adminB)
}

func (self *testRoleRights) person(label string) (Id, testConfigDevice) {
	self.t.Helper()
	return self.consentedMember(label)
}

// Only people with a built-in role that holds the right give it, k of them, and none of those it changes.
func TestWhoGivesAnOwnRolesRights(t *testing.T) {
	team := newTestConfigTeam(t)
	net := &testRoleRights{testOwnerRecovery: &testOwnerRecovery{testConfigTeam: team}, roleId: testConfigId("own role")}
	_, net.holder = net.consentedMember("holder")
	policy := MemberRightRead | MemberRightPolicy
	net.signedInVain(bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, policy, net.holder.memberId), net.owner, net.adminB)
	net.turnTeamRolesOn()

	// one signature, a holder's own, and one with every right by an own role
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, policy, net.holder.memberId), ErrConfigAuthority)
	net.mustRefuse(net.holder, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, policy, net.holder.memberId), ErrConfigAuthority)
	net.signedInVain(bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, policy, net.adminB.memberId), net.adminB, net.adminC)
	net.signedInVain(bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, policy, net.adminB.memberId, net.holder.memberId), net.adminC, net.adminB)

	net.signed(bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, policy, net.holder.memberId), net.adminB, net.adminC)
	if rights := net.log.State().Rights(net.holder.memberId); rights != policy {
		t.Fatalf("the holder's rights: %v", rights.Names())
	}
	net.everyReaderAgrees()

	// billing takes an Owner among them: two Admins' stays open, and the Owner's hand completes it
	billing := testConfigId("billing role")
	proposed, proposalId := net.propose(net.adminB, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(billing, MemberRightRead|MemberRightBilling, net.holder.memberId))
	if !proposed.Accepted() || proposed.Completed() {
		t.Fatalf("an Admin's proposal of billing: %v", proposed.Refusal)
	}
	if verdict := net.cosign(net.adminC, proposalId); !verdict.Accepted() || verdict.Completed() || net.log.State().Rights(net.holder.memberId).Has(MemberRightBilling) {
		t.Fatalf("two Admins give billing: %v", verdict.Refusal)
	}
	if verdict := net.cosign(net.owner, proposalId); !verdict.Completed() || !net.log.State().Rights(net.holder.memberId).Has(MemberRightBilling) {
		t.Fatalf("an Owner beside two Admins: %v", verdict.Refusal)
	}

	// with every right there is, by an own role, a person's hand counts for nothing here
	other, _ := net.person("other")
	net.give(net.roleId, MemberRightsKnown, net.holder.memberId)
	net.signedInVain(bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(testConfigId("third role"), policy, other), net.adminB, net.holder)
	net.signedInVain(bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(testConfigId("third role"), policy, other), net.holder, net.adminB)
	net.signedInVain(bridge.SignedType_SIGNED_ADMIN_SET, net.adminSet(0, net.holder.memberId), net.holder, net.adminB)

	// nor does a recovery key's, whoever's
	key := testConfigRecovery(net.adminB.memberId, "admin b")
	net.signed(bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key), net.adminB, net.owner)
	if verdict := net.postByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, net.longProposal(bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(testConfigId("third role"), policy, other))); verdict.Accepted() {
		t.Error("a recovery key proposes a right")
	}
	net.foldAll()
	if rights := net.log.State().Rights(net.holder.memberId); rights != MemberRightsKnown {
		t.Errorf("the holder's rights after a base: %v", rights.Names())
	}
}

// What one right lets its holder's device do alone, before it is given, with it and once it is taken.
func TestAnOwnRolesRightDoesWhatItSays(t *testing.T) {
	member, auditor, billingAdmin := bridge.MemberRole_MEMBER_ROLE_MEMBER, bridge.MemberRole_MEMBER_ROLE_AUDITOR, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN
	admit := func(net *testRoleRights, memberId Id, role bridge.MemberRole) (bridge.SignedType, proto.Message) {
		return bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{Header: net.header(), MemberId: memberId.Bytes(), Role: role}
	}
	// each act makes the people it is about, as the Owner and an Admin, and answers what the holder signs
	acts := []struct {
		name string
		by   MemberRights
		act  func(net *testRoleRights, label string) (bridge.SignedType, proto.Message)
	}{
		{name: "a person's second device", by: MemberRightDevices, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			memberId, _ := net.person(label)
			return bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device(label+" second", memberId), nil, false, 0, 0)
		}},
		{name: "a new person's first device", by: MemberRightDevices | MemberRightPeople, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			net.admitMember(net.owner, testConfigId(label), member)
			return bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device(label+" first", testConfigId(label)), nil, false, 0, 0)
		}},
		{name: "an auditor's first device", by: MemberRightDevices, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			net.admitMember(net.owner, testConfigId(label), auditor)
			return bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device(label+" first", testConfigId(label)), nil, false, 0, 0)
		}},
		{name: "a device in place of a removed one", by: MemberRightDevices, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			memberId, first := net.person(label)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
			return bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device(label+" next", memberId), nil, false, 0, 0)
		}},
		{name: "an Admin's device", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			return bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device(label, net.adminC.memberId), nil, false, 0, 0)
		}},
		{name: "the device of one who may read", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			memberId, _ := net.person(label)
			net.give(testConfigId(label+" role"), MemberRightRead, memberId)
			return bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device(label+" second", memberId), nil, false, 0, 0)
		}},
		{name: "the device of one with billing", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			memberId, _ := net.person(label)
			net.give(testConfigId(label+" role"), MemberRightRead|MemberRightBilling, memberId)
			return bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device(label+" second", memberId), nil, false, 0, 0)
		}},
		{name: "a new person", by: MemberRightPeople, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			return admit(net, testConfigId(label), member)
		}},
		{name: "a new auditor", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			return admit(net, testConfigId(label), auditor)
		}},
		{name: "a new billing admin", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			return admit(net, testConfigId(label), billingAdmin)
		}},
		{name: "another role for a person", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			memberId, _ := net.person(label)
			return admit(net, memberId, auditor)
		}},
		{name: "another role for themself", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			return admit(net, net.holder.memberId, auditor)
		}},
		{name: "a person's removal", by: MemberRightPeople, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			memberId, _ := net.person(label)
			return bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: memberId.Bytes()}
		}},
		{name: "the removal of one with keys", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			memberId, _ := net.person(label)
			net.give(testConfigId(label+" role"), MemberRightRead|MemberRightKeys, memberId)
			return bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: memberId.Bytes()}
		}},
		{name: "an Admin's removal", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			return bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.adminC.memberId.Bytes()}
		}},
		{name: "a removal of a person's device", by: MemberRightDevices, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			_, first := net.person(label)
			return bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(first, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)
		}},
		{name: "a removal of an Admin's device", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			return bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.adminC, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)
		}},
		{name: "a right for another", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			memberId, _ := net.person(label)
			return bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(testConfigId(label+" role"), MemberRightRead, memberId)
		}},
		{name: "the network's admins", by: 0, act: func(net *testRoleRights, label string) (bridge.SignedType, proto.Message) {
			return bridge.SignedType_SIGNED_ADMIN_SET, net.adminSet(0, net.holder.memberId)
		}},
	}
	for _, right := range []MemberRights{MemberRightRead, MemberRightPolicy, MemberRightDevices, MemberRightPeople, MemberRightKeys, MemberRightBilling} {
		net := newTestRoleRights(t)
		try := func(when string, rights MemberRights) {
			for _, act := range acts {
				signedType, body := act.act(net, act.name+", "+when)
				if verdict := net.post(net.holder, signedType, body); verdict.Accepted() != (rights&act.by != 0) {
					t.Errorf("%v %s: %s: %v", right.Names(), when, act.name, verdict.Refusal)
				} else if !verdict.Accepted() && !errors.Is(verdict.Refusal, ErrConfigAuthority) {
					t.Errorf("%v %s: %s is refused for something else: %v", right.Names(), when, act.name, verdict.Refusal)
				}
			}
		}
		if right == MemberRightRead {
			try("before", 0)
		}
		net.give(net.roleId, MemberRightRead|right, net.holder.memberId)
		try("with it", right)
		net.foldAll()
		net.give(net.roleId, 0)
		if rights := net.log.State().Rights(net.holder.memberId); rights != 0 {
			t.Errorf("rights that were taken: %v", rights.Names())
		}
		try("after it", 0)
		net.everyReaderAgrees()
	}
}

// A RoleRights is about the row its signers read: one that waited while the role changed gives nothing, and neither does
// one about a person who left meanwhile. Who comes back holds nothing of before.
func TestAnOldRoleRightsGivesNothing(t *testing.T) {
	net := newTestRoleRights(t)
	first, second := MemberRightRead|MemberRightDevices, MemberRightRead|MemberRightPolicy
	_, waiting := net.propose(net.adminB, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, first, net.holder.memberId))
	net.give(net.roleId, second, net.holder.memberId)
	if verdict := net.cosign(net.adminC, waiting); verdict.Completed() {
		t.Error("a change written before another one of the same role")
	}
	if rights := net.log.State().Rights(net.holder.memberId); rights != second {
		t.Errorf("the role's rights: %v", rights.Names())
	}
	net.give(net.roleId, 0)
	stale := net.roleRights(net.roleId, first, net.holder.memberId)
	stale.ReplacesAt = 0
	net.signedInVain(bridge.SignedType_SIGNED_ROLE_RIGHTS, stale, net.adminB, net.adminC)

	other, _ := net.person("other")
	net.give(net.roleId, second, net.holder.memberId)
	_, waiting = net.propose(net.adminB, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(testConfigId("second role"), first, net.holder.memberId, other))
	net.signed(bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: net.holder.memberId.Bytes()}, net.adminB, net.adminC)
	if row := net.log.State().roleRights[net.roleId]; row.GetRights() != 0 || len(row.GetMemberIds()) != 0 {
		t.Errorf("the role once its only holder left: %+v", row)
	}
	if verdict := net.cosign(net.adminC, waiting); verdict.Completed() || net.log.State().GivenRights(other) != 0 {
		t.Error("a change that names one who left")
	}
	net.foldAll()

	// a right that no version here knows, one without read, and rights that nobody holds
	for _, change := range []struct {
		label     string
		rights    MemberRights
		memberIds []Id
	}{
		{label: "an unknown right", rights: MemberRightRead | 64, memberIds: []Id{other}},
		{label: "no read beside it", rights: MemberRightDevices, memberIds: []Id{other}},
		{label: "rights of nobody", rights: MemberRightRead, memberIds: nil},
		{label: "nothing to change", rights: 0, memberIds: nil},
		{label: "one who isn't here", rights: MemberRightRead, memberIds: []Id{testConfigId("nobody")}},
	} {
		verdict, proposalId := net.propose(net.owner, bridge.SignedType_SIGNED_ROLE_RIGHTS, net.roleRights(net.roleId, change.rights, change.memberIds...))
		if verdict.Accepted() {
			verdict = net.cosign(net.adminB, proposalId)
		}
		if verdict.Completed() {
			t.Errorf("%s is taken", change.label)
		}
	}
	net.everyReaderAgrees()
}

// While a Team has an Owner, nobody becomes one or stops being one without an Owner's signature, which is never that of
// the person it is about, so the last one stays. Billing admin is an Owner's to give and to take too.
func TestAnOwnerIsMadeAndTakenByAnOwner(t *testing.T) {
	for _, on := range []bool{false, true} {
		net := &testOwnerRecovery{testConfigTeam: newTestConfigTeam(t)}
		// a third Admin, whom the others would make an Owner
		_, adminD := net.consentedMember("admin d")
		net.signed(bridge.SignedType_SIGNED_ADMIN_SET, net.adminSet(0, adminD.memberId), net.owner, net.adminB)
		if on {
			net.turnTeamRolesOn()
		}
		set := func(ownerIds ...Id) *protocol.AdminSet {
			body := &protocol.AdminSet{Header: net.header()}
			for _, memberId := range []Id{net.ownerMemberId, net.adminB.memberId, net.adminC.memberId, adminD.memberId} {
				if slices.Contains(ownerIds, memberId) {
					body.Owners = append(body.Owners, memberId.Bytes())
				} else {
					body.Admins = append(body.Admins, memberId.Bytes())
				}
			}
			return body
		}
		// what the log refuses with the feature on, whoever keeps the log refuses without it
		inVain := func(what string, signedType bridge.SignedType, body proto.Message) {
			t.Helper()
			proposed, proposalId := net.propose(net.adminC, signedType, body)
			if !proposed.Accepted() || proposed.Completed() {
				t.Fatalf("on %t: %s, proposed: completed %t, %v", on, what, proposed.Completed(), proposed.Refusal)
			}
			cosign := &protocol.AuthorityCosign{Header: net.header(), ProposalId: proposalId}
			if !on {
				if err := net.log.State().CheckOwnerSigned(net.sign(net.adminB, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, cosign), net.timeMs+1000); !errors.Is(err, ErrConfigNeedsOwner) {
					t.Errorf("%s before team_roles: %v", what, err)
				}
				return
			}
			if verdict := net.post(net.adminB, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, cosign); verdict.Completed() {
				t.Errorf("%s takes effect", what)
			}
		}
		inVain("two Admins' new Owner", bridge.SignedType_SIGNED_ADMIN_SET, set(net.ownerMemberId, adminD.memberId))
		inVain("two Admins' other Owner", bridge.SignedType_SIGNED_ADMIN_SET, set(adminD.memberId))
		inVain("two Admins' other role for the Owner", bridge.SignedType_SIGNED_MEMBER_ADMIT,
			&protocol.MemberAdmit{Header: net.header(), MemberId: net.ownerMemberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER})
		inVain("two Admins' removal of the Owner", bridge.SignedType_SIGNED_MEMBER_REVOKE,
			&bridge.MemberRevoke{Header: net.header(), MemberId: net.ownerMemberId.Bytes()})
		if role := net.log.State().Member(net.ownerMemberId).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_OWNER {
			t.Fatalf("on %t: the Owner is %s", on, role)
		}
		if !on {
			continue
		}
		// the last Owner's own hand in it counts for nothing, whoever signs beside them
		proposed, proposalId := net.propose(net.adminC, bridge.SignedType_SIGNED_ADMIN_SET, set(adminD.memberId))
		if !proposed.Accepted() || net.cosign(net.owner, proposalId).Completed() || net.cosign(net.adminB, proposalId).Completed() {
			t.Errorf("the last Owner leaves: %v", proposed.Refusal)
		}

		person, _ := net.consentedMember("person")
		role := func(role bridge.MemberRole) *protocol.MemberAdmit {
			return &protocol.MemberAdmit{Header: net.header(), MemberId: person.Bytes(), Role: role}
		}
		net.mustRefuse(net.adminB, bridge.SignedType_SIGNED_MEMBER_ADMIT, role(bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN), ErrConfigNeedsOwner)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, role(bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN))
		net.mustRefuse(net.adminB, bridge.SignedType_SIGNED_MEMBER_ADMIT, role(bridge.MemberRole_MEMBER_ROLE_MEMBER), ErrConfigNeedsOwner)

		// nobody without a device of their own becomes an Owner: whoever lets the first one in under the name would be it
		empty := testConfigId("no device yet")
		net.admitMember(net.owner, empty, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		withEmpty := set(net.ownerMemberId)
		withEmpty.Owners = append(withEmpty.Owners, empty.Bytes())
		proposed, proposalId = net.propose(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, withEmpty)
		if verdict := net.cosign(net.adminB, proposalId); !proposed.Accepted() || !errors.Is(verdict.Refusal, ErrConfigRule) {
			t.Errorf("an Owner without a device: %v, %v", proposed.Refusal, verdict.Refusal)
		}

		net.signed(bridge.SignedType_SIGNED_ADMIN_SET, set(net.ownerMemberId, adminD.memberId), net.owner, net.adminB)
		net.signed(bridge.SignedType_SIGNED_ADMIN_SET, set(adminD.memberId), net.adminC, adminD)
		if role := net.log.State().Member(net.ownerMemberId).GetRole(); role != bridge.MemberRole_MEMBER_ROLE_ADMIN {
			t.Errorf("an Owner whom another Owner took the role: %s", role)
		}
		net.everyReaderAgrees()
	}
}
