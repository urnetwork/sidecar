// An IT admin's and a Network admin's recovery code (config_recovery_ask.go; owner decision 1411) on the test network: they
// ask as somebody with an own role's right does, an Owner or Admin alone approves, and nobody else's rule changes.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The two built-in roles that are protected and count toward no k.
var testAskingRoles = []bridge.MemberRole{bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN}

// The team's AdminSet with these people in role, and nobody else beside its Owner and Admins.
func (self *testConfigTeam) setOf(role bridge.MemberRole, memberIds ...Id) *protocol.AdminSet {
	set := self.adminSet(0)
	for _, memberId := range memberIds {
		switch role {
		case bridge.MemberRole_MEMBER_ROLE_ADMIN:
			set.Admins = append(set.Admins, memberId.Bytes())
		case bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN:
			set.NetworkAdmins = append(set.NetworkAdmins, memberId.Bytes())
		case bridge.MemberRole_MEMBER_ROLE_IT_ADMIN:
			set.ItAdmins = append(set.ItAdmins, memberId.Bytes())
		default:
			self.t.Fatalf("no AdminSet holds %s", role)
		}
	}
	return set
}

// Has the Owner and an Admin sign setOf.
func (self *testRoleRights) becomes(role bridge.MemberRole, memberIds ...Id) {
	self.t.Helper()
	self.signed(bridge.SignedType_SIGNED_ADMIN_SET, self.setOf(role, memberIds...), self.owner, self.adminB)
	for _, memberId := range memberIds {
		if held := self.log.State().Member(memberId).GetRole(); held != role {
			self.t.Fatalf("%s is %s, not %s", memberId, held, role)
		}
	}
}

// Each asks for their first code and for another one, and each counts once two of the Owners and Admins have signed it.
func TestAnItAdminAndANetworkAdminAskForTheirCode(t *testing.T) {
	for _, role := range testAskingRoles {
		net := newTestRoleRights(t)
		net.becomes(role, net.holder.memberId)
		net.asksTwice()
	}
}

// Where one signature is enough, the Owner's is that one and never the person's own.
func TestOneOwnersSignatureGivesAnItAdminsCode(t *testing.T) {
	for _, role := range testAskingRoles {
		net := newTestConfigNet(t)
		net.turnTeamRolesOn()
		memberId, device := net.consentedMember("holder")
		set := &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}}
		if role == bridge.MemberRole_MEMBER_ROLE_IT_ADMIN {
			set.ItAdmins = [][]byte{memberId.Bytes()}
		} else {
			set.NetworkAdmins = [][]byte{memberId.Bytes()}
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, set)
		key := testConfigRecovery(memberId, "holder")
		net.mustRefuse(device, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key), ErrConfigAuthority)
		verdict, proposalId := net.propose(device, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
		if !verdict.Accepted() || verdict.Completed() || net.log.State().CurrentBinding(memberId) != nil {
			t.Fatalf("%s asked: completed %t, %v", role, verdict.Completed(), verdict.Refusal)
		}
		if verdict := net.cosign(device, proposalId); verdict.Accepted() || net.log.State().CurrentBinding(memberId) != nil {
			t.Errorf("%s signs their own code", role)
		}
		if verdict := net.cosign(net.owner, proposalId); !verdict.Completed() || net.log.State().CurrentBinding(memberId) == nil {
			t.Fatalf("%s: the Owner signed: %v", role, verdict.Refusal)
		}
		net.everyReaderAgrees()
	}
}

// Nobody but an Owner or Admin signs it: not the person, by their device, their agent or the code they have, no other IT
// admin or Network admin, and nobody who has every right by an own role. Nor does an Owner make a code for them, and their
// code lets in no device with the signatures of those people alone.
func TestOnlyAnOwnerOrAdminSignsAnItAdminsCode(t *testing.T) {
	for _, role := range testAskingRoles {
		team := newTestConfigTeam(t)
		memberId, holder := team.consentedMember("holder")
		tagId := testConfigId("tag")
		team.withTagOwner(tagId, memberId)
		agent := team.device("holder's agent", Id{})
		team.mustPost(holder, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.admission(agent, []Id{tagId}, false, team.timeMs+30*testConfigDayMs, 0))
		team.turnTeamRolesOn()
		net := &testRoleRights{testOwnerRecovery: &testOwnerRecovery{testConfigTeam: team}, roleId: testConfigId("own role"), holder: holder}
		itId, it := net.person("it admin")
		networkId, network := net.person("network admin")
		managerId, manager := net.person("manager")
		_, plain := net.person("plain")
		set := net.setOf(role, memberId)
		set.ItAdmins, set.NetworkAdmins = append(set.ItAdmins, itId.Bytes()), append(set.NetworkAdmins, networkId.Bytes())
		net.signed(bridge.SignedType_SIGNED_ADMIN_SET, set, net.owner, net.adminB)
		net.give(net.roleId, MemberRightsKnown&^MemberRightBilling, managerId)

		first, second := testConfigRecovery(memberId, "first"), testConfigRecovery(memberId, "second")
		net.signedInVain(bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(first), net.owner, net.adminB)
		if verdict, _ := net.propose(agent, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(first)); verdict.Accepted() {
			t.Errorf("%s: their agent asks", role)
		}
		net.codes("nobody asked", memberId, nil, nil)
		net.signedAsk(holder, first)
		proposalId := net.ask(holder, second)
		others := map[string]testConfigDevice{"the person": holder, "their agent": agent, "an IT admin": it, "a Network admin": network, "somebody with an own role's rights": manager, "a member": plain}
		refuses := func(when string, proposalId []byte) {
			t.Helper()
			for name, device := range others {
				if verdict := net.cosign(device, proposalId); verdict.Accepted() {
					t.Errorf("%s, %s: %s signs", role, when, name)
				}
			}
			if verdict := net.postByRecovery(first, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{Header: net.header(), ProposalId: proposalId}); verdict.Accepted() {
				t.Errorf("%s, %s: the code they have signs", role, when)
			}
		}
		refuses("asked", proposalId)
		if verdict := net.cosign(net.adminB, proposalId); !verdict.Accepted() || verdict.Completed() {
			t.Fatalf("%s: one of two signatures: %v", role, verdict.Refusal)
		}
		refuses("one of two signed", proposalId)
		net.codes("one of two signed", memberId, first.sha256(), second.sha256())

		// the device that the code in effect asks for waits for an Owner's or Admin's signature too, past the wait
		phone := net.device("holder's phone", memberId)
		recovery := net.begin(first, phone)
		refuses("a recovery", recovery)
		net.wait(3 * testConfigDayMs)
		net.staysOut("without a signature", recovery, phone, ErrConfigAuthority)
		if verdict := net.cosign(net.adminC, recovery); !verdict.Accepted() {
			t.Fatalf("%s: an Admin signs the recovery: %v", role, verdict.Refusal)
		}
		net.goesIn("with one", recovery, phone)
		net.foldAll()
	}
}

// Without the team_roles feature nobody may ask, as every release before it has it, and nothing waits. With it they may. A
// code that somebody proposed as an Admin before it, and that waits though they are an IT admin now, waits on until they
// ask themself.
func TestAnItAdminAsksOnceTheRolesAreOn(t *testing.T) {
	for _, role := range testAskingRoles {
		team := newTestConfigTeam(t)
		memberId, holder := team.consentedMember("holder")
		net := &testRoleRights{testOwnerRecovery: &testOwnerRecovery{testConfigTeam: team}, roleId: testConfigId("own role"), holder: holder}
		net.becomes(bridge.MemberRole_MEMBER_ROLE_ADMIN, memberId)
		early, key := testConfigRecovery(memberId, "early"), testConfigRecovery(memberId, "asked")
		earlyId := net.ask(holder, early)
		net.becomes(role, memberId)
		if verdict, _ := net.propose(holder, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key)); verdict.Accepted() || testConfigRefusalClass(verdict.Refusal) != testConfigRefusalClass(ErrConfigAuthority) {
			t.Errorf("%s asks without the feature: %v", role, verdict.Refusal)
		}
		if !net.log.State().codeNeedsTeamRoles(memberId) {
			t.Errorf("%s isn't told what is missing", role)
		}
		net.everyReaderAgrees()
		net.turnTeamRolesOn()
		net.everyReaderAgrees()
		if net.log.State().codeNeedsTeamRoles(memberId) || net.log.State().codeNeedsTeamRoles(net.adminB.memberId) || net.log.State().codeNeedsTeamRoles(net.ownerMemberId) {
			t.Errorf("%s: something is missing with the feature on", role)
		}
		net.codes("the one from before", memberId, nil, early.sha256())
		proposalId := net.ask(holder, key)
		net.codes("asked", memberId, nil, key.sha256())
		if verdict := net.cosign(net.adminB, earlyId); verdict.Accepted() {
			t.Errorf("%s: the one from before is signed", role)
		}
		net.foldAll()
		net.cosign(net.adminB, proposalId)
		if verdict := net.cosign(net.adminC, proposalId); !verdict.Completed() {
			t.Fatalf("%s: %v", role, verdict.Refusal)
		}
		net.codes("signed", memberId, key.sha256(), nil)
		net.foldAll()
	}
}

// An authority whose log lets the member ask for no code yet.
type testRolesOffAuthority struct {
	SidecarAuthority
}

func (self *testRolesOffAuthority) WaitingRecoveryKey(memberId Id) []byte {
	return nil
}

func (self *testRolesOffAuthority) CodeNeedsTeamRoles(memberId Id) bool {
	return true
}

// Where nobody could approve the code yet, its person is told what is missing, and nothing is signed.
func TestACodeThatNobodyCanApproveIsNotSigned(t *testing.T) {
	world, _, _ := newRecoveryBindWorld(t)
	t.Cleanup(world.sidecar.setAuthority(&testRolesOffAuthority{SidecarAuthority: world.sidecar.authority()}))
	rotation, err := world.sidecar.RotateRecovery(context.Background(), false, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrRecoveryBindingRolesOff) || rotation != nil {
		t.Errorf("%+v, %v", rotation, err)
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Errorf("%d statements posted", len(posts))
	}
}

// A Billing admin, an Auditor and a Member bind their code by their own device alone, as before, and ask nobody.
func TestWhoIsNotProtectedBindsTheirCodeAlone(t *testing.T) {
	for _, role := range []bridge.MemberRole{bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN, bridge.MemberRole_MEMBER_ROLE_AUDITOR, bridge.MemberRole_MEMBER_ROLE_MEMBER} {
		net := newTestRoleRights(t)
		memberId := net.holder.memberId
		if role != bridge.MemberRole_MEMBER_ROLE_MEMBER {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{Header: net.header(), MemberId: memberId.Bytes(), Role: role})
		}
		first, second := testConfigRecovery(memberId, "first"), testConfigRecovery(memberId, "second")
		if verdict, _ := net.propose(net.holder, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(first)); verdict.Accepted() {
			t.Errorf("%s asks for a code that is theirs to make", role)
		}
		net.mustPost(net.holder, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(first))
		net.codes("bound", memberId, first.sha256(), nil)
		net.mustPost(net.holder, bridge.SignedType_SIGNED_RECOVERY_REBIND, net.recoveryRebind(second))
		net.codes("bound again", memberId, second.sha256(), nil)
		if net.log.State().codeNeedsTeamRoles(memberId) || len(net.log.State().OpenProposalIds()) != 0 {
			t.Errorf("%s: something waits", role)
		}
		net.foldAll()
	}
}

// An IT admin and a Network admin propose nothing but their own code, whatever their app sends.
func TestAnItAdminProposesTheirOwnCodeAlone(t *testing.T) {
	for _, role := range testAskingRoles {
		net := newTestRoleRights(t)
		memberId := net.holder.memberId
		otherId, other := net.person("other")
		plainId, _ := net.person("plain")
		net.becomes(role, memberId, otherId)
		otherKey := testConfigRecovery(otherId, "other")
		net.signedAsk(other, otherKey)
		letIn := net.device("holder's, let in by the Owner and an Admin", memberId)
		net.signed(bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(letIn, nil, false, 0, 0), net.owner, net.adminB)
		key := testConfigRecovery(memberId, "holder")
		taken, stale := net.recoveryBind(key), net.recoveryBind(key)
		taken.SigningKeySha256, stale.PrevSha256 = otherKey.sha256(), otherKey.sha256()
		for _, test := range []struct {
			name       string
			signer     testConfigDevice
			signedType bridge.SignedType
			body       proto.Message
		}{
			{name: "somebody else's code", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_REBIND, body: net.recoveryRebind(testConfigRecovery(otherId, "other's next"))},
			{name: "an Admin's code", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: net.recoveryBind(testConfigRecovery(net.adminB.memberId, "admin b"))},
			{name: "a member's code", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: net.recoveryBind(testConfigRecovery(plainId, "plain"))},
			{name: "on a device that they never agreed to", signer: letIn, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: net.recoveryBind(key)},
			{name: "another person's key", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: taken},
			{name: "in the place of a code they don't have", signer: net.holder, signedType: bridge.SignedType_SIGNED_RECOVERY_BIND, body: stale},
			{name: "themself as Admin", signer: net.holder, signedType: bridge.SignedType_SIGNED_ADMIN_SET, body: net.setOf(bridge.MemberRole_MEMBER_ROLE_ADMIN, memberId)},
			{name: "rights for themself", signer: net.holder, signedType: bridge.SignedType_SIGNED_ROLE_RIGHTS, body: net.roleRights(net.roleId, MemberRightRead|MemberRightPeople, memberId)},
			{name: "an Admin's removal", signer: net.holder, signedType: bridge.SignedType_SIGNED_MEMBER_REVOKE, body: &bridge.MemberRevoke{Header: net.header(), MemberId: net.adminC.memberId.Bytes()}},
			{name: "an Admin's device", signer: net.holder, signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT, body: net.admission(net.device("admin b's next", net.adminB.memberId), nil, false, 0, 0)},
			{name: "another IT admin's device", signer: net.holder, signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT, body: net.admission(net.device("other's next", otherId), nil, false, 0, 0)},
		} {
			if verdict, _ := net.propose(test.signer, test.signedType, test.body); verdict.Accepted() {
				t.Errorf("%s proposes %s", role, test.name)
			}
		}
		if verdict := net.postByRecovery(otherKey, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, net.longProposal(bridge.SignedType_SIGNED_RECOVERY_REBIND, net.recoveryRebind(testConfigRecovery(otherId, "other's next")))); verdict.Accepted() {
			t.Errorf("%s: a recovery key asks for the next one", role)
		}
		net.signed(bridge.SignedType_SIGNED_SUSPEND, net.suspension(memberId, "holder"), net.owner, net.adminB)
		if verdict, _ := net.propose(net.holder, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key)); verdict.Accepted() {
			t.Errorf("%s asks while suspended", role)
		}
		net.codes("nothing of it", memberId, nil, nil)
		net.foldAll()
	}
}

// What a waiting code of one of the two closes by, and what it doesn't, as TestACodeThatWaitsCloses has it.
func TestAnItAdminsWaitingCodeCloses(t *testing.T) {
	const itAdmin, networkAdmin, admin = bridge.MemberRole_MEMBER_ROLE_IT_ADMIN, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN, bridge.MemberRole_MEMBER_ROLE_ADMIN
	is := func(role bridge.MemberRole) func(net *testRoleRights) {
		return func(net *testRoleRights) { net.becomes(role, net.holder.memberId) }
	}
	then := func(role bridge.MemberRole) func(net *testRoleRights, _ testConfigRecoveryKey) {
		return func(net *testRoleRights, _ testConfigRecoveryKey) { net.becomes(role, net.holder.memberId) }
	}
	for _, test := range []testWaitingCode{
		{name: "an IT admin becomes a Network admin", begin: is(itAdmin), again: true, act: then(networkAdmin)},
		{name: "a Network admin becomes an IT admin", begin: is(networkAdmin), again: true, act: then(itAdmin)},
		{name: "an IT admin becomes an Admin", begin: is(itAdmin), act: then(admin)},
		{name: "an Admin becomes an IT admin", begin: is(admin), counts: true, again: true, act: then(itAdmin)},
		{name: "an IT admin becomes a Member", begin: is(itAdmin), act: func(net *testRoleRights, _ testConfigRecoveryKey) { net.becomes(itAdmin) }},
		{name: "an IT admin gets rights by an own role", begin: is(itAdmin), again: true, act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.give(net.roleId, MemberRightRead|MemberRightPolicy, net.holder.memberId)
		}},
		{name: "an IT admin is suspended", begin: is(itAdmin), act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_SUSPEND, net.suspension(net.holder.memberId, "holder"), net.owner, net.adminB)
		}},
		{name: "a Network admin's device is removed", begin: is(networkAdmin), act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST), net.owner, net.adminB)
		}},
		{name: "an IT admin asks again", begin: is(itAdmin), again: true, act: func(net *testRoleRights, next testConfigRecoveryKey) { net.ask(net.holder, next) }},
		{name: "another IT admin beside them", begin: is(itAdmin), stays: true, act: func(net *testRoleRights, _ testConfigRecoveryKey) {
			net.becomes(itAdmin, net.holder.memberId, testConfigId("bystander"))
		}},
	} {
		test.run(t)
	}
}
