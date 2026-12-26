package sidecar

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only an Owner about whom nothing is open stands as one: not an Admin, a member or a stranger, nor an Owner a proposal
// would remove, demote or suspend while it is open, nor one who is suspended or no Owner any more.
func TestAnOwnerStandsWhileNothingIsOpenAboutThem(t *testing.T) {
	team := newTestConfigTeam(t)
	second, third := testConfigId("second owner"), testConfigId("third owner")
	owners := func(owners ...Id) *protocol.AdminSet {
		adminSet := team.adminSet(0)
		adminSet.Owners = nil
		for _, owner := range owners {
			adminSet.Owners = append(adminSet.Owners, owner.Bytes())
		}
		return adminSet
	}
	stands := func(label string, memberId Id, want bool) {
		t.Helper()
		state := team.log.State()
		if got := state.OwnerStands(memberId, state.TimeMs()); got != want {
			t.Errorf("%s: stands = %t, want %t", label, got, want)
		}
	}
	propose := func(signedType bridge.SignedType, body proto.Message) []byte {
		t.Helper()
		verdict, proposalId := team.propose(team.owner, signedType, body)
		if !verdict.Accepted() || verdict.CompletedProposalId != nil {
			t.Fatalf("the proposal of %s: %v, completed %x", signedType, verdict.Refusal, verdict.CompletedProposalId)
		}
		return proposalId
	}
	complete := func(proposalId []byte) {
		t.Helper()
		if verdict := team.cosign(team.adminB, proposalId); !verdict.Accepted() || verdict.CompletedProposalId == nil {
			t.Fatalf("the cosign: %v", verdict.Refusal)
		}
	}
	stands("the Owner", team.ownerMemberId, true)
	stands("an Admin", team.adminB.memberId, false)
	stands("a stranger", testConfigId("a stranger"), false)
	if (&ConfigState{}).OwnerStands(team.ownerMemberId, 0) {
		t.Error("an empty state names an Owner")
	}

	team.admitMember(team.owner, second, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	team.admitMember(team.owner, third, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	promotion := propose(bridge.SignedType_SIGNED_ADMIN_SET, owners(team.ownerMemberId, second, third))
	stands("a member whose promotion is open", second, false)
	complete(promotion)
	stands("the second Owner", second, true)
	stands("the third Owner", third, true)
	stands("the first Owner beside them", team.ownerMemberId, true)

	demotion := propose(bridge.SignedType_SIGNED_ADMIN_SET, owners(team.ownerMemberId, third))
	stands("an Owner whose demotion is open", second, false)
	stands("an Owner whom it leaves", third, true)
	complete(demotion)
	stands("a demoted Owner", second, false)

	removal := propose(bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: team.header(), MemberId: third.Bytes()})
	stands("an Owner whose removal is open", third, false)
	stands("the other Owner meanwhile", team.ownerMemberId, true)
	// it counts until it lapses
	if state := team.log.State(); !state.OwnerStands(third, state.TimeMs()+(365*24*time.Hour).Milliseconds()) {
		t.Error("a lapsed proposal still counts")
	}
	complete(removal)
	stands("a removed Owner", third, false)
}

// Nor does an Owner whom a proposal would suspend, or who is suspended.
func TestASuspendedOwnerDoesNotStand(t *testing.T) {
	team := newTestConfigTeam(t)
	second := testConfigId("second owner")
	team.admitMember(team.owner, second, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	adminSet := team.adminSet(0)
	adminSet.Owners = append(adminSet.Owners, second.Bytes())
	_, promotionId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet)
	if verdict := team.cosign(team.adminB, promotionId); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	stands := func() bool {
		state := team.log.State()
		return state.OwnerStands(second, state.TimeMs())
	}
	if !stands() {
		t.Fatal("the second Owner does not stand")
	}
	verdict, suspendId := team.propose(team.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: team.header(), Subject: second.Bytes(), SuspendId: aclTestSuspendId("owner"),
	})
	if !verdict.Accepted() || stands() {
		t.Fatalf("while their suspension is open: %v, stands = %t", verdict.Refusal, stands())
	}
	if verdict := team.cosign(team.adminB, suspendId); !verdict.Accepted() || stands() {
		t.Fatalf("suspended: %v, stands = %t", verdict.Refusal, stands())
	}
}
