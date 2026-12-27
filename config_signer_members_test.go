//go:build !ios_extension

// Whose signatures a statement and an activation rest on, which api asks of nobody it suspended (config_signer_members.go;
// DESIGN §7.10); and what a team of three at two signatures can still sign as its admins go (owner decision 1446).

package sidecar

import (
	"bytes"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testConfigSameMembers(got []Id, want ...Id) bool {
	if len(got) != len(want) {
		return false
	}
	return !slices.ContainsFunc(want, func(memberId Id) bool { return !slices.Contains(got, memberId) })
}

// A statement rests on its signer's member; a cosign on everybody's who signed the proposal before too, once each; a
// recovery key's on its own member's. Bytes that say nothing rest on nobody.
func TestWhoseSignaturesAStatementRestsOn(t *testing.T) {
	team := newTestConfigTeam(t)
	state := func() *ConfigState { return team.log.State() }
	revokeC := func() *bridge.MemberRevoke {
		return &bridge.MemberRevoke{Header: team.header(), MemberId: team.adminC.memberId.Bytes()}
	}
	if got := state().SignatureMemberIds(team.sign(team.adminB, bridge.SignedType_SIGNED_MEMBER_REVOKE, revokeC())); !testConfigSameMembers(got, team.adminB.memberId) {
		t.Errorf("b's own statement rests on %v", got)
	}
	verdict, proposalId := team.propose(team.adminB, bridge.SignedType_SIGNED_MEMBER_REVOKE, revokeC())
	if !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if got := state().ProposalMemberIds(proposalId); !testConfigSameMembers(got, team.adminB.memberId) {
		t.Errorf("b's proposal rests on %v", got)
	}
	cosignOf := func(proposalId []byte) *protocol.AuthorityCosign {
		return &protocol.AuthorityCosign{Header: team.header(), ProposalId: proposalId}
	}
	if got := state().SignatureMemberIds(team.sign(team.owner, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, cosignOf(proposalId))); !testConfigSameMembers(got, team.adminB.memberId, team.ownerMemberId) {
		t.Errorf("the owner's cosign of b's proposal rests on %v", got)
	}
	if got := state().SignatureMemberIds(team.sign(team.adminB, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, cosignOf(proposalId))); !testConfigSameMembers(got, team.adminB.memberId) {
		t.Errorf("b's cosign of b's proposal rests on %v", got)
	}
	unknown := bytes.Repeat([]byte{7}, 32)
	if got := state().SignatureMemberIds(team.sign(team.owner, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, cosignOf(unknown))); !testConfigSameMembers(got, team.ownerMemberId) {
		t.Errorf("a cosign of no proposal rests on %v", got)
	}
	key := testConfigRecovery(team.adminB.memberId, "b's own code")
	if got := state().SignatureMemberIds(team.signByRecovery(key, bridge.SignedType_SIGNED_MEMBER_REVOKE, revokeC())); !testConfigSameMembers(got, team.adminB.memberId) {
		t.Errorf("the statement b's code signs rests on %v", got)
	}
	if got := state().ProposalMemberIds(unknown); len(got) != 0 {
		t.Errorf("no proposal rests on %v", got)
	}
	if got := state().ProposalMemberIds([]byte{1}); len(got) != 0 {
		t.Errorf("an id of another length rests on %v", got)
	}
	for _, signed := range [][]byte{nil, {0xff}} {
		if got := state().SignatureMemberIds(signed); len(got) != 0 {
			t.Errorf("bytes that say nothing rest on %v", got)
		}
	}
}

// Three admins at two signatures. Where b signs c's end before b goes, the end takes effect with the owner's cosign,
// though b has left since, the team comes down to one signature and the owner signs b's end alone. Where nobody signed,
// one Owner is left whom no statement of the admins takes, their device and their own code count as one, and the team's
// other statements go on.
func TestWhatIsLeftToSignOnceAdminsGo(t *testing.T) {
	revoke := func(team *testConfigTeam, memberId Id) *bridge.MemberRevoke {
		return &bridge.MemberRevoke{Header: team.header(), MemberId: memberId.Bytes()}
	}

	signed := newTestConfigTeam(t)
	verdict, proposalId := signed.propose(signed.adminB, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(signed, signed.adminC.memberId))
	if !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	if verdict := signed.cosign(signed.owner, proposalId); !verdict.Accepted() || !bytes.Equal(verdict.CompletedProposalId, proposalId) {
		t.Fatalf("the owner's cosign of c's end: %v", verdict.Refusal)
	}
	if k, n := signed.log.State().Threshold(); k != 1 || n != 2 {
		t.Fatalf("with c's end signed: k %d of n %d", k, n)
	}
	signed.mustPost(signed.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(signed, signed.adminB.memberId))
	if k, n := signed.log.State().Threshold(); k != 1 || n != 1 {
		t.Fatalf("with both ends signed: k %d of n %d", k, n)
	}

	unsigned := newTestConfigTeam(t)
	key := testConfigRecovery(unsigned.ownerMemberId, "the owner's own code")
	_, bindId := unsigned.propose(unsigned.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, unsigned.recoveryBind(key))
	if verdict := unsigned.cosign(unsigned.adminB, bindId); !verdict.Accepted() || verdict.CompletedProposalId == nil {
		t.Fatalf("the owner's own code: %v", verdict.Refusal)
	}
	for _, gone := range []Id{unsigned.adminB.memberId, unsigned.adminC.memberId} {
		unsigned.mustRefuse(unsigned.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(unsigned, gone), ErrConfigAuthority)
		_, proposalId := unsigned.propose(unsigned.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, revoke(unsigned, gone))
		verdict := unsigned.postByRecovery(key, bridge.SignedType_SIGNED_AUTHORITY_COSIGN,
			&protocol.AuthorityCosign{Header: unsigned.header(), ProposalId: proposalId})
		if verdict.Accepted() && verdict.CompletedProposalId != nil {
			t.Error("the owner's device and code signed an end as two")
		}
		if row := unsigned.log.State().Member(gone); row == nil {
			t.Error("one signature ended an admin")
		}
	}
	if k, n := unsigned.log.State().Threshold(); k != 2 || n != 3 {
		t.Errorf("with nothing signed: k %d of n %d", k, n)
	}
	// one member of the team more, which takes one admission signer
	memberX := testConfigId("x")
	unsigned.admitMember(unsigned.owner, memberX, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if unsigned.log.State().Member(memberX) == nil {
		t.Error("the team takes no member any more")
	}
	unsigned.mustRefuse(unsigned.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: unsigned.header(), Owners: [][]byte{unsigned.ownerMemberId.Bytes()}, Admins: [][]byte{memberX.Bytes()},
	}, ErrConfigAuthority)
}
