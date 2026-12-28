//go:build !ios_extension && !sidecar_http

// A member's role change and its cosigns on the test network and the act harness: which statement gives each role and
// how many admins sign it, what is refused before anything is signed, and at k = 2 the proposal another admin's device
// reads, cosigns once, and only while it does what the person was shown.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	testRoleOwner        = bridge.MemberRole_MEMBER_ROLE_OWNER
	testRoleAdmin        = bridge.MemberRole_MEMBER_ROLE_ADMIN
	testRoleNetworkAdmin = bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN
	testRoleBilling      = bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN
	testRoleAuditor      = bridge.MemberRole_MEMBER_ROLE_AUDITOR
	testRoleMember       = bridge.MemberRole_MEMBER_ROLE_MEMBER
)

// Signs the plan's statement on the test network as signer does it: alone, or proposed and cosigned by cosigner.
func mustLandTestMemberRole(t *testing.T, net *testConfigNet, plan *MemberRolePlan, signer testConfigDevice, cosigner testConfigDevice) {
	t.Helper()
	statement := proto.Clone(plan.statement)
	switch body := statement.(type) {
	case *protocol.AdminSet:
		body.Header = net.header()
	case *protocol.MemberAdmit:
		body.Header = net.header()
	}
	if plan.Signatures == 1 {
		net.mustPost(signer, plan.signedType, statement)
		return
	}
	verdict, proposalId := net.propose(signer, plan.signedType, statement)
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	if verdict := net.cosign(cosigner, proposalId); verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
}

// Each role's statement lands where its plan says, by as many signatures as the plan asks: in a team of one Owner by
// the Owner alone, and from three admins on by two.
func TestMemberRolePlansLandTheirRoles(t *testing.T) {
	net := newTestConfigNet(t)
	member := testConfigId("cleo")
	net.admitMember(net.owner, member, testRoleMember)
	for _, step := range []struct {
		role     bridge.MemberRole
		adminSet bool
	}{
		{role: testRoleAuditor}, {role: testRoleBilling}, {role: testRoleNetworkAdmin, adminSet: true},
		{role: testRoleAdmin, adminSet: true}, {role: testRoleOwner, adminSet: true}, {role: testRoleAuditor, adminSet: true},
		{role: testRoleMember},
	} {
		plan, err := net.log.State().MemberRolePlan(net.owner.sidecarId, member, step.role)
		if err != nil {
			t.Fatalf("%s: %v", step.role, err)
		}
		if plan.Signatures != 1 || plan.AdminSet != step.adminSet || plan.NewRole != step.role {
			t.Errorf("%s: %d signatures, admin set %t", step.role, plan.Signatures, plan.AdminSet)
		}
		mustLandTestMemberRole(t, net, plan, net.owner, testConfigDevice{})
		state := net.log.State()
		if role := state.Member(member).GetRole(); role != step.role {
			t.Errorf("the log signs %s, want %s", role, step.role)
		}
		if k, n := state.Threshold(); k != plan.AdminThreshold || n != plan.AdminCount {
			t.Errorf("%s leaves %d of %d admins, planned %d of %d", step.role, k, n, plan.AdminThreshold, plan.AdminCount)
		}
	}

	team := newTestConfigTeam(t)
	team.admitMember(team.owner, member, testRoleMember)
	for _, role := range []bridge.MemberRole{testRoleAdmin, testRoleAuditor} {
		plan, err := team.log.State().MemberRolePlan(team.owner.sidecarId, member, role)
		if err != nil || plan.Signatures != 2 || !plan.AdminSet {
			t.Fatalf("%s among three admins: %+v, %v", role, plan, err)
		}
		mustLandTestMemberRole(t, team.testConfigNet, plan, team.owner, team.adminB)
		if got := team.log.State().Member(member).GetRole(); got != role {
			t.Errorf("the log signs %s, want %s", got, role)
		}
	}
}

// What no signature could finish, or what is not this signer's to change, is refused with its reason.
func TestMemberRoleRefusals(t *testing.T) {
	team := newTestConfigTeam(t)
	member, device := team.consentedMember("cleo")
	owner, adminB := team.owner, team.adminB
	for _, refusal := range []struct {
		signer Id
		member Id
		role   bridge.MemberRole
		want   error
	}{
		{signer: owner.sidecarId, member: testConfigId("nobody"), role: testRoleAuditor, want: ErrMemberPlanNoMember},
		{signer: owner.sidecarId, member: member, role: bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED, want: ErrMemberRoleUnknown},
		{signer: owner.sidecarId, member: member, role: bridge.MemberRole(99), want: ErrMemberRoleUnknown},
		{signer: owner.sidecarId, member: member, role: testRoleMember, want: ErrMemberRoleSame},
		{signer: device.sidecarId, member: adminB.memberId, role: testRoleMember, want: ErrMemberRoleSigner},
		{signer: testConfigId("no device"), member: member, role: testRoleAuditor, want: ErrMemberRoleSigner},
		{signer: adminB.sidecarId, member: member, role: testRoleNetworkAdmin, want: ErrMemberRoleOwner},
		{signer: adminB.sidecarId, member: owner.memberId, role: testRoleMember, want: ErrMemberRoleOwner},
		{signer: owner.sidecarId, member: owner.memberId, role: testRoleMember, want: ErrMemberRoleSelf},
	} {
		if plan, err := team.log.State().MemberRolePlan(refusal.signer, refusal.member, refusal.role); !errors.Is(err, refusal.want) {
			t.Errorf("%s for %s: %+v, %v, want %v", refusal.role, refusal.member, plan, err, refusal.want)
		}
	}
	// an Admin's device changes the roles that are no admin's
	if plan, err := team.log.State().MemberRolePlan(adminB.sidecarId, member, testRoleBilling); err != nil || plan.Signatures != 1 || plan.AdminSet {
		t.Errorf("an Admin makes a Billing admin: %+v, %v", plan, err)
	}
	// k of all three leaves too few others to change one of them
	verdict, proposalId := team.propose(owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(3))
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	if _, err := team.log.State().MemberRolePlan(owner.sidecarId, member, testRoleAdmin); !errors.Is(err, ErrMemberRolePending) {
		t.Errorf("a second change to the admins while one waits: %v", err)
	}
	if verdict := team.cosign(adminB, proposalId); verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	if _, err := team.log.State().MemberRolePlan(owner.sidecarId, adminB.memberId, testRoleMember); !errors.Is(err, ErrMemberRoleSigners) {
		t.Errorf("an Admin of three, all of whom sign: %v", err)
	}
	// a threshold set by hand stands
	if plan, err := team.log.State().MemberRolePlan(owner.sidecarId, member, testRoleAdmin); err != nil || plan.Signatures != 3 || plan.AdminThreshold != 3 {
		t.Errorf("a fourth admin under k = 3: %+v, %v", plan, err)
	}
}

// The act harness's sidecar as device of the network.
func newTestMemberRoleSidecar(t *testing.T, net *testConfigNet, device testConfigDevice) (*Sidecar, *testMemberRemoveAuthority, *testDeltaApi) {
	t.Helper()
	sidecar, authority, deltaApi, _ := newTestMemberRemoveSidecar(t, net)
	sidecar.stateLock.Lock()
	sidecar.identity.SidecarId = device.sidecarId
	sidecar.stateLock.Unlock()
	return sidecar, authority, deltaApi
}

// The one statement posted, and its type.
func postedTestStatement(t *testing.T, deltaApi *testDeltaApi) (*bridge.Signed, bridge.SignedType) {
	t.Helper()
	posts := deltaApi.postsSoFar()
	signed := &bridge.Signed{}
	if len(posts) != 1 || proto.Unmarshal(posts[0], signed) != nil {
		t.Fatalf("posted %d statements", len(posts))
	}
	return signed, bridge.SignedType(signed.GetType())
}

// The act signs on a person's confirmation alone, under the presence check where the log covers it, and once.
func TestChangeMemberRoleSignsOneStatement(t *testing.T) {
	net := newTestConfigNet(t)
	member, _ := net.consentedMember("cleo")
	ctx := context.Background()
	sidecar, authority, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if _, err := sidecar.ChangeMemberRole(ctx, &MemberRoleArgs{MemberId: member, Role: testRoleAuditor, Origin: origin}); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin, err)
		}
	}
	authority.edit(func() {
		authority.liveKeys = []*bridge.KeyRow{{}}
		authority.covered = map[bridge.SignedType]bool{bridge.SignedType_SIGNED_ADMIN_SET: true}
	})
	if _, err := sidecar.ChangeMemberRole(ctx, &MemberRoleArgs{MemberId: member, Role: testRoleAdmin, Origin: SidecarActConfirmed}); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("an AdminSet with no presence check: %v", err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted by refused calls", len(posts))
	}
	change, err := sidecar.ChangeMemberRole(ctx, &MemberRoleArgs{MemberId: member, Role: testRoleAuditor, Origin: SidecarActConfirmed})
	if err != nil || change.Entry == nil || change.Pending || change.ProposalId != nil {
		t.Fatalf("the change: %+v, %v", change, err)
	}
	signed, signedType := postedTestStatement(t, deltaApi)
	admit := &protocol.MemberAdmit{}
	postedBody(t, signed, admit)
	if signedType != bridge.SignedType_SIGNED_MEMBER_ADMIT || !bytes.Equal(admit.GetMemberId(), member.Bytes()) || admit.GetRole() != testRoleAuditor {
		t.Errorf("posted %s %v", signedType, admit)
	}
}

// At k = 2 the change is a proposal of the whole AdminSet, which names the other admins as they stand; another admin's
// device reads what it does, signs it once and only for what it was shown, and the one who proposed it can't.
func TestMemberRoleProposalIsCosignedAsShown(t *testing.T) {
	team := newTestConfigTeam(t)
	member, _ := team.consentedMember("cleo")
	ctx := context.Background()
	proposer, _, deltaApi := newTestMemberRoleSidecar(t, team.testConfigNet, team.owner)
	change, err := proposer.ChangeMemberRole(ctx, &MemberRoleArgs{MemberId: member, Role: testRoleAdmin, Origin: SidecarActConfirmed})
	if err != nil || change.Entry != nil || len(change.ProposalId) != 32 {
		t.Fatalf("the change: %+v, %v", change, err)
	}
	signed, signedType := postedTestStatement(t, deltaApi)
	proposal := &protocol.AuthorityProposal{}
	postedBody(t, signed, proposal)
	adminSet := &protocol.AdminSet{}
	if signedType != bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL || bridge.SignedType(proposal.GetStatementType()) != bridge.SignedType_SIGNED_ADMIN_SET ||
		proto.Unmarshal(proposal.GetStatement(), adminSet) != nil || len(adminSet.GetOwners()) != 1 || len(adminSet.GetAdmins()) != 3 {
		t.Fatalf("posted %s of %d: %v", signedType, proposal.GetStatementType(), adminSet)
	}

	adminSet.Header = team.header()
	verdict, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet)
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	shown := func(device testConfigDevice) (*Sidecar, *testMemberRemoveAuthority, *testDeltaApi, *MemberProposal) {
		sidecar, authority, deltaApi := newTestMemberRoleSidecar(t, team.testConfigNet, device)
		proposals, err := sidecar.MemberProposals()
		if err != nil || len(proposals) != 1 || !bytes.Equal(proposals[0].ProposalId, proposalId) {
			t.Fatalf("the open changes: %+v, %v", proposals, err)
		}
		return sidecar, authority, deltaApi, proposals[0]
	}
	mine, _, _, own := shown(team.owner)
	if own.MaySign || !slices.Equal(own.SignedBy, []Id{team.ownerMemberId}) {
		t.Errorf("the proposer's own view: %+v", own)
	}
	if _, err := mine.CosignMemberProposal(ctx, &MemberCosignArgs{ProposalId: proposalId, Effect: own.Effect, Origin: SidecarActConfirmed}); !errors.Is(err, ErrMemberProposalSigner) {
		t.Errorf("the proposer signs twice: %v", err)
	}
	other, _, otherApi, read := shown(team.adminB)
	if !read.MaySign || !read.Completes() || read.Signatures != 2 || read.AdminCount != 4 || read.AdminThreshold != 2 ||
		!slices.Equal(read.Moves, []MemberRoleMove{{MemberId: member, Role: testRoleMember, NewRole: testRoleAdmin}}) {
		t.Errorf("another admin reads %+v", read)
	}
	for _, refusal := range []struct {
		args *MemberCosignArgs
		want error
	}{
		{args: &MemberCosignArgs{ProposalId: proposalId, Effect: read.Effect, Origin: SidecarActMcp}, want: ErrSidecarActMode},
		{args: &MemberCosignArgs{ProposalId: proposalId, Origin: SidecarActConfirmed}, want: ErrMemberProposalChanged},
		{args: &MemberCosignArgs{ProposalId: change.ProposalId, Effect: read.Effect, Origin: SidecarActConfirmed}, want: ErrMemberProposalUnknown},
	} {
		if _, err := other.CosignMemberProposal(ctx, refusal.args); !errors.Is(err, refusal.want) {
			t.Errorf("a cosign: %v, want %v", err, refusal.want)
		}
	}
	if posts := otherApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted by refused calls", len(posts))
	}
	cosigned, err := other.CosignMemberProposal(ctx, &MemberCosignArgs{ProposalId: proposalId, Effect: read.Effect, Origin: SidecarActConfirmed})
	if err != nil || cosigned.Entry == nil {
		t.Fatalf("the cosign: %+v, %v", cosigned, err)
	}
	signed, signedType = postedTestStatement(t, otherApi)
	cosign := &protocol.AuthorityCosign{}
	postedBody(t, signed, cosign)
	if signedType != bridge.SignedType_SIGNED_AUTHORITY_COSIGN || !bytes.Equal(cosign.GetProposalId(), proposalId) {
		t.Errorf("posted %s %x", signedType, cosign.GetProposalId())
	}
	if verdict := team.cosign(team.adminB, proposalId); verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	if role := team.log.State().Member(member).GetRole(); role != testRoleAdmin {
		t.Errorf("the completed change signs %s", role)
	}
}

// An AdminSet names every admin, so one proposed before another change landed would undo it: the digest a person's
// confirmation carries no longer matches, and nothing is signed.
func TestMemberProposalEffectFollowsTheState(t *testing.T) {
	team := newTestConfigTeam(t)
	member, _ := team.consentedMember("cleo")
	_, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, member))
	before := team.log.State().memberProposals(team.adminB.sidecarId)
	_, demotion := team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT,
		&protocol.MemberAdmit{Header: team.header(), MemberId: team.adminC.memberId.Bytes(), Role: testRoleMember})
	if verdict := team.cosign(team.adminB, demotion); verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	after := team.log.State().memberProposals(team.adminB.sidecarId)
	if len(before) != 1 || len(after) != 1 || !bytes.Equal(after[0].ProposalId, proposalId) {
		t.Fatalf("open changes: %d before, %d after", len(before), len(after))
	}
	if len(before[0].Moves) != 1 || len(after[0].Moves) != 2 || before[0].Effect == after[0].Effect {
		t.Errorf("the change reads %+v before and %+v after another landed", before[0].Moves, after[0].Moves)
	}
	if !slices.Contains(after[0].Moves, MemberRoleMove{MemberId: team.adminC.memberId, Role: testRoleMember, NewRole: testRoleAdmin}) {
		t.Errorf("the change that would bring an admin back does not say so: %+v", after[0].Moves)
	}
}

// ctx for an act during whose presence check change lands, as while a person looks for their key.
func testMemberRoleDuringCheck(t *testing.T, net *testConfigNet, authority *testMemberRemoveAuthority, change func()) context.Context {
	return withSidecarActHold(t.Context(), func([]byte, bool) (*bridge.WebAuthnEvidence, error) {
		change()
		authority.setState(net.log.State())
		return nil, nil
	})
}

// An AdminSet names every admin, so one planned before another admin was made would take that one's role back: where
// that lands while the person takes the presence check, nothing is signed, and the change confirmed again keeps both.
// What else lands meanwhile stops nothing.
func TestChangeMemberRoleReadsTheAdminsAgainAfterTheCheck(t *testing.T) {
	net := newTestConfigNet(t)
	cleo, _ := net.consentedMember("cleo")
	dan, _ := net.consentedMember("dan")
	sidecar, authority, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	args := &MemberRoleArgs{MemberId: dan, Role: testRoleAdmin, Origin: SidecarActConfirmed}
	ctx := testMemberRoleDuringCheck(t, net, authority, func() {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
			Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{cleo.Bytes()},
		})
	})
	if change, err := sidecar.ChangeMemberRole(ctx, args); !errors.Is(err, ErrMemberRoleChanged) {
		t.Errorf("a change planned before another admin was made: %+v, %v", change, err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted that would undo the other admin's role", len(posts))
	}

	ctx = testMemberRoleDuringCheck(t, net, authority, func() { net.consentedMember("erin") })
	if change, err := sidecar.ChangeMemberRole(ctx, args); err != nil || change.Entry == nil {
		t.Fatalf("the change confirmed again: %+v, %v", change, err)
	}
	signed, signedType := postedTestStatement(t, deltaApi)
	adminSet := &protocol.AdminSet{}
	postedBody(t, signed, adminSet)
	names := func(memberId Id) bool {
		return slices.ContainsFunc(adminSet.GetAdmins(), func(admin []byte) bool { return bytes.Equal(admin, memberId.Bytes()) })
	}
	if signedType != bridge.SignedType_SIGNED_ADMIN_SET || len(adminSet.GetAdmins()) != 2 || !names(cleo) || !names(dan) {
		t.Errorf("posted %s %v", signedType, adminSet)
	}
}

// A cosign signs what the person was shown: a proposal that came to do something else while they took the presence check
// is read again, never signed (§7.5).
func TestCosignMemberProposalReadsItAgainAfterTheCheck(t *testing.T) {
	team := newTestConfigTeam(t)
	member, _ := team.consentedMember("cleo")
	verdict, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, member))
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	sidecar, authority, deltaApi := newTestMemberRoleSidecar(t, team.testConfigNet, team.adminB)
	cosign := func(change func()) (*MemberCosign, error) {
		shown, err := sidecar.MemberProposal(proposalId)
		if err != nil {
			t.Fatal(err)
		}
		return sidecar.CosignMemberProposal(testMemberRoleDuringCheck(t, team.testConfigNet, authority, change),
			&MemberCosignArgs{ProposalId: proposalId, Effect: shown.Effect, Origin: SidecarActConfirmed})
	}
	// the open AdminSet lists admin c, whose role ends here: signed now, it would bring them back
	cosigned, err := cosign(func() {
		_, demotion := team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT,
			&protocol.MemberAdmit{Header: team.header(), MemberId: team.adminC.memberId.Bytes(), Role: testRoleMember})
		if verdict := team.cosign(team.adminB, demotion); verdict.Refusal != nil {
			t.Fatal(verdict.Refusal)
		}
	})
	if !errors.Is(err, ErrMemberProposalChanged) {
		t.Errorf("a proposal that came to do something else: %+v, %v", cosigned, err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted for what nobody was shown", len(posts))
	}

	cosigned, err = cosign(func() { team.consentedMember("erin") })
	if err != nil || cosigned.Entry == nil || len(cosigned.Proposal.Moves) != 2 {
		t.Fatalf("the cosign once read again: %+v, %v", cosigned, err)
	}
	if signed, signedType := postedTestStatement(t, deltaApi); signedType != bridge.SignedType_SIGNED_AUTHORITY_COSIGN {
		t.Errorf("posted %s %v", signedType, signed)
	}
}

// The role tests' authority on a device that follows the log: what it holds may end before the log does.
type testMemberFollower struct {
	*testMemberRemoveAuthority
	net *testConfigNet
	// why the log's end can't be read, nil where it can
	away error
}

// Fails while the follower is away, and otherwise takes up the log's state.
func (self *testMemberFollower) newestState(ctx context.Context) (*ConfigState, error) {
	if self.away != nil {
		return nil, self.away
	}
	self.setState(self.net.log.State())
	return self.State(), nil
}

// A device no push reaches holds a log that ends early, and what it reads there after the check is what it read before:
// it reads the log to its end before it signs or cosigns a change of the admins, and signs none while it can't. A role
// outside the AdminSet names its member alone, so it waits for nothing.
func TestMemberChangesReadTheLogToItsEndBeforeTheyAreSigned(t *testing.T) {
	ctx := t.Context()
	away := errors.New("the log does not answer")
	net := newTestConfigNet(t)
	cleo, _ := net.consentedMember("cleo")
	dan, _ := net.consentedMember("dan")
	sidecar, held, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
	follower := &testMemberFollower{testMemberRemoveAuthority: held, net: net, away: away}
	t.Cleanup(sidecar.InstallAuthority(follower))
	admin := &MemberRoleArgs{MemberId: dan, Role: testRoleAdmin, Origin: SidecarActConfirmed}
	if change, err := sidecar.ChangeMemberRole(ctx, admin); !errors.Is(err, ErrMemberRoleBehind) || !errors.Is(err, away) {
		t.Errorf("a new admin on a device that can't read the log's end: %+v, %v", change, err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{cleo.Bytes()},
	})
	follower.away = nil
	if change, err := sidecar.ChangeMemberRole(ctx, admin); !errors.Is(err, ErrMemberRoleChanged) {
		t.Errorf("a new admin beside one this device had not read of: %+v, %v", change, err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted that would undo the other admin's role", len(posts))
	}
	follower.away = away
	if change, err := sidecar.ChangeMemberRole(ctx, &MemberRoleArgs{MemberId: dan, Role: testRoleAuditor, Origin: SidecarActConfirmed}); err != nil || change.Entry == nil {
		t.Errorf("a role outside the AdminSet: %+v, %v", change, err)
	}

	team := newTestConfigTeam(t)
	member, _ := team.consentedMember("cleo")
	verdict, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, member))
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	sidecar, held, deltaApi = newTestMemberRoleSidecar(t, team.testConfigNet, team.adminB)
	follower = &testMemberFollower{testMemberRemoveAuthority: held, net: team.testConfigNet, away: away}
	t.Cleanup(sidecar.InstallAuthority(follower))
	shown, err := sidecar.MemberProposal(proposalId)
	if err != nil {
		t.Fatal(err)
	}
	cosign := &MemberCosignArgs{ProposalId: proposalId, Effect: shown.Effect, Origin: SidecarActConfirmed}
	if cosigned, err := sidecar.CosignMemberProposal(ctx, cosign); !errors.Is(err, ErrMemberRoleBehind) {
		t.Errorf("a cosign on a device that can't read the log's end: %+v, %v", cosigned, err)
	}
	// the open AdminSet lists admin c, whose role ended where this device had not read
	_, demotion := team.propose(team.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT,
		&protocol.MemberAdmit{Header: team.header(), MemberId: team.adminC.memberId.Bytes(), Role: testRoleMember})
	if verdict := team.cosign(team.adminB, demotion); verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	follower.away = nil
	if cosigned, err := sidecar.CosignMemberProposal(ctx, cosign); !errors.Is(err, ErrMemberProposalChanged) {
		t.Errorf("a cosign of what the person was not shown: %+v, %v", cosigned, err)
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted for what nobody was shown", len(posts))
	}
}

// An AdminSet whose post got no answer is kept for days, as where the laptop was closed on it. It goes again only while
// the admins stand as they did when it was signed: once another change landed it would undo that one, so it is dropped,
// itself or as a proposal. One that had landed goes for its entry, whatever landed after it, and none goes or is
// dropped while the log's end can't be read.
func TestAKeptAdminSetGoesAgainOnlyWhileTheAdminsStand(t *testing.T) {
	for _, c := range []struct {
		name     string
		proposed bool
		// it landed, the answer lost
		landed bool
		// another change to the admins landed since
		changed bool
		away    error
		posted  bool
		kept    bool
	}{
		{name: "the admins stand", posted: true},
		{name: "another admin was made since", changed: true},
		{name: "a proposal, and the admins stand", proposed: true, posted: true},
		{name: "a proposal, and another admin was made since", proposed: true, changed: true},
		{name: "it landed before another admin was made", landed: true, changed: true, posted: true},
		{name: "the log's end can't be read", away: errors.New("the log does not answer"), changed: true, kept: true},
	} {
		net := newTestConfigNet(t)
		cleo, _ := net.consentedMember("cleo")
		dan, _ := net.consentedMember("dan")
		sidecar, held, deltaApi := newTestMemberRoleSidecar(t, net, net.owner)
		t.Cleanup(sidecar.InstallAuthority(&testMemberFollower{testMemberRemoveAuthority: held, net: net, away: c.away}))
		var body proto.Message = &protocol.AdminSet{Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{dan.Bytes()}}
		signedType := bridge.SignedType_SIGNED_ADMIN_SET
		if c.proposed {
			body = &protocol.AuthorityProposal{Header: net.header(), StatementType: uint32(signedType), Statement: testConfigMarshal(t, body)}
			signedType = bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL
		}
		signed := net.sign(net.owner, signedType, body)
		if c.landed {
			if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, signed)); !verdict.Accepted() {
				t.Fatal(verdict.Refusal)
			}
		}
		// what is no change of the admins stops nothing
		net.consentedMember("erin")
		if c.changed {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
				Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{cleo.Bytes()},
			})
		}
		if err := sidecar.keepPendingStatement(&sidecarPendingStatement{
			signed: signed, notAfterMs: sidecar.clock.Now().Add(time.Hour).UnixMilli(), act: &sidecarPendingAct{actId: NewId()},
		}); err != nil {
			t.Fatal(err)
		}

		if err := sidecar.PostPendingStatements(t.Context()); !errors.Is(err, c.away) {
			t.Errorf("%s: %v", c.name, err)
		}
		posts := deltaApi.postsSoFar()
		if posted := len(posts) == 1 && bytes.Equal(posts[0], signed); posted != c.posted || !c.posted && len(posts) != 0 {
			t.Errorf("%s: %d posts", c.name, len(posts))
		}
		if pendings, err := sidecar.pendingStatements(); err != nil || (len(pendings) == 1) != c.kept {
			t.Errorf("%s: %d statements kept, %v", c.name, len(pendings), err)
		}
	}
}

// A cosign of another admin's AdminSet whose post got no answer is kept for days too, and may be the one that completes it.
// It goes again only while the admins stand as they did when it was signed; one of a proposal that closed since goes for
// the log to judge, and one of any other change goes whether or not the log's end can be read.
func TestAKeptCosignOfAnAdminSetGoesAgainOnlyWhileTheAdminsStand(t *testing.T) {
	away := errors.New("the log does not answer")
	for _, c := range []struct {
		name string
		// it proposes one admin's role alone, and no AdminSet
		role bool
		// another admin completed it since
		completed bool
		// another change to the admins landed since
		changed bool
		away    error
		posted  bool
		kept    bool
	}{
		{name: "the admins stand", posted: true},
		{name: "another admin was made since", changed: true},
		{name: "another admin completed it", completed: true, posted: true},
		{name: "the log's end can't be read", changed: true, away: away, kept: true},
		{name: "one admin's role, and another admin was made since", role: true, changed: true, posted: true},
		{name: "one admin's role, and the log's end can't be read", role: true, away: away, posted: true},
	} {
		team := newTestConfigTeam(t)
		cleo, _ := team.consentedMember("cleo")
		dan, _ := team.consentedMember("dan")
		var body proto.Message = team.adminSet(0, cleo)
		signedType := bridge.SignedType_SIGNED_ADMIN_SET
		if c.role {
			body = &protocol.MemberAdmit{Header: team.header(), MemberId: team.adminC.memberId.Bytes(), Role: testRoleMember}
			signedType = bridge.SignedType_SIGNED_MEMBER_ADMIT
		}
		proposal, proposalId := team.propose(team.owner, signedType, body)
		if !proposal.Accepted() {
			t.Fatalf("%s: %v", c.name, proposal.Refusal)
		}
		sidecar, held, deltaApi := newTestMemberRoleSidecar(t, team.testConfigNet, team.adminB)
		t.Cleanup(sidecar.InstallAuthority(&testMemberFollower{testMemberRemoveAuthority: held, net: team.testConfigNet, away: c.away}))
		signed := team.sign(team.adminB, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, &protocol.AuthorityCosign{Header: team.header(), ProposalId: proposalId})
		if c.completed {
			if verdict := team.cosign(team.adminC, proposalId); !verdict.Accepted() {
				t.Fatalf("%s: %v", c.name, verdict.Refusal)
			}
		}
		if c.changed {
			_, otherId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, dan))
			if verdict := team.cosign(team.adminC, otherId); !verdict.Accepted() {
				t.Fatalf("%s: %v", c.name, verdict.Refusal)
			}
		}
		if err := sidecar.keepPendingStatement(&sidecarPendingStatement{
			signed: signed, notAfterMs: sidecar.clock.Now().Add(time.Hour).UnixMilli(), act: &sidecarPendingAct{actId: NewId()},
		}); err != nil {
			t.Fatal(err)
		}

		if err := sidecar.PostPendingStatements(t.Context()); (err != nil) != c.kept || c.kept && !errors.Is(err, c.away) {
			t.Errorf("%s: %v", c.name, err)
		}
		posts := deltaApi.postsSoFar()
		if posted := len(posts) == 1 && bytes.Equal(posts[0], signed); posted != c.posted || !c.posted && len(posts) != 0 {
			t.Errorf("%s: %d posts", c.name, len(posts))
		}
		if pendings, err := sidecar.pendingStatements(); err != nil || (len(pendings) == 1) != c.kept {
			t.Errorf("%s: %d statements kept, %v", c.name, len(pendings), err)
		}
	}
}
