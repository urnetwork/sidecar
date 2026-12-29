//go:build !ios_extension && !sidecar_http

// The Team's paid seats where a member's role comes to take one: with none free nothing is signed, by the device that
// changes the role or by an admin who approves it, and what api refuses for one is dropped; with one free, and for every
// change that takes none, both go on.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The act harness's api with a Team's seats beside it.
type testSeatsApi struct {
	*testDeltaApi
	// each answer of GET /sidecar/limits in turn, the last one again and again; nil for a Team held to no number
	counts []*sidecarTeamSeats
	// the count does not come
	away bool
	// what a post is refused with, for want of a seat; nil lets it land
	refusal *QuotaRefusal
	asked   int
}

func (self *testSeatsApi) RoundTrip(request *http.Request) (*http.Response, error) {
	respond := func(status int, value any) (*http.Response, error) {
		encoded, err := json.Marshal(value)
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(encoded)), Header: http.Header{"Content-Type": {"application/json"}}, Request: request}, err
	}
	self.stateLock.Lock()
	refusal := self.refusal
	self.stateLock.Unlock()
	switch {
	case request.Method == http.MethodGet && request.URL.Path == "/sidecar/limits" && request.URL.Query().Get("team_seats") == "true":
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.asked += 1
		if self.away {
			return nil, errors.New("api is out of reach")
		}
		var count *sidecarTeamSeats
		if 0 < len(self.counts) {
			count = self.counts[0]
			if 1 < len(self.counts) {
				self.counts = self.counts[1:]
			}
		}
		return respond(http.StatusOK, map[string]any{"tier": "team", "limits": map[string]int64{}, "team_seats": count})
	case request.Method == http.MethodPost && refusal != nil:
		return respond(http.StatusPaymentRequired, refusal)
	}
	return self.testDeltaApi.RoundTrip(request)
}

func (self *testSeatsApi) set(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

func (self *testSeatsApi) askedSoFar() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked
}

// The act harness's sidecar as device of the network, whose api counts the Team's seats.
func newTestSeatsSidecar(t *testing.T, net *testConfigNet, device testConfigDevice, counts ...*sidecarTeamSeats) (*Sidecar, *testMemberRemoveAuthority, *testSeatsApi) {
	t.Helper()
	sidecar, authority, deltaApi := newTestMemberRoleSidecar(t, net, device)
	seatsApi := &testSeatsApi{testDeltaApi: deltaApi, counts: counts}
	api, err := newSidecarApi(sidecar.settings, seatsApi, sidecar.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-act-tests")
	sidecar.sidecarApi = api
	return sidecar, authority, seatsApi
}

const testSeatsSentence = "Your team is using all of its 3 paid seats. An Owner or a Billing admin can add a seat at ur.io."

// Whether err refuses for want of one of three paid seats, in the words a join is refused with.
func requireTestSeatsRefusal(t *testing.T, name string, err error) {
	t.Helper()
	var own *TeamSeatsError
	if !errors.As(err, &own) || own.Error() != testSeatsSentence || TeamSeatsRefusalOf(err) == nil || TeamSeatsRefusalOf(err).LimitKey != QuotaLimitKeyTeamSeats {
		t.Errorf("%s with no seat free: %v", name, err)
	}
}

// An Auditor and a Billing admin hold no paid seat. While none is free neither gets a role that takes one, and nothing is
// signed; once one is bought the same change goes through. What takes no further seat never asks for one.
func TestMemberRoleNeedsAFreeSeat(t *testing.T) {
	net := newTestConfigNet(t)
	auditor, billing, member := testConfigId("cleo"), testConfigId("fay"), testConfigId("ben")
	net.admitMember(net.owner, auditor, testRoleAuditor)
	net.admitMember(net.owner, billing, testRoleBilling)
	net.admitMember(net.owner, member, testRoleMember)
	ctx := context.Background()
	full := &sidecarTeamSeats{Limit: 3, Used: 3}
	sidecar, _, api := newTestSeatsSidecar(t, net, net.owner, full)

	for _, raise := range []MemberRoleMove{
		{MemberId: auditor, NewRole: testRoleMember}, {MemberId: auditor, NewRole: testRoleAdmin}, {MemberId: billing, NewRole: testRoleNetworkAdmin},
	} {
		plan, err := sidecar.PlanMemberRole(ctx, raise.MemberId, raise.NewRole)
		if err != nil || plan.Seats == nil || plan.Seats.Limit != 3 || plan.Seats.Used != 3 {
			t.Fatalf("the plan of %s: %+v, %v", raise.NewRole, plan, err)
		}
		requireTestSeatsRefusal(t, "the plan", plan.Held())
		for _, lose := range []bool{false, true} {
			_, err := sidecar.ChangeMemberRole(ctx, &MemberRoleArgs{MemberId: raise.MemberId, Role: raise.NewRole, Origin: SidecarActConfirmed, LoseInboxes: lose})
			requireTestSeatsRefusal(t, raise.NewRole.String(), err)
		}
	}
	asked := api.askedSoFar()
	for _, change := range []MemberRoleMove{
		{MemberId: auditor, NewRole: testRoleBilling}, {MemberId: billing, NewRole: testRoleAuditor},
		{MemberId: member, NewRole: testRoleAuditor}, {MemberId: member, NewRole: testRoleAdmin},
	} {
		if plan, err := sidecar.PlanMemberRole(ctx, change.MemberId, change.NewRole); err != nil || plan.Seats != nil || plan.Held() != nil {
			t.Errorf("%s, which takes no further seat: %+v, %v", change.NewRole, plan, err)
		}
	}
	if api.askedSoFar() != asked || len(api.postsSoFar()) != 0 {
		t.Fatalf("asked %d times for changes that take no seat, posted %d statements", api.askedSoFar()-asked, len(api.postsSoFar()))
	}

	// a Team over its seats gets no larger, whoever holds them
	api.set(func() { api.counts = []*sidecarTeamSeats{{Limit: 3, Used: 5}} })
	_, err := sidecar.ChangeMemberRole(ctx, &MemberRoleArgs{MemberId: auditor, Role: testRoleMember, Origin: SidecarActConfirmed})
	requireTestSeatsRefusal(t, "a Team over its seats", err)

	// a seat is bought: the same change, asked again
	api.set(func() { api.counts = []*sidecarTeamSeats{{Limit: 4, Used: 3}} })
	if change, err := sidecar.ChangeMemberRole(ctx, &MemberRoleArgs{MemberId: auditor, Role: testRoleMember, Origin: SidecarActConfirmed}); err != nil || change.Entry == nil {
		t.Fatalf("with a seat free: %+v, %v", change, err)
	}
	if _, signedType := postedTestStatement(t, api.testDeltaApi); signedType != bridge.SignedType_SIGNED_MEMBER_ADMIT {
		t.Errorf("posted %s", signedType)
	}
}

// The seat that was free when the person confirmed is taken before the device signs: nothing is signed.
func TestMemberRoleLosesTheSeatBeforeItIsSigned(t *testing.T) {
	net := newTestConfigNet(t)
	auditor := testConfigId("cleo")
	net.admitMember(net.owner, auditor, testRoleAuditor)
	sidecar, _, api := newTestSeatsSidecar(t, net, net.owner, &sidecarTeamSeats{Limit: 3, Used: 2}, &sidecarTeamSeats{Limit: 3, Used: 3})
	_, err := sidecar.ChangeMemberRole(t.Context(), &MemberRoleArgs{MemberId: auditor, Role: testRoleMember, Origin: SidecarActConfirmed})
	requireTestSeatsRefusal(t, "a change", err)
	if posts := api.postsSoFar(); len(posts) != 0 || api.askedSoFar() != 2 {
		t.Errorf("posted %d statements after %d counts", len(posts), api.askedSoFar())
	}
}

// Without a count, of an older api, one out of reach or a Team held to no number, the device signs and api judges. Its
// refusal for want of a seat is as final as one at the tip: a statement kept would land by itself once a seat is bought
// for somebody else.
func TestARefusalForASeatDropsTheSignedStatement(t *testing.T) {
	net := newTestConfigNet(t)
	auditor := testConfigId("cleo")
	net.admitMember(net.owner, auditor, testRoleAuditor)
	ctx := context.Background()
	args := &MemberRoleArgs{MemberId: auditor, Role: testRoleMember, Origin: SidecarActConfirmed}
	for _, away := range []bool{false, true} {
		sidecar, _, api := newTestSeatsSidecar(t, net, net.owner)
		api.set(func() {
			api.away = away
			api.refusal = &QuotaRefusal{LimitKey: QuotaLimitKeyTeamSeats, Limit: 3, Used: 3, Upgrade: true}
		})
		change, err := sidecar.ChangeMemberRole(ctx, args)
		refusal := TeamSeatsRefusalOf(err)
		if change != nil || !errors.Is(err, ErrSidecarActRefused) || refusal == nil || LimitSentence(refusal) != testSeatsSentence {
			t.Errorf("api refuses for want of a seat, away %t: %+v, %v", away, change, err)
		}
		api.set(func() { api.refusal = nil })
		if pendings, err := sidecar.pendingStatements(); err != nil || len(pendings) != 0 {
			t.Errorf("%d refused statements are kept to land later by themselves: %v", len(pendings), err)
		}
		if change, err := sidecar.ChangeMemberRole(ctx, args); err != nil || change.Entry == nil {
			t.Errorf("a Team held to no number, away %t: %+v, %v", away, change, err)
		}
	}
}

// A change that was proposed while a seat was free: with none left another admin reads that it needs one and signs
// nothing, and once one is bought the same approval goes through.
func TestMemberProposalWaitsForAFreeSeat(t *testing.T) {
	team := newTestConfigTeam(t)
	auditor := testConfigId("cleo")
	team.admitMember(team.owner, auditor, testRoleAuditor)
	verdict, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0, auditor))
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	ctx := context.Background()
	sidecar, _, api := newTestSeatsSidecar(t, team.testConfigNet, team.adminB, &sidecarTeamSeats{Limit: 3, Used: 3})
	proposals, err := sidecar.ReadMemberProposals(ctx)
	if err != nil || len(proposals) != 1 || !proposals[0].MaySign || proposals[0].Seats == nil || LimitSentence(proposals[0].Seats) != testSeatsSentence {
		t.Fatalf("the open changes: %+v, %v", proposals, err)
	}
	args := &MemberCosignArgs{ProposalId: proposalId, Effect: proposals[0].Effect, Origin: SidecarActConfirmed}
	_, err = sidecar.CosignMemberProposal(ctx, args)
	requireTestSeatsRefusal(t, "a cosign", err)
	// free as the person confirms and taken before the device signs
	api.set(func() { api.counts = []*sidecarTeamSeats{{Limit: 4, Used: 3}, {Limit: 3, Used: 3}} })
	_, err = sidecar.CosignMemberProposal(ctx, args)
	requireTestSeatsRefusal(t, "a cosign that lost its seat", err)
	if posts := api.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted by refused approvals", len(posts))
	}
	api.set(func() { api.counts = []*sidecarTeamSeats{{Limit: 4, Used: 3}} })
	if proposals, err := sidecar.ReadMemberProposals(ctx); err != nil || len(proposals) != 1 || proposals[0].Seats != nil {
		t.Errorf("the open changes with a seat free: %+v, %v", proposals, err)
	}
	if cosign, err := sidecar.CosignMemberProposal(ctx, args); err != nil || cosign.Entry == nil {
		t.Errorf("a cosign with a seat free: %+v, %v", cosign, err)
	}
}

// What api's check reads of a statement: the roles it gives, alone, proposed or by the cosign that lands them, against
// those the state signs.
func TestStatementRoleMovesReadTheProposedStatement(t *testing.T) {
	team := newTestConfigTeam(t)
	auditor := testConfigId("cleo")
	team.admitMember(team.owner, auditor, testRoleAuditor)
	raised := []MemberRoleMove{{MemberId: auditor, Role: testRoleAuditor, NewRole: testRoleAdmin}}
	adminSet := team.adminSet(0, auditor)
	verdict, proposalId := team.propose(team.owner, bridge.SignedType_SIGNED_ADMIN_SET, adminSet)
	if verdict.Refusal != nil {
		t.Fatal(verdict.Refusal)
	}
	joiner := testConfigId("dee")
	for name, statement := range map[string]struct {
		signedType bridge.SignedType
		body       proto.Message
		want       []MemberRoleMove
	}{
		"an AdminSet": {signedType: bridge.SignedType_SIGNED_ADMIN_SET, body: adminSet, want: raised},
		"a proposal": {signedType: bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, body: &protocol.AuthorityProposal{
			StatementType: uint32(bridge.SignedType_SIGNED_ADMIN_SET), Statement: testConfigMarshal(t, adminSet),
		}, want: raised},
		"a cosign":                {signedType: bridge.SignedType_SIGNED_AUTHORITY_COSIGN, body: &protocol.AuthorityCosign{ProposalId: proposalId}, want: raised},
		"a cosign of no proposal": {signedType: bridge.SignedType_SIGNED_AUTHORITY_COSIGN, body: &protocol.AuthorityCosign{ProposalId: make([]byte, 32)}},
		"a member's admission": {signedType: bridge.SignedType_SIGNED_MEMBER_ADMIT, body: &protocol.MemberAdmit{MemberId: joiner.Bytes(), Role: testRoleMember},
			want: []MemberRoleMove{{MemberId: joiner, NewRole: testRoleMember}}},
		"a member's removal": {signedType: bridge.SignedType_SIGNED_MEMBER_REVOKE, body: &bridge.MemberRevoke{MemberId: auditor.Bytes()}},
		// whoever left the group loses the role, seat or none
		"a role lost with its group": {signedType: bridge.SignedType_SIGNED_ROLE_LEAVE, body: &bridge.RoleLeave{MemberId: auditor.Bytes(), BuiltIn: testRoleAuditor}},
	} {
		moves, err := team.log.State().StatementRoleMoves(team.sign(team.owner, statement.signedType, statement.body))
		if err != nil || !slices.Equal(moves, statement.want) {
			t.Errorf("%s: %+v, %v", name, moves, err)
		}
	}
	if moves, err := team.log.State().StatementRoleMoves([]byte{0xff}); err == nil {
		t.Errorf("no Signed: %+v", moves)
	}
}
