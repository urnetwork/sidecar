//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// A person's role through ur daemon (daemon_team_roles.go): an app that holds the presence key signs by the two calls,
// ur by the one, and nothing is signed that the person did not read or that no confirmation came for.

package sidecartest

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The app on name's host, holding a presence key that the log knows as live.
func (self *testRoleWorld) app(name string) *Fs98AppHost {
	self.t.Helper()
	app := self.world.AddApp(name+" app", self.hosts[name], true, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	if err := app.RegisterPresenceKey(); err != nil {
		self.t.Fatalf("%s's key: %v", name, err)
	}
	return app
}

// The plan as name's daemon answers it.
func (self *testRoleWorld) daemonPlan(name string, member string, role string) *sidecar.SidecarRolePlan {
	self.t.Helper()
	plan := &sidecar.SidecarRolePlan{}
	address := testRoleAddress(member)
	params := &sidecar.DaemonTeamRoleParams{MemberId: self.memberIds[member], Role: role, Address: &address}
	if err := self.hosts[name].Call(sidecar.DaemonModeControl, false, sidecar.DaemonMethodTeamRolesPlan, params, plan); err != nil {
		self.t.Fatal(err)
	}
	return plan
}

// The waiting change as name's daemon answers it, nil for none.
func (self *testRoleWorld) daemonWaiting(name string, proposalId string) *sidecar.TeamAccessProposal {
	self.t.Helper()
	access := &sidecar.TeamAccess{}
	if err := self.hosts[name].Call(sidecar.DaemonModeControl, false, sidecar.DaemonMethodTeamAccess, &sidecar.DaemonTeamAccessParams{}, access); err != nil {
		self.t.Fatal(err)
	}
	for _, proposal := range access.Proposals {
		if proposal.ProposalId == proposalId {
			return proposal
		}
	}
	return nil
}

// The app's two calls. Nothing lands before the second one, and the bytes between them are the app's to sign.
func (self *testRoleWorld) twoCalls(app *Fs98AppHost, begin string, params any, finish string) (*sidecar.DaemonTeamRoleReply, *sidecar.DaemonDeviceRefusal, error) {
	self.t.Helper()
	client := app.dial()
	defer client.Close()
	reply := &sidecar.DaemonTeamRoleReply{}
	refusal, err := client.CallPresenceAct(self.admission.Context(), "", begin, params, finish, app.Signer.Sign, reply)
	self.world.Settle()
	return reply, refusal, err
}

func TestARoleIsChangedThroughTheDaemon(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, []string{"kim"})
	app := world.app("owner")
	asked := len(app.Signer.Asked())

	plan := world.daemonPlan("owner", "kim", "network_admin")
	if own := world.plan("owner", "kim", bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN); plan.Digest != own.Digest || plan.Needed != 2 {
		t.Fatalf("the daemon plans %+v, the core %+v", plan, own)
	}
	address := testRoleAddress("kim")
	params := &sidecar.DaemonTeamRoleParams{MemberId: world.memberIds["kim"], Role: "network_admin", Address: &address, Digest: plan.Digest}

	// another change than the one that was read signs nothing, and asks nobody
	stale := *params
	stale.Role = "admin"
	if _, _, err := world.twoCalls(app, sidecar.DaemonMethodTeamRolesChangeBegin, &stale, sidecar.DaemonMethodTeamRolesChangeFinish); err == nil ||
		!strings.Contains(err.Error(), sidecar.ErrSidecarApprovalChanged.Error()) || len(app.Signer.Asked()) != asked {
		t.Fatalf("another role under the same digest: %v, asked %d times", err, len(app.Signer.Asked())-asked)
	}
	// the person says no at the key
	app.Signer.Refuse(true)
	if _, _, err := world.twoCalls(app, sidecar.DaemonMethodTeamRolesChangeBegin, params, sidecar.DaemonMethodTeamRolesChangeFinish); !errors.Is(err, ErrFixtureAppRefused) {
		t.Fatalf("a refused key: %v", err)
	}
	app.Signer.Refuse(false)
	if again := world.daemonPlan("owner", "kim", "network_admin"); again.Replaces != "" || again.Digest != plan.Digest {
		t.Fatalf("a refused change is in the log: %+v", again)
	}
	reply, refusal, err := world.twoCalls(app, sidecar.DaemonMethodTeamRolesChangeBegin, params, sidecar.DaemonMethodTeamRolesChangeFinish)
	if err != nil || refusal != nil || reply.Refusal != nil || reply.ProposalId == "" || reply.Position == 0 || len(app.Signer.Asked()) != asked+2 {
		t.Fatalf("the change: %+v, %+v, %v, asked %d times", reply, refusal, err, len(app.Signer.Asked())-asked)
	}
	if world.role("kim") != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Fatalf("one of two signatures made kim %s", world.role("kim"))
	}

	// the second admin, at a terminal under the host's own unlock
	if _, err := world.hosts["lin"].AddPresenceKey(); err != nil {
		t.Fatal(err)
	}
	prompts := world.hosts["lin"].Presence.AssertCount()
	shown := world.daemonWaiting("lin", reply.ProposalId)
	if shown == nil || !shown.MaySign || !shown.Completes {
		t.Fatalf("lin reads %+v", shown)
	}
	sign := &sidecar.DaemonTeamChangeSignParams{ProposalId: shown.ProposalId, Addresses: world.addresses(), Digest: shown.Digest}
	signed := &sidecar.DaemonTeamRoleReply{}
	if err := world.hosts["lin"].Call(sidecar.DaemonModeControl, true, sidecar.DaemonMethodTeamChangesSign, sign, signed); err != nil ||
		signed.Refusal != nil || signed.Position == 0 || world.hosts["lin"].Presence.AssertCount() != prompts+1 {
		t.Fatalf("the second signature: %+v, %v, %d prompts", signed, err, world.hosts["lin"].Presence.AssertCount()-prompts)
	}
	if world.role("kim") != bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN {
		t.Errorf("kim is %s", world.role("kim"))
	}
}

// The second admin signs in an app, and the same yes is worth nothing afterwards.
func TestAWaitingChangeIsSignedThroughTheDaemon(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, []string{"kim"})
	proposed := world.change("owner", "kim", bridge.MemberRole_MEMBER_ROLE_IT_ADMIN)
	app := world.app("lin")
	shown := world.daemonWaiting("lin", proposed.ProposalId)
	if shown == nil {
		t.Fatal("nothing waits for lin")
	}
	params := &sidecar.DaemonTeamChangeSignParams{ProposalId: shown.ProposalId, Addresses: world.addresses(), Digest: shown.Digest}
	unread := *params
	unread.Digest = strings.Repeat("0", len(shown.Digest))
	if _, _, err := world.twoCalls(app, sidecar.DaemonMethodTeamChangesSignBegin, &unread, sidecar.DaemonMethodTeamChangesSignFinish); err == nil ||
		!strings.Contains(err.Error(), sidecar.ErrSidecarApprovalChanged.Error()) {
		t.Fatalf("a change that nobody read: %v", err)
	}
	reply, refusal, err := world.twoCalls(app, sidecar.DaemonMethodTeamChangesSignBegin, params, sidecar.DaemonMethodTeamChangesSignFinish)
	if err != nil || refusal != nil || reply.Refusal != nil || reply.Position == 0 {
		t.Fatalf("the signature: %+v, %+v, %v", reply, refusal, err)
	}
	if world.role("kim") != bridge.MemberRole_MEMBER_ROLE_IT_ADMIN {
		t.Errorf("kim is %s", world.role("kim"))
	}
	if _, _, err := world.twoCalls(app, sidecar.DaemonMethodTeamChangesSignBegin, params, sidecar.DaemonMethodTeamChangesSignFinish); err == nil ||
		!strings.Contains(err.Error(), sidecar.ErrSidecarTeamProposalUnknown.Error()) {
		t.Errorf("signed again: %v", err)
	}
}

// With no paid seat free the daemon plans the role with what refuses it, signs nothing at the person's yes, and answers the
// limit's key with the Team's numbers, by which an app offers the seat. With one bought the same plan signs.
func TestTheDaemonNamesTheSeatThatARoleLacks(t *testing.T) {
	world := newTestRoleWorld(t, 0, nil, []string{"kim"})
	seats := func(limit int64, used int64) {
		world.world.net.Fakes().Quota.SetTeamSeats(connect.Id(world.admission.NetworkId()), &FakeTeamSeats{Limit: limit, Used: used})
	}
	world.change("owner", "kim", bridge.MemberRole_MEMBER_ROLE_AUDITOR)
	seats(3, 3)
	plan := world.daemonPlan("owner", "kim", "member")
	if plan.Seats == nil || plan.Seats.LimitKey != sidecar.QuotaLimitKeyTeamSeats || plan.Seats.Limit != 3 || plan.Seats.Used != 3 {
		t.Fatalf("the plan with no seat free: %+v", plan.Seats)
	}
	address := testRoleAddress("kim")
	params := &sidecar.DaemonTeamRoleParams{MemberId: world.memberIds["kim"], Role: "member", Address: &address, Digest: plan.Digest}
	err := world.hosts["owner"].Call(sidecar.DaemonModeControl, true, sidecar.DaemonMethodTeamRolesChange, params, nil)
	refused := &sidecar.DaemonRpcError{}
	if !errors.As(err, &refused) || refused.Data == nil || refused.Data.Reason != sidecar.QuotaLimitKeyTeamSeats || refused.Data.Limit != 3 || refused.Data.Used != 3 ||
		refused.Message != plan.Seats.Notice {
		t.Fatalf("the change with no seat free: %+v, %v", refused, err)
	}
	if refusal := sidecar.TeamSeatsRefusalOf(err); refusal == nil || sidecar.LimitSentence(refusal) != plan.Seats.Notice {
		t.Errorf("what ur has in hand: %+v", refusal)
	}
	if role := world.role("kim"); role != bridge.MemberRole_MEMBER_ROLE_AUDITOR {
		t.Fatalf("kim is %s", role)
	}
	seats(4, 3)
	reply := &sidecar.DaemonTeamRoleReply{}
	if err := world.hosts["owner"].Call(sidecar.DaemonModeControl, true, sidecar.DaemonMethodTeamRolesChange, params, reply); err != nil || reply.Position == 0 {
		t.Fatalf("the change with a seat free: %+v, %v", reply, err)
	}
	if role := world.role("kim"); role != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Errorf("kim is %s", role)
	}
}

// No call signs without the person's confirmation, and none but the person's own session reads the plan.
func TestTheDaemonsRoleMethodsAreThePersons(t *testing.T) {
	world := newTestRoleWorld(t, 0, nil, []string{"kim"})
	plan := world.daemonPlan("owner", "kim", "auditor")
	address := testRoleAddress("kim")
	params := &sidecar.DaemonTeamRoleParams{MemberId: world.memberIds["kim"], Role: "auditor", Address: &address, Digest: plan.Digest}
	for _, method := range []string{
		sidecar.DaemonMethodTeamRolesChange, sidecar.DaemonMethodTeamRolesChangeBegin, sidecar.DaemonMethodTeamRolesChangeFinish,
		sidecar.DaemonMethodTeamChangesSign, sidecar.DaemonMethodTeamChangesSignBegin, sidecar.DaemonMethodTeamChangesSignFinish,
	} {
		for _, c := range []struct {
			mode      string
			confirmed bool
		}{{mode: sidecar.DaemonModeControl}, {mode: sidecar.DaemonModeMcp, confirmed: true}, {mode: sidecar.DaemonModeHook, confirmed: true}} {
			err := world.hosts["owner"].Call(c.mode, c.confirmed, method, params, nil)
			if c.mode == sidecar.DaemonModeMcp {
				// ur daemon hands an MCP session to its MCP server, which has no such method. This host has none, so the session
				// itself is refused; what the methods answer to one is TestNoAgentsSessionChangesARoleOrItsRights
				if session := (*sidecar.DaemonHelloRefusal)(nil); !errors.As(err, &session) || session.Code != sidecar.DaemonHelloErrorMode {
					t.Errorf("%s from an MCP session: %v", method, err)
				}
				continue
			}
			refused := &sidecar.DaemonRpcError{}
			if !errors.As(err, &refused) || refused.Code != sidecar.DaemonRpcConfirmationRequired {
				t.Errorf("%s from %s, confirmed %t: %v", method, c.mode, c.confirmed, err)
			}
		}
	}
	for _, mode := range []string{sidecar.DaemonModeMcp, sidecar.DaemonModeHook} {
		if err := world.hosts["owner"].Call(mode, false, sidecar.DaemonMethodTeamRolesPlan, params, nil); err == nil {
			t.Errorf("a %s session read the plan", mode)
		}
	}
	if role := world.role("kim"); role != bridge.MemberRole_MEMBER_ROLE_MEMBER {
		t.Fatalf("kim is %s", role)
	}
	// a role that isn't one, and the last Owner's: the core's own reasons
	for role, want := range map[string]error{"": sidecar.ErrSidecarRoleSame, "group:design": sidecar.ErrSidecarRoleSame, "member": sidecar.ErrSidecarRoleSame} {
		err := world.hosts["owner"].Call(sidecar.DaemonModeControl, false, sidecar.DaemonMethodTeamRolesPlan, &sidecar.DaemonTeamRoleParams{MemberId: world.memberIds["kim"], Role: role}, nil)
		if err == nil || !strings.Contains(err.Error(), want.Error()) {
			t.Errorf("the role %q: %v", role, err)
		}
	}
	reply := &sidecar.DaemonTeamRoleReply{}
	if err := world.hosts["owner"].Call(sidecar.DaemonModeControl, true, sidecar.DaemonMethodTeamRolesChange, params, reply); err != nil || reply.Position == 0 || reply.ProposalId != "" {
		t.Fatalf("the change at a terminal: %+v, %v", reply, err)
	}
	if role := world.role("kim"); role != bridge.MemberRole_MEMBER_ROLE_AUDITOR {
		t.Errorf("kim is %s", role)
	}
}
