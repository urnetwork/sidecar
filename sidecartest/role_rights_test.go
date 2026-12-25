//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The rights of a network's own role (identity_role_rights.go, daemon_team_rights.go) on real Sidecars: planned, shown and
// signed in the app of one admin, and by a second one at a terminal.

package sidecartest

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func (self *testRoleWorld) rightsPlan(name string, params *sidecar.DaemonTeamRightsParams) (*sidecar.SidecarRightsPlan, error) {
	self.t.Helper()
	plan := &sidecar.SidecarRightsPlan{}
	return plan, self.hosts[name].Call(sidecar.DaemonModeControl, false, sidecar.DaemonMethodTeamRightsPlan, params, plan)
}

func TestAnOwnRolesRightsAreGivenThroughTheDaemon(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, []string{"kim"})
	kim := world.memberIds["kim"]
	params := &sidecar.DaemonTeamRightsParams{
		RoleId: sidecar.NewId(), Rights: []string{"read", "devices"}, MemberIds: []sidecar.Id{kim}, Addresses: map[sidecar.Id]string{kim: testRoleAddress("kim")},
	}
	refused := func(what string, name string, asked sidecar.DaemonTeamRightsParams, want error) {
		t.Helper()
		if _, err := world.rightsPlan(name, &asked); err == nil || !strings.Contains(err.Error(), want.Error()) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
	}
	unsaid, noRead := *params, *params
	unsaid.Addresses, noRead.Rights = nil, []string{"devices"}
	refused("nobody said whose address was shown", "owner", unsaid, sidecar.ErrSidecarAddressUnsaid)
	refused("a right without read", "owner", noRead, sidecar.ErrSidecarRightsRead)
	refused("a member", "kim", *params, sidecar.ErrSidecarRightsNotHeld)

	plan, err := world.rightsPlan("owner", params)
	if err != nil || plan.Needed != 2 || plan.NeedsOwner || len(plan.People) != 1 || plan.People[0].MemberId != kim || plan.People[0].Address != testRoleAddress("kim") {
		t.Fatalf("the plan: %+v, %v", plan, err)
	}
	app := world.app("owner")
	asked := len(app.Signer.Asked())
	params.Digest = plan.Digest
	other := *params
	other.Rights = []string{"read", "devices", "billing"}
	if _, _, err := world.twoCalls(app, sidecar.DaemonMethodTeamRightsChangeBegin, &other, sidecar.DaemonMethodTeamRightsChangeFinish); err == nil ||
		!strings.Contains(err.Error(), sidecar.ErrSidecarApprovalChanged.Error()) || len(app.Signer.Asked()) != asked {
		t.Fatalf("more than was read: %v, asked %d times", err, len(app.Signer.Asked())-asked)
	}
	reply, refusal, err := world.twoCalls(app, sidecar.DaemonMethodTeamRightsChangeBegin, params, sidecar.DaemonMethodTeamRightsChangeFinish)
	if err != nil || refusal != nil || reply.Refusal != nil || reply.ProposalId == "" {
		t.Fatalf("the change: %+v, %+v, %v", reply, refusal, err)
	}
	if rights := world.admission.State().Rights(kim); rights != 0 {
		t.Fatalf("one of two signatures gave %v", rights.Names())
	}

	shown := world.daemonWaiting("lin", reply.ProposalId)
	if shown == nil || !shown.MaySign || !shown.Completes {
		t.Fatalf("lin reads %+v", shown)
	}
	if _, err := world.hosts["lin"].AddPresenceKey(); err != nil {
		t.Fatal(err)
	}
	sign := &sidecar.DaemonTeamChangeSignParams{ProposalId: shown.ProposalId, Digest: shown.Digest}
	if err := world.hosts["lin"].Call(sidecar.DaemonModeControl, true, sidecar.DaemonMethodTeamChangesSign, sign, nil); err == nil || world.admission.State().Rights(kim) != 0 {
		t.Fatalf("signed without the address that was shown: %v", err)
	}
	sign.Addresses = world.addresses()
	signed := &sidecar.DaemonTeamRoleReply{}
	if err := world.hosts["lin"].Call(sidecar.DaemonModeControl, true, sidecar.DaemonMethodTeamChangesSign, sign, signed); err != nil || signed.Refusal != nil || signed.Position == 0 {
		t.Fatalf("the second signature: %+v, %v", signed, err)
	}
	world.world.Settle()
	if rights := world.admission.State().Rights(kim); !rights.Has(sidecar.MemberRightDevices) || rights.Has(sidecar.MemberRightPeople) {
		t.Errorf("kim's rights: %v", rights.Names())
	}
	// what they hold by it gives nobody a right
	refused("a holder", "kim", *params, sidecar.ErrSidecarRightsNotHeld)
}
