//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http

// The rights of a network's own role (identity_role_rights.go, daemon_team_rights.go) on real Sidecars: planned, shown and
// signed in the app of one admin, and by a second one at a terminal.

package sidecartest

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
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

// Somebody who manages by an own role asks for their recovery code and an Admin signs it, having read whose it is and
// whether it ends one that counts. Until then the person's device says that it waits, and a change of their rights ends it.
func TestSomebodyWithAnOwnRolesRightsAsksForTheirCode(t *testing.T) {
	world := newTestRoleWorld(t, 0, []string{"lin"}, []string{"kim"})
	kim, roleId := world.memberIds["kim"], sidecar.NewId()
	give := func(rights sidecar.MemberRights) {
		t.Helper()
		body := &bridge.RoleRights{Header: world.admission.Header(), RoleId: roleId.Bytes(), Rights: uint32(rights), MemberIds: [][]byte{kim.Bytes()}}
		for _, row := range world.admission.State().RoleRights() {
			body.ReplacesAt = row.GetAt()
		}
		world.admission.MustLand(world.admission.Sign(world.owner, bridge.SignedType_SIGNED_ROLE_RIGHTS, body))
		world.world.Settle()
	}
	give(sidecar.MemberRightRead)
	counts := []byte(nil)
	ask := func() (*sidecar.RecoveryRotation, *sidecar.TeamAccessProposal) {
		t.Helper()
		rotation, err := world.hosts["kim"].RotateRecovery(false)
		if err != nil || rotation.Entry != nil || len(rotation.ProposalId) == 0 || !bytes.Equal(rotation.PreviousKeySha256, counts) {
			t.Fatalf("kim asks: %+v, %v", rotation, err)
		}
		proposalId := hex.EncodeToString(rotation.ProposalId)
		if own := world.waiting("kim", proposalId); own == nil || !own.Signed || own.MaySign || own.Counted != 0 {
			t.Errorf("kim reads %+v", own)
		}
		current, known := world.running("kim").CurrentRecoveryKey()
		if waiting := world.running("kim").WaitingRecoveryKey(); !known || !bytes.Equal(current, counts) || !bytes.Equal(waiting, rotation.KeySha256) {
			t.Errorf("kim's device: %x counts and %x waits, known %t", current, waiting, known)
		}
		shown := world.waiting("lin", proposalId)
		if shown == nil || shown.Change != sidecar.TeamAccessChangeRecoveryCode || !shown.Shown || !shown.MaySign || !shown.Completes ||
			shown.MemberId == nil || *shown.MemberId != kim || shown.Replaces != (len(counts) != 0) {
			t.Fatalf("lin reads %+v", shown)
		}
		read, err := json.Marshal(shown)
		if err != nil || strings.Contains(string(read), hex.EncodeToString(rotation.KeySha256)) || slices.ContainsFunc(rotation.Words, func(word string) bool { return strings.Contains(string(read), `"`+word+`"`) }) {
			t.Errorf("what lin reads has the code: %s, %v", read, err)
		}
		return rotation, shown
	}
	for range 2 {
		rotation, shown := ask()
		if err := world.cosign("lin", shown); err != nil {
			t.Fatal(err)
		}
		counts = rotation.KeySha256
		if current, _ := world.running("kim").CurrentRecoveryKey(); !bytes.Equal(current, counts) || world.running("kim").WaitingRecoveryKey() != nil {
			t.Errorf("signed, and %x counts", current)
		}
	}
	_, shown := ask()
	give(sidecar.MemberRightRead | sidecar.MemberRightKeys)
	if err := world.cosign("lin", shown); !errors.Is(err, sidecar.ErrSidecarTeamProposalUnknown) {
		t.Errorf("signed after kim's rights changed: %v", err)
	}
	if current, _ := world.running("kim").CurrentRecoveryKey(); !bytes.Equal(current, counts) || world.running("kim").WaitingRecoveryKey() != nil {
		t.Errorf("after the change %x counts", current)
	}
}
