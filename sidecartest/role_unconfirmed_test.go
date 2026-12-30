//go:build !js && !ios && !android && !sdk_mobile_bind

// A device that an admin let in and its person never agreed to signs no change of people, whichever way it is asked
// (DESIGN-COMPUTE §16.6's approval_capable), and signs them once its person confirmed it. The log's readers go on
// counting such a signature (§7.9; QD-1473), so each act asks on the device.

package sidecartest

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestADeviceItsPersonNeverConfirmedSignsNoChange(t *testing.T) {
	const loaner, admin, networkAdmin = "loaner", bridge.MemberRole_MEMBER_ROLE_ADMIN, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN
	world := newTestRoleWorld(t, 0, []string{"lin", "sam"}, []string{"tom"})
	admission := world.admission
	ctx := admission.Context()
	// each with a phone from their invitation, which lets in their own laptop
	person := func(name string) (sidecar.Id, *AdmissionDevice) {
		memberId, phone := admission.ConsentedMember(name)
		world.memberIds[name], world.hosts[name] = memberId, world.world.AddHost(name+" laptop", memberId, phone, 0)
		return memberId, phone
	}
	kim, kimsPhone := person("kim")
	ava, avasPhone := person("ava")
	// an Admin lets a second laptop in under kim, who is a member and is asked nothing; later kim becomes an Admin
	world.hosts[loaner] = world.world.AddHost("kim's loaner", kim, world.owner, 0)
	promotion := world.change("owner", "kim", admin)
	if err := world.cosign("lin", world.waiting("lin", promotion.ProposalId)); err != nil || world.role("kim") != admin {
		t.Fatalf("kim is %s: %v", world.role("kim"), err)
	}
	if admission.Consented(world.hosts[loaner].Device, kim) {
		t.Fatal("kim agreed to the loaner")
	}

	// what waits for a signature: a role, and an enclave that a member may not admit
	role := world.change("owner", "tom", networkAdmin)
	admission.SetServiceSettings(&protocol.ServiceSettings{SelfAdmit: protocol.SelfAdmitMode_SELF_ADMIT_MODE_OFF, AuthFeatures: uint32(sidecar.AuthFeatureEnclaves)})
	machine := admission.Device("ava's enclave", sidecar.Id{})
	enclave := admission.Admission(machine, []sidecar.Id{sidecar.EnclaveTagAtom(), sidecar.EnclaveIdTagAtom(admission.Id("ava's enclave"))}, false,
		admission.Clock().Now().Add(24*time.Hour).UnixMilli(), uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE))
	enclave.MemberId = ava.Bytes()
	enclaveId, _ := admission.Propose(avasPhone, bridge.SignedType_SIGNED_SIDECAR_ADMIT, enclave)
	world.world.Settle()

	running := world.running(loaner)
	memberProposal := func(name string) *sidecar.MemberProposal {
		t.Helper()
		proposals, err := world.running(name).ReadMemberProposals(ctx)
		if err != nil || len(proposals) != 1 {
			t.Fatalf("%s reads %d changes of people: %v", name, len(proposals), err)
		}
		return proposals[0]
	}
	suspend := &sidecar.MemberActSubject{Kind: protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND, MemberId: ava}
	clients := &sidecar.MemberActSubject{Kind: protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS, ClientIds: []sidecar.Id{sidecar.NewId()}}
	roleId, addresses := sidecar.NewId(), world.addresses()
	plans := []struct {
		name string
		act  func() error
		want error
	}{
		{name: "a role that a second admin signs", want: sidecar.ErrSidecarApprovalAuthority, act: func() error {
			_, err := running.PlanRoleChange(ava, networkAdmin, testRoleAddress("ava"))
			return err
		}},
		{name: "a role that one admin signs", want: sidecar.ErrSidecarApprovalAuthority, act: func() error {
			_, err := running.PlanRoleChange(ava, bridge.MemberRole_MEMBER_ROLE_AUDITOR, testRoleAddress("ava"))
			return err
		}},
		{name: "an own role's rights", want: sidecar.ErrSidecarApprovalAuthority, act: func() error {
			_, err := running.PlanRoleRights(roleId, sidecar.MemberRightRead|sidecar.MemberRightDevices, []sidecar.Id{ava}, addresses)
			return err
		}},
		{name: "the group that a role follows", want: sidecar.ErrSidecarApprovalAuthority, act: func() error {
			_, err := running.PlanRoleFollow(sidecar.TeamAccessRoleBuiltIn+":auditor", "group:audit@team.example")
			return err
		}},
		{name: "a role by the log's own plan", want: sidecar.ErrMemberRoleSigner, act: func() error {
			_, err := running.PlanMemberRole(ctx, ava, bridge.MemberRole_MEMBER_ROLE_AUDITOR)
			return err
		}},
		{name: "the end of a person's access", want: sidecar.ErrSidecarApprovalAuthority, act: func() error { return running.CheckMemberAct(suspend) }},
		{name: "the removal of clients", want: sidecar.ErrSidecarApprovalAuthority, act: func() error { return running.CheckMemberAct(clients) }},
		{name: "a person's removal", want: sidecar.ErrSidecarApprovalAuthority, act: func() error {
			_, err := running.PlanMemberRemoval(ctx, ava, testRoleAddress("ava"))
			return err
		}},
	}
	for _, plan := range plans {
		if err := plan.act(); !errors.Is(err, plan.want) {
			t.Errorf("unconfirmed, %s: %v, not %v", plan.name, err, plan.want)
		}
	}
	version := admission.Tip().GetVersion()
	shown := world.waiting(loaner, role.ProposalId)
	if shown == nil || shown.Signed || shown.MaySign || shown.Completes {
		t.Errorf("unconfirmed, the waiting role: %+v", shown)
	}
	if held := world.waiting("kim", role.ProposalId); held == nil || !held.MaySign || !held.Completes {
		t.Errorf("the same person's own laptop: %+v", held)
	}
	if err := world.cosign(loaner, shown); !errors.Is(err, sidecar.ErrSidecarTeamProposalUnknown) {
		t.Errorf("unconfirmed, a signature of the waiting role: %v", err)
	}
	proposal := memberProposal(loaner)
	if proposal.MaySign {
		t.Error("unconfirmed, the log's own list lets it sign the waiting role")
	}
	if _, err := running.CosignMemberProposal(ctx, &sidecar.MemberCosignArgs{ProposalId: proposal.ProposalId, Effect: proposal.Effect, Origin: sidecar.SidecarActConfirmed}); !errors.Is(err, sidecar.ErrMemberProposalSigner) {
		t.Errorf("unconfirmed, a signature by the log's own list: %v", err)
	}
	if _, err := running.CosignEnclaveAdmitProposal(ctx, enclaveId, sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrEnclaveAdmitCosigner) {
		t.Errorf("unconfirmed, a signature of the waiting enclave: %v", err)
	}
	removal, err := running.PlanMemberRevoke(ava)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := running.SignMemberRevoke(ctx, ava, removal.PlanId(), sidecar.SidecarActConfirmed, nil); !errors.Is(err, sidecar.ErrSidecarApprovalAuthority) {
		t.Errorf("unconfirmed, the log's removal of a person: %v", err)
	}
	world.world.Settle()
	if now := admission.Tip().GetVersion(); now != version || world.role("tom") == networkAdmin {
		t.Fatalf("a refused signature reached the log: %d entries more, tom is %s", now-version, world.role("tom"))
	}

	// kim agrees to it from a device of their own: the same device signs all of it
	unconfirmed := admission.State()
	world.world.OwnerConfirm(kimsPhone, world.hosts[loaner].Device)
	for _, plan := range plans {
		if err := plan.act(); err != nil {
			t.Errorf("confirmed, %s: %v", plan.name, err)
		}
	}
	statement, err := running.SignMemberAct(ctx, suspend, sidecar.SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	expected := &sidecar.MemberActExpectation{NetworkId: running.Identity().NetworkId, SignerMemberId: kim, Now: admission.Clock().Now(), Subject: suspend}
	if _, err := admission.State().VerifyMemberAct(statement, running.Identity().IdentityPublicKey, expected); err != nil {
		t.Errorf("confirmed, the server's check of the statement: %v", err)
	}
	// the server judges by the log and not by the device's word: at the state before the confirmation it takes none
	if _, err := unconfirmed.VerifyMemberAct(statement, running.Identity().IdentityPublicKey, expected); !errors.Is(err, sidecar.ErrMemberActRight) {
		t.Errorf("unconfirmed, the server's check of the statement: %v", err)
	}
	if _, err := running.CosignEnclaveAdmitProposal(ctx, enclaveId, sidecar.SidecarActConfirmed, nil); err != nil {
		t.Errorf("confirmed, the waiting enclave: %v", err)
	}
	if shown = world.waiting(loaner, role.ProposalId); shown == nil || !shown.MaySign || !shown.Completes || !memberProposal(loaner).MaySign {
		t.Fatalf("confirmed, the waiting role: %+v", shown)
	}
	if err := world.cosign(loaner, shown); err != nil || world.role("tom") != networkAdmin {
		t.Errorf("confirmed, tom is %s: %v", world.role("tom"), err)
	}
	if removal, err = running.PlanMemberRevoke(ava); err != nil {
		t.Fatal(err)
	}
	if _, err := running.SignMemberRevoke(ctx, ava, removal.PlanId(), sidecar.SidecarActConfirmed, nil); err != nil {
		t.Errorf("confirmed, the log's removal of a person: %v", err)
	}
	world.world.Settle()
	if admission.State().Member(ava) != nil {
		t.Error("ava is still a member")
	}
}
