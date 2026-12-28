//go:build !js && !ios && !android && !sdk_mobile_bind

// The joins a device reads itself, for a person whose only device runs `ur` (api_member_joins.go), on the Sidecars of
// member_invite_test.go: every waiting device over all pages becomes an item, a device without an invite asks api
// nothing, and a new device takes its anchor from its link (DESIGN §7.5).

package sidecartest

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Two people wait on two pages. Both are items after one read, and one yes lets the first in.
func TestADeviceReadsTheJoinsOfItsInvites(t *testing.T) {
	world := newTestInviteWorld(t)
	world.world.Settle()
	reply := &sidecar.DaemonMembersJoinsTakeReply{}
	if world.mustCall(world.running(), sidecar.DaemonMethodMembersJoinsRead, &sidecar.DaemonMembersParams{}, reply); len(reply.Results) != 0 ||
		world.api.RouteCount(FakeApiInviteJoinsRoute) != 0 {
		t.Fatalf("with no invite: %+v after %d reads", reply.Results, world.api.RouteCount(FakeApiInviteJoinsRoute))
	}

	phones, memberIds := []*sidecar.Sidecar{}, []sidecar.Id{}
	for _, name := range []string{"lin phone", "kim phone"} {
		phone, memberId := world.enrolled(name), sidecar.NewId()
		world.ask(phone, world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour), memberId)
		world.api.SetInviteJoinMember(phone.Identity().SidecarId, memberId)
		phones, memberIds = append(phones, phone), append(memberIds, memberId)
	}
	world.world.Settle()
	world.mustCall(world.running(), sidecar.DaemonMethodMembersJoinsRead, &sidecar.DaemonMembersParams{}, reply)
	if len(reply.Results) != 2 || reply.Results[0].ApprovalId == nil || reply.Results[1].ApprovalId == nil || world.api.RouteCount(FakeApiInviteJoinsRoute) != 2 {
		t.Fatalf("%+v after %d reads", reply.Results, world.api.RouteCount(FakeApiInviteJoinsRoute))
	}
	for _, phone := range phones {
		world.offered(phone)
	}
	if err := world.laptop.Decide(world.item(phones[0]).ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	world.letIn(phones[0], memberIds[0], bridge.MemberRole_MEMBER_ROLE_MEMBER)

	// what api can't answer takes nobody off the list
	if _, err := world.world.net.Faults().Add(&FaultPlan{Op: FaultOpHttp, KeyPrefix: "/network/member-invite-joins", Result: FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if _, err := world.call(world.running(), sidecar.DaemonModeControl, sidecar.DaemonMethodMembersJoinsRead, &sidecar.DaemonMembersParams{}); err == nil {
		t.Error("a failed read answered")
	}
	world.offered(phones[1])
}

// A device that just enrolled has no anchor. It takes the link's as it asks, and then refuses another genesis.
func TestAnAskingDeviceAnchorsToItsLink(t *testing.T) {
	world := newTestInviteWorld(t)
	added, err := world.world.net.AddSidecarIn("lin phone", world.admission.NetworkId(), sidecar.DefaultSidecarSettings())
	if err != nil {
		t.Fatal(err)
	}
	phone := added.Sidecar()
	if _, err := phone.Anchor(); !errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
		t.Fatalf("anchored before it asked: %v", err)
	}
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	pin := testParseInvite(t, link).Fragment().EnrollAnchor()
	if err := phone.AskToJoin(world.admission.Context(), testParseInvite(t, link), sidecar.NewId(), true); !errors.Is(err, sidecar.ErrMemberInviteJoinEphemeral) {
		t.Errorf("an ephemeral device: %v", err)
	}
	if _, err := phone.Anchor(); !errors.Is(err, sidecar.ErrSidecarStoreAbsent) {
		t.Errorf("a refused ask anchored the device: %v", err)
	}
	world.ask(phone, link, sidecar.NewId())
	genesisChain := world.admission.GenesisChain()
	anchor, err := phone.Anchor()
	if err != nil || !bytes.Equal(anchor.GenesisSha256, genesisChain[:]) || anchor.Source != sidecar.SidecarAnchorInvite ||
		pin.HeadVersion == 0 || anchor.Head.GetVersion() != pin.HeadVersion || !bytes.Equal(anchor.Head.GetChain(), pin.HeadChain) {
		t.Fatalf("the anchor: %+v, %v", anchor, err)
	}
	// a log from before the link was made, as from before a removal
	if err := anchor.Check(genesisChain[:], &bridge.AuthPin{Version: pin.HeadVersion - 1, Chain: pin.HeadChain}); !errors.Is(err, sidecar.ErrSidecarAnchorMismatch) {
		t.Errorf("an older log: %v", err)
	}
	if err := phone.TrustFirstUse(bytes.Repeat([]byte{1}, len(genesisChain))); !errors.Is(err, sidecar.ErrSidecarAnchorMismatch) {
		t.Errorf("another genesis afterwards: %v", err)
	}
}
