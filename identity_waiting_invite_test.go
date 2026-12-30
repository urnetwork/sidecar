//go:build !sidecar_http && !ios_extension && !js

package sidecar

// An invited person's first device as api names it in a core answer (identity_waiting_devices.go, openInvitedDevices):
// the device that made the invite tells its person, by the join's proof alone, and a yes reads the device once more.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Answers GET /network/member-invite-joins with the joins it holds, and passes on everything else.
type testInviteJoinList struct {
	fallback http.RoundTripper
	joins    []*SidecarMemberJoin
	reads    int
}

func (self *testInviteJoinList) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != "GET" || request.URL.Path != "/network/member-invite-joins" {
		return self.fallback.RoundTrip(request)
	}
	self.reads++
	joins := []map[string]any{}
	for _, join := range self.joins {
		joins = append(joins, map[string]any{"sidecar_id": join.SidecarId, "member_id": join.MemberId, "invite_id": join.InviteId, "mac": join.Mac})
	}
	return testApiAnswer(http.StatusOK, map[string]any{"unverified_joins": joins, "more": false})
}

// A device that made an invite, and the person's first device, which asked by it.
type testInvitedWorld struct {
	*testCleanupWorld
	list   *testInviteJoinList
	reply  *sidecarIdentityReply
	device SidecarSyncCoreDevice
	join   *SidecarMemberJoin
}

func newTestInvitedWorld(t *testing.T) *testInvitedWorld {
	t.Helper()
	world := newTestCleanupWorld(t, 100, nil)
	running, target, memberId, inviteId := world.sidecar, NewId(), NewId(), NewId()
	genesisChain := world.net.log.State().genesisChain
	if err := running.TrustFirstUse(genesisChain[:]); err != nil {
		t.Fatal(err)
	}
	signed := testBrowserBinding(t, world, target, false)
	binding, err := VerifySidecarIdentityBinding(signed)
	if err != nil {
		t.Fatal(err)
	}
	secret, now := bytes.Repeat([]byte{7}, memberInviteSecretByteCount), running.clock.Now()
	if err := running.putMemberInvite(running.currentCoreSecrets(), &sidecarMemberInvite{
		Version: sidecarMemberInviteVersion, NetworkId: world.net.networkId, InviteId: inviteId, Email: "person@example.com",
		Role: int32(bridge.MemberRole_MEMBER_ROLE_MEMBER), MadeAtMs: now.UnixMilli(), ExpireAtMs: now.Add(time.Hour).UnixMilli(),
		JoinSecret: bytes.Clone(secret),
	}); err != nil {
		t.Fatal(err)
	}
	mac, err := (&MemberInviteFragment{JoinSecret: secret}).JoinMac(&MemberInviteJoin{
		NetworkId: world.net.networkId, InviteId: inviteId, SidecarId: target, IdentityPublicKey: binding.IdentityPublicKey, MemberId: memberId,
	})
	if err != nil {
		t.Fatal(err)
	}
	self := &testInvitedWorld{testCleanupWorld: world,
		reply: &sidecarIdentityReply{SidecarId: &target, Status: "active", IdentityAlg: configIdentityAlgDouble,
			IdentityPublicKey: binding.IdentityPublicKey, Binding: signed},
		device: SidecarSyncCoreDevice{SidecarId: target, MemberId: memberId, InviteId: &inviteId},
		join:   &SidecarMemberJoin{SidecarId: target, MemberId: memberId, InviteId: inviteId, Mac: mac},
	}
	self.list = &testInviteJoinList{fallback: &testBrowserLookup{fallback: world.api, reply: self.reply}, joins: []*SidecarMemberJoin{self.join}}
	running.sidecarApi.setTransport(self.list)
	return self
}

// Waits until no pass runs over the devices that wait: the world's own authority began one, and so does an entry. The
// Sidecar runs one at a time, so a test that runs one by itself first waits for that one, or both ask about one device.
func awaitWaitingDevicesPass(t *testing.T, sidecar *Sidecar) {
	t.Helper()
	waiting := &sidecar.waitingDevices
	awaitTestState(t, "the end of the pass over the devices that wait", func() bool {
		waiting.stateLock.Lock()
		defer waiting.stateLock.Unlock()
		return !waiting.running
	})
}

// Has the device look at what api names, and answers the open items of a device that asks to be let in.
func (self *testInvitedWorld) look() []*SidecarApprovalItem {
	self.t.Helper()
	awaitWaitingDevicesPass(self.t, self.sidecar)
	self.sidecar.waitingDevices.set([]SidecarSyncCoreDevice{self.device})
	if err := self.sidecar.openWaitingDevicesPass(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	items, err := self.sidecar.PendingApprovals()
	if err != nil {
		self.t.Fatal(err)
	}
	return slices.DeleteFunc(items, func(item *SidecarApprovalItem) bool { return item.Kind != SidecarApprovalAdmission })
}

// The person who sent the invite is told once that the invited device asks, without opening a list: with the proof's own
// item, which one yes lets in.
func TestTheInviterIsToldOfTheInvitedDevice(t *testing.T) {
	world := newTestInvitedWorld(t)
	var items []*SidecarApprovalItem
	for range 2 {
		items = world.look()
	}
	events := world.events.of(SidecarEventApprovalPending)
	if len(items) != 1 || items[0].Invite == nil || items[0].SidecarId == nil || *items[0].SidecarId != world.join.SidecarId {
		t.Fatalf("%d items: %+v", len(items), items)
	}
	if len(events) != 1 || *events[0].ApprovalId != items[0].ApprovalId || *events[0].SidecarId != world.join.SidecarId {
		t.Fatalf("%d events: %+v", len(events), events)
	}
	if world.list.reads != 1 {
		t.Errorf("the joins were read %d times", world.list.reads)
	}
	if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if row := world.catchUp().SidecarRow(world.join.SidecarId); row.GetCapabilities() != testCapabilityInvited {
		t.Fatalf("the row: %v", row)
	}
}

// Api's word that a device came by an invite asks nobody by itself: not where the join is not the link's, not where api
// lists none, and not for an invite another device made, whose joins this one doesn't read.
func TestAnInvitedDeviceWithoutItsProofAsksNobody(t *testing.T) {
	for name, edit := range map[string]func(world *testInvitedWorld){
		"a changed proof":         func(world *testInvitedWorld) { world.join.Mac[0] ^= 1 },
		"another member's":        func(world *testInvitedWorld) { world.join.MemberId = NewId() },
		"no join":                 func(world *testInvitedWorld) { world.list.joins = nil },
		"another device's invite": func(world *testInvitedWorld) { other := NewId(); world.device.InviteId = &other },
	} {
		world := newTestInvitedWorld(t)
		edit(world)
		if items := world.look(); len(items) != 0 {
			t.Errorf("%s: asked about %+v", name, items[0])
		}
		if events := world.events.of(SidecarEventApprovalPending); len(events) != 0 {
			t.Errorf("%s: told of %+v", name, events[0])
		}
		if name == "another device's invite" && world.list.reads != 0 {
			t.Errorf("%s: read the joins", name)
		}
		if invites, err := world.sidecar.MemberInvites(); err != nil || len(invites) != 1 {
			t.Errorf("%s: the invite was spent: %v", name, err)
		}
	}
}

// A crash after the invite was bound to the device and before anything was signed leaves the item open: a yes goes on
// with the same device, and the invite is erased once the log holds it.
func TestAnApprovalGoesOnAfterACrashBeforeItsSignature(t *testing.T) {
	world := newTestInvitedWorld(t)
	items := world.look()
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	if err := world.sidecar.bindMemberInvite(world.join.InviteId, world.join.SidecarId, true); err != nil {
		t.Fatal(err)
	}
	if again := world.look(); len(again) != 1 || again[0].ApprovalId != items[0].ApprovalId || again[0].Refusal != nil {
		t.Fatalf("after the crash: %+v", again)
	}
	if err := world.sidecar.DecideApproval(t.Context(), items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if row := world.catchUp().SidecarRow(world.join.SidecarId); row.GetCapabilities() != testCapabilityInvited {
		t.Fatalf("the row: %v", row)
	}
	if err := world.sidecar.settleMemberInvites(world.sidecar.authority()); err != nil {
		t.Fatal(err)
	}
	if invites, err := world.sidecar.MemberInvites(); err != nil || len(invites) != 0 {
		t.Errorf("a used invite is kept: %d, %v", len(invites), err)
	}
}

// A person removed, or a device signed out, after the item opened is let in by no yes: the log holds neither yet, so the
// approval reads the device from api again, signs nothing and leaves the invite unspent.
func TestAnInvitedDeviceIsReadAgainAtItsApproval(t *testing.T) {
	world := newTestInvitedWorld(t)
	items := world.look()
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	approve := func(ctx context.Context) error {
		return world.sidecar.DecideApproval(ctx, items[0].ApprovalId, SidecarDecisionApprove, SidecarActConfirmed, nil)
	}
	world.reply.Status = "revoked"
	if err := approve(t.Context()); !errors.Is(err, ErrSidecarAdmissionIdentity) {
		t.Errorf("the approval of a removed person's device: %v", err)
	}
	state := world.catchUp()
	if state.SidecarRow(world.join.SidecarId) != nil || state.Member(world.join.MemberId) != nil {
		t.Error("a removed person was let in")
	}
	invite, err := world.sidecar.memberInvite(world.join.InviteId)
	if err != nil {
		t.Fatal(err)
	}
	if invite.UsedBySidecarId != nil {
		t.Error("the refused approval used the invite")
	}
	invite.erase()

	world.reply.Status = "active"
	if err := approve(t.Context()); err != nil {
		t.Fatalf("the approval of a standing person's device: %v", err)
	}
	if row := world.catchUp().SidecarRow(world.join.SidecarId); row == nil {
		t.Error("the standing person's device is not in")
	}
}
