//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's methods for an invited person's first device (daemon_member_invites.go), on the Sidecars of
// member_invite_test.go: a remote-mode app makes a link, keeps it, takes joins and asks to join through them, and no
// reply holds a secret (DESIGN §7.5; I-7).

package sidecartest

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The method of a daemon that hosts networks.
func testMembersMethod(t *testing.T, name string, networks ...sidecar.DaemonNetwork) *sidecar.DaemonMethod {
	t.Helper()
	for _, method := range sidecar.DaemonMembersMethods(func() []sidecar.DaemonNetwork { return networks }) {
		if method.Name == name {
			return method
		}
	}
	t.Fatalf("no method %s", name)
	return nil
}

// One call as the app's own daemon answers it in control mode: the reply's JSON.
func (self *testInviteWorld) call(running *sidecar.Sidecar, mode string, name string, params any) (string, error) {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	networkId := running.NetworkId()
	if networkId == nil {
		self.t.Fatal("the device is in no network")
	}
	method := testMembersMethod(self.t, name, sidecar.DaemonNetwork{NetworkId: *networkId, Sidecar: running})
	reply, err := method.Handler(self.admission.Context(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: mode, PeerPid: int64(os.Getpid())},
		NetworkId: *networkId, Sidecar: running, Confirmed: method.Confirm, Params: encoded})
	if err != nil {
		return "", err
	}
	if encoded, err = json.Marshal(reply); err != nil {
		self.t.Fatal(err)
	}
	return string(encoded), nil
}

func (self *testInviteWorld) mustCall(running *sidecar.Sidecar, name string, params any, reply any) string {
	self.t.Helper()
	text, err := self.call(running, sidecar.DaemonModeControl, name, params)
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	if reply != nil {
		if err := json.Unmarshal([]byte(text), reply); err != nil {
			self.t.Fatalf("%s: %s, %v", name, text, err)
		}
	}
	return text
}

// An invite made, kept, asked on, taken and approved through the methods lets the person in, and no reply says a word
// of the secret.
func TestADaemonInvitesAndLetsAPersonIn(t *testing.T) {
	world := newTestInviteWorld(t)
	replies := []string{}
	inviter := &sidecar.DaemonMembersInviterReply{}
	replies = append(replies, world.mustCall(world.running(), sidecar.DaemonMethodMembersInviter, &sidecar.DaemonMembersParams{}, inviter))
	link, err := inviter.Inviter().Link(testInviteBearer("d"))
	if err != nil {
		t.Fatal(err)
	}
	invite := testParseInvite(t, link)
	expireAt := world.admission.Clock().Now().Add(24 * time.Hour)
	replies = append(replies, world.mustCall(world.running(), sidecar.DaemonMethodMembersInviteKeep, &sidecar.DaemonMembersInviteKeepParams{
		Link: link, Email: testInviteEmail, Role: int32(bridge.MemberRole_MEMBER_ROLE_AUDITOR), ExpireAtMs: expireAt.UnixMilli()}, nil))
	list := &sidecar.DaemonMembersInviteListReply{}
	replies = append(replies, world.mustCall(world.running(), sidecar.DaemonMethodMembersInviteList, &sidecar.DaemonMembersParams{}, list))
	if len(list.Invites) != 1 || list.Invites[0].InviteId != invite.InviteId() || list.Invites[0].Email != testInviteEmail ||
		list.Invites[0].Role != int32(bridge.MemberRole_MEMBER_ROLE_AUDITOR) || list.Invites[0].ExpireAtMs != expireAt.UnixMilli() {
		t.Fatalf("the kept invites: %+v", list.Invites)
	}

	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	state := &sidecar.DaemonMembersJoinStateReply{}
	if world.mustCall(phone, sidecar.DaemonMethodMembersJoinState, &sidecar.DaemonMembersParams{}, state); state.Waits {
		t.Error("a device that asked nothing waits")
	}
	replies = append(replies, world.mustCall(phone, sidecar.DaemonMethodMembersJoinAsk, &sidecar.DaemonMembersJoinAskParams{Link: link, MemberId: memberId}, nil))
	replies = append(replies, world.mustCall(phone, sidecar.DaemonMethodMembersJoinState, &sidecar.DaemonMembersParams{}, state))
	if number, err := phone.SafetyNumber(); err != nil || !state.Waits || state.SafetyNumber != number {
		t.Errorf("the device that asked: %+v, its number is %s, %v", state, number, err)
	}

	world.world.Settle()
	join, stranger := world.listed(phone, memberId), sidecar.NewId()
	take := &sidecar.DaemonMembersJoinsTakeReply{}
	replies = append(replies, world.mustCall(world.running(), sidecar.DaemonMethodMembersJoinsTake, &sidecar.DaemonMembersJoinsTakeParams{
		Joins: []*sidecar.DaemonMemberJoin{
			{SidecarId: join.SidecarId, MemberId: join.MemberId, InviteId: join.InviteId, Mac: join.Mac},
			{SidecarId: stranger, MemberId: sidecar.NewId(), InviteId: sidecar.NewId(), Mac: join.Mac},
		}}, take))
	item := world.offered(phone)
	if len(take.Results) != 2 || take.Results[0].ApprovalId == nil || *take.Results[0].ApprovalId != item.ApprovalId || take.Results[0].RefusalId != "" ||
		take.Results[1].SidecarId != stranger || take.Results[1].ApprovalId != nil || take.Results[1].RefusalId != sidecar.SidecarRefusalInviteUnknown {
		t.Fatalf("the joins: %s", replies[len(replies)-1])
	}
	if err := world.laptop.Decide(item.ApprovalId, sidecar.SidecarDecisionApprove); err != nil {
		t.Fatal(err)
	}
	world.letIn(phone, memberId, bridge.MemberRole_MEMBER_ROLE_AUDITOR)

	bearer, fragment, ok := strings.Cut(link, "#")
	if !ok {
		t.Fatal("the link has no fragment")
	}
	for _, reply := range replies {
		if strings.Contains(reply, bearer) || strings.Contains(reply, fragment) || strings.Contains(reply, "ur-invite-") {
			t.Errorf("a reply holds the invite: %s", reply)
		}
	}
}

// The addresses go to the person at the app alone, what changes something needs their confirmation, and an invite they
// forget lets nobody in.
func TestADaemonsInvitesAreThePersonsOwn(t *testing.T) {
	world := newTestInviteWorld(t)
	for name, confirm := range map[string]bool{
		sidecar.DaemonMethodMembersInviter: false, sidecar.DaemonMethodMembersInviteKeep: true, sidecar.DaemonMethodMembersInviteList: false,
		sidecar.DaemonMethodMembersInviteForget: true, sidecar.DaemonMethodMembersJoinsTake: false, sidecar.DaemonMethodMembersJoinsRead: false, sidecar.DaemonMethodMembersJoinAsk: true,
		sidecar.DaemonMethodMembersJoinState: false,
	} {
		if method := testMembersMethod(t, name); method.Confirm != confirm || !method.Network {
			t.Errorf("%s: confirm %t, network %t", name, method.Confirm, method.Network)
		}
	}
	link := world.invite(bridge.MemberRole_MEMBER_ROLE_MEMBER, 24*time.Hour)
	personOnly := []string{sidecar.DaemonMethodMembersInviter, sidecar.DaemonMethodMembersInviteKeep, sidecar.DaemonMethodMembersInviteList,
		sidecar.DaemonMethodMembersInviteForget, sidecar.DaemonMethodMembersJoinsTake, sidecar.DaemonMethodMembersJoinsRead, sidecar.DaemonMethodMembersJoinAsk}
	for _, name := range personOnly {
		if reply, err := world.call(world.running(), sidecar.DaemonModeMcp, name, &sidecar.DaemonMembersParams{}); !errors.Is(err, sidecar.ErrSidecarActMode) {
			t.Errorf("an agent calls %s: %s, %v", name, reply, err)
		}
	}
	phone, memberId := world.enrolled("lin phone"), sidecar.NewId()
	join := world.ask(phone, link, memberId)
	world.mustCall(world.running(), sidecar.DaemonMethodMembersInviteForget, &sidecar.DaemonMembersInviteForgetParams{InviteId: testParseInvite(t, link).InviteId()}, nil)
	if result := world.take(join)[0]; !errors.Is(result.Err, sidecar.ErrSidecarMemberInviteUnknown) {
		t.Errorf("after it was forgotten: %+v", result)
	}
	world.letsNobodyIn("forgotten", phone, memberId)

	for name, params := range map[string]any{
		sidecar.DaemonMethodMembersInviteForget: &sidecar.DaemonMembersInviteForgetParams{},
		sidecar.DaemonMethodMembersJoinsTake:    &sidecar.DaemonMembersJoinsTakeParams{Joins: []*sidecar.DaemonMemberJoin{nil}},
		sidecar.DaemonMethodMembersJoinAsk:      &sidecar.DaemonMembersJoinAskParams{Link: link},
		sidecar.DaemonMethodMembersInviteKeep:   map[string]any{"link": link, "secret": "x"},
	} {
		if _, err := world.call(world.running(), sidecar.DaemonModeControl, name, params); err == nil || strings.Contains(err.Error(), "ur-invite-") {
			t.Errorf("%s took %T: %v", name, params, err)
		}
	}
}

// An agent that runs ur in its own shell speaks control mode too: what descends from a run is refused all but the join's
// state.
func TestAnAgentsTerminalInvitesNobody(t *testing.T) {
	world := newTestInviteWorld(t)
	running := world.running()
	if _, err := world.call(running, sidecar.DaemonModeControl, sidecar.DaemonMethodMembersInviter, &sidecar.DaemonMembersParams{}); err != nil {
		t.Fatalf("the person: %v", err)
	}
	process, err := sidecar.SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := running.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(world.admission.Context(), &sidecar.RunFile{RunId: sidecar.NewId(), Harness: "claude",
		ProcessId: process.Identity.Pid, ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{sidecar.DaemonMethodMembersInviter, sidecar.DaemonMethodMembersInviteKeep, sidecar.DaemonMethodMembersInviteList,
		sidecar.DaemonMethodMembersInviteForget, sidecar.DaemonMethodMembersJoinsTake, sidecar.DaemonMethodMembersJoinsRead, sidecar.DaemonMethodMembersJoinAsk} {
		if reply, err := world.call(running, sidecar.DaemonModeControl, name, &sidecar.DaemonMembersParams{}); !errors.Is(err, sidecar.ErrSidecarActMode) {
			t.Errorf("an agent's shell calls %s: %s, %v", name, reply, err)
		}
	}
	if _, err := world.call(running, sidecar.DaemonModeControl, sidecar.DaemonMethodMembersJoinState, &sidecar.DaemonMembersParams{}); err != nil {
		t.Errorf("the join's state: %v", err)
	}
}

// Params that carry a link print none of it.
func TestADaemonsInviteParamsPrintNothing(t *testing.T) {
	link := testInviteBearer("p")
	for _, params := range []interface {
		String() string
		GoString() string
	}{&sidecar.DaemonMembersInviteKeepParams{Link: link}, &sidecar.DaemonMembersJoinAskParams{Link: link}} {
		if strings.Contains(params.String()+params.GoString(), "ur-invite-") {
			t.Errorf("%T prints its link", params)
		}
	}
}
