//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Two people's devices edit one Team's policy at the same time (acl_policy_edit_plan.go): an Owner's computer as its app
// does, through the daemon's methods (daemon_team_rules.go), and an Admin's phone in the app itself. A plan that somebody
// else's save overtook files nothing, and what neither of them touched stays as it was written.

package sidecar_test

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Its comment, its spacing and its last rule are nobody's edit.
const testAclDevicesPolicy = `{
  // who works at night
  "groups":    { "group:night": [] },
  "tagOwners": { "tag:db": ["autogroup:admin"] },
  "grants": [
    { "src": ["autogroup:member"],   "dst": ["autogroup:self"], "allow": ["dial"] }, // everybody's own
  ],
}
`

type testAclDevicesWorld struct {
	*configFollowWorld
	network *sidecartest.AdmissionNet
	// the Owner's, which a daemon hosts, and the Admin's
	computer *sidecar.Sidecar
	phone    *sidecar.Sidecar
}

func newTestAclDevicesWorld(t *testing.T) *testAclDevicesWorld {
	t.Helper()
	follow := newTestCarryFollowWorld(t)
	network := follow.networks[0]
	testTeamLimits(follow, network)
	self := &testAclDevicesWorld{configFollowWorld: follow, network: network, computer: follow.host(network, nil)}
	ada := network.AdmitMember(network.Owner(), "ada", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	instance, err := follow.net.StartInstance("phone", &sidecartest.TestInstanceArgs{Start: follow.follow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	if self.phone, err = instance.AddSidecarIn(network.NetworkId(), nil); err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), self.phone.Identity(), ada, 0)
	network.MustLand(network.Sign(network.Owner(), bridge.SignedType_SIGNED_ADMIN_SET, network.AdminSet([]sidecar.Id{network.Owner().MemberId}, []sidecar.Id{ada}, 0)))
	network.Fold(true)
	network.SaveAclPolicy([]byte(testAclDevicesPolicy), sidecartest.AclSaveMembers{})
	self.both()
	return self
}

// Waits for both devices to stand at the tip. A device's own save lands without the world's hand, so the world reads the
// log first: before that its tip is the one from before the save, at which the other device already stands.
func (self *testAclDevicesWorld) both() {
	self.t.Helper()
	self.network.Sync()
	self.standing(self.computer, self.network)
	self.standing(self.phone, self.network)
}

// The policy as the phone's verified log has it.
func (self *testAclDevicesWorld) policy() string {
	self.t.Helper()
	client := self.standing(self.phone, self.network)
	return string(testCarryBaseHead(self.t, self.configFollowWorld, self.network, client.State()).File(sidecar.ConfigHeadPolicyPath))
}

// One call of the computer's app, its reply decoded into reply.
func (self *testAclDevicesWorld) call(mode string, name string, confirmed bool, params *sidecar.DaemonTeamRulesParams, reply any) error {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	hosted := func() []sidecar.DaemonNetwork {
		return []sidecar.DaemonNetwork{{NetworkId: self.network.NetworkId(), Sidecar: self.computer}}
	}
	for _, method := range sidecar.DaemonTeamRulesMethods(hosted) {
		if method.Name != name {
			continue
		}
		if !method.Network || method.Confirm != (name == sidecar.DaemonMethodTeamRulesSave) {
			self.t.Errorf("%s: network %t, confirm %t", name, method.Network, method.Confirm)
		}
		answer, err := method.Handler(self.ctx, &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: mode, PeerPid: int64(os.Getpid())},
			NetworkId: self.network.NetworkId(), Sidecar: self.computer, Params: encoded, Confirmed: confirmed})
		if err != nil {
			return err
		}
		if encoded, err = json.Marshal(answer); err != nil {
			self.t.Fatal(err)
		}
		if err := json.Unmarshal(encoded, reply); err != nil {
			self.t.Fatal(err)
		}
		return nil
	}
	self.t.Fatalf("no method %s", name)
	return nil
}

func testAclDevicesRule(id string, src string) *sidecar.AclPolicyEdit {
	return &sidecar.AclPolicyEdit{Act: sidecar.AclPolicyEditRuleAdd, Kind: sidecar.TeamAccessRuleGrant,
		Rule: &sidecar.AclPolicyRuleFields{Id: id, Src: []string{src}, Dst: []string{"tag:db"}, Allow: []string{"dial"}}}
}

func TestTwoDevicesEditTheTeamsPolicy(t *testing.T) {
	world := newTestAclDevicesWorld(t)
	const plans, saves = sidecar.DaemonMethodTeamRulesPlan, sidecar.DaemonMethodTeamRulesSave

	computers := &sidecar.DaemonTeamRulesParams{Editing: &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{testAclDevicesRule("night-db", "group:night")}}}
	plan := &sidecar.AclPolicyEditPlan{}
	if err := world.call(sidecar.DaemonModeControl, plans, false, computers, plan); err != nil || plan.Digest == "" || len(plan.Changes) != 1 {
		t.Fatalf("the computer's plan is %+v, %v", plan, err)
	}

	// the phone makes a role of the Team's own in between
	roleId := sidecar.NewId()
	phones := &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditRoleAdd,
		Role: &sidecar.AclOwnRole{Id: roleId, Name: "On call", Group: "group:on-call", Tag: "tag:pager", Range: "/24"}}}}
	phonePlan, err := world.phone.PlanAclPolicyEdits(world.ctx, phones)
	if err != nil || phonePlan.Digest == "" || len(phonePlan.Refusals) != 0 {
		t.Fatalf("the phone's plan is %+v, %v", phonePlan, err)
	}
	if _, err := world.phone.SaveAclPolicyEdits(world.ctx, phones, phonePlan.Digest, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.both()
	between := world.policy()

	// the computer's plan is of a policy that is no longer in force, so its save files nothing
	computers.Digest = plan.Digest
	if err := world.call(sidecar.DaemonModeControl, saves, true, computers, &sidecar.DaemonTeamRulesSaveReply{}); !errors.Is(err, sidecar.ErrAclSaveUnconfirmed) {
		t.Errorf("a plan that was overtaken: %v", err)
	}
	if world.policy() != between {
		t.Fatal("a refused save changed the policy")
	}

	// neither without the person, nor for an agent, nor in another mode
	if err := world.call(sidecar.DaemonModeControl, plans, false, computers, plan); err != nil || plan.Digest == "" || plan.Digest == computers.Digest {
		t.Fatalf("the computer's second plan is %+v, %v", plan, err)
	}
	computers.Digest = plan.Digest
	if err := world.call(sidecar.DaemonModeControl, saves, false, computers, &sidecar.DaemonTeamRulesSaveReply{}); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Errorf("a save that nobody confirmed: %v", err)
	}
	if err := world.call(sidecar.DaemonModeMcp, plans, false, computers, plan); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Errorf("a plan for an agent: %v", err)
	}

	reply := &sidecar.DaemonTeamRulesSaveReply{}
	if err := world.call(sidecar.DaemonModeControl, saves, true, computers, reply); err != nil || reply.N == 0 {
		t.Fatalf("the computer's save: %+v, %v", reply, err)
	}
	world.both()

	// both changes stand, and the rest is as it was written
	after := world.policy()
	for _, kept := range []string{"  // who works at night\n", `"groups":    {`, `{ "src": ["autogroup:member"],   "dst": ["autogroup:self"], "allow": ["dial"] }, // everybody's own`, "On call", "night-db"} {
		if !strings.Contains(after, kept) {
			t.Errorf("%q isn't in the policy:\n%s", kept, after)
		}
	}
	for name, device := range map[string]*sidecar.Sidecar{"the computer": world.computer, "the phone": world.phone} {
		access, err := device.TeamAccess()
		if err != nil {
			t.Fatal(err)
		}
		role := slices.IndexFunc(access.OwnRoles, func(role *sidecar.AclOwnRole) bool { return role.Id == roleId })
		if role < 0 || access.OwnRoles[role].Range != "16.0/24" || access.OwnRoles[role].Group != "group:on-call" {
			t.Errorf("%s reads the roles %+v", name, access.OwnRoles)
		}
		if !slices.ContainsFunc(access.Rules, func(rule *sidecar.TeamAccessRule) bool { return rule.DocumentId == "night-db" }) {
			t.Errorf("%s doesn't read the computer's rule", name)
		}
	}
}

// A new role's rule and people are planned in one go, on the document as the edits leave it; and a role that is there
// already isn't made twice when the same edits come again.
func TestARoleIsMadeOnceOnTheLog(t *testing.T) {
	world := newTestAclDevicesWorld(t)
	role := &sidecar.AclOwnRole{Id: sidecar.NewId(), Name: "Machines", Tag: "tag:machines"}
	editing := &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditRoleAdd, Role: role}, testAclDevicesRule("machines-db", "tag:machines")}}
	plan, err := world.phone.PlanAclPolicyEdits(world.ctx, editing)
	if err != nil || plan.Digest == "" || len(plan.Changes) != 2 || plan.Changes[0].Role != "Machines" {
		t.Fatalf("the plan is %+v, %v", plan, err)
	}
	if _, err := world.phone.SaveAclPolicyEdits(world.ctx, editing, plan.Digest, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.both()
	if plan, err = world.computer.PlanAclPolicyEdits(world.ctx, editing); err != nil || plan.Digest != "" || !slices.Contains(plan.Conflicts, 0) {
		t.Errorf("the same role again: %+v, %v", plan, err)
	}
	remove := &sidecar.AclPolicyEditing{Edits: []*sidecar.AclPolicyEdit{{Act: sidecar.AclPolicyEditRoleRemove, RoleId: &role.Id}}}
	if plan, err = world.computer.PlanAclPolicyEdits(world.ctx, remove); err != nil || plan.Digest == "" || len(plan.Changes) != 1 {
		t.Fatalf("its removal: %+v, %v", plan, err)
	}
	if _, err := world.computer.SaveAclPolicyEdits(world.ctx, remove, plan.Digest, sidecar.SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.both()
	if policy := world.policy(); strings.Contains(policy, "Machines") || !strings.Contains(policy, `"tag:machines"`) || !strings.Contains(policy, "machines-db") {
		t.Errorf("without the role the policy is\n%s", policy)
	}
}
