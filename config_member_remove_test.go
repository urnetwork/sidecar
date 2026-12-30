// TEAM-M6-11's member removal on the device, on the test network and the act harness: the plan names the member's
// devices, its tagged agents and the repos that rotate; an AdminSet member's MemberRevoke is k of n; from its position
// every reader masks the member's devices in the directory and never its tagged agents, which keep their grants under
// autogroup:admin until a SponsorSet, and the config's holders shrink there so a write needs a covering generation
// (FS-87's M6 masking and gate cases, Q-TEAM-8); and the server's denials owed a signature. The act itself is
// config_member_remove_sign_test.go's.

package sidecar

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network with a member, its consented device and a tagged agent it admitted, sponsored by it.
func newTestConfigMemberRemoveNet(t *testing.T) (*testConfigNet, Id, testConfigDevice, testConfigDevice) {
	t.Helper()
	net := newTestConfigNet(t)
	member, first := net.consentedMember("leaving")
	tagId := testConfigId("leaving tag")
	net.withTagOwner(tagId, member)
	agent := net.device("leaving agent", Id{})
	net.mustPost(first, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, false, net.timeMs+24*60*60*1000, 0))
	if sponsor, ok := net.log.State().Sponsor(agent.sidecarId); !ok || sponsor != member {
		t.Fatalf("the agent's sponsor: %v %v", sponsor, ok)
	}
	return net, member, first, agent
}

// The plan of a removal outside the AdminSet: one Owner's or Admin's signature, the member's device revoked, its agent
// kept, and the config among the repos whose holders shrink.
func TestAMemberRevokePlanNamesDevicesAgentsAndRepos(t *testing.T) {
	net, member, first, agent := newTestConfigMemberRemoveNet(t)
	plan, err := net.log.State().MemberRevokePlan(member)
	if err != nil {
		t.Fatal(err)
	}
	if plan.AdminSet || plan.Signatures != 1 || plan.MemberId != member || !proto.Equal(plan.Pin, net.log.State().Pin()) {
		t.Errorf("the plan: admin set %v, %d signatures", plan.AdminSet, plan.Signatures)
	}
	if !slices.Equal(plan.DeviceIds, []Id{first.sidecarId}) || !slices.Equal(plan.AgentIds, []Id{agent.sidecarId}) {
		t.Errorf("devices %v, agents %v", plan.DeviceIds, plan.AgentIds)
	}
	if !slices.Contains(plan.ReposRotating, net.configRepoId()) {
		t.Errorf("the config is not among the repos that rotate: %v", plan.ReposRotating)
	}
	if _, err := net.log.State().MemberRevokePlan(testConfigId("nobody")); !errors.Is(err, ErrMemberPlanNoMember) {
		t.Errorf("an unknown member: %v", err)
	}
}

// An AdminSet member's MemberRevoke is an authority statement: k of n, here 2 of 3.
func TestAMemberRevokePlanOfAnAdminSetMemberNeedsKOfN(t *testing.T) {
	team := newTestConfigTeam(t)
	plan, err := team.log.State().MemberRevokePlan(team.adminC.memberId)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.AdminSet || plan.Signatures != 2 || !slices.Equal(plan.DeviceIds, []Id{team.adminC.sidecarId}) {
		t.Errorf("the plan: admin set %v, %d signatures, devices %v", plan.AdminSet, plan.Signatures, plan.DeviceIds)
	}
}

// FS-87's M6 masking: before the MemberRevoke's position no reader masks the member's device, from it every reader
// does, a second reader alike, and the tagged agent never; the agent keeps its grants with autogroup:admin as its
// sponsor until a SponsorSet; and the config's holders shrink at that position, so a write needs a generation covering
// it (§7.10's gate).
func TestAMemberRevokeMasksItsDevicesFromItsPosition(t *testing.T) {
	net, member, first, agent := newTestConfigMemberRemoveNet(t)
	before := net.log.State()
	if before.MaskedInDirectory(first.sidecarId) || before.MaskedInDirectory(agent.sidecarId) {
		t.Fatal("masked before the removal")
	}
	revoked := net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: member.Bytes()})
	position := revoked.Pin.GetVersion()
	for name, state := range map[string]*ConfigState{"the reader": net.log.State(), "a second reader": net.newReader().State()} {
		if !state.MaskedInDirectory(first.sidecarId) {
			t.Errorf("%s does not mask the removed member's device", name)
		}
		if state.MaskedInDirectory(agent.sidecarId) {
			t.Errorf("%s masks the removed member's tagged agent", name)
		}
	}
	if net.statesAt[position-1].MaskedInDirectory(first.sidecarId) {
		t.Error("the state before the removal masks the device")
	}
	state := net.log.State()
	if _, ok := state.Sponsor(agent.sidecarId); ok {
		t.Error("a removed member still sponsors its agent")
	}
	if row := state.SidecarRow(agent.sidecarId); row.GetRevokedAt() != 0 || len(row.GetTagIds()) == 0 {
		t.Error("the agent lost its admission or its tags")
	}
	if shrunkAt := state.ShrunkAt(net.configRepoId()); shrunkAt != position {
		t.Errorf("the config's holders shrank at %d, the removal is at %d", shrunkAt, position)
	}
	// the directory's own view asks the same
	view := &configDirectoryAuth{state: state}
	if !view.Masked(first.sidecarId) || view.Masked(agent.sidecarId) {
		t.Error("the directory's view disagrees with the state's mask")
	}
	// a never-admitted sidecar is the standing rule's, not the mask's
	if state.MaskedInDirectory(testConfigId("a stranger")) {
		t.Error("a sidecar never admitted is masked")
	}
}

// The members the config holds that api no longer lists are the removals api denied and no device signed.
func TestUnsignedMemberRemovalsAreTheConfigsMembersApiDropped(t *testing.T) {
	net, member, _, _ := newTestConfigMemberRemoveNet(t)
	other, _ := net.consentedMember("staying")
	state := net.log.State()
	if owed := state.UnsignedMemberRemovals([]Id{net.ownerMemberId, member, other}); len(owed) != 0 {
		t.Errorf("owed with every member listed: %v", owed)
	}
	if owed := state.UnsignedMemberRemovals([]Id{net.ownerMemberId, other}); !slices.Equal(owed, []Id{member}) {
		t.Errorf("owed: %v", owed)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: member.Bytes()})
	if owed := net.log.State().UnsignedMemberRemovals([]Id{net.ownerMemberId, other}); len(owed) != 0 {
		t.Errorf("owed once signed: %v", owed)
	}
}

// A Sidecar answers for its newest verified state, and for a list that names nobody it calls nobody removed.
func TestSidecarUnsignedMemberRemovals(t *testing.T) {
	net, member, _, _ := newTestConfigMemberRemoveNet(t)
	other, _ := net.consentedMember("staying")
	core, _, _, _ := newTestMemberRemoveSidecar(t, net)
	if owed, err := core.UnsignedMemberRemovals([]Id{net.ownerMemberId, other}); err != nil || !slices.Equal(owed, []Id{member}) {
		t.Errorf("owed: %v, %v", owed, err)
	}
	if owed, err := core.UnsignedMemberRemovals(nil); err != nil || len(owed) != 0 {
		t.Errorf("owed of a list that names nobody: %v, %v", owed, err)
	}
}

// An act authority that holds the test network's state, which the member's removal plans from, and says whether a
// proposal pends.
type testMemberRemoveAuthority struct {
	*testActAuthority
	stateLock sync.Mutex
	state     *ConfigState
	pending   map[string]bool
}

func (self *testMemberRemoveAuthority) State() *ConfigState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.state
}

func (self *testMemberRemoveAuthority) setState(state *ConfigState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.state = state
}

// Changes the act authority's state under its lock.
func (self *testMemberRemoveAuthority) edit(change func()) {
	self.testActAuthority.stateLock.Lock()
	defer self.testActAuthority.stateLock.Unlock()
	change()
}

func (self *testMemberRemoveAuthority) PendingProposal(proposalId []byte) *bridge.ProposalRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pending[string(proposalId)] {
		return &bridge.ProposalRow{}
	}
	return nil
}

func (self *testMemberRemoveAuthority) Settings() *bridge.ProjectionSettings {
	return self.State().Settings()
}

// The act harness's sidecar with the member-removal authority over the test network, and its effects installed.
func newTestMemberRemoveSidecar(t *testing.T, net *testConfigNet) (*Sidecar, *testMemberRemoveAuthority, *testDeltaApi, *revokeTestEffects) {
	t.Helper()
	sidecar, actAuthority, deltaApi := newActTestSidecar(t)
	authority := &testMemberRemoveAuthority{testActAuthority: actAuthority, state: net.log.State(), pending: map[string]bool{}}
	t.Cleanup(sidecar.InstallAuthority(authority))
	effects := newRevokeTestEffects()
	t.Cleanup(sidecar.InstallRevokeEffects(effects))
	return sidecar, authority, deltaApi, effects
}

// newTestMemberRemoveSidecar's as the Owner's own device, which signs a removal: one that its person agreed to
// (DESIGN-COMPUTE §16.6).
func newTestMemberRemover(t *testing.T, net *testConfigNet) (*Sidecar, *testMemberRemoveAuthority, *testDeltaApi, *revokeTestEffects) {
	t.Helper()
	sidecar, authority, deltaApi, effects := newTestMemberRemoveSidecar(t, net)
	sidecar.stateLock.Lock()
	defer sidecar.stateLock.Unlock()
	sidecar.identity.SidecarId = net.owner.sidecarId
	return sidecar, authority, deltaApi, effects
}

// The id of the plan that a person is shown now.
func testMemberRevokePlanId(t *testing.T, sidecar *Sidecar, memberId Id) string {
	t.Helper()
	plan, err := sidecar.PlanMemberRevoke(memberId)
	if err != nil {
		t.Fatal(err)
	}
	return plan.PlanId()
}

// Each thing that a plan says is part of its id, and the position that it was read at is not.
func TestAMemberRevokePlansIdIsWhatItDoes(t *testing.T) {
	first, second := NewId(), NewId()
	plan := func(change func(plan *MemberRevokePlan)) string {
		made := &MemberRevokePlan{MemberId: first, Role: bridge.MemberRole_MEMBER_ROLE_MEMBER, Signatures: 1, DeviceIds: []Id{first}, AgentIds: []Id{second}}
		change(made)
		return made.PlanId()
	}
	same := plan(func(plan *MemberRevokePlan) {})
	if plan(func(plan *MemberRevokePlan) { plan.Pin = &bridge.AuthPin{Version: 9} }) != same || len(same) != 64 {
		t.Errorf("the id %q", same)
	}
	seen := map[string]bool{same: true}
	for i, change := range []func(plan *MemberRevokePlan){
		func(plan *MemberRevokePlan) { plan.MemberId = second },
		func(plan *MemberRevokePlan) { plan.Role = bridge.MemberRole_MEMBER_ROLE_ADMIN },
		func(plan *MemberRevokePlan) { plan.Signatures = 2 },
		func(plan *MemberRevokePlan) { plan.DeviceIds = append(plan.DeviceIds, second) },
		func(plan *MemberRevokePlan) { plan.DeviceIds, plan.AgentIds = []Id{first, second}, nil },
		func(plan *MemberRevokePlan) { plan.AgentIds = nil },
		func(plan *MemberRevokePlan) { plan.AgentIds, plan.ReposRotating = nil, []Id{second} },
	} {
		if planId := plan(change); seen[planId] {
			t.Errorf("change %d has another's id", i)
		} else {
			seen[planId] = true
		}
	}
}
