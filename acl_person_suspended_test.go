//go:build !sidecar_http

// A person's Suspend at the access rules (§8.8): on a signed log, with the state each reader reads out of it.

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Team of testConfigSearchTeam, Dana with an agent of their own tag too, and what each part of the access rules answers
// at the log's tip: the store's gate and one device's engine, which run on through every entry.
type testPersonSuspended struct {
	*testConfigSearchTeam
	t *testing.T

	danaAgent testConfigDevice
	source    *aclGateTestSource
	gate      *AclGateCache
	loads     chan aclGateTestLoad
	engine    *AclEngine
	hooks     *testPersonSuspendHooks
}

// The subjects whose flows the engine's device closed, in order.
type testPersonSuspendHooks struct {
	flows []Id
}

func (self *testPersonSuspendHooks) ResetStreams(subjectId Id) int { return 1 }
func (self *testPersonSuspendHooks) DropAliases(subjectId Id) int  { return 0 }
func (self *testPersonSuspendHooks) CloseFlows(subjectId Id) int {
	self.flows = append(self.flows, subjectId)
	return 1
}

func newTestPersonSuspended(t *testing.T) *testPersonSuspended {
	t.Helper()
	self := &testPersonSuspended{testConfigSearchTeam: newTestConfigSearchTeam(t), t: t, source: newAclGateTestSource(), hooks: &testPersonSuspendHooks{}}
	net := self.net
	tagId := testConfigId("tag of dana")
	net.withTagOwner(tagId, self.dana)
	self.danaAgent = net.device("dana agent", Id{})
	net.mustPost(self.danaLaptop, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(self.danaAgent, []Id{tagId}, false, net.timeMs+testConfigHourMs, 0))
	self.grantTeamRepo(self.danaAgent)
	self.engine = NewAclEngine(net.owner.sidecarId, nil, nil, nil)
	self.gate, self.loads = newAclGateTestCache(t, self.source, newAclGateTestClock(), nil)
	self.follow()
	return self
}

// The state at the log's tip beside a policy that lets every device named here dial the owner's and use a model.
func (self *testPersonSuspended) acl() *AclState {
	self.t.Helper()
	state := self.net.log.State()
	folded, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	rows := aclRowsCopy(folded.Rows())
	groupAtom := testConfigId("who dials and infers")
	rows.Atoms = append(slices.Clone(rows.Atoms), &protocol.AclAtom{
		Atom: groupAtom.Bytes(), MemberIds: [][]byte{self.dana.Bytes(), self.ben.Bytes()}, SidecarIds: [][]byte{self.danaAgent.sidecarId.Bytes()},
	})
	rule := func(label string, target *protocol.AclTarget, action protocol.AclAction) *protocol.AclRule {
		return &protocol.AclRule{RuleId: testConfigId(label).Bytes(), SrcAtoms: [][]byte{groupAtom.Bytes()}, Targets: []*protocol.AclTarget{target}, Actions: []uint32{uint32(action)}}
	}
	rows.Rules = append(slices.Clone(rows.Rules),
		rule("dial", aclSidecarTarget(self.net.owner.sidecarId), protocol.AclAction_ACL_ACTION_DIAL),
		rule("infer", &protocol.AclTarget{ModelGlob: "chutes-*"}, protocol.AclAction_ACL_ACTION_INFER))
	acl, err := NewAclState(rows, state)
	if err != nil {
		self.t.Fatal(err)
	}
	return acl
}

// Has the store's gate and the engine's device take the log's tip, as each does while it runs.
func (self *testPersonSuspended) follow() *AclSuspendReport {
	self.t.Helper()
	self.source.publish(self.net)
	self.gate.Changed(self.net.networkId)
	if load := aclGateTestNextLoad(self.t, self.loads); load.err != nil {
		self.t.Fatal(load.err)
	}
	report, err := NewAclSuspendEffects(self.engine, self.hooks).Apply(self.acl(), nil, self.now())
	if err != nil {
		self.t.Fatal(err)
	}
	return report
}

func (self *testPersonSuspended) now() time.Time {
	return time.UnixMilli(self.net.timeMs)
}

// What the device has now, by the part of the access rules that answers it.
func (self *testPersonSuspended) has(device testConfigDevice) map[string]bool {
	self.t.Helper()
	net, acl, subject := self.net, self.engine.State(), AclSidecarSubject(device.sidecarId)
	files := self.gate.HonorScope(net.networkId, device.sidecarId, self.teamRepo, AclEvsRead, AclTokenAudienceEvs, self.now())
	if files != AclScopeHonored && files != AclScopeRefused {
		self.t.Fatalf("the store's gate can't tell: %d", files)
	}
	return map[string]bool{
		"network": acl.Reach(subject, AclSidecarSubject(net.owner.sidecarId), self.now()).Allowed,
		"files":   files == AclScopeHonored,
		"compute": acl.ComputeAllows(subject, AclComputeTarget{Model: "chutes-kimi-k3-tee-high"}, protocol.AclAction_ACL_ACTION_INFER, self.now()).Allowed,
		"search": searchRemoteRequesterStands(net.log.State(), device.sidecarId) &&
			len(net.log.State().SearchIndexersFor(device.sidecarId, self.teamRepo, testConfigSearchServices)) != 0,
	}
}

// Fails the test unless the device has all of it, or none.
func (self *testPersonSuspended) want(what string, device testConfigDevice, all bool) {
	self.t.Helper()
	for part, has := range self.has(device) {
		if has != all {
			self.t.Errorf("%s: %s %t, want %t", what, part, has, all)
		}
	}
}

// Suspended as a person, Dana has nothing on any of their own devices, one that joins meanwhile included, while their tagged
// agent and everybody else keep what they have. The Unsuspend gives all of it back to a gate and an engine that ran on, and
// no key was drawn again for it. The log takes their devices' statements as before until team_roles is on, and none from
// then on, as each of its readers does.
func TestASuspendedPersonsDevicesHaveNothing(t *testing.T) {
	for _, teamRoles := range []bool{false, true} {
		t.Run(map[bool]string{false: "before team_roles", true: "from team_roles on"}[teamRoles], func(t *testing.T) {
			world := newTestPersonSuspended(t)
			net := world.net
			suspends := &testOwnerRecovery{testConfigTeam: &testConfigTeam{testConfigNet: net}}
			if teamRoles {
				net.turnTeamRolesOn()
				world.follow()
			}
			approves := func() bool { return world.engine.State().ApprovalCapable(world.danaPhone.sidecarId) }
			world.want("Dana's phone", world.danaPhone, true)
			if !approves() {
				t.Fatal("Dana's phone approves nothing before")
			}
			world.want("Ben's phone", world.benPhone, true)
			agent := world.has(world.danaAgent)
			if !agent["network"] || !agent["files"] {
				t.Fatalf("Dana's agent: %v", agent)
			}
			shrunk, readers := net.log.State().ShrunkAt(world.teamRepo), net.log.State().RepoReaders(world.teamRepo)
			world.hooks.flows = nil

			net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, suspends.suspension(world.dana, "dana"))
			report := world.follow()
			danas := []Id{world.danaLaptop.sidecarId, world.danaPhone.sidecarId, world.danaNas.sidecarId}
			slices.SortFunc(danas, Id.Cmp)
			if !slices.Equal(report.DeniedSidecarIds, danas) || !slices.Equal(world.hooks.flows, danas) {
				t.Errorf("cut off %v and their flows %v, want %v", report.DeniedSidecarIds, world.hooks.flows, danas)
			}
			world.want("Dana's phone, suspended with them", world.danaPhone, false)
			if approves() {
				t.Error("Dana's phone still approves what agents ask for")
			}
			world.want("Ben's phone beside it", world.benPhone, true)
			for part, has := range world.has(world.danaAgent) {
				if has != agent[part] {
					t.Errorf("Dana's tagged agent: %s %t, before %t", part, has, agent[part])
				}
			}
			if decision := world.engine.State().Reach(AclClientSubject(testConfigId("dana's app device"), world.dana, nil, ""), AclSidecarSubject(net.owner.sidecarId), world.now()); decision.Reason != AclReasonSuspended {
				t.Errorf("an app device of Dana's: %+v", decision)
			}

			// a device that joins while they are suspended
			tablet := net.device("dana tablet", world.dana)
			net.admitDevice(net.owner, tablet, 0)
			world.grantTeamRepo(tablet)
			world.follow()
			world.want("Dana's new tablet", tablet, false)

			share := &protocol.EvsShare{Header: net.header(), RepoId: world.danaVault.Bytes(), Subject: world.benLaptop.sidecarId.Bytes()}
			if verdict := net.post(world.danaLaptop, bridge.SignedType_SIGNED_EVS_SHARE, share); verdict.Accepted() == teamRoles {
				t.Errorf("a statement of Dana's laptop: %v", verdict.Refusal)
			}
			net.everyReaderAgrees()

			net.mustPost(net.owner, bridge.SignedType_SIGNED_UNSUSPEND, suspends.suspensionsEnd(world.dana, "dana"))
			world.follow()
			world.want("Dana's phone again", world.danaPhone, true)
			if !approves() {
				t.Error("Dana's phone approves nothing after")
			}
			world.want("Dana's tablet, now that Dana is back", tablet, true)
			state := net.log.State()
			if now := state.ShrunkAt(world.teamRepo); now != shrunk {
				t.Errorf("the team repo's key is to be drawn again at %d, before %d", now, shrunk)
			}
			for _, reader := range readers {
				if !slices.Contains(state.RepoReaders(world.teamRepo), reader) {
					t.Errorf("%s reads the team repo no more", reader)
				}
			}
			net.everyReaderAgrees()
		})
	}
}

// An Owner whom the config keeps from being suspended (owner decisions 1368 and 1398) loses nothing by the try, and one
// who is suspended with an Admin left has nothing until that Admin ends it.
func TestAnOwnerKeepsTheirAccessWhereTheConfigKeepsThem(t *testing.T) {
	stands := func(what string, net *testConfigNet, want bool) {
		t.Helper()
		state := net.log.State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		reads := acl.EvsAccess(AclSidecarSubject(net.owner.sidecarId), Id(state.Genesis().GetConfigRepoId()), AclTokenAudienceEvs, time.UnixMilli(net.timeMs)).Rights.Has(AclEvsRead)
		if state.Suspended(net.owner.sidecarId) == want || reads != want {
			t.Errorf("%s: suspended %t, reads the config %t", what, state.Suspended(net.owner.sidecarId), reads)
		}
	}
	net := newTestConfigNet(t)
	net.turnTeamRolesOn()
	alone := &testOwnerRecovery{testConfigTeam: &testConfigTeam{testConfigNet: net}}
	net.mustRefuse(net.owner, bridge.SignedType_SIGNED_SUSPEND, alone.suspension(net.ownerMemberId, "alone"), errConfigSuspendsForGood)
	stands("an only Owner", net, true)

	recovering := newTestOwnerRecovery(t)
	recovering.begin(recovering.key, recovering.device("the Owner's new phone", recovering.ownerMemberId))
	recovering.signedInVain(bridge.SignedType_SIGNED_SUSPEND, recovering.suspension(recovering.ownerMemberId, "by two"), recovering.adminB, recovering.adminC)
	stands("an Owner whose recovery waits, by two Admins", recovering.testConfigNet, true)

	net = newTestConfigNet(t)
	admin := net.admitAdmin("admin")
	net.turnTeamRolesOn()
	beside := &testOwnerRecovery{testConfigTeam: &testConfigTeam{testConfigNet: net}}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, beside.suspension(net.ownerMemberId, "the Owner"))
	stands("an Owner suspended beside an Admin", net, false)
	net.mustPost(admin, bridge.SignedType_SIGNED_UNSUSPEND, beside.suspensionsEnd(net.ownerMemberId, "the Owner"))
	stands("the same Owner after it", net, true)
	net.everyReaderAgrees()
}
