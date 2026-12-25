package sidecar

// An agents' enclave's own calls (DESIGN-COMPUTE §9.4, §11.4): it runs models and searches where a rule lets its
// sponsor, takes no other compute action by the sponsor's rules, and names a sponsor to spend for only while its
// admission and its sponsor stand.

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Team under testAclComputeDocument, where builder may create enclaves and members infer on Chutes models, with an
// agents' enclave of builder's.
type testAclEnclaveTeam struct {
	world                                 *aclCompileWorld
	builder, laptop, enclave, incarnation Id
	features                              AuthFeature
}

// That Team compiled, builder's enclave admitted.
func newTestAclEnclaveTeam(t *testing.T) *testAclEnclaveTeam {
	t.Helper()
	world := newAclCompileWorld("compute enclave")
	world.member("owner@example.com", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.member("billing@example.com", bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN)
	self := &testAclEnclaveTeam{world: world, features: AuthFeatureComputePolicy | AuthFeatureListeners | AuthFeatureEnclaves}
	self.builder = world.member("builder@example.com", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	self.laptop = world.device("builder laptop", self.builder)
	self.enclave = world.id("enclave")
	self.incarnation = self.admit("incarnation 1")
	// the network's own name for the tag every enclave's admission carries
	world.tags.Atoms = append(world.tags.Atoms, &protocol.ConfigAtomName{Name: "enclave", AtomId: EnclaveTagAtom().Bytes()})
	world.tag("printer")
	world.setPolicy(t, strings.Replace(testAclComputeDocument, `"group:builders"`, `"user:builder@example.com"`, 1))
	return self
}

// Admits one incarnation of the enclave, as EnclaveIncarnation's admission shape writes its row.
func (self *testAclEnclaveTeam) admit(label string) Id {
	id := self.world.device(label, self.builder)
	row := self.row(id)
	row.TagIds = [][]byte{EnclaveTagAtom().Bytes(), EnclaveIdTagAtom(self.enclave).Bytes()}
	row.Sponsor = self.builder.Bytes()
	row.Capabilities = configCapabilityEnclave
	row.AdmittedTimeMs = aclTestNow.UnixMilli()
	row.NotAfter = aclTestNow.UnixMilli() + testConfigHourMs
	return id
}

// The verified row of sidecarId.
func (self *testAclEnclaveTeam) row(sidecarId Id) *bridge.SidecarRow {
	index := slices.IndexFunc(self.world.sidecars, func(row *bridge.SidecarRow) bool { return Id(row.SidecarId) == sidecarId })
	return self.world.sidecars[index]
}

// The state of the rows under the team's features, through a view that says which are on, as a ConfigState does.
func (self *testAclEnclaveTeam) state(t *testing.T) *AclState {
	t.Helper()
	input := self.world.input()
	input.AuthFeatures = self.features
	rows, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	state, err := NewAclState(rows, &testPredicateView{aclTestView: self.world.view(), features: self.features})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// An agents' enclave calls a model and searches where its sponsor's own rules let the sponsor, and nowhere else. It
// creates, administers and buys nothing by them, and once halted it calls no model.
func TestAclEnclaveInfersAndSearchesBySponsorsRulesAlone(t *testing.T) {
	team := newTestAclEnclaveTeam(t)
	model := func(name string) AclComputeTarget { return AclComputeTarget{Model: name} }
	resource := func(resource protocol.AclComputeResource) AclComputeTarget {
		target := AclComputeTarget{Resource: resource}
		if resource == protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_ENCLAVE {
			target.Shape = "cpu-2"
		}
		return target
	}
	infer, query := protocol.AclAction_ACL_ACTION_INFER, protocol.AclAction_ACL_ACTION_QUERY
	state := team.state(t)
	testAclComputeChecks(t, "enclave", state, []testAclComputeCheck{
		{name: "the enclave infers where its sponsor may", subject: team.incarnation, target: model("chutes-kimi-k3-tee-high"), action: infer, allowed: true},
		{name: "the enclave infers where no rule lets its sponsor", subject: team.incarnation, target: model("engy-glm-5.2-high"), action: infer},
		{name: "the enclave searches where its sponsor may", subject: team.incarnation, target: resource(protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_SEARCH), action: query, allowed: true},
		{name: "the sponsor creates an enclave", subject: team.laptop, target: resource(protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_ENCLAVE), action: protocol.AclAction_ACL_ACTION_CREATE, allowed: true},
		{name: "the enclave creates none by the sponsor's rule", subject: team.incarnation, target: resource(protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_ENCLAVE), action: protocol.AclAction_ACL_ACTION_CREATE},
		{name: "the enclave administers none", subject: team.incarnation, target: resource(protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_ENCLAVE), action: protocol.AclAction_ACL_ACTION_ADMIN},
		{name: "the enclave buys nothing", subject: team.incarnation, target: resource(protocol.AclComputeResource_ACL_COMPUTE_RESOURCE_BUY), action: protocol.AclAction_ACL_ACTION_BUY},
	})
	halted := AclSidecarSubject(team.incarnation)
	halted.Deny = AclReasonAbuseHalt
	if state.ComputeAllows(halted, model("chutes-kimi-k3-tee-high"), infer, aclTestNow).Allowed {
		t.Error("a halted enclave infers")
	}
}

// Whatever ends an incarnation's admission, or its sponsor's own standing, ends its spending: no sponsor is named, so
// nothing is charged to one, and no rule of theirs answers for it.
func TestAclEnclaveSpendsOnlyWhileItAndItsSponsorStand(t *testing.T) {
	nowMs := aclTestNow.UnixMilli()
	cases := []struct {
		name string
		edit func(team *testAclEnclaveTeam, row *bridge.SidecarRow)
		// changes the built state
		change func(team *testAclEnclaveTeam, state *AclState)
		want   bool
	}{
		{name: "in standing", want: true},
		{name: "revoked", edit: func(team *testAclEnclaveTeam, row *bridge.SidecarRow) { row.RevokedAt = team.world.position }},
		{name: "parked", edit: func(team *testAclEnclaveTeam, row *bridge.SidecarRow) { row.ParkedAt = team.world.position }},
		{name: "past its interval", edit: func(team *testAclEnclaveTeam, row *bridge.SidecarRow) {
			row.AdmittedTimeMs, row.NotAfter = nowMs-2, nowMs
		}},
		{name: "before its interval", edit: func(team *testAclEnclaveTeam, row *bridge.SidecarRow) { row.AdmittedTimeMs = nowMs + 1 }},
		{name: "no member named", edit: func(team *testAclEnclaveTeam, row *bridge.SidecarRow) { row.MemberId = nil }},
		{name: "another sponsor than its member", edit: func(team *testAclEnclaveTeam, row *bridge.SidecarRow) {
			row.Sponsor = team.world.id("member owner@example.com").Bytes()
		}},
		{name: "no capability bit", edit: func(team *testAclEnclaveTeam, row *bridge.SidecarRow) { row.Capabilities = 0 }},
		{name: "the feature off", edit: func(team *testAclEnclaveTeam, row *bridge.SidecarRow) { team.features &^= AuthFeatureEnclaves }},
		{name: "suspended", change: func(team *testAclEnclaveTeam, state *AclState) {
			state.sidecarState(team.incarnation).suspended = true
		}},
		{name: "a suspended sponsor", change: func(team *testAclEnclaveTeam, state *AclState) { state.suspended[team.builder] = true }},
	}
	for _, c := range cases {
		team := newTestAclEnclaveTeam(t)
		if c.edit != nil {
			c.edit(team, team.row(team.incarnation))
		}
		state := team.state(t)
		if c.change != nil {
			c.change(team, state)
		}
		sponsorId, ok := state.AgentsEnclaveSponsor(team.incarnation, nowMs)
		if ok != c.want || ok && sponsorId != team.builder || !ok && sponsorId != (Id{}) {
			t.Errorf("%s: sponsor %s %t, want %t", c.name, sponsorId, ok, c.want)
		}
		decision := state.ComputeAllows(AclSidecarSubject(team.incarnation), AclComputeTarget{Model: "chutes-kimi-k3-tee-high"},
			protocol.AclAction_ACL_ACTION_INFER, aclTestNow)
		if decision.Allowed != c.want {
			t.Errorf("%s: infers %t, want %t", c.name, decision.Allowed, c.want)
		}
	}
	team := newTestAclEnclaveTeam(t)
	if _, ok := team.state(t).AgentsEnclaveSponsor(team.laptop, nowMs); ok {
		t.Error("the sponsor's laptop is an enclave")
	}
}

// The incarnations whose spend one enclave's budget counts: its own, a revoked one among them, never another enclave's
// nor one whose admission ended before the time asked.
func TestConfigAgentsEnclaveIncarnationIds(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId, otherId := testConfigId("counted enclave"), testConfigId("another enclave")
	lost, standing, other := net.incarnation("counted 1"), net.incarnation("counted 2"), net.incarnation("uncounted")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(lost, net.member, enclaveId))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(standing, net.member, enclaveId))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(other, net.member, otherId))
	state := net.log.State()
	want := []Id{lost.sidecarId, standing.sidecarId}
	slices.SortFunc(want, Id.Cmp)
	if got := state.AgentsEnclaveIncarnationIds(EnclaveIdTagAtom(enclaveId), 0); !slices.Equal(got, want) {
		t.Errorf("the enclave's incarnations are %v, want %v", got, want)
	}
	end := max(state.SidecarRow(lost.sidecarId).GetNotAfter(), state.SidecarRow(standing.sidecarId).GetNotAfter())
	if got := state.AgentsEnclaveIncarnationIds(EnclaveIdTagAtom(enclaveId), end); len(got) != 0 {
		t.Errorf("ended incarnations count: %v", got)
	}
	if got := state.AgentsEnclaveIncarnationIds(EnclaveIdTagAtom(testConfigId("no enclave")), 0); len(got) != 0 {
		t.Errorf("an unknown enclave has incarnations: %v", got)
	}
}

// An agents' enclave's request is its sponsor's to decide, whoever administers the network (DESIGN §8.6, §17,
// DESIGN-COMPUTE §9.7): autogroup:self and autogroup:sponsor name the sponsor alone, a lapsed enclave's fall to
// the admins, as a tagged sidecar's whose sponsor is gone do, and a laptop has no sponsor to name.
func TestAclEnclavesApproverIsItsSponsor(t *testing.T) {
	team := newTestAclEnclaveTeam(t)
	resolve := func(autogroup protocol.AclAutogroup, requester Id) *AclApprovers {
		atom := AclAutogroupAtom(autogroup)
		return team.state(t).ResolveApprovers([][]byte{atom.Bytes()}, AclSidecarSubject(requester), nil, aclTestNow)
	}
	for _, autogroup := range []protocol.AclAutogroup{protocol.AclAutogroup_ACL_AUTOGROUP_SELF, protocol.AclAutogroup_ACL_AUTOGROUP_SPONSOR} {
		if got := resolve(autogroup, team.incarnation); !slices.Equal(got.MemberIds, []Id{team.builder}) || got.Autogroups != 0 {
			t.Errorf("%s of the enclave is %+v, want its sponsor alone", autogroup, got)
		}
	}
	if got := resolve(protocol.AclAutogroup_ACL_AUTOGROUP_SPONSOR, team.laptop); len(got.MemberIds) != 0 || !got.HasAutogroup(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN) {
		t.Errorf("a laptop's sponsor is %+v", got)
	}
	team.row(team.incarnation).NotAfter = aclTestNow.UnixMilli() - 1
	if got := resolve(protocol.AclAutogroup_ACL_AUTOGROUP_SELF, team.incarnation); len(got.MemberIds) != 0 || !got.HasAutogroup(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN) {
		t.Errorf("a lapsed enclave's approver is %+v", got)
	}
}
