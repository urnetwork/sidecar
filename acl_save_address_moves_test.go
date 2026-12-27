//go:build !ios_extension && !sidecar_http

// What a change of a Team's own roles does to its devices' addresses (acl_save_address_moves.go; §7.5, §7.9, §8.5, §17.4;
// owner decisions 909, 911, 1286): the address that a device claims by the access policy's roles, one admin's change and
// two at once, when addresses start to move, and whom a plan says they move. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A change of a Team's own role as these tests ask it, by the edits of the policy that a person's app makes.
type testRoleChange struct {
	name   string
	new    bool
	remove bool
	// "16.0/24" or a size alone; "" for none of a new role, and as it is for one that stands
	addresses    string
	addPeople    []string
	removePeople []string
	// what a new rule of the role lets its people dial
	reach []string
}

// The change's edits of the policy at source, where a role that stands has its entry.
func (self *testRoleChange) edits(t testing.TB, source []byte) []*AclPolicyEdit {
	t.Helper()
	id, group := testConfigId("role "+self.name), "group:"+self.name
	edits := []*AclPolicyEdit{}
	switch {
	case self.remove:
		return []*AclPolicyEdit{{Act: AclPolicyEditRoleRemove, RoleId: &id}}
	case self.new:
		edits = append(edits, &AclPolicyEdit{Act: AclPolicyEditRoleAdd, Role: testRangedRole(self.name, self.addresses)})
	case self.addresses != "":
		policy, err := ParseAclPolicy(source)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(policy.Roles, func(role *AclOwnRole) bool { return role.Id == id })
		if index < 0 {
			t.Fatalf("the policy has no role %s", self.name)
		}
		role := *policy.Roles[index]
		role.Range = self.addresses
		edits = append(edits, &AclPolicyEdit{Act: AclPolicyEditRoleSet, RoleId: &id, Role: &role})
	}
	for _, email := range self.addPeople {
		edits = append(edits, &AclPolicyEdit{Act: AclPolicyEditPersonAdd, Group: group, Email: email})
	}
	for _, email := range self.removePeople {
		edits = append(edits, &AclPolicyEdit{Act: AclPolicyEditPersonRemove, Group: group, Email: email})
	}
	if len(self.reach) != 0 {
		edits = append(edits, &AclPolicyEdit{Act: AclPolicyEditRuleAdd, Kind: TeamAccessRuleGrant, Rule: &AclPolicyRuleFields{Src: []string{group}, Dst: self.reach, Allow: []string{"dial"}}})
	}
	return edits
}

// Why edits made no document.
type testRoleRefused struct {
	edited *AclPolicyEdited
}

func (self *testRoleRefused) Error() string {
	texts := []string{fmt.Sprintf("conflicts %v", self.edited.Conflicts)}
	for _, refusal := range self.edited.Refusals {
		texts = append(texts, fmt.Sprintf("%+v", *refusal))
	}
	return strings.Join(texts, ", ")
}

// Plans the change over view's head for view's device, as aclPolicyEditPlan and aclPlanAtRef do, with moves as api and the
// device's release have them; planSave plans the edited document's save.
func (self *testRoleChange) plan(t testing.TB, tip *ConfigHeadTip, view *bridgeFileView, moves *TeamAddressMoves, planSave func(source []byte) (*AclSavePlan, error)) (*AclSavePlan, error) {
	t.Helper()
	source, err := tip.Head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, err
	}
	edited, err := applyAclPolicyEdits(source, self.edits(t, source), view.ledger.heldIn)
	if err != nil {
		return nil, err
	}
	if edited.Document == nil {
		return nil, &testRoleRefused{edited: edited}
	}
	plan, err := planSave(edited.Document)
	if err != nil {
		return nil, err
	}
	roles, err := aclRolesOfHead(plan.Head, view.state)
	if err != nil {
		return nil, err
	}
	if err := plan.moveAddresses(view, roles, moves); err != nil {
		return nil, err
	}
	plan.standsAt(nil, tip)
	return plan, nil
}

// A Team whose Owner's device plans and saves roles: its head, its people by email, and the addresses its devices hold.
type testTeamRoleNet struct {
	t       *testing.T
	net     *testConfigNet
	head    *ConfigHead
	version uint64
	members map[string]Id
	claims  []*BridgeLogStatement
}

// That Team with own roles turned on, its settings and first policy saved.
func newTestTeamRoleNet(t *testing.T) *testTeamRoleNet {
	t.Helper()
	net := newTestConfigNet(t)
	head, err := testConfigHead(t, net).WithFile(ConfigHeadServiceSettingsPath, net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS,
		&protocol.ServiceSettings{WitnessBoundHours: 48, AuthFeatures: uint32(AuthFeatureTeamRoles)}))
	if err != nil {
		t.Fatal(err)
	}
	team := &testTeamRoleNet{t: t, net: net, head: head, members: map[string]Id{}}
	team.land(&AclSavePlan{BaseHead: head, Head: team.saved([]byte(`{
  "tagOwners": { "tag:build": ["autogroup:admin"] },
  "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ],
}`)).Head})
	return team
}

// The save's plan of source over the head.
func (self *testTeamRoleNet) planSave(head *ConfigHead) func(source []byte) (*AclSavePlan, error) {
	return func(source []byte) (*AclSavePlan, error) {
		return PlanAclSave(context.Background(), &AclSaveInput{
			Policy: source, Head: head, State: self.net.log.State(), Resolver: &aclTestResolver{members: self.members}, Now: aclTestNow,
		})
	}
}

// The plan of a policy's save, which must succeed.
func (self *testTeamRoleNet) saved(source []byte) *AclSavePlan {
	self.t.Helper()
	plan, err := self.planSave(self.head)(source)
	if err != nil {
		self.t.Fatal(err)
	}
	return plan
}

// The head as the writer's exact ref names it.
func (self *testTeamRoleNet) tip() *ConfigHeadTip {
	return &ConfigHeadTip{Head: self.head, Version: self.version, Chain: sha256.Sum256(binary.BigEndian.AppendUint64(nil, self.version)), SupportsExactHead: true}
}

// The network as its Owner's bridge reads it.
func (self *testTeamRoleNet) view() *bridgeFileView {
	self.t.Helper()
	state := self.net.log.State()
	policy, err := hostedBridgeAddressPolicyFor(self.head, state)
	if err != nil {
		self.t.Fatal(err)
	}
	ledger := NewBridgeLog(self.claims).Open(&BridgeLedgerReader{State: state, RepoKeyAt: testConfigSealKeyAt(testConfigSealKey(1)), TimeMs: testConfigStartMs})
	return &bridgeFileView{state: state, head: self.head, ledger: ledger, block: testBridgeBlock(), self: self.net.owner.sidecarId, policy: policy}
}

// The plan of a change of role at the log's tip, with moves as they are found.
func (self *testTeamRoleNet) planWith(moves *TeamAddressMoves, change *testRoleChange) (*AclSavePlan, error) {
	self.t.Helper()
	return change.plan(self.t, self.tip(), self.view(), moves, self.planSave(self.head))
}

// planWith while no device of the team can move.
func (self *testTeamRoleNet) plan(change *testRoleChange) (*AclSavePlan, error) {
	self.t.Helper()
	return self.planWith(&TeamAddressMoves{}, change)
}

// Puts a plan made over the head in force: its head, the settings signed as AclSave signs them, and a base with its rows.
func (self *testTeamRoleNet) land(plan *AclSavePlan) {
	self.t.Helper()
	self.landFolding(plan, self.net.n)
}

// land with a base that folds the log through foldedThrough.
func (self *testTeamRoleNet) landFolding(plan *AclSavePlan, foldedThrough uint64) {
	self.t.Helper()
	if plan.BaseHead != self.head {
		self.t.Fatal("a plan over another head lands")
	}
	head := plan.Head
	if plan.settings != nil {
		var err error
		if head, err = head.WithFile(ConfigHeadServiceSettingsPath, self.net.sign(self.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, plan.settings)); err != nil {
			self.t.Fatal(err)
		}
	}
	self.head = head
	self.publishFolding(foldedThrough)
}

// A base of the head's rows, folded through the log's tip.
func (self *testTeamRoleNet) publish() {
	self.t.Helper()
	self.publishFolding(self.net.n)
}

// A base of the head's rows over the log's at foldedThrough, the tip or the newest base's own fold.
func (self *testTeamRoleNet) publishFolding(foldedThrough uint64) {
	self.t.Helper()
	state := self.net.log.State()
	fold, err := self.net.log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: foldedThrough})
	if err != nil {
		self.t.Fatal(err)
	}
	compiled, err := CompileProjectionRows(self.head, fold)
	if err != nil {
		self.t.Fatal(err)
	}
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(compiled, rows); err != nil {
		self.t.Fatal(err)
	}
	settings, _, err := self.head.ServiceSettings()
	if err != nil {
		self.t.Fatal(err)
	}
	self.version = state.Base().GetConfigVersion() + 1
	self.net.source.settings[[sha256.Size]byte(testConfigHeadSha256(self.version))] = settings
	if verdict := self.net.pushBase(self.net.owner, rows, foldedThrough, self.version, 0); !verdict.Accepted() {
		self.t.Fatal(verdict.Refusal)
	}
}

// Plans the change and lands it as a base.
func (self *testTeamRoleNet) change(change *testRoleChange) *AclSavePlan {
	self.t.Helper()
	plan, err := self.plan(change)
	if err != nil {
		self.t.Fatal(err)
	}
	self.land(plan)
	return plan
}

// A member with one device.
func (self *testTeamRoleNet) person(name string) testConfigDevice {
	self.t.Helper()
	member, device := self.net.consentedMember(name)
	self.members[name+"@acme.example"] = member
	return device
}

// A device's claim of ipv4 as the ledger holds it, at the log's own position, past which no reader looks.
func (self *testTeamRoleNet) hold(sidecarId Id, ipv4 uint32) {
	statement := testBridgeAddressStatement(self.net, uint64(len(self.claims))+1, sidecarId, ipv4)
	statement.N = self.net.n
	self.claims = append(self.claims, statement)
}

// count devices that have gone hold the first addresses of the /24 at third that nobody holds.
func (self *testTeamRoleNet) fill(third byte, count int) {
	self.t.Helper()
	ledger := self.view().ledger
	for last := uint32(1); 0 < count && last < 255; last += 1 {
		if hostBits := uint32(third)<<8 | last; !ledger.HostBitsTaken(hostBits) {
			holder := testConfigId("a gone device")
			holder[0], holder[1], holder[2] = 0xb0, third, byte(last)
			self.hold(holder, testBridgeIpv4(100, 80, 0, 0)|hostBits)
			count -= 1
		}
	}
	if count != 0 {
		self.t.Fatalf("%d.0/24 has no room for %d more", third, count)
	}
}

// The address a device claims, which the ledger then holds.
func (self *testTeamRoleNet) claim(sidecarId Id, seed string) (uint32, error) {
	self.t.Helper()
	view := self.view()
	plan, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		self.t.Fatal(err)
	}
	ipv4, err := view.policy.claim(plan, sidecarId, &testBridgeRandom{seed: seed})
	if err == nil {
		self.hold(sidecarId, ipv4)
	}
	return ipv4 & 0xffff, err
}

// The host bits that a device claims, which must succeed.
func (self *testTeamRoleNet) claimed(sidecarId Id, seed string) uint32 {
	self.t.Helper()
	hostBits, err := self.claim(sidecarId, seed)
	if err != nil {
		self.t.Fatalf("%s claims no address: %v", seed, err)
	}
	return hostBits
}

// The role by name as the head's policy compiles, nil for none, and the devices whose range is its own, in id order.
func (self *testTeamRoleNet) role(name string) (*AclLocalRole, []Id) {
	self.t.Helper()
	state := self.net.log.State()
	roles, err := aclRolesOfHead(self.head, state)
	if err != nil {
		self.t.Fatal(err)
	}
	index := slices.IndexFunc(roles, func(role AclLocalRole) bool { return role.Name == name })
	if index < 0 {
		return nil, nil
	}
	devices := []Id{}
	for _, sidecarId := range state.SidecarIds() {
		if aclRoleOfDevice(state, roles, sidecarId) == &roles[index] {
			devices = append(devices, sidecarId)
		}
	}
	return &roles[index], devices
}

// The team waits for each device that lacks moves, for the services and for an answer that lists them, and only an
// Owner's or Admin's device turns moves on.
func TestAddressMovesWaitForEveryDeviceOfTheTeam(t *testing.T) {
	team := newTestTeamRoleNet(t)
	member := team.person("cleo")
	state, owner := team.net.log.State(), team.net.owner.sidecarId
	every := AuthFeaturesImplemented()
	older, other := testConfigId("an older device"), testConfigId("another older device")
	core := func(services AuthFeature, more bool, sidecars ...SidecarStatedAuthFeatures) *SidecarSyncCore {
		return &SidecarSyncCore{AuthFeatures: services, AuthFeaturesLacking: &SidecarSyncCoreLacking{Sidecars: sidecars, More: more}}
	}
	for _, test := range []struct {
		name        string
		core        *SidecarSyncCore
		sidecarId   Id
		implemented AuthFeature
		ready       bool
		lacking     []Id
		more        bool
	}{
		{name: "every device can", core: core(every, false), sidecarId: owner, implemented: every, ready: true},
		{name: "a device lacks another feature alone", core: core(every, false, SidecarStatedAuthFeatures{SidecarId: older, AuthFeatures: AuthFeatureAddressMoves}), sidecarId: owner, implemented: every, ready: true},
		{name: "two devices cannot", core: core(every, false, SidecarStatedAuthFeatures{SidecarId: older, AuthFeatures: every &^ AuthFeatureAddressMoves}, SidecarStatedAuthFeatures{SidecarId: other}), sidecarId: owner, implemented: every, lacking: []Id{older, other}},
		{name: "more than are listed", core: core(every, true), sidecarId: owner, implemented: every, more: true},
		{name: "the services cannot", core: core(every&^AuthFeatureAddressMoves, false), sidecarId: owner, implemented: every},
		{name: "this release cannot", core: core(every, false), sidecarId: owner, implemented: every &^ AuthFeatureAddressMoves},
		{name: "no answer is current", sidecarId: owner, implemented: every},
		{name: "an answer that lists no devices", core: &SidecarSyncCore{AuthFeatures: every}, sidecarId: owner, implemented: every},
		{name: "a member's device", core: core(every, false), sidecarId: member.sidecarId, implemented: every},
	} {
		moves := teamAddressMovesAt(state, test.core, test.sidecarId, test.implemented)
		if moves.On || moves.Ready != test.ready || !slices.Equal(moves.LackingSidecarIds, test.lacking) || moves.LackingMore != test.more {
			t.Errorf("%s: %+v", test.name, moves)
		}
		answer := moves.Answer()
		if want := map[bool]string{true: TeamAddressMovesReady, false: TeamAddressMovesWaiting}[test.ready]; answer.State != want || !slices.Equal(answer.Devices, test.lacking) || answer.DevicesMore != test.more {
			t.Errorf("%s: answered %+v", test.name, answer)
		}
	}
	if (*TeamAddressMoves)(nil).Answer() != nil {
		t.Error("no answer reads as one")
	}
}

// A change of a role turns moves on in the head it lands the role in, once they are ready, beside whatever the network
// turned on before, and the digest a person confirms says so; a change while they are not, and one that takes the last
// range away, turns nothing on, and the plan of the last says nothing of moves.
func TestARoleChangeTurnsAddressMovesOn(t *testing.T) {
	const before = AuthFeatureTeamRoles
	planned := func(team *testTeamRoleNet, moves *TeamAddressMoves, change *testRoleChange) *AclSavePlan {
		t.Helper()
		plan, err := team.planWith(moves, change)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	add := &testRoleChange{name: "contractors", new: true, addresses: "32.0/24", addPeople: []string{"cleo@acme.example"}}
	remove := &testRoleChange{name: "contractors", remove: true}
	team := newTestTeamRoleNet(t)
	team.person("cleo")
	waiting, ready := planned(team, &TeamAddressMoves{}, add), planned(team, &TeamAddressMoves{Ready: true}, add)
	if waiting.settings != nil {
		t.Errorf("a change while a device cannot move signs the settings %v", waiting.settings)
	}
	if on := AuthFeature(ready.settings.GetAuthFeatures()); on != before|AuthFeatureAddressMoves || ready.settings.GetWitnessBoundHours() != 48 || ready.Digest == waiting.Digest {
		t.Errorf("a change once every device can turns on %s over %s, its digest the other's: %t", on, before, ready.Digest == waiting.Digest)
	}
	if encoded, _ := json.Marshal(ready.Answer().AddressMoves); string(encoded) != `{"state":"ready"}` {
		t.Errorf("the plan answers %s", encoded)
	}
	team.land(ready)
	if !team.net.log.State().AuthFeatureOn(AuthFeatureAddressMoves) {
		t.Error("the base that holds the role holds moves off")
	}
	gone := planned(team, &TeamAddressMoves{On: true}, remove)
	if gone.settings != nil || gone.Answer().AddressMoves == nil || gone.Answer().AddressMoves.State != TeamAddressMovesOn {
		t.Errorf("the last role goes once moves are on: settings %v, moves %+v", gone.settings, gone.AddressMoves)
	}

	team = newTestTeamRoleNet(t)
	team.person("cleo")
	team.land(planned(team, &TeamAddressMoves{}, add))
	for _, moves := range []*TeamAddressMoves{{Ready: true}, {}} {
		if gone = planned(team, moves, remove); gone.settings != nil || gone.Answer().AddressMoves != nil {
			t.Errorf("taking the last role away with moves %+v signs %v and says %+v", moves, gone.settings, gone.AddressMoves)
		}
	}
	// a role with no range is none that anything moves by
	if plan := planned(newTestTeamRoleNet(t), &TeamAddressMoves{Ready: true}, &testRoleChange{name: "readers", new: true}); plan.settings != nil || plan.AddressMoves != nil {
		t.Errorf("a role without a range signs %v and says %+v", plan.settings, plan.AddressMoves)
	}
}

// What a plan says of moves is what its save does: a role taken away turns them on while another is left to move to, and
// is planned as such, so the person confirms it with the role's end. The last role's end turns nothing on and says
// nothing of them, until they are on.
func TestARolesEndSaysWhetherItTurnsAddressMovesOn(t *testing.T) {
	for _, test := range []struct {
		name string
		// the team has a second role, which stays
		another bool
		moves   *TeamAddressMoves
		state   string
		on      bool
	}{
		{name: "one of two while a device cannot move", another: true, moves: &TeamAddressMoves{}, state: TeamAddressMovesWaiting},
		{name: "one of two once every device can", another: true, moves: &TeamAddressMoves{Ready: true}, state: TeamAddressMovesReady, on: true},
		{name: "one of two once addresses move", another: true, moves: &TeamAddressMoves{On: true}, state: TeamAddressMovesOn},
		{name: "the last while a device cannot move", moves: &TeamAddressMoves{}},
		{name: "the last once every device can", moves: &TeamAddressMoves{Ready: true}},
		{name: "the last once addresses move", moves: &TeamAddressMoves{On: true}, state: TeamAddressMovesOn},
	} {
		team := newTestTeamRoleNet(t)
		team.change(&testRoleChange{name: "contractors", new: true, addresses: "32.0/24"})
		if test.another {
			team.change(&testRoleChange{name: "operators", new: true, addresses: "33.0/24"})
		}
		plan, err := team.planWith(test.moves, &testRoleChange{name: "contractors", remove: true})
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		state := ""
		if answer := plan.Answer().AddressMoves; answer != nil {
			state = answer.State
		}
		// a save turns on what the head it stands on did not hold
		if on := AuthFeature(plan.settings.GetAuthFeatures())&AuthFeatureAddressMoves != 0; state != test.state || on != test.on {
			t.Errorf("%s goes: planned as %q, want %q, and turns moves on: %t, want %t", test.name, state, test.state, on, test.on)
		}
	}
}

// Turning moves on changes that one bit of the settings: what a later build wrote there, which this one can't read,
// outlives it.
func TestTurningAddressMovesOnKeepsTheOtherSettings(t *testing.T) {
	team := newTestTeamRoleNet(t)
	later := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 7)
	settings := &protocol.ServiceSettings{WitnessBoundHours: 48, MailStrict: true, AuthFeatures: uint32(AuthFeatureTeamRoles)}
	settings.ProtoReflect().SetUnknown(later)
	head, err := team.head.WithFile(ConfigHeadServiceSettingsPath, team.net.sign(team.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings))
	if err != nil {
		t.Fatal(err)
	}
	team.head = head
	plan, err := team.planWith(&TeamAddressMoves{Ready: true}, &testRoleChange{name: "contractors", new: true, addresses: "/24"})
	if err != nil {
		t.Fatal(err)
	}
	want := proto.Clone(settings).(*protocol.ServiceSettings)
	want.AuthFeatures |= uint32(AuthFeatureAddressMoves)
	if !proto.Equal(plan.settings, want) || !bytes.Equal(plan.settings.ProtoReflect().GetUnknown(), later) {
		t.Fatalf("the save signs %v, not %v", plan.settings, want)
	}
}

// A plan names each device that its rules have elsewhere, where it goes and which of them wait, whichever way they come to
// it: a person given a role, a device that stands in a new range and has not the role, a range that is set elsewhere. The
// digest covers it, so one who takes an address meanwhile makes the person look again; a device that updates doesn't.
func TestARolePlanNamesTheDevicesThatMove(t *testing.T) {
	team := newTestTeamRoleNet(t)
	cleo, eli, fay := team.person("cleo"), team.person("eli"), team.person("fay")
	inside := func(third byte, last byte) uint32 { return testBridgeIpv4(100, 80, third, last) }
	team.hold(cleo.sidecarId, inside(9, 7))
	team.hold(eli.sidecarId, inside(9, 8))
	team.hold(fay.sidecarId, inside(32, 5))
	type move struct {
		role, addresses string
		waits           bool
	}
	moving := func(plan *AclSavePlan) map[Id]move {
		t.Helper()
		answer := plan.Answer().AddressMoves
		if answer == nil || answer.MovingCount != len(answer.Moving) || !slices.IsSortedFunc(answer.Moving, func(a *TeamAddressMoveAnswer, b *TeamAddressMoveAnswer) int { return a.SidecarId.Cmp(b.SidecarId) }) {
			t.Fatalf("the plan answers %+v", answer)
		}
		moves := map[Id]move{}
		for _, one := range answer.Moving {
			if one.Address != team.view().addressOf(one.SidecarId).String() {
				t.Errorf("%s leaves %s", one.SidecarId, one.Address)
			}
			moves[one.SidecarId] = move{role: one.Role, addresses: one.Range, waits: one.Waits}
		}
		return moves
	}
	planned := func(moves *TeamAddressMoves, change *testRoleChange) *AclSavePlan {
		t.Helper()
		plan, err := team.planWith(moves, change)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	contractors := teamAccessOwnRoleKey(testConfigId("role contractors"))
	add := &testRoleChange{name: "contractors", new: true, addresses: "32.0/24", addPeople: []string{"cleo@acme.example"}}
	ready := planned(&TeamAddressMoves{Ready: true}, add)
	if got, want := moving(ready), (map[Id]move{cleo.sidecarId: {role: contractors, addresses: "100.80.32.0/24"}, fay.sidecarId: {}}); !reflect.DeepEqual(got, want) {
		t.Errorf("the plan moves %+v, not %+v", got, want)
	}
	// who has to update first is no part of what is signed
	older := []Id{testConfigId("an older device")}
	if a, b := planned(&TeamAddressMoves{}, add), planned(&TeamAddressMoves{LackingSidecarIds: older}, add); a.Digest != b.Digest || !slices.Equal(b.Answer().AddressMoves.Devices, older) {
		t.Errorf("a device that updates makes the person look again: %+v", b.Answer().AddressMoves)
	}
	team.hold(testConfigId("a device that comes"), inside(9, 9))
	if again := planned(&TeamAddressMoves{Ready: true}, add); again.Digest != ready.Digest {
		t.Error("an address that nothing moves changes the plan")
	}
	team.land(ready)

	// where nobody stands comes first: the free range of the size, though it lies past others
	if plan := planned(&TeamAddressMoves{On: true}, &testRoleChange{name: "builders", new: true, addresses: "/24"}); slices.ContainsFunc(plan.AddressMoves.Moving, func(one *TeamAddressMove) bool { return one.Role == "" && one.SidecarId != fay.sidecarId }) {
		t.Errorf("a new range is laid over %+v", plan.AddressMoves.Moving)
	}
	// eli joins the role; the range has room for one of the two
	team.fill(32, 252)
	plan := planned(&TeamAddressMoves{On: true}, &testRoleChange{name: "contractors", addPeople: []string{"eli@acme.example"}})
	got := moving(plan)
	if len(got) != 3 || got[cleo.sidecarId].waits == got[eli.sidecarId].waits || got[eli.sidecarId].role != contractors || got[fay.sidecarId].role != "" || got[fay.sidecarId].waits {
		t.Errorf("into a range with one address free the plan moves %+v", got)
	}
	before := plan.Digest
	team.fill(32, 1)
	plan = planned(&TeamAddressMoves{On: true}, &testRoleChange{name: "contractors", addPeople: []string{"eli@acme.example"}})
	if got := moving(plan); !got[cleo.sidecarId].waits || !got[eli.sidecarId].waits || plan.Digest == before {
		t.Errorf("into a full range the plan moves %+v, its digest as before: %t", got, plan.Digest == before)
	}
	// a rule beside the roles moves nobody, and its plan says nothing of moves
	roles, err := aclRolesOfHead(team.head, team.net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	source, err := team.head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := testAclEdit(t, string(source), &AclPolicyEdit{Act: AclPolicyEditRuleAdd, Kind: TeamAccessRuleGrant, Rule: &AclPolicyRuleFields{Src: []string{"group:contractors"}, Dst: []string{"tag:build"}, Allow: []string{"dial"}}})
	after, err := aclRolesOfHead(team.saved(edited.Document).Head, team.net.log.State())
	if err != nil || !aclRolesSame(roles, after) {
		t.Errorf("a rule changes the roles: %v", err)
	}
}

// The person's key is asked with what a browser shows: that moves turn on for good, and each device that moves by it, none
// that waits. A save that moves nobody adds nothing.
func TestTheBrowsersQuestionNamesTheDevicesThatMove(t *testing.T) {
	mover, waiter := testConfigId("a mover"), testConfigId("a waiter")
	lines := func(moves *TeamAddressMoves) string {
		t.Helper()
		facts := &harnessSaveFacts{}
		moves.facts(facts, map[Id]string{mover: "the laptop", waiter: "the attic"})
		encoded, err := json.Marshal(facts.made())
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	both := []*TeamAddressMove{{SidecarId: mover}, {SidecarId: waiter, Waits: true}}
	for name, test := range map[string]struct {
		moves  *TeamAddressMoves
		turned bool
		moved  bool
	}{
		"none":    {},
		"waiting": {moves: &TeamAddressMoves{Moving: both}},
		"ready":   {moves: &TeamAddressMoves{Ready: true, Moving: both}, turned: true, moved: true},
		"on":      {moves: &TeamAddressMoves{On: true, Moving: both}, moved: true},
		"nobody":  {moves: &TeamAddressMoves{On: true}},
	} {
		text := lines(test.moves)
		if strings.Contains(text, HarnessSaveWordAddressMovesOn) != test.turned || strings.Contains(text, mover.String()) != test.moved || strings.Contains(text, waiter.String()) {
			t.Errorf("%s: the question says %s", name, text)
		}
	}
}

// An Owner makes a role, its two people's devices claim addresses in its range and a third person's outside it; a tagged
// server's comes from its tag's role; the first of a person's roles is the one that counts; the role's end takes the
// range's hold off new claims and leaves the addresses its devices hold; and a Team with no role claims as it did.
func TestADeviceClaimsItsAddressInItsFirstRolesRange(t *testing.T) {
	team := newTestTeamRoleNet(t)
	if policy := team.view().policy; policy != (hostedBridgeAddressPolicy{}) {
		t.Fatalf("a Team with no role of its own takes %T", policy)
	}
	cleo, eli, fay := team.person("cleo"), team.person("eli"), team.person("fay")
	early := team.person("gus")
	earlyAt := team.claimed(early.sidecarId, "gus")
	team.change(&testRoleChange{name: "contractors", new: true, addresses: "/24", addPeople: []string{"cleo@acme.example", "eli@acme.example", "gus@acme.example"}, reach: []string{"tag:build"}})
	contractors, devices := team.role("contractors")
	if contractors == nil || len(contractors.MemberIds) != 3 || contractors.MemberIds[0] != cleo.memberId || len(devices) != 3 || contractors.hosts.has(earlyAt) {
		t.Fatalf("the role stands as %+v with %d devices", contractors, len(devices))
	}
	for _, device := range []testConfigDevice{cleo, eli} {
		if hostBits := team.claimed(device.sidecarId, device.sidecarId.String()); !contractors.hosts.has(hostBits) {
			t.Fatalf("a device of the role claims %d outside %s", hostBits, contractors.Range)
		}
	}
	for i := range 300 {
		device := testConfigId("a device of nobody's role")
		device[0] = byte(i)
		device[1] = byte(i >> 8)
		if hostBits := team.claimed(device, device.String()); contractors.hosts.has(hostBits) || !bridgeHostBitsValid(hostBits) {
			t.Fatalf("a device with no role claims %d", hostBits)
		}
	}
	// a server with the role's tag, admitted once the tag has its row
	tagId := aclTestsAtomId(t, team.head, ConfigHeadTagsPath, "contractors")
	server := team.net.device("a contractors' server", Id{})
	team.net.mustPost(team.net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.net.admission(server, []Id{tagId}, false, team.net.timeMs+30*24*testConfigHourMs, 0))
	team.publish()
	if hostBits := team.claimed(server.sidecarId, "server"); !contractors.hosts.has(hostBits) {
		t.Fatalf("a tagged server claims %d", hostBits)
	}
	// a second role comes after the first: eli keeps standing by the first, fay stands by the second alone
	team.change(&testRoleChange{name: "builders", new: true, addresses: "64.0/20", addPeople: []string{"eli@acme.example", "fay@acme.example"}})
	if hostBits := team.claimed(fay.sidecarId, "fay"); hostBits < 0x4000 || 0x4fff < hostBits {
		t.Fatalf("a device of the second role claims %d", hostBits)
	}
	_, ofFirst := team.role("contractors")
	builders, ofSecond := team.role("builders")
	if len(ofFirst) != 4 || team.view().ledger.heldIn(*contractors.hosts) != 3 || !slices.Equal(ofSecond, []Id{fay.sidecarId}) || builders.Range != "64.0/20" {
		t.Fatalf("the roles hold %d and %d devices", len(ofFirst), len(ofSecond))
	}
	for _, sidecarId := range ofFirst {
		if held := team.view().ledger.Address(sidecarId); held == nil || contractors.hosts.has(held.HostBits) == (sidecarId == early.sidecarId) {
			t.Fatalf("a device of the role stands at %+v", held)
		}
	}
	// a chosen address keeps to the same places
	view := team.view()
	addresses, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		t.Fatal(err)
	}
	free := func(hosts aclRoleRange) uint32 {
		for hostBits := hosts.first; ; hostBits += 1 {
			if addresses.lowerHostFree(hostBits) {
				return addresses.block.address | hostBits
			}
		}
	}
	in, past := free(*contractors.hosts), free(testRoleHosts(t, "120.0/24"))
	for _, chosen := range []struct {
		sidecarId Id
		ipv4      uint32
		refused   bool
	}{
		{sidecarId: cleo.sidecarId, ipv4: in}, {sidecarId: cleo.sidecarId, ipv4: past, refused: true},
		{sidecarId: team.net.owner.sidecarId, ipv4: past}, {sidecarId: team.net.owner.sidecarId, ipv4: in, refused: true},
	} {
		if err := view.policy.mayChooseAddress(addresses, chosen.sidecarId, chosen.ipv4); errors.Is(err, ErrBridgeAddressInvalid) != chosen.refused || (err != nil) != chosen.refused {
			t.Errorf("%s chosen: %v", bridgeAddressOf(chosen.ipv4), err)
		}
	}

	before := team.view().ledger.Address(cleo.sidecarId).HostBits
	team.change(&testRoleChange{name: "contractors", remove: true})
	if gone, _ := team.role("contractors"); gone != nil {
		t.Fatal("the role stands after its end")
	}
	if team.view().ledger.Address(cleo.sidecarId).HostBits != before {
		t.Fatal("a device's address moved with its role")
	}
	if _, ofSecond = team.role("builders"); len(ofSecond) != 2 {
		t.Fatalf("eli's first role is not the one left: %d devices", len(ofSecond))
	}
	team.change(&testRoleChange{name: "builders", remove: true})
	if policy := team.view().policy; policy != (hostedBridgeAddressPolicy{}) {
		t.Fatalf("a Team whose last role ended takes %T", policy)
	}
	settings, _, err := team.head.ServiceSettings()
	if err != nil || settings.GetWitnessBoundHours() != 48 {
		t.Fatalf("the settings end as %v, %v", settings, err)
	}
}

// A device whose first role has no range takes its address by the first role it holds that has one, by a built-in role's
// where none of its own has, and past every range where neither does.
func TestARoleWithNoRangeIsPassedOver(t *testing.T) {
	team := newTestTeamRoleNet(t)
	cleo, eli := team.person("cleo"), team.person("eli")
	team.change(&testRoleChange{name: "readers", new: true, addPeople: []string{"cleo@acme.example", "eli@acme.example"}})
	if policy := team.view().policy; policy != (hostedBridgeAddressPolicy{}) {
		t.Fatalf("a Team whose roles have no range takes %T", policy)
	}
	team.change(&testRoleChange{name: "builders", new: true, addresses: "64.0/24", addPeople: []string{"cleo@acme.example"}})
	source, err := team.head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := testAclEdit(t, string(source), &AclPolicyEdit{Act: AclPolicyEditRoleRange, BuiltIn: "owner", Range: "80.0/24"})
	team.land(team.saved(edited.Document))
	for _, stand := range []struct {
		device testConfigDevice
		third  uint32
	}{{device: cleo, third: 0x40}, {device: team.net.owner, third: 0x50}} {
		if hostBits := team.claimed(stand.device.sidecarId, "stand"); hostBits>>8 != stand.third {
			t.Errorf("%s claims %d, not in %d.0/24", stand.device.sidecarId, hostBits, stand.third)
		}
	}
	if hostBits := team.claimed(eli.sidecarId, "eli"); hostBits>>8 == 0x40 || hostBits>>8 == 0x50 {
		t.Errorf("a device whose role has no range claims %d in another's", hostBits)
	}
}

// A role holds a person who joined past the fold its base keeps, as a save keeps it, and one that stays below a bridge
// statement no writer folds: the person's device is one of the role's, claims its address in the range and has the
// role's access from that base on, as it does from a later one that folds the log through the tip. Who is in no role
// stands outside the range all the while.
func TestARoleHoldsWhoJoinedPastItsBasesFold(t *testing.T) {
	team := newTestTeamRoleNet(t)
	folded := team.net.log.State().Base().GetFoldedThrough()
	cleo, eli := team.person("cleo"), team.person("eli")
	plan, err := team.plan(&testRoleChange{name: "contractors", new: true, addresses: "/24", addPeople: []string{"cleo@acme.example"}, reach: []string{"user:eli@acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	team.landFolding(plan, folded)
	holds := func(when string) *AclLocalRole {
		t.Helper()
		role, devices := team.role("contractors")
		if role == nil || !slices.Equal(devices, []Id{cleo.sidecarId}) {
			t.Fatalf("%s the role %+v holds %v", when, role, devices)
		}
		acl, err := team.net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		if decision := acl.Reach(AclSidecarSubject(cleo.sidecarId), AclSidecarSubject(eli.sidecarId), aclTestNow); !decision.Allowed {
			t.Fatalf("%s Cleo's device has the role and not its access: %+v", when, decision)
		}
		if decision := acl.Reach(AclSidecarSubject(eli.sidecarId), AclSidecarSubject(cleo.sidecarId), aclTestNow); decision.Allowed {
			t.Fatalf("%s Eli's device, in no role, has its access", when)
		}
		return role
	}
	if at := team.net.log.State().Base().GetFoldedThrough(); at != folded {
		t.Fatalf("the base folds through %d, not %d as the one before it", at, folded)
	}
	role := holds("from its own base on")
	if hostBits := team.claimed(cleo.sidecarId, "cleo"); !role.hosts.has(hostBits) {
		t.Fatalf("Cleo's device claims %d outside %s", hostBits, role.Range)
	}
	if hostBits := team.claimed(eli.sidecarId, "eli"); role.hosts.has(hostBits) {
		t.Fatalf("Eli's device claims %d in %s", hostBits, role.Range)
	}
	team.publish()
	holds("once a base folds the log")
}

// A full range leaves a new device with no address, in words that name the role, until an admin grows the range, which
// keeps every device that stands in it. A range that would leave one behind names it, and one that no role may have is
// refused.
func TestAFullRoleRangeWaitsUntilItGrows(t *testing.T) {
	team := newTestTeamRoleNet(t)
	cleo, eli := team.person("cleo"), team.person("eli")
	team.change(&testRoleChange{name: "contractors", new: true, addresses: "32.0/24", addPeople: []string{"cleo@acme.example", "eli@acme.example"}})
	// Eli's device stands in the range, and devices that have gone hold the rest of it
	if stands := team.claimed(eli.sidecarId, "eli"); stands>>8 != 0x20 {
		t.Fatalf("Eli's device claims %d", stands)
	}
	team.fill(32, 253)
	_, err := team.claim(cleo.sidecarId, "cleo")
	if !errors.Is(err, ErrTeamRoleRangeFull) || !strings.Contains(err.Error(), "contractors") || !strings.Contains(err.Error(), "100.80.32.0/24") {
		t.Fatalf("a full range: %v", err)
	}
	var refused *testRoleRefused
	for _, addresses := range []string{"/29", "/17", "0.0/20", "33.0/23", "128.0/24", "100.80.33.0/24", "fd00::/64", "/x"} {
		if _, err := team.plan(&testRoleChange{name: "contractors", addresses: addresses}); !errors.As(err, &refused) || refused.edited.Refusals[0].Field != "range" {
			t.Errorf("the range %s: %v", addresses, err)
		}
	}
	elsewhere, err := team.plan(&testRoleChange{name: "contractors", addresses: "48.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	if moving := elsewhere.AddressMoves.Moving; len(moving) != 1 || moving[0].SidecarId != eli.sidecarId || moving[0].Range.String() != "100.80.48.0/24" {
		t.Errorf("a range set elsewhere moves %+v", moving)
	}
	team.change(&testRoleChange{name: "builders", new: true, addresses: "34.0/24"})
	if _, err := team.plan(&testRoleChange{name: "contractors", addresses: "32.0/22"}); !errors.As(err, &refused) || refused.edited.Refusals[0].Field != "range" {
		t.Errorf("a range grown into another role's: %v", err)
	}
	if grown := team.change(&testRoleChange{name: "contractors", addresses: "/23"}); len(grown.AddressMoves.Moving) != 0 {
		t.Errorf("a range that grows around its devices moves %+v", grown.AddressMoves.Moving)
	}
	if role, _ := team.role("contractors"); role.Range != "32.0/23" {
		t.Fatalf("the range grows to %s", role.Range)
	}
	if hostBits := team.claimed(cleo.sidecarId, "cleo"); hostBits>>8 != 0x21 {
		t.Fatalf("the grown range gives %d", hostBits)
	}
}

// Two admins make changes over one head: one lands, and the other's, planned again on the head that did, stands beside
// it, two new roles in two ranges, and two people added to one role both in it. The digest a person confirmed names one
// head and one change alone.
func TestTwoAdminsRoleChangesAtOnce(t *testing.T) {
	team := newTestTeamRoleNet(t)
	team.person("cleo")
	team.person("eli")
	mine := &testRoleChange{name: "contractors", new: true, addresses: "/24", addPeople: []string{"cleo@acme.example"}}
	theirs := &testRoleChange{name: "builders", new: true, addresses: "/24", addPeople: []string{"eli@acme.example"}}
	planned := func(change *testRoleChange) *AclSavePlan {
		t.Helper()
		plan, err := team.plan(change)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	rangeOf := func(plan *AclSavePlan) string { return plan.Policy.Roles[len(plan.Policy.Roles)-1].Range }
	first, second := planned(mine), planned(theirs)
	if rangeOf(first) != rangeOf(second) || first.Digest == second.Digest {
		t.Fatalf("two plans over one head take %s and %s", rangeOf(first), rangeOf(second))
	}
	if again := planned(mine); again.Digest != first.Digest {
		t.Fatal("the same change planned again is another")
	}
	team.land(first)
	replanned := planned(theirs)
	if replanned.Digest == second.Digest {
		t.Fatal("the digest confirmed over the old head names the new one's change")
	}
	team.land(replanned)
	contractors, ofFirst := team.role("contractors")
	builders, ofSecond := team.role("builders")
	if contractors == nil || builders == nil || contractors.hosts.overlaps(*builders.hosts) || len(ofFirst) != 1 || len(ofSecond) != 1 {
		t.Fatalf("the two roles stand as %+v and %+v", contractors, builders)
	}
	var refused *testRoleRefused
	if _, err := team.plan(mine); !errors.As(err, &refused) || len(refused.edited.Conflicts) != 1 {
		t.Fatalf("the role made again: %v", err)
	}
	team.change(&testRoleChange{name: "contractors", addPeople: []string{"eli@acme.example"}})
	if contractors, _ = team.role("contractors"); len(contractors.MemberIds) != 2 {
		t.Fatalf("the role has %d people", len(contractors.MemberIds))
	}
}

// A Network admin may change who is in a role and signs no settings, so no change of theirs turns moves on, whatever their
// device finds, and a save that would is refused before anything is signed. An IT admin and a member change no rule at all.
func TestOnlyWhoSignsTheSettingsTurnsAddressMovesOn(t *testing.T) {
	team := newTestTeamRoleNet(t)
	network, it, member := team.person("nadia"), team.person("ivo"), team.person("cleo")
	team.net.mustPost(team.net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: team.net.header(), Owners: [][]byte{team.net.ownerMemberId.Bytes()},
		NetworkAdmins: [][]byte{network.memberId.Bytes()}, ItAdmins: [][]byte{it.memberId.Bytes()},
	})
	state := team.net.log.State()
	core := &SidecarSyncCore{AuthFeatures: AuthFeaturesImplemented(), AuthFeaturesLacking: &SidecarSyncCoreLacking{}}
	ready, err := team.planWith(&TeamAddressMoves{Ready: true}, &testRoleChange{name: "contractors", new: true, addresses: "/24"})
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range []struct {
		device         testConfigDevice
		saves, settles bool
	}{{device: team.net.owner, saves: true, settles: true}, {device: network, saves: true}, {device: it}, {device: member}} {
		if err := CheckAclPolicyWriter(state, signer.device.sidecarId); (err == nil) != signer.saves {
			t.Errorf("%s changes the rules: %v", signer.device.memberId, err)
		}
		if moves := teamAddressMovesAt(state, core, signer.device.sidecarId, AuthFeaturesImplemented()); moves.Ready != signer.settles {
			t.Errorf("a change by %s turns moves on: %t", signer.device.memberId, moves.Ready)
		}
		if err := ready.checkSettingsSigner(state, signer.device.sidecarId); (err == nil) != signer.settles || !signer.settles && !errors.Is(err, ErrServiceSettingsSigner) {
			t.Errorf("a save by %s that turns moves on: %v", signer.device.memberId, err)
		}
	}
	waiting, err := team.plan(&testRoleChange{name: "contractors", new: true, addresses: "/24"})
	if err != nil {
		t.Fatal(err)
	}
	if err := waiting.checkSettingsSigner(state, network.sidecarId); err != nil {
		t.Errorf("a Network admin's save that turns nothing on: %v", err)
	}
}

// What a person confirms names the member behind each email the team's rules newly name, as the server's directory
// proposed it, and one whose member the directory now says is another, though the change does not touch them.
func TestARolePlanShowsWhomItsEmailsName(t *testing.T) {
	team := newTestTeamRoleNet(t)
	cleo, eli, fay := team.person("cleo"), team.person("eli"), team.person("fay")
	team.change(&testRoleChange{name: "contractors", new: true, addPeople: []string{"cleo@acme.example"}})
	team.members["cleo@acme.example"] = fay.memberId
	plan, err := team.plan(&testRoleChange{name: "contractors", addPeople: []string{"eli@acme.example"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []*AclSaveResolutionAnswer{
		{Kind: "user", Text: "cleo@acme.example", Id: fay.memberId.String(), PreviousId: cleo.memberId.String(), Role: "member", SidecarIds: []string{fay.sidecarId.String()}},
		{Kind: "user", Text: "eli@acme.example", Id: eli.memberId.String(), Role: "member", SidecarIds: []string{eli.sidecarId.String()}},
	}
	if got := plan.Answer().Resolutions; !reflect.DeepEqual(got, want) {
		t.Fatalf("the plan shows %+v", got)
	}
}
