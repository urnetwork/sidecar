//go:build !ios_extension && !sidecar_http

// A Team's own roles as an Owner's device plans and saves them (§7.5, §8.5; owner decisions 909, 911): one admin's change
// and two at once, and the address a device claims in its first role's range (§17.4). Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Team whose Owner's device plans and saves roles: its head, its people by email, and the addresses its devices hold.
type testTeamRoleNet struct {
	t       *testing.T
	net     *testConfigNet
	head    *ConfigHead
	version uint64
	members map[string]Id
	claims  []*BridgeLogStatement
}

// That Team, its settings and first policy saved.
func newTestTeamRoleNet(t *testing.T) *testTeamRoleNet {
	t.Helper()
	net := newTestConfigNet(t)
	head, err := testConfigHead(t, net).WithFile(ConfigHeadServiceSettingsPath, net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{WitnessBoundHours: 48}))
	if err != nil {
		t.Fatal(err)
	}
	team := &testTeamRoleNet{t: t, net: net, head: head, members: map[string]Id{}}
	team.land(team.head, &AclSavePlan{Head: team.saved([]byte(`{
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
	policy, err := hostedBridgeAddressPolicyFor(self.head, state, aclTestNow)
	if err != nil {
		self.t.Fatal(err)
	}
	ledger := NewBridgeLog(self.claims).Open(&BridgeLedgerReader{State: state, RepoKeyAt: testConfigSealKeyAt(testConfigSealKey(1)), TimeMs: testConfigStartMs})
	return &bridgeFileView{state: state, head: self.head, ledger: ledger, block: testBridgeBlock(), self: self.net.owner.sidecarId, policy: policy}
}

// The plan of a change of role at the log's tip.
func (self *testTeamRoleNet) plan(change *TeamRoleChange) (*TeamRolePlan, error) {
	self.t.Helper()
	return planTeamRole(change, self.net.log.State(), self.tip(), self.view(), &TeamAddressMoves{}, self.planSave(self.head))
}

// Puts a plan made over base in force: its head, the settings signed as AclSave signs them, and a base with its rows.
func (self *testTeamRoleNet) land(base *ConfigHead, plan *AclSavePlan) {
	self.t.Helper()
	self.landFolding(base, plan, self.net.n)
}

// land with a base that folds the log through foldedThrough.
func (self *testTeamRoleNet) landFolding(base *ConfigHead, plan *AclSavePlan, foldedThrough uint64) {
	self.t.Helper()
	if base != self.head {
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
	self.version = state.Base().GetConfigVersion() + 1
	if verdict := self.net.pushBase(self.net.owner, rows, foldedThrough, self.version, 0); !verdict.Accepted() {
		self.t.Fatal(verdict.Refusal)
	}
}

// Plans the change and lands it as a base.
func (self *testTeamRoleNet) change(change *TeamRoleChange) *TeamRolePlan {
	self.t.Helper()
	plan, err := self.plan(change)
	if err != nil {
		self.t.Fatal(err)
	}
	self.land(plan.Save.BaseHead, plan.Save)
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

// The address a device claims, which the ledger then holds.
func (self *testTeamRoleNet) claim(sidecarId Id, random *testBridgeRandom) (uint32, error) {
	self.t.Helper()
	view := self.view()
	plan, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		self.t.Fatal(err)
	}
	ipv4, err := view.policy.claim(plan, sidecarId, random)
	if err == nil {
		self.hold(sidecarId, ipv4)
	}
	return ipv4 & 0xffff, err
}

// The role by name as TeamRoles answers it, nil for none.
func (self *testTeamRoleNet) role(name string) *TeamRoleView {
	self.t.Helper()
	views, err := teamRoleViews(self.view(), aclTestNow)
	if err != nil {
		self.t.Fatal(err)
	}
	index := slices.IndexFunc(views, func(view *TeamRoleView) bool { return view.Role.Name == name })
	if index < 0 {
		return nil
	}
	return views[index]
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
	earlyAt, err := team.claim(early.sidecarId, &testBridgeRandom{seed: "gus"})
	if err != nil {
		t.Fatal(err)
	}
	plan := team.change(&TeamRoleChange{Name: "contractors", New: true, AddPeople: []string{"cleo@acme.example", "Eli@acme.example", "gus@acme.example"},
		AddReach: []*AclTeamRoleReach{{To: []string{"tag:build"}, Ports: []string{"tcp:22"}}}})
	if plan.Previous != nil || plan.Role.HostCount != 254 || len(plan.Role.People) != 3 || plan.Role.People[0].MemberId != cleo.memberId {
		t.Fatalf("the plan shows %+v", plan.Role)
	}
	contractors := team.role("contractors")
	if contractors == nil || contractors.Prefix != plan.Role.Prefix || len(contractors.Devices) != 3 || contractors.Role.Range.Contains(earlyAt) {
		t.Fatalf("the role stands as %+v", contractors)
	}
	for _, device := range []testConfigDevice{cleo, eli} {
		hostBits, err := team.claim(device.sidecarId, &testBridgeRandom{seed: device.sidecarId.String()})
		if err != nil || !contractors.Role.Range.Contains(hostBits) {
			t.Fatalf("a device of the role claims %d in %s: %v", hostBits, contractors.Prefix, err)
		}
	}
	for i := range 300 {
		device := testConfigId("a device of nobody's role")
		device[0] = byte(i)
		device[1] = byte(i >> 8)
		hostBits, err := team.claim(device, &testBridgeRandom{seed: device.String()})
		if err != nil || contractors.Role.Range.Contains(hostBits) || !bridgeHostBitsValid(hostBits) {
			t.Fatalf("a device with no role claims %d: %v", hostBits, err)
		}
	}
	// a server with the role's tag, admitted once the tag has its row
	tagId := aclTestsAtomId(t, team.head, ConfigHeadTagsPath, "contractors")
	server := team.net.device("a contractors' server", Id{})
	team.net.mustPost(team.net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, team.net.admission(server, []Id{tagId}, false, team.net.timeMs+30*24*testConfigHourMs, 0))
	team.publish()
	if hostBits, err := team.claim(server.sidecarId, &testBridgeRandom{seed: "server"}); err != nil || !contractors.Role.Range.Contains(hostBits) {
		t.Fatalf("a tagged server claims %d: %v", hostBits, err)
	}
	// a second role comes after the first: eli keeps standing by the first, fay stands by the second alone
	team.change(&TeamRoleChange{Name: "builders", New: true, Range: "100.80.64.0/20", AddPeople: []string{"eli@acme.example", "fay@acme.example"}})
	if hostBits, err := team.claim(fay.sidecarId, &testBridgeRandom{seed: "fay"}); err != nil || hostBits < 0x4000 || 0x4fff < hostBits {
		t.Fatalf("a device of the second role claims %d: %v", hostBits, err)
	}
	contractors, builders := team.role("contractors"), team.role("builders")
	if len(contractors.Devices) != 4 || contractors.HeldCount != 3 || len(builders.Devices) != 1 || builders.Devices[0].SidecarId != fay.sidecarId || builders.HostCount != 16*254 {
		t.Fatalf("the roles hold %d, %d and %d devices", len(contractors.Devices), contractors.HeldCount, len(builders.Devices))
	}
	for _, device := range contractors.Devices {
		if device.InRange == (device.SidecarId == early.sidecarId) || !device.Address.IsValid() {
			t.Fatalf("a device of the role stands as %+v", device)
		}
	}
	// a chosen address keeps to the same places
	view := team.view()
	addresses, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		t.Fatal(err)
	}
	free := func(ranged TeamRoleRange) uint32 {
		for hostBits := ranged.HostBits; ; hostBits += 1 {
			if addresses.lowerHostFree(hostBits) {
				return addresses.block.address | hostBits
			}
		}
	}
	in, past := free(contractors.Role.Range), free(TeamRoleRange{HostBits: 0x7000, Length: 24})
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
	gone := team.change(&TeamRoleChange{Name: "contractors", Remove: true})
	if gone.Role != nil || gone.Previous.Role.Name != "contractors" || team.role("contractors") != nil {
		t.Fatal("the role stands after its end")
	}
	if view := team.view(); view.ledger.Address(cleo.sidecarId).HostBits != before {
		t.Fatal("a device's address moved with its role")
	}
	if builders := team.role("builders"); len(builders.Devices) != 2 {
		t.Fatalf("eli's first role is not the one left: %d devices", len(builders.Devices))
	}
	team.change(&TeamRoleChange{Name: "builders", Remove: true})
	if policy := team.view().policy; policy != (hostedBridgeAddressPolicy{}) {
		t.Fatalf("a Team whose last role ended takes %T", policy)
	}
	settings, _, err := team.head.ServiceSettings()
	if err != nil || settings.GetWitnessBoundHours() != 48 || len(settings.GetTeamRoles()) != 0 {
		t.Fatalf("the settings end as %v, %v", settings, err)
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
	plan, err := team.plan(&TeamRoleChange{Name: "contractors", New: true, AddPeople: []string{"cleo@acme.example"},
		AddReach: []*AclTeamRoleReach{{To: []string{"user:eli@acme.example"}, Ports: []string{"tcp:22"}}}})
	if err != nil {
		t.Fatal(err)
	}
	team.landFolding(plan.Save.BaseHead, plan.Save, folded)
	holds := func(when string) *TeamRoleView {
		t.Helper()
		role := team.role("contractors")
		if role == nil || len(role.Devices) != 1 || role.Devices[0].SidecarId != cleo.sidecarId {
			t.Fatalf("%s the role holds %+v", when, role)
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
	if hostBits, err := team.claim(cleo.sidecarId, &testBridgeRandom{seed: "cleo"}); err != nil || !role.Role.Range.Contains(hostBits) {
		t.Fatalf("Cleo's device claims %d outside %s: %v", hostBits, role.Prefix, err)
	}
	if hostBits, err := team.claim(eli.sidecarId, &testBridgeRandom{seed: "eli"}); err != nil || role.Role.Range.Contains(hostBits) {
		t.Fatalf("Eli's device claims %d in %s: %v", hostBits, role.Prefix, err)
	}
	team.publish()
	holds("once a base folds the log")
}

// A full range leaves a new device with no address, in words that name the role, until an admin grows the range, which
// keeps every device that stands in it; a range that would leave one behind is refused.
func TestAFullRoleRangeWaitsUntilItGrows(t *testing.T) {
	team := newTestTeamRoleNet(t)
	cleo, eli := team.person("cleo"), team.person("eli")
	team.change(&TeamRoleChange{Name: "contractors", New: true, Range: "100.80.32.0/24", AddPeople: []string{"cleo@acme.example", "eli@acme.example"}})
	// Eli's device stands in the range, and devices that have gone hold the rest of it
	stands, err := team.claim(eli.sidecarId, &testBridgeRandom{seed: "eli"})
	if err != nil || stands>>8 != 0x20 {
		t.Fatalf("Eli's device claims %d: %v", stands, err)
	}
	for last := range uint32(254) {
		holder := testConfigId("a gone device")
		holder[0], holder[1] = 0xb0, byte(last)
		if last+1 != stands&0xff {
			team.hold(holder, testBridgeIpv4(100, 80, 32, 0)|(last+1))
		}
	}
	if view := team.role("contractors"); view.HeldCount != 254 || view.HostCount != 254 {
		t.Fatalf("the range holds %d of %d", view.HeldCount, view.HostCount)
	}
	_, err = team.claim(cleo.sidecarId, &testBridgeRandom{seed: "cleo"})
	if !errors.Is(err, ErrTeamRoleRangeFull) || !strings.Contains(err.Error(), "contractors") || !strings.Contains(err.Error(), "100.80.32.0/24") {
		t.Fatalf("a full range: %v", err)
	}
	for _, refused := range []string{"100.80.48.0/24", "/25", "/19", "100.80.0.0/20", "100.81.32.0/23", "100.80.33.0/23", "fd00::/64", "/x"} {
		if _, err := team.plan(&TeamRoleChange{Name: "contractors", Range: refused}); !errors.Is(err, ErrTeamRoleRange) {
			t.Errorf("the range %s: %v", refused, err)
		}
	}
	team.change(&TeamRoleChange{Name: "builders", New: true, Range: "100.80.34.0/24"})
	if _, err := team.plan(&TeamRoleChange{Name: "contractors", Range: "/22"}); !errors.Is(err, ErrTeamRoleRange) || !strings.Contains(err.Error(), "builders") {
		t.Errorf("a range grown into another role's: %v", err)
	}
	grown := team.change(&TeamRoleChange{Name: "contractors", Range: "/23"})
	if grown.Role.Prefix != netip.MustParsePrefix("100.80.32.0/23") || grown.Previous.Prefix != netip.MustParsePrefix("100.80.32.0/24") {
		t.Fatalf("the range grows from %s to %s", grown.Previous.Prefix, grown.Role.Prefix)
	}
	if hostBits, err := team.claim(cleo.sidecarId, &testBridgeRandom{seed: "cleo"}); err != nil || hostBits>>8 != 0x21 {
		t.Fatalf("the grown range gives %d: %v", hostBits, err)
	}
}

// Two admins make changes over one head: one lands, and the other's, planned again on the head that did, stands beside
// it, two new roles in two ranges, and two people added to one role both in it. The digest a person confirmed names one
// head and one change alone.
func TestTwoAdminsRoleChangesAtOnce(t *testing.T) {
	team := newTestTeamRoleNet(t)
	team.person("cleo")
	team.person("eli")
	base := team.head
	mine, theirs := &TeamRoleChange{Name: "contractors", New: true, AddPeople: []string{"cleo@acme.example"}}, &TeamRoleChange{Name: "builders", New: true, AddPeople: []string{"eli@acme.example"}}
	first, err := team.plan(mine)
	if err != nil {
		t.Fatal(err)
	}
	second, err := team.plan(theirs)
	if err != nil {
		t.Fatal(err)
	}
	if first.Role.Role.Range != second.Role.Role.Range || first.Digest == second.Digest {
		t.Fatalf("two plans over one head take %s and %s", first.Role.Prefix, second.Role.Prefix)
	}
	if again, err := team.plan(mine); err != nil || again.Digest != first.Digest || again.Role.Role.RoleId != first.Role.Role.RoleId {
		t.Fatalf("the same change planned again is another: %v", err)
	}
	team.land(base, first.Save)
	replanned, err := team.plan(theirs)
	if err != nil {
		t.Fatal(err)
	}
	if replanned.Digest == second.Digest {
		t.Fatal("the digest confirmed over the old head names the new one's change")
	}
	team.land(replanned.Save.BaseHead, replanned.Save)
	contractors, builders := team.role("contractors"), team.role("builders")
	if contractors == nil || builders == nil || contractors.Role.Range.Overlaps(builders.Role.Range) || len(contractors.Devices) != 1 || len(builders.Devices) != 1 {
		t.Fatalf("the two roles stand as %+v and %+v", contractors, builders)
	}
	if _, err := team.plan(mine); !errors.Is(err, ErrTeamRoleName) {
		t.Fatalf("the role made again: %v", err)
	}
	team.change(&TeamRoleChange{Name: "contractors", AddPeople: []string{"eli@acme.example"}})
	if people := team.role("contractors").People; len(people) != 2 {
		t.Fatalf("the role has %d people", len(people))
	}
	for _, refused := range []struct {
		change *TeamRoleChange
		want   error
	}{
		{change: &TeamRoleChange{Name: "nobody", AddPeople: []string{"eli@acme.example"}}, want: ErrTeamRoleUnknown},
		{change: &TeamRoleChange{Name: "nobody", Remove: true}, want: ErrTeamRoleUnknown},
		{change: &TeamRoleChange{Name: "build", New: true}, want: ErrTeamRoleName},
		{change: &TeamRoleChange{Name: "builders", RemovePeople: []string{"cleo@acme.example"}}, want: ErrTeamRoleChange},
		{change: &TeamRoleChange{Name: "builders", RemoveReach: []*AclTeamRoleReach{{To: []string{"tag:build"}}}}, want: ErrTeamRoleChange},
	} {
		if _, err := team.plan(refused.change); !errors.Is(err, refused.want) {
			t.Errorf("%+v: %v, want %v", refused.change, err, refused.want)
		}
	}
	for _, change := range []*TeamRoleChange{{Name: "builders"}, {Name: "builders", Remove: true, Range: "/23"}, {Name: "builders", Group: "other"}} {
		if err := change.check(); !errors.Is(err, ErrTeamRoleChange) {
			t.Errorf("%+v: %v", change, err)
		}
	}
}

// Who may edit the team's rules may not make a role, widen one, put a person in one or take one away: those are the
// record's signers', an Owner's and an Admin's device (TestServiceSettingsSignerIsTheReadersRule holds every reader to
// the same), so the plan is refused before anything is shown, on a Network admin's device, an IT admin's and a member's.
func TestOnlyWhoSignsTheRecordPlansARole(t *testing.T) {
	team := newTestTeamRoleNet(t)
	network, it, member := team.person("nadia"), team.person("ivo"), team.person("cleo")
	team.net.mustPost(team.net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: team.net.header(), Owners: [][]byte{team.net.ownerMemberId.Bytes()},
		NetworkAdmins: [][]byte{network.memberId.Bytes()}, ItAdmins: [][]byte{it.memberId.Bytes()},
	})
	if !team.net.log.State().IsConfigWriter(network.sidecarId) {
		t.Fatal("the Network admin's device writes no config, so its refusal says nothing of roles")
	}
	team.change(&TeamRoleChange{Name: "contractors", New: true, AddPeople: []string{"cleo@acme.example"}})
	for _, change := range []*TeamRoleChange{
		{Name: "builders", New: true}, {Name: "contractors", Range: "/23"}, {Name: "contractors", AddPeople: []string{"nadia@acme.example"}},
		{Name: "contractors", AddReach: []*AclTeamRoleReach{{To: []string{"tag:build"}}}}, {Name: "contractors", Remove: true},
	} {
		for _, device := range []testConfigDevice{network, it, member} {
			view := team.view()
			view.self = device.sidecarId
			if _, err := planTeamRole(change, team.net.log.State(), team.tip(), view, &TeamAddressMoves{}, team.planSave(team.head)); !errors.Is(err, ErrServiceSettingsSigner) {
				t.Errorf("%+v by %s: %v", change, device.memberId, err)
			}
		}
		if _, err := team.plan(change); err != nil {
			t.Errorf("%+v by the Owner: %v", change, err)
		}
	}
}

// What a person confirms names the member behind each email the team's rules newly name, as the server's directory
// proposed it, and one whose member the directory now says is another, though the change does not touch them.
func TestARolePlanShowsWhomItsEmailsName(t *testing.T) {
	team := newTestTeamRoleNet(t)
	cleo, eli, fay := team.person("cleo"), team.person("eli"), team.person("fay")
	team.change(&TeamRoleChange{Name: "contractors", New: true, AddPeople: []string{"cleo@acme.example"}})
	team.members["cleo@acme.example"] = fay.memberId
	answer, err := TeamRolePlanAnswerOf(team.plan(&TeamRoleChange{Name: "contractors", AddPeople: []string{"eli@acme.example"}}))
	if err != nil {
		t.Fatal(err)
	}
	want := []*AclSaveResolutionAnswer{
		{Kind: "user", Text: "cleo@acme.example", Id: fay.memberId.String(), PreviousId: cleo.memberId.String(), Role: "member", SidecarIds: []string{fay.sidecarId.String()}},
		{Kind: "user", Text: "eli@acme.example", Id: eli.memberId.String(), Role: "member", SidecarIds: []string{eli.sidecarId.String()}},
	}
	if answer.Rules == nil || !reflect.DeepEqual(answer.Rules.Resolutions, want) {
		t.Fatalf("the plan shows %+v", answer.Rules)
	}
}

// A change finds the role the readers hold, whatever rows they left out stand beside it, and brings none of those to
// life: a role nobody asked for, of which the team's rules hold nothing.
func TestARoleChangeBringsNoLeftOutRowToLife(t *testing.T) {
	team := newTestTeamRoleNet(t)
	contractors, builders := testTeamRole("contractors", 0x2000, 24), testTeamRole("builders", 0x3000, 24)
	unread, shadow, twin := *contractors, testTeamRole("shadow", 0x2000, 24), *builders
	unread.RoleId, unread.Range.Length = testConfigId("a later build's role"), 19
	// in contractors' range, and under builders' id before builders' own row
	twin.Name, twin.Group, twin.Tag, twin.Range = "twin", "twin", "twin", contractors.Range
	settings := &protocol.ServiceSettings{WitnessBoundHours: 48}
	for _, role := range []*TeamRole{&unread, contractors, shadow, &twin, builders} {
		settings.TeamRoles = append(settings.TeamRoles, role.wire())
	}
	head, err := team.head.WithFile(ConfigHeadServiceSettingsPath, team.net.sign(team.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings))
	if err != nil {
		t.Fatal(err)
	}
	moved := *contractors
	moved.Range.HostBits = 0x4000
	for _, test := range []struct {
		change *TeamRoleChange
		role   *TeamRole
		want   []*TeamRole
	}{
		{change: &TeamRoleChange{Name: "contractors", Remove: true}, role: contractors, want: []*TeamRole{builders}},
		{change: &TeamRoleChange{Name: "contractors", Range: "100.80.64.0/24"}, role: &moved, want: []*TeamRole{&moved, builders}},
		{change: &TeamRoleChange{Name: "cooks", New: true}, role: testTeamRole("cooks", 0x5000, 24), want: []*TeamRole{contractors, builders, testTeamRole("cooks", 0x5000, 24)}},
	} {
		saved, changed, err := teamRoleSettings(head, test.change, test.role)
		if err != nil || !changed {
			t.Fatalf("%+v: changed %t, %v", test.change, changed, err)
		}
		if roles := TeamRolesOf(saved); !reflect.DeepEqual(roles, test.want) {
			t.Errorf("%+v leaves the readers %d roles, want %d", test.change, len(roles), len(test.want))
		}
		if !proto.Equal(saved.GetTeamRoles()[0], unread.wire()) || saved.GetWitnessBoundHours() != 48 {
			t.Errorf("%+v drops a row it cannot read: %v", test.change, saved)
		}
	}
}

// What a later build says of a role in its row outlives a change this build makes to it, and is no change of its own where
// only the role's people change, whom the policy names.
func TestARoleChangeKeepsWhatALaterBuildSaysOfTheRole(t *testing.T) {
	team := newTestTeamRoleNet(t)
	contractors := testTeamRole("contractors", 0x2000, 24)
	later := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 7)
	row := contractors.wire()
	row.ProtoReflect().SetUnknown(later)
	settings := &protocol.ServiceSettings{WitnessBoundHours: 48, TeamRoles: []*protocol.TeamRole{row}}
	head, err := team.head.WithFile(ConfigHeadServiceSettingsPath, team.net.sign(team.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings))
	if err != nil {
		t.Fatal(err)
	}
	moved := *contractors
	moved.Range.HostBits = 0x4000
	for _, test := range []struct {
		change  *TeamRoleChange
		role    *TeamRole
		changed bool
	}{
		{change: &TeamRoleChange{Name: "contractors", AddPeople: []string{"cleo@team.example"}}, role: contractors},
		{change: &TeamRoleChange{Name: "contractors", Range: "100.80.64.0/24"}, role: &moved, changed: true},
	} {
		saved, changed, err := teamRoleSettings(head, test.change, test.role)
		if err != nil || changed != test.changed || len(saved.GetTeamRoles()) != 1 {
			t.Fatalf("%+v: changed %t, %d roles, %v", test.change, changed, len(saved.GetTeamRoles()), err)
		}
		if role := saved.GetTeamRoles()[0]; !bytes.Equal(role.ProtoReflect().GetUnknown(), later) || role.GetRangeHostBits() != test.role.Range.HostBits {
			t.Errorf("%+v leaves %v", test.change, role)
		}
	}
}

// The list tells a person to take a built-in role only for rights theirs has not (§7.5's table), never one that would
// take rights from them.
func TestARolesManagementRightsAreDueToWhoLacksThem(t *testing.T) {
	const testRoleItAdmin = bridge.MemberRole_MEMBER_ROLE_IT_ADMIN
	// who lacks the rights of each built-in role
	due := map[bridge.MemberRole][]bridge.MemberRole{
		testRoleOwner:        {testRoleAdmin, testRoleNetworkAdmin, testRoleItAdmin, testRoleBilling, testRoleAuditor, testRoleMember},
		testRoleAdmin:        {testRoleNetworkAdmin, testRoleItAdmin, testRoleBilling, testRoleAuditor, testRoleMember},
		testRoleNetworkAdmin: {testRoleItAdmin, testRoleBilling, testRoleAuditor, testRoleMember},
		testRoleItAdmin:      {testRoleNetworkAdmin, testRoleBilling, testRoleAuditor, testRoleMember},
		testRoleBilling:      {testRoleAdmin, testRoleNetworkAdmin, testRoleItAdmin, testRoleAuditor, testRoleMember},
		testRoleAuditor:      {testRoleMember},
		bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED: {},
	}
	for wanted, lacking := range due {
		for value := range bridge.MemberRole_name {
			held := bridge.MemberRole(value)
			if held == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
				continue
			}
			memberId := testConfigId("a person")
			view := &TeamRoleView{Role: testTeamRole("contractors", 0x2000, 24), People: []*TeamRolePerson{{Email: "cleo@acme.example", MemberId: memberId, Role: held}}}
			view.Role.ManagementRole = wanted
			if got := view.Answer().People[0].ManagementDue; got != slices.Contains(lacking, held) {
				t.Errorf("a role that manages as %s, held by a %s: due %t", wanted, held, got)
			}
		}
	}
}
