//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A device moves with its first role (bridge_address_move.go; §17.4's Role ranges; owner decisions 909, 911): its own
// daemon files the move and an admin's device one for it, only where moves are on and one is due; a full range, a role
// given and taken back, and a log that does not move leave it where it is; and what points at the old address, an
// exposed port, a shared target, follows. Synthetic values only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	mathrand "math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The filer's world on a Team whose Owner changes its roles: each change lands as a base that folds the ledger, as a
// save's does.
type testBridgeMoveWorld struct {
	*testBridgeFileWorld
	folds   *testBridgeLedgerNet
	members map[string]Id
	// what the next base turns on
	features AuthFeature
}

// That Team's world, with its policy's own dial rule standing for what a person exposes.
func newTestBridgeMoveWorld(t *testing.T, admin bool) *testBridgeMoveWorld {
	t.Helper()
	world := newTestBridgeFileWorld(t, admin)
	// what a person exposes stands by the policy's own dial rule, with nobody asked
	world.gate.standing = true
	net, base := world.net, world.net.log.State().Base()
	head, err := testConfigHead(t, net).WithFile(ConfigHeadServiceSettingsPath, net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{WitnessBoundHours: 48, AuthFeatures: uint32(AuthFeatureTeamRoles)}))
	if err != nil {
		t.Fatal(err)
	}
	if head, err = head.WithFile(ConfigHeadBridgeBlockPath, world.heads.block); err != nil {
		t.Fatal(err)
	}
	if through := base.GetFoldedThrough(); 0 < through {
		records, known := net.log.foldedRecords(1, through)
		if !known {
			t.Fatal("the records the world's base folded are not kept")
		}
		if head, err = head.WithFold(records, through); err != nil {
			t.Fatal(err)
		}
	}
	self := &testBridgeMoveWorld{
		testBridgeFileWorld: world, folds: newTestBridgeLedgerNetOver(t, net),
		members: map[string]Id{"m@acme.example": world.member, "owner@acme.example": net.ownerMemberId},
	}
	self.folds.heads[base.GetConfigVersion()] = head
	plan, err := self.planSave(head)([]byte(`{ "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ] }`))
	if err != nil {
		t.Fatal(err)
	}
	self.land(plan)
	return self
}

// Plans the save of a policy over head, as a role's save is planned.
func (self *testBridgeMoveWorld) planSave(head *ConfigHead) func(source []byte) (*AclSavePlan, error) {
	return (&testTeamRoleNet{t: self.t, net: self.net, members: self.members}).planSave(head)
}

// Puts a save in force, the ledger folded through the tip before it.
func (self *testBridgeMoveWorld) land(plan *AclSavePlan) {
	self.t.Helper()
	head := plan.Head
	if plan.settings != nil {
		var err error
		if head, err = head.WithFile(ConfigHeadServiceSettingsPath, self.net.sign(self.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, plan.settings)); err != nil {
			self.t.Fatal(err)
		}
	}
	version := self.net.log.State().Base().GetConfigVersion()
	self.folds.heads[version] = head
	head, reached := self.folds.foldHead(self.net.n, version+1, nil)
	folded := self.net.statesAt[reached]
	compiled, err := CompileProjectionRows(head, ConfigCompileRowsOf(folded))
	if err != nil {
		self.t.Fatal(err)
	}
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(compiled, rows); err != nil {
		self.t.Fatal(err)
	}
	// readers take the head's settings as it holds them, and what the test turned on
	held, _, err := head.ServiceSettings()
	if err != nil {
		self.t.Fatal(err)
	}
	settings := proto.Clone(held).(*protocol.ServiceSettings)
	settings.AuthFeatures |= uint32(self.features)
	self.net.source.settings[[sha256.Size]byte(testConfigHeadSha256(version+1))] = settings
	verdict, err := self.folds.pushThrough(self.net.makeBase(self.net.owner, rows, reached, version+1, folded.threshold))
	if err != nil || !verdict.Accepted() {
		self.t.Fatalf("the base: %v %v", verdict.Refusal, err)
	}
	self.heads.stateLock.Lock()
	self.heads.saved = head
	self.heads.stateLock.Unlock()
	self.install()
}

// The filer's view, which must read.
func (self *testBridgeMoveWorld) view() *bridgeFileView {
	self.t.Helper()
	view, err := self.filer.view(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The Owner changes a role.
func (self *testBridgeMoveWorld) change(change *testRoleChange) {
	self.t.Helper()
	view, state := self.view(), self.net.log.State()
	view.self = self.net.owner.sidecarId
	version := state.Base().GetConfigVersion()
	tip := &ConfigHeadTip{Head: view.head, Version: version, Chain: sha256.Sum256(binary.BigEndian.AppendUint64(nil, version)), SupportsExactHead: true}
	plan, err := change.plan(self.t, tip, view, &TeamAddressMoves{}, self.planSave(view.head))
	if err != nil {
		self.t.Fatal(err)
	}
	self.land(plan)
}

// The address sidecarId holds, invalid for none.
func (self *testBridgeMoveWorld) held(sidecarId Id) netip.Addr {
	self.t.Helper()
	return self.view().addressOf(sidecarId)
}

// This host claims the address its state allows it, which it answers.
func (self *testBridgeMoveWorld) claim() netip.Addr {
	self.t.Helper()
	filing, err := self.filer.ClaimAddress(context.Background(), self.confirmed(), netip.Addr{})
	if err != nil {
		self.t.Fatal(err)
	}
	return filing.Address
}

// The range that these tests give a role, as the policy writes it and as it lies in the network's block.
const testBridgeMoveHosts = "32.0/24"

var testBridgeMoveRange = netip.MustParsePrefix("100.80.32.0/24")

// A device whose person is given a role moves into its range by a statement of its own, once moves are on and not
// before, and once alone; what it exposes answers at the new address and is filed as the port it was; the role taken
// away, it moves back to the address it left, no sooner than AddressMoveInterval after it moved.
func TestADeviceMovesItsOwnAddressWithItsFirstRole(t *testing.T) {
	world := newTestBridgeMoveWorld(t, false)
	ctx := context.Background()
	old := world.claim()
	exposed, err := world.filer.ExposeMap(ctx, world.confirmed(), &BridgeMapRequest{FirstPort: 8443, TargetPort: 443, Target: netip.MustParseAddr("192.168.9.20")})
	if err != nil {
		t.Fatal(err)
	}
	world.change(&testRoleChange{name: "contractors", new: true, addresses: testBridgeMoveHosts, addPeople: []string{"m@acme.example"}})
	posted := world.api.postCount()
	if retry := world.filer.keepAddress(ctx); retry != 0 || world.api.postCount() != posted || world.held(world.hostId) != old {
		t.Fatalf("with moves off it retries in %s, posted %d and holds %s", retry, world.api.postCount()-posted, world.held(world.hostId))
	}
	if _, err := world.filer.MoveAddress(ctx); !errors.Is(err, ErrBridgeFileRefused) || !errors.Is(err, ErrAuthFeatureOff) || world.api.postCount() != posted {
		t.Fatalf("a move with moves off: %v", err)
	}

	world.features = AuthFeatureAddressMoves
	world.change(&testRoleChange{name: "builders", new: true, addresses: "48.0/24"})
	if retry := world.filer.keepAddress(ctx); retry != 0 {
		t.Fatalf("the move retries in %s", retry)
	}
	moved := world.held(world.hostId)
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(world.api.posts[posted], signed); err != nil || Id(signed.GetSignerId()) != world.hostId || world.api.postCount() != posted+1 ||
		!testBridgeMoveRange.Contains(moved) {
		t.Fatalf("the device moved to %s by %d posts: %v", moved, world.api.postCount()-posted, err)
	}
	if filing, err := world.filer.MoveAddress(ctx); filing != nil || err != nil || world.api.postCount() != posted+1 {
		t.Fatalf("a second move: %+v, %v", filing, err)
	}
	// the port it exposes is at the new address, and exposing it again is the rule that stands
	listed, err := world.filer.ListRules(ctx)
	if err != nil || len(listed) != 1 || bridgeAddressOf(listed[0].Map.GetMatchPrefix().GetAddress()) != moved {
		t.Fatalf("the exposed port is listed as %+v: %v", listed, err)
	}
	again, err := world.filer.ExposeMap(ctx, world.confirmed(), &BridgeMapRequest{FirstPort: 8443, TargetPort: 443, Target: netip.MustParseAddr("192.168.9.20")})
	if err != nil || !bytes.Equal(again.RuleId, exposed.RuleId) || world.api.postCount() != posted+1 {
		t.Fatalf("exposing the port again: %+v, %v", again, err)
	}
	// its private name and its router stand there too, and nothing of it at the address it left
	view := world.view()
	head, err := view.head.WithFile(ConfigHeadNamesPath, testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{{SidecarId: world.hostId.Bytes(), Name: "m-laptop"}}}))
	if err != nil {
		t.Fatal(err)
	}
	compiled, rules := testBridgeCompile(t, &testBridgeCompileView{
		state: view.state, acl: testBridgeMoveAcl(t, view.state), head: head, rows: testBridgeMoveRows(t, head), keys: []*EvsRepoKey{testConfigSealKey(1)}, opened: map[string]int{},
	}, &BridgeCompileLocal{SidecarId: world.hostId})
	if addresses := rules.GetAddresses(); len(addresses) != 1 || bridgeAddressOf(addresses[0]) != moved || bridgeAddressOf(compiled.State.GetNames()["m-laptop"]) != moved {
		t.Fatalf("the device's router stands at %v and its name at %v, the device at %s", addresses, compiled.State.GetNames(), moved)
	}
	if maps := rules.GetMaps(); len(maps) != 1 || bridgeAddressOf(maps[0].GetMatchPrefix().GetAddress()) != moved {
		t.Fatalf("the hook takes the exposed port at %v", rules.GetMaps())
	}

	// taken out of the role, it waits the interval out from its last move, the base that folded that move or not
	world.clock.current = time.UnixMilli(world.net.timeMs)
	world.change(&testRoleChange{name: "contractors", removePeople: []string{"m@acme.example"}})
	posted = world.api.postCount()
	if retry := world.filer.keepAddress(ctx); retry <= 9*time.Minute || 10*time.Minute < retry || world.api.postCount() != posted || world.held(world.hostId) != moved {
		t.Fatalf("a device that moved a moment before moves again in %s, holding %s", retry, world.held(world.hostId))
	}
	world.advance(10 * time.Minute)
	if retry := world.filer.keepAddress(ctx); retry != 0 || world.held(world.hostId) != old {
		t.Fatalf("out of the role it retries in %s and holds %s, not %s", retry, world.held(world.hostId), old)
	}
	world.change(&testRoleChange{name: "contractors", addPeople: []string{"m@acme.example"}})
	world.advance(11 * time.Minute)
	if world.filer.keepAddress(ctx); world.held(world.hostId) != moved {
		t.Fatalf("back in the role it holds %s, not %s", world.held(world.hostId), moved)
	}
	// the role itself taken away leaves the device where it stands: no range holds it then
	world.change(&testRoleChange{name: "contractors", remove: true})
	world.advance(time.Hour)
	posted = world.api.postCount()
	if retry := world.filer.keepAddress(ctx); retry != 0 || world.held(world.hostId) != moved || world.api.postCount() != posted {
		t.Fatalf("with its role gone it retries in %s and holds %s", retry, world.held(world.hostId))
	}
}

// The compiled policy of state, which must compile.
func testBridgeMoveAcl(t *testing.T, state *ConfigState) *AclState {
	t.Helper()
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	return acl
}

// The ledger rows that head folds.
func testBridgeMoveRows(t *testing.T, head *ConfigHead) BridgeLedgerRows {
	t.Helper()
	rows, err := NewBridgeLedgerHeadRows(head, nil)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// An admin's device moves one that is off into its first role's range, on a person's confirmed command alone, to the
// address the person names there or one of the range's; an address outside the range, a device with no move due and a
// network with moves off are refused before any post.
func TestAnAdminMovesADeviceThatIsOff(t *testing.T) {
	world := newTestBridgeMoveWorld(t, true)
	ctx, laptop := context.Background(), world.laptop.sidecarId
	first, err := world.filer.AssignAddress(ctx, world.confirmed(), laptop, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	world.change(&testRoleChange{name: "contractors", new: true, addresses: testBridgeMoveHosts, addPeople: []string{"m@acme.example"}})
	posted := world.api.postCount()
	if _, err := world.filer.AssignAddress(ctx, world.confirmed(), laptop, netip.Addr{}); !errors.Is(err, ErrAuthFeatureOff) {
		t.Errorf("with moves off: %v", err)
	}
	world.features = AuthFeatureAddressMoves
	world.change(&testRoleChange{name: "builders", new: true, addresses: "48.0/24"})
	for _, origin := range []*BridgeFileOrigin{world.mcp(), {Act: SidecarActHook}, {Act: SidecarActUnconfirmed}} {
		if _, err := world.filer.AssignAddress(ctx, origin, laptop, netip.Addr{}); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %d: %v", origin.Act, err)
		}
	}
	for _, address := range []netip.Addr{netip.MustParseAddr("100.80.48.7"), netip.MustParseAddr("100.80.99.7"), first.Address} {
		if _, err := world.filer.AssignAddress(ctx, world.confirmed(), laptop, address); !errors.Is(err, ErrBridgeFileRefused) {
			t.Errorf("a move to %s: %v", address, err)
		}
	}
	if world.api.postCount() != posted || world.held(laptop) != first.Address {
		t.Fatal("a refused move filed")
	}
	want := netip.MustParseAddr("100.80.32.9")
	filing, err := world.filer.AssignAddress(ctx, world.confirmed(), laptop, want)
	if err != nil || filing.Address != want || world.held(laptop) != want {
		t.Fatalf("the move: %+v, %v", filing, err)
	}
	if _, err := world.filer.AssignAddress(ctx, world.confirmed(), laptop, netip.Addr{}); !errors.Is(err, ErrBridgeFileRefused) || world.api.postCount() != posted+1 {
		t.Errorf("a move that is not due: %v", err)
	}
}

// A full range moves nobody: the device keeps the address it has, live, and asks no more until the log moves; an address
// that comes free in it takes the device in.
func TestADeviceKeepsItsAddressWhileItsRolesRangeIsFull(t *testing.T) {
	world := newTestBridgeMoveWorld(t, false)
	ctx := context.Background()
	old := world.claim()
	world.features = AuthFeatureAddressMoves
	world.change(&testRoleChange{name: "contractors", new: true, addresses: testBridgeMoveHosts})
	holders := []testConfigDevice{}
	for last := range uint32(254) {
		holder := world.net.device("a holder "+string(rune('a'+last/26))+string(rune('a'+last%26)), world.member)
		world.net.admitDevice(world.laptop, holder, 0)
		world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, world.net.bridgeAddress(holder, testBridgeIpv4(100, 80, 32, 0)|(last+1)))
		holders = append(holders, holder)
	}
	world.change(&testRoleChange{name: "contractors", addPeople: []string{"m@acme.example"}})
	posted := world.api.postCount()
	if _, err := world.filer.MoveAddress(ctx); !errors.Is(err, ErrTeamRoleRangeFull) {
		t.Fatalf("a move into a full range: %v", err)
	}
	if retry := world.filer.keepAddress(ctx); retry != 0 || world.api.postCount() != posted || world.held(world.hostId) != old {
		t.Fatalf("with its range full it retries in %s and holds %s", retry, world.held(world.hostId))
	}
	// a revoked holder's address is a tombstone, no other device's for 30 days, so the range is full still
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(holders[4], bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if _, err := world.filer.MoveAddress(ctx); !errors.Is(err, ErrTeamRoleRangeFull) {
		t.Fatalf("a move onto a tombstone: %v", err)
	}
	world.change(&testRoleChange{name: "contractors", addresses: "/23"})
	if world.filer.keepAddress(ctx); !netip.MustParsePrefix("100.80.33.0/24").Contains(world.held(world.hostId)) {
		t.Fatalf("in the grown range it holds %s", world.held(world.hostId))
	}
	// a device with no role stays too while the roles' ranges hold every address that is free: a claim draws one of
	// those, and a device moved there would be due to move again
	view := world.view()
	plan, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		t.Fatal(err)
	}
	policy := &teamBridgeAddressPolicy{
		ranges: []aclRoleRange{{last: aclRoleHostEnd - 1}},
		roleOf: func(sidecarId Id) *AclLocalRole { return nil },
	}
	view.policy = policy
	if ipv4, err := policy.claim(plan, world.hostId, nil); err != nil || policy.holds(nil, ipv4&0xffff) {
		t.Fatalf("a claim with no role draws %s: %v", bridgeAddressOf(ipv4), err)
	}
	if ipv4, err := view.drawMove(plan, world.hostId, nil); !view.moveDue(world.hostId) || !errors.Is(err, ErrTeamRoleRangeFull) {
		t.Fatalf("with no address outside the ranges it moves to %s: %v", bridgeAddressOf(ipv4), err)
	}
}

// A move that another device's claim comes before in the log is void, and moved the log itself: the device files no other
// until AddressMoveRetryInterval passed, however often the log moves, and then moves.
func TestAVoidMoveIsNotFiledAgainAtOnce(t *testing.T) {
	world := newTestBridgeMoveWorld(t, false)
	ctx := context.Background()
	old := world.claim()
	other := world.net.device("another device in the role's range", world.member)
	world.net.admitDevice(world.laptop, other, 0)
	world.features = AuthFeatureAddressMoves
	world.change(&testRoleChange{name: "contractors", new: true, addresses: testBridgeMoveHosts, addPeople: []string{"m@acme.example"}})
	view := world.view()
	plan, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		t.Fatal(err)
	}
	seed := [32]byte{0x31}
	drawn, err := view.drawMove(plan, world.hostId, mathrand.NewChaCha8(seed))
	if err != nil {
		t.Fatal(err)
	}
	world.filer.random = mathrand.NewChaCha8(seed)
	world.api.beforePost = func() {
		world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, world.net.bridgeAddress(other, drawn))
	}
	posted := world.api.postCount()
	for look := range 3 {
		if retry := world.filer.keepAddress(ctx); retry != time.Minute || world.api.postCount() != posted+1 ||
			world.held(world.hostId) != old || world.held(other.sidecarId) != bridgeAddressOf(drawn) {
			t.Fatalf("look %d: it retries in %s after %d posts and holds %s", look, retry, world.api.postCount()-posted, world.held(world.hostId))
		}
	}
	world.clock.advance(time.Minute)
	if retry := world.filer.keepAddress(ctx); retry != 0 || !testBridgeMoveRange.Contains(world.held(world.hostId)) {
		t.Fatalf("a minute later it retries in %s and holds %s", retry, world.held(world.hostId))
	}
}

// An address of the upper /17 that a device left is no way back while the lower /17 has room, where the log takes no claim
// of one: the move there would be void at every look.
func TestAnUpperAddressIsNoWayBackWhileTheLowerHalfHasRoom(t *testing.T) {
	world := newTestBridgeMoveWorld(t, false)
	world.claim()
	world.features = AuthFeatureAddressMoves
	world.change(&testRoleChange{name: "contractors", new: true, addresses: testBridgeMoveHosts, addPeople: []string{"m@acme.example"}})
	world.filer.keepAddress(context.Background())
	world.change(&testRoleChange{name: "contractors", removePeople: []string{"m@acme.example"}})
	view := world.view()
	if !view.moveDue(world.hostId) {
		t.Fatal("no move is due out of the role's range")
	}
	upper := bridgeUpperHostBits + 5
	view.ledger.tombstones = []*BridgeLedgerTombstone{{SidecarId: world.hostId, HostBits: upper}}
	plan, err := NewBridgeAddressPlan(view.block, view.ledger)
	if err != nil {
		t.Fatal(err)
	}
	if ipv4, err := view.drawMove(plan, world.hostId, nil); err != nil || bridgeUpperHostBits <= ipv4&0xffff {
		t.Errorf("it moves back to %s, which the log takes from nobody: %v", bridgeAddressOf(ipv4), err)
	}
	view.ledger.lowerCount = bridgeLowerHostCount
	if ipv4, own := view.ownTombstone(world.hostId); !own || ipv4&0xffff != upper {
		t.Errorf("with the lower half full its own address there is %s, %t", bridgeAddressOf(ipv4), own)
	}
}

// The log as FollowAddress waits on it: each wait runs the test's next step in its place, on the follower's own
// goroutine, and the wait past the last step ends the follower.
type testBridgeMoveConfig struct {
	testBridgeFileConfig
	waits []uint64
	steps []func()
}

// Notes the wait and runs the next step in its place; closed past the last.
func (self *testBridgeMoveConfig) WaitPast(ctx context.Context, n uint64) (*ConfigState, error) {
	self.waits = append(self.waits, n)
	if len(self.steps) == 0 {
		return nil, ErrConfigClientClosed
	}
	step := self.steps[0]
	self.steps = self.steps[1:]
	step()
	return self.State(), nil
}

// The follower looks at each change of the log: a device whose role changed while it was off moves at its first look,
// one whose post fails keeps its address and moves at a later look, and the log's end ends it.
func TestADeviceFollowsItsRolesRange(t *testing.T) {
	world := newTestBridgeMoveWorld(t, false)
	old := world.claim()
	world.features = AuthFeatureAddressMoves
	world.change(&testRoleChange{name: "contractors", new: true, addresses: testBridgeMoveHosts, addPeople: []string{"m@acme.example"}})
	config, seen := &testBridgeMoveConfig{testBridgeFileConfig: testBridgeFileConfig{net: world.net}}, []netip.Addr{}
	look := func() { seen = append(seen, world.held(world.hostId)) }
	config.steps = []func(){
		look,
		func() {
			look()
			world.change(&testRoleChange{name: "contractors", removePeople: []string{"m@acme.example"}})
			world.advance(time.Hour)
			world.api.answers = []string{"refused"}
		},
		look,
		look,
	}
	world.filer.args.Config = config
	world.filer.FollowAddress(context.Background())
	if len(seen) != 4 || !testBridgeMoveRange.Contains(seen[0]) || seen[1] != seen[0] || seen[2] != seen[0] || seen[3] != old || len(config.waits) != 5 {
		t.Fatalf("the device stood at %v over %v, at %s first", seen, config.waits, old)
	}
	for i := 1; i < len(config.waits); i += 1 {
		if config.waits[i] < config.waits[i-1] {
			t.Fatalf("it waited past %v", config.waits)
		}
	}
	// a follower whose log is no client's, a test's or an enclave's, does nothing
	world.filer.args.Config = testBridgeFileConfig{net: world.net}
	world.filer.FollowAddress(context.Background())
}

// A Team with no role of its own and Community are as they were, moves on or not: no move is due, none is filed, and a
// second address for a host that holds one is refused before any post.
func TestNoAddressMovesWithoutARoleOfTheTeams(t *testing.T) {
	world := newTestBridgeMoveWorld(t, true)
	ctx, laptop := context.Background(), world.laptop.sidecarId
	world.features = AuthFeatureAddressMoves
	world.change(&testRoleChange{name: "contractors", new: true, addresses: "/24"})
	world.change(&testRoleChange{name: "contractors", remove: true})
	if !world.net.log.State().AuthFeatureOn(AuthFeatureAddressMoves) {
		t.Fatal("moves are not on")
	}
	if _, err := world.filer.AssignAddress(ctx, world.confirmed(), laptop, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	world.claim()
	posted := world.api.postCount()
	if filing, err := world.filer.MoveAddress(ctx); filing != nil || err != nil || world.filer.keepAddress(ctx) != 0 {
		t.Errorf("a Team without roles moves: %+v, %v", filing, err)
	}
	if _, err := world.filer.AssignAddress(ctx, world.confirmed(), laptop, netip.Addr{}); !errors.Is(err, ErrBridgeFileRefused) || errors.Is(err, ErrAuthFeatureOff) {
		t.Errorf("a second address: %v", err)
	}
	view := world.view()
	view.policy = newCommunityBridgeAddressPolicy(world.net.networkId, true)
	if _, own := view.ownTombstone(laptop); own || view.moveDue(laptop) {
		t.Error("a Community device is due to move")
	}
	if _, err := view.replaced(laptop); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("a Community device's second address: %v", err)
	}
	if world.api.postCount() != posted {
		t.Errorf("%d posts", world.api.postCount()-posted)
	}
}

// A shared target that was the host's own address is where the host stands now, and any other is as it was sealed, as
// every one is where moves are off.
func TestASharedAddressFollowsItsHost(t *testing.T) {
	world := newTestBridgeMoveWorld(t, false)
	old := world.claim()
	compiler := func() *bridgeCompiler {
		view := world.view()
		block, err := bridgePrefixOf(view.block.GetIpv4Prefix())
		if err != nil {
			t.Fatal(err)
		}
		return &bridgeCompiler{state: view.state, ledger: view.ledger, self: world.hostId, blocks: []bridgePrefix{block}}
	}
	shared, err := bridgePrefixWire(netip.PrefixFrom(old, 32))
	if err != nil {
		t.Fatal(err)
	}
	lan, wide := testBridgePrefix(192, 168, 9, 9, 32), testBridgePrefix(100, 80, 0, 0, 24)
	world.change(&testRoleChange{name: "contractors", new: true, addresses: testBridgeMoveHosts, addPeople: []string{"m@acme.example"}})
	if got := compiler().shareTarget(shared); !proto.Equal(got, shared) {
		t.Errorf("with moves off it reaches %v", got)
	}
	world.features = AuthFeatureAddressMoves
	world.change(&testRoleChange{name: "builders", new: true, addresses: "48.0/24"})
	world.filer.keepAddress(context.Background())
	if got := compiler().shareTarget(shared); bridgeAddressOf(got.GetAddress()) != world.held(world.hostId) || world.held(world.hostId) == old || got.GetLength() != 32 {
		t.Errorf("after the move it reaches %v, the host at %s", got, world.held(world.hostId))
	}
	for _, other := range []*bridge.BridgeIpv4Prefix{lan, wide} {
		if got := compiler().shareTarget(other); !proto.Equal(got, other) || got == other {
			t.Errorf("the target %v reaches %v", other, got)
		}
	}
}
