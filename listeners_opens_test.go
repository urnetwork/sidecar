//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Bridge's signed subnet column through the component and its normal viewer, with a deterministic policy change
// between reading the config and returning the list. No host or private network is needed.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

type testListenersSubnetWorld struct {
	RealClock
	peer      Id
	other     Id
	viewer    Id
	otherRead *ListenersFileRead
	now       time.Time
	component *ListenersComponent
	follower  *SidecarConfigFollower
	config    *ListenersViewConfig
	read      *ListenersFileRead
	onRead    func()
	configErr error
	calls     int
}

func (self *testListenersSubnetWorld) Now() time.Time {
	return self.now
}

func (self *testListenersSubnetWorld) Config(ctx context.Context, viewerId Id) (*ListenersViewConfig, error) {
	self.calls++
	if self.configErr != nil {
		return nil, self.configErr
	}
	return self.config, nil
}

func (self *testListenersSubnetWorld) Read(ctx context.Context, known []Id) (Id, []*ListenersFileRead, error) {
	if self.onRead != nil {
		self.onRead()
	}
	reads := []*ListenersFileRead{self.read}
	if self.otherRead != nil {
		reads = append(reads, self.otherRead)
	}
	return testConfigId("listeners subnet repo"), reads, nil
}

func (self *testListenersSubnetWorld) Lease(changed func()) (func(), error) {
	return nil, ErrListenersRepoNoState
}

// A standing peer advertises one subnet under the signed log's implicit policy. Its published file lists no ports.
func newTestListenersSubnetWorld(t *testing.T) *testListenersSubnetWorld {
	t.Helper()
	network := newTestBridgeCompileNet(t)
	network.standingRoute(network.peer, "listener peer subnet", testBridgePrefix(192, 0, 2, 0, 24))
	return testListenersSubnetsAt(t, network)
}

func testListenersSubnetsAt(t *testing.T, network *testBridgeCompileNet) *testListenersSubnetWorld {
	t.Helper()
	state := network.log.State()
	view := network.view()
	head := view.Head()
	input, err := NewAclCompileInput(head, ConfigCompileRowsOf(state))
	if err != nil {
		t.Fatal(err)
	}
	local, err := CompileAclLocal(input)
	if err != nil {
		t.Fatal(err)
	}
	viewer := network.host.sidecarId
	config, err := ListenersViewConfigOf(&ListenersViewSource{
		State: state, Head: head, AclLocal: local, RepoKeyAt: view.RepoKeyAt,
	}, viewer)
	if err != nil {
		t.Fatal(err)
	}
	acl := &AclFollower{localInstalled: NewMonitorValue(local)}
	acl.local.Store(&aclFollowerLocal{local: local, head: head, headSha256: [sha256.Size]byte(state.Base().GetConfigHeadSha256())})
	client := &ConfigClient{}
	client.configLog.Store(network.log)
	world := &testListenersSubnetWorld{
		peer:   network.peer.sidecarId,
		other:  network.other.sidecarId,
		viewer: viewer,
		now:    time.UnixMilli(state.TimeMs()).UTC().Truncate(time.Minute),
		config: config,
		follower: &SidecarConfigFollower{
			state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, aclFollower: acl,
		},
	}
	settings := DefaultListenersSettings()
	file := &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: world.peer.Bytes(), Updated: world.now.UnixMilli()}
	data, err := MarshalListenersFile(file, settings)
	if err != nil {
		t.Fatal(err)
	}
	world.read = &ListenersFileRead{SidecarId: world.peer, Signer: world.peer, Version: 1, Data: data}
	world.component, err = NewListenersComponent(&ListenersComponentArgs{
		SidecarId:   func() (Id, bool) { return world.viewer, true },
		Settings:    settings,
		Clock:       world,
		ViewNetwork: &listenersAppNetwork{view: world, follower: func() *SidecarConfigFollower { return world.follower }},
		ViewFiles:   world,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(world.component.Close)
	return world
}

func (self *testListenersSubnetWorld) peerState(t *testing.T) *bridge.BridgeState {
	t.Helper()
	for _, device := range self.config.Devices {
		if device.SidecarId == self.peer && device.State != nil {
			return device.State
		}
	}
	t.Fatal("missing peer compile")
	return nil
}

// Exercise the answer as the SDK and daemon marshal it and the CLI reads it back.
func (self *testListenersSubnetWorld) check(t *testing.T, want ...string) {
	t.Helper()
	calls := self.calls
	list, err := self.component.AppList(context.Background(), nil)
	if err != nil || self.calls != calls+1 || list.V != ListenersAppListVersion {
		t.Fatalf("list read %d times, error %v", self.calls-calls, err)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"subnets"`)) != (len(want) != 0) || bytes.Contains(raw, []byte(`"lan_devices"`)) ||
		bytes.Contains(raw, []byte(`"subnets_incomplete"`)) {
		t.Fatal("unexpected optional columns")
	}
	decoded := &ListenersAppList{}
	if err := json.Unmarshal(raw, decoded); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, device := range decoded.Devices {
		if device.Sidecar == self.peer.String() {
			found = true
			if !slices.Equal(device.Subnets, want) || len(device.Entries) != 0 {
				t.Fatalf("subnets %v, expected %v", device.Subnets, want)
			}
		} else if len(device.Subnets) != 0 {
			t.Fatal("another device inherited this peer's route")
		}
	}
	if !found {
		t.Fatal("published peer not in list")
	}
}

func TestListenersAppSubnetsUseOneSignedView(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	world.check(t, "192.0.2.0/24")
	world.component.settings.ViewSubnetMaxCount = 0
	world.check(t)
	world.component.settings.ViewSubnetMaxCount = DefaultListenersSettings().ViewSubnetMaxCount
	world.configErr = ErrListenersNoState
	if answer, err := world.component.AppList(context.Background(), nil); answer != nil || !errors.Is(err, ErrListenersNoState) {
		t.Fatal("the original config failure was lost")
	}
}

func TestListenersAppSubnetsWithholdOnPolicyChange(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	world.check(t, "192.0.2.0/24")
	acl := world.follower.AclFollower()
	world.onRead = func() {
		local, _ := acl.Local()
		acl.localInstalled.Set(nil)
		acl.localInstalled.Set(local)
	}
	world.check(t)
	world.onRead = nil
	world.check(t, "192.0.2.0/24")
	other := *acl.local.Load()
	other.headSha256[0] ^= 1
	acl.local.Store(&other)
	world.check(t)
}

func TestListenersAppSubnetsRejectForeignStateAndUnreadableRows(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	host := world.peerState(t)
	host.Auth.Chain[0] ^= 1
	world.check(t)
	host.Auth.Chain[0] ^= 1
	host.GenesisSha256[0] ^= 1
	world.check(t)
	host.GenesisSha256[0] ^= 1
	world.check(t, "192.0.2.0/24")
	host.Rules = []byte{0xff}
	world.check(t)
}

func TestListenersAppSubnetsShowOnlyAddressesForNewFlows(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	host := world.peerState(t)
	kind := bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET
	route := &bridge.BridgeRuleServed{
		Kind: kind, Prefix: testBridgePrefix(192, 0, 2, 0, 24), ExposedPrefix: testBridgePrefix(100, 80, 200, 0, 24),
	}
	rules := &bridge.BridgeRules{Served: []*bridge.BridgeRuleServed{
		{Kind: bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT, Prefix: &bridge.BridgeIpv4Prefix{}},
		{Kind: kind, Prefix: testBridgePrefix(198, 51, 100, 0, 24), DrainingSince: 1, DrainUntil: 2},
		{Kind: kind, Prefix: testBridgePrefix(203, 0, 113, 7, 32)},
		route, route,
	}}
	write := func() {
		data, err := proto.Marshal(rules)
		if err != nil {
			t.Fatal(err)
		}
		host.Rules = data
	}
	write()
	world.check(t, "100.80.200.0/24", "203.0.113.7/32")
	world.component.settings.ViewSubnetMaxCount = 2
	world.check(t, "100.80.200.0/24", "203.0.113.7/32")
	world.component.settings.ViewSubnetMaxCount = 1
	world.checkOverflow(t)
	world.component.settings.ViewSubnetMaxCount = 2
	route.ExposedPrefix = testBridgePrefix(100, 80, 200, 0, 25)
	write()
	world.check(t)
}

func TestListenersAppSubnetsRespectPeerVisibility(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	world.check(t, "192.0.2.0/24")
	world.now = world.now.Add(world.component.settings.OfflineAge + time.Minute)
	world.check(t)
	file := &protocol.ListenersFile{
		V: ListenersFileVersion, Sidecar: world.peer.Bytes(), Updated: world.now.UnixMilli(),
		Withheld: protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE,
	}
	data, err := MarshalListenersFile(file, world.component.settings)
	if err != nil {
		t.Fatal(err)
	}
	world.read.Version++
	world.read.Data = data
	world.check(t)
}

// The ordinary daemon view includes the same optional column and a change to it moves the existing watch cursor.
func TestListenersAppSubnetsReachTheDaemonView(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	daemon := NewDaemonListeners(&DaemonListenersArgs{
		Component: func(call *DaemonCall) (*ListenersComponent, error) { return world.component, nil },
	})
	ctx := context.Background()
	local, err := world.component.AppList(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := json.Marshal(local)
	if err != nil || !bytes.Contains(expected, []byte(`"subnets":["192.0.2.0/24"]`)) {
		t.Fatalf("local answer has no subnet, error %v", err)
	}
	read := func() (string, []byte) {
		reply, err := daemon.view(ctx, &DaemonCall{})
		if err != nil {
			t.Fatal(err)
		}
		cursor, err := daemonListenersCursorOf(reply.(*ListenersAppList))
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		return cursor, data
	}
	before, raw := read()
	if !bytes.Equal(raw, expected) {
		t.Fatal("local and daemon subnet answers differ")
	}
	world.follower.AclFollower().localInstalled.Set(nil)
	after, raw := read()
	if before == after || bytes.Contains(raw, []byte(`"subnets"`)) {
		t.Fatal("the watch kept stale subnets after the policy was lost")
	}
}

func (self *testListenersSubnetWorld) checkOverflow(t *testing.T) {
	t.Helper()
	list, err := self.component.AppList(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(list)
	if err != nil || bytes.Contains(raw, []byte(`"subnets"`)) || !bytes.Contains(raw, []byte(`"subnets_incomplete":true`)) {
		t.Fatal("visible overflow must be explicit and show no partial answer")
	}
}

// A peer that never published, withheld its device, or aged offline cannot spend another device's budget.
// The same records under a current visible listing do count, even where two hosts serve the same prefix.
func TestListenersAppSubnetsChargeOnlyVisiblePeers(t *testing.T) {
	network := newTestBridgeCompileNet(t)
	for i, device := range []testConfigDevice{network.peer, network.other} {
		body := testBridgeSubnet(testBridgePrefix(192, 0, 2, 0, 24), "one site")
		ruleId := testBridgeRuleId([]string{"first route", "second route"}[i])
		network.mustPost(device, bridge.SignedType_SIGNED_BRIDGE_ROUTE, network.bridgeRoute(device, ruleId, body))
		if rule := network.ledgerOf(network.log).Rule(ruleId); rule == nil || !rule.Active() {
			t.Fatal("missing route replica")
		}
	}
	world := testListenersSubnetsAt(t, network)
	world.component.settings.ViewSubnetMaxCount = 1
	world.check(t, "192.0.2.0/24")
	publish := func(version uint64, updated time.Time, withheld protocol.ListenersWithheld) {
		data, err := MarshalListenersFile(&protocol.ListenersFile{
			V: ListenersFileVersion, Sidecar: world.other.Bytes(), Updated: updated.UnixMilli(), Withheld: withheld,
		}, world.component.settings)
		if err != nil {
			t.Fatal(err)
		}
		world.otherRead = &ListenersFileRead{SidecarId: world.other, Signer: world.other, Version: version, Data: data}
	}
	publish(1, world.now, protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE)
	world.check(t, "192.0.2.0/24")
	publish(2, world.now.Add(-world.component.settings.OfflineAge-time.Minute), 0)
	world.check(t, "192.0.2.0/24")
	publish(3, world.now, 0)
	world.checkOverflow(t)
	publish(4, world.now, protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE)
	world.check(t, "192.0.2.0/24")
	for _, device := range world.config.Devices {
		if device.SidecarId == world.other {
			device.State.Rules = []byte{0xff}
		}
	}
	world.check(t, "192.0.2.0/24")
}

func TestListenersAppSubnetsCheckIdentityAtPublication(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	world.check(t, "192.0.2.0/24")
	viewer := world.viewer
	world.onRead = func() { world.viewer = world.other }
	world.check(t)
	world.onRead = nil
	world.viewer = viewer
	world.check(t, "192.0.2.0/24")
	state := world.follower.Client().State()
	world.now = time.UnixMilli(state.TimeMs())
	for _, id := range []Id{world.peer, viewer} {
		row := state.sidecars[id]
		expiring := proto.Clone(row).(*bridge.SidecarRow)
		expiring.NotAfter = world.now.Add(time.Second).UnixMilli()
		state.sidecars[id] = expiring
		world.check(t, "192.0.2.0/24")
		world.onRead = func() { world.now = world.now.Add(time.Second) }
		world.check(t)
		world.onRead = nil
		state.sidecars[id] = row
	}
}

// The bridge's own approval and remap compiler decide what address a sender may see.
func TestListenersAppSubnetsReadAnApprovedRemap(t *testing.T) {
	network := newTestBridgeRouteSelfNet(t)
	peer := network.peer.sidecarId
	approval, routeId := testBridgeExposeApproval(t, "remap", peer, []string{"192.168.7.0/24"}, peer, network.member, network.timeMs+testBridgeDayMs)
	body := testBridgeApprovedSubnet(testBridgePrefix(192, 168, 7, 0, 24), approval)
	body.ExposedPrefix = testBridgePrefix(100, 80, 200, 0, 24)
	network.mustPost(network.peer, bridge.SignedType_SIGNED_BRIDGE_ROUTE, network.bridgeRoute(network.peer, routeId, body))
	if rule := network.ledgerOf(network.log).Rule(routeId); rule == nil || !rule.Active() || rule.ApprovalId == (Id{}) {
		t.Fatal("the approved route is absent")
	}
	world := testListenersSubnetsAt(t, network)
	world.check(t, "100.80.200.0/24")
}
