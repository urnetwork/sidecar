//go:build !ios_extension && !sidecar_http

// The bridge component (bridge_component.go, bridge_provider.go; DESIGN-DETAILS 12.6's component row) over a real
// ConfigClient on the test network: a device role anchored pending before its first state and then given a state at
// the client's tip; a denial handed at its own position, never 0, after the entries that carry it; the generation's
// NAT built with the role's hook and its provider only after the catch-up; a restart's gate replaying a judged denial
// before the provider; and the gate waiting for a lagging store, with catch_up_waiting. That an entry is kept in the
// client's store before its callback runs is config_client_test.go's TestEntriesAreStoredBeforeTheirCallbacks.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What happened, in order, across a test's sink and provider, with a monitor a test waits on.
type testBridgeEvents struct {
	stateLock sync.Mutex
	events    []string
	count     *MonitorValue[int]
}

func newTestBridgeEvents() *testBridgeEvents {
	return &testBridgeEvents{count: NewMonitorValue(0)}
}

func (self *testBridgeEvents) add(event string) {
	self.stateLock.Lock()
	self.events = append(self.events, event)
	count := len(self.events)
	self.stateLock.Unlock()
	self.count.Set(count)
}

func (self *testBridgeEvents) list() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.events)
}

// Waits until the events hold one for which match holds, failing the test after a minute of no such event. The wait
// is on the recorder's monitor, never a sleep.
func (self *testBridgeEvents) waitFor(t testing.TB, what string, match func(event string) bool) {
	t.Helper()
	timeout := time.After(testScaled(time.Minute))
	for {
		_, changed := self.count.Get()
		if slices.ContainsFunc(self.list(), match) {
			return
		}
		select {
		case <-changed:
		case <-timeout:
			t.Fatalf("no %s among %v", what, self.list())
		}
	}
}

// The index of the first event match holds for, -1 for none.
func (self *testBridgeEvents) index(match func(event string) bool) int {
	return slices.IndexFunc(self.list(), match)
}

// A hook that denies everything, standing in for the device role's.
type testBridgeHook struct{}

func (self testBridgeHook) VerifyPrincipal(source connect.TransferPath, peer connect.Peer) *connect.BridgePrincipal {
	return nil
}
func (self testBridgeHook) ResolveEgress(flow *connect.EgressFlow) connect.EgressDecision {
	return connect.EgressDecision{}
}
func (self testBridgeHook) PolicyGeneration() uint64     { return 1 }
func (self testBridgeHook) FriendsAndFamilyEgress() bool { return false }

// A device role that holds what it is handed as a posture would and records each call.
type testBridgeSink struct {
	events    *testBridgeEvents
	hook      connect.EgressHook
	stateLock sync.Mutex
	decision  BridgeSinkDecision
	// what SetState answers in place of taking a state, as a posture refuses one it cannot verify; nil takes it
	refusal error
}

func (self *testBridgeSink) SetPending(pending *bridge.Pending) error {
	self.stateLock.Lock()
	if self.decision.State == BridgeSinkLegacy {
		self.decision.State = BridgeSinkPending
	}
	self.stateLock.Unlock()
	self.events.add(fmt.Sprintf("pending %x", pending.GetNetworkId()))
	return nil
}

func (self *testBridgeSink) SetState(state *bridge.BridgeState, log *BridgeStateLog) error {
	n := state.GetAuth().GetVersion()
	var refusal error
	refused := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.refusal != nil {
			refusal = self.refusal
			return true
		}
		if n < self.decision.StatePin.GetVersion() {
			return true
		}
		self.decision.State = BridgeSinkEnforcing
		self.decision.StatePin = proto.Clone(state.GetAuth()).(*bridge.AuthPin)
		if self.decision.Pin.GetVersion() < n {
			self.decision.Pin = proto.Clone(state.GetAuth()).(*bridge.AuthPin)
		}
		return false
	}()
	if refusal != nil {
		self.events.add(fmt.Sprintf("state %d refused", n))
		return refusal
	}
	if refused {
		self.events.add(fmt.Sprintf("state %d dropped", n))
		return nil
	}
	self.events.add(fmt.Sprintf("state %d of %d entries", n, len(log.Entries)))
	return nil
}

func (self *testBridgeSink) ApplyDeltas(log *BridgeStateLog) error {
	positions := []string{}
	last := uint64(0)
	for _, entryBytes := range log.Entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return err
		}
		positions = append(positions, fmt.Sprint(entry.GetN()))
		last = entry.GetN()
	}
	self.stateLock.Lock()
	if self.decision.Pin.GetVersion() < last {
		self.decision.Pin = &bridge.AuthPin{Version: last, Chain: make([]byte, 32)}
	}
	self.stateLock.Unlock()
	self.events.add("deltas " + strings.Join(positions, ","))
	return nil
}

func (self *testBridgeSink) SetFork(fork bool) error {
	self.events.add(fmt.Sprint("fork ", fork))
	return nil
}

func (self *testBridgeSink) Decision() BridgeSinkDecision {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.decision
}

func (self *testBridgeSink) Revoke(statementType bridge.SignedType, id []byte, n uint64) error {
	if n == 0 {
		self.events.add("revoke at 0")
		return fmt.Errorf("%w: position 0", ErrBridgeComponentClosed)
	}
	self.events.add(fmt.Sprintf("revoke %s %x at %d", statementType, id, n))
	return nil
}

func (self *testBridgeSink) EgressHook() connect.EgressHook {
	return self.hook
}

// The component's world: a config client world, with its member devices, a sink and stand-ins for connect's NAT and
// provider that record what they were given.
type testBridgeComponentWorld struct {
	*testConfigClientWorld
	client    *ConfigClient
	host      testConfigDevice
	peer      testConfigDevice
	events    *testBridgeEvents
	sink      *testBridgeSink
	settings  *BridgeComponentSettings
	stateLock sync.Mutex
	// the NAT settings each gate built with
	natSettings []*connect.LocalUserNatSettings
	alarms      []SidecarBridgeAlarm
	// what a component built after it is set hands each compile's routes in force, nil for none
	servedRoutes func(servedRoutes *AclServedRoutes)
	// the config's generation keys a component built after it is set opens sealed bodies with, nil for none held
	repoKeyAt func(generation uint64) *EvsRepoKey
	pairing   BridgePairingSource
}

func newTestBridgeComponentWorld(t *testing.T) *testBridgeComponentWorld {
	clientWorld := newTestConfigClientWorld(t)
	_, laptop, desktop := testBridgeCast(clientWorld.net)
	clientWorld.publish()
	self := &testBridgeComponentWorld{
		testConfigClientWorld: clientWorld,
		host:                  laptop,
		peer:                  desktop,
		events:                newTestBridgeEvents(),
		settings:              DefaultBridgeComponentSettings(),
	}
	self.settings.CompileDelay = 0
	self.settings.CompileMinInterval = 0
	self.sink = &testBridgeSink{events: self.events, hook: testBridgeHook{}, decision: BridgeSinkDecision{State: BridgeSinkLegacy}}
	self.client = clientWorld.client(nil)
	clientWorld.caughtUp(self.client)
	return self
}

// A component over the world's client, closed at the test's end.
func (self *testBridgeComponentWorld) component() *BridgeComponent {
	self.t.Helper()
	return self.componentOver(self.heads, NewNoopLogger())
}

// component, reading heads from heads and logging to log.
func (self *testBridgeComponentWorld) componentOver(heads ConfigHeadReader, log Logger) *BridgeComponent {
	self.t.Helper()
	component, err := NewBridgeComponent(context.Background(), &BridgeComponentArgs{
		NetworkId: self.net.networkId,
		Identity: func() *SidecarIdentity {
			return &SidecarIdentity{NetworkId: self.net.networkId, SidecarId: self.host.sidecarId, IdentityPublicKey: self.host.publicKey()}
		},
		Config:       self.client,
		Heads:        heads,
		Rows:         self.net.source,
		RepoKeyAt:    self.repoKeyAt,
		ServedRoutes: self.servedRoutes,
		Pairing:      self.pairing,
		Emit: func(event SidecarEvent) {
			if event.Kind == SidecarEventBridgeAlarm {
				self.stateLock.Lock()
				self.alarms = append(self.alarms, event.BridgeAlarm)
				self.stateLock.Unlock()
				self.events.add("alarm " + string(event.BridgeAlarm))
			}
		},
		Clock:    self.clock,
		Log:      log,
		Settings: self.settings,
		parts: &bridgeProviderParts{
			newNat: func(ctx context.Context, settings *connect.LocalUserNatSettings) *connect.LocalUserNat {
				self.stateLock.Lock()
				self.natSettings = append(self.natSettings, settings)
				self.stateLock.Unlock()
				self.events.add("nat")
				return nil
			},
			newProvider: func(client *connect.Client, nat *connect.LocalUserNat, blocks []netip.Prefix) (func(), error) {
				self.events.add("provider")
				return func() { self.events.add("provider closed") }, nil
			},
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(component.Close)
	return component
}

// Sequences a statement and follows the client to it, as a team hint would.
func (self *testBridgeComponentWorld) post(signer testConfigDevice, signedType bridge.SignedType, body proto.Message) uint64 {
	self.t.Helper()
	n := self.net.mustPost(signer, signedType, body).Pin.GetVersion()
	self.publish()
	self.caughtUp(self.client)
	return n
}

// A generation's env, ending with the returned function.
func (self *testBridgeComponentWorld) generation() (*SidecarEnv, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	return &SidecarEnv{Ctx: ctx, Log: NewNoopLogger()}, cancel
}

// Waits for the turn of component's run goroutine under way to end. A compile hands the sink its state and then records
// itself, which Status and Compiled read, within one turn of that goroutine, and onRun's work runs only between turns,
// so once a test has seen the sink take a state, this returns after the compile that handed it is recorded.
func (self *testBridgeComponentWorld) awaitRunTurn(component *BridgeComponent) {
	self.t.Helper()
	if err := component.onRun(func() {}); err != nil {
		self.t.Fatal(err)
	}
}

// A paired device whose reach answers and local refusal the test controls independently.
type testBridgePairedSource struct {
	peer      PairedPeer
	asks      chan Id
	replies   chan *PairReach
	callbacks *CallbackList[SidecarEventFunction]

	stateLock sync.Mutex
	refused   bool
}

// The paired source is a Community island.
func (self *testBridgePairedSource) StorageMode() StorageMode {
	return StorageModeIsland
}

// The peer is reachable while it stands in the pairing.
func (self *testBridgePairedSource) PairedPeers() []PairedPeer {
	if self.IslandPairingPeerRefused(self.peer.SidecarId) {
		return nil
	}
	return []PairedPeer{self.peer}
}

// Records the ask and waits for the test's answer or the worker's cancellation.
func (self *testBridgePairedSource) IslandPairReach(ctx context.Context, peerId Id) (*PairReach, error) {
	if peerId != self.peer.SidecarId {
		return nil, ErrIslandPairingUnknown
	}
	select {
	case self.asks <- peerId:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case answer := <-self.replies:
		return answer, nil
	}
}

// The local refusal, which the component reads even when a reach ask is in flight.
func (self *testBridgePairedSource) IslandPairingPeerRefused(peerId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return peerId == self.peer.SidecarId && self.refused
}

// Registers a callback for local storage changes.
func (self *testBridgePairedSource) AddEventCallback(callback SidecarEventFunction) func() {
	id := self.callbacks.Add(callback)
	return func() { self.callbacks.Remove(id) }
}

// Locally refuses the peer and delivers the storage event that a production pairing emits.
func (self *testBridgePairedSource) refuse() {
	self.stateLock.Lock()
	self.refused = true
	self.stateLock.Unlock()
	event := SidecarEvent{Kind: SidecarEventStorage, Storage: &SidecarStorageState{Mode: string(StorageModeIsland)}}
	for _, callback := range self.callbacks.Get() {
		callback(event)
	}
}

// A blocked reach ask leaves the daemon able to compile. A verified answer adds routes, and a local refusal removes
// them and the cached status while the next ask is still blocked.
func TestBridgePairedComponentCompilesWithTheReachAnswer(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	world.host = world.net.owner
	peer := world.net.admitPaired("bridge component pair")
	world.heads.stateLock.Lock()
	world.heads.blockRecord = world.net.sign(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK,
		&bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(world.net.networkId)})
	world.heads.stateLock.Unlock()
	world.publish()
	world.caughtUp(world.client)

	const subnet = "192.0.2.0/24"
	answer := testBridgePairedAnswer(t, world.net.networkId, peer.sidecarId, 2, subnet)
	paired := &testBridgePairedSource{
		peer:      PairedPeer{SidecarId: peer.sidecarId, IdentityKeySha256: bridge.SigningKeyHash(peer.publicKey())},
		asks:      make(chan Id),
		replies:   make(chan *PairReach),
		callbacks: NewCallbackList[SidecarEventFunction](),
	}
	world.pairing = paired
	world.servedRoutes = func(routes *AclServedRoutes) {
		world.events.add(fmt.Sprintf("paired routes %v", routes.Prefixes(peer.sidecarId)))
	}
	component := world.component()
	clientId := testBridgeCompileClientId(peer, 1)
	component.bindings.Record(&BridgeBinding{
		SidecarId: peer.sidecarId, ClientId: clientId, IdentityPublicKey: peer.publicKey(), Generation: 1,
	}, world.clock.Now())
	awaitAsk := func() {
		t.Helper()
		select {
		case peerId := <-paired.asks:
			if peerId != peer.sidecarId {
				t.Fatalf("the worker asked a different peer %v", peerId)
			}
		case <-time.After(testScaled(time.Minute)):
			t.Fatal("the worker did not ask the paired peer")
		}
	}
	awaitAsk()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the first compile while the reach ask waits", func(event string) bool { return event == "paired routes []" })
	select {
	case paired.replies <- &PairReach{Address: answer.Address, Derivation: answer.Derivation, Routes: answer.Routes}:
	case <-time.After(testScaled(time.Minute)):
		t.Fatal("the worker did not take the paired reach answer")
	}
	routed := "paired routes [" + subnet + "]"
	world.events.waitFor(t, "the installed paired route", func(event string) bool { return event == routed })
	world.awaitRunTurn(component)
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(component.Compiled().State.GetRules(), rules); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{answer.Address + "/32", subnet} {
		entry := testBridgeCompileEntry(rules, testBridgePairedWire(t, prefix))
		if links := entry.GetLinks(); len(links) != 1 || Id(links[0].GetTargetClientId()) != clientId ||
			Id(links[0].GetTargetSidecarId()) != peer.sidecarId {
			t.Fatalf("the paired route for %s: %v", prefix, entry)
		}
	}

	component.paired.refresh()
	awaitAsk()
	paired.refuse()
	if answers := component.PairedReachAnswers(); len(answers) != 0 {
		t.Fatalf("the status still lists locally refused reach: %+v", answers)
	}
	world.events.waitFor(t, "the paired routes removed while refresh waits", func(event string) bool {
		events := world.events.list()
		installed := slices.Index(events, routed)
		return 0 <= installed && slices.Contains(events[installed+1:], "paired routes []")
	})
	world.awaitRunTurn(component)
	if err := proto.Unmarshal(component.Compiled().State.GetRules(), rules); err != nil {
		t.Fatal(err)
	}
	if testBridgePairedLinked(rules, peer.sidecarId) || testBridgeCompileEntry(rules, testBridgePairedWire(t, subnet)) != nil {
		t.Fatal("a locally refused peer retained a route while its reach refresh was blocked")
	}
}

// A device role set before its first state is anchored pending at the network, then takes a state at the client's tip
// with the log run from its base; an entry after it rises to a state at the new tip, and no state is ever handed below
// one in force.
func TestTheComponentAnchorsThenCompilesARisingState(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	tip := world.net.n
	world.events.waitFor(t, "the first state", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", tip)) })
	events := world.events.list()
	if !strings.HasPrefix(events[0], "pending ") {
		t.Fatalf("the first call %q, want the anchor", events[0])
	}
	if err := component.SetDeviceRole(world.sink); err == nil {
		t.Error("a second device role was taken")
	}

	n := world.post(world.peer, bridge.SignedType_SIGNED_BRIDGE_EGRESS, world.net.bridgeEgress(world.peer.sidecarId, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil))
	world.events.waitFor(t, "a state at the new tip", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", n)) })
	// the sink's event comes as the compile hands it the state, before the compile is recorded, which Status reads
	world.awaitRunTurn(component)
	if status := component.Status(); status.CompiledPin.GetVersion() != n || !status.DeviceRole || status.CompileCount < 2 {
		t.Errorf("status %+v", status)
	}
	if slices.ContainsFunc(world.events.list(), func(event string) bool { return strings.HasSuffix(event, " dropped") }) {
		t.Errorf("a state below the one in force was handed: %v", world.events.list())
	}
}

// Each state the component compiles hands the host's AclEngine every advertiser's subnet routes in force at it (owner
// decision 575): none before a route stands, and the desktop's 192.168.7.0/24 once it files one, which with no document
// a standing route of an untagged advertiser is (owner decision 120). The engine holds what the last compile gave it.
func TestTheComponentHandsEachCompilesRoutesInForceToTheEngine(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	world.repoKeyAt = testConfigSealKeyAt(testConfigSealKey(1))
	engine := NewAclEngine(world.host.sidecarId, nil, nil, nil)
	world.servedRoutes = func(servedRoutes *AclServedRoutes) {
		engine.InstallRoutes(servedRoutes)
		world.events.add(fmt.Sprint("routes ", servedRoutes.Prefixes(world.peer.sidecarId)))
	}
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the first compile's routes", func(event string) bool { return event == "routes []" })
	if engine.servedRoutes.Load() == nil {
		t.Error("the engine holds no routes after a compile that answered none in force")
	}

	route := world.net.bridgeRoute(world.peer, testBridgeRuleId("home"), testBridgeSubnet(testBridgePrefix(192, 168, 7, 0, 24), "home site"))
	n := world.post(world.peer, bridge.SignedType_SIGNED_BRIDGE_ROUTE, route)
	world.events.waitFor(t, "the route's compile", func(event string) bool { return event == "routes [192.168.7.0/24]" })
	world.events.waitFor(t, "a state at the route", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", n)) })
	served := engine.servedRoutes.Load()
	if !served.serves(world.peer.sidecarId, netip.MustParseAddr("192.168.7.20")) || served.serves(world.host.sidecarId, netip.MustParseAddr("192.168.7.20")) ||
		served.serves(world.peer.sidecarId, netip.MustParseAddr("192.168.8.20")) {
		t.Errorf("the engine's routes: the desktop's %v, the laptop's %v", served.Prefixes(world.peer.sidecarId), served.Prefixes(world.host.sidecarId))
	}
}

// A state the device role does not then hold in force hands the engine none of its routes (owner decision 575): one the
// role refuses, as a posture refuses a state it cannot verify, and one it drops below a state it holds past it, which is
// no error, each leave the engine on the routes of the state in force, and the next state the role takes hands its own.
// The compile goroutine adds a state's event before it hands that state's routes, so no routes event between the refused
// state and the next one taken shows that neither handed any.
func TestAStateTheDeviceRoleDoesNotHoldHandsTheEngineNoRoutes(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	world.repoKeyAt = testConfigSealKeyAt(testConfigSealKey(1))
	engine := NewAclEngine(world.host.sidecarId, nil, nil, nil)
	world.servedRoutes = func(servedRoutes *AclServedRoutes) {
		engine.InstallRoutes(servedRoutes)
		world.events.add(fmt.Sprint("routes ", servedRoutes.Prefixes(world.peer.sidecarId)))
	}
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	// the desktop's route of 192.168.<third>.0/24, filed with no approval, which with no document an untagged
	// advertiser's is in force (owner decision 120)
	route := func(label string, third byte) uint64 {
		t.Helper()
		body := testBridgeSubnet(testBridgePrefix(192, 168, third, 0, 24), label)
		return world.post(world.peer, bridge.SignedType_SIGNED_BRIDGE_ROUTE, world.net.bridgeRoute(world.peer, testBridgeRuleId(label), body))
	}
	withSink := func(change func(sink *testBridgeSink)) {
		world.sink.stateLock.Lock()
		defer world.sink.stateLock.Unlock()
		change(world.sink)
	}
	route("home", 7)
	world.events.waitFor(t, "the home route's routes", func(event string) bool { return event == "routes [192.168.7.0/24]" })

	withSink(func(sink *testBridgeSink) { sink.refusal = errors.New("a state the posture cannot verify") })
	refusedN := route("lab", 8)
	world.events.waitFor(t, "the refused state", func(event string) bool { return event == fmt.Sprintf("state %d refused", refusedN) })
	var inForce *bridge.AuthPin
	withSink(func(sink *testBridgeSink) {
		sink.refusal = nil
		inForce = sink.decision.StatePin
		sink.decision.StatePin = &bridge.AuthPin{Version: refusedN + 1000, Chain: make([]byte, 32)}
	})
	droppedN := route("office", 9)
	world.events.waitFor(t, "the dropped state", func(event string) bool { return event == fmt.Sprintf("state %d dropped", droppedN) })

	withSink(func(sink *testBridgeSink) { sink.decision.StatePin = inForce })
	takenN := route("studio", 10)
	world.events.waitFor(t, "the taken state's routes", func(event string) bool {
		return event == "routes [192.168.7.0/24 192.168.8.0/24 192.168.9.0/24 192.168.10.0/24]"
	})
	events := world.events.list()
	from := slices.Index(events, fmt.Sprintf("state %d refused", refusedN))
	to := slices.IndexFunc(events, func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d of ", takenN)) })
	if from < 0 || to < from {
		t.Fatalf("the states in order: %v", events)
	}
	for _, event := range events[from:to] {
		if strings.HasPrefix(event, "routes ") {
			t.Fatalf("a state the role did not hold handed the engine routes: %v", events[from:to])
		}
	}
	if served := engine.servedRoutes.Load(); !served.serves(world.peer.sidecarId, netip.MustParseAddr("192.168.10.20")) {
		t.Errorf("the engine's routes once the role took a state again: %v", served.Prefixes(world.peer.sidecarId))
	}
}

// The bridge is on once a device role is set, ur tun's or ur bridge's: the component is then an active one, which keeps
// an auto-spawned daemon from idling out (§5.8; BRIDGE-M4-18's Daemon.ShouldIdleExit), and off before one.
func TestTheBridgeIsActiveWhileItHasADeviceRole(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	component := world.component()
	var active SidecarActiveComponent = component
	if active.Active() {
		t.Fatal("active with no device role")
	}
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	if !active.Active() {
		t.Fatal("not active with a device role")
	}
}

// 12.2.5's "a denial is held at its own position": a revocation's entry reaches the sink as a delta and then as a
// Revoke at that entry's own position, never 0.
func TestADenialIsRevokedAtItsOwnPosition(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the first state", func(event string) bool { return strings.HasPrefix(event, "state ") })
	n := world.post(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	revoke := fmt.Sprintf("revoke %s %x at %d", bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.peer.sidecarId.Bytes(), n)
	world.events.waitFor(t, "the revocation", func(event string) bool { return event == revoke })
	deltas := world.events.index(func(event string) bool {
		return strings.HasPrefix(event, "deltas ") && strings.HasSuffix(event, fmt.Sprint(n))
	})
	if deltas == -1 || world.events.index(func(event string) bool { return event == revoke }) < deltas {
		t.Errorf("the revocation before its entry's delta: %v", world.events.list())
	}
	if world.events.index(func(event string) bool { return event == "revoke at 0" }) != -1 {
		t.Error("a denial was handed at position 0")
	}
}

// 12.2.5's gate: the generation's NAT is built with the device role's hook in its settings, and the provider only
// after the catch-up's state; the provider ends with its generation.
func TestNoProviderBeforeHook(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	env, end := world.generation()
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the provider", func(event string) bool { return event == "provider" })
	nat := world.events.index(func(event string) bool { return event == "nat" })
	state := world.events.index(func(event string) bool { return strings.HasPrefix(event, "state ") })
	provider := world.events.index(func(event string) bool { return event == "provider" })
	if nat == -1 || state == -1 || !(nat < provider && state < provider) {
		t.Fatalf("events %v", world.events.list())
	}
	world.stateLock.Lock()
	natSettings := slices.Clone(world.natSettings)
	world.stateLock.Unlock()
	if len(natSettings) != 1 || natSettings[0].EgressHook != world.sink.hook {
		t.Fatalf("the NAT's settings %v", natSettings)
	}
	end()
	world.events.waitFor(t, "the provider's close", func(event string) bool { return event == "provider closed" })
}

// 12.2.5's restart: a device role restored at a state below the client's tip, with a judged revocation above it that the
// posture held only in memory, gets that denial again, at its position, before the provider is built.
func TestTheGateReplaysJudgedDenialsBeforeTheProvider(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	restoredAt := world.net.n
	n := world.post(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	pin := &bridge.AuthPin{Version: restoredAt, Chain: make([]byte, 32)}
	world.sink.decision = BridgeSinkDecision{State: BridgeSinkEnforcing, Pin: pin, StatePin: pin}
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	env, end := world.generation()
	defer end()
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the provider", func(event string) bool { return event == "provider" })
	revoke := fmt.Sprintf("revoke %s %x at %d", bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.peer.sidecarId.Bytes(), n)
	at := world.events.index(func(event string) bool { return event == revoke })
	if at == -1 || world.events.index(func(event string) bool { return event == "provider" }) < at {
		t.Fatalf("the judged denial after the provider: %v", world.events.list())
	}
}

// 12.2.5's lagging store: a device role whose pin is past the client's builds no provider, alarms catch_up_waiting once
// CatchUpAlarmTimeout passes, and serves once the client's follow reaches its pin.
func TestTheGateWaitsForALaggingStore(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	ahead := world.net.n + 2
	pin := &bridge.AuthPin{Version: ahead, Chain: make([]byte, 32)}
	world.sink.decision = BridgeSinkDecision{State: BridgeSinkEnforcing, Pin: pin, StatePin: pin}
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	env, end := world.generation()
	defer end()
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	// the gate waits, its alarm armed on the clock
	for timeout := range world.clock.armed {
		if timeout == world.settings.CatchUpAlarmTimeout {
			break
		}
	}
	if !component.Status().CatchUpWaiting || world.events.index(func(event string) bool { return event == "provider" }) != -1 {
		t.Fatalf("a provider while the store lags: %v", world.events.list())
	}
	world.clock.Advance(world.settings.CatchUpAlarmTimeout)
	world.events.waitFor(t, "catch_up_waiting", func(event string) bool { return event == "alarm "+string(SidecarBridgeAlarmCatchUpWaiting) })
	for range 2 {
		world.net.mustPost(world.peer, bridge.SignedType_SIGNED_BRIDGE_EGRESS, world.net.bridgeEgress(world.peer.sidecarId, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil))
	}
	world.publish()
	if err := world.client.CatchUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the provider", func(event string) bool { return event == "provider" })
}

// A bridge_alarm raised for the daemon's part of the bridge reaches the Sidecar's events with its reason and the
// sidecar it names; one with no reason is refused and raises nothing.
func TestSidecarRaisesBridgeAlarms(t *testing.T) {
	sidecar := newSidecarBase(nil, cheapKeychainSettings())
	received := make(chan SidecarEvent, 4)
	sidecar.AddEventCallback(func(event SidecarEvent) {
		received <- event
	})
	if err := sidecar.RaiseBridgeAlarm(SidecarBridgeAlarmSharedBlock, nil); err != nil {
		t.Fatal(err)
	}
	if event := <-received; event.Kind != SidecarEventBridgeAlarm || event.BridgeAlarm != SidecarBridgeAlarmSharedBlock ||
		event.SidecarId != nil {
		t.Fatalf("shared_block: %+v", event)
	}
	named := NewId()
	if err := sidecar.RaiseBridgeAlarm(SidecarBridgeAlarmPrincipalMismatch, &named); err != nil {
		t.Fatal(err)
	}
	if event := <-received; event.BridgeAlarm != SidecarBridgeAlarmPrincipalMismatch || event.SidecarId == nil || *event.SidecarId != named {
		t.Fatalf("principal_mismatch: %+v", event)
	}
	if err := sidecar.RaiseBridgeAlarm("", nil); !errors.Is(err, ErrSidecarEventInvalid) {
		t.Fatalf("no reason: %v", err)
	}
	select {
	case event := <-received:
		t.Fatalf("a refused alarm was raised: %+v", event)
	default:
	}
}
