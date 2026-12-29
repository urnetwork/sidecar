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
	"sync/atomic"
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
	events       *testBridgeEvents
	hook         connect.EgressHook
	stateLock    sync.Mutex
	decision     BridgeSinkDecision
	installed    *bridge.BridgeState
	refusedReach []Id
	pendingReach bool
	reachVersion uint64
	// what SetState answers in place of taking a state, as a posture refuses one it cannot verify; nil takes it
	refusal error
	// what Revoke answers, as a device role refuses a denial past those it holds between states; nil takes it
	revokeRefusal error
	// has ApplyDeltas leave the sink pending, as a posture is that verified a denial past those it holds
	deltasPend bool
	// Holds a matching SetState before it takes effect, even as subsequent writes start failing.
	installBlock atomic.Pointer[testBridgePairedInstallBlock]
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
	var inFlight bool
	if block := self.installBlock.Load(); block != nil {
		rules := &bridge.BridgeRules{}
		if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
			return err
		}
		if testBridgePairedLinked(rules, block.peerId) {
			inFlight = true
			block.waiting <- struct{}{}
			<-block.release
		}
	}
	var refusal error
	refused := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.refusal != nil && !inFlight {
			refusal = self.refusal
			return true
		}
		if n < self.decision.StatePin.GetVersion() {
			return true
		}
		self.decision.State = BridgeSinkEnforcing
		self.decision.StatePin = proto.Clone(state.GetAuth()).(*bridge.AuthPin)
		self.installed = state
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

// The barrier immediately before a device takes a matching compiled state.
type testBridgePairedInstallBlock struct {
	peerId  Id
	waiting chan struct{}
	release chan struct{}
}

// The test's device role can hold a reach refusal independently of its accepted state.
func (self *testBridgeSink) SetLocalReachRefusals(version uint64, sidecars []Id, pending bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.reachVersion >= version {
		return
	}
	self.reachVersion = version
	self.refusedReach = slices.Clone(sidecars)
	self.pendingReach = pending
	if len(sidecars) != 0 || pending {
		self.events.add(fmt.Sprintf("live reach limits %v pending %v", sidecars, pending))
	}
}

// Checks the last accepted rules and the independent local refusal the device role applies to them.
func (self *testBridgeSink) pairedLinkInForce(t *testing.T, peerId Id) bool {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pendingReach || slices.Contains(self.refusedReach, peerId) || self.installed == nil {
		return false
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(self.installed.GetRules(), rules); err != nil {
		t.Fatal(err)
	}
	return testBridgePairedLinked(rules, peerId)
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
	if self.deltasPend {
		self.decision.State = BridgeSinkPending
	}
	self.stateLock.Unlock()
	self.events.add("deltas " + strings.Join(positions, ","))
	return nil
}

func (self *testBridgeSink) SetFork(fork bool) error {
	self.events.add(fmt.Sprint("fork ", fork))
	return nil
}

func (self *testBridgeSink) DropState(from uint64) error {
	self.events.add(fmt.Sprint("drop from ", from))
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
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.revokeRefusal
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
	// the component's ModelExitIds, nil for none
	modelExitIds func(ctx context.Context) []Id
	bridgeHeads  ConfigHeadReader
	// the config's generation keys a component built after it is set opens sealed bodies with, nil for none held
	repoKeyAt func(generation uint64) *EvsRepoKey
	pairing   BridgePairingSource
	// the zones a component built after it is set names devices under, nil for none
	nameZones func() []string
	// the rules' ports and prefixes a component built after it is set reads, nil for no source of them
	aclLocal *MonitorValue[*AclLocalPolicy]
	// the policy that takes the place of aclLocal's right as the component next reads it, which is answered the one
	// before; nil for none
	aclLocalNext atomic.Pointer[AclLocalPolicy]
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
	heads := self.bridgeHeads
	if heads == nil {
		heads = self.heads
	}
	return self.componentOver(heads, NewNoopLogger())
}

// component, reading heads from heads and logging to log.
func (self *testBridgeComponentWorld) componentOver(heads ConfigHeadReader, log Logger) *BridgeComponent {
	self.t.Helper()
	args := &BridgeComponentArgs{
		NetworkId: self.net.networkId,
		Identity: func() *SidecarIdentity {
			return &SidecarIdentity{NetworkId: self.net.networkId, SidecarId: self.host.sidecarId, IdentityPublicKey: self.host.publicKey()}
		},
		Config:       self.client,
		Heads:        heads,
		Rows:         self.net.source,
		RepoKeyAt:    self.repoKeyAt,
		ServedRoutes: self.servedRoutes,
		ModelExitIds: self.modelExitIds,
		Pairing:      self.pairing,
		NameZones:    self.nameZones,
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
	}
	if self.aclLocal != nil {
		args.AclLocal = func() *AclLocalPolicy {
			local := self.aclLocal.Value()
			if next := self.aclLocalNext.Swap(nil); next != nil {
				self.aclLocal.Set(next)
			}
			return local
		}
		args.AclLocalChanged = func() <-chan struct{} {
			_, changed := self.aclLocal.Get()
			return changed
		}
	}
	component, err := NewBridgeComponent(context.Background(), args)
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

// The peer asked and when that ask is canceled.
type testBridgePairedAsk struct {
	peerId Id
	done   <-chan struct{}
}

// The result the test returns from a reach ask.
type testBridgePairedResult struct {
	reach *PairReach
	err   error
}

// Paired devices whose reach answers and local refusals the test controls independently.
type testBridgePairedSource struct {
	peers     []PairedPeer
	asks      chan testBridgePairedAsk
	replies   chan testBridgePairedResult
	callbacks *CallbackList[SidecarEventFunction]
	// When set, an ask can return a late answer after its client generation ends. The test closes this at cleanup.
	stopLateAnswers <-chan struct{}

	stateLock sync.Mutex
	refused   map[Id]bool
	mode      StorageMode
}

// The reach source for the fixture's signed paired admissions, in the order the worker asks them.
func newTestBridgePairedSource(peers ...testConfigDevice) *testBridgePairedSource {
	source := &testBridgePairedSource{
		asks:      make(chan testBridgePairedAsk),
		replies:   make(chan testBridgePairedResult),
		callbacks: NewCallbackList[SidecarEventFunction](),
		refused:   map[Id]bool{},
		mode:      StorageModeIsland,
	}
	for _, peer := range peers {
		source.peers = append(source.peers, PairedPeer{SidecarId: peer.sidecarId, IdentityKeySha256: bridge.SigningKeyHash(peer.publicKey())})
	}
	return source
}

// The source's current storage mode.
func (self *testBridgePairedSource) PairedBridgeStorageMode() StorageMode {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.mode
}

// The peers that stand in their pairings.
func (self *testBridgePairedSource) PairedPeers() []PairedPeer {
	return slices.DeleteFunc(slices.Clone(self.peers), func(peer PairedPeer) bool { return self.IslandPairingPeerRefused(peer.SidecarId) })
}

// Records the ask and waits for the test's answer or the worker's cancellation.
func (self *testBridgePairedSource) IslandPairReach(ctx context.Context, peerId Id) (*PairReach, error) {
	select {
	case self.asks <- testBridgePairedAsk{peerId: peerId, done: ctx.Done()}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	stop := ctx.Done()
	if self.stopLateAnswers != nil {
		stop = self.stopLateAnswers
	}
	select {
	case <-stop:
		return nil, ctx.Err()
	case answer := <-self.replies:
		return answer.reach, answer.err
	}
}

// Waits for the expected peer's ask and lets the test observe its cancellation.
func (self *testBridgePairedSource) awaitAsk(t *testing.T, peerId Id) testBridgePairedAsk {
	t.Helper()
	select {
	case ask := <-self.asks:
		if ask.peerId != peerId {
			t.Fatalf("the worker asked %v, wanted %v", ask.peerId, peerId)
		}
		return ask
	case <-time.After(testScaled(time.Minute)):
		t.Fatalf("the worker did not ask %v", peerId)
		return testBridgePairedAsk{}
	}
}

// Returns the supplied answer or error to the worker's current request.
func (self *testBridgePairedSource) reply(t *testing.T, answer *BridgePairedPeer, err error) {
	t.Helper()
	result := testBridgePairedResult{err: err}
	if answer != nil {
		result.reach = &PairReach{Address: answer.Address, Derivation: answer.Derivation, Routes: answer.Routes}
	}
	select {
	case self.replies <- result:
	case <-time.After(testScaled(time.Minute)):
		t.Fatal("the worker did not take the paired reach result")
	}
}

// The local refusal, which the component reads even when a reach ask is in flight.
func (self *testBridgePairedSource) IslandPairingPeerRefused(peerId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refused[peerId]
}

// Registers a callback for local storage changes.
func (self *testBridgePairedSource) AddEventCallback(callback SidecarEventFunction) func() {
	id := self.callbacks.Add(callback)
	return func() { self.callbacks.Remove(id) }
}

// Locally refuses the peer and delivers the storage event that a production pairing emits.
func (self *testBridgePairedSource) refuse(peerId Id) {
	self.stateLock.Lock()
	self.refused[peerId] = true
	self.stateLock.Unlock()
	self.storageChanged()
}

// Changes the storage mode and raises the daemon's storage event.
func (self *testBridgePairedSource) setMode(mode StorageMode) {
	self.stateLock.Lock()
	self.mode = mode
	self.stateLock.Unlock()
	self.storageChanged()
}

// Notifies the daemon's subscribers of the source's current storage mode.
func (self *testBridgePairedSource) storageChanged() {
	event := SidecarEvent{Kind: SidecarEventStorage, Storage: &SidecarStorageState{Mode: string(self.PairedBridgeStorageMode())}}
	for _, callback := range self.callbacks.Get() {
		callback(event)
	}
}

// The Community component over a signed block and verified admissions. A route event describes the sink's
// accepted state, listing each paired device's subnets in the fixture's peer order.
func (self *testBridgeComponentWorld) pairedComponent(source *testBridgePairedSource, peers ...testConfigDevice) *BridgeComponent {
	self.t.Helper()
	self.host = self.net.owner
	self.heads.stateLock.Lock()
	self.heads.blockRecord = self.net.sign(self.net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK,
		&bridge.BridgeBlock{Ipv4Prefix: CommunityBridgeBlock(self.net.networkId)})
	self.heads.stateLock.Unlock()
	self.publish()
	self.caughtUp(self.client)
	self.pairing = source
	self.servedRoutes = func(routes *AclServedRoutes) {
		byPeer := make([][]netip.Prefix, 0, len(peers))
		for _, peer := range peers {
			byPeer = append(byPeer, routes.Prefixes(peer.sidecarId))
		}
		self.events.add(fmt.Sprintf("paired routes %v", byPeer))
	}
	component := self.component()
	for _, peer := range peers {
		component.bindings.Record(&BridgeBinding{
			SidecarId: peer.sidecarId, ClientId: testBridgeCompileClientId(peer, 1), IdentityPublicKey: peer.publicKey(), Generation: 1,
		}, self.clock.Now())
	}
	return component
}

// Waits for a route event at or after the given index and loads the rules after the compile finishes recording them.
func (self *testBridgeComponentWorld) pairedRules(component *BridgeComponent, from int, routes string) *bridge.BridgeRules {
	self.t.Helper()
	want := "paired routes " + routes
	self.events.waitFor(self.t, want, func(event string) bool {
		return event == want && slices.Contains(self.events.list()[from:], event)
	})
	self.awaitRunTurn(component)
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(component.Compiled().State.GetRules(), rules); err != nil {
		self.t.Fatal(err)
	}
	return rules
}

// A blocked reach ask leaves the daemon able to compile. A verified answer adds routes, and a local refusal removes
// them and the cached status while the next ask is still blocked.
func TestBridgePairedComponentCompilesWithTheReachAnswer(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	peer := world.net.admitPaired("bridge component pair")
	const subnet = "192.0.2.0/24"
	answer := testBridgePairedAnswer(t, world.net.networkId, peer.sidecarId, 2, subnet)
	paired := newTestBridgePairedSource(peer)
	component := world.pairedComponent(paired, peer)
	clientId := testBridgeCompileClientId(peer, 1)
	paired.awaitAsk(t, peer.sidecarId)
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	world.pairedRules(component, 0, "[[]]")
	paired.reply(t, answer, nil)
	rules := world.pairedRules(component, 0, "[["+subnet+"]]")
	for _, prefix := range []string{answer.Address + "/32", subnet} {
		entry := testBridgeCompileEntry(rules, testBridgePairedWire(t, prefix))
		if links := entry.GetLinks(); len(links) != 1 || Id(links[0].GetTargetClientId()) != clientId ||
			Id(links[0].GetTargetSidecarId()) != peer.sidecarId {
			t.Fatalf("the paired route for %s: %v", prefix, entry)
		}
	}

	component.paired.refresh()
	paired.awaitAsk(t, peer.sidecarId)
	from := len(world.events.list())
	paired.refuse(peer.sidecarId)
	if answers := component.PairedReachAnswers(); len(answers) != 0 {
		t.Fatalf("the status still lists locally refused reach: %+v", answers)
	}
	rules = world.pairedRules(component, from, "[[]]")
	if testBridgePairedLinked(rules, peer.sidecarId) || testBridgeCompileEntry(rules, testBridgePairedWire(t, subnet)) != nil {
		t.Fatal("a locally refused peer retained a route while its reach refresh was blocked")
	}
}

// A failed refresh withdraws the first peer from the daemon and its status while the next peer's ask is pending.
func TestBridgePairedRefreshWithdrawsFailedAnswer(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	first := world.net.admitPaired("first bridge reach refresh")
	firstIP := testBridgePairedIpv4(t, world.net.networkId, first.sidecarId, 0)
	second := world.net.admitPaired(testBridgePairedLabel(t, "second bridge reach refresh %d", func(sidecarId Id) bool {
		return testBridgePairedIpv4(t, world.net.networkId, sidecarId, 0) != firstIP
	}))
	firstAnswer := testBridgePairedAnswer(t, world.net.networkId, first.sidecarId, 0, "192.0.2.0/24")
	secondAnswer := testBridgePairedAnswer(t, world.net.networkId, second.sidecarId, 0, "198.51.100.0/24")
	paired := newTestBridgePairedSource(first, second)
	heads := &testBridgePairedHeadReader{ConfigHeadReader: world.heads}
	world.bridgeHeads = heads
	component := world.pairedComponent(paired, first, second)
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	paired.awaitAsk(t, first.sidecarId)
	paired.reply(t, firstAnswer, nil)
	paired.awaitAsk(t, second.sidecarId)
	world.pairedRules(component, 0, "[[192.0.2.0/24] []]")
	paired.reply(t, secondAnswer, nil)
	world.pairedRules(component, 0, "[[192.0.2.0/24] [198.51.100.0/24]]")

	component.paired.refresh()
	paired.awaitAsk(t, first.sidecarId)
	block := &testBridgePairedHeadBlock{waiting: make(chan struct{}, 1), release: make(chan struct{})}
	defer func() {
		if heads.block.CompareAndSwap(block, nil) {
			close(block.release)
		}
	}()
	heads.block.Store(block)
	if err := component.onRun(func() { component.wantCompileAt(world.clock.Now()) }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-block.waiting:
	case <-time.After(testScaled(time.Minute)):
		t.Fatal("the compile did not block reading the head")
	}
	from := len(world.events.list())
	paired.reply(t, nil, ErrIslandPairingRefused)
	paired.awaitAsk(t, second.sidecarId)
	if answers := component.PairedReachAnswers(); len(answers) != 1 || !sameBridgePairedPeer(answers[0], secondAnswer) {
		t.Fatalf("the blocked second ask left the wrong status answers: %+v", answers)
	}
	wantLimit := fmt.Sprintf("live reach limits %v pending false", []Id{first.sidecarId})
	world.events.waitFor(t, "the failed peer's live route refusal during the blocked compile", func(event string) bool {
		return event == wantLimit
	})
	if world.sink.pairedLinkInForce(t, first.sidecarId) || !world.sink.pairedLinkInForce(t, second.sidecarId) {
		t.Fatal("the live router did not narrow only the first peer during the blocked compile")
	}
	heads.block.Store(nil)
	close(block.release)
	rules := world.pairedRules(component, from, "[[] [198.51.100.0/24]]")
	if testBridgePairedLinked(rules, first.sidecarId) || !testBridgePairedLinked(rules, second.sidecarId) ||
		testBridgeCompileEntry(rules, testBridgePairedWire(t, firstAnswer.Address+"/32")) != nil ||
		testBridgeCompileEntry(rules, testBridgePairedWire(t, firstAnswer.Routes[0])) != nil {
		t.Fatal("the first peer retained a route, or the blocked second peer lost its last verified route")
	}
}

// A client Attach clears old reach at once and discards a successful old-generation result that returns late.
func TestBridgePairedAttachInvalidatesOldReach(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	peer := world.net.admitPaired("bridge reattached reach")
	oldAnswer := testBridgePairedAnswer(t, world.net.networkId, peer.sidecarId, 0, "192.0.2.0/24")
	newAnswer := testBridgePairedAnswer(t, world.net.networkId, peer.sidecarId, 1, "198.51.100.0/24")
	paired := newTestBridgePairedSource(peer)
	stopped := make(chan struct{})
	defer close(stopped)
	paired.stopLateAnswers = stopped
	component := world.pairedComponent(paired, peer)
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	paired.awaitAsk(t, peer.sidecarId)
	paired.reply(t, oldAnswer, nil)
	world.pairedRules(component, 0, "[[192.0.2.0/24]]")

	component.paired.refresh()
	oldAsk := paired.awaitAsk(t, peer.sidecarId)
	from := len(world.events.list())
	env, end := world.generation()
	defer end()
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	select {
	case <-oldAsk.done:
	case <-time.After(testScaled(time.Minute)):
		t.Fatal("Attach did not cancel the old reach ask")
	}
	if answers := component.PairedReachAnswers(); len(answers) != 0 {
		t.Fatalf("Attach retained the old reach answer: %+v", answers)
	}
	if rules := world.pairedRules(component, from, "[[]]"); testBridgePairedLinked(rules, peer.sidecarId) {
		t.Fatal("Attach retained the old peer's routes")
	}
	paired.reply(t, oldAnswer, nil)
	paired.awaitAsk(t, peer.sidecarId)
	if answers := component.PairedReachAnswers(); len(answers) != 0 {
		t.Fatalf("a canceled ask restored old reach: %+v", answers)
	}
	paired.reply(t, newAnswer, nil)
	rules := world.pairedRules(component, from, "[[198.51.100.0/24]]")
	if entry := testBridgeCompileEntry(rules, testBridgePairedWire(t, newAnswer.Address+"/32")); !slices.Equal(testBridgePairedTargets(entry), []Id{peer.sidecarId}) ||
		testBridgeCompileEntry(rules, testBridgePairedWire(t, oldAnswer.Routes[0])) != nil {
		t.Fatal("the new generation did not install only the new reach")
	}
}

// The config follower keeps reading its synthetic head while the bridge's separate read can fail on demand.
type testBridgePairedHeadReader struct {
	ConfigHeadReader
	unavailable atomic.Bool
	block       atomic.Pointer[testBridgePairedHeadBlock]
}

// The barrier a test holds in a bridge head read.
type testBridgePairedHeadBlock struct {
	waiting chan struct{}
	release chan struct{}
}

// Reads the head unless this test is simulating a failure to obtain its bytes.
func (self *testBridgePairedHeadReader) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	if self.unavailable.Load() {
		return nil, ErrConfigHeadUnavailable
	}
	if block := self.block.Load(); block != nil {
		select {
		case block.waiting <- struct{}{}:
		default:
		}
		select {
		case <-block.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return self.ConfigHeadReader.ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// The previous posture's paired links stay locally refused when a new generation or storage mode fails to install
// its first compile. The retry replaces the old state before releasing the local refusal.
func TestBridgePairedInstalledFenceSurvivesCompileFailure(t *testing.T) {
	for _, scenario := range []struct {
		name         string
		headFails    bool
		changeMode   bool
		localRefusal bool
	}{
		{name: "attach with unreadable head", headFails: true},
		{name: "attach with rejected state"},
		{name: "network store transition with rejected state", changeMode: true},
		{name: "local refusal with blocked peer and rejected state", localRefusal: true},
	} {
		func(t *testing.T) {
			world := newTestBridgeComponentWorld(t)
			peer := world.net.admitPaired("bridge link in the old posture")
			answer := testBridgePairedAnswer(t, world.net.networkId, peer.sidecarId, 2, "192.0.2.0/24")
			paired := newTestBridgePairedSource(peer)
			heads := &testBridgePairedHeadReader{ConfigHeadReader: world.heads}
			world.bridgeHeads = heads
			component := world.pairedComponent(paired, peer)
			if err := component.SetDeviceRole(world.sink); err != nil {
				t.Fatal(err)
			}
			paired.awaitAsk(t, peer.sidecarId)
			paired.reply(t, answer, nil)
			world.pairedRules(component, 0, "[[192.0.2.0/24]]")
			if !world.sink.pairedLinkInForce(t, peer.sidecarId) {
				t.Fatal("the prior posture did not install the paired link")
			}
			world.sink.stateLock.Lock()
			oldState := world.sink.installed
			if !scenario.headFails {
				world.sink.refusal = errors.New("the posture rejected this compile")
			}
			world.sink.stateLock.Unlock()
			heads.unavailable.Store(scenario.headFails)
			from := len(world.events.list())
			if scenario.changeMode || scenario.localRefusal {
				if scenario.changeMode {
					paired.setMode(StorageModeNetwork)
				} else {
					component.paired.refresh()
					paired.awaitAsk(t, peer.sidecarId)
					paired.refuse(peer.sidecarId)
				}
				world.events.waitFor(t, "the rejected state", func(event string) bool {
					return strings.HasSuffix(event, " refused")
				})
			} else {
				env, end := world.generation()
				defer end()
				if err := component.Attach(env); err != nil {
					t.Fatal(err)
				}
				world.events.waitFor(t, "the new generation's provider", func(event string) bool { return event == "provider" })
				paired.awaitAsk(t, peer.sidecarId)
			}
			world.awaitRunTurn(component)
			world.sink.stateLock.Lock()
			installed := world.sink.installed
			refused := slices.Clone(world.sink.refusedReach)
			world.sink.refusal = nil
			world.sink.stateLock.Unlock()
			if installed != oldState || !slices.Equal(refused, []Id{peer.sidecarId}) || world.sink.pairedLinkInForce(t, peer.sidecarId) {
				t.Fatalf("failed compile left the old paired link in service or did not use the exact paired row: %v", refused)
			}
			heads.unavailable.Store(false)
			var retryAt time.Time
			if err := component.onRun(func() { retryAt = component.compileRetryAt }); err != nil || retryAt.IsZero() {
				t.Fatalf("the failed paired compile did not schedule retry: %v %v", retryAt, err)
			}
			world.clock.Advance(retryAt.Sub(world.clock.Now()))
			rules := world.pairedRules(component, from, "[[]]")
			world.sink.stateLock.Lock()
			refused = slices.Clone(world.sink.refusedReach)
			world.sink.stateLock.Unlock()
			if len(refused) != 0 || testBridgePairedLinked(rules, peer.sidecarId) || world.sink.pairedLinkInForce(t, peer.sidecarId) {
				t.Fatal("the successful compile must replace the stale pair before releasing its local refusal")
			}
		}(t)
	}
}

// A mode change must refuse the peers a still-pending posture write will introduce, including peers absent from the
// previous installed pin. A failed corrective compile leaves that live restriction in force.
func TestBridgePairedFenceCoversAStateStillInstalling(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	peer := world.net.device("peer first seen in the blocked state", world.net.ownerMemberId)
	paired := newTestBridgePairedSource(peer)
	heads := &testBridgePairedHeadReader{ConfigHeadReader: world.heads}
	world.bridgeHeads = heads
	component := world.pairedComponent(paired, peer)
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	paired.awaitAsk(t, peer.sidecarId)
	world.pairedRules(component, 0, "[[]]")
	oldPin := world.sink.Decision().StatePin
	oldState, err := world.client.Log().StateAt(oldPin)
	if err != nil || oldState.SidecarRow(peer.sidecarId) != nil {
		t.Fatalf("the installed state must predate the peer's admission: %v", err)
	}

	headBlock := &testBridgePairedHeadBlock{waiting: make(chan struct{}, 1), release: make(chan struct{})}
	heads.block.Store(headBlock)
	defer func() {
		if heads.block.CompareAndSwap(headBlock, nil) {
			close(headBlock.release)
		}
	}()
	world.net.admitDevice(world.net.owner, peer, configCapabilityPaired)
	world.publish()
	world.caughtUp(world.client)
	block := &testBridgePairedInstallBlock{peerId: peer.sidecarId, waiting: make(chan struct{}, 1), release: make(chan struct{})}
	world.sink.installBlock.Store(block)
	defer func() {
		if world.sink.installBlock.CompareAndSwap(block, nil) {
			close(block.release)
		}
	}()
	select {
	case <-headBlock.waiting:
	case <-time.After(testScaled(time.Minute)):
		t.Fatal("the new admission did not reach the head barrier")
	}
	paired.reply(t, testBridgePairedAnswer(t, world.net.networkId, peer.sidecarId, 2, "192.0.2.0/24"), nil)
	select {
	case <-component.paired.changed:
	case <-time.After(testScaled(time.Minute)):
		t.Fatal("the paired answer did not reach the component")
	}
	heads.block.Store(nil)
	close(headBlock.release)
	select {
	case <-block.waiting:
	case <-time.After(testScaled(time.Minute)):
		t.Fatal("the state introducing the peer never reached the device's install barrier")
	}
	if !proto.Equal(world.sink.Decision().StatePin, oldPin) {
		t.Fatal("the new state was installed before releasing the barrier")
	}
	paired.setMode(StorageModeNetwork)
	wantLimit := fmt.Sprintf("live reach limits %v pending false", []Id{peer.sidecarId})
	world.events.waitFor(t, "the fence covering the in-flight peer", func(event string) bool { return event == wantLimit })

	world.sink.stateLock.Lock()
	world.sink.refusal = errors.New("the corrective state cannot install")
	world.sink.stateLock.Unlock()
	world.sink.installBlock.Store(nil)
	close(block.release)
	world.events.waitFor(t, "the rejected corrective state", func(event string) bool { return strings.HasSuffix(event, " refused") })
	world.awaitRunTurn(component)
	if pin := world.sink.Decision().StatePin; pin.GetVersion() <= oldPin.GetVersion() || world.sink.pairedLinkInForce(t, peer.sidecarId) {
		t.Fatal("the old write could install the peer's route past the newer restriction")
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

// The person's vault doesn't answer: the bridge compiles, and takes entries, without the exits they chose for models. They
// come with a compile of their own once the vault answers, and a read that finds the same ones wants none.
func TestTheBridgeStandsWhileTheModelExitsAreRead(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	reads, answers := make(chan struct{}, 16), make(chan []Id)
	world.modelExitIds = func(ctx context.Context) []Id {
		reads <- struct{}{}
		select {
		case ids := <-answers:
			return ids
		case <-ctx.Done():
			return nil
		}
	}
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "a state while the vault doesn't answer", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", world.net.n)) })
	n := world.post(world.peer, bridge.SignedType_SIGNED_BRIDGE_EGRESS, world.net.bridgeEgress(world.peer.sidecarId, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil))
	world.events.waitFor(t, "the next state while it doesn't", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", n)) })
	held := func() (ids []Id, compileCount uint64) {
		if err := component.onRun(func() { ids, compileCount = component.modelExitIds, component.compileCount }); err != nil {
			t.Fatal(err)
		}
		return ids, compileCount
	}
	_, before := held()

	chosen := []Id{world.peer.sidecarId}
	<-reads
	answers <- chosen
	// one read more was wanted meanwhile, and its compile's, both of which find the same
	for range 2 {
		<-reads
		answers <- chosen
	}
	if ids, compileCount := held(); !slices.Equal(ids, chosen) || compileCount != before+1 {
		t.Errorf("exits %v after %d compiles more", ids, compileCount-before)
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
	if engine.effectiveServedRoutes() == nil {
		t.Error("the engine holds no routes after a compile that answered none in force")
	}

	route := world.net.bridgeRoute(world.peer, testBridgeRuleId("home"), testBridgeSubnet(testBridgePrefix(192, 168, 7, 0, 24), "home site"))
	n := world.post(world.peer, bridge.SignedType_SIGNED_BRIDGE_ROUTE, route)
	world.events.waitFor(t, "the route's compile", func(event string) bool { return event == "routes [192.168.7.0/24]" })
	world.events.waitFor(t, "a state at the route", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", n)) })
	served := engine.effectiveServedRoutes()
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
	if served := engine.effectiveServedRoutes(); !served.serves(world.peer.sidecarId, netip.MustParseAddr("192.168.10.20")) {
		t.Errorf("the engine's routes once the role took a state again: %v", served.Prefixes(world.peer.sidecarId))
	}
}

// The bridge is on while this device serves over it, which keeps an auto-spawned daemon from idling out and a keychain
// open (§5.8, §5.9): not for a device role alone, which a daemon gives every network it follows, nor for a subnet another
// device serves.
func TestTheBridgeIsActiveWhileItServes(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	world.repoKeyAt = testConfigSealKeyAt(testConfigSealKey(1))
	component := world.component()
	var active SidecarActiveComponent = component
	if active.Active() {
		t.Fatal("active with no device role")
	}
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	serve := func(device testConfigDevice, label string, third byte) {
		t.Helper()
		body := testBridgeSubnet(testBridgePrefix(192, 168, third, 0, 24), label)
		n := world.post(device, bridge.SignedType_SIGNED_BRIDGE_ROUTE, world.net.bridgeRoute(device, testBridgeRuleId(label), body))
		world.events.waitFor(t, "a state at the route", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", n)) })
		world.awaitRunTurn(component)
	}
	serve(world.peer, "home", 7)
	if active.Active() {
		t.Error("active for a subnet the peer serves")
	}
	serve(world.host, "lab", 8)
	if !active.Active() {
		t.Error("not active while this device serves a subnet")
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

// A removal read past a hold is denied at its own position at once, and hides nothing that the log brings below it once
// it reads on there: the next entry's denial, and the compile that another wants.
func TestADenialPastAHoldLeavesTheEntriesBelowIt(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	tip := world.net.n
	world.events.waitFor(t, "the first state", func(event string) bool { return strings.HasPrefix(event, "state ") })
	removed := NewId()
	past := &BridgeConfigEntry{N: tip + 9, Denials: []BridgeDenial{{Type: bridge.SignedType_SIGNED_SIDECAR_REVOKE, Id: removed.Bytes()}}, Pure: true, PastHold: true}
	if err := component.onRun(func() { component.handEntries([]*BridgeConfigEntry{past}) }); err != nil {
		t.Fatal(err)
	}
	revoke := fmt.Sprintf("revoke %s %x at %d", bridge.SignedType_SIGNED_SIDECAR_REVOKE, removed.Bytes(), tip+9)
	world.events.waitFor(t, "the removal past the hold", func(event string) bool { return event == revoke })

	n := world.post(world.peer, bridge.SignedType_SIGNED_BRIDGE_EGRESS, world.net.bridgeEgress(world.peer.sidecarId, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil))
	world.events.waitFor(t, "a state at the next entry", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d ", n)) })
	n = world.post(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if tip+9 <= n {
		t.Fatalf("the entry at %d is not below the removal", n)
	}
	revoke = fmt.Sprintf("revoke %s %x at %d", bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.peer.sidecarId.Bytes(), n)
	world.events.waitFor(t, "the denial below the removal", func(event string) bool { return event == revoke })
}

// A device that leaves takes its names and addresses out of the state: its revocation, a denial and nothing else, wants a
// compile of its own, with no later entry to bring one.
func TestARevokedDevicesStateIsCompiledAgain(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "the first state", func(event string) bool { return strings.HasPrefix(event, "state ") })
	n := world.post(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, world.net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	world.events.waitFor(t, "a state at the revocation", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d of ", n)) })
}

// A denial alone wants no compile, since the device role holds it beside its state. One the device role refuses, or that
// leaves it waiting for a state, is compiled at once: no later entry may come to bring that state.
func TestADenialTheDeviceRoleDoesNotHoldIsCompiled(t *testing.T) {
	for name, prepare := range map[string]func(sink *testBridgeSink){
		"refused": func(sink *testBridgeSink) { sink.revokeRefusal = errors.New("past the denials held between states") },
		"pending": func(sink *testBridgeSink) { sink.deltasPend = true },
	} {
		world := newTestBridgeComponentWorld(t)
		component := world.component()
		if err := component.SetDeviceRole(world.sink); err != nil {
			t.Fatal(err)
		}
		world.events.waitFor(t, "the first state", func(event string) bool { return strings.HasPrefix(event, "state ") })
		func() {
			world.sink.stateLock.Lock()
			defer world.sink.stateLock.Unlock()
			prepare(world.sink)
		}()
		n := world.post(world.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
			Header: world.net.header(), Subject: world.peer.sidecarId.Bytes(), SuspendId: aclTestSuspendId("denial not held " + name),
		})
		world.events.waitFor(t, "a state at the denial "+name, func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d of ", n)) })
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

// The bridges route a rule as soon as its key arrives, with no entry after it: a network that changes nothing for days
// would leave the subnet unreached all that time.
func TestTheBridgesRouteARuleOnceItsKeyArrives(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	keys := &testConfigHeldKeys{keys: []*EvsRepoKey{testConfigSealKey(1)}, taken: make(chan struct{})}
	world.client.Close()
	world.client = world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Joiner, args.HeldRepoKey = keys, keys.held
	})
	world.caughtUp(world.client)
	world.repoKeyAt = func(generation uint64) *EvsRepoKey { return keys.held(Id{}, generation) }
	world.servedRoutes = func(servedRoutes *AclServedRoutes) {
		world.events.add(fmt.Sprint("routes ", servedRoutes.Prefixes(world.peer.sidecarId)))
	}
	component := world.component()
	if err := component.SetDeviceRole(world.sink); err != nil {
		t.Fatal(err)
	}
	route := world.net.bridgeRouteAt(world.peer, testBridgeRuleId("home"), testBridgeSubnet(testBridgePrefix(192, 168, 7, 0, 24), "home site"), 2)
	n := world.post(world.peer, bridge.SignedType_SIGNED_BRIDGE_ROUTE, route)
	world.events.waitFor(t, "a state at the route", func(event string) bool { return strings.HasPrefix(event, fmt.Sprintf("state %d of ", n)) })
	world.awaitRunTurn(component)
	routed := func(event string) bool { return event == "routes [192.168.7.0/24]" }
	if world.events.index(routed) != -1 {
		t.Fatalf("the subnet is routed before its key came: %v", world.events.list())
	}
	keys.take(testConfigSealKey(2))
	world.events.waitFor(t, "the route once its key came", routed)
	if pin := world.sink.Decision().StatePin.GetVersion(); pin != n {
		t.Errorf("the device role stands at %d, not at the route's %d", pin, n)
	}
}
