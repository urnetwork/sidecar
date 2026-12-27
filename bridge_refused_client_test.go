//go:build !ios_extension && !sidecar_http

// The refused clients' lookup (bridge_refused_client.go): a device that paired again is admitted under its new client at
// the host's first refusal of it, an api that does not answer is asked again, and a client that is not the delegation's
// device's is alarmed once and binds nothing. The other half, the device this host dials: its current binding is read
// again once a link to it failed the destination check, and at its refresh, a binding kept over a restart included. A
// binding whose read api did not answer, a peer's first among them, is asked for again by itself, and one api answered
// it has none of is not. A refresh comes an interval after api's last answer, whatever woke the fetcher meanwhile.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device role that tells of what it refused: the component test's sink, with the callbacks a bridge keeps.
type testBridgeRefusingSink struct {
	*testBridgeSink

	refusedLock    sync.Mutex
	callback       BridgeRefusedClientFunction
	targetCallback BridgeRefusedTargetFunction
}

var _ BridgeRefusedClientSource = (*testBridgeRefusingSink)(nil)

func (self *testBridgeRefusingSink) AddRefusedClientCallback(callback BridgeRefusedClientFunction) func() {
	self.refusedLock.Lock()
	defer self.refusedLock.Unlock()
	self.callback = callback
	return func() {
		self.refusedLock.Lock()
		defer self.refusedLock.Unlock()
		self.callback = nil
	}
}

func (self *testBridgeRefusingSink) AddRefusedTargetCallback(callback BridgeRefusedTargetFunction) func() {
	self.refusedLock.Lock()
	defer self.refusedLock.Unlock()
	self.targetCallback = callback
	return func() {
		self.refusedLock.Lock()
		defer self.refusedLock.Unlock()
		self.targetCallback = nil
	}
}

// Refuses a contract of the link to sidecarId as the bridge does, answering whether anybody was told.
func (self *testBridgeRefusingSink) refuseTarget(sidecarId Id) bool {
	callback := func() BridgeRefusedTargetFunction {
		self.refusedLock.Lock()
		defer self.refusedLock.Unlock()
		return self.targetCallback
	}()
	if callback == nil {
		return false
	}
	callback(sidecarId)
	return true
}

// Refuses clientId's contract as the bridge does, answering whether anybody was told.
func (self *testBridgeRefusingSink) refuse(clientId Id, sidecarId Id) bool {
	callback := func() BridgeRefusedClientFunction {
		self.refusedLock.Lock()
		defer self.refusedLock.Unlock()
		return self.callback
	}()
	if callback == nil {
		return false
	}
	callback(clientId, sidecarId)
	return true
}

// The client ids the state in force gives sidecarId, ascending.
func (self *testBridgeRefusingSink) clientIds(t *testing.T, sidecarId Id) []Id {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(self.installed.GetRules(), rules); err != nil {
		t.Fatal(err)
	}
	clientIds := []Id{}
	for _, clientId := range testBridgeCompileSubject(rules, sidecarId).GetClientIds() {
		clientIds = append(clientIds, Id(clientId))
	}
	return clientIds
}

// Api's identity routes: each sidecar's current binding, and each client's own. Every ask is an event, "read" with the
// sidecar or "lookup" with the client.
type testBridgeIdentities struct {
	events *testBridgeEvents

	stateLock sync.Mutex
	current   map[Id][]byte
	byClient  map[Id]testBridgeIdentityAnswer
	// how often api fails an ask before it answers it, by the ask's event
	failures map[string]int
}

type testBridgeIdentityAnswer struct {
	sidecarId Id
	signed    []byte
}

// Binds device to a client of its own at a generation, as a pairing does, and answers the client.
func (self *testBridgeIdentities) pair(t *testing.T, networkId Id, device testConfigDevice, clientLabel string, generation int64) Id {
	t.Helper()
	clientId := testConfigId(clientLabel)
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: networkId, SidecarId: device.sidecarId, ClientId: clientId, Generation: generation, IssuedAt: time.UnixMilli(testConfigStartMs),
	}, device.key.Seed(), testConfigDeviceKey(clientLabel).Seed())
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.current[device.sidecarId] = signed
	self.byClient[clientId] = testBridgeIdentityAnswer{sidecarId: device.sidecarId, signed: signed}
	return clientId
}

// Has api fail the next two asks of ask, "read" with the sidecar or "lookup" with the client, and no other's: each pass
// of the binding fetcher asks for every binding its compile waits for too, the network owner's among them.
func (self *testBridgeIdentities) failTwice(ask string) {
	self.fail(ask, 2)
}

// failTwice, for the next count asks of ask.
func (self *testBridgeIdentities) fail(ask string, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failures = map[string]int{ask: count}
}

func (self *testBridgeIdentities) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// records the ask, and answers whether api fails it
	unavailable := func(ask string) bool {
		self.events.add(ask)
		if self.failures[ask] == 0 {
			return false
		}
		self.failures[ask] -= 1
		return true
	}
	answer := testBridgeIdentityAnswer{}
	if name, ok := strings.CutPrefix(request.URL.Path, "/sidecar/identity/"); ok {
		sidecarId, err := ParseId(name)
		if err != nil {
			return nil, err
		}
		if unavailable("read " + sidecarId.String()) {
			return syntheticResponse(request, http.StatusServiceUnavailable, `{"error":"unavailable"}`, nil), nil
		}
		answer = testBridgeIdentityAnswer{sidecarId: sidecarId, signed: self.current[sidecarId]}
	} else {
		clientId, err := ParseId(request.URL.Query().Get("client_id"))
		if err != nil {
			return nil, err
		}
		if unavailable("lookup " + clientId.String()) {
			return syntheticResponse(request, http.StatusServiceUnavailable, `{"error":"unavailable"}`, nil), nil
		}
		answer = self.byClient[clientId]
	}
	binding, err := VerifySidecarIdentityBinding(answer.signed)
	if err != nil {
		return syntheticResponse(request, http.StatusNotFound, `{"error":"not found"}`, nil), nil
	}
	body, err := json.Marshal(map[string]any{
		"sidecar_id":          answer.sidecarId,
		"identity_public_key": binding.IdentityPublicKey,
		"identity_alg":        "mldsa65-ed25519",
		"status":              "active",
		"binding":             answer.signed,
	})
	if err != nil {
		return nil, err
	}
	return syntheticResponse(request, http.StatusOK, string(body), nil), nil
}

// A host's component serving a generation, whose compile holds the peer's first client.
func newTestBridgeRefusals(t *testing.T) (*testBridgeComponentWorld, *BridgeComponent, *testBridgeRefusingSink, *testBridgeIdentities, Id) {
	t.Helper()
	world := newTestBridgeComponentWorld(t)
	// a wait no other loop on the world's clock arms
	world.settings.CompileRetryInterval = 7*time.Second + time.Millisecond
	sink := &testBridgeRefusingSink{testBridgeSink: world.sink}
	identities := &testBridgeIdentities{events: world.events, current: map[Id][]byte{}, byClient: map[Id]testBridgeIdentityAnswer{}}
	firstClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's first client", 1)
	component := world.component()
	if err := component.SetDeviceRole(sink); err != nil {
		t.Fatal(err)
	}
	env, end := world.generation()
	t.Cleanup(end)
	env.SidecarApi = newTestSidecarApi(t, identities)
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	world.events.waitFor(t, "a state with the peer's first client", func(event string) bool {
		return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, world.peer.sidecarId), []Id{firstClientId})
	})
	return world, component, sink, identities, firstClientId
}

// Moves the world's clock on past each wait of a lookup api did not answer: the retry interval, then twice it.
func testBridgeAwaitRetries(t *testing.T, world *testBridgeComponentWorld) {
	t.Helper()
	for _, retry := range []time.Duration{world.settings.CompileRetryInterval, 2 * world.settings.CompileRetryInterval} {
		testBridgeAwaitArmed(t, world, retry)
		world.clock.Advance(retry)
	}
}

// Waits until a loop on the world's clock arms a wait of timeout.
func testBridgeAwaitArmed(t *testing.T, world *testBridgeComponentWorld, timeout time.Duration) {
	t.Helper()
	bound := time.After(testScaled(time.Minute))
	for armed := time.Duration(0); armed != timeout; {
		select {
		case armed = <-world.clock.armed:
		case <-bound:
			t.Fatalf("no loop waits %s", timeout)
		}
	}
}

// How many of the events so far start with prefix.
func testBridgeEventCount(world *testBridgeComponentWorld, prefix string) int {
	count := 0
	for _, event := range world.events.list() {
		if strings.HasPrefix(event, prefix) {
			count += 1
		}
	}
	return count
}

// A laptop whose desktop app opens over its running `ur daemon` pairs again and takes a new client, which nothing in
// the log tells (NET-1's desktop leg). The host's first refusal of that client has the next state bind it to the laptop
// beside the first, whose contracts may still stand, though the refresh of current bindings is hours away; and where
// api does not answer the lookup, the host asks again by itself.
func TestADevicePairedAgainIsBoundAtItsFirstRefusal(t *testing.T) {
	world, component, sink, identities, firstClientId := newTestBridgeRefusals(t)
	pairedClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's second client", 2)
	want := []Id{firstClientId, pairedClientId}
	slices.SortFunc(want, Id.Cmp)
	if !sink.refuse(pairedClientId, world.peer.sidecarId) {
		t.Fatal("the component takes no refused client")
	}
	world.events.waitFor(t, "a state with both of the peer's clients", func(event string) bool {
		return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, world.peer.sidecarId), want)
	})

	// a third pairing, with an api that is away twice
	thirdClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's third client", 3)
	want = append(want, thirdClientId)
	slices.SortFunc(want, Id.Cmp)
	identities.failTwice("lookup " + thirdClientId.String())
	for 0 < len(world.clock.armed) {
		<-world.clock.armed
	}
	sink.refuse(thirdClientId, world.peer.sidecarId)
	testBridgeAwaitRetries(t, world)
	world.events.waitFor(t, "a state with the peer's three clients", func(event string) bool {
		return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, world.peer.sidecarId), want)
	})
	if alarm := world.events.index(func(event string) bool { return strings.HasPrefix(event, "alarm ") }); alarm != -1 {
		t.Errorf("an alarm for a device that paired again: %v", world.events.list())
	}

	component.Close()
	if sink.refuse(pairedClientId, world.peer.sidecarId) {
		t.Error("a closed component still takes refused clients")
	}
}

// A client that is not the device's whose delegation its contract carried raises principal_mismatch once however often
// it is refused, and no state follows: one api knows nothing of, and one api gives another device.
func TestARefusedClientOfNoDeviceIsAlarmedAndBindsNothing(t *testing.T) {
	world, component, sink, identities, firstClientId := newTestBridgeRefusals(t)
	hostClientId := identities.pair(t, world.net.networkId, world.host, "the host's client", 1)
	nobodysClientId := testConfigId("a client of nobody")
	world.settle(component)
	stateCount := testBridgeEventCount(world, "state ")
	awaitCount := func(prefix string, count int) {
		t.Helper()
		world.events.waitFor(t, prefix, func(event string) bool { return count <= testBridgeEventCount(world, prefix) })
	}
	alarm := "alarm " + string(SidecarBridgeAlarmPrincipalMismatch)
	for i, clientId := range []Id{nobodysClientId, hostClientId} {
		sink.refuse(clientId, world.peer.sidecarId)
		// raised once the client waits no more, so the next refusal is looked up again
		awaitCount(alarm, i+1)
		sink.refuse(clientId, world.peer.sidecarId)
		awaitCount("lookup "+clientId.String(), 2)
	}
	// the fetcher looks up one client at a time, so the pass before this lookup's has ended
	sink.refuse(nobodysClientId, world.peer.sidecarId)
	awaitCount("lookup "+nobodysClientId.String(), 3)
	world.settle(component)
	if count := testBridgeEventCount(world, alarm); count != 2 {
		t.Errorf("%d principal_mismatch alarms for two clients refused again: %v", count, world.events.list())
	}
	if count := testBridgeEventCount(world, "state "); count != stateCount {
		t.Errorf("%d states after refusals that bind nothing, %d before", count, stateCount)
	}
	if clientIds := sink.clientIds(t, world.peer.sidecarId); !slices.Equal(clientIds, []Id{firstClientId}) {
		t.Errorf("the peer's clients %v, want its own %v", clientIds, firstClientId)
	}
}

// A client or link target is refused again and again while its lookup waits, as by each flow of a peer that paired again
// while api is away: the first refusal wakes the binding fetcher, and the next ones wake none, so the retry's wait stands
// and api is asked no more often than it says. So does one past the bound, which is dropped. Once its lookup had its
// answer, a refusal is a first one again.
func TestARefusalOfAClientThatWaitsWakesNoPass(t *testing.T) {
	component := &BridgeComponent{settings: &BridgeComponentSettings{RefusedClientMaxCount: 2}, bindingsWake: make(chan struct{}, 1)}
	client := bridgeRefusedClient{clientId: testConfigId("a refused client"), sidecarId: testConfigId("its device")}
	target := bridgeRefusedClient{sidecarId: client.sidecarId}
	check := func(what string, refused bridgeRefusedClient, want bool) {
		t.Helper()
		component.noteRefusedClient(refused)
		woken := false
		select {
		case <-component.bindingsWake:
			woken = true
		default:
		}
		if woken != want {
			t.Errorf("%s: a pass woken %t, want %t", what, woken, want)
		}
	}
	check("a client's first refusal", client, true)
	check("a refusal while it waits", client, false)
	check("a link's target of the same device", target, true)
	check("the target again", target, false)
	check("one past the bound", bridgeRefusedClient{clientId: testConfigId("another client"), sidecarId: client.sidecarId}, false)
	if waiting := component.refusedClients.waiting; !slices.Equal(waiting, []bridgeRefusedClient{client, target}) {
		t.Errorf("waiting are %v, want the client and the target once each", waiting)
	}
	component.refusedClients.waiting = nil
	check("a refusal after the lookup's answer", client, true)
}

// A device this host dials paired again, and a link to it, still naming its first client, had a contract fail the
// destination check: the peer's current binding is read at once, though its refresh is hours away, and the next state
// names the new client, api asked again by itself where it did not answer. A binding that stands as it did, and one that
// is not the peer's, change nothing: no state, no client and no alarm.
func TestALinkTargetPairedAgainIsReadAtItsFirstRefusal(t *testing.T) {
	world, component, sink, identities, firstClientId := newTestBridgeRefusals(t)
	peerId := world.peer.sidecarId
	currentClientId := func() Id {
		return component.bindings.Current(peerId).ClientId
	}
	readCount := func() int {
		return testBridgeEventCount(world, "read "+peerId.String())
	}

	// a pass of the compile before the peer's first client was known reads the peer too: it has, once this lookup is seen,
	// and each later pass is of the compile that knows it
	world.awaitRunTurn(component)
	sink.refuse(firstClientId, peerId)
	world.events.waitFor(t, "a lookup of the peer's first client", func(event string) bool {
		return event == "lookup "+firstClientId.String()
	})

	// the peer paired again, with an api that is away twice
	pairedClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's second client", 2)
	identities.failTwice("read " + peerId.String())
	for 0 < len(world.clock.armed) {
		<-world.clock.armed
	}
	if !sink.refuseTarget(peerId) {
		t.Fatal("the component takes no refused link target")
	}
	testBridgeAwaitRetries(t, world)
	want := []Id{firstClientId, pairedClientId}
	slices.SortFunc(want, Id.Cmp)
	world.events.waitFor(t, "a state with both of the peer's clients", func(event string) bool {
		return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, peerId), want)
	})
	if currentClientId() != pairedClientId {
		t.Errorf("the peer's current client is %v, want the one it paired again as, %v", currentClientId(), pairedClientId)
	}

	// Refuses the link until the peer's binding was read twice more. A refusal during a read is taken for the one it
	// answers, so each try waits for a pass to end; the second read is of a later pass, so the first has ended whole.
	refuseTwice := func() {
		t.Helper()
		for range 2 {
			reads := readCount()
			for tries := 0; readCount() == reads; tries++ {
				if tries == 64 {
					t.Fatal("a refused link's target is not read again")
				}
				sink.refuseTarget(peerId)
				testBridgeAwaitArmed(t, world, world.settings.BindingRefreshInterval)
			}
		}
	}
	world.settle(component)
	stateCount := testBridgeEventCount(world, "state ")
	// the contract was refused for something else than the binding
	refuseTwice()
	// api answers another device's binding for the peer
	identities.pair(t, world.net.networkId, world.host, "the host's client", 1)
	func() {
		identities.stateLock.Lock()
		defer identities.stateLock.Unlock()
		identities.current[peerId] = identities.current[world.host.sidecarId]
	}()
	refuseTwice()
	world.settle(component)
	if count := testBridgeEventCount(world, "state "); count != stateCount || currentClientId() != pairedClientId {
		t.Errorf("%d states after reads that change nothing, %d before; the peer's client is %v, want %v", count, stateCount, currentClientId(), pairedClientId)
	}
	if alarm := world.events.index(func(event string) bool { return strings.HasPrefix(event, "alarm ") }); alarm != -1 {
		t.Errorf("an alarm for a link's target: %v", world.events.list())
	}

	component.Close()
	if sink.refuseTarget(peerId) {
		t.Error("a closed component still takes refused link targets")
	}
}

// A daemon that restarted holds its peers' bindings from its store, and reads each again BindingRefreshInterval after
// api last answered for it: not at the restart, and not never. The peer paired again while the daemon was away, which
// nothing else tells.
func TestABindingKeptOverARestartIsReadAgainAtItsRefresh(t *testing.T) {
	world := newTestBridgeComponentWorld(t)
	peerId, refresh := world.peer.sidecarId, world.settings.BindingRefreshInterval
	identities := &testBridgeIdentities{events: world.events, current: map[Id][]byte{}, byClient: map[Id]testBridgeIdentityAnswer{}}
	readCount := func() int {
		return testBridgeEventCount(world, "read "+peerId.String())
	}
	store := newTestConfigClientStore()
	// a daemon's life on the store, once its state gives the peer clientIds
	start := func(clientIds ...Id) (*BridgeComponent, *testBridgeRefusingSink) {
		t.Helper()
		sink := &testBridgeRefusingSink{testBridgeSink: &testBridgeSink{events: world.events, hook: testBridgeHook{}, decision: BridgeSinkDecision{State: BridgeSinkLegacy}}}
		component := world.component()
		env, end := world.generation()
		t.Cleanup(end)
		env.Store, env.SidecarApi = store, newTestSidecarApi(t, identities)
		// the store is read before the first compile
		if err := component.Attach(env); err != nil {
			t.Fatal(err)
		}
		if err := component.SetDeviceRole(sink); err != nil {
			t.Fatal(err)
		}
		world.events.waitFor(t, "a state with the peer's client", func(event string) bool {
			return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, peerId), clientIds)
		})
		return component, sink
	}
	firstClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's first client", 1)
	component, _ := start(firstClientId)
	component.Close()
	reads := readCount()

	pairedClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's second client", 2)
	for 0 < len(world.clock.armed) {
		<-world.clock.armed
	}
	component, sink := start(firstClientId)
	// the fetcher's wait as it starts, and the one after the pass its first compile woke
	testBridgeAwaitArmed(t, world, refresh)
	testBridgeAwaitArmed(t, world, refresh)
	world.settle(component)
	if count := readCount(); count != reads {
		t.Errorf("the peer's binding was read %d times by a restart inside its refresh, want none", count-reads)
	}
	// a pass under way as the clock moves arms its wait after the move, and the next move meets it
	for moves := 0; readCount() == reads; moves++ {
		if moves == 4 {
			t.Fatalf("the peer's binding was not read again %d refreshes after the restart", moves)
		}
		world.clock.Advance(refresh)
		testBridgeAwaitArmed(t, world, refresh)
	}
	want := []Id{firstClientId, pairedClientId}
	slices.SortFunc(want, Id.Cmp)
	world.events.waitFor(t, "a state with both of the peer's clients", func(event string) bool {
		return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, peerId), want)
	})
}

// A daemon's component and its device role, whose first compile, the only one before the clock moves, waits for the
// bindings of the peer and of the network owner's device, which api has none of. The binding fetcher's wait as it starts
// is past.
func newTestBridgeFirstBindings(t *testing.T, edit func(world *testBridgeComponentWorld, identities *testBridgeIdentities)) (*testBridgeComponentWorld, *testBridgeRefusingSink, *testBridgeIdentities) {
	t.Helper()
	world := newTestBridgeComponentWorld(t)
	// the generation's catch-up compiles at once, and the role's own want, which waits, is met by it
	world.settings.CompileDelay = 2 * time.Second
	// waits no other loop on the world's clock arms
	world.settings.CompileRetryInterval = 7*time.Second + time.Millisecond
	world.settings.CompileRetryMaxInterval = 5 * world.settings.CompileRetryInterval
	sink := &testBridgeRefusingSink{testBridgeSink: world.sink}
	identities := &testBridgeIdentities{events: world.events, current: map[Id][]byte{}, byClient: map[Id]testBridgeIdentityAnswer{}}
	edit(world, identities)
	component := world.component()
	env, end := world.generation()
	t.Cleanup(end)
	env.SidecarApi = newTestSidecarApi(t, identities)
	if err := component.Attach(env); err != nil {
		t.Fatal(err)
	}
	if err := component.SetDeviceRole(sink); err != nil {
		t.Fatal(err)
	}
	testBridgeAwaitArmed(t, world, world.settings.BindingRefreshInterval)
	return world, sink, identities
}

// Fails unless api was asked for the peer's binding peerReads times so far, and for the owner's device's ownerReads.
func testBridgeCheckReads(t *testing.T, world *testBridgeComponentWorld, what string, peerReads int, ownerReads int) {
	t.Helper()
	peer := testBridgeEventCount(world, "read "+world.peer.sidecarId.String())
	owner := testBridgeEventCount(world, "read "+world.net.owner.sidecarId.String())
	if peer != peerReads || owner != ownerReads {
		t.Fatalf("%s: api was asked %d times for the peer's binding and %d for the owner's device's, want %d and %d: %v", what, peer, owner, peerReads, ownerReads, world.events.list())
	}
}

// A daemon that comes up while api does not answer has no link to a peer whose binding it never held. It asks for the
// binding again by itself, with no other entry of the log and no refusal, after CompileRetryInterval, doubling to
// CompileRetryMaxInterval, and the first answer links the peer; a binding api answered it has none of is not asked for
// with it. A refresh api does not answer is asked for again the same way.
func TestABindingApiDoesNotAnswerIsAskedForAgain(t *testing.T) {
	waits := []time.Duration{}
	firstClientId := Id{}
	world, sink, identities := newTestBridgeFirstBindings(t, func(world *testBridgeComponentWorld, identities *testBridgeIdentities) {
		longest := world.settings.CompileRetryMaxInterval
		for wait := world.settings.CompileRetryInterval; wait < longest; wait *= 2 {
			waits = append(waits, wait)
		}
		waits = append(waits, longest, longest)
		firstClientId = identities.pair(t, world.net.networkId, world.peer, "the peer's first client", 1)
		identities.fail("read "+world.peer.sidecarId.String(), len(waits))
	})
	peerId, retry, refresh := world.peer.sidecarId, world.settings.CompileRetryInterval, world.settings.BindingRefreshInterval
	for i, wait := range waits {
		testBridgeAwaitArmed(t, world, wait)
		testBridgeCheckReads(t, world, "before a retry after "+wait.String(), i+1, 1)
		if clientIds := sink.clientIds(t, peerId); len(clientIds) != 0 {
			t.Fatalf("the peer's clients %v before api answered", clientIds)
		}
		world.clock.Advance(wait)
	}
	// armed once the pass that api answered has filed its compile: the owner's device, which api had none of before the
	// first of the waits, is due first
	waited := time.Duration(0)
	for _, wait := range waits {
		waited += wait
	}
	testBridgeAwaitArmed(t, world, refresh-waited)
	testBridgeCheckReads(t, world, "the first answer", len(waits)+1, 1)
	world.clock.Advance(world.settings.CompileDelay)
	world.events.waitFor(t, "a state with the peer's first client", func(event string) bool {
		return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, peerId), []Id{firstClientId})
	})

	// the pass that state's compile woke has ended; the peer paired again, and api is away as its refresh comes
	testBridgeAwaitArmed(t, world, refresh-world.settings.CompileDelay)
	testBridgeCheckReads(t, world, "the binding held", len(waits)+1, 2)
	pairedClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's second client", 2)
	identities.fail("read "+peerId.String(), 1)
	world.clock.Advance(refresh)
	testBridgeAwaitArmed(t, world, retry)
	testBridgeCheckReads(t, world, "a refresh api did not answer", len(waits)+2, 3)
	world.clock.Advance(retry)
	// the owner's device, asked for at the refresh and not at its retry, is due first
	testBridgeAwaitArmed(t, world, refresh-retry)
	testBridgeCheckReads(t, world, "the refresh's retry", len(waits)+3, 3)
	world.clock.Advance(world.settings.CompileDelay)
	want := []Id{firstClientId, pairedClientId}
	slices.SortFunc(want, Id.Cmp)
	world.events.waitFor(t, "a state with both of the peer's clients", func(event string) bool {
		return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, peerId), want)
	})
	if alarm := world.events.index(func(event string) bool { return strings.HasPrefix(event, "alarm ") }); alarm != -1 {
		t.Errorf("an alarm for a binding api did not answer: %v", world.events.list())
	}
}

// A daemon whose binding fetcher is woken between two refreshes, as each compile and each refused link wakes it, reads
// a peer's binding BindingRefreshInterval after api last answered for it all the same, and the client the peer paired
// again as is in the next state. The wait then set began anew at each such pass, so the read came up to twice the
// interval after the last. The passes ask no more often for that: the peer costs one request in the interval whatever
// wakes the fetcher, and the network owner's device, which api has none of, one at each pass a compile or a refusal
// woke and one for the refusal itself, and none at the pass the peer's refresh makes.
func TestABindingIsReadAtItsRefreshWhateverWokeTheFetcherMeanwhile(t *testing.T) {
	firstClientId := Id{}
	world, sink, identities := newTestBridgeFirstBindings(t, func(world *testBridgeComponentWorld, identities *testBridgeIdentities) {
		firstClientId = identities.pair(t, world.net.networkId, world.peer, "the peer's first client", 1)
	})
	refresh, delay := world.settings.BindingRefreshInterval, world.settings.CompileDelay
	awaitClients := func(what string, clientIds ...Id) {
		t.Helper()
		slices.SortFunc(clientIds, Id.Cmp)
		world.events.waitFor(t, what, func(event string) bool {
			return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, world.peer.sidecarId), clientIds)
		})
	}
	testBridgeAwaitArmed(t, world, refresh)
	testBridgeCheckReads(t, world, "the first pass", 1, 1)

	// the compile the binding wants wakes a pass, and halfway to the refresh a refused link does
	world.clock.Advance(delay)
	awaitClients("a state with the peer's first client", firstClientId)
	testBridgeAwaitArmed(t, world, refresh-delay)
	testBridgeCheckReads(t, world, "the pass a compile woke", 1, 2)
	pairedClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's second client", 2)
	world.clock.Advance(refresh / 2)
	if !sink.refuseTarget(world.net.owner.sidecarId) {
		t.Fatal("the component takes no refused link target")
	}
	testBridgeAwaitArmed(t, world, refresh-delay-refresh/2)
	testBridgeCheckReads(t, world, "the pass a refused link woke", 1, 4)

	// the peer's refresh, from its read; the owner's device is due an interval after its own last answer
	world.clock.Advance(refresh - delay - refresh/2)
	testBridgeAwaitArmed(t, world, delay+refresh/2)
	testBridgeCheckReads(t, world, "the peer's refresh", 2, 4)
	world.clock.Advance(delay)
	awaitClients("a state with both of the peer's clients", firstClientId, pairedClientId)
	if alarm := world.events.index(func(event string) bool { return strings.HasPrefix(event, "alarm ") }); alarm != -1 {
		t.Errorf("an alarm for a binding read at its refresh: %v", world.events.list())
	}
}

// The signing keys a daemon that restarted finds at api alone, which doesn't answer while it is away.
type testBridgeAwayKeys struct {
	away atomic.Bool
}

func (self *testBridgeAwayKeys) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	if self.away.Load() {
		return nil, errors.New("api is away")
	}
	return testConfigSigningKeys.Lookup(ctx, keyHash)
}

// Api answers with a peer's binding, and no source answers with the identity key it is verified under, as right after a
// daemon's restart. That says nothing of the binding: it is asked for again as one api didn't answer, whether a compile
// waits for it or a refused client's lookup brought it, and the refused client is no principal_mismatch.
func TestABindingWhoseIdentityKeyDoesNotReadIsAskedForAgain(t *testing.T) {
	keys := &testBridgeAwayKeys{}
	var store *SigningKeyStore
	loseKey := func(device testConfigDevice) {
		keys.away.Store(true)
		store.forget(bridge.SigningKeyHash(device.publicKey()))
	}
	firstClientId := Id{}
	world, sink, identities := newTestBridgeFirstBindings(t, func(world *testBridgeComponentWorld, identities *testBridgeIdentities) {
		store = newConfigSigningKeyStoreOn(nil, nil, keys)
		world.client = world.clientWith(nil, func(args *ConfigClientArgs) {
			args.Store = newTestConfigClientStore()
			args.Settings.LogSettings.SigningKeys = store
		})
		world.caughtUp(world.client)
		firstClientId = identities.pair(t, world.net.networkId, world.peer, "the peer's first client", 1)
		loseKey(world.peer)
	})
	peerId, retry, refresh := world.peer.sidecarId, world.settings.CompileRetryInterval, world.settings.BindingRefreshInterval
	checkNoAlarm := func(what string) {
		t.Helper()
		if alarm := world.events.index(func(event string) bool { return strings.HasPrefix(event, "alarm ") }); alarm != -1 {
			t.Fatalf("%s: an alarm for a key no source answered: %v", what, world.events.list())
		}
	}
	// the wait after the pass that had no key, and the state once the key reads
	awaitState := func(what string, clientIds ...Id) {
		t.Helper()
		testBridgeAwaitArmed(t, world, retry)
		checkNoAlarm(what)
		keys.away.Store(false)
		world.clock.Advance(retry)
		// the owner's device, of which api had none at the pass before the retry, is due first
		testBridgeAwaitArmed(t, world, refresh-retry)
		world.clock.Advance(world.settings.CompileDelay)
		slices.SortFunc(clientIds, Id.Cmp)
		world.events.waitFor(t, "a state after "+what, func(event string) bool {
			return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, peerId), clientIds)
		})
		checkNoAlarm(what)
	}
	awaitState("a compile's first read", firstClientId)

	// the pass that state's compile woke has ended, the peer's binding due an interval after its read
	testBridgeAwaitArmed(t, world, refresh-world.settings.CompileDelay)
	pairedClientId := identities.pair(t, world.net.networkId, world.peer, "the peer's second client", 2)
	loseKey(world.peer)
	if !sink.refuse(pairedClientId, peerId) {
		t.Fatal("the component takes no refused client")
	}
	awaitState("a refused client's lookup", firstClientId, pairedClientId)
}

// A daemon that restarts while api is away, so that no source answers with its peer's identity key, keeps the binding its
// store holds of the peer: the state's row names the key by its hash, and the binding carries the key. Its first state
// binds the peer's client as before the restart. A stored binding under a key the row does not name is dropped.
func TestABindingKeptOverARestartNeedsNoSourceOfItsIdentityKey(t *testing.T) {
	keys := &testBridgeAwayKeys{}
	keyStore := newConfigSigningKeyStoreOn(nil, nil, keys)
	world := newTestBridgeComponentWorld(t)
	world.client = world.clientWith(nil, func(args *ConfigClientArgs) {
		args.Store = newTestConfigClientStore()
		args.Settings.LogSettings.SigningKeys = keyStore
	})
	world.caughtUp(world.client)
	peerId := world.peer.sidecarId
	identities := &testBridgeIdentities{events: world.events, current: map[Id][]byte{}, byClient: map[Id]testBridgeIdentityAnswer{}}
	for _, test := range []struct {
		name string
		// whose identity key signed the stored binding of the peer
		signer testConfigDevice
		kept   bool
	}{
		{name: "a binding by the peer's key", signer: world.peer, kept: true},
		{name: "a binding by another device's key", signer: world.host},
	} {
		clientId := identities.pair(t, world.net.networkId, testConfigDevice{sidecarId: peerId, key: test.signer.key}, test.name, 1)
		want := []Id{}
		if test.kept {
			want = append(want, clientId)
		}
		identities.stateLock.Lock()
		signed := identities.byClient[clientId].signed
		identities.stateLock.Unlock()
		binding, err := VerifyBridgeBinding(signed, world.net.networkId, peerId, test.signer.publicKey())
		if err != nil {
			t.Fatal(err)
		}
		stored := NewBridgeBindingCache(world.settings.BindingRetainTimeout, world.settings.BindingMaxCount)
		stored.Record(binding, world.clock.Now())
		env, end := world.generation()
		t.Cleanup(end)
		env.Store, env.SidecarApi = newTestConfigClientStore(), newTestSidecarApi(t, identities)
		if err := stored.Save(env.Store); err != nil {
			t.Fatal(err)
		}

		keys.away.Store(true)
		keyStore.forget(bridge.SigningKeyHash(world.peer.publicKey()))
		if _, err := world.client.KeptState().findIdentityKey(peerId); err == nil {
			t.Fatal("a source answers with the peer's identity key")
		}
		sink := &testBridgeRefusingSink{testBridgeSink: &testBridgeSink{events: world.events, hook: testBridgeHook{}, decision: BridgeSinkDecision{State: BridgeSinkLegacy}}}
		component := world.component()
		stateCount := testBridgeEventCount(world, "state ")
		// the store is read before the first compile
		if err := component.Attach(env); err != nil {
			t.Fatal(err)
		}
		if err := component.SetDeviceRole(sink); err != nil {
			t.Fatal(err)
		}
		world.events.waitFor(t, "a state after the restart", func(event string) bool {
			return stateCount < testBridgeEventCount(world, "state ")
		})
		if clientIds := sink.clientIds(t, peerId); !slices.Equal(clientIds, want) {
			t.Errorf("%s: the peer's clients after a restart while api is away are %v, want %v", test.name, clientIds, want)
		}
		component.Close()
	}
}

// Api's answer that it has no binding of a peer is an answer: no retry asks for it again, neither where a compile's
// first read had it nor where a retry did, and the refresh finds the binding the peer has by then.
func TestABindingApiHasNoneOfIsNotAskedForAgainBeforeItsRefresh(t *testing.T) {
	for _, failures := range []int{0, 1} {
		world, sink, identities := newTestBridgeFirstBindings(t, func(world *testBridgeComponentWorld, identities *testBridgeIdentities) {
			identities.fail("read "+world.peer.sidecarId.String(), failures)
		})
		refresh := world.settings.BindingRefreshInterval
		for range failures {
			testBridgeAwaitArmed(t, world, world.settings.CompileRetryInterval)
			world.clock.Advance(world.settings.CompileRetryInterval)
		}
		// the wait after the answer of none is the refresh, not a retry: that of the owner's device, which api had none
		// of before the retries
		testBridgeAwaitArmed(t, world, refresh-time.Duration(failures)*world.settings.CompileRetryInterval)
		testBridgeCheckReads(t, world, "api's answer that it has none", failures+1, 1)

		clientId := identities.pair(t, world.net.networkId, world.peer, "the peer's first client", 1)
		world.clock.Advance(refresh)
		testBridgeAwaitArmed(t, world, refresh)
		testBridgeCheckReads(t, world, "the refresh", failures+2, 2)
		world.clock.Advance(world.settings.CompileDelay)
		world.events.waitFor(t, "a state with the peer's client", func(event string) bool {
			return strings.HasPrefix(event, "state ") && slices.Equal(sink.clientIds(t, world.peer.sidecarId), []Id{clientId})
		})
	}
}
