//go:build !sidecar_http && !sidecar_page && !ios_extension

// The pairing route's reach answer (§7.9's pair row; D-ACL-29; FS-148's "and nothing else"): its JSON holds the derived
// address, its i, the routes and the sockets, and no other field; the routes are the served prefixes the island's
// policy opens to the asker whole and at any port; the sockets are the blinded names its policy lets the asker dial,
// each with the token paths a listener registers now, both through a K_sock rotation's overlap; a device the island
// does not admit, and one its policy gives nothing, take none. The engine is real, over a compiled document.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An island whose device serves three subnet routes and listens on five names, with a paired device, a worker the
// policy gives one socket and a stranger the island never admitted.
type pairReachTestWorld struct {
	world    *aclCompileWorld
	self     Id
	paired   Id
	worker   Id
	stranger Id
	engine   *AclEngine
}

// The policy: members route 192.0.2.0/24 whole, half of 198.51.100.0/24, and 203.0.113.0/24 at tcp:443 alone, all
// through the router; members dial app/db* and the share; the worker dials app/web.
const pairReachTestPolicy = `{
  "tagOwners": { "tag:router": ["autogroup:admin"], "tag:worker": ["autogroup:admin"] },
  "grants": [
    { "src": ["autogroup:member"], "dst": ["ip:192.0.2.0/24"], "via": ["tag:router"], "allow": ["route"] },
    { "src": ["autogroup:member"], "dst": ["ip:198.51.100.0/25"], "via": ["tag:router"], "allow": ["route"] },
    { "src": ["autogroup:member"], "dst": ["ip:203.0.113.0/24"], "via": ["tag:router"], "allow": ["route"], "ip": ["tcp:443"] },
    { "src": ["autogroup:member"], "dst": ["sock:app/db*"], "allow": ["dial"] },
    { "src": ["autogroup:member"], "dst": ["sock:share/` + testShareToken + `"], "allow": ["dial"] },
    { "src": ["tag:worker"], "dst": ["sock:app/web"], "allow": ["dial"] },
  ],
}`

// The names the world's device listens on: two the policy opens to a member's device, one it opens to the worker, and
// two that go in the clear.
func pairReachTestListens() []SocketListenName {
	return []SocketListenName{
		{Namespace: SocketNamespaceApplication, Name: "app/db1"},
		{Namespace: SocketNamespaceApplication, Name: "app/web"},
		{Namespace: SocketNamespaceTls, Name: "tls/443/blog"},
		{Namespace: SocketNamespaceShare, Name: "share/" + testShareToken},
		{Namespace: SocketNamespaceStore, Name: SocketStoreName},
	}
}

// The world, its engine installed with the compiled document and the routes in force. rotatedAtMs, where not 0, puts
// the config's K_sock in a rotation that began then.
func newPairReachTestWorld(t *testing.T, rotatedAtMs int64) *pairReachTestWorld {
	t.Helper()
	world := newAclCompileWorld("pair reach")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	reach := &pairReachTestWorld{world: world, stranger: world.id("a stranger")}
	reach.self = world.agent("router", owner, "router")
	reach.worker = world.agent("worker", owner, "worker")
	// the other island's device, admitted here under the member for reach alone
	reach.paired = world.device("paired phone", owner)
	world.sidecars[len(world.sidecars)-1].Capabilities = configCapabilityPaired
	if rotatedAtMs != 0 {
		world.socketKey.PreviousKey = world.key("k_sock before the rotation")
		world.socketKey.RotatedAtMs = rotatedAtMs
	}
	world.setPolicy(t, pairReachTestPolicy)
	view := world.view()
	view.pin = aclTestEnginePin(1, "a")
	state, err := NewAclState(world.compile(t), view)
	if err != nil {
		t.Fatal(err)
	}
	local, err := CompileAclLocal(world.input())
	if err != nil {
		t.Fatal(err)
	}
	reach.engine = NewAclEngine(reach.self, nil, nil, nil)
	if err := reach.engine.Install(state, local); err != nil {
		t.Fatal(err)
	}
	reach.engine.InstallRoutes(NewAclServedRoutes([]AclServedRoute{
		{Advertiser: reach.self, Prefixes: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		}},
		// another advertiser's route is never this device's to name
		{Advertiser: reach.worker, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
	}))
	return reach
}

// The source the answer reads at now.
func (self *pairReachTestWorld) source(t *testing.T, now time.Time) *pairReachSource {
	t.Helper()
	ring, err := NewSocketKeyRing(self.world.networkId, self.world.socketKey, DefaultSocketKeyRingSettings())
	if err != nil {
		t.Fatal(err)
	}
	return &pairReachSource{
		self: self.self, now: now, engine: self.engine, policy: NewSocketEnginePolicy(self.engine), ring: ring, listens: pairReachTestListens(),
	}
}

// The names of an answer's sockets, in order.
func pairReachTestNames(sockets []*PairReachSocket) []string {
	names := []string{}
	for _, socket := range sockets {
		names = append(names, socket.Name)
	}
	return names
}

// A paired device takes the route its island's policy opens whole and at every port, and the blinded names the policy
// lets it dial with their token paths; a route opened in part or at some ports, another device's socket, and the names
// that go in the clear are not named.
func TestStoragePairReachNamesWhatThePolicyOpens(t *testing.T) {
	world := newPairReachTestWorld(t, 0)
	source := world.source(t, aclTestNow)
	routes, sockets := source.answer(world.paired)
	if !slices.Equal(routes, []string{"192.0.2.0/24"}) {
		t.Fatalf("the paired device's routes: %v", routes)
	}
	if names := pairReachTestNames(sockets); !slices.Equal(names, []string{"app/db1", "share/" + testShareToken}) {
		t.Fatalf("the paired device's sockets: %v", names)
	}
	for _, socket := range sockets {
		if len(socket.TokenPaths) != 1 || !bytes.Equal(socket.TokenPaths[0], world.world.tokenPath(t, socket.Name)) {
			t.Fatalf("%s: the token paths: %x", socket.Name, socket.TokenPaths)
		}
	}
	// the policy decides per asker: the worker's one socket and no route
	routes, sockets = source.answer(world.worker)
	if len(routes) != 0 || !slices.Equal(pairReachTestNames(sockets), []string{"app/web"}) {
		t.Fatalf("the worker's reach: %v %v", routes, pairReachTestNames(sockets))
	}
	// a device the island does not admit takes nothing
	routes, sockets = source.answer(world.stranger)
	if routes == nil || sockets == nil || len(routes) != 0 || len(sockets) != 0 {
		t.Fatalf("a stranger's reach: %v %v", routes, pairReachTestNames(sockets))
	}
}

// With no engine no route is named, and with no socket policy or no K_sock ring no socket: the closed direction.
func TestStoragePairReachWithoutAPolicyNamesNothing(t *testing.T) {
	world := newPairReachTestWorld(t, 0)
	for name, strip := range map[string]func(source *pairReachSource){
		"no engine": func(source *pairReachSource) { source.engine = nil },
		"no policy": func(source *pairReachSource) { source.policy = nil },
		"no ring":   func(source *pairReachSource) { source.ring = nil },
	} {
		source := world.source(t, aclTestNow)
		strip(source)
		routes, sockets := source.answer(world.paired)
		switch name {
		case "no engine":
			if len(routes) != 0 || len(sockets) != 2 {
				t.Errorf("%s: %v %v", name, routes, pairReachTestNames(sockets))
			}
		default:
			if len(routes) != 1 || len(sockets) != 0 {
				t.Errorf("%s: %v %v", name, routes, pairReachTestNames(sockets))
			}
		}
	}
	// nothing served: no route, whatever the policy
	world.engine.InstallRoutes(nil)
	if routes, _ := world.source(t, aclTestNow).answer(world.paired); len(routes) != 0 {
		t.Errorf("with no route in force: %v", routes)
	}
}

// Through a K_sock rotation's overlap a name carries both token paths, the newest first, as a listener registers
// them; past it, the newest alone.
func TestStoragePairReachCarriesBothTokenPathsThroughARotation(t *testing.T) {
	rotatedAt := aclTestNow.Add(-time.Minute)
	world := newPairReachTestWorld(t, rotatedAt.UnixMilli())
	newest := world.world.tokenPath(t, "app/db1")
	previousKeys, err := NewSocketKeys(world.world.networkId, world.world.socketKey.PreviousKey)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := previousKeys.TokenPath("app/db1")
	if err != nil {
		t.Fatal(err)
	}
	_, sockets := world.source(t, aclTestNow).answer(world.paired)
	if len(sockets) != 2 || sockets[0].Name != "app/db1" || len(sockets[0].TokenPaths) != 2 ||
		!bytes.Equal(sockets[0].TokenPaths[0], newest) || !bytes.Equal(sockets[0].TokenPaths[1], previous) {
		t.Fatalf("in the overlap: %v", pairReachTestNames(sockets))
	}
	past := rotatedAt.Add(DefaultSocketKeyRingSettings().Overlap)
	_, sockets = world.source(t, past).answer(world.paired)
	if len(sockets) != 2 || len(sockets[0].TokenPaths) != 1 || !bytes.Equal(sockets[0].TokenPaths[0], newest) {
		t.Fatalf("past the overlap: %v", pairReachTestNames(sockets))
	}
}

// The last address of a prefix, which a route must be open at to be named.
func TestStoragePairReachLastAddress(t *testing.T) {
	for prefix, want := range map[string]string{
		"192.0.2.0/24":    "192.0.2.255",
		"198.51.100.0/25": "198.51.100.127",
		"10.0.0.0/8":      "10.255.255.255",
		"203.0.113.7/32":  "203.0.113.7",
		"0.0.0.0/0":       "255.255.255.255",
		"2001:db8::/32":   "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
	} {
		if last := pairReachLastAddress(netip.MustParsePrefix(prefix)); last != netip.MustParseAddr(want) {
			t.Errorf("%s ends at %s", prefix, last)
		}
	}
}

// The answer's JSON, as a map of raw fields.
func pairReachTestFields(t *testing.T, value any) map[string]json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

// The sorted names of a JSON object's fields.
func pairReachTestFieldNames(fields map[string]json.RawMessage) []string {
	names := []string{}
	for name := range fields {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// A Community island's Sidecar answers a paired device its derived address with its derivation's i, and the JSON's
// fields are address, derivation, routes and sockets alone, a socket's name and token_paths alone: no K_sock, key,
// config or policy has a field to ride in. A hosted network's device has no derived address to answer.
func TestStoragePairReachAnswerHoldsItsFieldsAlone(t *testing.T) {
	sidecar, authority, _ := newActTestSidecar(t)
	askerDevice := testConfigDevice{sidecarId: NewId(), key: testConfigDeviceKey("pair reach asker")}
	asker := askerDevice.sidecarId
	askerKeySha256 := bridge.SigningKeyHash(askerDevice.publicKey())
	if _, err := sidecar.pairReach(t.Context(), asker); !errors.Is(err, ErrPairReachNoAddress) {
		t.Fatalf("a hosted device's reach: %v", err)
	}
	islandPairTestIslandMode(t, sidecar)
	identity := sidecar.currentIdentity()
	// the policy half scripted: one route and one socket, beside entries no answer may carry
	previous := pairReachPolicyFor
	t.Cleanup(func() { pairReachPolicyFor = previous })
	tokenPath := bytes.Repeat([]byte{7}, 32)
	asked := []Id{}
	pairReachPolicyFor = func(askedOf *Sidecar, askerId Id) ([]string, []*PairReachSocket) {
		asked = append(asked, askerId)
		return []string{"192.0.2.0/24"}, []*PairReachSocket{
			{Name: "app/db1", TokenPaths: [][]byte{tokenPath}},
			nil,
			{Name: "", TokenPaths: [][]byte{tokenPath}},
			{Name: "app/unlisted"},
		}
	}
	// a device this island admits by no pairing is answered nothing, and the policy is not asked for it
	if reach, err := sidecar.pairReach(t.Context(), asker); !errors.Is(err, ErrIslandPairingUnknown) || reach != nil || len(asked) != 0 {
		t.Fatalf("an unpaired asker's reach: %+v, %v, asked %v", reach, err, asked)
	}
	authority.sidecars[asker] = &AclSidecar{MemberId: NewId(), Row: &bridge.SidecarRow{
		SidecarId: asker.Bytes(), Capabilities: configCapabilityPaired, IdentityKeySha256: askerKeySha256[:],
	}}
	reach, err := sidecar.pairReach(t.Context(), asker)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []Id{asker}) {
		t.Fatalf("the policy was asked for %v", asked)
	}
	hostBits, err := CommunityBridgeAddress(identity.NetworkId, identity.SidecarId, 0)
	if err != nil {
		t.Fatal(err)
	}
	address := bridgeAddressOf(CommunityBridgeBlock(identity.NetworkId).GetAddress() | hostBits)
	if reach.Address != address.String() || reach.Derivation != 0 {
		t.Fatalf("the address: %s, i %d, derived %s", reach.Address, reach.Derivation, address)
	}
	// the asker checks it as §17.4's claim row has it: a derivation of this device's id in the network's block
	parsed, err := netip.ParseAddr(reach.Address)
	if err != nil || !parsed.Is4() {
		t.Fatalf("the address does not parse: %v", err)
	}
	raw := parsed.As4()
	ipv4 := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
	if i, err := CommunityBridgeDerivationOf(identity.NetworkId, identity.SidecarId, ipv4); err != nil || i != reach.Derivation {
		t.Fatalf("the address is derivation %d of this device: %v", i, err)
	}
	if _, err := CommunityBridgeDerivationOf(identity.NetworkId, asker, ipv4); err == nil {
		t.Fatal("the address is a derivation of another device's id")
	}
	if !slices.Equal(reach.Routes, []string{"192.0.2.0/24"}) || len(reach.Sockets) != 1 || reach.Sockets[0].Name != "app/db1" {
		t.Fatalf("the routes and sockets: %v %v", reach.Routes, pairReachTestNames(reach.Sockets))
	}
	fields := pairReachTestFields(t, reach)
	if names := pairReachTestFieldNames(fields); !slices.Equal(names, []string{"address", "derivation", "routes", "signed", "sockets"}) {
		t.Fatalf("the answer's fields: %v", names)
	}
	// the signed part states the same reach for this asker alone, and neither a socket nor a token path
	parties := &pairedStatementParties{
		networkId: identity.NetworkId, signerId: identity.SidecarId, signerKeySha256: bridge.SigningKeyHash(identity.IdentityPublicKey),
		peerId: asker, peerKeySha256: askerKeySha256,
	}
	if err := checkPairReachSigned(parties, reach); err != nil {
		t.Fatalf("the signed reach does not check for its asker: %v", err)
	}
	if bytes.Contains(reach.Signed, []byte("app/db1")) || bytes.Contains(reach.Signed, tokenPath) {
		t.Fatal("the signed reach names a socket")
	}
	elsewhere := *reach
	elsewhere.Address = "10.64.0.9"
	if err := checkPairReachSigned(parties, &elsewhere); !errors.Is(err, ErrPairedStatementRefused) {
		t.Fatalf("an address beside another signed one: %v", err)
	}
	parties.peerId = NewId()
	if err := checkPairReachSigned(parties, reach); !errors.Is(err, ErrPairedStatementRefused) {
		t.Fatalf("the reach signed for another asker: %v", err)
	}
	sockets := []json.RawMessage{}
	if err := json.Unmarshal(fields["sockets"], &sockets); err != nil || len(sockets) != 1 {
		t.Fatalf("the sockets: %s: %v", fields["sockets"], err)
	}
	socket := map[string]json.RawMessage{}
	if err := json.Unmarshal(sockets[0], &socket); err != nil {
		t.Fatal(err)
	}
	if names := pairReachTestFieldNames(socket); !slices.Equal(names, []string{"name", "token_paths"}) {
		t.Fatalf("a socket's fields: %v", names)
	}
	// and a pairing answer that carries it adds only its own state
	answer := pairReachTestFields(t, &IslandPairingAnswer{State: IslandPairingAnswerReach, Reach: reach})
	if names := pairReachTestFieldNames(answer); !slices.Equal(names, []string{"reach", "state"}) {
		t.Fatalf("the reach form's answer: %v", names)
	}
	// nothing to name: the lists are empty, never absent
	pairReachPolicyFor = nil
	bare, err := sidecar.pairReach(t.Context(), asker)
	if err != nil {
		t.Fatal(err)
	}
	if fields := pairReachTestFields(t, bare); string(fields["routes"]) != "[]" || string(fields["sockets"]) != "[]" {
		t.Fatalf("an answer with nothing to name: %s %s", fields["routes"], fields["sockets"])
	}
}

// The advertised derivation follows the live claim in the signed ledger, including one after slot zero.
func TestStoragePairReachUsesTheClaimedDerivation(t *testing.T) {
	world := newTestBridgeFileWorld(t, true)
	world.community()
	networkId := world.net.networkId
	block := CommunityBridgeBlock(networkId)
	world.heads.block = world.net.sign(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK,
		&bridge.BridgeBlock{Ipv4Prefix: block})

	const derivation = 2
	hostBits, err := CommunityBridgeAddress(networkId, world.hostId, derivation)
	if err != nil {
		t.Fatal(err)
	}
	ipv4 := block.GetAddress() | hostBits
	want := bridgeAddressOf(ipv4)
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_ADDRESS,
		world.net.bridgeAddress(testConfigDevice{sidecarId: world.hostId}, ipv4))
	client := &ConfigClient{
		args: &ConfigClientArgs{NetworkId: networkId}, clock: world.sidecar.clock, log: NewNoopLogger(),
		callbacks: NewCallbackList[SidecarAuthorityEntryFunction](),
	}
	client.configLog.Store(world.net.log)
	world.sidecar.configFollower.Store(&SidecarConfigFollower{
		state:  NewMonitorValue(SidecarConfigFollowerStanding),
		args:   &SidecarConfigFollowerArgs{Heads: world.heads},
		client: client,
	})
	t.Cleanup(func() { world.sidecar.configFollower.Store((*SidecarConfigFollower)(nil)) })

	asker := world.net.admitPaired("pair reach asker")
	t.Cleanup(world.sidecar.InstallAuthority(client.Authority()))
	reach, err := world.sidecar.pairReach(t.Context(), asker.sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	if reach.Address != want.String() || reach.Derivation != derivation {
		t.Fatalf("the reach address: %s, i %d, wanted %s, i %d", reach.Address, reach.Derivation, want, derivation)
	}
	if len(reach.ForwardDelegationId) != 0 || len(reach.ForwardKeySha256) != 0 {
		t.Fatalf("a device that forwards nothing states a key: %x %x", reach.ForwardDelegationId, reach.ForwardKeySha256)
	}

	// its VPN component's Delegation in force in its own island, which the asker's log never holds, goes signed; one
	// revoked goes no more
	host := testConfigDevice{sidecarId: world.hostId}
	statement, forwardKey := world.net.forwardingStatement(host, "pair reach host")
	file := func(signedType bridge.SignedType, body proto.Message) ConfigVerdict {
		purpose, _ := ConfigStatementPurpose(signedType)
		signed, err := world.sidecar.Sign(purpose, signedType, testConfigMarshal(t, body), nil)
		if err != nil {
			t.Fatal(err)
		}
		verdict := world.net.push(world.net.makeEntry(bridge.AuthEntryKindStatement, testConfigMarshal(t, signed)))
		if !verdict.Accepted() {
			t.Fatalf("%s: %v", signedType, verdict.Refusal)
		}
		return verdict
	}
	verdict := file(bridge.SignedType_SIGNED_DELEGATION, statement)
	parties, err := world.sidecar.pairedParties(asker.sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	if reach, err = world.sidecar.pairReach(t.Context(), asker.sidecarId); err != nil {
		t.Fatal(err)
	}
	// as the asker reads it: from the signed part alone
	carried := &PairReach{Address: reach.Address, Derivation: reach.Derivation, Routes: reach.Routes, Signed: reach.Signed}
	if err := checkPairReachSigned(parties, carried); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(carried.ForwardDelegationId, verdict.StatementId[:]) || !bytes.Equal(carried.ForwardKeySha256, testSigningKeyHash(forwardKey.PublicKey())) {
		t.Fatalf("the forwarding key stated: %x %x", carried.ForwardDelegationId, carried.ForwardKeySha256)
	}
	file(bridge.SignedType_SIGNED_DELEGATION_REVOKE, world.net.delegationRevoke(verdict.StatementId[:], 0))
	if reach, err = world.sidecar.pairReach(t.Context(), asker.sidecarId); err != nil {
		t.Fatal(err)
	}
	if len(reach.ForwardDelegationId) != 0 || len(reach.ForwardKeySha256) != 0 {
		t.Fatal("a revoked forwarding key is still stated")
	}
}

// A clock that tells of each timer as it is set.
type testPairReachClock struct {
	Clock
	afterFunc func()
}

// The clock's timer, told of once it is set.
func (self *testPairReachClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	stop := self.Clock.AfterFunc(timeout, function)
	self.afterFunc()
	return stop
}

// The first ask of a device just paired finds the admission in the authority before the policy engine has taken the
// state that holds it. The policy is asked once the engine has, so the answer is not that of a device nobody admitted.
func TestStoragePairReachWaitsForThePolicyOfTheAdmission(t *testing.T) {
	world := newTestBridgeFileWorld(t, true)
	world.community()
	install := func(engine *AclEngine) {
		acl, err := world.net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.Install(acl, nil); err != nil {
			t.Fatal(err)
		}
	}
	engine := NewAclEngine(world.hostId, nil, nil, nil)
	install(engine)
	client := &ConfigClient{
		args: &ConfigClientArgs{NetworkId: world.net.networkId}, clock: world.sidecar.clock, log: NewNoopLogger(),
		callbacks: NewCallbackList[SidecarAuthorityEntryFunction](),
	}
	client.configLog.Store(world.net.log)
	world.sidecar.configFollower.Store(&SidecarConfigFollower{
		state: NewMonitorValue(SidecarConfigFollowerStanding), args: &SidecarConfigFollowerArgs{Heads: world.heads},
		client: client, aclEngine: engine,
	})
	t.Cleanup(func() { world.sidecar.configFollower.Store((*SidecarConfigFollower)(nil)) })
	asker := world.net.admitPaired("pair reach asker")
	t.Cleanup(world.sidecar.InstallAuthority(client.Authority()))
	admitted := client.Authority().Pin().GetVersion()
	if held := engine.Pin().GetVersion(); admitted <= held {
		t.Fatalf("the engine holds %d and the admission stands at %d", held, admitted)
	}

	previous := pairReachPolicyFor
	t.Cleanup(func() { pairReachPolicyFor = previous })
	asked := []uint64{}
	pairReachPolicyFor = func(askedOf *Sidecar, askerId Id) ([]string, []*PairReachSocket) {
		asked = append(asked, engine.Pin().GetVersion())
		return nil, nil
	}
	timers := 0
	world.sidecar.clock = &testPairReachClock{Clock: world.sidecar.clock, afterFunc: func() {
		timers += 1
		install(engine)
	}}
	for range 2 {
		if _, err := world.sidecar.pairReach(t.Context(), asker.sidecarId); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(asked, []uint64{admitted, admitted}) || timers == 0 {
		t.Fatalf("the policy was asked at %v with the admission at %d, after %d waits", asked, admitted, timers)
	}
}

// The answer's types hold what reach needs and no more: a field added to either is a change to what a paired device is
// given, which this test's list must then name.
func TestStoragePairReachTypesHoldNoOtherField(t *testing.T) {
	// every field set, so none hides behind omitempty
	fields := pairReachTestFields(t, &PairReach{
		Address: "100.65.1.1", Derivation: 1, Routes: []string{"192.0.2.0/24"},
		Sockets: []*PairReachSocket{{Name: "app/db1", TokenPaths: [][]byte{{1}}}}, Signed: []byte{1},
	})
	if len(fields) != 5 {
		t.Fatalf("PairReach has %d fields", len(fields))
	}
	if socket := pairReachTestFields(t, &PairReachSocket{Name: "app/db1", TokenPaths: [][]byte{{1}}}); len(socket) != 2 {
		t.Fatalf("PairReachSocket has %d fields", len(socket))
	}
}
