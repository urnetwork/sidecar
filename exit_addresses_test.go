//go:build !ios_extension && !sidecar_http && !js

// The exit's own addresses (exit_addresses.go; DESIGN-COMPUTE §22.4, QD-1467) between two real dispatchers of one
// network: the exit's component answers a device its compile lets exit through it with its interface addresses, less
// the ones no build judges public, and the public address it is reached by, and refuses every other ask with the code
// its rule names, each beside the ask that passes; the enumeration stops at the wire's bound; the public address is
// kept for its age and asked once for a burst; the ask rides the data class alone; the device takes an answer only
// whole and within the wire's rule; GET /hello reads the address api saw; and an exits session of the egress refuses
// what the exit answered, asked over the same dispatcher.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a test's exit answers from, each part the test may change between asks.
type testExitAddressesHost struct {
	side      *testRpcSide
	clock     *testEnvelopeClock
	component *ExitAddressesComponent

	stateLock  sync.Mutex
	rules      *bridge.BridgeRules
	rulesErr   error
	interfaces []netip.Addr
	public     netip.Addr
	publicErr  error
	// GET /hello asks so far
	publicCount atomic.Int32
	// set before an ask: the next GET /hello waits for it to close, closing entered first
	publicEntered chan struct{}
	publicRelease chan struct{}
}

// An exit added to pair whose compile serves an exit to device, with the interface addresses and the public address
// given, on settings, nil the defaults. Its component serves the generation's dispatcher until the test ends.
func newTestExitAddressesHost(t *testing.T, pair *testRpcPair, device *testRpcSide, settings *ExitAddressesSettings) *testExitAddressesHost {
	t.Helper()
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	host := &testExitAddressesHost{
		side:  pair.add(nil, nil),
		clock: clock,
		rules: testExitAddressesRules(device.sidecarId),
		interfaces: []netip.Addr{
			netip.MustParseAddr("198.51.100.23"), netip.MustParseAddr("2001:db8::23"), netip.MustParseAddr("10.20.30.40"),
		},
		public: netip.MustParseAddr("203.0.113.7"),
	}
	component, err := newExitAddressesComponent(&exitAddressesParts{
		settings: settings,
		rules: func() (*bridge.BridgeRules, error) {
			host.stateLock.Lock()
			defer host.stateLock.Unlock()
			if host.rulesErr != nil {
				return nil, host.rulesErr
			}
			return proto.Clone(host.rules).(*bridge.BridgeRules), nil
		},
		interfaces: func() ([]netip.Addr, error) {
			host.stateLock.Lock()
			defer host.stateLock.Unlock()
			return slices.Clone(host.interfaces), nil
		},
		public: func(ctx context.Context) (netip.Addr, error) {
			host.publicCount.Add(1)
			host.stateLock.Lock()
			entered, release := host.publicEntered, host.publicRelease
			public, publicErr := host.public, host.publicErr
			host.stateLock.Unlock()
			if entered != nil {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return netip.Addr{}, ctx.Err()
				}
			}
			return public, publicErr
		},
		clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	host.component = component
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := component.attach(ctx, host.side.subprotocol); err != nil {
		t.Fatal(err)
	}
	return host
}

// Changes what the exit answers from.
func (self *testExitAddressesHost) set(change func(host *testExitAddressesHost)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change(self)
}

// A compile that serves an exit in force, through which sidecarId holds an exit row with no end.
func testExitAddressesRules(sidecarId Id) *bridge.BridgeRules {
	return &bridge.BridgeRules{
		Served: []*bridge.BridgeRuleServed{{
			RouteId: NewId().Bytes(),
			Kind:    bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_EXIT,
			Prefix:  &bridge.BridgeIpv4Prefix{},
		}},
		Subjects: []*bridge.BridgeRuleSubject{{
			SidecarId: sidecarId.Bytes(),
			Exit:      []*bridge.BridgeRuleReach{{Protocol: 6, Ports: []*bridge.BridgePortRange{{First: 443, Last: 443}}}},
		}},
	}
}

// device's ask of host, on the wire's defaults.
func testAskExitAddresses(device *testRpcSide, host *testExitAddressesHost) ([]netip.Addr, error) {
	settings := DefaultFetchSettings()
	return askExitAddresses(context.Background(), device.subprotocol, Id(host.side.clientId), settings.EgressExitAddressesTimeout, settings.EgressExitAddressesWire)
}

// The ask's refusal code, or OK where it was answered.
func testExitAddressesCode(err error) protocol.ErrorCode {
	if err == nil {
		return protocol.ErrorCode_ERR_OK
	}
	subprotocolErr := &SubprotocolError{}
	if errors.As(err, &subprotocolErr) {
		return subprotocolErr.Code
	}
	return protocol.ErrorCode(-1)
}

// A device the compile lets exit through the host gets its interface addresses, less loopback, link-local, multicast,
// unspecified and zoned ones and with a v4-mapped one read as its IPv4 address and kept once, then its public address.
func TestExitAddressesAnswered(t *testing.T) {
	pair := newTestRpcPair(t)
	device := pair.add(nil, nil)
	host := newTestExitAddressesHost(t, pair, device, nil)
	host.set(func(host *testExitAddressesHost) {
		host.interfaces = []netip.Addr{
			netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"), netip.MustParseAddr("fe80::1%en0"),
			netip.MustParseAddr("fe80::2"), netip.MustParseAddr("169.254.3.4"), netip.MustParseAddr("224.0.0.251"),
			netip.MustParseAddr("ff02::fb"), netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("198.51.100.23"),
			netip.MustParseAddr("::ffff:198.51.100.23"), netip.MustParseAddr("2001:db8::23"), netip.MustParseAddr("10.20.30.40"),
		}
	})
	addrs, err := testAskExitAddresses(device, host)
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{
		netip.MustParseAddr("198.51.100.23"), netip.MustParseAddr("2001:db8::23"), netip.MustParseAddr("10.20.30.40"),
		netip.MustParseAddr("203.0.113.7"),
	}
	if !slices.Equal(addrs, want) {
		t.Errorf("answered %v, want %v", addrs, want)
	}
	// an exit holding no interface address of its own answers its public one
	host.set(func(host *testExitAddressesHost) { host.interfaces = []netip.Addr{netip.MustParseAddr("127.0.0.1")} })
	if addrs, err := testAskExitAddresses(device, host); err != nil || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("203.0.113.7")}) {
		t.Errorf("a host with no interface address: %v, %v", addrs, err)
	}
}

// While its compile serves no exit in force the host answers FAILED_PRECONDITION: no compile, no exit route, and an exit
// route draining; and to a peer the compile lets not exit through it, PERMISSION_DENIED: no subject of its own, a subject
// with only dial rows, an exit row that lapsed, and another sidecar's exit row. Each beside the compile that answers.
func TestExitAddressesRefusedWhereTheHookWouldRefuse(t *testing.T) {
	pair := newTestRpcPair(t)
	device := pair.add(nil, nil)
	host := newTestExitAddressesHost(t, pair, device, nil)
	if _, err := testAskExitAddresses(device, host); err != nil {
		t.Fatalf("the compile that answers: %v", err)
	}
	nowMs := host.clock.Now().UnixMilli()
	cases := []struct {
		name   string
		change func(host *testExitAddressesHost)
		code   protocol.ErrorCode
	}{
		{name: "no compile", code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, change: func(host *testExitAddressesHost) {
			host.rulesErr = errors.New("planted: no bridge runs")
		}},
		{name: "no exit route", code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, change: func(host *testExitAddressesHost) {
			host.rules.Served[0].Kind = bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET
		}},
		{name: "an exit route draining", code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, change: func(host *testExitAddressesHost) {
			host.rules.Served[0].DrainingSince = nowMs - 1000
		}},
		{name: "no subject of its own", code: protocol.ErrorCode_ERR_PERMISSION_DENIED, change: func(host *testExitAddressesHost) {
			host.rules.Subjects = nil
		}},
		{name: "only dial rows", code: protocol.ErrorCode_ERR_PERMISSION_DENIED, change: func(host *testExitAddressesHost) {
			host.rules.Subjects[0].Dial, host.rules.Subjects[0].Exit = host.rules.Subjects[0].Exit, nil
		}},
		{name: "an exit row that lapsed", code: protocol.ErrorCode_ERR_PERMISSION_DENIED, change: func(host *testExitAddressesHost) {
			host.rules.Subjects[0].Exit[0].Expires = nowMs
		}},
		{name: "another sidecar's exit row", code: protocol.ErrorCode_ERR_PERMISSION_DENIED, change: func(host *testExitAddressesHost) {
			host.rules.Subjects[0].SidecarId = NewId().Bytes()
		}},
	}
	for _, c := range cases {
		host.set(func(host *testExitAddressesHost) {
			host.rules, host.rulesErr = testExitAddressesRules(device.sidecarId), nil
			c.change(host)
		})
		if _, err := testAskExitAddresses(device, host); testExitAddressesCode(err) != c.code {
			t.Errorf("%s: %v, want %v", c.name, err, c.code)
		}
	}
	// an exit row that has not lapsed yet answers
	host.set(func(host *testExitAddressesHost) {
		host.rules, host.rulesErr = testExitAddressesRules(device.sidecarId), nil
		host.rules.Subjects[0].Exit[0].Expires = nowMs + 1
	})
	if _, err := testAskExitAddresses(device, host); err != nil {
		t.Errorf("an exit row before its end: %v", err)
	}
}

// An exit whose IPv4 interface addresses are none of them public sends IPv4 through a translation, so where GET /hello
// answered an IPv6 address it cannot say its public IPv4 one and answers nothing, UNAVAILABLE; it answers where /hello
// gave its IPv4 address, where it holds a public IPv4 address of its own, and where it holds no IPv4 address at all.
func TestExitAddressesTranslatedIpv4NeedsItsPublicIpv4(t *testing.T) {
	pair := newTestRpcPair(t)
	device := pair.add(nil, nil)
	host := newTestExitAddressesHost(t, pair, device, nil)
	cases := []struct {
		name       string
		interfaces []string
		public     string
		code       protocol.ErrorCode
	}{
		{name: "a translated IPv4 and an IPv6 answer", interfaces: []string{"192.168.1.20", "2001:db8::20"}, public: "2001:db8::20", code: protocol.ErrorCode_ERR_UNAVAILABLE},
		{name: "a translated IPv4 and its IPv4 answer", interfaces: []string{"192.168.1.20", "2001:db8::20"}, public: "203.0.113.7", code: protocol.ErrorCode_ERR_OK},
		{name: "a public IPv4 of its own", interfaces: []string{"198.51.100.23", "192.168.1.20", "2001:db8::20"}, public: "2001:db8::20", code: protocol.ErrorCode_ERR_OK},
		{name: "no IPv4 at all", interfaces: []string{"127.0.0.1", "2001:db8::20"}, public: "2001:db8::20", code: protocol.ErrorCode_ERR_OK},
	}
	for _, c := range cases {
		// past the kept address's age, so this case's /hello answers
		host.clock.Advance(DefaultExitAddressesSettings().PublicAddressMaxAge)
		host.set(func(host *testExitAddressesHost) {
			host.interfaces = nil
			for _, text := range c.interfaces {
				host.interfaces = append(host.interfaces, netip.MustParseAddr(text))
			}
			host.public = netip.MustParseAddr(c.public)
		})
		if _, err := testAskExitAddresses(device, host); testExitAddressesCode(err) != c.code {
			t.Errorf("%s: %v, want %v", c.name, err, c.code)
		}
	}
}

// The enumeration stops at the wire's bound: more answerable interface addresses than it carries answer none,
// RESOURCE_EXHAUSTED, while the ones left out never count; a list that does not read is UNAVAILABLE.
func TestExitAddressesEnumerationBounded(t *testing.T) {
	pair := newTestRpcPair(t)
	device := pair.add(nil, nil)
	settings := DefaultExitAddressesSettings()
	settings.Wire = &protocol.ExitAddressesWireSettings{InterfaceAddressMaxCount: 2, PublicAddressMaxCount: 1}
	host := newTestExitAddressesHost(t, pair, device, settings)
	host.set(func(host *testExitAddressesHost) {
		host.interfaces = []netip.Addr{
			netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("198.51.100.23"),
			netip.MustParseAddr("::ffff:198.51.100.23"), netip.MustParseAddr("2001:db8::23"), netip.MustParseAddr("169.254.0.9"),
		}
	})
	if _, err := testAskExitAddresses(device, host); err != nil {
		t.Errorf("two answerable addresses within a bound of two: %v", err)
	}
	host.set(func(host *testExitAddressesHost) {
		host.interfaces = append(host.interfaces, netip.MustParseAddr("192.0.2.10"))
	})
	if _, err := testAskExitAddresses(device, host); testExitAddressesCode(err) != protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED {
		t.Errorf("three past a bound of two: %v", err)
	}
	failing, err := newExitAddressesComponent(&exitAddressesParts{
		rules:      func() (*bridge.BridgeRules, error) { return testExitAddressesRules(device.sidecarId), nil },
		interfaces: func() ([]netip.Addr, error) { return nil, errors.New("planted: the interfaces do not read") },
		public:     func(ctx context.Context) (netip.Addr, error) { return netip.MustParseAddr("203.0.113.7"), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failing.interfaceAddresses(); testExitAddressesCode(err) != protocol.ErrorCode_ERR_UNAVAILABLE {
		t.Errorf("interfaces that do not read: %v", err)
	}
}

// The public address: kept PublicAddressMaxAge and asked again after; a failed ask, or an answer that does not read,
// keeps nothing, refuses the ask UNAVAILABLE and has the next ask ask again; and a burst of asks while one is in flight
// takes one GET /hello.
func TestExitAddressesPublicAddressKept(t *testing.T) {
	pair := newTestRpcPair(t)
	device := pair.add(nil, nil)
	host := newTestExitAddressesHost(t, pair, device, nil)
	for range 3 {
		if _, err := testAskExitAddresses(device, host); err != nil {
			t.Fatal(err)
		}
	}
	if count := host.publicCount.Load(); count != 1 {
		t.Errorf("three asks within its age asked %d times", count)
	}
	host.clock.Advance(DefaultExitAddressesSettings().PublicAddressMaxAge)
	host.set(func(host *testExitAddressesHost) { host.public = netip.MustParseAddr("203.0.113.8") })
	addrs, err := testAskExitAddresses(device, host)
	if err != nil || !slices.Contains(addrs, netip.MustParseAddr("203.0.113.8")) || slices.Contains(addrs, netip.MustParseAddr("203.0.113.7")) {
		t.Errorf("past its age, the new address: %v, %v", addrs, err)
	}
	if count := host.publicCount.Load(); count != 2 {
		t.Errorf("past its age asked %d times in all", count)
	}

	host.clock.Advance(DefaultExitAddressesSettings().PublicAddressMaxAge)
	host.set(func(host *testExitAddressesHost) { host.publicErr = errors.New("planted: api did not answer") })
	if _, err := testAskExitAddresses(device, host); testExitAddressesCode(err) != protocol.ErrorCode_ERR_UNAVAILABLE {
		t.Errorf("a public address not known: %v", err)
	}
	host.set(func(host *testExitAddressesHost) { host.publicErr, host.public = nil, netip.Addr{} })
	if _, err := testAskExitAddresses(device, host); testExitAddressesCode(err) != protocol.ErrorCode_ERR_UNAVAILABLE {
		t.Errorf("a public address that does not read: %v", err)
	}
	host.set(func(host *testExitAddressesHost) { host.public = netip.MustParseAddr("203.0.113.9") })
	before := host.publicCount.Load()
	if addrs, err := testAskExitAddresses(device, host); err != nil || !slices.Contains(addrs, netip.MustParseAddr("203.0.113.9")) {
		t.Errorf("after failures, an ask asks again: %v, %v", addrs, err)
	}
	if count := host.publicCount.Load(); count != before+1 {
		t.Errorf("the ask after failures asked %d times", count-before)
	}

	// a burst while one GET /hello is in flight: whichever way the asks interleave, one /hello answers them all
	host.clock.Advance(DefaultExitAddressesSettings().PublicAddressMaxAge)
	entered, release := make(chan struct{}), make(chan struct{})
	host.set(func(host *testExitAddressesHost) {
		host.public, host.publicEntered, host.publicRelease = netip.MustParseAddr("203.0.113.10"), entered, release
	})
	before = host.publicCount.Load()
	answers := make(chan error, 3)
	for range 3 {
		go func() {
			addrs, err := testAskExitAddresses(device, host)
			if err == nil && !slices.Contains(addrs, netip.MustParseAddr("203.0.113.10")) {
				err = errors.New("the burst's answer missed the new address")
			}
			answers <- err
		}()
	}
	testAwait(t, entered, "the burst's GET /hello")
	host.set(func(host *testExitAddressesHost) { host.publicEntered, host.publicRelease = nil, nil })
	close(release)
	for range 3 {
		if err := testAwait(t, answers, "an answer of the burst"); err != nil {
			t.Error(err)
		}
	}
	if count := host.publicCount.Load(); count != before+1 {
		t.Errorf("a burst of three asked %d times", count-before)
	}
}

// The ask rides a data-class contract alone: step 6 refuses it on control, as every request outside the control
// class's fixed set, and drops its result there; no Service-mode source may send either; and a device whose frames
// ride a control contract is refused PERMISSION_DENIED by the exit, its component never asked.
func TestExitAddressesRideTheDataClassAlone(t *testing.T) {
	ask := uint32(protocol.MessageType_EXIT_ADDRESSES)
	result := uint32(protocol.MessageType_EXIT_ADDRESSES_RESULT)
	for _, class := range []connectprotocol.ContractClass{connectprotocol.ContractClass_ContractClassControl, connectprotocol.ContractClass(0)} {
		if verdict := contractClassAdmits(class, ask, 0, true); verdict != contractClassRefuse {
			t.Errorf("an ask on class %v: %v, want refused", class, verdict)
		}
		if verdict := contractClassAdmits(class, result, EnvelopeFlagResponse, true); verdict != contractClassDrop {
			t.Errorf("an answer on class %v: %v, want dropped", class, verdict)
		}
	}
	data := connectprotocol.ContractClass_ContractClassData
	if contractClassAdmits(data, ask, 0, false) != contractClassPass || contractClassAdmits(data, result, EnvelopeFlagResponse, false) != contractClassPass {
		t.Errorf("the ask does not pass on the data class")
	}
	for _, role := range []SubprotocolRole{SubprotocolRoleSidecar, SubprotocolRoleEdge} {
		if serviceMessageAdmits(role, ask, 0) || serviceMessageAdmits(role, result, EnvelopeFlagResponse) {
			t.Errorf("a Service-mode source may send the ask to role %v", role)
		}
	}

	pair := newTestRpcPair(t)
	device := pair.add(nil, nil)
	host := newTestExitAddressesHost(t, pair, device, nil)
	func() {
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		device.contractClass = connectprotocol.ContractClass_ContractClassControl
	}()
	if _, err := testAskExitAddresses(device, host); testExitAddressesCode(err) != protocol.ErrorCode_ERR_PERMISSION_DENIED {
		t.Errorf("an ask on a control contract: %v", err)
	}
	if count := host.publicCount.Load(); count != 0 {
		t.Errorf("an ask on control reached the component")
	}
}

// The device takes an answer only whole and within the wire's rule: an answer naming no public address, past a bound,
// with an address of another length, or that does not read is no answer, and the answer that passes is read with each
// address once.
func TestExitAddressesAnswerHeldToTheRule(t *testing.T) {
	pair := newTestRpcPair(t)
	device := pair.add(nil, nil)
	exit := pair.add(nil, nil)
	answer := make(chan []byte, 1)
	remove, err := exit.subprotocol.Handle(protocol.MessageType_EXIT_ADDRESSES, func(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
		return <-answer, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(result *protocol.ExitAddressesResult) []byte {
		encoded, err := proto.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	tooMany := &protocol.ExitAddressesResult{PublicAddresses: [][]byte{{203, 0, 113, 7}}}
	for range protocol.DefaultExitAddressesWireSettings().InterfaceAddressMaxCount + 1 {
		tooMany.InterfaceAddresses = append(tooMany.InterfaceAddresses, []byte{198, 51, 100, 23})
	}
	cases := []struct {
		name   string
		answer []byte
	}{
		{name: "no public address", answer: marshal(&protocol.ExitAddressesResult{InterfaceAddresses: [][]byte{{198, 51, 100, 23}}})},
		{name: "interface addresses past the bound", answer: marshal(tooMany)},
		{name: "a public address of three bytes", answer: marshal(&protocol.ExitAddressesResult{PublicAddresses: [][]byte{{203, 0, 113}}})},
		{name: "an answer that does not read", answer: []byte{0xff, 0xff, 0xff}},
	}
	for _, c := range cases {
		answer <- c.answer
		if addrs, err := askExitAddresses(context.Background(), device.subprotocol, Id(exit.clientId), time.Second, protocol.DefaultExitAddressesWireSettings()); !errors.Is(err, protocol.ErrExitAddressesInvalid) {
			t.Errorf("%s: %v, %v", c.name, addrs, err)
		}
	}
	answer <- marshal(&protocol.ExitAddressesResult{
		InterfaceAddresses: [][]byte{{203, 0, 113, 7}, {198, 51, 100, 23}},
		PublicAddresses:    [][]byte{{203, 0, 113, 7}},
	})
	addrs, err := askExitAddresses(context.Background(), device.subprotocol, Id(exit.clientId), time.Second, protocol.DefaultExitAddressesWireSettings())
	if err != nil || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.23")}) {
		t.Errorf("the answer that passes, each address once: %v, %v", addrs, err)
	}
	remove()
}

// GET /hello is asked with no token at the api's root, and its client_address read with or without its port, an IPv6
// one bracketed and a v4-mapped one as its IPv4 address; an answer naming none, or one that does not read, is not the
// route's.
func TestExitAddressesHelloAddress(t *testing.T) {
	cases := []struct {
		body string
		want netip.Addr
	}{
		{body: `{"client_address":"203.0.113.7:51234"}`, want: netip.MustParseAddr("203.0.113.7")},
		{body: `{"client_address":"[2001:db8::7]:443"}`, want: netip.MustParseAddr("2001:db8::7")},
		{body: `{"client_address":"::ffff:203.0.113.7"}`, want: netip.MustParseAddr("203.0.113.7")},
		{body: `{"client_address":" 198.51.100.9 ","extender_root_public_keys":["k"]}`, want: netip.MustParseAddr("198.51.100.9")},
	}
	for _, c := range cases {
		transport := answerWith(http.StatusOK, c.body)
		api := newTestSidecarApi(t, transport)
		addr, err := api.helloAddress(context.Background())
		if err != nil || addr != c.want {
			t.Errorf("%s: %v, %v", c.body, addr, err)
			continue
		}
		request, _ := transport.onlyRequest(t)
		if request.Method != http.MethodGet || request.URL.String() != "https://api.example/hello" || request.Header.Get("Authorization") != "" {
			t.Errorf("the request %s %s, authorized %t", request.Method, request.URL, request.Header.Get("Authorization") != "")
		}
	}
	for _, body := range []string{`{}`, `{"client_address":""}`, `{"client_address":"not-an-address"}`, `{"client_address":"[fe80::1%en0]:443"}`} {
		if _, err := newTestSidecarApi(t, answerWith(http.StatusOK, body)).helloAddress(context.Background()); !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("%s: %v", body, err)
		}
	}
	if _, err := newTestSidecarApi(t, answerWith(http.StatusServiceUnavailable, `{}`)).helloAddress(context.Background()); err == nil {
		t.Errorf("a refused hello answered an address")
	}
}

// A Sidecar's parts: the component needs the host's interface addresses; its rules read no compile while no bridge runs;
// and a host's dialer gets no addresses for a link naming no exit, nor on a Sidecar running no generation.
func TestExitAddressesSidecarParts(t *testing.T) {
	sidecar := testComputeSidecar()
	if _, err := sidecar.NewExitAddressesComponent(nil); err == nil {
		t.Errorf("a component with no interface addresses")
	}
	component, err := sidecar.NewExitAddressesComponent(&ExitAddressesArgs{
		InterfaceAddresses: func() ([]netip.Addr, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if component.Name() != exitAddressesComponentName || checkSidecarComponentName(component.Name()) != nil {
		t.Errorf("the component's name %q", component.Name())
	}
	if _, err := sidecar.exitAddressesRules(); err == nil {
		t.Errorf("rules with no bridge")
	}
	settings := DefaultExitAddressesSettings()
	settings.PublicAddressMaxAge = 0
	if _, err := sidecar.NewExitAddressesComponent(&ExitAddressesArgs{Settings: settings, InterfaceAddresses: func() ([]netip.Addr, error) { return nil, nil }}); err == nil {
		t.Errorf("a component with no public address age")
	}
	if _, known := sidecar.SidecarEgressExitAddresses(context.Background(), nil); known {
		t.Errorf("addresses for no link")
	}
	unnamed := &testExitAddressesLink{}
	if _, known := sidecar.SidecarEgressExitAddresses(context.Background(), unnamed); known {
		t.Errorf("addresses for a link naming no exit")
	}
	named := &testExitAddressesLink{exitClientId: NewId(), named: true}
	if _, known := sidecar.SidecarEgressExitAddresses(context.Background(), named); known {
		t.Errorf("addresses on a Sidecar running no generation")
	}
}

// A link that carries nothing and names exitClientId once named.
type testExitAddressesLink struct {
	exitClientId Id
	named        bool
}

func (self *testExitAddressesLink) Source() connect.TransferPath {
	return connect.SourceId(connect.Id(self.exitClientId))
}

func (self *testExitAddressesLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Network
}

func (self *testExitAddressesLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return false
}

func (self *testExitAddressesLink) Exit() (Id, string, bool, <-chan struct{}) {
	return self.exitClientId, "", self.named, make(chan struct{})
}

func (self *testExitAddressesLink) Close() {
}

// An exits dialer whose links name host's client, and whose ExitAddresses asks the link's exit over device's dispatcher,
// as Sidecar.SidecarEgressExitAddresses asks over the running generation's.
type testExitAddressesDialer struct {
	device *testRpcSide
	exitId Id
}

func (self *testExitAddressesDialer) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	return &testExitAddressesLink{exitClientId: self.exitId, named: true}, nil
}

func (self *testExitAddressesDialer) ExitAddresses(ctx context.Context, link SidecarEgressLink) ([]netip.Addr, bool) {
	exitClientId, _, known, _ := link.Exit()
	if !known {
		return nil, false
	}
	settings := DefaultFetchSettings()
	addrs, err := askExitAddresses(ctx, self.device.subprotocol, exitClientId, settings.EgressExitAddressesTimeout, settings.EgressExitAddressesWire)
	return addrs, err == nil
}

// An exits session of the egress, its exit's addresses asked over a real dispatcher of the device's, refuses the
// exit's interface and public addresses for its life and passes every other; and where the exit refuses the ask, the
// session is egress_exit_unknown.
func TestExitAddressesEgressSession(t *testing.T) {
	pair := newTestRpcPair(t)
	device := pair.add(nil, nil)
	host := newTestExitAddressesHost(t, pair, device, nil)
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	egress, err := NewSidecarEgress(&SidecarEgressArgs{
		Links:   testEgressNoLinks{},
		Network: testEgressNoNetwork{},
		ExitDialer: func() SidecarEgressExitDialer {
			return &testExitAddressesDialer{device: device, exitId: Id(host.side.clientId)}
		},
		Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()
	args := &SidecarEgressSessionArgs{Egress: AclComputeEgressExits, Exit: "tag:exit"}
	session, err := egress.Session(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	for _, own := range []string{"198.51.100.23", "2001:db8::23", "203.0.113.7", "::ffff:203.0.113.7"} {
		if _, err := session.Resolve(context.Background(), own); SidecarEgressCodeOf(err) != SidecarEgressCodeAddressRefused {
			t.Errorf("the exit's own %s: %v", own, err)
		}
	}
	if addrs, err := session.Resolve(context.Background(), "203.0.113.70"); err != nil || len(addrs) != 1 {
		t.Errorf("another public address: %v, %v", addrs, err)
	}
	// the answer holds for the session's life: the exit's later address is not this session's
	host.clock.Advance(DefaultExitAddressesSettings().PublicAddressMaxAge)
	host.set(func(host *testExitAddressesHost) { host.public = netip.MustParseAddr("203.0.113.71") })
	if _, err := session.Resolve(context.Background(), "203.0.113.7"); SidecarEgressCodeOf(err) != SidecarEgressCodeAddressRefused {
		t.Errorf("the address answered at open, later: %v", err)
	}
	session.Close()

	host.set(func(host *testExitAddressesHost) { host.rules.Subjects = nil })
	if _, err := egress.Session(context.Background(), args); SidecarEgressCodeOf(err) != SidecarEgressCodeExitUnknown {
		t.Errorf("an exit that refused the ask: %v", err)
	}
}
