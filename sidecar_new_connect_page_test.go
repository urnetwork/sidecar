//go:build !ios_extension && !sidecar_http && !js

// The page Worker's connect parts (sidecar_new_connect_page.go, its overlay and its witness; HARN-M13-03). The client
// generation runs on connect's own platform over a fake carrier, against an in-process platform that echoes the in-band
// auth as the real one does. The overlay's window is the egress's real userspace stack over a test peer, connect's
// LocalUserNat, whose one dial reaches a test harness. HeadCheck runs between two dispatchers.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Bounds every wait in these tests, which only a failure reaches.
const testPageTimeout = 30 * time.Second

// What a test platform saw of one connection.
type testPageUpgrade struct {
	// the upgrade's auth header, which a browser cannot set
	authorization string
	// the first message's Auth
	auth *connectprotocol.Auth
}

// An in-process platform that admits an in-band auth by echoing it.
type testPagePlatform struct {
	url      string
	upgrades chan *testPageUpgrade
}

func newTestPagePlatform(t *testing.T) *testPagePlatform {
	t.Helper()
	platform := &testPagePlatform{upgrades: make(chan *testPageUpgrade, 16)}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrade := &testPageUpgrade{authorization: r.Header.Get("Authorization")}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		_, message, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if decoded, err := connect.DecodeFrame(message); err == nil {
			upgrade.auth, _ = decoded.(*connectprotocol.Auth)
		}
		if err := ws.WriteMessage(websocket.BinaryMessage, message); err != nil {
			return
		}
		platform.upgrades <- upgrade
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(server.CloseClientConnections)
	platform.url = "ws" + strings.TrimPrefix(server.URL, "http")
	return platform
}

// A carrier that opens the test platform whatever url it is asked for, as a browser's does, setting no header.
type testPageCarrier struct {
	platform *testPagePlatform
	asked    chan string
}

func (self *testPageCarrier) DialWebSocket(ctx context.Context, url string) (connect.H1MessageConn, error) {
	select {
	case self.asked <- url:
	default:
	}
	dialer := websocket.Dialer{}
	conn, _, err := dialer.DialContext(ctx, self.platform.url, nil)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// The browser's fetch for these tests: records each request and answers that nothing is found.
type testPageFetch struct {
	stateLock sync.Mutex
	urls      []string
}

func (self *testPageFetch) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.urls = append(self.urls, request.URL.String())
	return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: request}, nil
}

// Settings whose every socket dial is recorded and refused, so a page that fell back to one shows.
func testPageSocketless(settings *SidecarSettings) *testPageDials {
	dials := &testPageDials{}
	settings.Connect.ClientStrategySettings.ConnectSettings.DialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			dials.stateLock.Lock()
			defer dials.stateLock.Unlock()
			dials.addresses = append(dials.addresses, address)
			return nil, errors.New("planted: a page opens no socket")
		},
	}
	return dials
}

type testPageDials struct {
	stateLock sync.Mutex
	addresses []string
}

// The dials of address so far.
func (self *testPageDials) of(address string) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, dialed := range self.addresses {
		if dialed == address {
			count += 1
		}
	}
	return count
}

// A generation on the page's settings opens its client over the carrier at the platform's url, with no auth header and
// its own token in band, and comes online; it opens no socket to the platform, and api goes by the page's fetch.
func TestPageConnectGenerationOverCarrier(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestPagePlatform(t)
	carrier := &testPageCarrier{platform: platform, asked: make(chan string, 16)}
	fetch := &testPageFetch{}
	settings := cheapKeychainSettings()
	dials := testPageSocketless(settings)
	given := settings.Connect
	if err := ApplyPageConnect(settings, carrier, fetch); err != nil {
		t.Fatal(err)
	}
	if given.Platform != nil || given.ClientStrategySettings.WebSocketCarrier != nil {
		t.Error("the caller's own connect settings were changed")
	}
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 1))

	select {
	case asked := <-carrier.asked:
		if asked != settings.PlatformUrl {
			t.Errorf("the carrier was asked for %q", asked)
		}
	case <-time.After(testPageTimeout):
		t.Fatal("the generation asked its carrier for nothing")
	}
	select {
	case upgrade := <-platform.upgrades:
		if upgrade.authorization != "" {
			t.Errorf("the page's upgrade carried an auth header")
		}
		generation, err := running.egressGeneration()
		if err != nil {
			t.Fatal(err)
		}
		if upgrade.auth == nil || upgrade.auth.ByJwt != generation.byJwt || upgrade.auth.ResidentMoveVersion != 0 {
			t.Errorf("the in-band auth is not the generation's own token with no move version")
		}
		// the egress's and the overlay's window clients are minted under this strategy, so they ride the carrier too
		if generation.strategy.WebSocketCarrier() != connect.WebSocketCarrier(carrier) {
			t.Error("the generation's strategy does not carry the page's carrier")
		}
	case <-time.After(testPageTimeout):
		t.Fatal("the platform saw no connection")
	}
	platformHost := strings.TrimPrefix(settings.PlatformUrl, "wss://")
	if count := dials.of(net.JoinHostPort(platformHost, "443")); count != 0 {
		t.Errorf("the page dialed the platform by socket %d times", count)
	}
	if _, err := running.sidecarApi.GetIdentity(t.Context(), NewId(), 0); err == nil {
		t.Fatal("the test's api answered an identity")
	}
	fetch.stateLock.Lock()
	defer fetch.stateLock.Unlock()
	if !slices.ContainsFunc(fetch.urls, func(url string) bool { return strings.HasPrefix(url, settings.ApiUrl+"/sidecar/identity/") }) {
		t.Errorf("api went by the page's fetch to %v", fetch.urls)
	}
}

// The compute service client of a page's Sidecar reaches the broker by the page's fetch, as api goes, never by a
// transport of its own; an app's Sidecar keeps its own, held to §6.9's rule (DESIGN-COMPUTE §7.5; HARN-M13-04).
func TestPageComputeClientGoesByThePageFetch(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestPagePlatform(t)
	carrier := &testPageCarrier{platform: platform, asked: make(chan string, 16)}
	fetch := &testPageFetch{}
	settings := cheapKeychainSettings()
	testPageSocketless(settings)
	settings.Infer.ComputeServiceUrl = "https://compute.page.example"
	if err := ApplyPageConnect(settings, carrier, fetch); err != nil {
		t.Fatal(err)
	}
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	compute, err := running.ComputeServiceClient()
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, settings.Infer.ComputeServiceUrl+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := compute.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	fetch.stateLock.Lock()
	urls := slices.Clone(fetch.urls)
	fetch.stateLock.Unlock()
	if !slices.Contains(urls, settings.Infer.ComputeServiceUrl+"/v1/models") {
		t.Errorf("the broker was not reached by the page's fetch: %v", urls)
	}
	if _, ok := compute.client.Transport.(*serviceTlsTransport); ok {
		t.Error("the page's compute client built a transport of its own")
	}

	appInstance, appEnrollment := newTestEnrolledInstance(t)
	app := newTestRunningSidecar(t, appInstance, &appEnrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	appCompute, err := app.ComputeServiceClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := appCompute.client.Transport.(*serviceTlsTransport); !ok {
		t.Errorf("an app's compute client is not held to §6.9's rule: %T", appCompute.client.Transport)
	}
	if redirect := compute.client.CheckRedirect; redirect == nil || redirect(request, nil) != http.ErrUseLastResponse {
		t.Error("the page's compute client follows a broker's redirect")
	}
}

// Nothing falls back to a socket: a page's platform with no carrier opens no client, and the page's connect client is
// not put in settings without a carrier, without a fetch, or over another platform.
func TestPageConnectRefusesWithoutItsCarrier(t *testing.T) {
	strategy := connect.NewClientStrategy(t.Context(), connect.DefaultClientStrategySettings())
	defer strategy.Close()
	platform := &pageConnectPlatform{apiTransport: &testPageFetch{}}
	if _, err := platform.OpenClient(t.Context(), &SidecarPlatformClientArgs{ClientStrategy: strategy}); !errors.Is(err, ErrPageConnectNoCarrier) {
		t.Errorf("a platform with no carrier: %v", err)
	}
	if _, err := platform.OpenClient(t.Context(), nil); !errors.Is(err, ErrPageConnectNoCarrier) {
		t.Errorf("a platform with no args: %v", err)
	}
	carrier := &testPageCarrier{}
	for name, apply := range map[string]func(settings *SidecarSettings) error{
		"no settings": func(settings *SidecarSettings) error { return ApplyPageConnect(nil, carrier, &testPageFetch{}) },
		"no carrier":  func(settings *SidecarSettings) error { return ApplyPageConnect(settings, nil, &testPageFetch{}) },
		"no fetch":    func(settings *SidecarSettings) error { return ApplyPageConnect(settings, carrier, nil) },
		"a set platform": func(settings *SidecarSettings) error {
			settings.Connect.Platform = newTestSidecarPlatform()
			return ApplyPageConnect(settings, carrier, &testPageFetch{})
		},
	} {
		if err := apply(validSidecarSettings()); !errors.Is(err, ErrPageConnectArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := NewPageConnect(nil); !errors.Is(err, ErrPageConnectArgs) {
		t.Errorf("no args: %v", err)
	}
	if err := (&PageConnectSettings{}).validate(); !errors.Is(err, ErrPageConnectArgs) {
		t.Errorf("settings with no parts: %v", err)
	}
	for name, edit := range map[string]func(settings *PageOverlaySettings){
		"no ports":         func(settings *PageOverlaySettings) { settings.Ports = nil },
		"port 0":           func(settings *PageOverlaySettings) { settings.Ports = []uint16{0} },
		"no windows":       func(settings *PageOverlaySettings) { settings.WindowMaxCount = 0 },
		"no idle time":     func(settings *PageOverlaySettings) { settings.WindowIdleTimeout = 0 },
		"no open time":     func(settings *PageOverlaySettings) { settings.WindowOpenTimeout = 0 },
		"no dial time":     func(settings *PageOverlaySettings) { settings.DialTimeout = 0 },
		"no binding time":  func(settings *PageOverlaySettings) { settings.BindingFetchTimeout = 0 },
		"no compile delay": func(settings *PageOverlaySettings) { settings.CompileDelay = 0 },
		"no delegation":    func(settings *PageOverlaySettings) { settings.WindowDelegationMaxLifetime = 0 },
	} {
		settings := DefaultPageConnectSettings()
		edit(settings.Overlay)
		if err := settings.validate(); !errors.Is(err, ErrPageConnectArgs) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := DefaultPageConnectSettings().validate(); err != nil {
		t.Errorf("the defaults: %v", err)
	}
}

// The page connect parts are one component of their Sidecar, which answers them and the overlay while they stand and
// neither before nor after; a second on one Sidecar is refused.
func TestPageConnectIsAComponentOfItsSidecar(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	if _, err := running.PageOverlay(); !errors.Is(err, ErrPageConnectUnavailable) {
		t.Fatalf("before the parts: %v", err)
	}
	parts, remove, err := NewPageConnect(&PageConnectArgs{Sidecar: running})
	if err != nil {
		t.Fatal(err)
	}
	if running.PageConnect() != parts {
		t.Error("the Sidecar answers other parts")
	}
	if overlay, err := running.PageOverlay(); err != nil || overlay != parts.Overlay() {
		t.Errorf("the overlay: %v", err)
	}
	if _, _, err := NewPageConnect(&PageConnectArgs{Sidecar: running}); err == nil {
		t.Error("a second page connect on one Sidecar")
	}
	// with no link to dial by, every dial is refused
	if _, err := parts.Overlay().DialContext(t.Context(), "tcp", NewId(), netip.MustParseAddrPort("100.64.7.9:22")); !errors.Is(err, ErrPageOverlayUnavailable) {
		t.Errorf("a dial with no link: %v", err)
	}
	remove()
	if _, err := running.PageOverlay(); !errors.Is(err, ErrPageConnectUnavailable) {
		t.Errorf("after the parts: %v", err)
	}
}

// A window's link to a test peer: connect's LocalUserNat as the device's own side, whose every dial the test maps.
type testPagePeerLink struct {
	args     *PageOverlayLinkArgs
	clientId Id
	// names no device
	unnamed bool
	nat     *connect.LocalUserNat
	remove  func()
	closed  chan struct{}
	once    sync.Once
}

func (self *testPagePeerLink) Source() connect.TransferPath {
	return connect.SourceId(connect.Id(self.args.ClientId))
}

func (self *testPagePeerLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Network
}

func (self *testPagePeerLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return self.nat.SendPacket(source, provideMode, packet, timeout)
}

func (self *testPagePeerLink) Exit() (Id, string, bool, <-chan struct{}) {
	if self.unnamed {
		return Id{}, "", false, make(chan struct{})
	}
	return self.clientId, "", true, make(chan struct{})
}

func (self *testPagePeerLink) Close() {
	self.once.Do(func() {
		close(self.closed)
		self.remove()
		self.nat.Close()
	})
}

// The links to the test's peers.
type testPagePeerLinks struct {
	dedicated bool
	t         *testing.T
	// what a device's side dials, by the address the page dialed
	route func(ctx context.Context, network string, address string) (net.Conn, error)

	stateLock sync.Mutex
	opened    []*testPagePeerLink
	// moves at each link opened
	openedCount *MonitorValue[int]
	refuse      error
	// links name no device while set
	unnamed bool
}

func (self *testPagePeerLinks) OpenLink(ctx context.Context, args *PageOverlayLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refuse != nil {
		return nil, self.refuse
	}
	settings := connect.DefaultLocalUserNatSettings()
	tcpSettings := *settings.TcpBufferSettings
	tcpSettings.DialContextSettings = &connect.DialContextSettings{DialContext: self.route}
	settings.TcpBufferSettings = &tcpSettings
	settings.Log = connect.NewNoopLogger()
	clientId, err := IdFromBytes(args.Link.GetTargetClientId())
	if err != nil {
		return nil, err
	}
	link := &testPagePeerLink{
		args:     args,
		clientId: clientId,
		nat:      connect.NewLocalUserNat(ctx, "test peer", settings),
		closed:   make(chan struct{}),
	}
	link.unnamed = self.unnamed
	link.remove = link.nat.AddReceivePacketCallback(receive)
	self.opened = append(self.opened, link)
	self.openedCount.Set(len(self.opened))
	return link, nil
}

// Waits until count links have opened, or fails past a bound only a failure reaches.
func (self *testPagePeerLinks) awaitOpened(count int) {
	self.t.Helper()
	deadline := time.After(testPageTimeout)
	for {
		opened, changed := self.openedCount.Get()
		if count <= opened {
			return
		}
		select {
		case <-changed:
		case <-deadline:
			self.t.Fatalf("%d links opened, want %d", opened, count)
		}
	}
}

// The links opened so far.
func (self *testPagePeerLinks) all() []*testPagePeerLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.opened)
}

// The network as the overlay reads it: rules the test sets, an identity and a generation.
type testPageOverlayNetwork struct {
	identity      *SidecarIdentity
	identityKey   ed25519.PrivateKey
	generationCtx context.Context

	stateLock sync.Mutex
	links     []*bridge.BridgeRuleEntry
	dedicated []*bridge.BridgeRuleEntry
	targets   []Id
	names     map[string]uint32
	err       error
	changed   []func()
}

// Sets the rules and tells the overlay they changed.
func (self *testPageOverlayNetwork) set(entries []*bridge.BridgeRuleEntry, targets []Id, err error) {
	changed := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.links, self.targets, self.err = entries, targets, err
		return slices.Clone(self.changed)
	}()
	for _, callback := range changed {
		if callback != nil {
			callback()
		}
	}
}

func (self *testPageOverlayNetwork) Identity() *SidecarIdentity {
	return self.identity
}

func (self *testPageOverlayNetwork) Generation() (*pageOverlayGeneration, error) {
	return &pageOverlayGeneration{ctx: self.generationCtx, clientId: self.identity.ClientId}, nil
}

func (self *testPageOverlayNetwork) Compile(ctx context.Context, sidecarId Id) (*BridgeCompiled, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return nil, self.err
	}
	rules, err := proto.Marshal(&bridge.BridgeRules{Entries: self.links, HarnessTargets: self.dedicated, Block: &bridge.BridgeIpv4Prefix{Address: 0x64400000, Length: 16}})
	if err != nil {
		return nil, err
	}
	return &BridgeCompiled{State: &bridge.BridgeState{Rules: rules, Names: self.names}, LinkTargets: slices.Clone(self.targets)}, nil
}

func (self *testPageOverlayNetwork) Binding(ctx context.Context, sidecarId Id, clientId Id) ([]byte, error) {
	return []byte("a binding"), nil
}

func (self *testPageOverlayNetwork) Sign(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
	return &bridge.Signed{
		Body:      bytes.Clone(body),
		SignerId:  self.identity.SidecarId.Bytes(),
		Signature: testIdentitySign(self.identityKey, purpose, signedType, body),
		Type:      uint32(signedType),
	}, nil
}

func (self *testPageOverlayNetwork) AddChangeCallback(changed func()) (func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	index := len(self.changed)
	self.changed = append(self.changed, changed)
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.changed[index] = nil
	}, nil
}

// A test harness's device and the world an overlay reaches it in.
type testPageOverlayWorld struct {
	t       *testing.T
	clock   *testEnvelopeClock
	network *testPageOverlayNetwork
	links   *testPagePeerLinks
	overlay *PageOverlay
	// the harness's device, its overlay address and the link the rules give it
	peerId  Id
	address netip.AddrPort
	link    *bridge.BridgeRuleLink
	// ends the client generation
	endGeneration context.CancelFunc
	// every address the peer's side dialed
	dialed chan string
}

// The test harness's address, in shared address space as an overlay block is.
var testPageHarnessAddress = netip.MustParseAddrPort("100.64.7.9:22")

// A /32 entry for address, linked by links.
func testPageEntry(address netip.Addr, links ...*bridge.BridgeRuleLink) *bridge.BridgeRuleEntry {
	octets := address.As4()
	return &bridge.BridgeRuleEntry{
		Prefix: &bridge.BridgeIpv4Prefix{Address: uint32(octets[0])<<24 | uint32(octets[1])<<16 | uint32(octets[2])<<8 | uint32(octets[3]), Length: 32},
		Kind:   bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_LINK,
		Links:  links,
	}
}

func newTestPageOverlayWorld(t *testing.T, edit func(settings *PageOverlaySettings)) *testPageOverlayWorld {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				// the harness answers what it is sent, so a byte both ways shows
				io.Copy(conn, conn)
			}()
		}
	}()
	identityKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	generationCtx, endGeneration := context.WithCancel(t.Context())
	t.Cleanup(endGeneration)
	peerId := NewId()
	link := &bridge.BridgeRuleLink{
		TargetClientId:          NewId().Bytes(),
		TargetSidecarId:         peerId.Bytes(),
		TargetIdentityKeySha256: bytes.Repeat([]byte{9}, bridge.SigningKeyHashSize),
	}
	world := &testPageOverlayWorld{
		t:             t,
		clock:         newTestEnvelopeClock(),
		peerId:        peerId,
		address:       testPageHarnessAddress,
		link:          link,
		endGeneration: endGeneration,
		dialed:        make(chan string, 16),
	}
	world.clock.firesWaits = true
	world.network = &testPageOverlayNetwork{
		identity: &SidecarIdentity{
			NetworkId: NewId(), SidecarId: NewId(), ClientId: NewId(),
			IdentityPublicKey: testIdentityPublicKey(identityKey),
		},
		identityKey:   identityKey,
		generationCtx: generationCtx,
	}
	world.network.set([]*bridge.BridgeRuleEntry{testPageEntry(world.address.Addr(), link)}, []Id{peerId}, nil)
	world.links = &testPagePeerLinks{t: t, openedCount: NewMonitorValue(0), route: func(ctx context.Context, network string, address string) (net.Conn, error) {
		world.dialed <- address
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", listener.Addr().String())
	}}
	settings := DefaultPageOverlaySettings()
	if edit != nil {
		edit(settings)
	}
	sidecarSettings := DefaultSidecarSettings()
	sidecarSettings.Clock = world.clock
	sidecarSettings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, sidecarSettings)
	overlay, err := newPageOverlay(t.Context(), running, world.network, world.links, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(overlay.close)
	world.overlay = overlay
	return world
}

// A connection to the world's harness, or a test failure.
func (self *testPageOverlayWorld) dial() net.Conn {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), testPageTimeout)
	defer cancel()
	conn, err := self.overlay.DialContext(ctx, "tcp", self.peerId, self.address)
	if err != nil {
		self.t.Fatal(err)
	}
	return conn
}

// Waits until value reaches what want takes, or fails past a bound only a failure reaches.
func awaitTestPage[T comparable](t *testing.T, what string, value *MonitorValue[T], want func(value T) bool) {
	t.Helper()
	deadline := time.After(testPageTimeout)
	for {
		current, changed := value.Get()
		if want(current) {
			return
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("%s stays at %v", what, current)
		}
	}
}

// Waits until the overlay holds count windows.
func (self *testPageOverlayWorld) awaitWindows(count int) {
	self.t.Helper()
	awaitTestPage(self.t, "the window count", self.overlay.openCount, func(openCount int) bool { return openCount == count })
}

// Runs change, and has the overlay hold its windows to the rules as change left them: its watch sets its wait after the
// change, the clock reaches it, and the check it runs has finished.
func (self *testPageOverlayWorld) recheck(change func()) {
	self.t.Helper()
	waitCount := self.clock.waitCount.Value()
	checkCount := self.overlay.checkCount.Value()
	change()
	delay := DefaultPageOverlaySettings().CompileDelay
	self.clock.awaitWaitDue(waitCount, self.clock.Now().Add(delay))
	self.clock.Advance(delay)
	awaitTestPage(self.t, "the check count", self.overlay.checkCount, func(count uint64) bool { return checkCount < count })
}

// A connection to the world's harness in a window the overlay has just opened, whose own first check has run.
func (self *testPageOverlayWorld) open() net.Conn {
	self.t.Helper()
	var conn net.Conn
	self.recheck(func() { conn = self.dial() })
	return conn
}

// The dial reaches the harness at its overlay address through the page's link to that device, bytes cross both ways, and
// a second dial takes the same window. The link is the device's, under the page's own client and generation.
func TestPageOverlayDialReachesAHarness(t *testing.T) {
	world := newTestPageOverlayWorld(t, nil)
	conn := world.dial()
	defer conn.Close()
	sent := []byte("SSH-2.0-page\r\n")
	if _, err := conn.Write(sent); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, len(sent))
	conn.SetReadDeadline(time.Now().Add(testPageTimeout))
	if _, err := io.ReadFull(conn, received); err != nil || !bytes.Equal(received, sent) {
		t.Fatalf("the harness answered %q: %v", received, err)
	}
	select {
	case address := <-world.dialed:
		if address != world.address.String() {
			t.Errorf("the device's side dialed %s", address)
		}
	default:
		t.Error("the device's side dialed nothing")
	}
	second := world.dial()
	defer second.Close()
	links := world.links.all()
	if len(links) != 1 {
		t.Fatalf("%d links opened for one device", len(links))
	}
	args := links[0].args
	if args.ClientId != world.network.identity.ClientId || args.SidecarId != world.network.identity.SidecarId ||
		args.NetworkId != world.network.identity.NetworkId || !proto.Equal(args.Link, world.link) {
		t.Errorf("the link was opened for %+v", args)
	}
	if _, err := args.Binding(t.Context(), NewId()); err != nil {
		t.Errorf("the device's binding: %v", err)
	}
}

// What the link asks to have signed is signed for the window's device alone, as this device's WindowDelegation, and
// refused for another device, for a share, past a delegation's longest life, once the rules stop linking the device and
// once the window has ended.
func TestPageOverlaySignsOnlyForItsWindowsDevice(t *testing.T) {
	world := newTestPageOverlayWorld(t, nil)
	conn := world.dial()
	args := world.links.all()[0].args
	request := func() *BridgeDelegationRequest {
		return &BridgeDelegationRequest{
			NetworkId:             args.NetworkId,
			SubjectSidecarId:      args.SidecarId,
			WindowClientId:        NewId(),
			WindowClientPublicKey: bytes.Repeat([]byte{3}, ed25519.PublicKeySize),
			TargetSidecarId:       world.peerId,
			NotAfter:              world.clock.Now().Add(time.Hour),
		}
	}
	signedRequest := request()
	signedBytes, err := args.Sign(signedRequest)
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := bridge.VerifyWindowDelegation(signedBytes, &bridge.WindowDelegationCheck{
		NetworkId:             args.NetworkId.Bytes(),
		WindowClientId:        signedRequest.WindowClientId.Bytes(),
		WindowClientPublicKey: signedRequest.WindowClientPublicKey,
		TargetSidecarId:       world.peerId.Bytes(),
		NowMs:                 world.clock.Now().UnixMilli(),
		IdentityKey: func(sidecarId []byte) (publicKey []byte, ok bool) {
			return world.network.identity.IdentityPublicKey, bytes.Equal(sidecarId, args.SidecarId.Bytes())
		},
	})
	if err != nil || !bytes.Equal(delegation.GetSubjectSidecarId(), args.SidecarId.Bytes()) {
		t.Fatalf("the delegation does not verify: %v", err)
	}
	for name, edit := range map[string]func(request *BridgeDelegationRequest){
		"another device":  func(request *BridgeDelegationRequest) { request.TargetSidecarId = NewId() },
		"a share":         func(request *BridgeDelegationRequest) { request.ShareId = NewId() },
		"another subject": func(request *BridgeDelegationRequest) { request.SubjectSidecarId = NewId() },
		"another network": func(request *BridgeDelegationRequest) { request.NetworkId = NewId() },
		"too long a life": func(request *BridgeDelegationRequest) { request.NotAfter = world.clock.Now().Add(200 * time.Hour) },
		"a past life":     func(request *BridgeDelegationRequest) { request.NotAfter = world.clock.Now() },
	} {
		edited := request()
		edit(edited)
		if _, err := args.Sign(edited); !errors.Is(err, ErrBridgeDelegationRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := args.Sign(nil); !errors.Is(err, ErrBridgeDelegationRefused) {
		t.Errorf("no request: %v", err)
	}
	// the rules stop linking the device, before the watch has read them
	func() {
		world.network.stateLock.Lock()
		defer world.network.stateLock.Unlock()
		world.network.links = nil
	}()
	if _, err := args.Sign(request()); !errors.Is(err, ErrBridgeDelegationRefused) {
		t.Errorf("a device the rules no longer link: %v", err)
	}
	conn.Close()
	world.endGeneration()
	world.awaitWindows(0)
	world.network.set([]*bridge.BridgeRuleEntry{testPageEntry(world.address.Addr(), world.link)}, []Id{world.peerId}, nil)
	if _, err := args.Sign(request()); !errors.Is(err, ErrBridgeDelegationRefused) {
		t.Errorf("a window that has ended: %v", err)
	}
	if _, err := args.Binding(t.Context(), NewId()); !errors.Is(err, ErrPageOverlayUnavailable) {
		t.Errorf("a binding for a window that has ended: %v", err)
	}
}

// Every dial the rules do not let this device make is refused before any link opens: another port, protocol or family,
// this device itself, an address with no entry, one linked to another device, a route's, a share's or a draining link,
// an unassigned address, and everything while the rules are not known.
func TestPageOverlayRefusals(t *testing.T) {
	world := newTestPageOverlayWorld(t, nil)
	for _, c := range []struct {
		name      string
		network   string
		sidecarId Id
		address   string
	}{
		{name: "udp", network: "udp", sidecarId: world.peerId, address: "100.64.7.9:22"},
		{name: "another port", network: "tcp", sidecarId: world.peerId, address: "100.64.7.9:8022"},
		{name: "ipv6", network: "tcp", sidecarId: world.peerId, address: "[2001:db8::9]:22"},
		{name: "no device", network: "tcp", sidecarId: Id{}, address: "100.64.7.9:22"},
		{name: "this device itself", network: "tcp", sidecarId: world.network.identity.SidecarId, address: "100.64.7.9:22"},
		{name: "an address with no entry", network: "tcp", sidecarId: world.peerId, address: "100.64.7.10:22"},
		{name: "another device's address", network: "tcp", sidecarId: NewId(), address: "100.64.7.9:22"},
	} {
		if _, err := world.overlay.DialContext(t.Context(), c.network, c.sidecarId, netip.MustParseAddrPort(c.address)); !errors.Is(err, ErrPageOverlayRefused) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for name, edit := range map[string]func(entry *bridge.BridgeRuleEntry){
		"a route's link":  func(entry *bridge.BridgeRuleEntry) { entry.Links[0].RuleId = []byte("route") },
		"a share's link":  func(entry *bridge.BridgeRuleEntry) { entry.Links[0].ShareId = NewId().Bytes() },
		"a draining link": func(entry *bridge.BridgeRuleEntry) { entry.Links[0].DrainingSince = 1 },
		"a second device": func(entry *bridge.BridgeRuleEntry) {
			entry.Links = append(entry.Links, &bridge.BridgeRuleLink{TargetSidecarId: NewId().Bytes()})
		},
		"no link": func(entry *bridge.BridgeRuleEntry) { entry.Links = nil },
		"unassigned": func(entry *bridge.BridgeRuleEntry) {
			entry.Kind = bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED
		},
		"a subnet's address": func(entry *bridge.BridgeRuleEntry) { entry.Prefix.Length = 24 },
	} {
		entry := testPageEntry(world.address.Addr(), proto.Clone(world.link).(*bridge.BridgeRuleLink))
		edit(entry)
		world.network.set([]*bridge.BridgeRuleEntry{entry}, []Id{world.peerId}, nil)
		if _, err := world.overlay.DialContext(t.Context(), "tcp", world.peerId, world.address); !errors.Is(err, ErrPageOverlayRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	world.network.set(nil, nil, errors.New("planted: the rules are not known"))
	if _, err := world.overlay.DialContext(t.Context(), "tcp", world.peerId, world.address); !errors.Is(err, ErrPageOverlayUnavailable) {
		t.Errorf("rules not known: %v", err)
	}
	if links := world.links.all(); len(links) != 0 {
		t.Errorf("%d links opened for refused dials", len(links))
	}
	// a link that does not open refuses its dial, and leaves nothing open
	world.network.set([]*bridge.BridgeRuleEntry{testPageEntry(world.address.Addr(), world.link)}, []Id{world.peerId}, nil)
	world.links.stateLock.Lock()
	world.links.refuse = errors.New("planted: no link")
	world.links.stateLock.Unlock()
	if _, err := world.overlay.DialContext(t.Context(), "tcp", world.peerId, world.address); !errors.Is(err, ErrPageOverlayUnavailable) {
		t.Errorf("a link that does not open: %v", err)
	}
	world.awaitWindows(0)
}

// A window ends, with every connection in it, when the rules stop linking its device, when they link its address to
// another client, when they are not known, and when its client generation ends; a later dial is judged anew.
func TestPageOverlayWindowEndsWithItsRules(t *testing.T) {
	standing := func(world *testPageOverlayWorld) []*bridge.BridgeRuleEntry {
		return []*bridge.BridgeRuleEntry{testPageEntry(world.address.Addr(), world.link)}
	}
	for name, end := range map[string]func(world *testPageOverlayWorld){
		"the device unlinked": func(world *testPageOverlayWorld) {
			world.recheck(func() { world.network.set(nil, nil, nil) })
		},
		"another client": func(world *testPageOverlayWorld) {
			moved := proto.Clone(world.link).(*bridge.BridgeRuleLink)
			moved.TargetClientId = NewId().Bytes()
			world.recheck(func() {
				world.network.set([]*bridge.BridgeRuleEntry{testPageEntry(world.address.Addr(), moved)}, []Id{world.peerId}, nil)
			})
		},
		"rules not known": func(world *testPageOverlayWorld) {
			world.recheck(func() { world.network.set(nil, nil, errors.New("planted")) })
		},
		"the generation end": func(world *testPageOverlayWorld) { world.endGeneration() },
	} {
		world := newTestPageOverlayWorld(t, nil)
		conn := world.open()
		link := world.links.all()[0]
		// a change that leaves the rules as they were ends nothing
		world.recheck(func() { world.network.set(standing(world), []Id{world.peerId}, nil) })
		if count := world.overlay.openCount.Value(); count != 1 {
			t.Errorf("%s: %d windows, ended by rules that still link it", name, count)
		}
		if _, err := conn.Write([]byte("still here")); err != nil {
			t.Errorf("%s: a connection ended by rules that still link it: %v", name, err)
		}
		end(world)
		world.awaitWindows(0)
		select {
		case <-link.closed:
		case <-time.After(testPageTimeout):
			t.Errorf("%s: the window's link stands", name)
		}
		conn.SetReadDeadline(time.Now().Add(testPageTimeout))
		if _, err := io.ReadAll(conn); err == nil {
			// the echo of what was written may arrive first; the end is what must
			if _, err := conn.Write([]byte("more")); err == nil {
				t.Errorf("%s: the connection outlived its window", name)
			}
		}
		conn.Close()
	}
}

// A window with no connection closes once idle, and not before; one with a connection stays however long; and at
// WindowMaxCount a dial to another device takes an idle window's place, or is refused as busy.
func TestPageOverlayWindowIdleAndBound(t *testing.T) {
	world := newTestPageOverlayWorld(t, func(settings *PageOverlaySettings) {
		settings.WindowMaxCount = 1
	})
	conn := world.dial()
	world.clock.Advance(time.Hour)
	if count := world.overlay.openCount.Value(); count != 1 {
		t.Fatalf("%d windows while one connection stands", count)
	}
	otherId := NewId()
	otherAddress := netip.MustParseAddrPort("100.64.7.11:22")
	otherLink := proto.Clone(world.link).(*bridge.BridgeRuleLink)
	otherLink.TargetSidecarId = otherId.Bytes()
	otherLink.TargetClientId = NewId().Bytes()
	world.network.set([]*bridge.BridgeRuleEntry{
		testPageEntry(world.address.Addr(), world.link), testPageEntry(otherAddress.Addr(), otherLink),
	}, []Id{world.peerId, otherId}, nil)
	if _, err := world.overlay.DialContext(t.Context(), "tcp", otherId, otherAddress); !errors.Is(err, ErrPageOverlayBusy) {
		t.Fatalf("a dial past the bound: %v", err)
	}
	conn.Close()
	conn.Close()
	other, err := world.overlay.DialContext(t.Context(), "tcp", otherId, otherAddress)
	if err != nil {
		t.Fatalf("a dial once a window idles: %v", err)
	}
	if count := world.overlay.openCount.Value(); count != 1 {
		t.Errorf("%d windows, over the bound", count)
	}
	other.Close()
	world.clock.Advance(DefaultPageOverlaySettings().WindowIdleTimeout / 2)
	if count := world.overlay.openCount.Value(); count != 1 {
		t.Errorf("%d windows before the idle time", count)
	}
	world.clock.Advance(DefaultPageOverlaySettings().WindowIdleTimeout)
	world.awaitWindows(0)
}

// Closing the overlay ends its windows before it returns: the link of an open one has closed, a window still opening has
// ended, and every later dial is refused.
func TestPageOverlayCloseEndsItsWindows(t *testing.T) {
	world := newTestPageOverlayWorld(t, nil)
	conn := world.dial()
	defer conn.Close()
	world.overlay.close()
	select {
	case <-world.links.all()[0].closed:
	default:
		t.Error("an open window's link outlived the overlay")
	}
	if count := world.overlay.openCount.Value(); count != 0 {
		t.Errorf("%d windows after the overlay closed", count)
	}
	if _, err := world.overlay.DialContext(t.Context(), "tcp", world.peerId, world.address); !errors.Is(err, ErrPageOverlayUnavailable) {
		t.Errorf("a dial after the overlay closed: %v", err)
	}

	// a window whose link never names its device stays opening until the overlay ends it
	opening := newTestPageOverlayWorld(t, nil)
	opening.links.unnamed = true
	dialed := make(chan error, 1)
	go func() {
		_, err := opening.overlay.DialContext(t.Context(), "tcp", opening.peerId, opening.address)
		dialed <- err
	}()
	opening.links.awaitOpened(1)
	opening.overlay.close()
	select {
	case err := <-dialed:
		if !errors.Is(err, ErrPageOverlayUnavailable) {
			t.Errorf("a dial the overlay's close ended: %v", err)
		}
	case <-time.After(testPageTimeout):
		t.Fatal("a window still opening outlived the overlay")
	}
	select {
	case <-opening.links.all()[0].closed:
	default:
		t.Error("an opening window's link outlived the overlay")
	}
}

// The page's HeadCheck on one generation: it answers a peer's exchange with its own pin, both sides are witnessed, and
// Status shows when. With no state of its own it answers none and witnesses nothing; and it leaves with its generation.
func TestPageHeadCheckReplies(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	peer := world.add(testMainChain, 10, nil)

	// the page's own side: a dispatcher, and HeadCheck joined to it by the page's witness
	identity := newTestRpcIdentity()
	world.pair.authority.admit(identity.sidecarId, identity.identitySeed, nil)
	pageSide := world.pair.add(identity, nil)
	source := newTestHeadCheckSourceDevice(identity.sidecarId, world.pair.networkId, world.api, testMainChain, 10)
	source.setPeer(peer.sidecarId, HeadCheckPeer{Admitted: true})
	peer.source.setPeer(identity.sidecarId, HeadCheckPeer{Admitted: true})
	world.sides = append(world.sides, &testHeadCheckSide{testRpcSide: pageSide, source: source, alarmEvents: make(chan SidecarEvent, 64)})

	instance, _ := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Clock = pageSide.clock
	running := newSidecarBase(&testSidecarHost{}, settings)
	running.instance = instance
	var stands HeadCheckAuthSource
	sources := &pageWitnessSources{
		auth:      func() HeadCheckAuthSource { return stands },
		gens:      func() HeadCheckGenSource { return source },
		groups:    func() HeadCheckGroupSource { return source },
		refs:      func() HeadCheckRefSource { return source },
		state:     func() *ConfigState { return nil },
		peer:      source.HeadCheckPeer,
		groupRepo: func(groupId Id) (Id, bool) { return Id{}, false },
		fork:      func() *HeadFork { return nil },
	}
	witness := newPageWitness(t.Context(), running, sources, DefaultPageWitnessSettings())
	t.Cleanup(witness.close)
	generationCtx, endGeneration := context.WithCancel(t.Context())
	env := &SidecarEnv{
		Ctx:         generationCtx,
		Identity:    &SidecarIdentity{NetworkId: world.pair.networkId, SidecarId: identity.sidecarId},
		Subprotocol: pageSide.subprotocol,
		SidecarApi:  &SidecarApi{},
	}
	if err := witness.attach(env); err != nil {
		t.Fatal(err)
	}

	// no state stands on the page: the peer's check is refused and witnesses nothing, on either side
	if witnessed, err := peer.subprotocol.HeadCheckNow(t.Context(), Id(pageSide.clientId)); err == nil || witnessed {
		t.Errorf("a page with no state answered: witnessed %t", witnessed)
	}
	if at := witness.WitnessedAt(); !at.IsZero() {
		t.Errorf("a page with no state was witnessed at %s", at)
	}

	stands = source
	witnessed, err := peer.subprotocol.HeadCheckNow(t.Context(), Id(pageSide.clientId))
	if err != nil || !witnessed {
		t.Fatalf("the page's reply: witnessed %t: %v", witnessed, err)
	}
	transport := pageSide.subprotocol.headCheck.Load()
	if transport == nil {
		t.Fatal("no HeadCheck on the page's dispatcher")
	}
	waitCtx, cancelWait := context.WithTimeout(t.Context(), testPageTimeout)
	defer cancelWait()
	for witness.WitnessedAt().IsZero() {
		_, changed := transport.exchangeCount.Get()
		if !witness.WitnessedAt().IsZero() {
			break
		}
		select {
		case <-changed:
		case <-waitCtx.Done():
			t.Fatal("the page's view is not witnessed")
		}
	}
	status := SidecarStatus{}
	running.fillHeadCheckStatus(&status)
	if status.WitnessedAt != pageSide.clock.Now() {
		t.Errorf("Status shows witnessed_at %s", status.WitnessedAt)
	}

	// a generation of another identity gets no HeadCheck
	other := *env
	other.Identity = &SidecarIdentity{NetworkId: world.pair.networkId, SidecarId: NewId()}
	if err := witness.attach(&other); !errors.Is(err, ErrPageConnectArgs) {
		t.Errorf("a generation of another identity: %v", err)
	}
	endGeneration()
	awaitTestPage(t, "the generations joined", witness.joinedCount, func(count int) bool { return count == 0 })
	if pageSide.subprotocol.headCheck.Load() != nil {
		t.Error("HeadCheck outlived its generation")
	}
	// turned off, a generation joins none
	off := newPageWitness(t.Context(), running, sources, &PageWitnessSettings{Enabled: false})
	defer off.close()
	if err := off.attach(env); err != nil || pageSide.subprotocol.headCheck.Load() != nil {
		t.Errorf("a witness turned off joined a generation: %v", err)
	}
}

// The installed HeadCheck state's stops reach what the member replica asks: a fork stops sealing in shared groups, and a
// host that installs none stops nothing.
func TestPageWitnessStopsSealing(t *testing.T) {
	sidecarSettings := DefaultSidecarSettings()
	sidecarSettings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, sidecarSettings)
	groupId := NewId()
	if err := running.headSealAllowed(groupId); err != nil {
		t.Errorf("with no HeadCheck: %v", err)
	}
	running.reportHeadFork(HeadFork{Kind: HeadForkAuth})
	instance, enrollment := newTestEnrolledInstance(t)
	running.instance = instance
	sources := &pageWitnessSources{
		auth:      func() HeadCheckAuthSource { return nil },
		gens:      func() HeadCheckGenSource { return nil },
		groups:    func() HeadCheckGroupSource { return nil },
		refs:      func() HeadCheckRefSource { return nil },
		state:     func() *ConfigState { return nil },
		peer:      func(sidecarId Id) HeadCheckPeer { return HeadCheckPeer{} },
		groupRepo: func(groupId Id) (Id, bool) { return Id{}, false },
		fork:      func() *HeadFork { return nil },
	}
	witness := newPageWitness(t.Context(), running, sources, DefaultPageWitnessSettings())
	if _, err := witness.stopState(&SidecarEnv{Identity: &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}}, StorageStoreRef{}); err != nil {
		t.Fatal(err)
	}
	if err := running.headSealAllowed(groupId); err != nil {
		t.Errorf("before a fork: %v", err)
	}
	running.reportHeadFork(HeadFork{Kind: HeadForkAuth, Local: []byte("local"), Remote: []byte("remote")})
	if err := running.headSealAllowed(groupId); !errors.Is(err, ErrHeadStop) {
		t.Errorf("after a fork: %v", err)
	}
	// with none standing every source answers nothing
	if sources.Pin() != nil || sources.Vetoes() != nil || sources.GenHeads(NewId()) != nil || sources.GroupHeads(NewId()) != nil || sources.RefHeads(NewId()) != nil {
		t.Error("a page with no replica answered a pin")
	}
	if own, peers := sources.VetoOrigins(); own != nil || peers != nil {
		t.Error("a page with no replica answered a veto")
	}
	witness.close()
	if err := running.headSealAllowed(groupId); err != nil {
		t.Errorf("after the witness: %v", err)
	}
	// a fork the follower held before the state started stops sealing from its start
	other, otherEnrollment := newTestEnrolledInstance(t)
	running.instance = other
	sources.fork = func() *HeadFork {
		return &HeadFork{Kind: HeadForkAuth, Local: []byte("local"), Remote: []byte("remote")}
	}
	held := newPageWitness(t.Context(), running, sources, DefaultPageWitnessSettings())
	defer held.close()
	if _, err := held.stopState(&SidecarEnv{Identity: &SidecarIdentity{NetworkId: otherEnrollment.networkId, SidecarId: otherEnrollment.sidecarId}}, StorageStoreRef{}); err != nil {
		t.Fatal(err)
	}
	if err := running.headSealAllowed(groupId); !errors.Is(err, ErrHeadStop) {
		t.Errorf("a fork held from before: %v", err)
	}
	if _, err := witness.stopState(&SidecarEnv{Identity: &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}}, StorageStoreRef{}); !errors.Is(err, ErrSidecarClosed) {
		t.Errorf("a closed witness: %v", err)
	}
}

// HeadCheck's reads wait for no replica: with the Sidecar's replica lock held, as it is for as long as a replica takes to
// open or to close, each read still answers.
func TestPageWitnessReadsTakeNoReplicaLock(t *testing.T) {
	sidecarSettings := DefaultSidecarSettings()
	sidecarSettings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, sidecarSettings)
	sources := newPageWitnessSources(running)
	running.memberReplicaLock.Lock()
	defer running.memberReplicaLock.Unlock()
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		sources.Pin()
		sources.Vetoes()
		sources.GenHeads(NewId())
		sources.GroupHeads(NewId())
		sources.RefHeads(NewId())
		sources.HeadCheckPeer(NewId())
		sources.groupRepo(NewId())
		sources.fork()
		running.headSealAllowed(NewId())
		running.reportHeadFork(HeadFork{Kind: HeadForkAuth})
	}()
	select {
	case <-answered:
	case <-time.After(testPageTimeout):
		t.Fatal("a HeadCheck read waits for the replica lock")
	}
}

// HeadCheck's peers, rounds and shared groups come from the page's newest state: a device the state never admitted counts
// for nothing, a revoked one as revoked; the rounds name every other standing device, this member's own apart from
// others'; and a repo another member's device reads is shared.
func TestPageWitnessReadsTheState(t *testing.T) {
	net := newTestConfigNet(t)
	memberDevice := net.device("second owner device", net.ownerMemberId)
	net.admitDevice(net.owner, memberDevice, 0)
	otherDevice := net.admitMemberDevice("another")
	revoked := net.device("revoked device", net.ownerMemberId)
	net.admitDevice(net.owner, revoked, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(revoked, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	state := net.log.State()

	if peer := pageWitnessPeer(state, memberDevice.sidecarId); !peer.Admitted || peer.Revoked || peer.Parked || peer.Suspended {
		t.Errorf("a standing device reads as %+v", peer)
	}
	if peer := pageWitnessPeer(state, revoked.sidecarId); !peer.Admitted || !peer.Revoked {
		t.Errorf("a revoked device reads as %+v", peer)
	}
	if peer := pageWitnessPeer(state, NewId()); peer.Admitted {
		t.Errorf("a device never admitted reads as %+v", peer)
	}
	if peer := pageWitnessPeer(nil, memberDevice.sidecarId); peer.Admitted {
		t.Errorf("with no state a device reads as %+v", peer)
	}
	if candidates := pageWitnessCandidates(nil, net.owner.sidecarId); len(candidates) != 0 {
		t.Errorf("with no state the rounds name %+v", candidates)
	}
	own := map[Id]bool{}
	for _, candidate := range pageWitnessCandidates(state, net.owner.sidecarId) {
		own[candidate.SidecarId] = candidate.Own
	}
	if len(own) != 2 || !own[memberDevice.sidecarId] || own[otherDevice.sidecarId] {
		t.Errorf("the rounds name %v", own)
	}
	if _, named := own[net.owner.sidecarId]; named {
		t.Error("the rounds name this device")
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	if !pageWitnessShared(state, net.owner.sidecarId, configRepoId, true) {
		t.Error("the config repo, which another member's device reads, is not shared")
	}
	for _, c := range []struct {
		name      string
		state     *ConfigState
		selfId    Id
		repoKnown bool
	}{
		{name: "no state", state: nil, selfId: net.owner.sidecarId, repoKnown: true},
		{name: "a group of no repo", state: state, selfId: net.owner.sidecarId, repoKnown: false},
		{name: "a device of no member", state: state, selfId: NewId(), repoKnown: true},
	} {
		if !pageWitnessShared(c.state, c.selfId, NewId(), c.repoKnown) {
			t.Errorf("%s reads as this member's own", c.name)
		}
	}
	// a repo nobody else reads is this member's own
	if pageWitnessShared(state, net.owner.sidecarId, NewId(), true) {
		t.Error("a repo no one reads is shared")
	}
}

// Which device a wake is asked for: this member's own standing ones, and never this device, another member's, a revoked
// one, one the state doesn't hold, or an indexer, which is an always-on daemon.
func TestPageWitnessNamesAPhoneThatMaySleep(t *testing.T) {
	net := newTestConfigNet(t)
	phone := net.device("phone", net.ownerMemberId)
	net.admitDevice(net.owner, phone, 0)
	daemon := net.device("always-on daemon", net.ownerMemberId)
	net.admitDevice(net.owner, daemon, 0)
	otherDevice := net.admitMemberDevice("another")
	revoked := net.device("revoked device", net.ownerMemberId)
	net.admitDevice(net.owner, revoked, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(revoked, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if !pageWitnessMaySleep(net.log.State(), net.owner.sidecarId, daemon.sidecarId) {
		t.Error("a device that is no indexer yet is left asleep")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(daemon, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, false))
	state := net.log.State()
	for _, c := range []struct {
		name      string
		state     *ConfigState
		sidecarId Id
		want      bool
	}{
		{name: "the member's phone", state: state, sidecarId: phone.sidecarId, want: true},
		{name: "this device", state: state, sidecarId: net.owner.sidecarId},
		{name: "the indexer", state: state, sidecarId: daemon.sidecarId},
		{name: "another member's device", state: state, sidecarId: otherDevice.sidecarId},
		{name: "a revoked device", state: state, sidecarId: revoked.sidecarId},
		{name: "a device never admitted", state: state, sidecarId: NewId()},
		{name: "no state", state: nil, sidecarId: phone.sidecarId},
	} {
		if got := pageWitnessMaySleep(c.state, net.owner.sidecarId, c.sidecarId); got != c.want {
			t.Errorf("%s: a wake asked for %v", c.name, got)
		}
	}
}
