//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The enclave leg's way out (fetch_enclave.go; FETCH-M14-01): on an enclave's daemon a fetch leaves under the
// enclave's own mode whatever the policy's fetch object says of egress, auto and exits through the Sidecar's egress
// over an in-process exit, direct by the direct route from the stack's own dial, each holding the egress's address and
// port checks; none, a mode this build does not take and a mode that is not known are refused before anything is
// asked; a Sidecar that may be an enclave and has no mode installed refuses, and a member's own device leaves by the
// policy's route as before. On a Sidecar: the install and its removal, the tool's word of its host, and the opener's
// parts. The agents' container reaches no fetch method of the daemon's.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"
)

// The enclave's mode as a test sets it.
type testFetchEnclaveEgress struct {
	stateLock sync.Mutex
	route     *WebFetchEnclaveRoute
	err       error
}

func (self *testFetchEnclaveEgress) EnclaveEgressRoute() (*WebFetchEnclaveRoute, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return nil, self.err
	}
	return self.route, nil
}

func (self *testFetchEnclaveEgress) set(route *WebFetchEnclaveRoute, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.route, self.err = route, err
}

// The network's addresses: its overlay block and two routed subnets, one in space connect's check passes, and its
// private suffix.
type testFetchEnclaveNetwork struct{}

func (self testFetchEnclaveNetwork) Prefixes(ctx context.Context) ([]netip.Prefix, error) {
	return []netip.Prefix{
		netip.MustParsePrefix("100.88.0.0/16"), netip.MustParsePrefix("192.168.50.0/24"), netip.MustParsePrefix("198.51.100.128/25"),
	}, nil
}

func (self testFetchEnclaveNetwork) PrivateSuffixes(ctx context.Context) ([]string, error) {
	return []string{"home-net.root.example"}, nil
}

// An exit's address the site answers on, and the exit's own public address under exits.
var (
	testFetchEnclaveSiteAddr = netip.MustParseAddr("203.0.113.80")
	testFetchEnclaveExitAddr = netip.MustParseAddr("198.51.100.7")
)

// What a provider's network answers inside, its metadata service first: no internet, whatever the enclave's mode.
var testFetchEnclaveInside = []string{
	"169.254.169.254", "168.63.129.16", "0.0.0.1", "10.1.2.3", "100.100.100.200", "127.0.0.1", "172.16.0.1", "192.0.0.192", "192.0.0.9",
	"192.168.0.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "::ffff:169.254.169.254", "fd00:ec2::254", "fe80::1", "64:ff9b::a9fe:a9fe",
}

// The world an enclave's fetch leaves into: one site on the loopback, the exits and the direct stack that reach it,
// and every dial each made.
type testFetchEnclaveWorld struct {
	t      *testing.T
	ctx    context.Context
	site   *httptest.Server
	egress *SidecarEgress
	links  *testFetchEnclaveLinks
	exits  *testFetchEnclaveExitDialer
	direct *testFetchEnclaveDirect
	client *FetchClient
	// what the Sidecar's own admission says
	enclaveRow bool
	component  *fetchEnclaveComponent

	stateLock sync.Mutex
	dials     []string
}

func newTestFetchEnclaveWorld(t *testing.T) *testFetchEnclaveWorld {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	site := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if inside, ok := strings.CutPrefix(request.URL.Path, "/to/"); ok {
			http.Redirect(writer, request, "http://"+inside+"/latest/meta-data/", http.StatusFound)
			return
		}
		if request.URL.Path != "/" {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(writer, `<!doctype html><title>Enclave page</title><h1>Enclave</h1><p>A page an enclave's daemon `+
			`fetched under its own egress mode, long enough to read as the page's main text.</p>`)
	}))
	t.Cleanup(site.Close)
	world := &testFetchEnclaveWorld{t: t, ctx: ctx, site: site}
	world.links = &testFetchEnclaveLinks{world: world}
	world.exits = &testFetchEnclaveExitDialer{world: world}
	settings := DefaultFetchSettings()
	egress, err := NewSidecarEgress(&SidecarEgressArgs{
		Ctx:        ctx,
		Settings:   settings,
		Links:      world.links,
		Network:    testFetchEnclaveNetwork{},
		ExitDialer: func() SidecarEgressExitDialer { return world.exits },
		Clock:      newRecordTestClock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(egress.Close)
	world.egress = egress
	direct, err := NewServiceEgressDirect(&ServiceEgressDirectArgs{
		Ctx:           ctx,
		FetchSettings: settings,
		Network:       testFetchEnclaveNetwork{},
		DialContext:   world.route("direct"),
		Clock:         newRecordTestClock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	world.direct = &testFetchEnclaveDirect{direct: direct}
	// the client's clock stands still, so its device rate would count every fetch of a test in one window
	clientSettings := DefaultFetchSettings()
	clientSettings.DeviceFetchSecondMaxCount = 64
	client, err := NewFetchClient(&FetchClientArgs{Settings: clientSettings, Clock: newRecordTestClock()})
	if err != nil {
		t.Fatal(err)
	}
	world.client = client
	world.component = &fetchEnclaveComponent{
		sidecarEgress: func() (*SidecarEgress, error) { return world.egress, nil },
		newDirect:     func() (ServiceEgressDialer, error) { return world.direct, nil },
		enclaveRow: func() bool {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			return world.enclaveRow
		},
	}
	return world
}

// What a way out dials: the site's address to its listener, every dial recorded by who made it.
func (self *testFetchEnclaveWorld) route(by string) connect.DialContextFunction {
	return func(ctx context.Context, network string, address string) (net.Conn, error) {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.dials = append(self.dials, by+" "+address)
		}()
		if address != netip.AddrPortFrom(testFetchEnclaveSiteAddr, 80).String() {
			return nil, errors.New("the test reaches no other host")
		}
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", self.site.Listener.Addr().String())
	}
}

// Every dial so far.
func (self *testFetchEnclaveWorld) dialed() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dials)
}

// One fetch of rawUrl through the component's way out under the policy's route.
func (self *testFetchEnclaveWorld) fetch(rawUrl string, route *ComputeRoutePolicy) (*FetchedPage, error) {
	return self.client.GetOpening(self.ctx, rawUrl, func(ctx context.Context) (FetchSession, error) {
		return self.component.open(ctx, route)
	})
}

// The ways out no session of which was asked for.
func (self *testFetchEnclaveWorld) assertNothingAsked(what string) {
	self.t.Helper()
	if self.links.count() != 0 || len(self.exits.selectors()) != 0 || self.direct.count() != 0 || len(self.dialed()) != 0 {
		self.t.Errorf("%s: links %d, exits %v, direct %d, dials %v", what, self.links.count(), self.exits.selectors(),
			self.direct.count(), self.dialed())
	}
}

// Auto's links, each over an in-process exit.
type testFetchEnclaveLinks struct {
	world *testFetchEnclaveWorld

	stateLock sync.Mutex
	opened    int
}

func (self *testFetchEnclaveLinks) OpenLink(ctx context.Context, args *SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	self.stateLock.Lock()
	self.opened += 1
	self.stateLock.Unlock()
	return newTestFetchEnclaveLink(ctx, NewId(), self.world.route("auto"), receive), nil
}

func (self *testFetchEnclaveLinks) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.opened
}

// The host's exit dialer, whose exit answers its own public address.
type testFetchEnclaveExitDialer struct {
	world *testFetchEnclaveWorld

	stateLock sync.Mutex
	asked     []string
}

func (self *testFetchEnclaveExitDialer) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	self.stateLock.Lock()
	self.asked = append(self.asked, selector)
	self.stateLock.Unlock()
	return newTestFetchEnclaveLink(ctx, NewId(), self.world.route("exit "+selector), receive), nil
}

func (self *testFetchEnclaveExitDialer) ExitAddresses(ctx context.Context, link SidecarEgressLink) ([]netip.Addr, bool) {
	return []netip.Addr{testFetchEnclaveExitAddr}, true
}

func (self *testFetchEnclaveExitDialer) selectors() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

// The direct route, counting its sessions.
type testFetchEnclaveDirect struct {
	direct *ServiceEgressDirect

	stateLock sync.Mutex
	sessions  []*ServiceEgressDialArgs
}

func (self *testFetchEnclaveDirect) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.stateLock.Lock()
	copied := *args
	self.sessions = append(self.sessions, &copied)
	self.stateLock.Unlock()
	return self.direct.Session(ctx, args)
}

func (self *testFetchEnclaveDirect) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.sessions)
}

func (self *testFetchEnclaveDirect) asked() []*ServiceEgressDialArgs {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sessions)
}

// One link: an in-process exit, connect's LocalUserNat, whose TCP dials go where route sends them and whose UDP dials
// all fail; it names its exit at once.
type testFetchEnclaveLink struct {
	exitId    Id
	nat       *connect.LocalUserNat
	remove    func()
	closeOnce sync.Once
}

func newTestFetchEnclaveLink(ctx context.Context, exitId Id, route connect.DialContextFunction, receive connect.ReceivePacketFunction) *testFetchEnclaveLink {
	settings := connect.DefaultLocalUserNatSettings()
	tcpSettings := *settings.TcpBufferSettings
	tcpSettings.DialContextSettings = &connect.DialContextSettings{DialContext: route}
	settings.TcpBufferSettings = &tcpSettings
	udpSettings := *settings.UdpBufferSettings
	udpSettings.DialContextSettings = &connect.DialContextSettings{DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
		return nil, errors.New("the test exit dials no udp")
	}}
	settings.UdpBufferSettings = &udpSettings
	settings.Log = connect.NewNoopLogger()
	nat := connect.NewLocalUserNat(ctx, "test enclave exit", settings)
	link := &testFetchEnclaveLink{exitId: exitId, nat: nat}
	link.remove = nat.AddReceivePacketCallback(receive)
	return link
}

func (self *testFetchEnclaveLink) Source() connect.TransferPath {
	return connect.SourceId(connect.Id(self.exitId))
}

func (self *testFetchEnclaveLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Public
}

func (self *testFetchEnclaveLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return self.nat.SendPacket(source, provideMode, packet, timeout)
}

func (self *testFetchEnclaveLink) Exit() (Id, string, bool, <-chan struct{}) {
	return self.exitId, "", true, make(chan struct{})
}

func (self *testFetchEnclaveLink) Close() {
	self.closeOnce.Do(func() {
		self.remove()
		self.nat.Close()
	})
}

// The policy's route, which an enclave sets aside: exits to a tag's exit.
func testFetchEnclavePolicyRoute() *ComputeRoutePolicy {
	return &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressExits, Exit: "tag:office"}
}

// The egress's checks on a session, before anything is looked up or dialed: private, overlay, routed-subnet, cloud
// metadata and v4-mapped literals, a name under the network's private suffix and a port the egress does not dial, each
// refused, and the site's public address passed.
func testFetchEnclaveSessionChecks(t *testing.T, mode WebFetchEnclaveMode, session FetchSession) {
	t.Helper()
	ctx := context.Background()
	for _, host := range append([]string{"100.88.0.9", "192.168.50.20", "198.51.100.130", "::ffff:10.1.2.3"}, testFetchEnclaveInside...) {
		if _, err := session.Resolve(ctx, host); SidecarEgressCodeOf(err) != SidecarEgressCodeAddressRefused {
			t.Errorf("%s: %s answered: %v", mode, host, err)
		}
		// and where a name's answer was held on to
		if _, err := session.DialPinned(ctx, "page.example", 80, []netip.Addr{netip.MustParseAddr(host)}); SidecarEgressCodeOf(err) != SidecarEgressCodeAddressRefused {
			t.Errorf("%s: %s dialed: %v", mode, host, err)
		}
	}
	if _, err := session.Resolve(ctx, "files.home-net.root.example"); SidecarEgressCodeOf(err) != SidecarEgressCodeNameRefused {
		t.Errorf("%s: a private name answered: %v", mode, err)
	}
	if _, err := session.DialPinned(ctx, "page.example", 22, []netip.Addr{testFetchEnclaveSiteAddr}); SidecarEgressCodeOf(err) != SidecarEgressCodePortRefused {
		t.Errorf("%s: port 22 dialed: %v", mode, err)
	}
	if addrs, err := session.Resolve(ctx, testFetchEnclaveSiteAddr.String()); err != nil || !slices.Equal(addrs, []netip.Addr{testFetchEnclaveSiteAddr}) {
		t.Errorf("%s: the site's public address: %v %v", mode, addrs, err)
	}
}

// Under each mode the enclave applies, the fetch leaves its way and no other, whatever the policy's fetch object says
// of egress: auto through the Sidecar's egress over an exit it chooses, exits through the incarnation's exit, which
// answered its own address, direct by the direct route from the stack's own dial; each session holds the egress's
// checks, and a page comes back whole through each.
func TestWebFetchEnclaveEgressMode(t *testing.T) {
	world := newTestFetchEnclaveWorld(t)
	enclave := &testFetchEnclaveEgress{}
	world.component.install(enclave)
	pageUrl := "http://" + testFetchEnclaveSiteAddr.String() + "/"

	// auto
	enclave.set(&WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeAuto}, nil)
	session, err := world.component.open(context.Background(), testFetchEnclavePolicyRoute())
	if err != nil {
		t.Fatal(err)
	}
	egressSession, ok := session.(*SidecarEgressSession)
	if !ok || egressSession.Mode() != AclComputeEgressAuto || world.links.count() != 1 || len(world.exits.selectors()) != 0 || world.direct.count() != 0 {
		t.Fatalf("auto took %T, links %d, exits %v, direct %d", session, world.links.count(), world.exits.selectors(), world.direct.count())
	}
	testFetchEnclaveSessionChecks(t, WebFetchEnclaveModeAuto, session)
	session.Close()
	page, err := world.fetch(pageUrl, testFetchEnclavePolicyRoute())
	if err != nil {
		t.Fatal(err)
	}
	if page.Title != "Enclave page" || !page.Insecure || !slices.Contains(world.dialed(), "auto "+netip.AddrPortFrom(testFetchEnclaveSiteAddr, 80).String()) {
		t.Errorf("auto's page %q, dials %v", page.Title, world.dialed())
	}

	// exits, through the exit the incarnation names, whose own address is refused
	enclave.set(&WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeExits, Exit: "sidecar:enclave-exit"}, nil)
	session, err = world.component.open(context.Background(), testFetchEnclavePolicyRoute())
	if err != nil {
		t.Fatal(err)
	}
	egressSession, ok = session.(*SidecarEgressSession)
	if !ok || egressSession.Mode() != AclComputeEgressExits || !slices.Equal(world.exits.selectors(), []string{"sidecar:enclave-exit"}) {
		t.Fatalf("exits took %T, exits %v", session, world.exits.selectors())
	}
	testFetchEnclaveSessionChecks(t, WebFetchEnclaveModeExits, session)
	if _, err := session.Resolve(context.Background(), testFetchEnclaveExitAddr.String()); SidecarEgressCodeOf(err) != SidecarEgressCodeAddressRefused {
		t.Errorf("the exit's own address answered: %v", err)
	}
	session.Close()
	if page, err := world.fetch(pageUrl, testFetchEnclavePolicyRoute()); err != nil || page.Title != "Enclave page" ||
		!slices.Contains(world.dialed(), "exit sidecar:enclave-exit "+netip.AddrPortFrom(testFetchEnclaveSiteAddr, 80).String()) {
		t.Errorf("exits' page %v, dials %v", err, world.dialed())
	}

	// direct, by the direct route alone
	linkCount := world.links.count()
	exitCount := len(world.exits.selectors())
	enclave.set(&WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeDirect}, nil)
	session, err = world.component.open(context.Background(), testFetchEnclavePolicyRoute())
	if err != nil {
		t.Fatal(err)
	}
	asked := world.direct.asked()
	if _, ok := session.(*SidecarEgressSession); ok || len(asked) != 1 || asked[0].Egress != AclComputeEgressDirect || asked[0].Exit != "" ||
		asked[0].ClientId != nil || world.links.count() != linkCount || len(world.exits.selectors()) != exitCount {
		t.Fatalf("direct took %T, direct %+v", session, asked)
	}
	testFetchEnclaveSessionChecks(t, WebFetchEnclaveModeDirect, session)
	session.Close()
	if page, err := world.fetch(pageUrl, testFetchEnclavePolicyRoute()); err != nil || page.Title != "Enclave page" ||
		!slices.Contains(world.dialed(), "direct "+netip.AddrPortFrom(testFetchEnclaveSiteAddr, 80).String()) {
		t.Errorf("direct's page %v, dials %v", err, world.dialed())
	}
	// what is inside a provider's network is refused before a dial, in every mode, asked for or redirected to
	for _, mode := range []WebFetchEnclaveMode{WebFetchEnclaveModeAuto, WebFetchEnclaveModeExits, WebFetchEnclaveModeDirect} {
		enclave.set(&WebFetchEnclaveRoute{Mode: mode, Exit: "sidecar:enclave-exit"}, nil)
		dialCount := len(world.dialed())
		if _, err := world.fetch("http://169.254.169.254/latest/meta-data/", testFetchEnclavePolicyRoute()); FetchCodeOf(err) != string(SidecarEgressCodeAddressRefused) {
			t.Errorf("%s: the metadata service: %v", mode, err)
		}
		if dials := world.dialed(); len(dials) != dialCount {
			t.Errorf("%s: a refused fetch dialed: %v", mode, dials[dialCount:])
		}
		for _, inside := range []string{"169.254.169.254", "168.63.129.16", "10.1.2.3"} {
			if _, err := world.fetch(pageUrl+"to/"+inside, testFetchEnclavePolicyRoute()); FetchCodeOf(err) != string(SidecarEgressCodeAddressRefused) {
				t.Errorf("%s: a redirect to %s: %v", mode, inside, err)
			}
		}
		for _, dial := range world.dialed()[dialCount:] {
			if !strings.HasSuffix(dial, " "+netip.AddrPortFrom(testFetchEnclaveSiteAddr, 80).String()) {
				t.Errorf("%s: a redirect dialed %s", mode, dial)
			}
		}
	}
}

// none reaches no internet: refused before any way out is asked; so are a mode this build does not take, a route that
// is not known, and a missing one.
func TestWebFetchEnclaveEgressNoneRefused(t *testing.T) {
	world := newTestFetchEnclaveWorld(t)
	enclave := &testFetchEnclaveEgress{}
	world.component.install(enclave)
	for _, refused := range []struct {
		route *WebFetchEnclaveRoute
		err   error
		why   string
	}{
		{route: &WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeNone}, why: "reaches no internet"},
		{route: &WebFetchEnclaveRoute{Mode: "satellite"}, why: "does not take"},
		{route: &WebFetchEnclaveRoute{}, why: "does not take"},
		{err: errors.New("planted: no mode applied yet"), why: "not known"},
		{why: "not known"},
	} {
		enclave.set(refused.route, refused.err)
		_, err := world.component.open(context.Background(), &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto})
		if SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable || !strings.Contains(err.Error(), refused.why) {
			t.Errorf("%+v: %v", refused.route, err)
		}
		if _, err := world.fetch("http://"+testFetchEnclaveSiteAddr.String()+"/", testFetchEnclavePolicyRoute()); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable {
			t.Errorf("%+v: a fetch: %v", refused.route, err)
		}
	}
	world.assertNothingAsked("refused modes")
}

// With no mode installed, a Sidecar that may be an enclave refuses, asking no way out; a member's own device leaves by
// the policy's route as before: auto through its egress, exits through the policy's exit.
func TestWebFetchEnclaveEgressUninstalled(t *testing.T) {
	world := newTestFetchEnclaveWorld(t)
	world.enclaveRow = true
	if _, err := world.component.open(context.Background(), &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto}); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable ||
		!strings.Contains(err.Error(), "applies none yet") {
		t.Errorf("an enclave with no mode: %v", err)
	}
	world.assertNothingAsked("an enclave with no mode")

	world.enclaveRow = false
	session, err := world.component.open(context.Background(), &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto})
	if err != nil {
		t.Fatal(err)
	}
	if egressSession, ok := session.(*SidecarEgressSession); !ok || egressSession.Mode() != AclComputeEgressAuto || world.links.count() != 1 {
		t.Errorf("a device's auto took %T, links %d", session, world.links.count())
	}
	session.Close()
	session, err = world.component.open(context.Background(), testFetchEnclavePolicyRoute())
	if err != nil {
		t.Fatal(err)
	}
	if egressSession, ok := session.(*SidecarEgressSession); !ok || egressSession.Mode() != AclComputeEgressExits ||
		!slices.Equal(world.exits.selectors(), []string{"tag:office"}) || world.direct.count() != 0 {
		t.Errorf("a device's exits took %T, exits %v, direct %d", session, world.exits.selectors(), world.direct.count())
	}
	session.Close()
	// the policy's direct is refused on a device, as the egress refuses it
	if _, err := world.component.open(context.Background(), &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressDirect}); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable ||
		world.direct.count() != 0 {
		t.Errorf("a device's direct: %v, direct %d", err, world.direct.count())
	}
}

// On a Sidecar: the install answers ErrComputeComponentUnavailable before the components; a Sidecar that cannot read
// its own admission, with nothing installed, refuses every fetch; once installed, the mode picks the way out among the
// Sidecar's own parts (its egress, its direct route), the tool built for a Harness on it reads its host as an
// enclave's daemon, and the remover takes the install back, leaving a later one in place.
func TestWebFetchEnclaveSidecarParts(t *testing.T) {
	sidecar := testComputeSidecar()
	if _, err := sidecar.InstallWebFetchEnclaveEgress(&testFetchEnclaveEgress{}); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Errorf("before the components: %v", err)
	}
	if sidecar.webFetchEnclave() {
		t.Error("an enclave before the components")
	}
	auto := &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto}
	if _, err := sidecar.fetchSessionOpener(auto)(context.Background()); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable {
		t.Errorf("an opener before the components: %v", err)
	}
	components := newSidecarComputeComponents(sidecar, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchComponentName, newFetchComponent, closeFetchComponent),
		newSidecarComputeRegistration(fetchClientComponentName, newFetchClientComponent, func(component *fetchClientComponent) {
			component.unregisterLookup()
		}),
		newSidecarComputeRegistration(fetchEnclaveComponentName, newFetchEnclaveComponent, nil),
	})
	sidecar.compute.Store(components)
	t.Cleanup(components.close)

	// no identity, so no admission to read: the Sidecar may be an enclave, and nothing leaves, refused before the policy
	// lets a fetch take a rate or ask anyone too
	if _, err := sidecar.fetchSessionOpener(auto)(context.Background()); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable ||
		!strings.Contains(err.Error(), "applies none yet") {
		t.Errorf("an unread admission with no mode: %v", err)
	}
	if err := sidecar.fetchEnclaveRefusal(); SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable {
		t.Errorf("the policy's read of an unread admission: %v", err)
	}
	tool, err := newWebFetchHarnessTool(&Harness{network: &harnessSidecarNetwork{sidecar: sidecar}, clock: newRecordTestClock(), log: NewNoopLogger()})
	if err != nil {
		t.Fatal(err)
	}
	webFetch := tool.(*WebFetchTool)
	if webFetch.enclave() {
		t.Error("the tool read its host as an enclave's before an install")
	}

	enclave := &testFetchEnclaveEgress{route: &WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeNone}}
	remove, err := sidecar.InstallWebFetchEnclaveEgress(enclave)
	if err != nil {
		t.Fatal(err)
	}
	if !sidecar.webFetchEnclave() || !webFetch.enclave() {
		t.Error("an installed mode did not make the host an enclave's daemon")
	}
	if _, err := sidecar.fetchSessionOpener(auto)(context.Background()); !strings.Contains(fmt.Sprint(err), "reaches no internet") {
		t.Errorf("none: %v", err)
	}
	if err := sidecar.fetchEnclaveRefusal(); !strings.Contains(fmt.Sprint(err), "reaches no internet") {
		t.Errorf("the policy's read of none: %v", err)
	}
	// auto asks the Sidecar's own egress, which knows no network here
	enclave.set(&WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeAuto}, nil)
	if err := sidecar.fetchEnclaveRefusal(); err != nil {
		t.Errorf("the policy's read of auto: %v", err)
	}
	if _, err := sidecar.fetchSessionOpener(auto)(context.Background()); SidecarEgressCodeOf(err) != SidecarEgressCodeNetworkUnknown {
		t.Errorf("auto on the Sidecar's egress: %v", err)
	}
	// direct asks the Sidecar's direct route, built once, which knows no network here either
	enclave.set(&WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeDirect}, nil)
	if err := sidecar.fetchEnclaveRefusal(); err != nil {
		t.Errorf("the policy's read of direct: %v", err)
	}
	_, err = sidecar.fetchSessionOpener(auto)(context.Background())
	if !errors.Is(err, ErrServiceEgressUnavailable) || SidecarEgressCodeOf(err) != SidecarEgressCodeNetworkUnknown {
		t.Errorf("direct on the Sidecar's route: %v", err)
	}
	component, err := sidecarComputeComponent[fetchEnclaveComponent](sidecar, fetchEnclaveComponentName)
	if err != nil {
		t.Fatal(err)
	}
	first, err := component.directRoute()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := component.directRoute(); again != first {
		t.Error("the direct route was built again")
	}

	// a later install replaces the first, whose remover then leaves it in place
	later := &testFetchEnclaveEgress{route: &WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeNone}}
	removeLater, err := sidecar.InstallWebFetchEnclaveEgress(later)
	if err != nil {
		t.Fatal(err)
	}
	remove()
	if component.installedEgress() != later {
		t.Error("the first remover took the later install back")
	}
	removeLater()
	if sidecar.webFetchEnclave() || webFetch.enclave() {
		t.Error("the host stayed an enclave's daemon after its removal")
	}
}

// The agents' container reaches no fetch method of the daemon's: its socket lets none through in any mode, so ur fetch
// in the container reaches nothing of the daemon's fetch state.
func TestWebFetchEnclaveContainerReachesNoFetchState(t *testing.T) {
	for _, mode := range []string{DaemonModeControl, DaemonModeHook, DaemonModeMcp} {
		if enclaveContainerSocketMethodAllowed(mode, DaemonMethodFetch) {
			t.Errorf("the container socket lets %s through in %s mode", DaemonMethodFetch, mode)
		}
	}
}
