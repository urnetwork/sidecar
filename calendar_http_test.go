//go:build !ios_extension && !sidecar_http

// The calendar transport (DESIGN-COMPUTE §23.7; MAILCAL-M13-03): every request through the link's egress session, one
// exit a link recorded for the member's devices, direct only where the link says, https on allowed ports, redirects
// within the registrable domain the person gave and never into the overlay, credentials only to the hosts the save
// showed, the device's and agents' rates, and refusals that echo nothing. Every call runs against
// computetest.FakeCalendarServer through a fake egress dialer of its own (each name resolved to one address of RFC
// 5737's 198.51.100.0/24, each dial pinned to it) and a fake overlay for the network's private names, on sidecartest's
// fake clock, so nothing sleeps.

package sidecar_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The synthetic accounts and credentials the tests serve; the canaries must reach no error.
const (
	testCalendarUser          = "alice"
	testCalendarPassword      = "alice-app-password-canary-7f3a"
	testCalendarHost          = computetest.FakeCalendarCaldavHost
	testCalendarIcloudUser    = "pat"
	testCalendarIcloudHost    = "caldav.icloud.example"
	testCalendarPartitionHost = "p42-caldav.icloud.example"
	testCalendarPrivateUser   = "nas"
	testCalendarPrivateHost   = "calendar.home.net.example"
	testCalendarSidecarUser   = "box"
	testCalendarSidecarHost   = "box.home.net.example"
)

// One window the fake dialer opened.
type testCalendarWindow struct {
	args     sidecar.ServiceEgressDialArgs
	clientId sidecar.Id
	lookups  []string
}

// A ServiceEgressDialer over the fake calendar server (see the file header). refuse answers every window
// unavailable, as a device whose egress opens none.
type testCalendarDialer struct {
	fake *computetest.FakeCalendarServer

	// set before use: a window opens once it closes
	held chan struct{}

	stateLock sync.Mutex
	refuse    bool
	windows   []*testCalendarWindow
	drawn     int
}

// An address of 198.51.100.0/24 drawn for host.
func testCalendarAddr(host string) netip.Addr {
	digest := sha256.Sum256([]byte("calendar test " + host))
	return netip.AddrFrom4([4]byte{198, 51, 100, 1 + digest[0]%254})
}

func (self *testCalendarDialer) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	if self.held != nil {
		select {
		case <-self.held:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refuse {
		return nil, sidecar.ErrServiceEgressUnavailable
	}
	window := &testCalendarWindow{args: *args}
	if args.Egress == sidecar.AclComputeEgressAuto {
		if args.ClientId != nil {
			window.clientId = *args.ClientId
		} else {
			self.drawn += 1
			digest := sha256.Sum256([]byte("calendar test exit " + strconv.Itoa(self.drawn)))
			clientId, err := sidecar.IdFromBytes(digest[:16])
			if err != nil {
				return nil, err
			}
			window.clientId = clientId
		}
	}
	self.windows = append(self.windows, window)
	return &testCalendarDialSession{dialer: self, window: window}, nil
}

// The windows opened so far, copies.
func (self *testCalendarDialer) opened() []testCalendarWindow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	windows := []testCalendarWindow{}
	for _, window := range self.windows {
		copied := *window
		copied.lookups = slices.Clone(window.lookups)
		windows = append(windows, copied)
	}
	return windows
}

type testCalendarDialSession struct {
	dialer *testCalendarDialer
	window *testCalendarWindow
}

func (self *testCalendarDialSession) Exit() (sidecar.Id, string) {
	return self.window.clientId, "NL"
}

func (self *testCalendarDialSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if !slices.Contains(self.dialer.fake.Hosts(), host) {
		return nil, fmt.Errorf("%w: no such host", computetest.ErrFakeHostUnserved)
	}
	self.dialer.stateLock.Lock()
	self.window.lookups = append(self.window.lookups, host)
	self.dialer.stateLock.Unlock()
	return []netip.Addr{testCalendarAddr(host)}, nil
}

func (self *testCalendarDialSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if !slices.Contains(addrs, testCalendarAddr(host)) {
		return nil, sidecar.ErrServiceEgressAddressRefused
	}
	return self.dialer.fake.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}

func (self *testCalendarDialSession) Close() error {
	return nil
}

// The network's private names (sidecar.ServiceEgressOverlay): each mapped to one overlay address, its dial reaching
// the fake's host of that name, a sidecar's by plain http bridged to the fake's TLS.
type testCalendarOverlay struct {
	fake *computetest.FakeCalendarServer

	stateLock sync.Mutex
	// private name, whether it is a sidecar of the network
	nameSidecars map[string]bool
	dials        []string
}

func (self *testCalendarOverlay) addr(host string) netip.Addr {
	digest := sha256.Sum256([]byte("calendar overlay " + host))
	return netip.AddrFrom4([4]byte{100, 64, digest[0], 1 + digest[1]%254})
}

func (self *testCalendarOverlay) PrivateName(host string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ok := self.nameSidecars[host]
	return ok
}

func (self *testCalendarOverlay) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sidecar, ok := self.nameSidecars[host]
	if !ok {
		return netip.Addr{}, false, errors.New("no such private name")
	}
	return self.addr(host), sidecar, nil
}

func (self *testCalendarOverlay) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	self.stateLock.Lock()
	host := ""
	sidecar := false
	for name, isSidecar := range self.nameSidecars {
		if self.addr(name) == address.Addr() {
			host, sidecar = name, isSidecar
		}
	}
	self.dials = append(self.dials, host)
	self.stateLock.Unlock()
	if host == "" {
		return nil, errors.New("no private name at that address")
	}
	upstream, err := self.fake.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(address.Port()))))
	if err != nil || !sidecar {
		return upstream, err
	}
	// a sidecar speaks plain http over the overlay: bridged here to the fake's TLS
	secured := tls.Client(upstream, &tls.Config{ServerName: host, RootCAs: self.fake.RootCAs(), MinVersion: tls.VersionTLS12})
	client, server := net.Pipe()
	go func() {
		defer secured.Close()
		defer server.Close()
		done := make(chan struct{}, 2)
		go func() {
			io.Copy(secured, server)
			done <- struct{}{}
		}()
		go func() {
			io.Copy(server, secured)
			done <- struct{}{}
		}()
		<-done
	}()
	return client, nil
}

// One link's exit as the member's devices share it in link.json, kept here (sidecar.CalendarExitKeeper).
type testCalendarExitKeeper struct {
	stateLock sync.Mutex
	repoExits map[sidecar.Id]*sidecar.ServiceExit
	writes    int
}

func testCalendarSameExit(a *sidecar.ServiceExit, b *sidecar.ServiceExit) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ClientId == b.ClientId && a.ChosenMs == b.ChosenMs
}

func (self *testCalendarExitKeeper) KeepExit(ctx context.Context, repoId sidecar.Id, previous *sidecar.ServiceExit, next *sidecar.ServiceExit) (*sidecar.ServiceExit, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !testCalendarSameExit(self.repoExits[repoId], previous) {
		return self.repoExits[repoId], nil
	}
	self.repoExits[repoId] = next
	self.writes += 1
	return next, nil
}

func (self *testCalendarExitKeeper) exit(repoId sidecar.Id) *sidecar.ServiceExit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.repoExits[repoId]
}

// A device's view of the calendars: the fake, its egress through the fake dialer and overlay, the transport, and
// the exits its member's devices share.
type testCalendarStand struct {
	t         *testing.T
	fake      *computetest.FakeCalendarServer
	clock     *sidecartest.FakeClock
	dialer    *testCalendarDialer
	overlay   *testCalendarOverlay
	egress    *sidecar.ServiceEgress
	exits     *testCalendarExitKeeper
	policy    *sidecar.ComputeRoutePolicy
	transport *sidecar.CalendarTransport
}

// A stand with alice's caldav account (personal in Europe/Berlin, a read-only shared calendar).
func newTestCalendarStand(t *testing.T) *testCalendarStand {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fake, err := computetest.NewFakeCalendarServer(&computetest.FakeCalendarServerArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fake.Close)
	if err := fake.AddAccount(&computetest.FakeCalendarAccountArgs{Protocol: computetest.FakeCalendarCaldav, Name: testCalendarUser,
		Password: testCalendarPassword}); err != nil {
		t.Fatal(err)
	}
	for _, calendar := range []*computetest.FakeCalendarArgs{
		{Id: "personal", Name: "Personal", TimeZone: "Europe/Berlin"},
		{Id: "shared", Name: "Shared", ReadOnly: true},
	} {
		if _, err := fake.AddCalendar(testCalendarUser, calendar); err != nil {
			t.Fatal(err)
		}
	}
	stand := &testCalendarStand{
		t:       t,
		fake:    fake,
		clock:   clock,
		dialer:  &testCalendarDialer{fake: fake},
		overlay: &testCalendarOverlay{fake: fake, nameSidecars: map[string]bool{}},
		exits:   &testCalendarExitKeeper{repoExits: map[sidecar.Id]*sidecar.ServiceExit{}},
		policy:  &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressAuto},
	}
	stand.egress, err = sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Dialer: stand.dialer, Overlay: stand.overlay,
		RootCAs: fake.RootCAs(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	stand.transport = stand.newTransport()
	return stand
}

// A transport of one device over the stand's egress and exits.
func (self *testCalendarStand) newTransport() *sidecar.CalendarTransport {
	transport, err := sidecar.NewCalendarTransport(&sidecar.CalendarTransportArgs{
		Egress:  func() (*sidecar.ServiceEgress, error) { return self.egress, nil },
		Policy:  func(context.Context) (*sidecar.ComputeRoutePolicy, error) { return self.policy, nil },
		Exits:   func() (sidecar.CalendarExitKeeper, error) { return self.exits, nil },
		Clock:   self.clock,
		Version: "2026.11.30-test",
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return transport
}

// alice's link to her personal calendar, as a save would have kept it.
func (self *testCalendarStand) caldavLink(calendarId string) *sidecar.CalendarLink {
	return &sidecar.CalendarLink{
		Format:   1,
		Label:    "personal",
		Form:     sidecar.CalendarLinkFormCaldav,
		Url:      "https://" + testCalendarHost + "/dav/" + testCalendarUser + "/calendars/" + calendarId + "/",
		Username: testCalendarUser,
		Calendar: &sidecar.CalendarLinkCalendar{Name: "Personal"},
		Account:  "https://" + testCalendarHost + "/dav/" + testCalendarUser + "/",
		Salt:     make([]byte, 16),
		Writable: calendarId == "personal",
		TimeZone: "Europe/Berlin",
		Egress:   sidecar.AclComputeEgressAuto,
	}
}

// link opened with secret under a repo id of its own.
func (self *testCalendarStand) open(link *sidecar.CalendarLink, secret string) *sidecar.CalendarLinkOpened {
	return sidecar.NewCalendarLinkOpenedForTest(sidecar.NewId(), link, []byte(secret))
}

// The call's path and client for opened.
func (self *testCalendarStand) client(transport *sidecar.CalendarTransport, opened *sidecar.CalendarLinkOpened) (*sidecar.CalendarHttp, sidecar.CalendarClient) {
	self.t.Helper()
	http, err := transport.Open(context.Background(), opened)
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(func() { http.Close() })
	client, err := sidecar.NewCalendarClient(http, opened)
	if err != nil {
		self.t.Fatal(err)
	}
	return http, client
}

// The requests the fake received for host.
func (self *testCalendarStand) requestsTo(host string) []*computetest.FakeCalendarRequest {
	requests := []*computetest.FakeCalendarRequest{}
	for _, request := range self.fake.Requests() {
		if request.Host == host {
			requests = append(requests, request)
		}
	}
	return requests
}

// Discovery from a typed address, as the save runs it.
func (self *testCalendarStand) discover(address string, user string, password string) (*sidecar.CalendarCaldavDiscovered, error) {
	return self.transport.DiscoverCaldav(context.Background(), &sidecar.CalendarCaldavDiscoveryArgs{Address: address, Username: user,
		Password: []byte(password), Egress: sidecar.AclComputeEgressAuto})
}

// http, a privileged or bad port, a redirect off the registrable domain and one into the overlay are refused before
// anything reaches them; no credential goes to a host a redirect names outside the scope.
func TestCalendarHttpRefusals(t *testing.T) {
	stand := newTestCalendarStand(t)
	for _, account := range []*computetest.FakeCalendarAccountArgs{
		// a well-known that sends the client to another registrable domain the fake also serves
		{Protocol: computetest.FakeCalendarCaldav, Name: "eve", Password: testCalendarPassword, Host: "caldav.start.example",
			WellKnownLocation: "https://caldav.elsewhere.example/dav/"},
		{Protocol: computetest.FakeCalendarCaldav, Name: "mallory", Password: testCalendarPassword, Host: "caldav.elsewhere.example"},
		// one that sends it into a private name of the network within the same registrable domain
		{Protocol: computetest.FakeCalendarCaldav, Name: "olga", Password: testCalendarPassword, Host: "caldav.home.example",
			WellKnownLocation: "https://nas.home.example/dav/"},
		{Protocol: computetest.FakeCalendarCaldav, Name: "nina", Password: testCalendarPassword, Host: "nas.home.example"},
	} {
		if err := stand.fake.AddAccount(account); err != nil {
			t.Fatal(err)
		}
	}
	stand.overlay.nameSidecars["nas.home.example"] = false
	for _, address := range []string{
		"http://" + testCalendarHost + "/",
		"https://" + testCalendarHost + ":80/",
		"https://" + testCalendarHost + ":1720/",
		"https://" + testCalendarHost + ":22/",
		"https://198.51.100.7/",
	} {
		if _, err := stand.discover(address, testCalendarUser, testCalendarPassword); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeAddressRefused {
			t.Errorf("%s: %v", address, err)
		}
	}
	if requests := stand.fake.Requests(); len(requests) != 0 {
		t.Fatalf("%d requests reached the fake before a refusal", len(requests))
	}
	if _, err := stand.discover("caldav.start.example", "eve", testCalendarPassword); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeAddressRefused {
		t.Errorf("a redirect off the registrable domain: %v", err)
	}
	if requests := stand.requestsTo("caldav.elsewhere.example"); len(requests) != 0 {
		t.Errorf("%d requests reached the other domain's host", len(requests))
	}
	for _, request := range stand.requestsTo("caldav.start.example") {
		if request.Path == "/.well-known/caldav" && request.Header.Get("Authorization") == "" {
			continue
		}
		if !strings.HasPrefix(request.Header.Get("Authorization"), "Basic ") {
			t.Errorf("a request to the typed host without the credential: %s %s", request.Method, request.Path)
		}
	}
	if _, err := stand.discover("caldav.home.example", "olga", testCalendarPassword); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeAddressRefused {
		t.Errorf("a redirect into the overlay: %v", err)
	}
	if requests := stand.requestsTo("nas.home.example"); len(requests) != 0 {
		t.Errorf("%d requests reached the private name", len(requests))
	}
	if dials := stand.overlay.dials; len(dials) != 0 {
		t.Errorf("the overlay was dialed: %v", dials)
	}
}

// With an egress that opens no window, no public host is reached, checked or not: every call answers unreachable.
func TestCalendarHttpUncheckedRefused(t *testing.T) {
	stand := newTestCalendarStand(t)
	stand.dialer.refuse = true
	if _, err := stand.discover(testCalendarHost, testCalendarUser, testCalendarPassword); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeUnreachable {
		t.Errorf("discovery: %v", err)
	}
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	if _, err := client.Calendar(context.Background()); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeUnreachable {
		t.Errorf("a call: %v", err)
	}
	if requests := stand.fake.Requests(); len(requests) != 0 {
		t.Errorf("%d requests left with no window", len(requests))
	}
	// a policy not read yet refuses before anything is opened
	stand.dialer.refuse = false
	transport, err := sidecar.NewCalendarTransport(&sidecar.CalendarTransportArgs{
		Egress: func() (*sidecar.ServiceEgress, error) { return stand.egress, nil },
		Policy: func(context.Context) (*sidecar.ComputeRoutePolicy, error) { return nil, sidecar.ErrComputePolicyUnread },
		Clock:  stand.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.Open(context.Background(), stand.open(stand.caldavLink("personal"), testCalendarPassword)); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeUnreachable {
		t.Errorf("an unread policy: %v", err)
	}
}

// The first call of a link chooses its exit and records it in the link before any request leaves; the member's
// second device, reading the record, asks its egress for that same exit by its client id.
func TestCalendarHttpExitRecordedAndShared(t *testing.T) {
	stand := newTestCalendarStand(t)
	link := stand.caldavLink("personal")
	opened := stand.open(link, testCalendarPassword)
	_, client := stand.client(stand.transport, opened)
	if _, err := client.Calendar(context.Background()); err != nil {
		t.Fatal(err)
	}
	kept := stand.exits.exit(opened.RepoId)
	windows := stand.dialer.opened()
	if kept == nil || len(windows) != 1 || windows[0].args.ClientId != nil || windows[0].clientId != kept.ClientId {
		t.Fatalf("kept %+v after windows %+v", kept, windows)
	}
	// the second device reads link.json with the exit in it
	shared := link.Clone()
	shared.Exit = kept
	second := sidecar.NewCalendarLinkOpenedForTest(opened.RepoId, shared, []byte(testCalendarPassword))
	_, secondClient := stand.client(stand.newTransport(), second)
	if _, err := secondClient.Calendar(context.Background()); err != nil {
		t.Fatal(err)
	}
	windows = stand.dialer.opened()
	if len(windows) != 2 || windows[1].args.ClientId == nil || *windows[1].args.ClientId != kept.ClientId {
		t.Fatalf("the second device's window: %+v", windows)
	}
	if stand.exits.writes != 1 {
		t.Errorf("%d exit writes", stand.exits.writes)
	}
}

// A link the person set to direct leaves by the device's own route, which the dialer is asked for, with no exit and
// nothing recorded; the network's exits policy overrides the link's auto.
func TestCalendarHttpDirect(t *testing.T) {
	stand := newTestCalendarStand(t)
	link := stand.caldavLink("personal")
	link.Egress = sidecar.AclComputeEgressDirect
	opened := stand.open(link, testCalendarPassword)
	_, client := stand.client(stand.transport, opened)
	if _, err := client.Calendar(context.Background()); err != nil {
		t.Fatal(err)
	}
	windows := stand.dialer.opened()
	if len(windows) != 1 || windows[0].args.Egress != sidecar.AclComputeEgressDirect || stand.exits.exit(opened.RepoId) != nil {
		t.Fatalf("windows %+v, exit %+v", windows, stand.exits.exit(opened.RepoId))
	}
	stand.policy = &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressDirect}
	auto := stand.open(stand.caldavLink("personal"), testCalendarPassword)
	_, autoClient := stand.client(stand.transport, auto)
	if _, err := autoClient.Calendar(context.Background()); err != nil {
		t.Fatal(err)
	}
	if windows := stand.dialer.opened(); windows[1].args.Egress != sidecar.AclComputeEgressDirect {
		t.Errorf("the policy's direct: %+v", windows[1])
	}
}

// The device's calls are held to their rate, an agent's to its own too, and a refusal says when to retry. A call past
// the device's waits its turn, until half of RequestTimeout has passed.
func TestCalendarHttpRates(t *testing.T) {
	stand := newTestCalendarStand(t)
	settings := stand.transport.Settings()
	admit := func(agentId *sidecar.Id) error {
		_, err := stand.transport.Admit(t.Context(), agentId)
		return err
	}
	agentId := sidecar.NewId()
	for i := 0; i < settings.DeviceCallMaxCount; i += 1 {
		if err := admit(&agentId); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	// the person's own, past the device's rate, goes once the window has passed
	waited := make(chan error, 1)
	go func() { waited <- admit(nil) }()
	sidecar.AwaitCalendarTurnsForTest(t, stand.transport, 1)
	stand.clock.Advance(settings.DeviceCallWindow)
	if err := <-waited; err != nil {
		t.Fatalf("a call that waited its turn: %v", err)
	}
	stand.clock.Advance(settings.DeviceCallWindow)
	for i := settings.DeviceCallMaxCount; i < settings.AgentCallMaxCount; i += 1 {
		if i%settings.DeviceCallMaxCount == 0 {
			stand.clock.Advance(settings.DeviceCallWindow)
		}
		if err := admit(&agentId); err != nil {
			t.Fatalf("agent call %d: %v", i, err)
		}
	}
	stand.clock.Advance(settings.DeviceCallWindow)
	if err := admit(&agentId); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeRateLimited {
		t.Errorf("past the agent's rate: %v", err)
	}
	if err := admit(nil); err != nil {
		t.Errorf("the person's own call past the agent's rate: %v", err)
	}
	stand.clock.Advance(settings.AgentCallWindow)
	if err := admit(&agentId); err != nil {
		t.Errorf("after the agent's window: %v", err)
	}
}

// A private name of the network the person typed is reached over the overlay: its key read with no request and
// pinned, the credential sent only once the person's pin is given, a changed key refused; plain http only to a name
// that is a sidecar of the network.
func TestCalendarHttpPrivatePinned(t *testing.T) {
	stand := newTestCalendarStand(t)
	for _, account := range []*computetest.FakeCalendarAccountArgs{
		{Protocol: computetest.FakeCalendarCaldav, Name: testCalendarPrivateUser, Password: testCalendarPassword, Host: testCalendarPrivateHost},
		{Protocol: computetest.FakeCalendarCaldav, Name: testCalendarSidecarUser, Password: testCalendarPassword, Host: testCalendarSidecarHost},
	} {
		if err := stand.fake.AddAccount(account); err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []string{testCalendarPrivateUser, testCalendarSidecarUser} {
		if _, err := stand.fake.AddCalendar(user, &computetest.FakeCalendarArgs{Id: "family", Name: "Family"}); err != nil {
			t.Fatal(err)
		}
	}
	stand.overlay.nameSidecars[testCalendarPrivateHost] = false
	stand.overlay.nameSidecars[testCalendarSidecarHost] = true

	asked, err := stand.discover(testCalendarPrivateHost, testCalendarPrivateUser, testCalendarPassword)
	if err != nil || !asked.NeedsPin || len(asked.Pin) != sha256.Size || len(stand.requestsTo(testCalendarPrivateHost)) != 0 {
		t.Fatalf("the first look: %+v, %v", asked, err)
	}
	discovered, err := stand.transport.DiscoverCaldav(context.Background(), &sidecar.CalendarCaldavDiscoveryArgs{
		Address: testCalendarPrivateHost, Username: testCalendarPrivateUser, Password: []byte(testCalendarPassword), Pin: asked.Pin})
	if err != nil || !discovered.Private || discovered.PlainHttp || len(discovered.Collections) != 1 {
		t.Fatalf("with the pin: %+v, %v", discovered, err)
	}
	if windows := stand.dialer.opened(); len(windows) != 0 {
		t.Errorf("a private name went through the egress: %+v", windows)
	}
	wrongPin := sha256.Sum256([]byte("another key"))
	if _, err := stand.transport.DiscoverCaldav(context.Background(), &sidecar.CalendarCaldavDiscoveryArgs{
		Address: testCalendarPrivateHost, Username: testCalendarPrivateUser, Password: []byte(testCalendarPassword), Pin: wrongPin[:]}); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeAddressRefused {
		t.Errorf("a pin that is not the key's: %v", err)
	}
	// a saved link with another pin reaches nothing
	link := stand.caldavLink("family")
	link.Url = "https://" + testCalendarPrivateHost + "/dav/" + testCalendarPrivateUser + "/calendars/family/"
	link.Account = "https://" + testCalendarPrivateHost + "/dav/" + testCalendarPrivateUser + "/"
	link.Username = testCalendarPrivateUser
	link.Pin = fmt.Sprintf("%x", wrongPin)
	_, client := stand.client(stand.transport, stand.open(link, testCalendarPassword))
	if _, err := client.Calendar(context.Background()); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeAddressRefused {
		t.Errorf("a changed key: %v", err)
	}

	plain, err := stand.discover("http://"+testCalendarSidecarHost+"/", testCalendarSidecarUser, testCalendarPassword)
	if err != nil || !plain.PlainHttp || plain.NeedsPin || len(plain.Collections) != 1 {
		t.Fatalf("plain http to a sidecar: %+v, %v", plain, err)
	}
	stand.overlay.nameSidecars[testCalendarSidecarHost] = false
	if _, err := stand.discover("http://"+testCalendarSidecarHost+"/", testCalendarSidecarUser, testCalendarPassword); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeAddressRefused {
		t.Errorf("plain http to a private name that is no sidecar: %v", err)
	}
}

// A refusal's text is its code and constant words alone: no password, user name, address, path or body of the call
// that failed reaches it.
func TestCalendarErrorsEchoNothing(t *testing.T) {
	stand := newTestCalendarStand(t)
	canaries := []string{testCalendarPassword, testCalendarUser, testCalendarHost, "/dav/", "private-", "Unauthorized"}
	errs := []error{}
	_, err := stand.discover(testCalendarHost, testCalendarUser, "wrong-"+testCalendarPassword)
	errs = append(errs, err)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("missing"), testCalendarPassword))
	_, err = client.Calendar(context.Background())
	errs = append(errs, err)
	feed, err := stand.fake.AddIcsFeed(&computetest.FakeIcsFeedArgs{Body: []byte("not a calendar")})
	if err != nil {
		t.Fatal(err)
	}
	icsLink := &sidecar.CalendarLink{Format: 1, Label: "feed", Form: sidecar.CalendarLinkFormIcs, Url: "https://" + computetest.FakeCalendarIcsHost,
		Calendar: &sidecar.CalendarLinkCalendar{Name: "Feed"}, Salt: make([]byte, 16), Egress: sidecar.AclComputeEgressAuto}
	_, icsClient := stand.client(stand.transport, stand.open(icsLink, feed.Url()+"x"))
	_, err = icsClient.List(context.Background(), &sidecar.CalendarListArgs{Start: stand.clock.Now(), End: stand.clock.Now().Add(time.Hour)})
	errs = append(errs, err)
	canaries = append(canaries, feed.Url())
	for i, err := range errs {
		if err == nil {
			t.Fatalf("call %d did not fail", i)
		}
		if sidecar.CalendarErrorCodeOf(err) == "" {
			t.Errorf("call %d's error has no code: %v", i, err)
		}
		for _, canary := range canaries {
			if strings.Contains(err.Error(), canary) {
				t.Errorf("call %d's error names %q: %v", i, canary, err)
			}
		}
	}
}
