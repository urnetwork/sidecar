//go:build !ios_extension && !sidecar_http

// The sidecar's egress (fetch_egress.go; DESIGN-COMPUTE §22.4's Path, Address checks and Ports rows; R-FETCH-3,
// R-FETCH-5, D-FETCH-2, D-FETCH-4, IC-7): a session's window is a real connect.Tun inside connect's IpMux, its link an
// in-process exit (testEgressExit), connect's LocalUserNat outside the page's program, whose every dial the test maps
// to computetest.FakeWeb's listeners or to a test DoH server at a TEST-NET address and records, so a lookup and a GET
// are seen leaving through the exit and nothing else is dialed. The egress's own bounds run on sidecartest's fake clock.

package sidecar_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The test DoH server's address, a TEST-NET one the exit maps to its loopback listener.
var testEgressDohAddr = netip.MustParseAddr("192.0.2.53")

// A DoH server (RFC 8484, GET with dns=) answering A and AAAA from its own table, under a certificate for its TEST-NET
// address, as a public resolver addressed by IP presents one.
type testEgressDoh struct {
	server *httptest.Server
	pool   *x509.CertPool

	// called with each name asked, before its answer; nil for none
	hold func(name string)

	stateLock sync.Mutex
	answers   map[string][]netip.Addr
	queries   []string
}

func newTestEgressDoh(t *testing.T) *testEgressDoh {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test doh"},
		NotBefore:             time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC),
		IPAddresses:           []net.IP{net.IP(testEgressDohAddr.AsSlice())},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	doh := &testEgressDoh{pool: x509.NewCertPool(), answers: map[string][]netip.Addr{}}
	doh.pool.AddCert(parsed)
	doh.server = httptest.NewUnstartedServer(http.HandlerFunc(doh.serve))
	doh.server.EnableHTTP2 = true
	doh.server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	doh.server.StartTLS()
	t.Cleanup(doh.server.Close)
	return doh
}

// Sets name's answers; nil makes it no such name.
func (self *testEgressDoh) answer(name string, addrs ...netip.Addr) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if addrs == nil {
		delete(self.answers, name)
		return
	}
	self.answers[name] = addrs
}

// The queries for name asked so far, as "A name" or "AAAA name".
func (self *testEgressDoh) asked(name string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asked := []string{}
	for _, query := range self.queries {
		if strings.HasSuffix(query, " "+name) {
			asked = append(asked, query)
		}
	}
	return asked
}

func (self *testEgressDoh) serve(writer http.ResponseWriter, request *http.Request) {
	wire, err := base64.RawURLEncoding.DecodeString(request.URL.Query().Get("dns"))
	if err != nil {
		http.Error(writer, "no query", http.StatusBadRequest)
		return
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(wire)
	if err != nil {
		http.Error(writer, "no query", http.StatusBadRequest)
		return
	}
	question, err := parser.Question()
	if err != nil {
		http.Error(writer, "no question", http.StatusBadRequest)
		return
	}
	name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
	addrs, known := func() ([]netip.Addr, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.queries = append(self.queries, question.Type.String()[len("Type"):]+" "+name)
		addrs, known := self.answers[name]
		return slices.Clone(addrs), known
	}()
	if self.hold != nil {
		self.hold(name)
	}
	responseHeader := dnsmessage.Header{ID: header.ID, Response: true, RecursionDesired: header.RecursionDesired, RecursionAvailable: true}
	if !known {
		responseHeader.RCode = dnsmessage.RCodeNameError
	}
	builder := dnsmessage.NewBuilder(nil, responseHeader)
	builder.StartQuestions()
	builder.Question(question)
	builder.StartAnswers()
	for _, addr := range addrs {
		resourceHeader := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
		switch {
		case question.Type == dnsmessage.TypeA && addr.Is4():
			builder.AResource(resourceHeader, dnsmessage.AResource{A: addr.As4()})
		case question.Type == dnsmessage.TypeAAAA && addr.Is6():
			builder.AAAAResource(resourceHeader, dnsmessage.AAAAResource{AAAA: addr.As16()})
		}
	}
	message, err := builder.Finish()
	if err != nil {
		http.Error(writer, "no answer", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/dns-message")
	writer.Write(message)
}

// The world a session leaves into: the fake web, the DoH server, the exits the links offer and everything each exit
// dialed.
type testEgressWorld struct {
	t       *testing.T
	ctx     context.Context
	web     *computetest.FakeWeb
	doh     *testEgressDoh
	clock   *sidecartest.FakeClock
	links   *testEgressLinks
	network *testEgressNetwork
	// what every egress of the world logged, with every level on
	logged *sidecartest.PrivacyCapture
	// Where to route approved non-DoH dials, when not using the fake web.
	publicDial func(ctx context.Context, network, address string) (net.Conn, error)
	// An exit's dial of the DoH server, when not to its listener.
	dohDial func(ctx context.Context) (net.Conn, error)

	stateLock sync.Mutex
	// every dial an exit made, as exit id and address
	dials []string
}

func newTestEgressWorld(t *testing.T) *testEgressWorld {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	web, err := computetest.NewFakeWeb(computetest.DefaultFakeWebSettings(), "fetch egress")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(web.Close)
	world := &testEgressWorld{
		t:       t,
		ctx:     ctx,
		web:     web,
		doh:     newTestEgressDoh(t),
		clock:   sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		network: &testEgressNetwork{known: true},
		logged:  sidecartest.NewPrivacyCapture(),
	}
	world.links = &testEgressLinks{world: world, exits: []sidecar.Id{sidecar.NewId()}}
	return world
}

// An egress over the world, with settings edited by edit where it is not nil.
func (self *testEgressWorld) egress(edit func(settings *sidecar.FetchSettings), exitDialer sidecar.SidecarEgressExitDialer) *sidecar.SidecarEgress {
	self.t.Helper()
	settings := sidecar.DefaultFetchSettings()
	if edit != nil {
		edit(settings)
	}
	resolverSettings := connect.DefaultDnsResolverSettings()
	resolverSettings.RemoteDohUrlsIpv4 = []string{"https://" + testEgressDohAddr.String() + "/dns-query"}
	resolverSettings.RemoteDohUrlsIpv6 = nil
	resolverSettings.TlsConfig = &tls.Config{RootCAs: self.doh.pool}
	egress, err := sidecar.NewSidecarEgress(&sidecar.SidecarEgressArgs{
		Ctx:                 self.ctx,
		Settings:            settings,
		Links:               self.links,
		Network:             self.network,
		ExitDialer:          func() sidecar.SidecarEgressExitDialer { return exitDialer },
		DnsResolverSettings: resolverSettings,
		Clock:               self.clock,
		Log:                 self.logged.Logger("the egress"),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(egress.Close)
	return egress
}

// What an exit dials: the DoH server's address to its listener, anything else to the fake web, every dial recorded.
func (self *testEgressWorld) route(exitId sidecar.Id) func(ctx context.Context, network string, address string) (net.Conn, error) {
	return func(ctx context.Context, network string, address string) (net.Conn, error) {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.dials = append(self.dials, exitId.String()+" "+address)
		}()
		if address == net.JoinHostPort(testEgressDohAddr.String(), "443") {
			if self.dohDial != nil {
				return self.dohDial(ctx)
			}
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp", self.doh.server.Listener.Addr().String())
		}
		if self.publicDial != nil {
			return self.publicDial(ctx, network, address)
		}
		return self.web.DialContext(ctx, network, address)
	}
}

// Every dial an exit made so far.
func (self *testEgressWorld) exitDials() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dials)
}

// A site of the fake web at addr, serving body at /.
func (self *testEgressWorld) site(name string, addr netip.Addr, body string) {
	self.web.AddSite(&computetest.FakeWebSite{
		Name:    name,
		Answers: [][]netip.Addr{{addr}},
		Pages:   map[string]*computetest.FakeWebPage{"/": {ContentType: "text/plain", Body: []byte(body)}},
	})
	self.doh.answer(name, addr)
}

// An http client whose every connection leaves through session: resolved and checked there, dialed pinned.
func (self *testEgressWorld) client(session *sidecar.SidecarEgressSession) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
				host, portText, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				port, err := strconv.ParseUint(portText, 10, 16)
				if err != nil {
					return nil, err
				}
				addrs, err := session.Resolve(ctx, host)
				if err != nil {
					return nil, err
				}
				return session.DialPinned(ctx, host, uint16(port), addrs)
			},
			TLSClientConfig:   &tls.Config{RootCAs: self.web.RootCAs()},
			DisableKeepAlives: true,
		},
	}
}

// The network's addresses as the test sets them.
type testEgressNetwork struct {
	stateLock   sync.Mutex
	prefixes    []netip.Prefix
	known       bool
	suffixes    []string
	suffixesErr error
}

func (self *testEgressNetwork) Prefixes(ctx context.Context) ([]netip.Prefix, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.known {
		return nil, errors.New("planted: the network's addresses are not known")
	}
	return slices.Clone(self.prefixes), nil
}

func (self *testEgressNetwork) PrivateSuffixes(ctx context.Context) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.suffixes), self.suffixesErr
}

// The links: each over an exit of its own, the first offered one the link's arguments allow.
type testEgressLinks struct {
	world *testEgressWorld

	stateLock sync.Mutex
	exits     []sidecar.Id
	country   string
	asked     []*sidecar.SidecarEgressLinkArgs
	refuse    error
	// an ask that leaves no exit opens a link that names none while set, as the live links wait for a provider
	silent bool
	// links name no exit while set; askedExit closes at the first such link's first ask
	unnamed   bool
	askedExit chan struct{}
	// set before use: a link opens once it closes
	held   chan struct{}
	opened []*testEgressLink
}

func (self *testEgressLinks) OpenLink(ctx context.Context, args *sidecar.SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	if self.held != nil {
		select {
		case <-self.held:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	asked := &sidecar.SidecarEgressLinkArgs{Country: args.Country, Exclude: slices.Clone(args.Exclude)}
	if args.ClientId != nil {
		clientId := *args.ClientId
		asked.ClientId = &clientId
	}
	self.asked = append(self.asked, asked)
	if self.refuse != nil {
		return nil, self.refuse
	}
	var exitId *sidecar.Id
	for _, offered := range self.exits {
		if (args.ClientId == nil && !slices.Contains(args.Exclude, offered)) || (args.ClientId != nil && *args.ClientId == offered) {
			exitId = &offered
			break
		}
	}
	if exitId == nil && !self.silent {
		return nil, errors.New("no exit offered")
	}
	unnamed := self.unnamed || exitId == nil
	if exitId == nil {
		exitId = &sidecar.Id{}
	}
	link := newTestEgressLink(ctx, *exitId, self.world.route(*exitId), receive)
	link.country = self.country
	if unnamed {
		link.unnamed = true
		link.askedExit = self.askedExit
	}
	self.opened = append(self.opened, link)
	return link, nil
}

// The links opened so far.
func (self *testEgressLinks) openedLinks() []*testEgressLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.opened)
}

// The links' arguments so far.
func (self *testEgressLinks) askedArgs() []*sidecar.SidecarEgressLinkArgs {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

// One link: an in-process exit whose TCP dials go where route sends them and which dials no UDP.
type testEgressLink struct {
	exitId    sidecar.Id
	country   string
	exit      *testEgressExit
	unnamed   bool
	askedExit chan struct{}
	askOnce   sync.Once
	closed    chan struct{}
	closeOnce sync.Once
}

func newTestEgressLink(ctx context.Context, exitId sidecar.Id, route func(ctx context.Context, network string, address string) (net.Conn, error), receive connect.ReceivePacketFunction) *testEgressLink {
	link := &testEgressLink{exitId: exitId, closed: make(chan struct{})}
	link.exit = newTestEgressExit(ctx, link.Source(), route, receive)
	return link
}

func (self *testEgressLink) Source() connect.TransferPath {
	return connect.SourceId(connect.Id(self.exitId))
}

func (self *testEgressLink) ProvideMode() connectprotocol.ProvideMode {
	return connectprotocol.ProvideMode_Public
}

func (self *testEgressLink) SendPacket(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return self.exit.send(source, provideMode, packet, timeout)
}

func (self *testEgressLink) Exit() (sidecar.Id, string, bool, <-chan struct{}) {
	if self.unnamed {
		self.askOnce.Do(func() {
			if self.askedExit != nil {
				close(self.askedExit)
			}
		})
		return sidecar.Id{}, "", false, self.closed
	}
	return self.exitId, self.country, true, make(chan struct{})
}

func (self *testEgressLink) Close() {
	self.closeOnce.Do(func() {
		close(self.closed)
		self.exit.close()
	})
}

// Whether the link has closed.
func (self *testEgressLink) isClosed() bool {
	select {
	case <-self.closed:
		return true
	default:
		return false
	}
}

// A GET and its DoH lookup leave through the exit: the lookup's DoH server and the site are the only addresses the exit
// dials, the page comes back whole, and every connection the site took is one the exit dialed.
func TestEgressThroughExit(t *testing.T) {
	world := newTestEgressWorld(t)
	world.site("page.example", netip.MustParseAddr("192.0.2.80"), "through the exit")
	egress := world.egress(nil, nil)
	session, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressAuto})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if clientId, _ := session.Exit(); clientId != world.links.exits[0] || session.Mode() != sidecar.AclComputeEgressAuto {
		t.Fatalf("the session's exit %s, mode %s", clientId, session.Mode())
	}
	response, err := world.client(session).Get("https://page.example/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "through the exit" {
		t.Fatalf("the page: %d %q %v", response.StatusCode, body, err)
	}
	if asked := world.doh.asked("page.example"); !slices.Contains(asked, "A page.example") {
		t.Errorf("the DoH server was asked %v", asked)
	}
	exit := world.links.exits[0].String()
	for _, dial := range world.exitDials() {
		if dial != exit+" 192.0.2.53:443" && dial != exit+" 192.0.2.80:443" {
			t.Errorf("the exit dialed %s", dial)
		}
	}
	dials := world.exitDials()
	if !slices.Contains(dials, exit+" 192.0.2.53:443") || !slices.Contains(dials, exit+" 192.0.2.80:443") {
		t.Errorf("the exit's dials: %v", dials)
	}
	webDials := world.web.Dials()
	if len(webDials) == 0 {
		t.Fatal("the site took no dial")
	}
	for _, dial := range webDials {
		if dial.Address != netip.MustParseAddrPort("192.0.2.80:443") || !dial.Connected {
			t.Errorf("the site took a dial to %s (connected %t)", dial.Address, dial.Connected)
		}
	}
	if requests := world.web.Requests(); len(requests) != 1 || requests[0].Host != "page.example" || requests[0].Path != "/" {
		t.Errorf("the site's requests: %d", len(requests))
	}
}

// A device's log names no host its egress looked up and no address it dialed, even with every level on (IMP-2).
func TestEgressLogNamesNoHost(t *testing.T) {
	world := newTestEgressWorld(t)
	const name = "read.example"
	open, closed := netip.MustParseAddr("192.0.2.81"), netip.MustParseAddr("192.0.2.82")
	world.site(name, open, "read through the exit")
	session, err := world.egress(nil, nil).Session(t.Context(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	response, err := world.client(session).Get("https://" + name + "/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if connection, err := session.DialPinned(t.Context(), name, 443, []netip.Addr{closed}); err == nil {
		// the exit accepts and then finds nothing there
		connection.Close()
	}
	world.logged.Forbid("the host", []byte(name))
	world.logged.Forbid("its address", []byte(open.String()))
	world.logged.Forbid("the address that serves nothing", []byte(closed.String()))
	for _, finding := range world.logged.Scan() {
		t.Errorf("%s stands in the log of %s", finding.Needle, finding.Source)
	}
}

// A name that answers public and then private is pinned to the address checked: the dial goes there and nowhere else,
// asking no second lookup; a later session's lookup that answers private is refused before anything is dialed.
func TestEgressRebindPinned(t *testing.T) {
	world := newTestEgressWorld(t)
	public := netip.MustParseAddr("198.51.100.20")
	private := netip.MustParseAddr("10.0.0.5")
	world.site("rebind.example", public, "the public page")
	world.web.AddInternal(private, &computetest.FakeWebPage{ContentType: "text/plain", Body: []byte("the internal service")})
	egress := world.egress(nil, nil)
	session, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	addrs, err := session.Resolve(context.Background(), "rebind.example")
	if err != nil || len(addrs) != 1 || addrs[0] != public {
		t.Fatalf("the first answer: %v, %v", addrs, err)
	}
	askedBefore := len(world.doh.asked("rebind.example"))
	// the name now answers private: the pinned dial asks nothing and goes to the checked address alone
	world.doh.answer("rebind.example", private)
	connection, err := session.DialPinned(context.Background(), "rebind.example", 443, addrs)
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
	if asked := len(world.doh.asked("rebind.example")); asked != askedBefore {
		t.Errorf("the dial asked %d more lookups", asked-askedBefore)
	}
	for _, dial := range world.exitDials() {
		if strings.HasSuffix(dial, " "+net.JoinHostPort(private.String(), "443")) {
			t.Errorf("the exit dialed the private address: %s", dial)
		}
	}
	// a pinned dial handed the private address itself is refused before any socket
	dialsBefore := len(world.exitDials())
	if _, err := session.DialPinned(context.Background(), "rebind.example", 443, []netip.Addr{public, private}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("a dial to the private address: %v", err)
	}
	// a new session, a new window and resolver: the private answer refuses the whole lookup
	fresh, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, err := fresh.Resolve(context.Background(), "rebind.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("the private answer: %v", err)
	}
	for _, dial := range world.exitDials()[dialsBefore:] {
		if !strings.HasSuffix(dial, " 192.0.2.53:443") {
			t.Errorf("a refused session dialed %s", dial)
		}
	}
	for _, request := range world.web.Requests() {
		if request.Address.Addr() == private {
			t.Errorf("the internal service was reached")
		}
	}
}

// A name under the network's private suffixes is refused before any lookup leaves; a name that only ends with a
// suffix's text is looked up through the window.
func TestEgressPrivateSuffixRefused(t *testing.T) {
	world := newTestEgressWorld(t)
	world.network.suffixes = []string{"home-net.root.example"}
	egress := world.egress(nil, nil)
	session, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, name := range []string{"home-net.root.example", "db.home-net.root.example", "DB.Home-Net.Root.Example."} {
		if _, err := session.Resolve(context.Background(), name); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNameRefused {
			t.Errorf("%s: %v", name, err)
		}
	}
	if asked := world.doh.asked("db.home-net.root.example"); len(asked) != 0 {
		t.Errorf("a private name was looked up: %v", asked)
	}
	if dials := world.exitDials(); len(dials) != 0 {
		t.Errorf("the exit dialed %v", dials)
	}
	// no address, no lookup: a host that is no name is refused too
	for _, name := range []string{"", "bad_label-.example", "under score..example", strings.Repeat("a", 64) + ".example"} {
		if _, err := session.Resolve(context.Background(), name); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNameRefused {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := session.Resolve(context.Background(), "nothome-net.root.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNoSuchHost {
		t.Errorf("a public name the resolver does not hold: %v", err)
	}
	if asked := world.doh.asked("nothome-net.root.example"); len(asked) == 0 {
		t.Errorf("a public name was not looked up")
	}
}

// A session asked fresh avoids the exit the last choosing session took, where another opens, and takes it again where
// none does; a pinned exit is asked for alone, and an exclusion always holds.
func TestEgressFreshExit(t *testing.T) {
	world := newTestEgressWorld(t)
	exitA, exitB := sidecar.NewId(), sidecar.NewId()
	world.links.exits = []sidecar.Id{exitA, exitB}
	egress := world.egress(nil, nil)
	open := func(args *sidecar.SidecarEgressSessionArgs) sidecar.Id {
		t.Helper()
		session, err := egress.Session(context.Background(), args)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		clientId, _ := session.Exit()
		return clientId
	}
	if first := open(&sidecar.SidecarEgressSessionArgs{}); first != exitA {
		t.Fatalf("the first session's exit %s", first)
	}
	if second := open(&sidecar.SidecarEgressSessionArgs{Fresh: true}); second != exitB {
		t.Fatalf("a fresh session left by %s", second)
	}
	asked := world.links.askedArgs()
	if last := asked[len(asked)-1]; !slices.Contains(last.Exclude, exitA) || last.ClientId != nil {
		t.Errorf("a fresh session asked %+v", last)
	}
	if third := open(&sidecar.SidecarEgressSessionArgs{Fresh: true}); third != exitA {
		t.Fatalf("a fresh session after exit b left by %s", third)
	}
	// Avoid names the exit itself
	if avoided := open(&sidecar.SidecarEgressSessionArgs{Avoid: &exitA}); avoided != exitB {
		t.Fatalf("avoiding exit a left by %s", avoided)
	}
	// with only one exit offered, a fresh session leaves by it after all
	world.links.exits = []sidecar.Id{exitA}
	open(&sidecar.SidecarEgressSessionArgs{})
	if again := open(&sidecar.SidecarEgressSessionArgs{Fresh: true}); again != exitA {
		t.Fatalf("a fresh session with one exit left by %s", again)
	}
	asked = world.links.askedArgs()
	if retry := asked[len(asked)-1]; slices.Contains(retry.Exclude, exitA) {
		t.Errorf("the retry still excluded the only exit: %+v", retry)
	}
	// an exclusion is never relaxed
	if _, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{Exclude: []sidecar.Id{exitA}, Fresh: true}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a session excluding the only exit: %v", err)
	}
	// a pinned exit is asked for by its id alone
	world.links.exits = []sidecar.Id{exitA, exitB}
	if pinned := open(&sidecar.SidecarEgressSessionArgs{ClientId: &exitB, Fresh: true, Exclude: []sidecar.Id{exitB}}); pinned != exitB {
		t.Fatalf("the pinned exit %s", pinned)
	}
	asked = world.links.askedArgs()
	if last := asked[len(asked)-1]; last.ClientId == nil || *last.ClientId != exitB || len(last.Exclude) != 0 {
		t.Errorf("a pinned session asked %+v", last)
	}
}

// Where an exit is the only one, a session that avoids it waits for another once and then, for a while, takes it at once;
// a second exit is looked for again after that while, in another country and beside an exclusion, and ends it once found.
func TestEgressOnlyExitIsRemembered(t *testing.T) {
	world := newTestEgressWorld(t)
	exitA, exitB := sidecar.NewId(), sidecar.NewId()
	world.links.exits = []sidecar.Id{exitA}
	egress := world.egress(nil, nil)
	type opening struct {
		session *sidecar.SidecarEgressSession
		err     error
	}
	// how many links one session asked for, and the exit it left by, the clock passing the wait for one that names none
	open := func(args *sidecar.SidecarEgressSessionArgs) (int, sidecar.Id) {
		t.Helper()
		before := len(world.links.askedArgs())
		waits := make(chan struct{})
		world.links.askedExit = waits
		openings := make(chan opening, 1)
		go func() {
			session, err := egress.Session(context.Background(), args)
			openings <- opening{session: session, err: err}
		}()
		var opened opening
		select {
		case opened = <-openings:
		case <-waits:
			world.clock.Advance(egress.Settings().EgressWindowOpenTimeout)
			opened = <-openings
		}
		if opened.err != nil {
			t.Fatal(opened.err)
		}
		defer opened.session.Close()
		clientId, _ := opened.session.Exit()
		return len(world.links.askedArgs()) - before, clientId
	}
	avoiding := &sidecar.SidecarEgressSessionArgs{Avoid: &exitA}
	// links that fail at once say nothing of the exits there are
	for range 2 {
		if asked, exit := open(avoiding); asked != 2 || exit != exitA {
			t.Fatalf("after a link that failed at once a session asked for %d links and left by %s", asked, exit)
		}
	}
	world.links.silent = true
	for i, want := range []int{2, 1, 1} {
		if asked, exit := open(avoiding); asked != want || exit != exitA {
			t.Fatalf("session %d asked for %d links and left by %s", i, asked, exit)
		}
	}
	if asked, _ := open(&sidecar.SidecarEgressSessionArgs{Fresh: true}); asked != 1 {
		t.Fatalf("a fresh session asked for %d links", asked)
	}
	// what another exclusion leaves isn't known
	if asked, _ := open(&sidecar.SidecarEgressSessionArgs{Avoid: &exitA, Exclude: []sidecar.Id{exitB}}); asked != 2 {
		t.Fatalf("a session with an exclusion asked for %d links", asked)
	}
	world.clock.Advance(egress.Settings().EgressOnlyExitKeepTimeout)
	if asked, _ := open(avoiding); asked != 2 {
		t.Fatalf("once that is old a session asked for %d links", asked)
	}
	world.links.exits = []sidecar.Id{exitB, exitA}
	if _, exit := open(&sidecar.SidecarEgressSessionArgs{}); exit != exitB {
		t.Fatalf("a session with both exits left by %s", exit)
	}
	if asked, exit := open(avoiding); asked != 1 || exit != exitB {
		t.Fatalf("with a second exit found, a session asked for %d links and left by %s", asked, exit)
	}

	// a country's only exit is left by at once, and the last session's exit is still avoided beside it
	world.links.exits, world.links.country = []sidecar.Id{exitA}, "US"
	if asked, exit := open(&sidecar.SidecarEgressSessionArgs{Country: "us", Avoid: &exitA}); asked != 2 || exit != exitA {
		t.Fatalf("a country with one exit: %d links, left by %s", asked, exit)
	}
	world.links.exits = []sidecar.Id{exitB, exitA}
	if _, exit := open(&sidecar.SidecarEgressSessionArgs{}); exit != exitB {
		t.Fatalf("a session of any country left by %s", exit)
	}
	if asked, exit := open(&sidecar.SidecarEgressSessionArgs{Country: "us", Avoid: &exitA, Fresh: true}); asked != 1 || exit != exitA {
		t.Fatalf("a fresh session beside the country's only exit asked for %d links and left by %s", asked, exit)
	}
}

// Nothing falls back to a dial from the device's own stack: direct is refused with no link opened; a link that does not
// open, or names no exit within the window's bound on the egress's clock, refuses the session and closes what it
// started; and a closed session dials nothing more.
func TestEgressNoDirectFallback(t *testing.T) {
	world := newTestEgressWorld(t)
	world.site("page.example", netip.MustParseAddr("192.0.2.80"), "a page")
	egress := world.egress(nil, nil)
	if _, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressDirect}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("direct: %v", err)
	}
	if asked := world.links.askedArgs(); len(asked) != 0 {
		t.Errorf("direct opened a link: %d", len(asked))
	}
	// the links refuse: unavailable, nothing dialed
	world.links.refuse = errors.New("planted: no window client minted")
	if _, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a link that did not open: %v", err)
	}
	world.links.refuse = nil
	// a link that names no exit: refused at the window's bound, the link closed
	world.links.unnamed = true
	world.links.askedExit = make(chan struct{})
	refused := make(chan error, 1)
	go func() {
		_, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
		refused <- err
	}()
	<-world.links.askedExit
	world.clock.Advance(egress.Settings().EgressWindowOpenTimeout)
	if err := <-refused; sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeTimeout {
		t.Errorf("a link naming no exit: %v", err)
	}
	if opened := world.links.opened; len(opened) != 1 || !opened[0].isClosed() {
		t.Errorf("the unnamed link was left open")
	}
	world.links.unnamed = false
	if dials := world.exitDials(); len(dials) != 0 {
		t.Errorf("a refused session dialed %v", dials)
	}
	// a closed session resolves and dials nothing
	session, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatal(err)
	}
	session.Close()
	session.Close()
	if _, err := session.Resolve(context.Background(), "page.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a lookup after close: %v", err)
	}
	if _, err := session.DialPinned(context.Background(), "page.example", 443, []netip.Addr{netip.MustParseAddr("192.0.2.80")}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a dial after close: %v", err)
	}
	if dials := world.exitDials(); len(dials) != 0 {
		t.Errorf("a closed session dialed %v", dials)
	}
	// a closed egress opens nothing
	egress.Close()
	if _, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a session of a closed egress: %v", err)
	}
}

// exits needs the host's dialer and a policy naming the exit: with no dialer, or no exit named, it is unavailable and
// nothing opens.
func TestEgressExitsUnavailableWithoutDialer(t *testing.T) {
	world := newTestEgressWorld(t)
	args := &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressExits, Exit: "tag:exit"}
	if _, err := world.egress(nil, nil).Session(context.Background(), args); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("exits with no dialer: %v", err)
	}
	dialer := newTestEgressExitDialer(world)
	egress := world.egress(nil, dialer)
	if _, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressExits}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("exits naming no exit: %v", err)
	}
	if dialer.openCount() != 0 || len(world.links.askedArgs()) != 0 {
		t.Errorf("a refused exits session opened %d exit links and %d auto links", dialer.openCount(), len(world.links.askedArgs()))
	}
}

// The exit's own addresses come from the exit, on the link: where it has not answered them the session is
// egress_exit_unknown, the link the dialer opened is closed, and nothing left by it; and where the answer does not come
// within EgressExitAddressesTimeout on the egress's clock, the same.
func TestEgressExitUnansweredIsExitUnknown(t *testing.T) {
	world := newTestEgressWorld(t)
	world.site("page.example", netip.MustParseAddr("192.0.2.80"), "a page")
	args := &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressExits, Exit: "tag:exit"}
	dialer := newTestEgressExitDialer(world)
	egress := world.egress(nil, dialer)
	if _, err := egress.Session(context.Background(), args); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeExitUnknown {
		t.Errorf("an exit that did not answer: %v", err)
	}
	links := dialer.openedLinks()
	if len(links) != 1 || !links[0].isClosed() || dialer.selector() != "tag:exit" {
		t.Fatalf("the exit's link: %d opened for %q", len(links), dialer.selector())
	}
	if asked := dialer.askedLinks(); len(asked) != 1 || asked[0] != sidecar.SidecarEgressLink(links[0]) {
		t.Errorf("the exit's addresses were asked of %v, not the link the dialer opened", asked)
	}
	if dials := world.exitDials(); len(dials) != 0 {
		t.Errorf("an unanswered exit dialed %v", dials)
	}

	// an exit that never answers: the ask ends at the egress's bound, on its clock
	waiting := newTestEgressExitDialer(world)
	waiting.wait = make(chan struct{})
	refused := make(chan error, 1)
	go func() {
		_, err := world.egress(nil, waiting).Session(context.Background(), args)
		refused <- err
	}()
	select {
	case <-waiting.wait:
	case <-time.After(30 * time.Second):
		t.Fatal("the exit's addresses were never asked")
	}
	world.clock.Advance(sidecar.DefaultFetchSettings().EgressExitAddressesTimeout)
	select {
	case err := <-refused:
		if sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeExitUnknown {
			t.Errorf("an exit that answered nothing within the bound: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the session did not end at the bound")
	}
	if links := waiting.openedLinks(); len(links) != 1 || !links[0].isClosed() {
		t.Errorf("the waiting exit's link was left open")
	}
}

// A lookup that gets no address says whether the exit was silent: one that carries nothing, or has no way out itself, is,
// and one whose resolver took the question and waits for the name's own servers is not.
func TestEgressLookupTellsASilentExitFromASlowName(t *testing.T) {
	for _, c := range []struct {
		name   string
		silent bool
		plant  func(world *testEgressWorld, asked func(), end chan struct{})
	}{
		{name: "an exit that carries nothing", silent: true, plant: func(world *testEgressWorld, asked func(), end chan struct{}) {
			world.dohDial = func(ctx context.Context) (net.Conn, error) {
				asked()
				<-ctx.Done()
				return nil, ctx.Err()
			}
		}},
		{name: "an exit with no way out", silent: true, plant: func(world *testEgressWorld, asked func(), end chan struct{}) {
			world.dohDial = func(ctx context.Context) (net.Conn, error) {
				asked()
				return nil, syscall.EHOSTUNREACH
			}
		}},
		{name: "a name whose servers are slow", plant: func(world *testEgressWorld, asked func(), end chan struct{}) {
			world.doh.hold = func(name string) {
				asked()
				<-end
			}
		}},
	} {
		world := newTestEgressWorld(t)
		asked, end := make(chan struct{}), make(chan struct{})
		// the DoH server's close waits for its held answers, so they are let go before it however the test ends
		release := sync.OnceFunc(func() { close(end) })
		t.Cleanup(release)
		c.plant(world, sync.OnceFunc(func() { close(asked) }), end)
		session, err := world.egress(nil, nil).Session(context.Background(), &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressAuto})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		answers := make(chan error, 1)
		go func() {
			_, err := session.Resolve(context.Background(), "page.example")
			answers <- err
		}()
		select {
		case <-asked:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: the lookup never left", c.name)
		}
		world.clock.Advance(sidecar.DefaultFetchSettings().EgressResolveTimeout)
		select {
		case err = <-answers:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: the lookup did not end at its bound", c.name)
		}
		if code := sidecar.SidecarEgressCodeOf(err); code != sidecar.SidecarEgressCodeTimeout && code != sidecar.SidecarEgressCodeUnreachable {
			t.Errorf("%s: %v", c.name, err)
		}
		if silent := errors.Is(err, sidecar.ErrSidecarEgressExitSilent); silent != c.silent {
			t.Errorf("%s: silent %t, want %t: %v", c.name, silent, c.silent, err)
		}
		release()
		session.Close()
	}
}

// An exits session refuses, for its life, every address the exit answered as its own: its interface addresses, IPv4 and
// IPv6, and the public address it is reached by, which hairpins to the exit host's own service (the fake web's site at
// that address stands for it) though connect's public check passes it; by name, as a literal and v4-mapped, and at the
// pinned dial, with nothing dialed there. Every other address leaves by the exit's link.
func TestEgressExitOwnAddressesRefused(t *testing.T) {
	world := newTestEgressWorld(t)
	hairpin := netip.MustParseAddr("203.0.113.7")
	lan := netip.MustParseAddr("198.51.100.23")
	lanIpv6 := netip.MustParseAddr("2001:db8::23")
	world.site("exit-home.example", hairpin, "the exit host's own service")
	world.site("exit-lan.example", lan, "the exit host's other address")
	world.site("page.example", netip.MustParseAddr("192.0.2.80"), "a page")
	dialer := newTestEgressExitDialer(world)
	dialer.answer([]netip.Addr{lan, lanIpv6, hairpin})
	session, err := world.egress(nil, dialer).Session(context.Background(), &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressExits, Exit: "sidecar:exit-host"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if session.Mode() != sidecar.AclComputeEgressExits || dialer.openCount() != 1 {
		t.Fatalf("the session: %v over %d links", session.Mode(), dialer.openCount())
	}
	if !slices.Equal(session.Check().ExitAddresses, []netip.Addr{lan, lanIpv6, hairpin}) {
		t.Errorf("the session's check holds %v", session.Check().ExitAddresses)
	}
	for _, host := range []string{"exit-home.example", "exit-lan.example", hairpin.String(), "::ffff:" + hairpin.String(), lanIpv6.String()} {
		if _, err := session.Resolve(context.Background(), host); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
			t.Errorf("the exit's own %s: %v", host, err)
		}
	}
	if _, err := session.DialPinned(context.Background(), "exit-home.example", 443, []netip.Addr{hairpin}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("a pinned dial to the exit's public address: %v", err)
	}
	if _, err := world.client(session).Get("https://exit-home.example/"); err == nil {
		t.Errorf("a GET reached the exit's own service by its public address")
	}
	response, err := world.client(session).Get("https://page.example/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != "a page" {
		t.Errorf("a page through the exit: %d %q", response.StatusCode, body)
	}
	for _, dial := range world.exitDials() {
		if strings.Contains(dial, hairpin.String()) || strings.Contains(dial, lan.String()) {
			t.Errorf("the exit dialed its own address: %s", dial)
		}
	}
	if asked := world.links.askedArgs(); len(asked) != 0 {
		t.Errorf("exits opened an auto link")
	}
}

// The host's exit dialer, over the world's in-process exit: each link it opens is an exit of the world, and the exit's
// own addresses are what the test has it answer, or nothing.
type testEgressExitDialer struct {
	world *testEgressWorld

	stateLock sync.Mutex
	addresses []netip.Addr
	answered  bool
	// set before use: closed at the first ask, which then waits for its ctx
	wait     chan struct{}
	waitOnce sync.Once
	opened   []*testEgressLink
	asked    []sidecar.SidecarEgressLink
	selected string
}

func newTestEgressExitDialer(world *testEgressWorld) *testEgressExitDialer {
	return &testEgressExitDialer{world: world}
}

// Has the exit answer addresses as its own.
func (self *testEgressExitDialer) answer(addresses []netip.Addr) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addresses, self.answered = slices.Clone(addresses), true
}

func (self *testEgressExitDialer) openCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.opened)
}

func (self *testEgressExitDialer) openedLinks() []*testEgressLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.opened)
}

func (self *testEgressExitDialer) askedLinks() []sidecar.SidecarEgressLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked)
}

func (self *testEgressExitDialer) selector() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.selected
}

func (self *testEgressExitDialer) OpenExit(ctx context.Context, selector string, receive connect.ReceivePacketFunction) (sidecar.SidecarEgressLink, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	exitId := sidecar.NewId()
	link := newTestEgressLink(ctx, exitId, self.world.route(exitId), receive)
	self.opened = append(self.opened, link)
	self.selected = selector
	return link, nil
}

func (self *testEgressExitDialer) ExitAddresses(ctx context.Context, link sidecar.SidecarEgressLink) ([]netip.Addr, bool) {
	addresses, answered, wait := func() ([]netip.Addr, bool, chan struct{}) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.asked = append(self.asked, link)
		return slices.Clone(self.addresses), self.answered, self.wait
	}()
	if wait != nil {
		self.waitOnce.Do(func() { close(wait) })
		<-ctx.Done()
		return nil, false
	}
	return addresses, answered
}

// The network's addresses and names must be known before a session opens: either unknown refuses it with nothing
// opened; the network's own prefixes refuse a lookup that answers into them.
func TestEgressNetworkUnknownRefused(t *testing.T) {
	world := newTestEgressWorld(t)
	egress := world.egress(nil, nil)
	world.network.known = false
	if _, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNetworkUnknown {
		t.Errorf("the network's addresses unknown: %v", err)
	}
	world.network.known = true
	world.network.suffixesErr = errors.New("planted: the zone does not read")
	if _, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeNetworkUnknown {
		t.Errorf("the network's names unknown: %v", err)
	}
	if asked := world.links.askedArgs(); len(asked) != 0 {
		t.Errorf("an unknown network opened %d links", len(asked))
	}
	world.network.suffixesErr = nil
	world.network.prefixes = []netip.Prefix{netip.MustParsePrefix("198.51.100.128/25")}
	world.doh.answer("routed.example", netip.MustParseAddr("198.51.100.130"))
	session, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := session.Resolve(context.Background(), "routed.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("an answer in a routed subnet: %v", err)
	}
	// a literal is checked as an answer is
	if _, err := session.Resolve(context.Background(), "198.51.100.140"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeAddressRefused {
		t.Errorf("a literal in a routed subnet: %v", err)
	}
	if addrs, err := session.Resolve(context.Background(), "198.51.100.20"); err != nil || len(addrs) != 1 {
		t.Errorf("a public literal: %v, %v", addrs, err)
	}
	// a refused port is refused before any socket
	if _, err := session.DialPinned(context.Background(), "page.example", 25, []netip.Addr{netip.MustParseAddr("192.0.2.80")}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodePortRefused {
		t.Errorf("port 25: %v", err)
	}
	if dials := world.exitDials(); slices.ContainsFunc(dials, func(dial string) bool { return strings.HasSuffix(dial, ":25") }) {
		t.Errorf("port 25 was dialed: %v", dials)
	}
}

// The egress holds at most its window bound of sessions, refusing the next as busy until one closes, here where no
// call may wait (TestEgressWindowWaits where one may).
func TestEgressWindowBound(t *testing.T) {
	world := newTestEgressWorld(t)
	egress := world.egress(func(settings *sidecar.FetchSettings) {
		settings.EgressWindowMaxCount = 1
		settings.DeviceLimit = &sidecar.DeviceLimitSettings{}
	}, nil)
	first, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeBusy {
		t.Errorf("a second session: %v", err)
	}
	first.Close()
	second, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatalf("a session after the first closed: %v", err)
	}
	second.Close()
	// a refused session gives its slot back
	world.links.refuse = errors.New("planted")
	egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	world.links.refuse = nil
	third, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatalf("a session after a refused one: %v", err)
	}
	// the egress's end ends the sessions it holds, each with its window
	egress.Close()
	if _, err := third.Resolve(context.Background(), "page.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a session of a closed egress: %v", err)
	}
	world.links.stateLock.Lock()
	opened := slices.Clone(world.links.opened)
	world.links.stateLock.Unlock()
	if last := opened[len(opened)-1]; !last.isClosed() {
		t.Errorf("the closed egress's window was left open")
	}
	third.Close()
}

// Model calls have windows of their own (§53.7): the tools' calls holding every one of theirs refuse no model call, nor
// model calls holding theirs a tool's, and each count gives back only its own.
func TestEgressModelWindowsAreTheirOwn(t *testing.T) {
	world := newTestEgressWorld(t)
	egress := world.egress(func(settings *sidecar.FetchSettings) {
		settings.EgressWindowMaxCount = 2
		settings.EgressModelWindowMaxCount = 1
		// a call past its count is refused at once
		settings.DeviceLimit = &sidecar.DeviceLimitSettings{}
	}, nil)
	open := func(model bool) (*sidecar.SidecarEgressSession, sidecar.SidecarEgressCode) {
		session, err := egress.Session(context.Background(), &sidecar.SidecarEgressSessionArgs{Model: model})
		return session, sidecar.SidecarEgressCodeOf(err)
	}
	held := map[bool][]*sidecar.SidecarEgressSession{}
	for _, model := range []bool{false, false, true} {
		session, code := open(model)
		if session == nil {
			t.Fatalf("a session, model %t, beside %d: %s", model, len(held[false])+len(held[true]), code)
		}
		held[model] = append(held[model], session)
	}
	for _, model := range []bool{false, true} {
		if _, code := open(model); code != sidecar.SidecarEgressCodeBusy {
			t.Errorf("a session past its own count, model %t: %q", model, code)
		}
	}
	for _, model := range []bool{false, true} {
		held[model][0].Close()
		if _, code := open(!model); code != sidecar.SidecarEgressCodeBusy {
			t.Errorf("a closed session, model %t, made room for the other kind: %q", model, code)
		}
		session, code := open(model)
		if session == nil {
			t.Fatalf("a session in its own kind's place, model %t: %s", model, code)
		}
		held[model][0] = session
	}
	for _, sessions := range held {
		for _, session := range sessions {
			session.Close()
		}
	}
}

// Ask for a country and require that very country before the first lookup.
// Real connect NAT and the fake exit exercise the public session boundary.
func TestModelEgressCountry(t *testing.T) {
	for _, country := range []string{"CA", "de", ""} {
		world := newTestEgressWorld(t)
		world.links.country = country
		egress := world.egress(nil, nil)
		session, err := egress.Session(t.Context(), &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressAuto, Country: "ca"})
		asked := world.links.askedArgs()
		if len(asked) != 1 || asked[0].Country != "ca" {
			t.Fatalf("country selector missing: %v", asked)
		}
		if country != "CA" {
			if err == nil || session != nil || !world.links.opened[0].isClosed() {
				t.Fatalf("the exit in %q was usable", country)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		_, seen := session.Exit()
		session.Close()
		if seen != country {
			t.Fatal(seen)
		}
	}
}
