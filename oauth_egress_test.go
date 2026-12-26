//go:build !ios_extension && !sidecar_http

// The service egress (DESIGN-COMPUTE §25.8, §23.7; CONN-M13-02): one exit a route keeps, asked for by its client id
// on every device, replaced only when it fails and written with its reason before its use; exits and direct by the
// policy and the record; private names over the overlay with their keys pinned; and nothing reached unchecked, nor a
// credential carried across a redirect. Every call runs against a synthetic HTTPS server reached through a fake dialer
// of exits and a fake overlay. The page uses only in-memory connections.

package sidecar_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The hosts the tests serve, synthetic.
const (
	testServiceApiHost     = "api.service.example"
	testServiceOtherHost   = "other.service.example"
	testServicePrivateHost = "calendar.home.net.example"
)

// A test certificate authority and its leaves by host.
type testServiceAuthority struct {
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	pool    *x509.CertPool

	stateLock  sync.Mutex
	hostLeaves map[string]*tls.Certificate
}

func newTestServiceAuthority(t *testing.T) *testServiceAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "service egress test authority"},
		NotBefore:             time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &testServiceAuthority{root: root, rootKey: key, pool: pool, hostLeaves: map[string]*tls.Certificate{}}
}

// A leaf for host under the authority, made once.
func (self *testServiceAuthority) leaf(host string) (*tls.Certificate, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if leaf, ok := self.hostLeaves[host]; ok {
		return leaf, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(int64(2 + len(self.hostLeaves))),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, self.root, key.Public(), self.rootKey)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if leaf.Leaf, err = x509.ParseCertificate(der); err != nil {
		return nil, err
	}
	self.hostLeaves[host] = leaf
	return leaf, nil
}

// The SHA-256 of host's leaf's SubjectPublicKeyInfo: the pin a save would take.
func (self *testServiceAuthority) pin(t *testing.T, host string) []byte {
	t.Helper()
	leaf, err := self.leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.Leaf.RawSubjectPublicKeyInfo)
	return sum[:]
}

// One request a server took.
type testServiceRequest struct {
	host          string
	path          string
	authorization string
	cookie        string
	userAgent     string
}

// What a server answers for one path, ahead of any redirect: a discovery document, or a status alone.
type testServiceAnswer struct {
	status int
	body   string
}

// A server for the tests' hosts: HTTPS under the authority by SNI, and plain http on a listener of its own.
type testServiceServer struct {
	authority *testServiceAuthority
	tlsPipe   *testServiceListener
	plainPipe *testServiceListener

	stateLock sync.Mutex
	requests  []*testServiceRequest
	// host to the status and Location it answers, 200 with no Location by default
	hostRedirects map[string]string
	// path to what it answers on every host, ahead of a redirect
	pathAnswers map[string]*testServiceAnswer
}

func newTestServiceServer(t *testing.T, authority *testServiceAuthority) *testServiceServer {
	t.Helper()
	self := &testServiceServer{
		authority:     authority,
		tlsPipe:       newTestServiceListener(t),
		plainPipe:     newTestServiceListener(t),
		hostRedirects: map[string]string{},
		pathAnswers:   map[string]*testServiceAnswer{},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		var redirect string
		var answer *testServiceAnswer
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.requests = append(self.requests, &testServiceRequest{
				host:          host,
				path:          r.URL.EscapedPath(),
				authorization: r.Header.Get("Authorization"),
				cookie:        r.Header.Get("Cookie"),
				userAgent:     r.Header.Get("User-Agent"),
			})
			redirect = self.hostRedirects[host]
			answer = self.pathAnswers[r.URL.EscapedPath()]
		}()
		if answer != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(answer.status)
			io.WriteString(w, answer.body)
			return
		}
		if redirect != "" {
			w.Header().Set("Location", redirect)
			w.WriteHeader(http.StatusFound)
			return
		}
		io.WriteString(w, "ok "+host)
	})
	// a refused handshake is what several tests mean to cause, so the servers log none
	quiet := log.New(io.Discard, "", 0)
	tlsServer := &http.Server{Handler: handler, ErrorLog: quiet, TLSConfig: &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return authority.leaf(hello.ServerName)
		},
	}}
	plainServer := &http.Server{Handler: handler, ErrorLog: quiet}
	go tlsServer.Serve(tls.NewListener(self.tlsPipe, tlsServer.TLSConfig))
	go plainServer.Serve(self.plainPipe)
	t.Cleanup(func() {
		tlsServer.Close()
		plainServer.Close()
		self.tlsPipe.Close()
		self.plainPipe.Close()
	})
	return self
}

// The requests the server took, in order.
func (self *testServiceServer) taken() []*testServiceRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

func (self *testServiceServer) redirect(host string, location string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hostRedirects[host] = location
}

// Answers path on every host with status and body.
func (self *testServiceServer) answer(path string, status int, body string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pathAnswers[path] = &testServiceAnswer{status: status, body: body}
}

// An ordered log of what the dialer, the overlay and the record did, shared by a test's fakes.
type testServiceEvents struct {
	stateLock sync.Mutex
	events    []string
}

func (self *testServiceEvents) add(format string, args ...any) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.events = append(self.events, fmt.Sprintf(format, args...))
}

func (self *testServiceEvents) list() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.events)
}

// The index of the first event with prefix, -1 for none.
func (self *testServiceEvents) index(prefix string) int {
	return slices.IndexFunc(self.list(), func(event string) bool { return strings.HasPrefix(event, prefix) })
}

// One exit the fake egress offers.
type testServiceExit struct {
	clientId sidecar.Id
	country  string
}

// A fake of FETCH-M13-01's egress: exits by client id, each answering, gone or silent; every lookup answering the
// address set for its host; every dial reaching the in-memory server.
type testServiceDialer struct {
	server *testServiceServer
	events *testServiceEvents
	name   string

	stateLock sync.Mutex
	exits     []*testServiceExit
	// exits whose window never opens, and exits whose lookups never answer, until their context ends
	silentExits   map[sidecar.Id]bool
	silentResolve map[sidecar.Id]bool
	// exits whose lookups end by the egress's own bound of ten seconds on its clock, with this error
	lookupErrs  map[sidecar.Id]error
	clock       *sidecartest.FakeClock
	goneExits   map[sidecar.Id]bool
	hostAddrs   map[string][]netip.Addr
	sessionArgs []*sidecar.ServiceEgressDialArgs
	unavailable bool
	// a silent exit's window or lookup sends here as it starts to wait, so a test moves the clock only once it waits
	waiting chan string
}

func newTestServiceDialer(name string, server *testServiceServer, events *testServiceEvents, exits ...*testServiceExit) *testServiceDialer {
	return &testServiceDialer{
		server:        server,
		events:        events,
		name:          name,
		exits:         exits,
		silentExits:   map[sidecar.Id]bool{},
		silentResolve: map[sidecar.Id]bool{},
		lookupErrs:    map[sidecar.Id]error{},
		goneExits:     map[sidecar.Id]bool{},
		hostAddrs:     map[string][]netip.Addr{},
		waiting:       make(chan string, 8),
	}
}

// Marks an exit as left the network: pinned it answers gone, and no choice offers it.
func (self *testServiceDialer) setGone(clientId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.goneExits[clientId] = true
}

// Waits until a silent window or lookup starts to wait, or the guard ends.
func (self *testServiceDialer) awaitWaiting(t *testing.T, guard context.Context) string {
	t.Helper()
	select {
	case what := <-self.waiting:
		return what
	case <-guard.Done():
		t.Fatal("nothing waited on a silent exit")
		return ""
	}
}

// The name of an exit in events: its index among the dialer's exits, a letter.
func (self *testServiceDialer) exitName(clientId sidecar.Id) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for index, exit := range self.exits {
		if exit.clientId == clientId {
			return string(rune('A' + index))
		}
	}
	return "-"
}

func (self *testServiceDialer) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	copied := *args
	copied.Exclude = slices.Clone(args.Exclude)
	if args.ClientId != nil {
		clientId := *args.ClientId
		copied.ClientId = &clientId
	}
	var unavailable, silent, gone bool
	var chosen *testServiceExit
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sessionArgs = append(self.sessionArgs, &copied)
		unavailable = self.unavailable
		if args.Egress != sidecar.AclComputeEgressAuto {
			chosen = &testServiceExit{}
			return
		}
		if args.ClientId != nil {
			silent, gone = self.silentExits[*args.ClientId], self.goneExits[*args.ClientId]
			for _, exit := range self.exits {
				if exit.clientId == *args.ClientId {
					chosen = exit
				}
			}
			return
		}
		// the first exit not excluded or gone, in the device's country where one is
		for _, exit := range self.exits {
			if slices.Contains(args.Exclude, exit.clientId) || self.goneExits[exit.clientId] {
				continue
			}
			if chosen == nil || (exit.country == args.Country && chosen.country != args.Country) {
				chosen = exit
			}
		}
	}()
	switch {
	case args.Egress != sidecar.AclComputeEgressAuto:
		self.events.add("%s session %s %s", self.name, args.Egress, args.Exit)
	case args.ClientId != nil:
		self.events.add("%s session pin %s", self.name, self.exitName(*args.ClientId))
	default:
		self.events.add("%s session choose", self.name)
	}
	if unavailable {
		return nil, sidecar.ErrServiceEgressUnavailable
	}
	if gone || (args.ClientId != nil && chosen == nil) {
		return nil, sidecar.ErrServiceEgressExitGone
	}
	if silent {
		self.waiting <- "session " + self.exitName(*args.ClientId)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if chosen == nil {
		return nil, errors.New("the fake egress offers no exit")
	}
	return &testServiceDialSession{dialer: self, exit: chosen}, nil
}

// The arguments of every session asked for, in order.
func (self *testServiceDialer) sessions() []*sidecar.ServiceEgressDialArgs {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sessionArgs)
}

type testServiceDialSession struct {
	dialer *testServiceDialer
	exit   *testServiceExit
}

func (self *testServiceDialSession) Exit() (sidecar.Id, string) {
	return self.exit.clientId, self.exit.country
}

func (self *testServiceDialSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	self.dialer.events.add("%s resolve %s", self.dialer.name, self.dialer.exitName(self.exit.clientId))
	var silent bool
	var lookupErr error
	var addrs []netip.Addr
	func() {
		self.dialer.stateLock.Lock()
		defer self.dialer.stateLock.Unlock()
		silent = self.dialer.silentResolve[self.exit.clientId]
		lookupErr = self.dialer.lookupErrs[self.exit.clientId]
		addrs, _ = self.dialer.hostAddrs[host]
	}()
	if lookupErr != nil {
		ended := self.dialer.clock.After(10 * time.Second)
		self.dialer.waiting <- "resolve " + self.dialer.exitName(self.exit.clientId)
		select {
		case <-ended:
		case <-ctx.Done():
		}
		return nil, lookupErr
	}
	if silent {
		self.dialer.waiting <- "resolve " + self.dialer.exitName(self.exit.clientId)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if addrs == nil {
		addrs = []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	}
	return addrs, nil
}

func (self *testServiceDialSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	self.dialer.events.add("%s dial %s %s:%d", self.dialer.name, self.dialer.exitName(self.exit.clientId), host, port)
	return self.dialer.server.tlsPipe.dial(ctx)
}

func (self *testServiceDialSession) Close() error {
	return nil
}

// A record's exit, written conditionally on the exit read, as a connection's or a link's store writes it.
type testServiceRecord struct {
	events *testServiceEvents

	stateLock sync.Mutex
	exit      *sidecar.ServiceExit
	writes    int
}

func (self *testServiceRecord) keep(ctx context.Context, previous *sidecar.ServiceExit, next *sidecar.ServiceExit) (*sidecar.ServiceExit, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	same := (previous == nil && self.exit == nil) ||
		(previous != nil && self.exit != nil && previous.ClientId == self.exit.ClientId && previous.ChosenMs == self.exit.ChosenMs)
	if !same {
		self.events.add("keep lost")
		return self.exit, nil
	}
	reason := "first"
	if 0 < len(next.Changes) {
		reason = string(next.Changes[len(next.Changes)-1].Reason)
	}
	self.events.add("keep %s %s", next.ClientId, reason)
	self.exit = next
	self.writes += 1
	return next, nil
}

func (self *testServiceRecord) kept() (*sidecar.ServiceExit, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.exit, self.writes
}

// A fake of the host's overlay seam: names under one zone are private, each answering an overlay address.
type testServiceOverlay struct {
	server  *testServiceServer
	events  *testServiceEvents
	sidecar bool
	// what a dial does on its context first; nil for nothing
	dialing func(ctx context.Context) error
}

func (self *testServiceOverlay) PrivateName(host string) bool {
	return strings.HasSuffix(host, ".net.example")
}

func (self *testServiceOverlay) Resolve(ctx context.Context, host string) (netip.Addr, bool, error) {
	self.events.add("overlay resolve %s", host)
	return netip.MustParseAddr("100.64.0.5"), self.sidecar, nil
}

func (self *testServiceOverlay) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	self.events.add("overlay dial %s", address)
	if self.dialing != nil {
		if err := self.dialing(ctx); err != nil {
			return nil, err
		}
	}
	if address.Port() == 443 {
		return self.server.tlsPipe.dial(ctx)
	}
	return self.server.plainPipe.dial(ctx)
}

// A test's world: the authority, the server, the clock and the events.
type testServiceWorld struct {
	authority *testServiceAuthority
	server    *testServiceServer
	clock     *sidecartest.FakeClock
	events    *testServiceEvents
}

func newTestServiceWorld(t *testing.T) *testServiceWorld {
	t.Helper()
	authority := newTestServiceAuthority(t)
	return &testServiceWorld{
		authority: authority,
		server:    newTestServiceServer(t, authority),
		clock:     sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		events:    &testServiceEvents{},
	}
}

// An egress over dialer, and overlay where one is given, on the world's clock, trusting its authority.
func (self *testServiceWorld) egress(t *testing.T, dialer sidecar.ServiceEgressDialer, overlay sidecar.ServiceEgressOverlay, country string, settings *sidecar.ServiceEgressSettings) *sidecar.ServiceEgress {
	t.Helper()
	egress, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{
		Settings: settings,
		Dialer:   dialer,
		Overlay:  overlay,
		Country:  func() string { return country },
		Clock:    self.clock,
		RootCAs:  self.authority.pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	return egress
}

// The network's route under auto, the default.
func testServiceAutoPolicy() *sidecar.ComputeRoutePolicy {
	return &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressAuto}
}

// The API host on 443, as a connection lists it.
func testServiceApiHosts() []*sidecar.ServiceEgressHost {
	return []*sidecar.ServiceEgressHost{{Name: testServiceApiHost, Port: 443}}
}

// A GET of url through session with a bearer token, its body read: the status and body, or the error.
func testServiceGet(session *sidecar.ServiceEgressSession, url string) (int, string, error) {
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return 0, "", err
	}
	request.Header.Set("Authorization", "Bearer test-token-not-a-credential")
	response, err := session.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return response.StatusCode, string(body), err
}

// A device's first call chooses the exit in its country and writes it before use; the member's second device asks its
// own egress for that exit by its client id, so both devices' calls leave from one address.
func TestServiceEgressPinsExitByClientId(t *testing.T) {
	world := newTestServiceWorld(t)
	exitA := &testServiceExit{clientId: sidecar.NewId(), country: "de"}
	exitB := &testServiceExit{clientId: sidecar.NewId(), country: "fr"}
	record := &testServiceRecord{events: world.events}

	first := newTestServiceDialer("first", world.server, world.events, exitA, exitB)
	session, err := world.egress(t, first, nil, "fr", nil).Session(&sidecar.ServiceEgressSessionArgs{
		Policy:   testServiceAutoPolicy(),
		Route:    &sidecar.ServiceRoute{},
		Hosts:    testServiceApiHosts(),
		KeepExit: record.keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	status, body, err := testServiceGet(session, "https://"+testServiceApiHost+"/v1/items")
	if err != nil || status != http.StatusOK || body != "ok "+testServiceApiHost {
		t.Fatalf("first device: %d %q %v", status, body, err)
	}
	kept, writes := record.kept()
	if kept == nil || kept.ClientId != exitB.clientId || kept.Country != "fr" || writes != 1 || len(kept.Changes) != 0 {
		t.Fatalf("the record keeps %+v after %d writes, want the exit in the device's country, written once", kept, writes)
	}
	if kept.ChosenMs != world.clock.Now().UnixMilli() {
		t.Errorf("chosen at %d, want %d", kept.ChosenMs, world.clock.Now().UnixMilli())
	}
	if exit := session.Exit(); exit == nil || exit.ClientId != exitB.clientId {
		t.Errorf("the session uses %+v", exit)
	}
	if args := first.sessions(); len(args) != 1 || args[0].ClientId != nil || args[0].Country != "fr" || args[0].Egress != sidecar.AclComputeEgressAuto {
		t.Errorf("the first device asked %+v, want one choice in its country", args)
	}
	if keep, resolve := world.events.index("keep "), world.events.index("first resolve"); keep < 0 || resolve < keep {
		t.Errorf("the exit was used before the record kept it: %q", world.events.list())
	}

	// the second device, in another country, asks for the same exit by its id and writes nothing
	second := newTestServiceDialer("second", world.server, world.events, exitA, exitB)
	other, err := world.egress(t, second, nil, "de", nil).Session(&sidecar.ServiceEgressSessionArgs{
		Policy:   testServiceAutoPolicy(),
		Route:    &sidecar.ServiceRoute{Exit: kept},
		Hosts:    testServiceApiHosts(),
		KeepExit: record.keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if status, _, err := testServiceGet(other, "https://"+testServiceApiHost+"/v1/items"); err != nil || status != http.StatusOK {
		t.Fatalf("second device: %d %v", status, err)
	}
	args := second.sessions()
	if len(args) != 1 || args[0].ClientId == nil || *args[0].ClientId != exitB.clientId {
		t.Fatalf("the second device asked %+v, want the record's exit by its client id", args)
	}
	if _, writes := record.kept(); writes != 1 {
		t.Errorf("the second device wrote the record: %d writes", writes)
	}
	if world.events.index("second dial B") < 0 {
		t.Errorf("the second device's call did not leave by exit B: %q", world.events.list())
	}
}

// A call to a private name goes over the sidecar's own network, and its trace hears of its own connection alone.
func TestServiceEgressPrivateCallsTraceHearsItsOwnConnectionAlone(t *testing.T) {
	world := newTestServiceWorld(t)
	overlay := &testServiceOverlay{server: world.server, events: world.events, sidecar: true, dialing: sidecar.DialsOwnRequestForTest}
	for _, host := range []*sidecar.ServiceEgressHost{
		{Name: testServicePrivateHost, Port: 8080, Private: true, PlainHttp: true},
		{Name: testServicePrivateHost, Port: 443, Private: true, PinnedSpkiSha256: world.authority.pin(t, testServicePrivateHost)},
	} {
		session, err := world.egress(t, newTestServiceDialer("device", world.server, world.events), overlay, "", nil).Session(
			&sidecar.ServiceEgressSessionArgs{Policy: testServiceAutoPolicy(), Hosts: []*sidecar.ServiceEgressHost{host}})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		url := "https://" + testServicePrivateHost + "/dav/"
		if host.PlainHttp {
			url = "http://" + testServicePrivateHost + ":8080/dav/"
		}
		ctx, connections := sidecar.CountConnectionsForTest(t.Context())
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := session.Do(request)
		if err != nil {
			t.Fatalf("%s: %v", url, err)
		}
		response.Body.Close()
		if count := connections.Load(); count != 1 {
			t.Errorf("%s: the call's trace heard %d connections, want its own", url, count)
		}
	}
}

// The write of a session's first exit is a request on the way to the call's own: the call's trace hears of its own
// connection alone, so a call that got none reads as never sent.
func TestServiceEgressCallsTraceHearsItsOwnConnectionAlone(t *testing.T) {
	world := newTestServiceWorld(t)
	for _, reached := range []bool{false, true} {
		record := &testServiceRecord{events: world.events}
		dialer := newTestServiceDialer("device", world.server, world.events, &testServiceExit{clientId: sidecar.NewId(), country: "de"})
		if !reached {
			dialer.hostAddrs[testServiceApiHost] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		session, err := world.egress(t, dialer, nil, "de", nil).Session(&sidecar.ServiceEgressSessionArgs{
			Policy: testServiceAutoPolicy(),
			Route:  &sidecar.ServiceRoute{},
			Hosts:  testServiceApiHosts(),
			KeepExit: func(ctx context.Context, previous *sidecar.ServiceExit, next *sidecar.ServiceExit) (*sidecar.ServiceExit, error) {
				if err := sidecar.DialsOwnRequestForTest(ctx); err != nil {
					return nil, err
				}
				return record.keep(ctx, previous, next)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		ctx, connections := sidecar.CountConnectionsForTest(t.Context())
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+testServiceApiHost+"/v1/items", nil)
		if err != nil {
			t.Fatal(err)
		}
		want := int64(0)
		response, err := session.Do(request)
		if err == nil {
			response.Body.Close()
			want = 1
		}
		if (err == nil) != reached {
			t.Fatalf("reached %t: %v", reached, err)
		}
		if _, writes := record.kept(); writes != 1 {
			t.Fatalf("reached %t: the exit was written %d times", reached, writes)
		}
		if count := connections.Load(); count != want {
			t.Fatalf("reached %t: the call's trace heard %d connections, want %d", reached, count, want)
		}
	}
}

// An exit that does not answer within 20 s of the fake clock is replaced by the next, its reason written into the record
// before anything goes through the new exit; one that has left the network is replaced at once, as gone.
func TestServiceEgressFailoverWritesReasonFirst(t *testing.T) {
	world := newTestServiceWorld(t)
	exitA := &testServiceExit{clientId: sidecar.NewId(), country: "de"}
	exitB := &testServiceExit{clientId: sidecar.NewId(), country: "de"}
	exitC := &testServiceExit{clientId: sidecar.NewId(), country: "de"}
	dialer := newTestServiceDialer("device", world.server, world.events, exitA, exitB, exitC)
	dialer.silentExits[exitA.clientId] = true
	start := world.clock.Now()
	record := &testServiceRecord{events: world.events, exit: &sidecar.ServiceExit{ClientId: exitA.clientId, Country: "de", ChosenMs: start.Add(-time.Hour).UnixMilli()}}
	egress := world.egress(t, dialer, nil, "de", nil)

	open := func() *sidecar.ServiceEgressSession {
		kept, _ := record.kept()
		session, err := egress.Session(&sidecar.ServiceEgressSessionArgs{
			Policy:   testServiceAutoPolicy(),
			Route:    &sidecar.ServiceRoute{Exit: kept},
			Hosts:    testServiceApiHosts(),
			KeepExit: record.keep,
		})
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	session := open()
	defer session.Close()
	type answer struct {
		status int
		err    error
	}
	answers := make(chan answer, 1)
	go func() {
		status, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/v1/items")
		answers <- answer{status: status, err: err}
	}()
	guard, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if what := dialer.awaitWaiting(t, guard); what != "session A" {
		t.Fatalf("%s waited, want the window to A", what)
	}
	world.clock.Advance(20*time.Second - time.Millisecond)
	if world.events.index("keep ") != -1 || world.events.index("device session choose") != -1 {
		t.Fatalf("the exit was replaced before 20 s: %q", world.events.list())
	}
	world.clock.Advance(time.Millisecond)
	var got answer
	select {
	case got = <-answers:
	case <-guard.Done():
		t.Fatal("the call did not finish after the exit's 20 s")
	}
	if got.err != nil || got.status != http.StatusOK {
		t.Fatalf("after the failover: %d %v", got.status, got.err)
	}
	kept, _ := record.kept()
	if kept == nil || kept.ClientId != exitB.clientId || len(kept.Changes) != 1 ||
		kept.Changes[0].Reason != sidecar.ServiceExitReasonUnanswered || kept.Changes[0].AtMs != start.Add(20*time.Second).UnixMilli() {
		t.Fatalf("the record keeps %+v, want exit B with one unanswered change at 20 s", kept)
	}
	keep, resolve := world.events.index("keep "+exitB.clientId.String()), world.events.index("device resolve B")
	if keep < 0 || resolve < keep || world.events.index("device dial B") < resolve {
		t.Errorf("the new exit was used before its reason was written: %q", world.events.list())
	}
	if args := dialer.sessions(); len(args) != 2 || !slices.Contains(args[1].Exclude, exitA.clientId) {
		t.Errorf("the replacement's choice %+v does not exclude the silent exit", args)
	}

	// B leaves the network, and A with it: the next session replaces B at once, as gone, keeping the change before it
	dialer.setGone(exitA.clientId)
	dialer.setGone(exitB.clientId)
	next := open()
	defer next.Close()
	if status, _, err := testServiceGet(next, "https://"+testServiceApiHost+"/v1/items"); err != nil || status != http.StatusOK {
		t.Fatalf("after B left: %d %v", status, err)
	}
	kept, _ = record.kept()
	if kept == nil || kept.ClientId != exitC.clientId || len(kept.Changes) != 2 || kept.Changes[1].Reason != sidecar.ServiceExitReasonGone {
		t.Fatalf("the record keeps %+v, want exit C after a gone change", kept)
	}
}

// A lookup the kept exit opens but never answers is a silent exit too: replaced after 20 s, nothing of the request having
// left through it.
func TestServiceEgressFailoverOnSilentLookup(t *testing.T) {
	world := newTestServiceWorld(t)
	exitA := &testServiceExit{clientId: sidecar.NewId()}
	exitB := &testServiceExit{clientId: sidecar.NewId()}
	dialer := newTestServiceDialer("device", world.server, world.events, exitA, exitB)
	dialer.silentResolve[exitA.clientId] = true
	record := &testServiceRecord{events: world.events, exit: &sidecar.ServiceExit{ClientId: exitA.clientId, ChosenMs: world.clock.Now().UnixMilli()}}
	session, err := world.egress(t, dialer, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{
		Policy:   testServiceAutoPolicy(),
		Route:    &sidecar.ServiceRoute{Exit: record.exit},
		Hosts:    testServiceApiHosts(),
		KeepExit: record.keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	answers := make(chan error, 1)
	go func() {
		_, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/v1/items")
		answers <- err
	}()
	guard, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if what := dialer.awaitWaiting(t, guard); what != "resolve A" {
		t.Fatalf("%s waited, want the lookup through A", what)
	}
	world.clock.Advance(20 * time.Second)
	select {
	case err := <-answers:
		if err != nil {
			t.Fatal(err)
		}
	case <-guard.Done():
		t.Fatal("the call did not finish")
	}
	if kept, _ := record.kept(); kept.ClientId != exitB.clientId || world.events.index("device dial A") != -1 {
		t.Errorf("the record keeps %+v; events %q", kept, world.events.list())
	}
}

// The egress ends a lookup by its own bound, half the exit's time. One in which nothing answered is asked again until the
// exit's 20 s are over and the exit is replaced; one the exit answered, of a name whose servers are slow, fails its call
// and changes nothing.
func TestServiceEgressTellsASilentExitFromASlowName(t *testing.T) {
	for _, silent := range []bool{true, false} {
		world := newTestServiceWorld(t)
		exitA := &testServiceExit{clientId: sidecar.NewId()}
		exitB := &testServiceExit{clientId: sidecar.NewId()}
		dialer := newTestServiceDialer("device", world.server, world.events, exitA, exitB)
		dialer.clock = world.clock
		dialer.lookupErrs[exitA.clientId] = sidecar.ErrServiceEgressUnresolved
		if silent {
			dialer.lookupErrs[exitA.clientId] = sidecar.ErrServiceEgressExitSilent
		}
		start := world.clock.Now()
		record := &testServiceRecord{events: world.events, exit: &sidecar.ServiceExit{ClientId: exitA.clientId, ChosenMs: start.UnixMilli()}}
		session, err := world.egress(t, dialer, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{
			Policy:   testServiceAutoPolicy(),
			Route:    &sidecar.ServiceRoute{Exit: record.exit},
			Hosts:    testServiceApiHosts(),
			KeepExit: record.keep,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		answers := make(chan error, 1)
		go func() {
			_, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/v1/items")
			answers <- err
		}()
		guard, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if what := dialer.awaitWaiting(t, guard); what != "resolve A" {
			t.Fatalf("silent %t: %s waited, want the lookup through A", silent, what)
		}
		if err := testAwaitTimerAt(guard, world.clock, start.Add(20*time.Second)); err != nil {
			t.Fatal(err)
		}
		world.clock.Advance(10 * time.Second)
		if silent {
			// the second before it is asked again
			if err := testAwaitTimerAt(guard, world.clock, start.Add(11*time.Second)); err != nil {
				t.Fatal(err)
			}
			world.clock.Advance(time.Second)
			if what := dialer.awaitWaiting(t, guard); what != "resolve A" {
				t.Fatalf("%s waited, want a second lookup through A", what)
			}
			world.clock.Advance(9*time.Second - time.Millisecond)
			if _, writes := record.kept(); writes != 0 || world.events.index("device session choose") != -1 {
				t.Fatalf("the exit was replaced before 20 s: %q", world.events.list())
			}
			world.clock.Advance(time.Millisecond)
		}
		select {
		case err = <-answers:
		case <-guard.Done():
			t.Fatalf("silent %t: the call did not finish", silent)
		}
		kept, writes := record.kept()
		if silent {
			if err != nil || kept.ClientId != exitB.clientId || len(kept.Changes) != 1 || kept.Changes[0].Reason != sidecar.ServiceExitReasonUnanswered ||
				kept.Changes[0].AtMs != start.Add(20*time.Second).UnixMilli() {
				t.Errorf("a silent exit: %v, the record keeps %+v", err, kept)
			}
		} else if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable || writes != 0 || len(dialer.sessions()) != 1 {
			t.Errorf("a slow name: %v, %d writes, events %q", err, writes, world.events.list())
		}
	}
}

// Two devices replacing one failed exit at once: the one whose write lost follows the exit the other wrote, writing
// nothing of its own.
func TestServiceEgressFollowsAnotherDevicesExit(t *testing.T) {
	world := newTestServiceWorld(t)
	exitA := &testServiceExit{clientId: sidecar.NewId()}
	exitB := &testServiceExit{clientId: sidecar.NewId()}
	exitC := &testServiceExit{clientId: sidecar.NewId()}
	dialer := newTestServiceDialer("device", world.server, world.events, exitA, exitB, exitC)
	dialer.goneExits[exitA.clientId] = true
	failed := &sidecar.ServiceExit{ClientId: exitA.clientId, ChosenMs: world.clock.Now().UnixMilli()}
	// the other device's replacement, C, already in the record
	record := &testServiceRecord{events: world.events, exit: &sidecar.ServiceExit{
		ClientId: exitC.clientId,
		ChosenMs: world.clock.Now().UnixMilli(),
		Changes:  []*sidecar.ServiceExitChange{{AtMs: world.clock.Now().UnixMilli(), Reason: sidecar.ServiceExitReasonGone}},
	}}
	session, err := world.egress(t, dialer, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{
		Policy:   testServiceAutoPolicy(),
		Route:    &sidecar.ServiceRoute{Exit: failed},
		Hosts:    testServiceApiHosts(),
		KeepExit: record.keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if status, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/v1/items"); err != nil || status != http.StatusOK {
		t.Fatalf("%d %v", status, err)
	}
	if _, writes := record.kept(); writes != 0 || world.events.index("keep lost") < 0 {
		t.Errorf("%d writes, events %q: the losing device wrote", writes, world.events.list())
	}
	if exit := session.Exit(); exit == nil || exit.ClientId != exitC.clientId || world.events.index("device dial C") < 0 {
		t.Errorf("the session uses %+v, events %q, want the other device's exit C", exit, world.events.list())
	}
}

// The changes of the last 30 days are counted, and direct is offered past two; a replacement keeps only those changes,
// the newest within the settings' bound.
func TestServiceEgressChangesCounted(t *testing.T) {
	world := newTestServiceWorld(t)
	settings := sidecar.DefaultServiceEgressSettings()
	now := world.clock.Now()
	at := func(ago time.Duration) *sidecar.ServiceExitChange {
		return &sidecar.ServiceExitChange{AtMs: now.Add(-ago).UnixMilli(), Reason: sidecar.ServiceExitReasonUnanswered}
	}
	exit := &sidecar.ServiceExit{ClientId: sidecar.NewId(), ChosenMs: now.UnixMilli(), Changes: []*sidecar.ServiceExitChange{
		at(31 * 24 * time.Hour), at(20 * 24 * time.Hour), at(24 * time.Hour),
	}}
	if count := exit.ChangeCount(now, settings); count != 2 || exit.OffersDirect(now, settings) {
		t.Fatalf("%d changes in 30 days, offering direct %t: want 2, not offered", count, exit.OffersDirect(now, settings))
	}
	exit.Changes = append(exit.Changes, at(time.Hour))
	if count := exit.ChangeCount(now, settings); count != 3 || !exit.OffersDirect(now, settings) {
		t.Fatalf("%d changes in 30 days, offering direct %t: want 3, offered", count, exit.OffersDirect(now, settings))
	}
	if (*sidecar.ServiceExit)(nil).ChangeCount(now, settings) != 0 {
		t.Error("no exit counts changes")
	}

	// a replacement drops the change past 30 days and keeps the newest two the bound allows, with its own
	bounded := sidecar.DefaultServiceEgressSettings()
	bounded.ExitChangeKeptMaxCount = 3
	exitB := &testServiceExit{clientId: sidecar.NewId()}
	dialer := newTestServiceDialer("device", world.server, world.events, &testServiceExit{clientId: exit.ClientId}, exitB)
	dialer.goneExits[exit.ClientId] = true
	record := &testServiceRecord{events: world.events, exit: exit}
	session, err := world.egress(t, dialer, nil, "", bounded).Session(&sidecar.ServiceEgressSessionArgs{
		Policy:   testServiceAutoPolicy(),
		Route:    &sidecar.ServiceRoute{Exit: exit},
		Hosts:    testServiceApiHosts(),
		KeepExit: record.keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/"); err != nil {
		t.Fatal(err)
	}
	kept, _ := record.kept()
	if kept.ClientId != exitB.clientId || len(kept.Changes) != 3 {
		t.Fatalf("the replacement keeps %+v", kept)
	}
	if kept.Changes[0].AtMs != now.Add(-24*time.Hour).UnixMilli() || kept.Changes[2].Reason != sidecar.ServiceExitReasonGone {
		t.Errorf("the replacement's changes %+v: want the day-old, the hour-old and its own", kept.Changes)
	}
	if !kept.OffersDirect(now, bounded) {
		t.Error("three changes in the window do not offer direct")
	}
}

// direct leaves from the device's own address, with no exit: where the person chose it under auto, and wherever the
// policy sets it; it neither reads nor writes the record's exit.
func TestServiceEgressDirect(t *testing.T) {
	world := newTestServiceWorld(t)
	exitA := &testServiceExit{clientId: sidecar.NewId()}
	kept := &sidecar.ServiceExit{ClientId: exitA.clientId, ChosenMs: world.clock.Now().UnixMilli()}
	cases := []struct {
		name   string
		policy *sidecar.ComputeRoutePolicy
		route  *sidecar.ServiceRoute
	}{
		{name: "the person's choice", policy: testServiceAutoPolicy(), route: &sidecar.ServiceRoute{Egress: sidecar.AclComputeEgressDirect, Exit: kept}},
		{name: "the policy's", policy: &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressDirect}, route: &sidecar.ServiceRoute{Exit: kept}},
	}
	for _, c := range cases {
		dialer := newTestServiceDialer(c.name, world.server, world.events, exitA)
		record := &testServiceRecord{events: world.events, exit: kept}
		session, err := world.egress(t, dialer, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{
			Policy:   c.policy,
			Route:    c.route,
			Hosts:    testServiceApiHosts(),
			KeepExit: record.keep,
		})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if session.Mode() != sidecar.AclComputeEgressDirect || session.Exit() != nil {
			t.Errorf("%s: mode %s, exit %+v", c.name, session.Mode(), session.Exit())
		}
		if status, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/v1/items"); err != nil || status != http.StatusOK {
			t.Errorf("%s: %d %v", c.name, status, err)
		}
		session.Close()
		args := dialer.sessions()
		if len(args) != 1 || args[0].Egress != sidecar.AclComputeEgressDirect || args[0].ClientId != nil {
			t.Errorf("%s: the dialer was asked %+v, want direct alone", c.name, args)
		}
		if _, writes := record.kept(); writes != 0 {
			t.Errorf("%s: direct wrote the record's exit", c.name)
		}
	}
	if _, err := sidecar.ServiceEgressModeOf(nil, nil); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused {
		t.Errorf("a policy not yet read: %v", err)
	}
	if _, err := sidecar.ServiceEgressModeOf(testServiceAutoPolicy(), &sidecar.ServiceRoute{Egress: sidecar.AclComputeEgressExits}); err == nil {
		t.Error("a record that names exits was taken")
	}
	if mode, err := sidecar.ServiceEgressModeOf(testServiceAutoPolicy(), nil); err != nil || mode != sidecar.AclComputeEgressAuto {
		t.Errorf("no record: %s %v, want auto", mode, err)
	}
}

// exits where the policy sets it, its exit carrying every call whatever the record chose; a policy of exits naming none
// is refused.
func TestServiceEgressExitsByPolicy(t *testing.T) {
	world := newTestServiceWorld(t)
	exitA := &testServiceExit{clientId: sidecar.NewId()}
	dialer := newTestServiceDialer("device", world.server, world.events, exitA)
	record := &testServiceRecord{events: world.events, exit: &sidecar.ServiceExit{ClientId: exitA.clientId, ChosenMs: world.clock.Now().UnixMilli()}}
	egress := world.egress(t, dialer, nil, "", nil)
	session, err := egress.Session(&sidecar.ServiceEgressSessionArgs{
		Policy:   &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressExits, Exit: "tag:exit"},
		Route:    &sidecar.ServiceRoute{Egress: sidecar.AclComputeEgressDirect, Exit: record.exit},
		Hosts:    testServiceApiHosts(),
		KeepExit: record.keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if session.Mode() != sidecar.AclComputeEgressExits {
		t.Fatalf("mode %s", session.Mode())
	}
	if status, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/v1/items"); err != nil || status != http.StatusOK {
		t.Fatalf("%d %v", status, err)
	}
	args := dialer.sessions()
	if len(args) != 1 || args[0].Egress != sidecar.AclComputeEgressExits || args[0].Exit != "tag:exit" || args[0].ClientId != nil {
		t.Errorf("the dialer was asked %+v, want the policy's exit", args)
	}
	if _, writes := record.kept(); writes != 0 || session.Exit() != nil {
		t.Error("exits touched the record's exit")
	}
	if _, err := egress.Session(&sidecar.ServiceEgressSessionArgs{
		Policy: &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressExits},
		Hosts:  testServiceApiHosts(),
	}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused {
		t.Errorf("exits naming no exit: %v", err)
	}
}

// A private name the person typed is reached over the overlay, never the egress: with its key pinned at save, or plain
// http only to a sidecar of the network; another key, a name that is not private and a device with no overlay refused.
func TestServiceEgressPrivateNamePinned(t *testing.T) {
	world := newTestServiceWorld(t)
	dialer := newTestServiceDialer("device", world.server, world.events)
	overlay := &testServiceOverlay{server: world.server, events: world.events}
	egress := world.egress(t, dialer, overlay, "", nil)
	open := func(egress *sidecar.ServiceEgress, host *sidecar.ServiceEgressHost) *sidecar.ServiceEgressSession {
		session, err := egress.Session(&sidecar.ServiceEgressSessionArgs{Policy: testServiceAutoPolicy(), Hosts: []*sidecar.ServiceEgressHost{host}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		return session
	}

	pinned := open(egress, &sidecar.ServiceEgressHost{Name: testServicePrivateHost, Port: 443, Private: true, PinnedSpkiSha256: world.authority.pin(t, testServicePrivateHost)})
	if status, body, err := testServiceGet(pinned, "https://"+testServicePrivateHost+"/dav/"); err != nil || status != http.StatusOK || body != "ok "+testServicePrivateHost {
		t.Fatalf("the pinned private name: %d %q %v", status, body, err)
	}
	if world.events.index("overlay dial 100.64.0.5:443") < 0 || len(dialer.sessions()) != 0 {
		t.Errorf("a private name left by the egress: %q", world.events.list())
	}

	other := open(egress, &sidecar.ServiceEgressHost{Name: testServicePrivateHost, Port: 443, Private: true, PinnedSpkiSha256: world.authority.pin(t, testServiceApiHost)})
	if _, _, err := testServiceGet(other, "https://"+testServicePrivateHost+"/dav/"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
		t.Errorf("another key: %v", err)
	}

	notPrivate := open(egress, &sidecar.ServiceEgressHost{Name: testServiceApiHost, Port: 443, Private: true, PinnedSpkiSha256: world.authority.pin(t, testServiceApiHost)})
	if _, _, err := testServiceGet(notPrivate, "https://"+testServiceApiHost+"/"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
		t.Errorf("a public name listed as private: %v", err)
	}

	noOverlay := open(world.egress(t, dialer, nil, "", nil), &sidecar.ServiceEgressHost{Name: testServicePrivateHost, Port: 443, Private: true, PinnedSpkiSha256: world.authority.pin(t, testServicePrivateHost)})
	if _, _, err := testServiceGet(noOverlay, "https://"+testServicePrivateHost+"/"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
		t.Errorf("no overlay: %v", err)
	}

	plain := open(egress, &sidecar.ServiceEgressHost{Name: testServicePrivateHost, Port: 8080, Private: true, PlainHttp: true})
	if _, _, err := testServiceGet(plain, "http://"+testServicePrivateHost+":8080/"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
		t.Errorf("plain http to a name that is no sidecar: %v", err)
	}
	overlay.sidecar = true
	if status, _, err := testServiceGet(plain, "http://"+testServicePrivateHost+":8080/"); err != nil || status != http.StatusOK {
		t.Errorf("plain http to a sidecar of the network: %d %v", status, err)
	}
	if _, _, err := testServiceGet(pinned, "http://"+testServicePrivateHost+"/dav/"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeHostRefused {
		t.Errorf("plain http to a pinned name: %v", err)
	}

	for _, host := range []*sidecar.ServiceEgressHost{
		{Name: testServicePrivateHost, Port: 443, Private: true},
		{Name: testServicePrivateHost, Port: 443, Private: true, PlainHttp: true, PinnedSpkiSha256: world.authority.pin(t, testServicePrivateHost)},
		{Name: testServiceApiHost, Port: 443, PlainHttp: true},
		{Name: testServiceApiHost, Port: 80},
		{Name: "API.service.example", Port: 443},
		{Name: "192.0.2.10", Port: 443},
	} {
		if _, err := egress.Session(&sidecar.ServiceEgressSessionArgs{Policy: testServiceAutoPolicy(), Hosts: []*sidecar.ServiceEgressHost{host}}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeHostRefused {
			t.Errorf("host %+v was listed: %v", host, err)
		}
	}
}

// Nothing is reached unchecked: an answer holding an address no public host has is refused whole before any dial, an
// empty answer reaches nothing, and an egress that cannot open a window answers unreachable.
func TestServiceEgressUncheckedRefused(t *testing.T) {
	world := newTestServiceWorld(t)
	for _, addrs := range [][]netip.Addr{
		{netip.MustParseAddr("127.0.0.1")},
		{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("10.0.0.7")},
		{netip.MustParseAddr("169.254.169.254")},
		{netip.MustParseAddr("100.64.0.9")},
		{netip.MustParseAddr("::ffff:192.168.1.1")},
		{netip.MustParseAddr("fe80::1")},
		{netip.MustParseAddr("fd00::1")},
		{netip.MustParseAddr("0.0.0.0")},
		{netip.MustParseAddr("224.0.0.1")},
		{netip.MustParseAddr("::1")},
	} {
		dialer := newTestServiceDialer("device", world.server, world.events, &testServiceExit{clientId: sidecar.NewId()})
		dialer.hostAddrs[testServiceApiHost] = addrs
		session, err := world.egress(t, dialer, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{Policy: testServiceAutoPolicy(), Hosts: testServiceApiHosts()})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
			t.Errorf("%v: %v, want address_refused", addrs, err)
		}
		session.Close()
	}
	if world.events.index("device dial") != -1 || len(world.server.taken()) != 0 {
		t.Errorf("a refused answer was dialed: %q", world.events.list())
	}

	empty := newTestServiceDialer("empty", world.server, world.events, &testServiceExit{clientId: sidecar.NewId()})
	empty.hostAddrs[testServiceApiHost] = []netip.Addr{}
	session, err := world.egress(t, empty, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{Policy: testServiceAutoPolicy(), Hosts: testServiceApiHosts()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
		t.Errorf("an empty answer: %v", err)
	}
	session.Close()

	unavailable := newTestServiceDialer("unavailable", world.server, world.events)
	unavailable.unavailable = true
	for _, policy := range []*sidecar.ComputeRoutePolicy{
		testServiceAutoPolicy(),
		{Enabled: true, Egress: sidecar.AclComputeEgressDirect},
		{Enabled: true, Egress: sidecar.AclComputeEgressExits, Exit: "tag:exit"},
	} {
		session, err := world.egress(t, unavailable, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{Policy: policy, Hosts: testServiceApiHosts()})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = testServiceGet(session, "https://"+testServiceApiHost+"/")
		if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable || !errors.Is(err, sidecar.ErrServiceEgressUnavailable) {
			t.Errorf("%s with no egress: %v", policy.Egress, err)
		}
		session.Close()
	}
	if len(world.server.taken()) != 0 {
		t.Error("a request reached the server unchecked")
	}
}

// No redirect is followed: a 3xx goes back to the caller, naming its target's host alone, and the host it names never
// sees the credential; a request to a host, port or scheme the caller did not list, or carrying userinfo or a cookie,
// reaches nothing.
func TestServiceEgressNoCredentialAcrossRedirect(t *testing.T) {
	world := newTestServiceWorld(t)
	dialer := newTestServiceDialer("device", world.server, world.events, &testServiceExit{clientId: sidecar.NewId()})
	world.server.redirect(testServiceApiHost, "https://"+testServiceOtherHost+"/download/secret?sig=pre-signed")
	session, err := world.egress(t, dialer, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{
		Policy: testServiceAutoPolicy(),
		Hosts:  []*sidecar.ServiceEgressHost{{Name: testServiceApiHost, Port: 443}, {Name: testServiceOtherHost, Port: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	request, err := http.NewRequest(http.MethodGet, "https://"+testServiceApiHost+"/v1/files/1", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer test-token-not-a-credential")
	response, err := session.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusFound || sidecar.ServiceRedirectHost(response) != testServiceOtherHost {
		t.Fatalf("%d naming %q, want the 302 and its target's host alone", response.StatusCode, sidecar.ServiceRedirectHost(response))
	}
	taken := world.server.taken()
	if len(taken) != 1 || taken[0].host != testServiceApiHost {
		t.Fatalf("the server took %+v, want the one request to the API host", taken)
	}
	if world.events.index("device dial "+testServiceOtherHost) != -1 {
		t.Errorf("the redirect's host was dialed: %q", world.events.list())
	}

	refused := []struct {
		url    string
		header string
		// set straight into the header map, its spelling kept
		raw bool
		// the request's Host, in place of its URL's
		host string
	}{
		{url: "https://unlisted.service.example/"},
		{url: "https://" + testServiceApiHost + ":8443/"},
		{url: "http://" + testServiceApiHost + "/"},
		{url: "https://user:secret@" + testServiceApiHost + "/"},
		{url: "https://" + testServiceApiHost + "/", header: "Cookie"},
		{url: "https://" + testServiceApiHost + "/", header: "cookie", raw: true},
		{url: "https://" + testServiceApiHost + "/", host: testServiceOtherHost},
	}
	for _, c := range refused {
		request, err := http.NewRequest(http.MethodGet, c.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer test-token-not-a-credential")
		if c.raw {
			request.Header[c.header] = []string{"session=agent"}
		} else if c.header != "" {
			request.Header.Set(c.header, "session=agent")
		}
		request.Host = c.host
		if _, err := session.Do(request); err == nil {
			t.Errorf("%s with %q was sent", c.url, c.header)
		}
	}
	if len(world.server.taken()) != 1 {
		t.Errorf("a refused request reached the server: %+v", world.server.taken())
	}
	if sidecar.ServiceRedirectHost(&http.Response{StatusCode: http.StatusNotModified, Header: http.Header{"Location": {"https://" + testServiceOtherHost + "/"}}}) != "" {
		t.Error("a 304 named a host")
	}
}

// A host a caller lists on an open session, as a calendar's discovery lists a partition host it judged, is reached
// through the session's one window and exit; a host listed twice, or one that fails Session's checks, is refused.
func TestServiceEgressAddHostKeepsExit(t *testing.T) {
	world := newTestServiceWorld(t)
	exitA := &testServiceExit{clientId: sidecar.NewId()}
	exitB := &testServiceExit{clientId: sidecar.NewId()}
	dialer := newTestServiceDialer("device", world.server, world.events, exitA, exitB)
	record := &testServiceRecord{events: world.events}
	session, err := world.egress(t, dialer, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{
		Policy:   testServiceAutoPolicy(),
		Route:    &sidecar.ServiceRoute{},
		Hosts:    testServiceApiHosts(),
		KeepExit: record.keep,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, _, err := testServiceGet(session, "https://"+testServiceOtherHost+"/"); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeHostRefused {
		t.Fatalf("a host not yet listed: %v", err)
	}
	if status, _, err := testServiceGet(session, "https://"+testServiceApiHost+"/"); err != nil || status != http.StatusOK {
		t.Fatalf("%d %v", status, err)
	}
	if err := session.AddHost(&sidecar.ServiceEgressHost{Name: testServiceOtherHost, Port: 443}); err != nil {
		t.Fatal(err)
	}
	if status, body, err := testServiceGet(session, "https://"+testServiceOtherHost+"/"); err != nil || status != http.StatusOK || body != "ok "+testServiceOtherHost {
		t.Fatalf("the added host: %d %q %v", status, body, err)
	}
	if args := dialer.sessions(); len(args) != 1 {
		t.Errorf("the dialer opened %d windows, want the session's one", len(args))
	}
	if world.events.index("device dial A "+testServiceOtherHost) < 0 {
		t.Errorf("the added host did not leave by the session's exit A: %q", world.events.list())
	}
	if _, writes := record.kept(); writes != 1 {
		t.Errorf("%d writes of the exit, want the first choice's alone", writes)
	}
	for _, host := range []*sidecar.ServiceEgressHost{
		{Name: testServiceOtherHost, Port: 8443},
		{Name: "Upper.service.example", Port: 443},
		{Name: "plain.service.example", Port: 443, PlainHttp: true},
	} {
		if err := session.AddHost(host); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeHostRefused {
			t.Errorf("host %+v was listed: %v", host, err)
		}
	}
	session.Close()
	if err := session.AddHost(&sidecar.ServiceEgressHost{Name: "late.service.example", Port: 443}); err == nil {
		t.Error("a host was listed on an ended session")
	}
}

// A private name's key is read at save over the overlay, by a handshake that sends no request: the pin a save keeps
// is its leaf's SPKI SHA-256; a name that is no private name of the network, and a device with no overlay, refused.
func TestServiceEgressPrivateKeyPin(t *testing.T) {
	world := newTestServiceWorld(t)
	dialer := newTestServiceDialer("device", world.server, world.events)
	overlay := &testServiceOverlay{server: world.server, events: world.events}
	egress := world.egress(t, dialer, overlay, "", nil)
	pin, err := egress.PrivateKeyPin(context.Background(), testServicePrivateHost, 443)
	if err != nil {
		t.Fatal(err)
	}
	if want := world.authority.pin(t, testServicePrivateHost); string(pin) != string(want) {
		t.Errorf("the pin %x, want the leaf's %x", pin, want)
	}
	if world.events.index("overlay dial 100.64.0.5:443") < 0 || len(dialer.sessions()) != 0 {
		t.Errorf("the key was not read over the overlay alone: %q", world.events.list())
	}
	if taken := world.server.taken(); len(taken) != 0 {
		t.Errorf("reading the key sent a request: %+v", taken)
	}
	if _, err := egress.PrivateKeyPin(context.Background(), testServiceApiHost, 443); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
		t.Errorf("a public name: %v", err)
	}
	if _, err := world.egress(t, dialer, nil, "", nil).PrivateKeyPin(context.Background(), testServicePrivateHost, 443); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAddressRefused {
		t.Errorf("no overlay: %v", err)
	}
	if _, err := egress.PrivateKeyPin(context.Background(), "Calendar.home.net.example", 443); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeHostRefused {
		t.Errorf("a name that is not lowercase labels: %v", err)
	}
}

// The egress refuses settings with no answer bound, and a record's exit with no way to write its replacement.
func TestServiceEgressRefusesUnboundSessions(t *testing.T) {
	world := newTestServiceWorld(t)
	dialer := newTestServiceDialer("device", world.server, world.events)
	unbound := sidecar.DefaultServiceEgressSettings()
	unbound.ExitAnswerTimeout = 0
	if _, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Settings: unbound, Dialer: dialer}); err == nil {
		t.Error("an egress with no answer bound was made")
	}
	for _, field := range []func(settings *sidecar.ServiceEgressSettings) *time.Duration{
		func(settings *sidecar.ServiceEgressSettings) *time.Duration { return &settings.ExitAnswerAgainTimeout },
		func(settings *sidecar.ServiceEgressSettings) *time.Duration { return &settings.ExitAskAgainInterval },
	} {
		settings := sidecar.DefaultServiceEgressSettings()
		*field(settings) = 0
		if _, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Settings: settings, Dialer: dialer}); err == nil {
			t.Error("an egress with no time for a silent exit was made")
		}
	}
	unpinned := sidecar.DefaultServiceEgressSettings()
	unpinned.PrivateKeyPinTimeout = 0
	if _, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Settings: unpinned, Dialer: dialer}); err == nil {
		t.Error("an egress with no bound on a key's read was made")
	}
	if _, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{}); err == nil {
		t.Error("an egress with no dialer was made")
	}
	egress := world.egress(t, dialer, nil, "", nil)
	kept := &sidecar.ServiceExit{ClientId: sidecar.NewId(), ChosenMs: world.clock.Now().UnixMilli()}
	if _, err := egress.Session(&sidecar.ServiceEgressSessionArgs{Policy: testServiceAutoPolicy(), Route: &sidecar.ServiceRoute{Exit: kept}, Hosts: testServiceApiHosts()}); err == nil {
		t.Error("a record's exit with no KeepExit was taken")
	}
	if _, err := egress.Session(&sidecar.ServiceEgressSessionArgs{Policy: testServiceAutoPolicy()}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeHostRefused {
		t.Errorf("a session with no host: %v", err)
	}
	if _, err := egress.Session(&sidecar.ServiceEgressSessionArgs{
		Policy:   testServiceAutoPolicy(),
		Route:    &sidecar.ServiceRoute{Exit: &sidecar.ServiceExit{ChosenMs: 1}},
		Hosts:    testServiceApiHosts(),
		KeepExit: (&testServiceRecord{events: world.events}).keep,
	}); err == nil {
		t.Error("an exit with no client was taken")
	}
}
