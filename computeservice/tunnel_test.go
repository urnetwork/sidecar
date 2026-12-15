package computeservice

// The evidence tunnel (ATTEST-M14-03; DESIGN-COMPUTE §5.7, §11.7): the real engine on a TLS test server, the device's
// own tunnel client (sidecar.AttestTunnel) dialing it with a compute token, and far ends on loopback the broker reaches
// through a dialer that maps documentation addresses to them, so the broker's own public-address check runs as in
// production. Each case takes away what it refuses; the fake clock times the rate and the setup rechecks.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The evidence host the tests' settings list, and the documentation addresses its name and a setup address resolve to.
const (
	testTunnelEvidenceHost = "evidence.example"
	testTunnelEvidence     = "evidence.example:443"
	testTunnelSetup        = "203.0.113.7:22"
)

var (
	testTunnelEvidenceAddr = netip.MustParseAddr("203.0.113.10")
	testTunnelSetupAddr    = netip.MustParseAddrPort(testTunnelSetup)
)

// A test certificate authority and the leaves it issues, P-256 each.
type testTunnelAuthority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	pool        *x509.CertPool
}

func newTestTunnelAuthority(t *testing.T, name string) *testTunnelAuthority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(certificate)
	return &testTunnelAuthority{certificate: certificate, key: key, pool: pool}
}

// A server certificate for name.
func (self *testTunnelAuthority) leaf(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, self.certificate, &key.PublicKey, self.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A far end on loopback that echoes every byte, over TLS when given a certificate. It records how many connections it
// took, and its accept loop and connections end with the test.
type testTunnelFarEnd struct {
	listener net.Listener

	stateLock sync.Mutex
	accepted  int
	conns     []net.Conn
	wait      sync.WaitGroup
}

func newTestTunnelFarEnd(t *testing.T, certificate *tls.Certificate) *testTunnelFarEnd {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if certificate != nil {
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{*certificate}})
	}
	self := &testTunnelFarEnd{listener: listener}
	self.wait.Add(1)
	go func() {
		defer self.wait.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			self.stateLock.Lock()
			self.accepted += 1
			self.conns = append(self.conns, conn)
			self.stateLock.Unlock()
			self.wait.Add(1)
			go func() {
				defer self.wait.Done()
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		self.stateLock.Lock()
		for _, conn := range self.conns {
			conn.Close()
		}
		self.stateLock.Unlock()
		self.wait.Wait()
	})
	return self
}

func (self *testTunnelFarEnd) acceptedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.accepted
}

// The broker's dialer in a test: documentation addresses to loopback far ends, each dial recorded.
type testTunnelDialer struct {
	stateLock sync.Mutex
	names     map[string][]netip.Addr
	routes    map[netip.AddrPort]string
	dials     []netip.AddrPort
	onResolve func(ctx context.Context, host string)
	onDial    func(ctx context.Context, conn net.Conn) net.Conn
}

func newTestTunnelDialer() *testTunnelDialer {
	return &testTunnelDialer{names: map[string][]netip.Addr{}, routes: map[netip.AddrPort]string{}}
}

// Routes address to far's listener.
func (self *testTunnelDialer) route(address netip.AddrPort, far *testTunnelFarEnd) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.routes[address] = far.listener.Addr().String()
}

func (self *testTunnelDialer) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	self.stateLock.Lock()
	addrs, ok := self.names[host]
	onResolve := self.onResolve
	self.stateLock.Unlock()
	if onResolve != nil {
		onResolve(ctx, host)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("no such host")
	}
	return addrs, nil
}

func (self *testTunnelDialer) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	self.stateLock.Lock()
	self.dials = append(self.dials, address)
	route, ok := self.routes[address]
	onDial := self.onDial
	self.stateLock.Unlock()
	if !ok {
		return nil, errors.New("nothing listens there")
	}
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", route)
	if err == nil && onDial != nil {
		conn = onDial(ctx, conn)
	}
	return conn, err
}

func (self *testTunnelDialer) dialCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.dials)
}

// ENC's orchestrator as a test sets it: each setup address's network, enclave and state.
type testTunnelAllowlist struct {
	stateLock sync.Mutex
	entries   map[string]*testTunnelAllowlistEntry
	unknown   bool
	// the networks of the callers asked about, in order
	askedNetworks []sidecar.Id
}

type testTunnelAllowlistEntry struct {
	networkId sidecar.Id
	enclaveId sidecar.Id
	// creating, attesting, provisioned, ...
	state string
}

func newTestTunnelAllowlist() *testTunnelAllowlist {
	return &testTunnelAllowlist{entries: map[string]*testTunnelAllowlistEntry{}}
}

func (self *testTunnelAllowlist) set(target string, entry *testTunnelAllowlistEntry) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries[target] = entry
}

func (self *testTunnelAllowlist) setUnknown(unknown bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unknown = unknown
}

func (self *testTunnelAllowlist) setState(target string, state string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries[target].state = state
}

func (self *testTunnelAllowlist) SetupAddress(ctx context.Context, caller *ComputeCaller, target *sidecar.AttestTunnelTarget) (*ComputeTunnelSetupEntry, ComputeAuthAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.askedNetworks = append(self.askedNetworks, caller.NetworkId)
	if self.unknown {
		return nil, ComputeAuthUnknown
	}
	entry := self.entries[target.String()]
	if entry == nil || entry.networkId != caller.NetworkId || (entry.state != "creating" && entry.state != "attesting") {
		return nil, ComputeAuthDenied
	}
	return &ComputeTunnelSetupEntry{EnclaveId: entry.enclaveId}, ComputeAuthAllowed
}

// A token source over the fixture's authenticator, for the device's tunnel client.
type testTunnelCredentials struct {
	token string

	stateLock sync.Mutex
	forgotten int
}

func (self *testTunnelCredentials) Token(ctx context.Context) (string, error) {
	return self.token, nil
}

func (self *testTunnelCredentials) Forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgotten += 1
}

func (self *testTunnelCredentials) Proof(method string, url string, accessToken string) (string, error) {
	return "proof", nil
}

// One engine behind a TLS test server, its tunnel's dialer and allowlist, an evidence far end over TLS under the
// test authority and a plain echo at the setup address.
type testTunnelWorld struct {
	t         *testing.T
	fixture   *computeFixture
	server    *httptest.Server
	dialer    *testTunnelDialer
	allowlist *testTunnelAllowlist
	authority *testTunnelAuthority
	evidence  *testTunnelFarEnd
	setup     *testTunnelFarEnd
}

type testTunnelWorldOptions struct {
	// changes the default settings before the engine is built
	settings func(settings *ComputeEngineSettings)
	// the evidence far end's certificate; nil: the authority's for evidence.example
	evidenceCertificate *tls.Certificate
	// the engine's log and service log; nil: the fixture's
	log        sidecar.Logger
	serviceLog ComputeServiceLog
	// No orchestrator: the engine's deps hold no allowlist.
	noAllowlist bool
	// The policy as the engine reads it. Nil supplies the signed evidence fixture.
	policy      func() *sidecar.ComputePolicy
	wrapHandler func(http.Handler) http.Handler
}

func newTestTunnelWorld(t *testing.T, options *testTunnelWorldOptions) *testTunnelWorld {
	t.Helper()
	if options == nil {
		options = &testTunnelWorldOptions{}
	}
	settings := DefaultComputeEngineSettings()
	policy := options.policy
	if policy == nil {
		policies := newTestTunnelPolicies(t)
		_, verified := policies.evidence(t, 1, testTunnelEvidenceHost, sidecartest.DefaultClockStart().Add(time.Hour))
		policy = func() *sidecar.ComputePolicy { return verified }
	}
	if options.settings != nil {
		options.settings(settings)
	}
	world := &testTunnelWorld{
		t:         t,
		dialer:    newTestTunnelDialer(),
		allowlist: newTestTunnelAllowlist(),
		authority: newTestTunnelAuthority(t, "test evidence root"),
	}
	certificate := options.evidenceCertificate
	if certificate == nil {
		leaf := world.authority.leaf(t, testTunnelEvidenceHost)
		certificate = &leaf
	}
	world.evidence = newTestTunnelFarEnd(t, certificate)
	world.setup = newTestTunnelFarEnd(t, nil)
	world.dialer.names[testTunnelEvidenceHost] = []netip.Addr{testTunnelEvidenceAddr}
	world.dialer.route(netip.AddrPortFrom(testTunnelEvidenceAddr, 443), world.evidence)
	world.dialer.route(testTunnelSetupAddr, world.setup)
	world.fixture = newComputeFixture(t, &computeFixtureOptions{
		handlers:   map[string]ComputeHandler{ComputeRouteTunnel: serveComputeTunnel},
		settings:   settings,
		log:        options.log,
		serviceLog: options.serviceLog,
		editDeps: func(deps *ComputeEngineDeps) {
			if !options.noAllowlist {
				deps.TunnelAllowlist = world.allowlist
			}
			deps.Policy = policy
			deps.TunnelDialer = world.dialer
		},
	})
	handler := world.fixture.engine.Handler()
	if options.wrapHandler != nil {
		handler = options.wrapHandler(handler)
	}
	world.server = httptest.NewTLSServer(handler)
	t.Cleanup(func() {
		// every relay ends with the engine, and the test waits for each handler to return
		world.fixture.engine.Close()
		world.awaitIdle()
		world.server.Close()
	})
	return world
}

// Waits until no request is in flight: every tunnel's handler has returned and written its line.
func (self *testTunnelWorld) awaitIdle() {
	for {
		count, changed := self.fixture.engine.inFlightCount.Get()
		if count == 0 {
			return
		}
		<-changed
	}
}

// The device's tunnel client for token, which never waits on a retry.
func (self *testTunnelWorld) device(token string) (*sidecar.AttestTunnel, *testTunnelCredentials) {
	self.t.Helper()
	credentials := &testTunnelCredentials{token: token}
	inferSettings := sidecar.DefaultInferSettings()
	inferSettings.ComputeServiceRetryCount = 0
	tunnel, err := sidecar.NewAttestTunnel(&sidecar.AttestTunnelArgs{
		BrokerUrl:        self.server.URL,
		Credentials:      credentials,
		BrokerHttpClient: self.server.Client(),
		InferSettings:    inferSettings,
		RootCAs:          self.authority.pool,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return tunnel, credentials
}

// A token for a second sidecar, admitted in networkId.
func (self *testTunnelWorld) otherToken(label string, networkId sidecar.Id) string {
	fixture := self.fixture
	sidecarId := testComputeId(label)
	memberId := testComputeId(label + "-member")
	clientId := testComputeId(label + "-client")
	fixture.authState.load(networkId, 0)
	fixture.authState.admit(&ComputeCaller{NetworkId: networkId, ClientId: clientId, SidecarId: sidecarId, MemberId: memberId, Consented: true})
	fixture.gates.AddServiceNetworks(sidecar.ServiceGateCompute, connect.Id(networkId))
	connectSidecarId, connectMemberId := connect.Id(sidecarId), connect.Id(memberId)
	return fixture.authenticator.Issue(&sidecar.Principal{
		NetworkId:   connect.Id(networkId),
		ClientId:    connect.Id(clientId),
		SidecarId:   &connectSidecarId,
		MemberId:    &connectMemberId,
		Audience:    ComputeAudience,
		ProjVersion: 1,
		IssuedAt:    fixture.clock.Now(),
		ExpiresAt:   fixture.clock.Now().Add(15 * time.Minute),
	})
}

// Fails unless err is the broker's refusal of status and code.
func requireTunnelRefusal(t *testing.T, err error, status int, code ComputeRefusalCode) *sidecar.ComputeServiceError {
	t.Helper()
	refusal := (*sidecar.ComputeServiceError)(nil)
	if !errors.As(err, &refusal) || refusal.Status != status || refusal.Code != string(code) {
		t.Fatalf("err %v, want %d %s", err, status, code)
	}
	return refusal
}

// Writes data through conn and reads its echo back whole, the write on its own goroutine so neither direction waits on
// the other.
func testTunnelEcho(t *testing.T, conn net.Conn, data []byte) []byte {
	t.Helper()
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		written <- err
	}()
	echo := make([]byte, len(data))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	return echo
}

// Waits until the fake clock holds a timer at at, so a goroutine has reached its wait before the clock passes it.
func testTunnelAwaitTimerAt(t *testing.T, clock *sidecartest.FakeClock, at time.Time) {
	t.Helper()
	for {
		pending, added := clock.WatchTimers()
		for _, timer := range pending {
			if timer.Equal(at) {
				return
			}
		}
		<-added
	}
}

// The device's own TLS to an evidence host runs inside the tunnel, the host's certificate checked by the device, and every
// byte arrives unchanged both ways across many messages: TLS's own integrity would refuse one the broker altered. The
// request's line is its route and 101, the far end dialed once, and the metrics count the tunnel under its kind,
// evidence, never under its host (QD-1686).
func TestTunnelRelaysBytesUnchanged(t *testing.T) {
	world := newTestTunnelWorld(t, nil)
	tunnel, _ := world.device(world.fixture.token())
	conn, err := tunnel.DialTls(context.Background(), testTunnelEvidence)
	if err != nil {
		t.Fatal(err)
	}
	if state := conn.ConnectionState(); !state.HandshakeComplete || state.ServerName != testTunnelEvidenceHost {
		t.Fatalf("the device's TLS %+v", state)
	}
	data := make([]byte, 200*1024)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if echo := testTunnelEcho(t, conn, data); !bytes.Equal(echo, data) {
		t.Fatal("the bytes came back changed")
	}
	conn.Close()
	world.awaitIdle()
	if world.evidence.acceptedCount() != 1 || world.dialer.dialCount() != 1 {
		t.Errorf("the far end took %d connections from %d dials", world.evidence.acceptedCount(), world.dialer.dialCount())
	}
	lines := world.fixture.serviceLog.lines()
	if len(lines) != 1 || lines[0].Route != ComputeRouteTunnel || lines[0].Status != http.StatusSwitchingProtocols || len(lines[0].RowIds) != 0 {
		t.Fatalf("the log %+v", lines)
	}
	if opened := world.fixture.metrics.Value("urnetwork_compute_tunnel_opened_total", computeTunnelKindEvidence); opened != 1 {
		t.Errorf("opened %v", opened)
	}
	if count := world.fixture.metrics.ObservationCount("urnetwork_compute_tunnel_bytes", computeTunnelKindEvidence, computeTunnelDirectionUp); count != 1 {
		t.Errorf("%d byte observations up", count)
	}
	if count := world.fixture.metrics.ObservationCount("urnetwork_compute_tunnel_seconds", computeTunnelKindEvidence); count != 1 {
		t.Errorf("%d seconds observations", count)
	}
	for _, series := range world.fixture.metrics.Dump() {
		if strings.Contains(series, testTunnelEvidenceHost) {
			t.Errorf("a series names the evidence host: %s", series)
		}
	}
}

// The device checks the evidence host's certificate itself, inside the tunnel: one from an authority it does not trust,
// and one for another name, each refuse the handshake, so a broker that terminated the tunnel would be found.
func TestTunnelTlsInsideCheckedByDevice(t *testing.T) {
	stranger := newTestTunnelAuthority(t, "a stranger's root")
	untrusted := stranger.leaf(t, testTunnelEvidenceHost)
	world := newTestTunnelWorld(t, &testTunnelWorldOptions{evidenceCertificate: &untrusted})
	tunnel, _ := world.device(world.fixture.token())
	if _, err := tunnel.DialTls(context.Background(), testTunnelEvidence); err == nil || !strings.Contains(err.Error(), "did not verify") {
		t.Fatalf("an untrusted certificate: %v", err)
	}

	authority := newTestTunnelAuthority(t, "test evidence root")
	misnamed := authority.leaf(t, "elsewhere.example")
	world = newTestTunnelWorld(t, &testTunnelWorldOptions{evidenceCertificate: &misnamed})
	world.authority = authority
	tunnel, _ = world.device(world.fixture.token())
	if _, err := tunnel.DialTls(context.Background(), testTunnelEvidence); err == nil || !strings.Contains(err.Error(), "did not verify") {
		t.Fatalf("a certificate for another name: %v", err)
	}
}

// A host no list names, an evidence host on another port and an address the orchestrator holds no entry for are each
// refused tunnel_refused before anything is dialed; with no orchestrator at all, every setup address is refused; an
// orchestrator that cannot tell answers 503.
func TestTunnelRefusesHostOffAllowlist(t *testing.T) {
	world := newTestTunnelWorld(t, nil)
	tunnel, _ := world.device(world.fixture.token())
	for _, target := range []string{"elsewhere.example:443", "evidence.example:8443", "198.51.100.1:22"} {
		_, err := tunnel.DialRaw(context.Background(), target)
		requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	}
	if world.dialer.dialCount() != 0 {
		t.Fatalf("%d dials", world.dialer.dialCount())
	}
	if refused := world.fixture.metrics.Value("urnetwork_compute_tunnel_refused_total", computeTunnelRefusedHost); refused != 3 {
		t.Errorf("refused %v", refused)
	}
	world.allowlist.setUnknown(true)
	_, err := tunnel.DialRaw(context.Background(), testTunnelSetup)
	requireTunnelRefusal(t, err, http.StatusServiceUnavailable, ComputeRefusalUnavailable)

	orphan := newTestTunnelWorld(t, &testTunnelWorldOptions{noAllowlist: true})
	orphanTunnel, _ := orphan.device(orphan.fixture.token())
	_, err = orphanTunnel.DialRaw(context.Background(), testTunnelSetup)
	requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	if world.dialer.dialCount() != 0 || orphan.dialer.dialCount() != 0 {
		t.Fatalf("%d and %d dials", world.dialer.dialCount(), orphan.dialer.dialCount())
	}
}

// A setup address is relayed while its incarnation is attesting, its enclave named in the request's line and the
// tunnel counted under its kind, setup (QD-1686); once the incarnation moves on, the next recheck closes the open
// tunnel and a new one is refused before any dial.
func TestTunnelRefusesSetupAddressAfterAttesting(t *testing.T) {
	world := newTestTunnelWorld(t, nil)
	enclaveId := testComputeId("enclave-1")
	world.allowlist.set(testTunnelSetup, &testTunnelAllowlistEntry{networkId: world.fixture.networkId, enclaveId: enclaveId, state: "attesting"})
	tunnel, _ := world.device(world.fixture.token())
	started := world.fixture.clock.Now()
	conn, err := tunnel.DialRaw(context.Background(), testTunnelSetup)
	if err != nil {
		t.Fatal(err)
	}
	if echo := testTunnelEcho(t, conn, []byte("SSH-2.0-test")); string(echo) != "SSH-2.0-test" {
		t.Fatalf("echo %q", echo)
	}
	world.allowlist.setState(testTunnelSetup, "provisioned")
	recheckAt := started.Add(world.fixture.engine.tunnelSettings().SetupRecheckInterval)
	testTunnelAwaitTimerAt(t, world.fixture.clock, recheckAt)
	world.fixture.clock.Advance(world.fixture.engine.tunnelSettings().SetupRecheckInterval)
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the tunnel stood past its incarnation's attesting")
	}
	conn.Close()
	dials := world.dialer.dialCount()
	_, err = tunnel.DialRaw(context.Background(), testTunnelSetup)
	requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	if world.dialer.dialCount() != dials {
		t.Fatal("a refused setup address was dialed")
	}
	world.awaitIdle()
	found := false
	for _, line := range world.fixture.serviceLog.lines() {
		if line.Status == http.StatusSwitchingProtocols {
			found = len(line.RowIds) == 1 && line.RowIds[0] == enclaveId
		}
	}
	if !found {
		t.Errorf("no line names the enclave: %+v", world.fixture.serviceLog.lines())
	}
	if opened := world.fixture.metrics.Value("urnetwork_compute_tunnel_opened_total", computeTunnelKindSetup); opened != 1 {
		t.Errorf("opened %v setup tunnels", opened)
	}
}

// Another network's sidecar is refused the setup address of an enclave of this network, the allowlist asked with that
// caller's network, and answered as a host no list names, so the refusal says nothing of whose address it is.
func TestTunnelRefusesOtherNetwork(t *testing.T) {
	world := newTestTunnelWorld(t, nil)
	world.allowlist.set(testTunnelSetup, &testTunnelAllowlistEntry{networkId: world.fixture.networkId, enclaveId: testComputeId("enclave-1"), state: "attesting"})
	otherNetworkId := testComputeId("network-b")
	tunnel, _ := world.device(world.otherToken("sidecar-b", otherNetworkId))
	_, err := tunnel.DialRaw(context.Background(), testTunnelSetup)
	requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	world.allowlist.stateLock.Lock()
	asked := append([]sidecar.Id{}, world.allowlist.askedNetworks...)
	world.allowlist.stateLock.Unlock()
	if len(asked) != 1 || asked[0] != otherNetworkId {
		t.Fatalf("asked %v", asked)
	}
	if world.dialer.dialCount() != 0 {
		t.Fatalf("%d dials", world.dialer.dialCount())
	}
	// and the enclave's own network's sidecar is relayed
	own, _ := world.device(world.fixture.token())
	conn, err := own.DialRaw(context.Background(), testTunnelSetup)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

// §5.7's 20 tunnels a minute for one sidecar: the 21st in the minute is refused rate_limited with the time until the
// window frees, before anything is dialed; another sidecar keeps its own share; once the minute passes, one more opens.
func TestTunnelRateLimitPerSidecar(t *testing.T) {
	world := newTestTunnelWorld(t, nil)
	tunnel, _ := world.device(world.fixture.token())
	maxCount := world.fixture.engine.tunnelSettings().OpenMaxCount
	for i := 0; i < maxCount; i += 1 {
		conn, err := tunnel.DialRaw(context.Background(), testTunnelEvidence)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		conn.Close()
	}
	dials := world.dialer.dialCount()
	_, err := tunnel.DialRaw(context.Background(), testTunnelEvidence)
	refusal := requireTunnelRefusal(t, err, http.StatusTooManyRequests, ComputeRefusalRateLimited)
	if refusal.RetryAfter != world.fixture.engine.tunnelSettings().OpenWindow {
		t.Errorf("retry after %v", refusal.RetryAfter)
	}
	if world.dialer.dialCount() != dials {
		t.Fatal("a refused tunnel was dialed")
	}
	other, _ := world.device(world.otherToken("sidecar-b", world.fixture.networkId))
	conn, err := other.DialRaw(context.Background(), testTunnelEvidence)
	if err != nil {
		t.Fatalf("another sidecar: %v", err)
	}
	conn.Close()
	world.fixture.clock.Advance(world.fixture.engine.tunnelSettings().OpenWindow)
	conn, err = tunnel.DialRaw(context.Background(), testTunnelEvidence)
	if err != nil {
		t.Fatalf("past the window: %v", err)
	}
	conn.Close()
}

// The service log a test reads lines from as they are written: each line to the capture's log, then to the channel.
type testTunnelNotifyingLog struct {
	log   ComputeServiceLog
	lines chan *ComputeServiceLogEntry
}

func (self *testTunnelNotifyingLog) Write(entry *ComputeServiceLogEntry) {
	self.log.Write(entry)
	self.lines <- entry
}

// §18's privacy scan over the engine's log and metrics after canaries passed through a tunnel in plaintext both ways:
// the broker relays them and logs no byte of them, no byte count and no address; its line is route, 101 and duration.
func TestTunnelLogsNoBytes(t *testing.T) {
	capture := sidecartest.NewPrivacyCapture()
	serviceLog := &testTunnelNotifyingLog{log: NewLoggerComputeServiceLog(capture.Logger("compute service log")), lines: make(chan *ComputeServiceLogEntry, 16)}
	world := newTestTunnelWorld(t, &testTunnelWorldOptions{log: capture.Logger("compute"), serviceLog: serviceLog})
	world.allowlist.set(testTunnelSetup, &testTunnelAllowlistEntry{networkId: world.fixture.networkId, enclaveId: testComputeId("enclave-1"), state: "attesting"})
	capture.Forbid("setup address", []byte(testTunnelSetup))
	// the evidence host's bytes in plaintext too, so the broker holds them unencrypted while it relays them
	world.dialer.route(netip.AddrPortFrom(testTunnelEvidenceAddr, 443), world.setup)
	tunnel, _ := world.device(world.fixture.token())
	for _, target := range []string{testTunnelSetup, testTunnelEvidence} {
		conn, err := tunnel.DialRaw(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		canary := capture.Canary("tunnel bytes " + target)
		if echo := testTunnelEcho(t, conn, canary); !bytes.Equal(echo, canary) {
			t.Fatal("the canary came back changed")
		}
		conn.Close()
		if line := <-serviceLog.lines; line.Status != http.StatusSwitchingProtocols {
			t.Fatalf("the line %+v", line)
		}
	}
	for _, series := range world.fixture.metrics.Dump() {
		capture.Add(sidecartest.PrivacyClassMetric, "compute metrics", []byte(series))
	}
	for _, finding := range capture.Scan() {
		t.Error(finding)
	}
}
