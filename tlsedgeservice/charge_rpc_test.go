// §13.7's charge binds at tlsedge (owner decisions 812 and 813), on sidecartest's fake host, store, quota, Redis and
// clock, with visitors arriving through a PROXY listener from documentation addresses: each status the bind answers
// in its check order, the refusals that learn a caller nothing, a Redis that does not answer, the keys' reload, and
// what Inbound lets a platform client take. A real timer here is only a guard that fails a hung test.

package tlsedgeservice_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/tlsedgeservice"
)

const testChargeIssuer = "https://auth.root.example"

// One chg- signing pair.
type testChargeSigner struct {
	privateKey *sidecar.TokenPairPrivateKey
	kid        string
}

// Test RSA-3072 keys, made once each and handed out in turn: one takes a large part of a second.
var testChargeRsaKeys [4]func() *rsa.PrivateKey
var testChargeRsaKeyNext atomic.Uint32

func init() {
	for i := range testChargeRsaKeys {
		testChargeRsaKeys[i] = sync.OnceValue(func() *rsa.PrivateKey {
			key, err := rsa.GenerateKey(cryptorand.Reader, 3072)
			if err != nil {
				panic(err)
			}
			return key
		})
	}
}

// A fresh pair, one of four RSA keys in turn and a new ML-DSA-65 key, and its kid.
func newTestChargeSigner(t *testing.T) *testChargeSigner {
	t.Helper()
	mlDsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	rsaKey := testChargeRsaKeys[int(testChargeRsaKeyNext.Add(1))%len(testChargeRsaKeys)]()
	privateKey := &sidecar.TokenPairPrivateKey{Rsa: rsaKey, MlDsa: mlDsaKey}
	kid, err := sidecar.TlsChargeGrantKid(privateKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	return &testChargeSigner{privateKey: privateKey, kid: kid}
}

// The key sets a test hands the engine, which it may change between loads.
type testChargeKeySource struct {
	stateLock sync.Mutex
	keys      *sidecar.TlsChargeGrantKeys
	err       error
	loadCount int
}

// What each load from here on answers.
func (self *testChargeKeySource) set(keys *sidecar.TlsChargeGrantKeys, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keys = keys
	self.err = err
}

// TlsEdgeDeps.ChargeKeys, counting each load.
func (self *testChargeKeySource) load() (*sidecar.TlsChargeGrantKeys, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.loadCount += 1
	return self.keys, self.err
}

// How many loads the engine made.
func (self *testChargeKeySource) loads() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.loadCount
}

// The set of signers' keys under the test issuer.
func testChargeKeys(t *testing.T, signers ...*testChargeSigner) *sidecar.TlsChargeGrantKeys {
	t.Helper()
	kidKeys := map[string]*sidecar.TokenPairPublicKey{}
	for _, signer := range signers {
		kidKeys[signer.kid] = signer.privateKey.Public()
	}
	keys, err := sidecar.NewTlsChargeGrantKeys(testChargeIssuer, kidKeys)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// How a charge world differs from the default one.
type testChargeOptions struct {
	// the engine takes no ChargeKeys
	noKeys bool
	// the quota host answers with handles exposing only the original QuotaLease methods
	legacyQuota bool
	// the visitor network's and the listening network's balances; zero refuses every lease
	visitorBalance   int64
	listeningBalance int64
	configure        func(settings *tlsedgeservice.TlsEdgeSettings)
}

// Keys given, and a gibibyte in each network.
func defaultTestChargeOptions() *testChargeOptions {
	return &testChargeOptions{visitorBalance: 1024 * 1024 * 1024, listeningBalance: 1024 * 1024 * 1024}
}

type testLegacyQuota struct {
	sidecar.Quota
}

func (self testLegacyQuota) Lease(ctx context.Context, networkId connect.Id, meter string) (sidecar.QuotaLease, *sidecar.QuotaRefusal, error) {
	lease, refusal, err := self.Quota.Lease(ctx, networkId, meter)
	if lease != nil {
		lease = struct{ sidecar.QuotaLease }{lease}
	}
	return lease, refusal, err
}

// A ready engine serving 443 behind a PROXY listener, one listening network with a label, a visitor's network,
// the listener's client the dialer's streams name, and a chg- key the engine loaded.
type testChargeWorld struct {
	ctx              context.Context
	clock            *sidecartest.FakeClock
	host             *sidecartest.FakeHost
	quota            *testCountingQuota
	store            *sidecartest.FakeTlsEdgeStore
	dialer           *testPathDialer
	service          *tlsedgeservice.TlsEdgeService
	settings         *tlsedgeservice.TlsEdgeSettings
	networkId        sidecar.Id
	label            string
	visitorNetworkId sidecar.Id
	listenerClientId sidecar.Id
	signer           *testChargeSigner
	keySource        *testChargeKeySource
	address          string
	// connections opened through to their splice, which the engine counts as it indexes each
	openCount uint64
}

// The charge world on options, nil for the defaults, closed at the test's end.
func newTestChargeWorld(t *testing.T, options *testChargeOptions) *testChargeWorld {
	t.Helper()
	if options == nil {
		options = defaultTestChargeOptions()
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	host := sidecartest.NewFakeHost(ctx, clock, nil, nil, nil)
	store := sidecartest.NewFakeTlsEdgeStore(nil)
	networkId := sidecar.NewId()
	label, err := store.AddLabel(testServiceRoot, networkId)
	if err != nil {
		t.Fatal(err)
	}
	visitorNetworkId := sidecar.NewId()
	for _, id := range []sidecar.Id{networkId, visitorNetworkId} {
		host.Quota.SetLimits(connect.Id(id), testPathLimits())
	}
	host.Quota.SetBalance(connect.Id(networkId), options.listeningBalance)
	host.Quota.SetBalance(connect.Id(visitorNetworkId), options.visitorBalance)
	host.Gates.OpenService(sidecar.ServiceGateTlsedge, connect.Id(networkId))
	quota := &testCountingQuota{Quota: host.Quota}
	serviceHost := host.ServiceHost()
	serviceHost.Quota = quota
	if options.legacyQuota {
		serviceHost.Quota = testLegacyQuota{Quota: quota}
	}
	settings := testServiceSettings()
	if options.configure != nil {
		options.configure(settings)
	}
	dialer := newTestPathDialer()
	listenerClientId := sidecar.NewId()
	dialer.setListener(listenerClientId)
	signer := newTestChargeSigner(t)
	keySource := &testChargeKeySource{}
	keySource.set(testChargeKeys(t, signer), nil)
	deps := &tlsedgeservice.TlsEdgeDeps{}
	if !options.noKeys {
		deps.ChargeKeys = keySource.load
	}
	service, err := tlsedgeservice.NewTlsEdgeServiceWithDeps(ctx, serviceHost, store, dialer, settings, deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	testAwaitCount(t, service.NameLoadCountForTest(), 1)
	testAwaitCount(t, service.KillLoadCountForTest(), 1)
	testAwaitCount(t, service.ChargePassCountForTest(), 1)
	if !options.noKeys {
		testAwaitCount(t, service.ChargeKeyLoadCountForTest(), 1)
	}
	if !service.Ready() {
		t.Fatal("the engine is not ready")
	}
	listener := testLoopbackListener(t, 443)
	proxySettings := tlsedgeservice.DefaultProxyHeaderSettings()
	proxySettings.Clock = clock
	proxyListener, err := tlsedgeservice.NewProxyHeaderListener(ctx, listener, proxySettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxyListener.Close() })
	go service.Serve(proxyListener)
	return &testChargeWorld{
		ctx:              ctx,
		clock:            clock,
		host:             host,
		quota:            quota,
		store:            store,
		dialer:           dialer,
		service:          service,
		settings:         settings,
		networkId:        networkId,
		label:            label,
		visitorNetworkId: visitorNetworkId,
		listenerClientId: listenerClientId,
		signer:           signer,
		keySource:        keySource,
		address:          listener.Listener.Addr().String(),
	}
}

// The name of a host of the world's network.
func (self *testChargeWorld) name(host string) string {
	return host + "." + self.label + "." + testServiceRoot
}

// One visitor's connection, spliced through to the listener's stream, and the id its TlsEdgeOpen carried.
type testChargeVisitor struct {
	conn         *net.TCPConn
	stream       *testPathStream
	connectionId sidecar.Id
	helloLength  int
}

// Opens a connection to host from visitor, an address the PROXY header names, through to its listener's stream.
func (self *testChargeWorld) open(t *testing.T, host string, visitor string) *testChargeVisitor {
	t.Helper()
	family := "TCP4"
	destination := "198.51.100.1"
	if netip.MustParseAddr(visitor).Is6() {
		family = "TCP6"
		destination = "2001:db8::1"
	}
	header := fmt.Appendf(nil, "PROXY %s %s %s %d %d\r\n", family, visitor, destination, 50000, 443)
	hello := testEdgeHello(self.name(host), []string{"h2", "http/1.1"}, 0)
	conn, err := net.Dial("tcp", self.address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(testGuardTimeout))
	if _, err := conn.Write(append(header, hello...)); err != nil {
		t.Fatal(err)
	}
	stream := self.dialer.awaitOpened(t)
	if read := stream.listenerRead(t, len(hello)); !bytes.Equal(read, hello) {
		t.Fatal("the listener's hello is not the visitor's")
	}
	open := &protocol.TlsEdgeOpen{}
	if err := proto.Unmarshal(stream.metadata, open); err != nil {
		t.Fatal(err)
	}
	connectionId, err := sidecar.IdFromBytes(open.GetConnectionId())
	if err != nil {
		t.Fatal(err)
	}
	// the stream opens before the engine indexes the connection, which a bind needs
	self.openCount += 1
	testAwaitCount(t, self.service.SpliceAddCountForTest(), self.openCount)
	return &testChargeVisitor{conn: conn.(*net.TCPConn), stream: stream, connectionId: connectionId, helloLength: len(hello)}
}

// Claims api would mint now for the world's visitor network on host's 443, binding prefix.
func (self *testChargeWorld) claims(host string, prefix string, visitorPays string) *sidecar.TlsChargeGrantClaims {
	now := self.clock.Now()
	return &sidecar.TlsChargeGrantClaims{
		Issuer:            testChargeIssuer,
		GrantId:           sidecar.NewId(),
		UserId:            sidecar.NewId(),
		NetworkId:         self.visitorNetworkId,
		EndpointNetworkId: self.networkId,
		Host:              self.name(host),
		Port:              443,
		Prefix:            prefix,
		VisitorPays:       visitorPays,
		IssuedAt:          now.Unix(),
		ExpireAt:          now.Add(30 * 24 * time.Hour).Unix(),
	}
}

// claims as api mints them, under the key the engine loaded.
func (self *testChargeWorld) grant(t *testing.T, claims *sidecar.TlsChargeGrantClaims) string {
	t.Helper()
	return self.grantBy(t, self.signer, claims)
}

// claims as api mints them, under signer's key.
func (self *testChargeWorld) grantBy(t *testing.T, signer *testChargeSigner, claims *sidecar.TlsChargeGrantClaims) string {
	t.Helper()
	grant, err := sidecar.SignTlsChargeGrant(claims, signer.kid, signer.privateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

// A bind as sourceId sends it, and the answer's status, or the call's error.
func (self *testChargeWorld) bindFrom(t *testing.T, sourceId sidecar.Id, connectionId sidecar.Id, grant string) (protocol.TlsChargeBindStatus, error) {
	t.Helper()
	body, err := proto.Marshal(&protocol.TlsChargeBind{ConnectionId: connectionId.Bytes(), Grant: grant})
	if err != nil {
		t.Fatal(err)
	}
	return self.bindBody(t, sourceId, body)
}

// A bind of body as sourceId sends it, and the answer's status, or the call's error.
func (self *testChargeWorld) bindBody(t *testing.T, sourceId sidecar.Id, body []byte) (protocol.TlsChargeBindStatus, error) {
	t.Helper()
	answer, err := self.service.HandleChargeBindForTest(self.ctx, sourceId, body)
	if err != nil {
		return protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_UNSPECIFIED, err
	}
	result := &protocol.TlsChargeBindResult{}
	if err := proto.Unmarshal(answer, result); err != nil {
		t.Fatal(err)
	}
	return result.GetStatus(), nil
}

// A bind from the connection's own listener.
func (self *testChargeWorld) bind(t *testing.T, visitor *testChargeVisitor, grant string) protocol.TlsChargeBindStatus {
	t.Helper()
	status, err := self.bindFrom(t, self.listenerClientId, visitor.connectionId, grant)
	if err != nil {
		t.Fatalf("the bind failed: %v", err)
	}
	return status
}

// Waits for bytes from the listener to reach the visitor. Accounting settles once the write returns.
func (self *testChargeWorld) roundTrip(t *testing.T, visitor *testChargeVisitor, byteCount int) {
	t.Helper()
	payload := bytes.Repeat([]byte{0x5a}, byteCount)
	visitor.stream.listenerWrite(t, payload)
	if read := testVisitorRead(t, visitor.conn, byteCount); !bytes.Equal(read, payload) {
		t.Fatal("the visitor read other bytes")
	}
}

// Every spend of the usage window, sent, and each network's tls bytes.
func (self *testChargeWorld) usedBytes(t *testing.T) (listening int64, visitor int64) {
	t.Helper()
	if err := self.service.UsageDrainForTest(self.ctx); err != nil {
		t.Fatal(err)
	}
	return self.host.Quota.TransferUsed(connect.Id(self.networkId), sidecar.QuotaMeterTls),
		self.host.Quota.TransferUsed(connect.Id(self.visitorNetworkId), sidecar.QuotaMeterTls)
}

// Binds counted under status.
func (self *testChargeWorld) bindCount(status string) float64 {
	return self.host.Metrics.Value("urnetwork_tlsedge_charge_binds_total", status)
}

// A grant from the visitor's own /32 binds the connection: BOUND, its grant live, and the connection paid for by
// the visitor's network from then on.
func TestTlsChargeBindAnswersBound(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	if status := world.bind(t, visitor, world.grant(t, claims)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the bind answered %v", status)
	}
	if counts := world.service.LiveBindingCountsForTest(); counts[claims.GrantId] != 1 {
		t.Fatalf("live bindings %v", counts)
	}
	if counts := world.service.PayerConnectionCountsForTest(); counts[world.visitorNetworkId] != 1 || counts[world.networkId] != 0 {
		t.Fatalf("payers %v", counts)
	}
	if got := world.bindCount("bound"); got != 1 {
		t.Fatalf("%v binds counted bound", got)
	}
	world.roundTrip(t, visitor, 100)
	world.closeClean(t, visitor, 1)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(visitor.helloLength) || visitorBytes != 100 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
}

// A host with legacy quota handles keeps routing on the site's lease and declines visitor billing.
func TestTlsChargeLegacyQuotaKeepsOnlySitePaidTraffic(t *testing.T) {
	options := defaultTestChargeOptions()
	options.legacyQuota = true
	world := newTestChargeWorld(t, options)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	if status, err := world.bindFrom(t, world.listenerClientId, visitor.connectionId, world.grant(t, claims)); err == nil {
		t.Fatalf("a visitor bind on a legacy quota host answered %v", status)
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("live bindings %v", counts)
	}
	world.roundTrip(t, visitor, 100)
	world.closeClean(t, visitor, 1)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(visitor.helloLength+100) || visitorBytes != 0 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
}

// The checks in their order, each answering its status and binding nothing, the connection going on unreset on
// the listening network's lease.
func TestTlsChargeBindAnswersEachRefusal(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	other := newTestChargeSigner(t)
	revokedClaims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	if err := world.host.Redis.Set(world.ctx, sidecar.TlsChargeRevokedKey(revokedClaims.GrantId), []byte("1"), time.Hour); err != nil {
		t.Fatal(err)
	}
	expired := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	expired.IssuedAt = world.clock.Now().Add(-2 * time.Hour).Unix()
	expired.ExpireAt = world.clock.Now().Add(-time.Hour).Unix()
	cases := []struct {
		name   string
		claims func() *sidecar.TlsChargeGrantClaims
		grant  func(claims *sidecar.TlsChargeGrantClaims) string
		status protocol.TlsChargeBindStatus
		label  string
	}{
		{
			name:   "a grant under a key the set does not hold",
			grant:  func(claims *sidecar.TlsChargeGrantClaims) string { return world.grantBy(t, other, claims) },
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT,
			label:  "bad_grant",
		},
		{
			name:   "no grant at all",
			grant:  func(claims *sidecar.TlsChargeGrantClaims) string { return "not.a.grant" },
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT,
			label:  "bad_grant",
		},
		{
			name: "another host",
			claims: func() *sidecar.TlsChargeGrantClaims {
				return world.claims("shop", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
			},
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT,
			label:  "other_endpoint",
		},
		{
			name: "another port",
			claims: func() *sidecar.TlsChargeGrantClaims {
				claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
				claims.Port = 8443
				return claims
			},
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT,
			label:  "other_endpoint",
		},
		{
			name: "another network's endpoint",
			claims: func() *sidecar.TlsChargeGrantClaims {
				claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
				claims.EndpointNetworkId = sidecar.NewId()
				return claims
			},
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT,
			label:  "other_endpoint",
		},
		{
			name: "another visitor's /32",
			claims: func() *sidecar.TlsChargeGrantClaims {
				return world.claims("blog", "192.0.2.11/32", sidecar.TlsChargeVisitorPaysAsk)
			},
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX,
			label:  "outside_prefix",
		},
		{
			name: "a /64 for a visitor on IPv4",
			claims: func() *sidecar.TlsChargeGrantClaims {
				return world.claims("blog", "2001:db8:1:2::/64", sidecar.TlsChargeVisitorPaysAsk)
			},
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX,
			label:  "outside_prefix",
		},
		{
			name:   "an expired grant",
			claims: func() *sidecar.TlsChargeGrantClaims { return expired },
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT,
			label:  "bad_grant",
		},
		{
			name:   "a revoked grant",
			claims: func() *sidecar.TlsChargeGrantClaims { return revokedClaims },
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED,
			label:  "revoked",
		},
		{
			// an expired grant for another host answers for the host first: the checks' order
			name: "an expired grant for another host",
			claims: func() *sidecar.TlsChargeGrantClaims {
				claims := world.claims("shop", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
				claims.IssuedAt, claims.ExpireAt = expired.IssuedAt, expired.ExpireAt
				return claims
			},
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT,
			label:  "other_endpoint",
		},
	}
	visitor := world.open(t, "blog", "192.0.2.10")
	expectedLabels := map[string]float64{}
	for _, c := range cases {
		claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
		if c.claims != nil {
			claims = c.claims()
		}
		grant := world.grant(t, claims)
		if c.grant != nil {
			grant = c.grant(claims)
		}
		if status := world.bind(t, visitor, grant); status != c.status {
			t.Errorf("%s: answered %v", c.name, status)
		}
		expectedLabels[c.label] += 1
	}
	for label, count := range expectedLabels {
		if got := world.bindCount(label); got != count {
			t.Errorf("%v binds counted %s, not %v", got, label, count)
		}
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("a refusal bound %v", counts)
	}
	// the connection went on, unreset, on the listening network's lease
	world.roundTrip(t, visitor, 10)
	world.closeClean(t, visitor, 1)
	if listening, visitorBytes := world.usedBytes(t); listening != int64(visitor.helloLength)+10 || visitorBytes != 0 {
		t.Fatalf("the listening network paid %d and the visitor's %d", listening, visitorBytes)
	}
}

// A visitor on IPv6 binds a grant naming its /64, and a grant naming another /64 answers OUTSIDE_PREFIX, as does
// a /32 for an IPv6 visitor.
func TestTlsChargeBindHoldsAnIpv6VisitorToItsSlash64(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "2001:db8:1:2::10")
	outside := world.claims("blog", "2001:db8:1:3::/64", sidecar.TlsChargeVisitorPaysAsk)
	if status := world.bind(t, visitor, world.grant(t, outside)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX {
		t.Fatalf("another /64 answered %v", status)
	}
	v4 := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	if status := world.bind(t, visitor, world.grant(t, v4)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX {
		t.Fatalf("a /32 answered %v", status)
	}
	inside := world.claims("blog", "2001:db8:1:2::/64", sidecar.TlsChargeVisitorPaysAsk)
	if status := world.bind(t, visitor, world.grant(t, inside)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("its own /64 answered %v", status)
	}
}

// A visitor's network with no balance answers BALANCE_EMPTY and binds nothing, and the connection goes on unreset
// on the listening network's lease, so the front can show its top-up page.
func TestTlsChargeBindAnswersBalanceEmptyWithoutAReset(t *testing.T) {
	options := defaultTestChargeOptions()
	options.visitorBalance = 0
	world := newTestChargeWorld(t, options)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysRequired)
	if status := world.bind(t, visitor, world.grant(t, claims)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY {
		t.Fatalf("the bind answered %v", status)
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("an empty balance bound %v", counts)
	}
	world.roundTrip(t, visitor, 10)
	select {
	case code := <-visitor.stream.resetCodes:
		t.Fatalf("the connection was reset with %v", code)
	default:
	}
	// a later bind, once the visitor topped up, binds
	world.host.Quota.SetBalance(connect.Id(world.visitorNetworkId), 1024*1024)
	if status := world.bind(t, visitor, world.grant(t, claims)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the bind after a top-up answered %v", status)
	}
}

// Only the connection's own listener reaches it: a stranger's bind, a bind of an id no connection holds and a bind of
// a connection whose stream names no listener all answer BAD_GRANT, alike, and bind nothing.
func TestTlsChargeBindRefusesAnyCallerButTheListener(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	grant := world.grant(t, world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk))
	for name, call := range map[string]func() (protocol.TlsChargeBindStatus, error){
		"a stranger": func() (protocol.TlsChargeBindStatus, error) {
			return world.bindFrom(t, sidecar.NewId(), visitor.connectionId, grant)
		},
		"another tlsedge client's id": func() (protocol.TlsChargeBindStatus, error) {
			return world.bindFrom(t, world.dialer.clientIds[0], visitor.connectionId, grant)
		},
		"an id no connection holds": func() (protocol.TlsChargeBindStatus, error) {
			return world.bindFrom(t, world.listenerClientId, sidecar.NewId(), grant)
		},
		"a short id": func() (protocol.TlsChargeBindStatus, error) {
			body, _ := proto.Marshal(&protocol.TlsChargeBind{ConnectionId: visitor.connectionId.Bytes()[:8], Grant: grant})
			return world.bindBody(t, world.listenerClientId, body)
		},
		"a body that is no bind": func() (protocol.TlsChargeBindStatus, error) {
			return world.bindBody(t, world.listenerClientId, []byte{0xff, 0xff, 0xff})
		},
	} {
		status, err := call()
		if err != nil || status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT {
			t.Errorf("%s: answered %v, %v", name, status, err)
		}
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("a refused caller bound %v", counts)
	}

	// a stream that names no listener has no caller a bind could come from
	world.dialer.setListener(sidecar.Id{})
	unnamed := world.open(t, "blog", "192.0.2.10")
	for _, sourceId := range []sidecar.Id{world.listenerClientId, {}} {
		if status, err := world.bindFrom(t, sourceId, unnamed.connectionId, grant); err != nil || status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT {
			t.Errorf("a stream with no listener: answered %v, %v", status, err)
		}
	}
	// the listener itself still binds its own connection
	if status := world.bind(t, visitor, grant); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the listener's bind answered %v", status)
	}
}

// A body past ChargeBindMaxByteCount is refused unread, as BAD_GRANT, counted apart.
func TestTlsChargeBindRefusesAnOversizedBodyUnread(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	body, err := proto.Marshal(&protocol.TlsChargeBind{
		ConnectionId: visitor.connectionId.Bytes(),
		Grant:        string(bytes.Repeat([]byte{'a'}, world.settings.ChargeBindMaxByteCount)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if status, err := world.bindBody(t, world.listenerClientId, body); err != nil || status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT {
		t.Fatalf("answered %v, %v", status, err)
	}
	if got := world.bindCount("oversized"); got != 1 {
		t.Fatalf("%v binds counted oversized", got)
	}
}

// With no ChargeKeys every bind answers BAD_GRANT, the closed direction, and the engine is ready as before.
func TestTlsChargeBindWithoutKeysAnswersBadGrant(t *testing.T) {
	options := defaultTestChargeOptions()
	options.noKeys = true
	world := newTestChargeWorld(t, options)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	if status := world.bind(t, visitor, world.grant(t, claims)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT {
		t.Fatalf("the bind answered %v", status)
	}
	if !world.service.Ready() {
		t.Fatal("no keys took readiness away")
	}
	if world.keySource.loads() != 0 {
		t.Fatal("a source the engine was not given was read")
	}
}

// A Redis that does not answer the mark's read answers an Error, never BOUND, and binds nothing; the next bind, with
// Redis back, binds.
func TestTlsChargeBindAnswersUnavailableWhenRedisFails(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	grant := world.grant(t, claims)
	if _, err := world.host.Redis.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpRedis, KeyPrefix: "{tcr_", Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	status, err := world.bindFrom(t, world.listenerClientId, visitor.connectionId, grant)
	var subprotocolErr *sidecar.SubprotocolError
	if err == nil || errors.As(err, &subprotocolErr) || status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_UNSPECIFIED {
		// a plain error, which the dispatcher answers as UNAVAILABLE naming nothing
		t.Fatalf("answered %v, %v", status, err)
	}
	if got := world.bindCount("unavailable"); got != 1 {
		t.Fatalf("%v binds counted unavailable", got)
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 0 {
		t.Fatalf("a failed read bound %v", counts)
	}
	if status := world.bind(t, visitor, grant); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the bind after Redis came back answered %v", status)
	}
}

// A connection has one payer: its own grant again answers BOUND with no second lease, another grant BAD_GRANT.
func TestTlsChargeBindOfABoundConnection(t *testing.T) {
	world := newTestChargeWorld(t, nil)
	visitor := world.open(t, "blog", "192.0.2.10")
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	grant := world.grant(t, claims)
	if status := world.bind(t, visitor, grant); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the bind answered %v", status)
	}
	leases := world.quota.leaseCount.Load()
	if status := world.bind(t, visitor, grant); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("the same grant again answered %v", status)
	}
	another := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	if status := world.bind(t, visitor, world.grant(t, another)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT {
		t.Fatalf("another grant answered %v", status)
	}
	if got := world.quota.leaseCount.Load(); got != leases {
		t.Fatalf("binds again asked %d leases more", got-leases)
	}
	if counts := world.service.LiveBindingCountsForTest(); len(counts) != 1 || counts[claims.GrantId] != 1 {
		t.Fatalf("live bindings %v", counts)
	}
}

// The keys load at start, again each ChargeKeysReloadInterval, keep the last set through a failed load, which is
// retried after ChargeRetryDelay, and a grant under a key the reload brought binds.
func TestTlsChargeKeysReloadEachInterval(t *testing.T) {
	options := defaultTestChargeOptions()
	options.configure = func(settings *tlsedgeservice.TlsEdgeSettings) {
		// the loop's one wait is its earliest, so the recheck waits past the reload here
		settings.ChargeKeysReloadInterval = time.Minute
		settings.ChargeRevokedRecheckInterval = time.Hour
	}
	world := newTestChargeWorld(t, options)
	visitor := world.open(t, "blog", "192.0.2.10")
	rotated := newTestChargeSigner(t)
	claims := world.claims("blog", "192.0.2.10/32", sidecar.TlsChargeVisitorPaysAsk)
	if status := world.bind(t, visitor, world.grantBy(t, rotated, claims)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT {
		t.Fatalf("a key not yet loaded answered %v", status)
	}

	// a failed load keeps the last keys and comes again after the retry delay
	world.keySource.set(nil, errors.New("the file is not there"))
	loads := world.service.ChargeKeyLoadCountForTest().Value()
	reloadAt := sidecartest.DefaultClockStart().Add(world.settings.ChargeKeysReloadInterval)
	testAwaitTimer(t, world.clock, reloadAt)
	world.clock.AdvanceTo(reloadAt)
	testAwaitCount(t, world.service.ChargeKeyLoadCountForTest(), loads+1)
	if got := world.host.Metrics.Value("urnetwork_tlsedge_charge_key_loads_total", "failed"); got != 1 {
		t.Fatalf("%v failed loads counted", got)
	}
	retryAt := world.clock.Now().Add(world.settings.ChargeRetryDelay)
	world.keySource.set(testChargeKeys(t, world.signer, rotated), nil)
	testAwaitTimer(t, world.clock, retryAt)
	world.clock.AdvanceTo(retryAt)
	testAwaitCount(t, world.service.ChargeKeyLoadCountForTest(), loads+2)
	if status := world.bind(t, visitor, world.grantBy(t, rotated, claims)); status != protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND {
		t.Fatalf("a key the reload brought answered %v", status)
	}
}

// What tlsedge's platform clients take: an edge's continuations as EdgeDialInbound, and a listener's charge binds
// and cancels outside streams; never a new stream, a response it did not ask for, or another call.
func TestTlsChargeInboundAdmitsBindsAndCancels(t *testing.T) {
	for _, test := range []struct {
		messageType protocol.MessageType
		streamId    uint64
		response    bool
		admitted    bool
	}{
		{messageType: protocol.MessageType_TLS_CHARGE_BIND, admitted: true},
		{messageType: protocol.MessageType_CANCEL, admitted: true},
		{messageType: protocol.MessageType_TLS_CHARGE_BIND, response: true},
		{messageType: protocol.MessageType_TLS_CHARGE_BIND, streamId: 1},
		{messageType: protocol.MessageType_TLS_CHARGE_BIND_RESULT},
		{messageType: protocol.MessageType_CANCEL, streamId: 1},
		{messageType: protocol.MessageType_STREAM_OPEN, streamId: 1},
		{messageType: protocol.MessageType_STREAM_DATA, streamId: 1, admitted: true},
		{messageType: protocol.MessageType_STREAM_RESET, streamId: 1, admitted: true},
		{messageType: protocol.MessageType_PING, admitted: true},
		{messageType: protocol.MessageType_PONG, response: true, admitted: true},
		{messageType: protocol.MessageType_SMTP_PROOF},
		{messageType: protocol.MessageType_SEARCH},
		{messageType: protocol.MessageType_HELLO},
	} {
		inbound := sidecar.SubprotocolInbound{MessageType: test.messageType, StreamId: test.streamId, Response: test.response}
		if tlsedgeservice.Inbound(inbound) != test.admitted {
			t.Errorf("unexpected inbound policy for %+v", inbound)
		}
	}
}

// The listener a stream names, through each form a stream may say it by, and none from a stream that says nothing.
func TestTlsChargeStreamNamesItsListener(t *testing.T) {
	listenerClientId := sidecar.NewId()
	ticketed := &testTicketedStream{testPathStream: newTestPathStream(), listenerClientId: listenerClientId}
	if clientId, ok := tlsedgeservice.TlsEdgeStreamListenerForTest(ticketed); !ok || clientId != listenerClientId {
		t.Fatalf("a ticket named %v, %v", clientId, ok)
	}
	for _, address := range []net.Addr{
		&sidecar.SocketAddr{NetworkId: connect.Id(sidecar.NewId()), ClientId: connect.Id(listenerClientId)},
		&sidecar.StreamAddr{ClientId: listenerClientId},
	} {
		stream := &testAddressedStream{testPathStream: newTestPathStream(), address: address}
		if clientId, ok := tlsedgeservice.TlsEdgeStreamListenerForTest(stream); !ok || clientId != listenerClientId {
			t.Fatalf("%T named %v, %v", address, clientId, ok)
		}
	}
	for _, stream := range []tlsedgeservice.TlsEdgeStream{
		newTestPathStream(),
		&testAddressedStream{testPathStream: newTestPathStream(), address: &net.TCPAddr{}},
		&testAddressedStream{testPathStream: newTestPathStream(), address: &sidecar.StreamAddr{}},
		&testTicketedStream{testPathStream: newTestPathStream()},
	} {
		if clientId, ok := tlsedgeservice.TlsEdgeStreamListenerForTest(stream); ok {
			t.Errorf("%T named %v", stream, clientId)
		}
	}
}

// A test stream that names its peer by RemoteAddr.
type testAddressedStream struct {
	*testPathStream
	address net.Addr
}

// The peer this stream names.
func (self *testAddressedStream) RemoteAddr() net.Addr {
	return self.address
}
