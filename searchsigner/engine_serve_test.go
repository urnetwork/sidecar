package searchsigner

// The signer's block (CSRV-M13-01; DESIGN-COMPUTE §14.2's Search signer row, §21.5, IC-13): the mTLS listener refuses
// every caller whose certificate does not chain to the broker's pinned CA at the handshake, the routes answer only
// behind it, an unregistered design route answers not_built, the signer starts only once its database is at MG-S1's
// head, and nothing the engine logs, counts or keeps carries a network, a token, a ticket, a nonce or a payee. Each
// engine serves on a loopback listener of the test's own; validity is checked on the world's fake clock.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The name the signer's certificate carries and the test's client asks for: synthetic.
const testSearchSignerServerName = "searchsigner.example"

// One certificate authority of the test's.
type testSearchSignerCa struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	pem         []byte
}

// A new authority named name, valid around now.
func newTestSearchSignerCa(t testing.TB, name string, now time.Time) *testSearchSignerCa {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-30 * 24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testSearchSignerCa{certificate: certificate, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// A leaf this authority signs, valid from notBefore to notAfter, for usage: its certificate and key in PEM.
func (self *testSearchSignerCa) issue(t testing.TB, name string, usage x509.ExtKeyUsage, notBefore time.Time, notAfter time.Time) (certificatePem []byte, keyPem []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	if usage == x509.ExtKeyUsageServerAuth {
		template.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, self.certificate, &key.PublicKey, self.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDer})
}

// The test's certificates: the signer's, under its own authority, and the broker's clients'.
type testSearchSignerPki struct {
	// the authority the signer's certificate chains to, which the broker pins
	serverCa *testSearchSignerCa
	// the broker's authority, which the signer pins
	brokerCa *testSearchSignerCa
	// the listener's vault file's fields, PEM, and the file
	serverCertificatePem []byte
	serverKeyPem         []byte
	serverFile           []byte
	// the broker's client certificate; one of another authority; one of the broker's, expired
	brokerClient  tls.Certificate
	otherClient   tls.Certificate
	expiredClient tls.Certificate
}

// A listener file of fields, in order, each a literal block.
func testSearchSignerServerFileOf(fields ...[2]string) []byte {
	var buffer bytes.Buffer
	for _, field := range fields {
		fmt.Fprintf(&buffer, "%s: |\n", field[0])
		for _, line := range strings.Split(strings.TrimSpace(field[1]), "\n") {
			fmt.Fprintf(&buffer, "  %s\n", line)
		}
	}
	return buffer.Bytes()
}

// The test's certificates, valid around now.
func newTestSearchSignerPki(t testing.TB, now time.Time) *testSearchSignerPki {
	t.Helper()
	self := &testSearchSignerPki{
		serverCa: newTestSearchSignerCa(t, "signer ca", now),
		brokerCa: newTestSearchSignerCa(t, "broker ca", now),
	}
	self.serverCertificatePem, self.serverKeyPem = self.serverCa.issue(t, testSearchSignerServerName, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(24*time.Hour))
	self.serverFile = testSearchSignerServerFileOf(
		[2]string{"certificate", string(self.serverCertificatePem)},
		[2]string{"key", string(self.serverKeyPem)},
		[2]string{"ca", string(self.brokerCa.pem)},
	)
	pair := func(certificatePem []byte, keyPem []byte) tls.Certificate {
		certificate, err := tls.X509KeyPair(certificatePem, keyPem)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	self.brokerClient = pair(self.brokerCa.issue(t, "broker", x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(24*time.Hour)))
	otherCa := newTestSearchSignerCa(t, "another ca", now)
	self.otherClient = pair(otherCa.issue(t, "broker", x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), now.Add(24*time.Hour)))
	self.expiredClient = pair(self.brokerCa.issue(t, "broker", x509.ExtKeyUsageClientAuth, now.Add(-48*time.Hour), now.Add(-24*time.Hour)))
	return self
}

// A job lock one process's engines share, as the signer's database holds one for its hosts: one holder at a time,
// each try said on attempts.
type testSearchSignerJobLock struct {
	attempts chan bool

	stateLock sync.Mutex
	held      bool
	// ends the holder's lead, as a lost session does
	loseLead context.CancelFunc
}

// A lock no host holds.
func newTestSearchSignerJobLock() *testSearchSignerJobLock {
	return &testSearchSignerJobLock{attempts: make(chan bool, 1024)}
}

// See SearchSignerJobLock: the lead runs on the caller's goroutine until its context ends, as a lost session ends it
// too (loseLead).
func (self *testSearchSignerJobLock) Hold(ctx context.Context, lead func(leadCtx context.Context)) (bool, error) {
	leadCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	taken := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.held {
			return false
		}
		self.held, self.loseLead = true, cancel
		return true
	}()
	self.attempts <- taken
	if !taken {
		return false, nil
	}
	lead(leadCtx)
	self.stateLock.Lock()
	self.held, self.loseLead = false, nil
	self.stateLock.Unlock()
	return true, nil
}

// Whether a host holds the lock.
func (self *testSearchSignerJobLock) Held() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.held
}

// What an engine is built with beyond the world it serves.
type testSearchSignerEngineOptions struct {
	// the engine's job lock; nil: one of its own
	lock SearchSignerJobLock
	// its job passes; nil: passes that do nothing
	jobRuns map[string]SearchSignerJobRun
	// the database's answer; nil: at its head
	schemaReady func(ctx context.Context) (bool, string, error)
	// the logger and metrics; nil: the world's
	log     sidecar.Logger
	metrics *sidecartest.FakeMetrics
	// the Redis's persistence the host reports; nil: off
	persistence *SearchSignerRedisPersistence
	// settings; nil: the defaults with the world's signer settings
	settings *SearchSignerEngineSettings
}

// One engine over a world's stores and keys, serving on a loopback listener once Ready.
type testSearchSignerEngine struct {
	world   *testSearchSignerWorld
	pki     *testSearchSignerPki
	engine  *SearchSignerEngine
	metrics *sidecartest.FakeMetrics
	address string
	served  chan error
}

// The world's host for an engine: its keys, policy, Redis and store, and the listener's file beside the keys'.
func (self *testSearchSignerWorld) engineHost(pki *testSearchSignerPki, options *testSearchSignerEngineOptions) *SearchSignerHost {
	persistence := options.persistence
	if persistence == nil {
		persistence = &SearchSignerRedisPersistence{}
	}
	logger := options.log
	if logger == nil {
		logger = self.log
	}
	var metrics sidecar.Metrics = self.metrics
	if options.metrics != nil {
		metrics = options.metrics
	}
	return &SearchSignerHost{
		SecretFile: func(name string) ([]byte, error) {
			switch name {
			case SearchSignerKeysFileName:
				return append([]byte{}, self.keysFile...), nil
			case SearchSignerServerFileName:
				return append([]byte{}, pki.serverFile...), nil
			}
			return nil, errors.New("no such file")
		},
		Policy: func() *sidecar.ComputePolicy {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.policy
		},
		Redis: self.redis,
		RedisPersistence: func(ctx context.Context) (*SearchSignerRedisPersistence, error) {
			copied := *persistence
			return &copied, nil
		},
		Screen:    self.screen,
		Clock:     self.clock,
		Metrics:   metrics,
		Log:       logger,
		testStore: self.store,
	}
}

// An engine over world, built but not yet ready.
func newTestSearchSignerEngine(t testing.TB, world *testSearchSignerWorld, pki *testSearchSignerPki, options *testSearchSignerEngineOptions) *testSearchSignerEngine {
	t.Helper()
	if options == nil {
		options = &testSearchSignerEngineOptions{}
	}
	settings := options.settings
	if settings == nil {
		settings = DefaultSearchSignerEngineSettings()
		settings.Signer = world.settings
	}
	lock := options.lock
	if lock == nil {
		lock = newTestSearchSignerJobLock()
	}
	jobRuns := options.jobRuns
	if jobRuns == nil {
		jobRuns = map[string]SearchSignerJobRun{}
		for _, design := range searchSignerJobDesigns {
			jobRuns[design.name] = func(ctx context.Context, signer *SearchSigner) error { return nil }
		}
	}
	schemaReady := options.schemaReady
	if schemaReady == nil {
		schemaReady = func(ctx context.Context) (bool, string, error) { return true, "", nil }
	}
	metrics := options.metrics
	if metrics == nil {
		metrics = world.metrics
	}
	engine, err := NewSearchSignerEngine(world.ctx, &SearchSignerEngineDeps{
		Signer:      world.engineHost(pki, options),
		SchemaReady: schemaReady,
		JobLock:     lock,
		testJobRuns: jobRuns,
	}, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	return &testSearchSignerEngine{world: world, pki: pki, engine: engine, metrics: metrics}
}

// Serves the engine on a loopback listener; the engine's Close ends it.
func (self *testSearchSignerEngine) serve(t testing.TB) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	self.address = listener.Addr().String()
	self.served = make(chan error, 1)
	go func() {
		self.served <- self.engine.Serve(listener)
	}()
	t.Cleanup(func() {
		self.engine.Close()
		if err := <-self.served; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("serve: %v", err)
		}
	})
}

// A client of the engine presenting certificates (none for nil), verifying the signer's under the server's
// authority at the world's clock.
func (self *testSearchSignerEngine) client(t testing.TB, certificates []tls.Certificate) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(self.pki.serverCa.certificate)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      roots,
			Certificates: certificates,
			ServerName:   testSearchSignerServerName,
			MinVersion:   tls.VersionTLS13,
			Time:         self.world.clock.Now,
		},
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

// POSTs body to path with headers through client: the status and body, or the call's error.
func (self *testSearchSignerEngine) post(client *http.Client, path string, body []byte, headers map[string]string) (int, []byte, error) {
	request, err := http.NewRequestWithContext(self.world.ctx, http.MethodPost, "https://"+self.address+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", searchSignerContentType)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	return response.StatusCode, data, err
}

// The requests the engine counted, by route and status.
func (self *testSearchSignerEngine) requestCount() int {
	count := 0
	for _, line := range self.metrics.Dump() {
		if strings.HasPrefix(line, "urnetwork_compute_signer_requests_total") {
			count += 1
		}
	}
	return count
}

// A started engine serving the world.
func newTestSearchSignerServing(t testing.TB, options *testSearchSignerEngineOptions) *testSearchSignerEngine {
	t.Helper()
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	served := newTestSearchSignerEngine(t, world, pki, options)
	if !served.engine.Ready() {
		t.Fatalf("not ready: %s", served.engine.Waiting())
	}
	served.serve(t)
	return served
}

// The broker's certificate reaches the routes; another authority's, an expired one of the broker's, and none are
// each refused at the handshake, so no request of theirs reaches a route or is counted.
func TestSearchSignerRefusesACallerWithoutTheBrokersCertificate(t *testing.T) {
	served := newTestSearchSignerServing(t, nil)
	pki := served.pki
	dayS := served.world.clock.Now().UTC().Truncate(24 * time.Hour).Unix()
	body, err := proto.Marshal(&protocol.SearchSignerDayRequest{DayS: dayS})
	if err != nil {
		t.Fatal(err)
	}
	for _, refused := range []struct {
		name         string
		certificates []tls.Certificate
	}{
		{name: "another authority's", certificates: []tls.Certificate{pki.otherClient}},
		{name: "an expired one of the broker's", certificates: []tls.Certificate{pki.expiredClient}},
		{name: "none", certificates: nil},
	} {
		status, _, err := served.post(served.client(t, refused.certificates), SearchSignerDayPath, body, nil)
		if err == nil {
			t.Fatalf("%s certificate was answered %d", refused.name, status)
		}
		if count := served.requestCount(); count != 0 {
			t.Fatalf("after %s certificate, %d requests reached the routes", refused.name, count)
		}
	}
	status, data, err := served.post(served.client(t, []tls.Certificate{pki.brokerClient}), SearchSignerDayPath, body, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("the broker's certificate: %d %v", status, err)
	}
	day := &protocol.SearchSignerDay{}
	if err := proto.Unmarshal(data, day); err != nil || day.GetDayS() != dayS {
		t.Fatalf("the day answered %v %v", day, err)
	}
	// the broker's certificate past its own expiry on the engine's clock is refused too
	served.world.clock.Advance(48 * time.Hour)
	if status, _, err := served.post(served.client(t, []tls.Certificate{pki.brokerClient}), SearchSignerDayPath, body, nil); err == nil {
		t.Fatalf("the broker's certificate, expired on the engine's clock, was answered %d", status)
	}
}

// The API's routes behind the handshake: a sign signs to the device's nonce through SRCH's handler, an unknown path
// answers 404, another method 405, and each is counted by route and status, never logged.
func TestSearchSignerEngineServesTheApiOverMtls(t *testing.T) {
	served := newTestSearchSignerServing(t, nil)
	world := served.world
	client := served.client(t, []tls.Certificate{served.pki.brokerClient})
	nonce := testSearchSignerNonce("over mtls")
	sealed, key := world.seal(testSearchSignerAddress("payee"), nonce, 10_000)
	body, err := proto.Marshal(&protocol.SearchSignRequest{Ticket: testSearchSignerTicket("over mtls"), Amount: 10_000, MinuteS: world.minuteS(), SealedPayee: sealed, Engine: sidecar.WebSearchEngineParallel})
	if err != nil {
		t.Fatal(err)
	}
	status, data, err := served.post(client, SearchSignerSignPath, body, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("sign: %d %v", status, err)
	}
	response := &protocol.SearchSignResponse{}
	if err := proto.Unmarshal(data, response); err != nil || response.GetRefusal() != protocol.SearchSignRefusal_SEARCH_SIGN_REFUSAL_UNSPECIFIED {
		t.Fatalf("sign answered %v %v", response, err)
	}
	authorization, err := sidecar.WebSearchOpenAuthorization(key, response.GetSealedAuthorization())
	if err != nil || !bytes.Equal(authorization.GetNonce(), nonce) {
		t.Fatalf("the authorization does not open to the device's nonce: %v", err)
	}
	if status, _, err := served.post(client, "/v1/elsewhere", nil, nil); err != nil || status != http.StatusNotFound {
		t.Fatalf("an unknown path: %d %v", status, err)
	}
	request, err := http.NewRequestWithContext(world.ctx, http.MethodGet, "https://"+served.address+SearchSignerReportsPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	getResponse, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	getResponse.Body.Close()
	if getResponse.StatusCode != http.StatusMethodNotAllowed || getResponse.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("a GET answered %d", getResponse.StatusCode)
	}
	for _, want := range [][2]string{{SearchSignerSignPath, "200"}, {"unknown", "404"}, {SearchSignerReportsPath, "405"}} {
		if count := served.metrics.Value("urnetwork_compute_signer_requests_total", want[0], want[1]); count != 1 {
			t.Fatalf("%s answered %s counted %v times, want once: %q", want[0], want[1], count, served.metrics.Dump())
		}
	}
	for _, line := range world.log.Lines() {
		if strings.Contains(line, "/v1/") {
			t.Fatalf("a request was logged: %q", line)
		}
	}
}

// A design route no area registered answers 503 not_built behind the handshake, the others serving as ever.
func TestSearchSignerUnregisteredRouteAnswersNotBuilt(t *testing.T) {
	registered := searchSignerRouteHandlers[SearchSignerDayPath]
	delete(searchSignerRouteHandlers, SearchSignerDayPath)
	t.Cleanup(func() { searchSignerRouteHandlers[SearchSignerDayPath] = registered })
	served := newTestSearchSignerServing(t, nil)
	client := served.client(t, []tls.Certificate{served.pki.brokerClient})
	body, err := proto.Marshal(&protocol.SearchSignerDayRequest{DayS: 0})
	if err != nil {
		t.Fatal(err)
	}
	status, data, err := served.post(client, SearchSignerDayPath, body, nil)
	refusal := &struct {
		Code string `json:"code"`
	}{}
	if err != nil || status != http.StatusServiceUnavailable || json.Unmarshal(data, refusal) != nil || refusal.Code != SearchSignerRefusalNotBuilt {
		t.Fatalf("an unregistered route answered %d %s %v", status, data, err)
	}
	if status, _, err := served.post(client, SearchSignerReportsPath, nil, nil); err != nil || status != http.StatusOK {
		t.Fatalf("a registered route beside it answered %d %v", status, err)
	}
}

// Every design route is registered or listed unbuilt, never both, and the unbuilt list names only design routes.
func TestSearchSignerRoutesAreRegisteredOrUnbuilt(t *testing.T) {
	for _, design := range searchSignerRouteDesigns {
		registered := searchSignerRouteHandlers[design.path] != nil
		unbuilt := false
		for _, path := range searchSignerRouteUnbuilt {
			unbuilt = unbuilt || path == design.path
		}
		if registered == unbuilt {
			t.Errorf("%s (%s): registered %t, listed unbuilt %t", design.path, design.owner, registered, unbuilt)
		}
	}
	for _, path := range searchSignerRouteUnbuilt {
		if searchSignerRoute(path) == nil {
			t.Errorf("the unbuilt list names %s, no design route", path)
		}
	}
}

// The signer starts only once its database is at MG-S1's head: before, the engine is not ready and says why, with no
// signer and no lead taken; a database that does not answer says so without its text; at the head the signer starts
// and the runner takes the lead.
func TestSearchSignerEngineReadyAfterMgS1(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	lock := newTestSearchSignerJobLock()
	var stateLock sync.Mutex
	atHead, answerErr := false, error(nil)
	served := newTestSearchSignerEngine(t, world, pki, &testSearchSignerEngineOptions{
		lock: lock,
		schemaReady: func(ctx context.Context) (bool, string, error) {
			stateLock.Lock()
			defer stateLock.Unlock()
			return atHead, "MG-S1 at version 3 of 10", answerErr
		},
	})
	if served.engine.Ready() || served.engine.Signer() != nil || !strings.Contains(served.engine.Waiting(), "version 3 of 10") {
		t.Fatalf("below MG-S1's head: ready, signer %v, waiting %q", served.engine.Signer() != nil, served.engine.Waiting())
	}
	stateLock.Lock()
	answerErr = errors.New("relation search_signer_migration_audit does not exist with a planted canary")
	stateLock.Unlock()
	if served.engine.Ready() || strings.Contains(served.engine.Waiting(), "canary") {
		t.Fatalf("a database that did not answer: waiting %q", served.engine.Waiting())
	}
	select {
	case <-lock.attempts:
		t.Fatal("the lock was tried before the signer started")
	default:
	}
	stateLock.Lock()
	atHead, answerErr = true, nil
	stateLock.Unlock()
	if !served.engine.Ready() || served.engine.Signer() == nil || served.engine.Waiting() != "" {
		t.Fatalf("at MG-S1's head: not ready, waiting %q", served.engine.Waiting())
	}
	if taken := <-lock.attempts; !taken {
		t.Fatal("the runner did not take the free lock")
	}
}

// A signer that cannot start (its Redis keeps snapshots) holds the engine unready, saying why, and is not tried
// again.
func TestSearchSignerEngineStartFailureHolds(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	served := newTestSearchSignerEngine(t, world, pki, &testSearchSignerEngineOptions{persistence: &SearchSignerRedisPersistence{Snapshots: true}})
	for i := 0; i < 3; i++ {
		if served.engine.Ready() {
			t.Fatal("ready on a Redis that keeps snapshots")
		}
	}
	if !strings.Contains(served.engine.Waiting(), "snapshots") {
		t.Fatalf("waiting %q", served.engine.Waiting())
	}
	failed := 0
	for _, line := range world.log.Lines() {
		if strings.Contains(line, "did not start") {
			failed += 1
		}
	}
	if failed != 1 {
		t.Fatalf("the failed start was said %d times", failed)
	}
}

// The listener's vault file: absent, not the mapping, a field it does not know, no CA, no key, a key that does not
// pair with the certificate, past its bound: the engine does not start, and no error quotes the key.
func TestSearchSignerEngineRefusesBadServerFile(t *testing.T) {
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	_, otherKey := pki.serverCa.issue(t, testSearchSignerServerName, x509.ExtKeyUsageServerAuth, world.clock.Now().Add(-time.Hour), world.clock.Now().Add(time.Hour))
	certificate := [2]string{"certificate", string(pki.serverCertificatePem)}
	key := [2]string{"key", string(pki.serverKeyPem)}
	ca := [2]string{"ca", string(pki.brokerCa.pem)}
	keyLine := strings.Split(strings.TrimSpace(string(pki.serverKeyPem)), "\n")[1]
	for _, file := range [][]byte{
		nil,
		[]byte("certificate: [\n"),
		append(testSearchSignerServerFileOf(certificate, key, ca), []byte("extra: 1\n")...),
		testSearchSignerServerFileOf(certificate, key),
		testSearchSignerServerFileOf(certificate, ca),
		testSearchSignerServerFileOf(certificate, [2]string{"key", string(otherKey)}, ca),
		testSearchSignerServerFileOf(certificate, key, [2]string{"ca", "not a certificate"}),
		append(testSearchSignerServerFileOf(certificate, key, ca), bytes.Repeat([]byte("# padding\n"), 10_000)...),
	} {
		contents := file
		host := world.engineHost(pki, &testSearchSignerEngineOptions{})
		host.SecretFile = func(name string) ([]byte, error) {
			if name == SearchSignerServerFileName && contents != nil {
				return append([]byte{}, contents...), nil
			}
			return nil, errors.New("no such file")
		}
		_, err := NewSearchSignerEngine(world.ctx, &SearchSignerEngineDeps{Signer: host, JobLock: newTestSearchSignerJobLock()}, nil)
		if err == nil {
			t.Fatalf("started on a listener file of %d bytes", len(contents))
		}
		if strings.Contains(err.Error(), keyLine[:16]) {
			t.Fatal("the error quotes the key")
		}
	}
	// the good file starts it, and a host with no lock and no database does not
	if _, err := NewSearchSignerEngine(world.ctx, &SearchSignerEngineDeps{Signer: world.engineHost(pki, &testSearchSignerEngineOptions{}), JobLock: newTestSearchSignerJobLock()}, nil); err != nil {
		t.Fatalf("the good file: %v", err)
	}
	if _, err := NewSearchSignerEngine(world.ctx, &SearchSignerEngineDeps{Signer: world.engineHost(pki, &testSearchSignerEngineOptions{})}, nil); err == nil {
		t.Fatal("started with no jobs' lock and no database to hold one on")
	}
}

// Nothing the engine logs, counts or keeps carries a network, a caller's token or a header's value, and its logs and
// counts carry no ticket, nonce or payee: a sign, reports and answers over mTLS with canaries in the headers and the
// path, a refused handshake, and job passes whose errors name the ticket. Its Redis holds the ticket map alone, as
// SRCH's own test holds it, and no network.
func TestSearchSignerLogsNoNetwork(t *testing.T) {
	visible := sidecartest.NewPrivacyCapture()
	kept := sidecartest.NewPrivacyCapture()
	networkCanary := visible.CanaryText("network id")
	kept.Forbid("network id", []byte(networkCanary))
	tokenCanary := visible.CanaryText("bearer token")
	kept.Forbid("bearer token", []byte(tokenCanary))
	pathCanary := visible.CanaryText("path")
	world := newTestSearchSignerWorld(t, nil)
	pki := newTestSearchSignerPki(t, world.clock.Now())
	ticket := testSearchSignerTicket("privacy")
	nonce := testSearchSignerNonce("privacy")
	payTo := testSearchSignerAddress("privacy payee")
	visible.Forbid("ticket", ticket)
	visible.Forbid("nonce", nonce)
	visible.Forbid("payee", payTo[:])
	ran := make(chan string, 64)
	jobRuns := map[string]SearchSignerJobRun{}
	for _, design := range searchSignerJobDesigns {
		name := design.name
		jobRuns[name] = func(ctx context.Context, signer *SearchSigner) error {
			ran <- name
			return fmt.Errorf("a pass that names ticket %x, nonce %x and network %s", ticket, nonce, networkCanary)
		}
	}
	metrics := sidecartest.NewFakeMetrics(nil)
	served := newTestSearchSignerEngine(t, world, pki, &testSearchSignerEngineOptions{
		log:     visible.Logger("searchsigner"),
		metrics: metrics,
		jobRuns: jobRuns,
	})
	if !served.engine.Ready() {
		t.Fatalf("not ready: %s", served.engine.Waiting())
	}
	served.serve(t)
	headers := map[string]string{"Authorization": "Bearer " + tokenCanary, "X-Ur-Network-Id": networkCanary}
	client := served.client(t, []tls.Certificate{pki.brokerClient})
	sealed, _ := world.seal(payTo, nonce, 10_000)
	body, err := proto.Marshal(&protocol.SearchSignRequest{Ticket: ticket, Amount: 10_000, MinuteS: world.minuteS(), SealedPayee: sealed, Engine: sidecar.WebSearchEngineParallel})
	if err != nil {
		t.Fatal(err)
	}
	if status, _, err := served.post(client, SearchSignerSignPath, body, headers); err != nil || status != http.StatusOK {
		t.Fatalf("sign: %d %v", status, err)
	}
	if status, _, err := served.post(client, "/v1/"+pathCanary, nil, headers); err != nil || status != http.StatusNotFound {
		t.Fatalf("an unknown path: %d %v", status, err)
	}
	if status, _, err := served.post(client, SearchSignerReportsPath, nil, headers); err != nil || status != http.StatusOK {
		t.Fatalf("reports: %d %v", status, err)
	}
	if _, _, err := served.post(served.client(t, []tls.Certificate{pki.otherClient}), SearchSignerReportsPath, nil, headers); err == nil {
		t.Fatal("another authority's certificate was answered")
	}
	// the jobs' first passes run on taking the lead, each failing with an error that names the ticket; the close
	// waits for every pass and the line it writes
	for range searchSignerJobDesigns {
		<-ran
	}
	served.engine.Close()
	for _, design := range searchSignerJobDesigns {
		if count := metrics.Value("urnetwork_compute_signer_job_passes_total", design.name, searchSignerJobOutcomeFailed); count != 1 {
			t.Fatalf("%s counted %v failed passes, want 1", design.name, count)
		}
	}
	for _, line := range metrics.Dump() {
		visible.Add(sidecartest.PrivacyClassMetric, "metric", []byte(line))
	}
	for key, value := range world.redis.Dump() {
		kept.Add(sidecartest.PrivacyClassRedis, "redis "+key, append([]byte(key+"\x00"), value...))
	}
	if visible.ItemCount(sidecartest.PrivacyClassLog) == 0 || kept.ItemCount(sidecartest.PrivacyClassRedis) == 0 {
		t.Fatal("nothing was captured, so the test proves nothing")
	}
	for _, finding := range append(visible.Scan(), kept.Scan()...) {
		t.Errorf("the engine leaks %s", finding)
	}
}

// The engine's settings refuse what no engine could serve under.
func TestSearchSignerEngineSettingsValidate(t *testing.T) {
	if err := DefaultSearchSignerEngineSettings().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(settings *SearchSignerEngineSettings){
		func(settings *SearchSignerEngineSettings) { settings.ServerFileMaxByteCount = 0 },
		func(settings *SearchSignerEngineSettings) { settings.ReadHeaderTimeout = 0 },
		func(settings *SearchSignerEngineSettings) { settings.DrainTimeout = 0 },
		func(settings *SearchSignerEngineSettings) { settings.SchemaCheckTimeout = 0 },
		func(settings *SearchSignerEngineSettings) { settings.JobLeaderRetryInterval = 0 },
		func(settings *SearchSignerEngineSettings) { settings.JobPassTimeout = 0 },
		func(settings *SearchSignerEngineSettings) { settings.Signer.FloatInterval = 0 },
		func(settings *SearchSignerEngineSettings) { settings.Signer.ListsFetchInterval = 0 },
		func(settings *SearchSignerEngineSettings) { settings.Signer.AgreeingSourceCount = 1 },
	} {
		settings := DefaultSearchSignerEngineSettings()
		change(settings)
		if settings.Validate() == nil {
			t.Fatalf("settings %+v validated", settings)
		}
	}
}
