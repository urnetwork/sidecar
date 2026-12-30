//go:build !ios_extension && !sidecar_http

// The world the provider key tests run in: the seal's test world (oauth_seal_test.go) for the person's devices and their
// secret repos, and providers that are TLS servers on loopback, reached through a window that answers a lookup with
// whatever a test says and dials the server alone. No provider is called, and every key here is a canary.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The keys the tests type. Each is a canary: none may stand in the clear anywhere. No part of one that
// testProviderKeyShows looks for reads as a number, since fmt writes a pointer as its address, in decimal or hex, and one
// of those has any six digits now and then (TestProviderKeyCanariesHoldNoNumber).
const (
	testProviderKeyCanary      = "sk-ant-api03-canary-own-key-01gh23jk45mn67pq89rsTU-WXYZ"
	testProviderKeyCanaryNext  = "sk-ant-api03-second-own-key-98zy76wv54ut32sr10qpNM-QRST"
	testProviderKeyCanaryThief = "sk-ant-api03-thieves-own-key-55gg55hh55jj55kkLLMM-MNOP"
	testProviderKeyCanaryWork  = "canary-4f7Qm2Zr9Kx8Lb3Vt6Np5Hd1"
	testProviderKeyCanaryWork2 = "canary-8s3Wc6Yj1Gu7Ee4Rt9Mv2Xk5"
)

// The hosts that provider_key_definition.go pins, which a person's key goes to and to no other. The tests' own internet
// answers at them, so none is dialed.
const (
	testProviderKeyAnthropicHost  = "api.anthropic.com"
	testProviderKeyOpenAiHost     = "api.openai.com"
	testProviderKeyGeminiHost     = "generativelanguage.googleapis.com"
	testProviderKeyXaiHost        = "api.grok.com"
	testProviderKeyOpenRouterHost = "openrouter.ai"
)

// An address no host has, which the public check passes.
var testProviderKeyPublicAddr = netip.MustParseAddr("203.0.113.10")

// One request a fake provider took.
type testProviderKeyRequest struct {
	Method string
	Host   string
	Path   string
	Query  string
	Header http.Header
	Body   []byte
}

// One host of the test's internet.
type testProviderKeyHost struct {
	// what each lookup answers, in turn; the last stays
	answers  [][]netip.Addr
	address  string
	requests []*testProviderKeyRequest
}

// The internet of a test: hosts, the authority their certificates are from, and what was looked up and dialed.
type testProviderKeyNet struct {
	t     testing.TB
	roots *x509.CertPool
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey

	stateLock sync.Mutex
	hosts     map[string]*testProviderKeyHost
	dials     []string
	// each window's slug, and how many are open
	slugs []string
	open  int
	// what opening a window answers, nil to open it
	openErr error
	// the exits a window under auto takes, in turn, the last staying; empty for windows of this device's own
	exits []*ServiceExit
	// what each window left by, zero for this device
	left []Id
	// runs as a window opens, before it is used; nil for nothing
	opening func()
}

func newTestProviderKeyNet(t testing.TB) *testProviderKeyNet {
	t.Helper()
	testStandInsOnly(t)
	ca, caKey := testProviderKeyAuthority(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	net := &testProviderKeyNet{t: t, roots: roots, ca: ca, caKey: caKey, hosts: map[string]*testProviderKeyHost{}}
	t.Cleanup(func() {
		net.stateLock.Lock()
		defer net.stateLock.Unlock()
		if net.open != 0 {
			t.Errorf("%d windows were left open", net.open)
		}
	})
	return net
}

// A certificate authority of a test's own.
func testProviderKeyAuthority(t testing.TB) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

// A server for host with a certificate that names certificateName, answering by handler.
func (self *testProviderKeyNet) serveAs(host string, certificateName string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, handler http.HandlerFunc) *testProviderKeyHost {
	self.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		self.t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: certificateName}, DNSNames: []string{certificateName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		self.t.Fatal(err)
	}
	served := &testProviderKeyHost{answers: [][]netip.Addr{{testProviderKeyPublicAddr}}}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			served.requests = append(served.requests, &testProviderKeyRequest{
				Method: request.Method, Host: request.Host, Path: request.URL.Path, Query: request.URL.RawQuery, Header: request.Header.Clone(), Body: body,
			})
		}()
		request.Body = io.NopCloser(bytes.NewReader(body))
		handler(writer, request)
	}))
	server.Config.ErrorLog = nil
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	self.t.Cleanup(server.Close)
	served.address = server.Listener.Addr().String()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hosts[host] = served
	return served
}

// A server for host, answering by handler.
func (self *testProviderKeyNet) serve(host string, handler http.HandlerFunc) *testProviderKeyHost {
	return self.serveAs(host, host, self.ca, self.caKey, handler)
}

// What host's lookups answer from now on, in turn.
func (self *testProviderKeyNet) answer(host string, answers ...[]netip.Addr) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hosts[host].answers = answers
}

// The requests host took.
func (self *testProviderKeyNet) requests(host string) []*testProviderKeyRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.hosts[host].requests)
}

// The hosts dialed, in order.
func (self *testProviderKeyNet) dialed() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dials)
}

// See providerKeyStoreArgs.Egress: this device's own way, or auto where the test gives exits.
func (self *testProviderKeyNet) egress(ctx context.Context, slug string, held *ServiceExit, keep providerKeyKeepExit) (ServiceEgressDialSession, error) {
	choice := ModelEgressDevice
	opening := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if 0 < len(self.exits) {
			choice = ModelEgressAuto
		}
		return self.opening
	}()
	if opening != nil {
		opening()
	}
	return openProviderKeyExit(ctx, nil, choice, held, keep, func(ctx context.Context, pin *ServiceExit) (ServiceEgressDialSession, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.openErr != nil {
			return nil, self.openErr
		}
		exit := pin
		if exit == nil && 0 < len(self.exits) {
			exit = self.exits[0]
			if 1 < len(self.exits) {
				self.exits = self.exits[1:]
			}
		}
		window := &testProviderKeyWindow{net: self}
		if exit != nil {
			window.exit = *exit
		}
		self.slugs = append(self.slugs, slug)
		self.left = append(self.left, window.exit.ClientId)
		self.open += 1
		return window, nil
	})
}

// One window of the test's internet, which checks nothing: what it is given to dial is what the caller checked.
type testProviderKeyWindow struct {
	net *testProviderKeyNet
	// zero for this device's own way
	exit   ServiceExit
	closed bool
}

func (self *testProviderKeyWindow) Exit() (Id, string) { return self.exit.ClientId, self.exit.Country }

func (self *testProviderKeyWindow) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	self.net.stateLock.Lock()
	defer self.net.stateLock.Unlock()
	served := self.net.hosts[host]
	if served == nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeNoSuchHost, nil, "no such host as %s", host)
	}
	answer := served.answers[0]
	if 1 < len(served.answers) {
		served.answers = served.answers[1:]
	}
	return slices.Clone(answer), nil
}

func (self *testProviderKeyWindow) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	address, err := func() (string, error) {
		self.net.stateLock.Lock()
		defer self.net.stateLock.Unlock()
		self.net.dials = append(self.net.dials, host)
		served := self.net.hosts[host]
		if self.closed || served == nil || len(addrs) == 0 {
			return "", errors.New("nothing to dial")
		}
		return served.address, nil
	}()
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", address)
}

func (self *testProviderKeyWindow) Close() error {
	self.net.stateLock.Lock()
	defer self.net.stateLock.Unlock()
	if !self.closed {
		self.closed = true
		self.net.open -= 1
	}
	return nil
}

// One of the world's sidecars with its provider keys and the keeper that keeps them.
type testProviderKeyDevice struct {
	*testDeviceSealDevice
	repos *testProviderKeyRepos
	keys  *ProviderKeyStore
	// who a browser's store asks before agents get more of a key; nil in every other build, which asks nobody
	person *testProviderKeyPerson
	pokes  int
}

// The person at their page's passkey window, who holds a live presence key of their own and answers with it.
type testProviderKeyPerson struct {
	*testHarnessSaver
	core *Sidecar
}

func newTestProviderKeyPerson(t *testing.T) *testProviderKeyPerson {
	t.Helper()
	page := newTestMemberConfigCore(t, `{"version":1}`, RealClock{})
	return &testProviderKeyPerson{testHarnessSaver: page.saver(t), core: page.core}
}

// Has the device's store ask person, as a browser's store does.
func (self *testProviderKeyDevice) asks(person *testProviderKeyPerson) {
	self.person, self.keys.gate = person, person.core.openHarnessSave
}

// A connection's repos whose deletion fails where a test says.
type testProviderKeyRepos struct {
	*testConnectionRepos
	// what a deletion answers in place of deleting, nil to delete
	deleteErr error
}

func (self *testProviderKeyRepos) deleteRepo(ctx context.Context, repoId Id) error {
	if self.deleteErr != nil {
		return self.deleteErr
	}
	return self.testConnectionRepos.deleteRepo(ctx, repoId)
}

// What a test device's store starts from beside the world.
type testProviderKeyDeviceArgs struct {
	device *testDeviceSealDeviceArgs
	net    *testProviderKeyNet
	// what a key has before the person chose; nil for none
	defaults []*ProviderKeyModel
	settings *ProviderKeySettings
	suffixes []string
	// whether a provider's key may be used; nil for every one
	admit func(ctx context.Context, definition *ProviderKeyDefinition) error
	// who a browser's store asks; nil for one of the device's own (newTestProviderKeyPerson)
	person *testProviderKeyPerson
	// an enclave's incarnation
	enclave bool
	// ur.io's page Worker with its keys installed, whose own build no test here is
	page bool
}

// The registered kind provider-key.json is kept by.
func testProviderKeyKind(t testing.TB) *DeviceSealRecordKind {
	t.Helper()
	for _, kind := range deviceSealRecordKinds {
		if kind.FileName == providerKeyFileName {
			return kind
		}
	}
	t.Fatal("provider-key.json is not registered with the keeper")
	return nil
}

// The provider keys' host of a test device in the page's build, as every other program's build makes it. The page's own
// takes a key on its enrolled Sidecar alone, which is no device of a test world
// (TestProviderKeyOnlyOnThePagesOwnSidecar).
type testProviderKeyDeviceHost struct{ *providerKeySealHost }

func (self *testProviderKeyDeviceHost) self() (*deviceSealSelf, error) {
	return self.deviceSealHost.self()
}

// The sealer a test device keeps provider keys by: sealer with what each kind of device has in its own build, whichever
// build the test runs in.
func testProviderKeyDeviceSealer(sealer *DeviceSealer, page bool) *DeviceSealer {
	device := *sealer
	device.pagePurpose = nil
	if page {
		device.pagePurpose = providerKeyPagePurpose
	}
	if host, ok := sealer.host.(*providerKeySealHost); ok && sidecarEnrolledPageLeg {
		device.host = &testProviderKeyDeviceHost{providerKeySealHost: host}
	}
	return &device
}

// In a browser's build the device's store asks its person before it saves what lets agents do more, as the build's own does
// (openHarnessSave): with nobody to answer, no key of these tests would be saved there.
func newTestProviderKeyDevice(t *testing.T, world *testDeviceSealWorld, args *testProviderKeyDeviceArgs) *testProviderKeyDevice {
	t.Helper()
	testStandInsOnly(t)
	device := &testProviderKeyDevice{testDeviceSealDevice: world.device(args.device)}
	if args.enclave {
		func() {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.enclaveIds = append(world.enclaveIds, device.id)
		}()
	}
	device.repos = &testProviderKeyRepos{testConnectionRepos: &testConnectionRepos{testDeviceSealDevice: device.testDeviceSealDevice}}
	kind := *testProviderKeyKind(t)
	scope := kind.Scope
	kind.Scope = func(base *DeviceSealer) *DeviceSealer {
		return testProviderKeyDeviceSealer(scope(base), args.page)
	}
	if args.page {
		// what the page's build does in servicePageSealer
		device.sealer.pagePurpose = servicePagePurpose
	}
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: device.sealer, Store: device.testDeviceSealDevice, Kinds: []*DeviceSealRecordKind{&kind}, Clock: world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	device.keeper = keeper
	storeArgs := &providerKeyStoreArgs{
		Sealer: device.sealer, Repos: device.repos, Settings: args.settings, Clock: world.clock,
		ServiceHosts:    []string{"api.service.example.net"},
		PrivateSuffixes: func(ctx context.Context) ([]string, error) { return args.suffixes, nil },
		Defaults:        func(source *ProviderKeySource) []*ProviderKeyModel { return args.defaults },
		Poke:            func() { device.pokes += 1 },
		Admit: func(ctx context.Context, definition *ProviderKeyDefinition) error {
			if args.admit == nil {
				return nil
			}
			return args.admit(ctx, definition)
		},
	}
	if args.net != nil {
		storeArgs.Egress, storeArgs.Roots = args.net.egress, args.net.roots
	}
	if device.keys, err = newProviderKeyStore(storeArgs); err != nil {
		t.Fatal(err)
	}
	device.keys.sealer = testProviderKeyDeviceSealer(device.keys.sealer, args.page)
	if harnessSavesInBrowser {
		person := args.person
		if person == nil {
			person = newTestProviderKeyPerson(t)
		}
		device.asks(person)
	}
	return device
}

// A person's world with a desktop and a laptop, both theirs.
func newTestProviderKeyWorld(t *testing.T, args *testProviderKeyDeviceArgs) (*testDeviceSealWorld, Id, *testProviderKeyDevice, *testProviderKeyDevice) {
	t.Helper()
	world := newTestDeviceSealWorld(t)
	member := NewId()
	if args == nil {
		args = &testProviderKeyDeviceArgs{}
	}
	person := args.person
	if harnessSavesInBrowser && person == nil {
		person = newTestProviderKeyPerson(t)
	}
	device := func() *testProviderKeyDevice {
		own := *args
		own.person = person
		own.device = &testDeviceSealDeviceArgs{member: &member, consented: true}
		return newTestProviderKeyDevice(t, world, &own)
	}
	desktop, laptop := device(), device()
	t.Cleanup(func() {
		for _, content := range world.everything() {
			for _, canary := range []string{testProviderKeyCanary, testProviderKeyCanaryNext, testProviderKeyCanaryThief, testProviderKeyCanaryWork, testProviderKeyCanaryWork2} {
				if bytes.Contains(content, []byte(canary)) {
					t.Errorf("a key stands in the clear in a file")
				}
			}
		}
	})
	return world, member, desktop, laptop
}

// Another device of member's. One that joins after a key was saved holds no copy: a save seals the key for the devices of
// that moment (DESIGN-COMPUTE §25.6).
func testProviderKeyAnotherDevice(t *testing.T, world *testDeviceSealWorld, member Id) *testProviderKeyDevice {
	t.Helper()
	return newTestProviderKeyDevice(t, world, &testProviderKeyDeviceArgs{device: &testDeviceSealDeviceArgs{member: &member, consented: true}})
}

// A listed provider's key typed and confirmed.
func testProviderKeySave(key string) *ProviderKeySaveArgs {
	return &ProviderKeySaveArgs{Confirmed: true, Provider: ProviderKeyAnthropic, Key: []byte(key), Check: ProviderKeyCheckPassed}
}

// An address's key typed and confirmed.
func testProviderKeySaveAddress(label string, address string, key string) *ProviderKeySaveArgs {
	return &ProviderKeySaveArgs{Confirmed: true, Provider: ProviderKeyCustom, Label: label, Address: address, Key: []byte(key), Check: ProviderKeyCheckPassed}
}

// Saves on the device, or fails.
func (self *testProviderKeyDevice) save(t testing.TB, args *ProviderKeySaveArgs) *ProviderKeyEntry {
	t.Helper()
	entry, err := self.keys.Save(t.Context(), args)
	if err != nil {
		t.Fatalf("a save by %s: %v", self.id, err)
	}
	return entry
}

// One sync of repoId by the device's keeper.
func (self *testProviderKeyDevice) sync(t testing.TB, repoId Id) *DeviceSealRepoSync {
	t.Helper()
	result, err := self.keeper.SyncRepo(t.Context(), repoId)
	if err != nil {
		t.Fatalf("a sync by %s: %v", self.id, err)
	}
	return result
}

// The key the device opens for repoId, cleared from the matcher at once.
func (self *testProviderKeyDevice) openKey(t testing.TB, repoId Id) (string, error) {
	t.Helper()
	opened, err := self.keys.Open(t.Context(), repoId, false)
	if err != nil {
		return "", err
	}
	key := string(opened.Key())
	if held, _ := self.keys.CustodyCredentials(t.Context()); len(held) != 1 || string(held[0]) != key {
		t.Errorf("an open key is not in the secret matcher")
	}
	opened.Clear()
	if held, _ := self.keys.CustodyCredentials(t.Context()); len(held) != 0 || opened.Key() != nil {
		t.Errorf("a cleared key is still held")
	}
	return key, nil
}

// Gives the asking device its copy: the ask, the answer by one that holds the key.
func testProviderKeyShare(t testing.TB, repoId Id, from *testProviderKeyDevice, to *testProviderKeyDevice) {
	t.Helper()
	to.sync(t, repoId)
	from.sync(t, repoId)
	to.sync(t, repoId)
}

// Whether text holds any run of the key that says something of it.
func testProviderKeyShows(text string, key string) bool {
	return testProviderKeyShown(text, key, providerKeySharedByteCount) != ""
}

// The first run of byteCount of the key's bytes that text holds, with what stands around it there; "" for none.
func testProviderKeyShown(text string, key string, byteCount int) string {
	for start := 0; start+byteCount <= len(key); start += 1 {
		run := key[start : start+byteCount]
		if at := strings.Index(text, run); 0 <= at {
			return fmt.Sprintf("%q in %q", run, text[max(0, at-24):min(len(text), at+byteCount+24)])
		}
	}
	return ""
}
