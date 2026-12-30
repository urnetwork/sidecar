//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// ur.io's two programs (cloud_program.go) in place of the engine's adapters in a daemon world, joined by pipes instead of
// the browser's channels, with a real TLS server for the cloud behind the page's connections. Nothing here is built
// outside tests.

package sidecar

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Both programs over one world, whose clouds answer by handler.
type CloudProgramForTest struct {
	page     *CloudProgramPage
	listener *storageStreamListener
	config   *tls.Config
	clock    Clock

	stateLock sync.Mutex
	program   *CloudProgram
	conns     []net.Conn
	starts    int
	dialed    map[string]int
}

func newCloudProgramForTest(t *testing.T, clock Clock, endpointUrls map[string]string, handler http.Handler) *CloudProgramForTest {
	t.Helper()
	testStandInsOnly(t)
	names := []string{}
	for _, endpoint := range endpointUrls {
		parsed, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, parsed.Hostname())
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a fake cloud"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	self := &CloudProgramForTest{listener: newStorageStreamListener(), config: &tls.Config{RootCAs: roots}, clock: clock, dialed: map[string]int{}}
	server := &http.Server{Handler: handler, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, ClientAuth: tls.RequestClientCert}}
	go server.ServeTLS(self.listener, "", "")
	self.page = NewCloudProgramPage(func(context.Context) (net.Conn, error) { return self.join(self.running().ServeConn), nil })
	self.page.dial = func(ctx context.Context, host *cloudProgramPageHost, name string, port uint16) (net.Conn, func(), error) {
		conn, other := net.Pipe()
		self.stateLock.Lock()
		self.dialed[net.JoinHostPort(name, strconv.Itoa(int(port)))] += 1
		self.stateLock.Unlock()
		if err := self.listener.handoff(other); err != nil {
			return nil, nil, err
		}
		return conn, func() { conn.Close() }, nil
	}
	t.Cleanup(func() {
		self.End()
		self.listener.Close()
		server.Close()
	})
	return self
}

// The clouds' program, which runs from the first stream to it on.
func (self *CloudProgramForTest) running() *CloudProgram {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.program == nil {
		self.starts += 1
		self.program = NewCloudProgram(&CloudProgramArgs{Dial: func(context.Context) (net.Conn, error) { return self.join(self.page.ServeConn), nil },
			Clock: self.clock, Tls: self.config})
	}
	return self.program
}

func (self *CloudProgramForTest) join(serve func(conn net.Conn)) net.Conn {
	conn, other := net.Pipe()
	self.stateLock.Lock()
	self.conns = append(self.conns, conn, other)
	self.stateLock.Unlock()
	go serve(other)
	return conn
}

// The clouds' program ends with all that it has in memory, as the browser ends one.
func (self *CloudProgramForTest) End() {
	self.stateLock.Lock()
	conns := self.conns
	self.conns, self.program = nil, nil
	self.stateLock.Unlock()
	for _, conn := range conns {
		conn.Close()
	}
	self.page.Ended()
}

// How often the clouds' program started.
func (self *CloudProgramForTest) StartCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.starts
}

// The addresses the page opened a connection to.
func (self *CloudProgramForTest) Dialed() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Sorted(maps.Keys(self.dialed))
}

// Whether the page opens a connection to address for the program.
func (self *CloudProgramForTest) Reaches(t *testing.T, address string) bool {
	t.Helper()
	var id Id
	self.page.stateLock.Lock()
	for _, host := range self.page.bySidecar {
		id = host.id
	}
	self.page.stateLock.Unlock()
	conn, err := self.running().side.open(t.Context(), &storageProgramOpen{HostId: &id, Address: address})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// the fake's side waits for a ClientHello, and one that isn't opened is closed at once
	_ = conn.SetReadDeadline(time.Now().Add(ScaledForTest(200 * time.Millisecond)))
	_, err = conn.Read(make([]byte, 1))
	return !errors.Is(err, io.EOF)
}

// What the clouds' program holds in memory of the page's Sidecars.
func (self *CloudProgramForTest) Held() (hosts int, setups int, signIns int) {
	program := self.running()
	program.stateLock.Lock()
	defer program.stateLock.Unlock()
	for _, served := range program.hosts {
		hosts += 1
		served.openLock.Lock()
		gcp, ok := served.adapters[CloudGcp].(*CloudGcpAdapter)
		served.openLock.Unlock()
		if ok {
			gcp.stateLock.Lock()
			setups, signIns = setups+len(gcp.setups), signIns+len(gcp.openSignIns)
			gcp.stateLock.Unlock()
		}
	}
	return hosts, setups, signIns
}

// The device's keys as a browser has them: they sign whole messages and no digest.
type testCloudPageKeys struct {
	keyring *CloudKeyring
}

func (self *testCloudPageKeys) CloudSigner(stackId Id, create bool) (crypto.Signer, error) {
	signer, err := self.keyring.Signer(stackId, create)
	if err != nil {
		return nil, err
	}
	return &testCloudPageSigner{Signer: signer}, nil
}

func (self *testCloudPageKeys) DeleteCloudSigner(stackId Id) error {
	return nil
}

type testCloudPageSigner struct {
	crypto.Signer
}

func (self *testCloudPageSigner) Sign(random io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("a browser's key signs no digest")
}

func (self *testCloudPageSigner) SignMessage(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	return crypto.SignMessage(self.Signer, random, message, options)
}

// The daemon world with ur.io's two programs behind its wizard, the clouds' endpoints answered by handler.
func NewCloudGcpPageWorldForTest(t *testing.T, gcp *CloudGcpSettings, endpointUrls map[string]string, handler http.Handler) (*CloudGcpDaemonWorldForTest, *CloudProgramForTest) {
	t.Helper()
	var programs *CloudProgramForTest
	world := newTestCloudDaemonWorldWith(t, func(world *testCloudDaemonWorld, keyring *CloudKeyring, credentials *CloudCredentialStore, now func() time.Time) map[string]CloudAdapter {
		settings := DefaultCloudSettings()
		settings.Clouds[CloudGcp].EndpointUrls = endpointUrls
		settings.Gcp = gcp
		world.sidecar.settings.Cloud = settings
		// a Sidecar's own context, which the page's part ends with. This world's lives as long as the test, and EndSidecar ends it
		world.sidecar.ctx = context.WithoutCancel(t.Context())
		programs = newCloudProgramForTest(t, cloudGcpDaemonWorldClock{world: world}, endpointUrls, handler)
		host, err := programs.page.Host(func(*Sidecar) (CloudSigningKeyStore, error) { return &testCloudPageKeys{keyring: keyring}, nil })(world.sidecar)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]CloudAdapter{CloudGcp: host.Adapters[CloudGcp]}
	})
	return &CloudGcpDaemonWorldForTest{world: world}, programs
}

// Ends the page's part for the world's Sidecar, as its end does.
func (self *CloudProgramForTest) EndSidecar(world *CloudGcpDaemonWorldForTest) {
	self.page.sidecarEnded(world.world.sidecar)
}
