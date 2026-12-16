//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// connect's platform transports under ServiceKeyExchange on the wire (service_tls_connect.go; question
// sig-plan-chrome-hello), for a strategy made from a host's settings, a Sidecar's platform client and an edge pool's.
// Each dial goes through connect's own dialers to a loopback server that reads the hello as it came. By default
// connect sends Chrome's hello, the hello it sends on the host's settings without a sidecar, and reaches every server
// it reached before. In post-quantum mode it sends Go's hello on TLS 1.3 and X25519MLKEM768 alone: a server offering
// X25519 alone, a P-256 leaf and a chain under a P-256 authority are refused, as UNAVAILABLE where the client refuses,
// a P-384 chain is reached, and another company's host, dialed on the host's own settings, is reached as before.

package sidecar

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

// One server the platform transport tests dial, certified for 127.0.0.1 under platformTlsTestServers' roots.
type platformTlsTestServer struct {
	name   string
	config *tls.Config
	// whether the platform transports reach it in post-quantum mode; by default they reach every one
	postQuantum bool
	// in post-quantum mode, whether the client refuses its chain, as against the server finding no group
	refusesChain bool
}

// The servers: one offering X25519 alone on a P-384 chain; a P-256 leaf under a P-384 authority and a P-384 leaf under
// a P-256 authority, on Go's groups (X25519MLKEM768 among them); a P-384 chain on Go's groups; and another company's
// host, X25519 alone on a P-256 chain, as the platform's rules allow.
type platformTlsTestServers struct {
	roots        *x509.CertPool
	servers      []*platformTlsTestServer
	otherCompany *tls.Config
}

func newPlatformTlsTestServers(t *testing.T) *platformTlsTestServers {
	t.Helper()
	p256 := func() any { return serviceTlsTestEcdsaKey(t, elliptic.P256()) }
	p384 := func() any { return serviceTlsTestEcdsaKey(t, elliptic.P384()) }
	x25519Alone := newServiceTlsTestChain(t, p384(), p384())
	p256Leaf := newServiceTlsTestChain(t, p384(), p256())
	p256Authority := newServiceTlsTestChain(t, p256(), p384())
	strong := newServiceTlsTestChain(t, p384(), p384())
	otherCompany := newServiceTlsTestChain(t, p256(), p256())
	roots := x509.NewCertPool()
	for _, chain := range []*serviceTlsTestChain{x25519Alone, p256Leaf, p256Authority, strong, otherCompany} {
		authority, err := x509.ParseCertificate(chain.leaf.Certificate[1])
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(authority)
	}
	serverConfig := func(chain *serviceTlsTestChain, groups ...tls.CurveID) *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{chain.leaf}, CurvePreferences: groups}
	}
	return &platformTlsTestServers{
		roots: roots,
		servers: []*platformTlsTestServer{
			{name: "p384 chain", config: serverConfig(strong), postQuantum: true},
			{name: "x25519 alone", config: serverConfig(x25519Alone, tls.X25519)},
			{name: "p256 leaf", config: serverConfig(p256Leaf), refusesChain: true},
			{name: "p256 authority", config: serverConfig(p256Authority), refusesChain: true},
		},
		otherCompany: serverConfig(otherCompany, tls.X25519),
	}
}

// config, connect's own as a host has it, trusting roots in place of connect's pinned roots.
func platformTlsTestTrusting(config *tls.Config, roots *x509.CertPool) *tls.Config {
	trusting := config.Clone()
	trusting.RootCAs = roots
	return trusting
}

// A host's strategy settings: connect's defaults trusting roots, on the normal dialer alone, so each dial is one
// handshake.
func platformTlsTestStrategySettings(roots *x509.CertPool) *connect.ClientStrategySettings {
	settings := connect.DefaultClientStrategySettings()
	settings.TlsConfig = platformTlsTestTrusting(settings.TlsConfig, roots)
	settings.EnableResilient = false
	return settings
}

// A host's transport settings: connect's defaults, the h3 carriers trusting roots.
func platformTlsTestTransportSettings(roots *x509.CertPool) *connect.PlatformTransportSettings {
	settings := connect.DefaultPlatformTransportSettings()
	settings.QuicTlsConfig = platformTlsTestTrusting(settings.QuicTlsConfig, roots)
	return settings
}

// One handshake a platformTlsTestListener served: the client's hello as crypto/tls read it, and the server's end.
type platformTlsTestHandshake struct {
	hello *tls.ClientHelloInfo
	err   error
}

// A loopback TLS server on config that gives out no tickets, so each hello is a first contact. It hands each
// connection's handshake to handshakes, as many as that holds, closes the connection, and is joined at the test's end.
type platformTlsTestListener struct {
	address    string
	handshakes chan *platformTlsTestHandshake
}

func newPlatformTlsTestListener(t *testing.T, config *tls.Config) *platformTlsTestListener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	server := &platformTlsTestListener{address: listener.Addr().String(), handshakes: make(chan *platformTlsTestHandshake, 64)}
	var serveGroup sync.WaitGroup
	serveGroup.Add(1)
	go func() {
		defer serveGroup.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serveGroup.Add(1)
			go func() {
				defer serveGroup.Done()
				defer conn.Close()
				handshake := &platformTlsTestHandshake{}
				serverConfig := config.Clone()
				serverConfig.SessionTicketsDisabled = true
				serverConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					handshake.hello = hello
					return nil, nil
				}
				handshake.err = tls.Server(conn, serverConfig).HandshakeContext(ctx)
				select {
				case server.handshakes <- handshake:
				default:
				}
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		listener.Close()
		serveGroup.Wait()
	})
	return server
}

// The first handshake a fresh server on config serves of a websocket dial to it through strategy, by connect's own
// dialers, as a platform client's websocket carrier dials. The dial ends once the server has served it, and is joined
// before this returns.
func platformTlsTestDial(t *testing.T, strategy *connect.ClientStrategy, config *tls.Config) *platformTlsTestHandshake {
	t.Helper()
	server := newPlatformTlsTestListener(t, config)
	ctx, cancel := context.WithCancel(t.Context())
	dialed := make(chan struct{})
	go func() {
		defer close(dialed)
		conn, _, err := strategy.WsDialContext(ctx, "wss://"+server.address+"/", nil)
		if err == nil {
			conn.Close()
		}
	}()
	defer func() {
		cancel()
		<-dialed
	}()
	select {
	case handshake := <-server.handshakes:
		if handshake.hello == nil {
			t.Fatalf("the server read no hello: %v", handshake.err)
		}
		return handshake
	case <-time.After(sidecarTestTimeout):
		t.Fatal("no handshake reached the server")
		return nil
	}
}

// GREASE (RFC 8701), which Chrome's hello carries and Go's never does.
func platformTlsTestGrease[T ~uint16](value T) bool {
	return value&0x0f0f == 0x0a0a && value>>8 == value&0xff
}

func platformTlsTestWithoutGrease[T ~uint16](values []T) []T {
	return slices.DeleteFunc(slices.Clone(values), platformTlsTestGrease[T])
}

// The extension compress_certificate (RFC 8879), which Chrome's hello carries and Go's never does.
const platformTlsTestCompressCertificate = 27

// A hello as the server read it, grease aside and its extensions sorted, since Chrome shuffles them per connection.
func platformTlsTestHelloShape(hello *tls.ClientHelloInfo) string {
	extensions := platformTlsTestWithoutGrease(hello.Extensions)
	slices.Sort(extensions)
	return fmt.Sprintf("suites %x groups %v versions %x signatures %v extensions %d protocols %q",
		platformTlsTestWithoutGrease(hello.CipherSuites), platformTlsTestWithoutGrease(hello.SupportedCurves),
		platformTlsTestWithoutGrease(hello.SupportedVersions), hello.SignatureSchemes, extensions, hello.SupportedProtos)
}

// Chrome's hello as connect sends it (connect/net_tls_hello.go): grease, compress_certificate, TLS 1.3 and 1.2, and
// X25519MLKEM768 offered with X25519 beside it.
func platformTlsTestChromeHello(hello *tls.ClientHelloInfo) error {
	if !slices.ContainsFunc(hello.CipherSuites, platformTlsTestGrease[uint16]) || !slices.ContainsFunc(hello.Extensions, platformTlsTestGrease[uint16]) ||
		!slices.Contains(hello.Extensions, platformTlsTestCompressCertificate) {
		return fmt.Errorf("not Chrome's hello: %s", platformTlsTestHelloShape(hello))
	}
	groups := platformTlsTestWithoutGrease(hello.SupportedCurves)
	if !slices.Contains(groups, tls.X25519MLKEM768) || !slices.Contains(groups, tls.X25519) {
		return fmt.Errorf("Chrome's hello offers %v", groups)
	}
	if versions := platformTlsTestWithoutGrease(hello.SupportedVersions); !slices.Equal(versions, []uint16{tls.VersionTLS13, tls.VersionTLS12}) {
		return fmt.Errorf("Chrome's hello offers versions %x", versions)
	}
	return nil
}

// §6.9's hello: Go's, on TLS 1.3 alone and X25519MLKEM768 alone.
func platformTlsTestPostQuantumHello(hello *tls.ClientHelloInfo) error {
	if !slices.Equal(hello.SupportedCurves, []tls.CurveID{tls.X25519MLKEM768}) || !slices.Equal(hello.SupportedVersions, []uint16{tls.VersionTLS13}) ||
		slices.ContainsFunc(hello.Extensions, platformTlsTestGrease[uint16]) {
		return fmt.Errorf("not X25519MLKEM768 alone on Go's hello: %s", platformTlsTestHelloShape(hello))
	}
	return nil
}

// What a platform client's strategy does in mode, made from host, the strategy settings its host gave. In ChromeHello
// mode it dials on the host's TLS settings and sends Chrome's hello, the hello a strategy on host sends, reaching every
// server as before. In PostQuantum mode it dials on a copy held to the rule and sends X25519MLKEM768 alone over TLS
// 1.3: a server offering X25519 alone ends the handshake, a P-256 leaf or authority is refused (the server reads the
// client's bad_certificate) and a P-384 chain is reached; a handshake on its TLS settings refuses each as UNAVAILABLE;
// and another company's host, dialed on host, is reached with Chrome's hello as before.
func assertPlatformTlsTestStrategy(t *testing.T, mode ServicePlatformTransports, host *connect.ClientStrategySettings, strategy *connect.ClientStrategy, servers *platformTlsTestServers) {
	t.Helper()
	tlsConfig := strategy.ConnectSettings().TlsConfig
	switch mode {
	case ServicePlatformTransportsChromeHello:
		if tlsConfig != host.TlsConfig {
			t.Fatalf("%s: the strategy's TLS settings are not the host's own", mode)
		}
		reference := connect.NewClientStrategy(t.Context(), host)
		defer reference.Close()
		want := platformTlsTestHelloShape(platformTlsTestDial(t, reference, servers.servers[0].config).hello)
		for _, server := range servers.servers {
			handshake := platformTlsTestDial(t, strategy, server.config)
			if err := platformTlsTestChromeHello(handshake.hello); err != nil {
				t.Fatalf("%s, %s: %v", mode, server.name, err)
			}
			if shape := platformTlsTestHelloShape(handshake.hello); shape != want {
				t.Fatalf("%s, %s: the hello is not the host's own:\n%s\nwant\n%s", mode, server.name, shape, want)
			}
			if handshake.err != nil {
				t.Fatalf("%s, %s: not reached as before: %v", mode, server.name, handshake.err)
			}
		}
	case ServicePlatformTransportsPostQuantum:
		if tlsConfig == host.TlsConfig || !platformTlsTestHeldToTheRule(tlsConfig) {
			t.Fatalf("%s: the strategy's TLS %+v", mode, tlsConfig)
		}
		for _, server := range servers.servers {
			handshake := platformTlsTestDial(t, strategy, server.config)
			if err := platformTlsTestPostQuantumHello(handshake.hello); err != nil {
				t.Fatalf("%s, %s: %v", mode, server.name, err)
			}
			switch {
			case server.postQuantum:
				if handshake.err != nil {
					t.Fatalf("%s, %s: refused: %v", mode, server.name, handshake.err)
				}
			case server.refusesChain:
				if handshake.err == nil || !strings.Contains(handshake.err.Error(), "bad certificate") {
					t.Fatalf("%s, %s: the client did not refuse the chain: %v", mode, server.name, handshake.err)
				}
			default:
				if handshake.err == nil {
					t.Fatalf("%s, %s: reached", mode, server.name)
				}
			}
			config := tlsConfig.Clone()
			config.ServerName = "127.0.0.1"
			err := serviceTlsTestHandshake(t, config, server.config)
			if server.postQuantum && err != nil {
				t.Fatalf("%s, %s: a handshake on the strategy's TLS settings: %v", mode, server.name, err)
			}
			if !server.postQuantum && !errors.Is(err, ErrServiceTlsUnavailable) {
				t.Fatalf("%s, %s: a handshake on the strategy's TLS settings: %v", mode, server.name, err)
			}
		}
		assertPlatformTlsTestOtherCompanyAsBefore(t, host, servers)
	default:
		t.Fatalf("mode %q", mode)
	}
}

// Another company's host keeps the platform's rules: host, the strategy settings the host gave, is still connect's own,
// and a strategy on it reaches a host offering X25519 alone on a P-256 chain with Chrome's hello.
func assertPlatformTlsTestOtherCompanyAsBefore(t *testing.T, host *connect.ClientStrategySettings, servers *platformTlsTestServers) {
	t.Helper()
	if !platformTlsTestConnectsOwn(host.TlsConfig) {
		t.Fatalf("the host's TLS settings were written: %+v", host.TlsConfig)
	}
	strategy := connect.NewClientStrategy(t.Context(), host)
	defer strategy.Close()
	handshake := platformTlsTestDial(t, strategy, servers.otherCompany)
	if err := platformTlsTestChromeHello(handshake.hello); err != nil {
		t.Fatalf("another company's host: %v", err)
	}
	if handshake.err != nil {
		t.Fatalf("another company's host was not reached as before: %v", handshake.err)
	}
}

// What a platform client's h3 carriers do in mode, on transport, the settings it was given, made from host's: in
// ChromeHello mode they keep the host's TLS settings; in PostQuantum mode a QUIC handshake's crypto/tls on them (the
// server name the platform's) refuses each server but the P-384 chain as UNAVAILABLE with the reason, and the host's
// are left as they were.
func assertPlatformTlsTestTransportSettings(t *testing.T, mode ServicePlatformTransports, host *connect.PlatformTransportSettings, transport *connect.PlatformTransportSettings, servers *platformTlsTestServers) {
	t.Helper()
	switch mode {
	case ServicePlatformTransportsChromeHello:
		if transport.QuicTlsConfig != host.QuicTlsConfig {
			t.Fatalf("%s: the h3 carriers' TLS settings are not the host's own", mode)
		}
	case ServicePlatformTransportsPostQuantum:
		if transport.QuicTlsConfig == host.QuicTlsConfig || !platformTlsTestHeldToTheRule(transport.QuicTlsConfig) {
			t.Fatalf("%s: the h3 carriers' TLS %+v", mode, transport.QuicTlsConfig)
		}
		if !platformTlsTestConnectsOwn(host.QuicTlsConfig) {
			t.Fatalf("%s: the host's h3 TLS settings were written: %+v", mode, host.QuicTlsConfig)
		}
		for _, server := range servers.servers {
			config := transport.QuicTlsConfig.Clone()
			config.ServerName = "127.0.0.1"
			err := serviceTlsTestHandshake(t, config, server.config)
			if server.postQuantum && err != nil {
				t.Fatalf("%s, %s: refused: %v", mode, server.name, err)
			}
			if !server.postQuantum && !errors.Is(err, ErrServiceTlsUnavailable) {
				t.Fatalf("%s, %s: not UNAVAILABLE: %v", mode, server.name, err)
			}
		}
	default:
		t.Fatalf("mode %q", mode)
	}
}

// A strategy on the platform transports' settings in each mode, as service_tls_connect.go makes them from a host's.
func TestServicePlatformClientStrategyInEachMode(t *testing.T) {
	servers := newPlatformTlsTestServers(t)
	for _, mode := range platformTlsTestModes {
		host := platformTlsTestStrategySettings(servers.roots)
		strategy := connect.NewClientStrategy(t.Context(), ServicePlatformClientStrategySettings(host, platformTlsTestServiceKeyExchange(mode)))
		assertPlatformTlsTestStrategy(t, mode, host, strategy, servers)
		strategy.Close()
		hostTransport := platformTlsTestTransportSettings(servers.roots)
		assertPlatformTlsTestTransportSettings(t, mode, hostTransport, ServicePlatformTransportSettings(hostTransport, platformTlsTestServiceKeyExchange(mode)), servers)
	}
}

// A Sidecar's platform client dials by the strategy and h3 settings it is opened with, which follow the Sidecar's
// ServiceKeyExchange: Chrome's hello by default, unchanged, and the rule in post-quantum mode.
func TestSidecarPlatformTransportsInEachMode(t *testing.T) {
	servers := newPlatformTlsTestServers(t)
	for _, mode := range platformTlsTestModes {
		instance, enrollment := newTestEnrolledInstance(t)
		platform := newTestSidecarPlatform()
		settings := testSidecarSettings(platform)
		settings.ServiceKeyExchange.PlatformTransports = mode
		host := platformTlsTestStrategySettings(servers.roots)
		settings.Connect.ClientStrategySettings = host
		hostTransport := platformTlsTestTransportSettings(servers.roots)
		settings.Connect.PlatformTransportSettings = hostTransport
		newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
		args := platform.awaitOpened(t, 1).args
		assertPlatformTlsTestStrategy(t, mode, host, args.ClientStrategy, servers)
		assertPlatformTlsTestTransportSettings(t, mode, hostTransport, args.PlatformTransportSettings, servers)
	}
}

// An edge pool's clients dial by the strategy they share and the h3 settings each is opened with, which follow the
// pool's ServiceKeyExchange as a Sidecar's do; a pool whose switch names no mode is refused.
func TestEdgeClientPoolPlatformTransportsInEachMode(t *testing.T) {
	servers := newPlatformTlsTestServers(t)
	for _, mode := range platformTlsTestModes {
		platform := newEdgePoolTestPlatform()
		settings := newEdgePoolTestSettings(2)
		settings.ServiceKeyExchange = platformTlsTestServiceKeyExchange(mode)
		host := platformTlsTestStrategySettings(servers.roots)
		settings.ClientStrategySettings = host
		hostTransport := platformTlsTestTransportSettings(servers.roots)
		settings.PlatformTransportSettings = hostTransport
		pool, err := NewEdgeClientPool(t.Context(), &EdgeClientPoolArgs{Source: newEdgePoolTestSource(2), Platform: platform, Settings: settings})
		if err != nil {
			t.Fatal(err)
		}
		opened := platform.openedArgs()
		if len(opened) != 2 || opened[0].ClientStrategy != opened[1].ClientStrategy {
			t.Fatalf("%s: %d clients opened, not on one strategy", mode, len(opened))
		}
		assertPlatformTlsTestStrategy(t, mode, host, opened[0].ClientStrategy, servers)
		for _, args := range opened {
			assertPlatformTlsTestTransportSettings(t, mode, hostTransport, args.PlatformTransportSettings, servers)
		}
		pool.Close()
	}
	for _, serviceKeyExchange := range []*ServiceKeyExchangeSettings{nil, platformTlsTestServiceKeyExchange(""), platformTlsTestServiceKeyExchange("off")} {
		settings := newEdgePoolTestSettings(1)
		settings.ServiceKeyExchange = serviceKeyExchange
		platform := newEdgePoolTestPlatform()
		if _, err := NewEdgeClientPool(t.Context(), &EdgeClientPoolArgs{Source: newEdgePoolTestSource(1), Platform: platform, Settings: settings}); !errors.Is(err, ErrEdgeClientPool) || !errors.Is(err, errInvalidSettings) {
			t.Errorf("%+v: %v", serviceKeyExchange, err)
		}
		if opened := platform.openedArgs(); len(opened) != 0 {
			t.Errorf("%+v: %d clients opened", serviceKeyExchange, len(opened))
		}
	}
}
