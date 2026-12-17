package sidecar

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"
)

// A synthetic CA and a leaf it signs for 127.0.0.1, each on the key given.
type serviceTlsTestChain struct {
	roots *x509.CertPool
	leaf  tls.Certificate
}

func newServiceTlsTestChain(t *testing.T, caKey any, leafKey any) *serviceTlsTestChain {
	t.Helper()
	signer := func(key any) any {
		switch k := key.(type) {
		case *rsa.PrivateKey:
			return &k.PublicKey
		case *ecdsa.PrivateKey:
			return &k.PublicKey
		}
		t.Fatalf("key %T", key)
		return nil
	}
	notBefore := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "synthetic-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, signer(caKey), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDer)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "synthetic-leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDer, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, signer(leafKey), caKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &serviceTlsTestChain{
		roots: roots,
		leaf:  tls.Certificate{Certificate: [][]byte{leafDer, caDer}, PrivateKey: leafKey},
	}
}

func serviceTlsTestEcdsaKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func serviceTlsTestRsaKey(t *testing.T, bitCount int) *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, bitCount)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Runs one TLS handshake of a client on clientConfig against a server on serverConfig over a loopback connection, and
// returns the client's error. The connection buffers writes as net.Pipe does not: a server that asks again
// (HelloRetryRequest), as an X25519-only one does of a plain client whose first key share is the hybrid one, writes
// while the client writes, which on a pipe waits forever. No sleeps: each end runs to its handshake's end, and then
// closes its end of the connection rather than its TLS connection, whose close_notify would wait on a peer gone.
func serviceTlsTestHandshake(t *testing.T, clientConfig *tls.Config, serverConfig *tls.Config) error {
	t.Helper()
	clientConn, serverConn := serviceTlsTestConns(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		tls.Server(serverConn, serverConfig).HandshakeContext(ctx)
		serverConn.Close()
	}()
	err := tls.Client(clientConn, clientConfig).HandshakeContext(ctx)
	clientConn.Close()
	<-serverDone
	return serviceTlsError(err)
}

// A connected loopback TCP pair, the client's end first; the listener is closed by the time it returns.
func serviceTlsTestConns(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type accepted struct {
		conn net.Conn
		err  error
	}
	accepts := make(chan accepted, 1)
	go func() {
		conn, err := listener.Accept()
		accepts <- accepted{conn: conn, err: err}
	}()
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepts
	if server.err != nil {
		clientConn.Close()
		t.Fatal(server.err)
	}
	return clientConn, server.conn
}

func serviceTlsTestClient(chain *serviceTlsTestChain) *tls.Config {
	return serviceTlsConfig(&tls.Config{RootCAs: chain.roots, ServerName: "127.0.0.1"}, DefaultServiceKeyExchangeSettings().Groups)
}

// §6.9: a service on X25519MLKEM768 with an RSA or P-384 chain connects; one that offers X25519 alone, a P-256 leaf
// or a P-256 CA's chain, or a short RSA key is refused as UNAVAILABLE with the reason.
func TestServiceTlsRefusesWeakKeyExchangeAndChains(t *testing.T) {
	rsaCa := serviceTlsTestRsaKey(t, 2048)
	p384 := serviceTlsTestEcdsaKey(t, elliptic.P384())
	p256 := serviceTlsTestEcdsaKey(t, elliptic.P256())

	cases := []struct {
		name    string
		chain   *serviceTlsTestChain
		groups  []tls.CurveID
		refused bool
	}{
		{name: "rsa chain, mlkem", chain: newServiceTlsTestChain(t, rsaCa, serviceTlsTestRsaKey(t, 2048))},
		{name: "p384 chain, mlkem", chain: newServiceTlsTestChain(t, p384, serviceTlsTestEcdsaKey(t, elliptic.P384()))},
		{name: "p521 leaf under rsa", chain: newServiceTlsTestChain(t, rsaCa, serviceTlsTestEcdsaKey(t, elliptic.P521()))},
		{name: "x25519 alone", chain: newServiceTlsTestChain(t, rsaCa, serviceTlsTestRsaKey(t, 2048)), groups: []tls.CurveID{tls.X25519}, refused: true},
		{name: "p256 leaf", chain: newServiceTlsTestChain(t, rsaCa, p256), refused: true},
		{name: "p256 ca", chain: newServiceTlsTestChain(t, p256, p384), refused: true},
		{name: "rsa 1024 leaf", chain: newServiceTlsTestChain(t, rsaCa, serviceTlsTestRsaKey(t, 1024)), refused: true},
	}
	for _, c := range cases {
		serverConfig := &tls.Config{Certificates: []tls.Certificate{c.chain.leaf}, CurvePreferences: c.groups}
		err := serviceTlsTestHandshake(t, serviceTlsTestClient(c.chain), serverConfig)
		if !c.refused {
			if err != nil {
				t.Errorf("%s: refused: %v", c.name, err)
			}
			continue
		}
		if !errors.Is(err, ErrServiceTlsUnavailable) {
			t.Errorf("%s: not UNAVAILABLE: %v", c.name, err)
		}
	}
}

// A host that is not URnetwork's keeps the platform's rules: the same X25519-only, P-256 server connects on a plain
// client, so only the service clients carry the rule.
func TestServiceTlsLeavesOtherHostsAlone(t *testing.T) {
	chain := newServiceTlsTestChain(t, serviceTlsTestEcdsaKey(t, elliptic.P256()), serviceTlsTestEcdsaKey(t, elliptic.P256()))
	serverConfig := &tls.Config{Certificates: []tls.Certificate{chain.leaf}, CurvePreferences: []tls.CurveID{tls.X25519}}
	if err := serviceTlsTestHandshake(t, &tls.Config{RootCAs: chain.roots, ServerName: "127.0.0.1"}, serverConfig); err != nil {
		t.Fatalf("another company's host refused: %v", err)
	}
}

// The refusal reaches an HTTP caller of a service transport as UNAVAILABLE, the server's own alert included.
func TestServiceHttpTransportReportsUnavailable(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("a Worker's transport is the browser's fetch, whose TLS is the browser's: the native legs see the refusal")
	}
	chain := newServiceTlsTestChain(t, serviceTlsTestRsaKey(t, 2048), serviceTlsTestRsaKey(t, 2048))
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{chain.leaf},
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	go server.Serve(listener)
	defer server.Close()

	transport := &serviceTlsTransport{transport: &http.Transport{
		TLSClientConfig: serviceTlsConfig(&tls.Config{RootCAs: chain.roots}, DefaultServiceKeyExchangeSettings().Groups),
	}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequest(http.MethodGet, "https://"+listener.Addr().String()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(request); !errors.Is(err, ErrServiceTlsUnavailable) {
		t.Fatalf("not UNAVAILABLE: %v", err)
	}
}

// No off switch: validate refuses a list without X25519MLKEM768 alone, whichever mode the platform transports are in.
func TestServiceKeyExchangeSettingsHaveNoOffSwitch(t *testing.T) {
	if err := DefaultServiceKeyExchangeSettings().validate(); err != nil {
		t.Fatal(err)
	}
	for _, groups := range [][]tls.CurveID{
		nil,
		{tls.X25519},
		{tls.X25519MLKEM768, tls.X25519},
		{tls.X25519MLKEM768, tls.X25519MLKEM768},
	} {
		if err := (&ServiceKeyExchangeSettings{Groups: groups, PlatformTransports: ServicePlatformTransportsChromeHello}).validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%v: %v", groups, err)
		}
	}
	settings := validSidecarSettings()
	settings.ServiceKeyExchange = &ServiceKeyExchangeSettings{Groups: []tls.CurveID{tls.X25519}, PlatformTransports: ServicePlatformTransportsPostQuantum}
	if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
		t.Errorf("settings with X25519 alone: %v", err)
	}
}
