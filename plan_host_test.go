//go:build !ios_extension && !sidecar_http

// What a plan takes from the Sidecar that hosts it: its limits, whether sign-in is on, and the roots its company's
// certificate must chain to. The certificate and its name are the test's own.
package sidecar

import (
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
	"net/netip"
	"testing"
	"time"
)

// One settings object reaches the calls, the exits and the second account's wait. Sign-in stays off until a host turns
// it on, and a host that sets no plan settings takes the defaults.
func TestPlanSettingsComeFromTheHost(t *testing.T) {
	if DefaultSidecarSettings().Plan == nil || DefaultSidecarSettings().Plan.SignInOn {
		t.Fatal("a build signs in to no plan until its host says so")
	}
	settings := validSidecarSettings()
	settings.Log = NewNoopLogger()
	settings.Plan.SignInOn, settings.Plan.EgressWaitMax = true, 3*time.Second
	host := newSidecarBase(nil, settings)
	plans, err := newSidecarPlans(host)
	if err != nil {
		t.Fatal(err)
	}
	var path InferRemotePath
	for _, registration := range inferRemotePathRegistrations {
		if registration.kind == InferCatalogKindPlan {
			if path, err = registration.construct(host, settings.Infer); err != nil {
				t.Fatal(err)
			}
		}
	}
	registered, ok := path.(*planPath)
	if !ok || registered.settings != settings.Plan || plans.settings != settings.Plan || host.ModelEgressDialer().settings != settings.Plan {
		t.Fatal("part of the plans area kept limits of its own")
	}
	bare := validSidecarSettings()
	bare.Log, bare.Plan = NewNoopLogger(), nil
	if limits := newSidecarBase(nil, bare).planSettings(); limits == nil || *limits != *DefaultPlanSettings() {
		t.Fatal("a host with no plan settings lost the defaults")
	}
}

// A window onto one listener, as an exit gives it.
type testPlanHostWindow struct {
	testModelWindow
	listener string
}

// See ServiceEgressDialSession.
func (self *testPlanHostWindow) Resolve(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
}

// See ServiceEgressDialSession.
func (self *testPlanHostWindow) DialPinned(ctx context.Context, _ string, _ uint16, _ []netip.Addr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", self.listener)
}

// The route to that window.
type testPlanHostRoute struct{ listener string }

// See ServiceEgressDialer.
func (self *testPlanHostRoute) Session(context.Context, *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	return &testPlanHostWindow{listener: self.listener}, nil
}

// A plan's company is judged by the roots of the Sidecar's service connections, and by the system's where it has none.
func TestModelEgressPlanTrustsItsSidecarsRoots(t *testing.T) {
	const host = "issuer.device.example"
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "answered") }), ErrorLog: nil}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })

	source, err := NewPlanDefinitionsForTest([]byte(testPlansLine), 7)
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(certificate)
	refusal := errors.New("no roots on this device")
	for _, test := range []struct {
		name  string
		roots func() (*x509.CertPool, error)
		ok    bool
	}{
		{name: "the Sidecar's", roots: func() (*x509.CertPool, error) { return trusted, nil }, ok: true},
		{name: "none set", roots: func() (*x509.CertPool, error) { return nil, nil }},
		{name: "no source"},
		{name: "unread", roots: func() (*x509.CertPool, error) { return nil, refusal }},
	} {
		dialer := &ModelEgressDialer{settings: DefaultPlanSettings(), clock: RealClock{}, roots: test.roots,
			route: func(context.Context, *modelEgressRequest) (ServiceEgressDialer, string, error) {
				return &testPlanHostRoute{listener: listener.Addr().String()}, "", nil
			}}
		transport := &planModelTransport{store: &PlanStore{definitions: source}, dialer: dialer, planId: PlanIdGrok, choice: ModelEgressDevice, version: 7}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := transport.RoundTrip(request)
		if !test.ok {
			if err == nil {
				t.Fatalf("%s: a certificate no root vouches for was taken", test.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || string(body) != "answered" {
			t.Fatalf("%s: %q, %v", test.name, body, err)
		}
	}
}
