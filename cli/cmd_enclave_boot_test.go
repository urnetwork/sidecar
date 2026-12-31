//go:build linux && ur_enclave

package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"time"

	"github.com/docopt/docopt-go"
	"golang.org/x/sys/unix"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// --launch=env reads the per-VM token, the enclave's id and its broker's url once (QD-1703) and takes every UR_ENCLAVE_
// variable out of the environment, so nothing the daemon starts inherits them, while the launch source keeps what was
// read.
func TestUrEnclaveBootLaunchEnvClears(t *testing.T) {
	other := sidecar.EnclaveLaunchVariablePrefix + "OTHER"
	enclaveId := "00112233445566778899aabbccddeeff"
	t.Setenv(sidecar.EnclaveLaunchVmTokenVariable, "not-a-token")
	t.Setenv(sidecar.EnclaveLaunchEnclaveIdVariable, enclaveId)
	t.Setenv(sidecar.EnclaveLaunchBrokerUrlVariable, "https://compute.example")
	t.Setenv(other, "x")
	t.Setenv("UR_INSTANCE", "kept")
	source, err := urEnclaveBootLaunch(urEnclaveBootLaunchEnv, sidecar.DefaultEnclaveSettings().Guest)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{sidecar.EnclaveLaunchVmTokenVariable, sidecar.EnclaveLaunchEnclaveIdVariable, sidecar.EnclaveLaunchBrokerUrlVariable, other} {
		if _, ok := os.LookupEnv(name); ok {
			t.Errorf("%s is still in the environment", name)
		}
	}
	if value, ok := os.LookupEnv("UR_INSTANCE"); !ok || value != "kept" {
		t.Error("a variable that is not the launch input's was taken out")
	}
	input, err := source.ReadLaunch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(input.VmToken) != "not-a-token" || hex.EncodeToString(input.EnclaveId) != enclaveId ||
		input.BrokerUrl != "https://compute.example" || len(input.Bootstrap) != 0 || len(input.Extra) != 1 || input.Extra[0] != other {
		t.Errorf("read token %q, enclave %x, broker %q, %d bytes of B, extra %v", input.VmToken, input.EnclaveId, input.BrokerUrl,
			len(input.Bootstrap), input.Extra)
	}
}

// A synthetic authority on caCurve, a leaf it signs for 127.0.0.1 on leafCurve with the authority after it, and roots
// holding the authority.
func urEnclaveBootTestBrokerChain(t *testing.T, caCurve elliptic.Curve, leafCurve elliptic.Curve) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(caCurve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(leafCurve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	notBefore := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "synthetic-broker-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDer)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "synthetic-broker"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	leafDer, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{leafDer, caDer}, PrivateKey: leafKey}, roots
}

// The evidence route's client holds the broker, a compute host, to §6.9 (sidecar.NewServiceTransport; owner decision
// 821's answer 4): a broker on X25519MLKEM768 with a P-384 chain is reached, and one that offers X25519 alone, or holds
// a P-256 key in its chain, leaf or authority, is sent no request, the client reporting UNAVAILABLE with the reason.
func TestUrEnclaveBootBrokerClientHoldsTheBrokerToTheServiceRule(t *testing.T) {
	cases := []struct {
		name      string
		caCurve   elliptic.Curve
		leafCurve elliptic.Curve
		// the broker's groups; nil is Go's own, X25519MLKEM768 among them
		groups  []tls.CurveID
		reached bool
	}{
		{name: "p384 chain", caCurve: elliptic.P384(), leafCurve: elliptic.P384(), reached: true},
		{name: "x25519 alone", caCurve: elliptic.P384(), leafCurve: elliptic.P384(), groups: []tls.CurveID{tls.X25519}},
		{name: "p256 leaf", caCurve: elliptic.P384(), leafCurve: elliptic.P256()},
		{name: "p256 authority", caCurve: elliptic.P256(), leafCurve: elliptic.P384()},
	}
	for _, c := range cases {
		leaf, roots := urEnclaveBootTestBrokerChain(t, c.caCurve, c.leafCurve)
		var served atomic.Int32
		broker := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			served.Add(1)
		}))
		// a refused handshake is the case under test, not news
		broker.Config.ErrorLog = log.New(io.Discard, "", 0)
		broker.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}, CurvePreferences: c.groups}
		broker.StartTLS()

		ctx, cancel := context.WithCancel(context.Background())
		// connect's own strategy settings, trusting the synthetic authority in place of the platform's roots
		strategySettings := connect.DefaultClientStrategySettings()
		if strategySettings.TlsConfig == nil {
			strategySettings.TlsConfig = &tls.Config{}
		} else {
			strategySettings.TlsConfig = strategySettings.TlsConfig.Clone()
		}
		strategySettings.TlsConfig.RootCAs = roots
		client := urEnclaveBootBrokerClient(ctx, connect.NewClientStrategy(ctx, strategySettings), sidecar.DefaultServiceKeyExchangeSettings())
		response, err := client.Get(broker.URL)
		if err == nil {
			response.Body.Close()
		}
		client.CloseIdleConnections()
		cancel()
		broker.Close()

		if c.reached {
			if err != nil || response.StatusCode != http.StatusOK || served.Load() != 1 {
				t.Errorf("%s: not reached: %v, %d requests served", c.name, err, served.Load())
			}
			continue
		}
		if !errors.Is(err, sidecar.ErrServiceTlsUnavailable) || served.Load() != 0 {
			t.Errorf("%s: not refused as UNAVAILABLE: %v, %d requests served", c.name, err, served.Load())
		}
	}
}

// An enclave takes nothing inbound but over the overlay, so its Sidecar opens no port of its own to the internet; a host
// table that does not read stops the boot.
func TestUrEnclaveBootSettingsAreEgressOnly(t *testing.T) {
	cli, _, _ := newTestUrCli("")
	if settings, err := urEnclaveBootSettings(cli, sidecar.NewNoopLogger()); err == nil || settings != nil {
		t.Errorf("without the service urls: %v", err)
	}
	cli.serviceUrls = func(settings *sidecar.SidecarSettings) error { return nil }
	settings, err := urEnclaveBootSettings(cli, sidecar.NewNoopLogger())
	if err != nil {
		t.Fatal(err)
	}
	if !settings.LocalSettings.EgressOnly {
		t.Error("the enclave's Sidecar may open a port of its own to the internet")
	}
	// a template is installed and checked in its enclave by the same source as the person's devices have
	if settings.Enclave.Client.Provision == nil {
		t.Error("an enclave takes no template")
	}
}

// The boot bounds Go's memory by the machine's before it reads anything of the host's, so before the daemon starts.
func TestUrEnclaveBootBoundsGosMemory(t *testing.T) {
	previous := debug.SetMemoryLimit(math.MaxInt64)
	defer debug.SetMemoryLimit(previous)
	t.Setenv("GOMEMLIMIT", "")
	// the boot takes the process out of dumps, which would keep later tests from their own /proc
	defer unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0)
	cli, _, _ := newTestUrCli("")
	cli.serviceUrls = func(settings *sidecar.SidecarSettings) error { return nil }
	if err := runUrEnclaveBoot(t.Context(), cli, docopt.Opts{"--evidence": "nothing"}); err == nil {
		t.Fatal("the boot took evidence it doesn't know")
	}
	machine, err := sidecar.EnclaveMachineMemory()
	if err != nil {
		t.Fatal(err)
	}
	if limit, want := debug.SetMemoryLimit(-1), sidecar.DefaultEnclaveMemorySettings().GoLimitByteCount(machine); limit != want {
		t.Errorf("Go may hold %d bytes of the machine's %d, want %d", limit, machine, want)
	}
}
