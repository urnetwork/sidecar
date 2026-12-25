package main

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A TLS server on this host that keeps what each client offered it, and how many requests reached it.
type testServiceTlsServer struct {
	*httptest.Server
	hellos   chan *tls.ClientHelloInfo
	requests chan string
}

func newTestServiceTlsServer(t *testing.T) *testServiceTlsServer {
	t.Helper()
	self := &testServiceTlsServer{hellos: make(chan *tls.ClientHelloInfo, 16), requests: make(chan string, 16)}
	self.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { self.requests <- r.URL.Path }))
	self.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		self.hellos <- hello
		return nil, nil
	}}
	// each handshake here ends in a refusal, which the server would print
	self.Config.ErrorLog = log.New(io.Discard, "", 0)
	self.StartTLS()
	t.Cleanup(self.Close)
	return self
}

// What a person's or an agent's credential goes to URnetwork over: the sign-in's client and the sign-up's offer TLS 1.3
// and X25519MLKEM768 alone (§6.9, D-PROTO-29), so no host and no middlebox can bring either down to a key exchange a
// recording gives up later, and nothing is sent before the server's certificate stands.
func TestUrCredentialsGoOverServiceTlsAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		call func(address string)
	}{
		{name: "ur admin's sign-in", call: func(address string) {
			cli, _, _ := newTestUrCli(filepath.Join(t.TempDir(), "none"))
			cli.hostList = func() (*sidecar.SidecarHostList, error) {
				return &sidecar.SidecarHostList{Hosts: []sidecar.SidecarHostListEntry{
					{Service: sidecar.SidecarHostServiceApi, Host: "api.example"},
					{Service: sidecar.SidecarHostServiceAuth, Host: "auth.example"},
				}}, nil
			}
			env, err := newUrcliEnv(cli)
			if err != nil {
				t.Fatal(err)
			}
			response, err := env.httpClient.Get(address + "/token")
			if err == nil {
				response.Body.Close()
			}
			if !errors.Is(err, sidecar.ErrServiceTlsUnavailable) {
				t.Errorf("a sign-in's call to a host whose certificate nobody vouches for: %v", err)
			}
		}},
		{name: "ur signup --agent", call: func(address string) {
			if code, stdout, stderr := runTestAgentSignup(t, address, t.TempDir(), nil); code == 0 {
				t.Errorf("a sign-up at a host whose certificate nobody vouches for: %s%s", stdout, stderr)
			}
		}},
	} {
		server := newTestServiceTlsServer(t)
		c.call(server.URL)
		if len(server.hellos) == 0 || len(server.requests) != 0 {
			t.Errorf("%s: %d handshakes and %d requests", c.name, len(server.hellos), len(server.requests))
			continue
		}
		hello := <-server.hellos
		if !slices.Equal(hello.SupportedCurves, []tls.CurveID{tls.X25519MLKEM768}) || !slices.Equal(hello.SupportedVersions, []uint16{tls.VersionTLS13}) {
			t.Errorf("%s offers the groups %v and the versions %x", c.name, hello.SupportedCurves, hello.SupportedVersions)
		}
	}
}
