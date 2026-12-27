//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// The clients this package makes for itself toward URnetwork's hosts, where its caller gives none, offer TLS 1.3 and
// X25519MLKEM768 alone (§6.9, D-PROTO-29): the one a members endpoint signs its visitors in with, and the one of the
// attestation collateral's cache. A Worker's are the browser's fetch, whose TLS is the browser's.
func TestServiceClientsOfTheirOwnOfferServiceTlsAlone(t *testing.T) {
	hellos, requests := make(chan *tls.ClientHelloInfo, 16), make(chan string, 16)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests <- r.URL.Path }))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		hellos <- hello
		return nil, nil
	}}
	// each handshake here ends in a refusal, which the server would print
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	collateral, err := NewAttestCollateralClient(&AttestCollateralClientArgs{CacheUrl: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	for name, client := range map[string]*http.Client{
		"a members endpoint's login": newTlsEdgeLogin(nil, server.URL, nil).client,
		"the collateral's cache":     collateral.cacheClient,
	} {
		response, err := client.Get(server.URL + "/")
		if err == nil {
			response.Body.Close()
		}
		if !errors.Is(err, ErrServiceTlsUnavailable) {
			t.Errorf("%s at a host whose certificate nobody vouches for: %v", name, err)
		}
		if len(hellos) == 0 || len(requests) != 0 {
			t.Fatalf("%s: %d handshakes and %d requests", name, len(hellos), len(requests))
		}
		hello := <-hellos
		if !slices.Equal(hello.SupportedCurves, []tls.CurveID{tls.X25519MLKEM768}) || !slices.Equal(hello.SupportedVersions, []uint16{tls.VersionTLS13}) {
			t.Errorf("%s offers the groups %v and the versions %x", name, hello.SupportedCurves, hello.SupportedVersions)
		}
	}
}

// A caller's own transport held to the rule keeps its proxy and is itself left as it was.
func TestServiceTlsTransportKeepsWhatItsCallerSet(t *testing.T) {
	given := &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConns: 7}
	held, ok := NewServiceTlsTransport(given).(*serviceTlsTransport)
	if !ok {
		t.Fatal("not the rule's transport")
	}
	transport, ok := held.transport.(*http.Transport)
	if !ok || transport == given || transport.Proxy == nil || transport.MaxIdleConns != 7 {
		t.Fatalf("the held transport %+v", held.transport)
	}
	if config := transport.TLSClientConfig; config == nil || config.MinVersion != tls.VersionTLS13 || !slices.Equal(config.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
		t.Errorf("the held transport's TLS %+v", transport.TLSClientConfig)
	}
	if given.TLSClientConfig != nil && len(given.TLSClientConfig.CurvePreferences) != 0 {
		t.Error("the caller's transport was changed")
	}
}
