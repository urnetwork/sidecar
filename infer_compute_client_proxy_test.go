//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The compute client behind a host's own proxy. Not in a browser's build: a page dials nothing itself and names no proxy,
// which is its browser's to take, and Go's js network refuses connect's dialer, which sets options on its sockets.

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/connect"
)

// A host whose dials go through a proxy, as ur's do under HTTPS_PROXY, reaches the broker through it too (DESIGN
// §18.9's rung 2), by api's transport with its roots; a host with none leaves the client its own.
func TestComputeClientDialsThroughTheHostsProxy(t *testing.T) {
	chain := newServiceTlsTestChain(t, serviceTlsTestEcdsaKey(t, elliptic.P384()), serviceTlsTestEcdsaKey(t, elliptic.P384()))
	broker := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		io.WriteString(writer, "broker")
	}))
	broker.TLS = &tls.Config{Certificates: []tls.Certificate{chain.leaf}}
	broker.StartTLS()
	defer broker.Close()

	stateLock := sync.Mutex{}
	asked := []string{}
	proxy := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		func() {
			stateLock.Lock()
			defer stateLock.Unlock()
			asked = append(asked, request.Method+" "+request.Host)
		}()
		upstream, err := net.Dial("tcp", request.Host)
		if err != nil {
			http.Error(writer, "no upstream", http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		conn, buffered, err := http.NewResponseController(writer).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() {
			io.Copy(upstream, buffered)
			upstream.Close()
		}()
		io.Copy(conn, upstream)
	}))
	defer proxy.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	settings := validSidecarSettings()
	strategySettings := settings.Connect.ClientStrategySettings
	strategySettings.TlsConfig = strategySettings.TlsConfig.Clone()
	strategySettings.TlsConfig.RootCAs = chain.roots
	if client := sidecarComputeServiceHttpClient(&Sidecar{settings: settings}); client != nil {
		t.Fatal("a host with no proxy gave the compute client a transport")
	}
	strategySettings.ProxySettings = &connect.ProxySettings{Network: "tcp", Address: proxy.Listener.Addr().String(), Protocol: connect.ProxyProtocolHttpConnect}
	api, err := newSidecarApi(settings, newSidecarApiTransport(ctx, connect.NewClientStrategy(ctx, strategySettings), serviceKeyExchangeGroups(nil)), testApiClock)
	if err != nil {
		t.Fatal(err)
	}
	client := sidecarComputeServiceHttpClient(&Sidecar{settings: settings, sidecarApi: api})
	if client == nil {
		t.Fatal("the compute client dials around the host's proxy")
	}
	response, err := client.Get(broker.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, err := io.ReadAll(response.Body); err != nil || string(body) != "broker" {
		t.Fatalf("answer %q, %v", body, err)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Equal(asked, []string{"CONNECT " + broker.Listener.Addr().String()}) {
		t.Errorf("the proxy was asked %q", asked)
	}
}
