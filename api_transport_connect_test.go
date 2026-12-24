//go:build !sidecar_http

package sidecar

import (
	"bufio"
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/connect"
)

// Answers one HTTP request on conn with body, after handing the request it read to served.
func serveOneApiRequest(conn net.Conn, body string, served chan<- *http.Request) {
	defer conn.Close()
	request, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	// net.Pipe is unbuffered, so the client's body has to be read before it can read an answer
	io.ReadAll(request.Body)
	served <- request
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

// The connect leg's api dial goes through the client strategy's ConnectSettings().DialContext, and
// never net/http's defaults: the dial the strategy was built with sees the api's address, here
// served in process, and an environment proxy is not taken.
func TestConnectTransportDialsThroughConnectSettings(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dialLock := sync.Mutex{}
	dials := []string{}
	served := make(chan *http.Request, 1)
	strategySettings := connect.DefaultClientStrategySettings()
	strategySettings.ConnectSettings.DialContextSettings = &connect.DialContextSettings{
		DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
			func() {
				dialLock.Lock()
				defer dialLock.Unlock()
				dials = append(dials, addr)
			}()
			if !strings.HasPrefix(network, "tcp") {
				return nil, fmt.Errorf("network %s", network)
			}
			clientConn, serverConn := net.Pipe()
			go serveOneApiRequest(serverConn, `{"generation":1}`, served)
			return clientConn, nil
		},
	}
	strategy := connect.NewClientStrategy(ctx, strategySettings)

	settings := validSidecarSettings()
	settings.ApiUrl = "http://api.example"
	api, err := newSidecarApi(settings, newSidecarApiTransport(ctx, strategy, serviceKeyExchangeGroups(nil)), testApiClock)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(testByJwt)

	generation, err := api.Bind(ctx, []byte("synthetic-binding"))
	if err != nil {
		t.Fatal(err)
	}
	if generation != 1 {
		t.Errorf("generation %d", generation)
	}
	request := <-served
	if request.URL.Path != "/sidecar/bind" || request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Errorf("served %s %q", request.URL.Path, request.Header.Get("Authorization"))
	}
	dialLock.Lock()
	defer dialLock.Unlock()
	if !slices.Equal(dials, []string{"api.example:80"}) {
		t.Errorf("dials %q", dials)
	}
}

// Until the core installs a strategy's transport, a connect leg sends nothing rather than fall back
// to net/http's default transport.
func TestConnectLegRefusesWithoutAStrategy(t *testing.T) {
	api, err := newSidecarApi(validSidecarSettings(), nil, testApiClock)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(testByJwt)
	if _, err := api.Bind(context.Background(), []byte("synthetic-binding")); !errors.Is(err, errSidecarApiNoTransport) {
		t.Errorf("err %v", err)
	}
	if _, err := api.Enroll(context.Background(), testEnrollArgs()); !errors.Is(err, errSidecarApiNoTransport) {
		t.Errorf("err %v", err)
	}
}

// A host's own client of a URnetwork service, on NewServiceTransport, dials by its strategy, trusts the strategy's
// roots and holds the service to §6.9 under the settings it is given: a P-384 chain on X25519MLKEM768 is reached, and
// a service offering X25519 alone is sent nothing, refused as UNAVAILABLE.
func TestNewServiceTransportHoldsTheServiceRule(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("a Worker's transport is the browser's fetch, whose TLS is the browser's: the native legs see the refusal")
	}
	chain := newServiceTlsTestChain(t, serviceTlsTestEcdsaKey(t, elliptic.P384()), serviceTlsTestEcdsaKey(t, elliptic.P384()))
	cases := []struct {
		name string
		// the service's groups; nil is Go's own, X25519MLKEM768 among them
		groups  []tls.CurveID
		reached bool
	}{
		{name: "x25519mlkem768", reached: true},
		{name: "x25519 alone", groups: []tls.CurveID{tls.X25519}},
	}
	for _, c := range cases {
		listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{chain.leaf}, CurvePreferences: c.groups})
		if err != nil {
			t.Fatal(err)
		}
		var served atomic.Int32
		server := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				served.Add(1)
			}),
			// a refused handshake is the case under test, not news
			ErrorLog: log.New(io.Discard, "", 0),
		}
		go server.Serve(listener)

		ctx, cancel := context.WithCancel(context.Background())
		// connect's own strategy settings, trusting the synthetic authority in place of the platform's roots
		strategySettings := connect.DefaultClientStrategySettings()
		strategySettings.TlsConfig = strategySettings.TlsConfig.Clone()
		strategySettings.TlsConfig.RootCAs = chain.roots
		transport := NewServiceTransport(ctx, connect.NewClientStrategy(ctx, strategySettings), DefaultServiceKeyExchangeSettings())
		request, err := http.NewRequest(http.MethodGet, "https://"+listener.Addr().String()+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := transport.RoundTrip(request)
		if err == nil {
			response.Body.Close()
		}
		cancel()
		server.Close()

		if c.reached {
			if err != nil || response.StatusCode != http.StatusOK || served.Load() != 1 {
				t.Errorf("%s: not reached: %v, %d requests served", c.name, err, served.Load())
			}
			continue
		}
		if !errors.Is(err, ErrServiceTlsUnavailable) || served.Load() != 0 {
			t.Errorf("%s: not refused as UNAVAILABLE: %v, %d requests served", c.name, err, served.Load())
		}
	}
}
