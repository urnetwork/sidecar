//go:build !ios_extension && !sidecar_http && !js

// The device's side of the evidence tunnel (ATTEST-M14-03; DESIGN-COMPUTE §5.7): the upgrade it asks for, under its
// token and proof, the refusals it reads and the token it renews, the messages it writes within the tunnel's bound and
// reads back, and the targets it names, against a fake broker that echoes each message. The broker's own relay, its
// allowlist and its rate run in computeservice's tunnel_test.go, with this client dialing the real engine.

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
)

// Credentials a test scripts: each token in turn after a forget, and proofs that name what they sign.
type testAttestTunnelCredentials struct {
	stateLock sync.Mutex
	tokens    []string
	forgotten int
}

func (self *testAttestTunnelCredentials) Token(ctx context.Context) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tokens[min(self.forgotten, len(self.tokens)-1)], nil
}

func (self *testAttestTunnelCredentials) Forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.forgotten += 1
}

func (self *testAttestTunnelCredentials) Proof(method string, url string, accessToken string) (string, error) {
	return "proof " + method + " " + url + " " + accessToken, nil
}

// One refusal the fake broker answers in place of an upgrade.
type testAttestTunnelRefusal struct {
	status int
	body   string
}

// A broker that answers its scripted refusals first, then upgrades and echoes every message, recording each upgrade
// request and each message's size; or, as set, sends a text message, or closes normally at once.
type testAttestTunnelBroker struct {
	server *httptest.Server

	stateLock    sync.Mutex
	requests     []*http.Request
	refusals     []*testAttestTunnelRefusal
	messageSizes []int
	sendText     bool
	closeAtOnce  bool
	sockets      []*websocket.Conn
	handlers     sync.WaitGroup
}

func newTestAttestTunnelBroker(t *testing.T) *testAttestTunnelBroker {
	self := &testAttestTunnelBroker{}
	upgrader := &websocket.Upgrader{}
	self.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		self.handlers.Add(1)
		defer self.handlers.Done()
		self.stateLock.Lock()
		self.requests = append(self.requests, request.Clone(context.Background()))
		var refusal *testAttestTunnelRefusal
		if 0 < len(self.refusals) {
			refusal = self.refusals[0]
			self.refusals = self.refusals[1:]
		}
		sendText, closeAtOnce := self.sendText, self.closeAtOnce
		self.stateLock.Unlock()
		if refusal != nil {
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(refusal.status)
			io.WriteString(writer, refusal.body)
			return
		}
		socket, err := upgrader.Upgrade(writer, request, nil)
		if err != nil {
			return
		}
		self.stateLock.Lock()
		self.sockets = append(self.sockets, socket)
		self.stateLock.Unlock()
		defer socket.Close()
		switch {
		case sendText:
			socket.WriteMessage(websocket.TextMessage, []byte("text"))
		case closeAtOnce:
			socket.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
		}
		for {
			messageType, data, err := socket.ReadMessage()
			if err != nil {
				return
			}
			self.stateLock.Lock()
			self.messageSizes = append(self.messageSizes, len(data))
			self.stateLock.Unlock()
			if err := socket.WriteMessage(messageType, data); err != nil {
				return
			}
		}
	}))
	t.Cleanup(func() {
		self.stateLock.Lock()
		for _, socket := range self.sockets {
			socket.Close()
		}
		self.stateLock.Unlock()
		self.handlers.Wait()
		self.server.Close()
	})
	return self
}

func (self *testAttestTunnelBroker) seen() []*http.Request {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*http.Request{}, self.requests...)
}

// A tunnel to broker with credentials, retrying nothing so no case waits, under settings.
func newTestAttestTunnel(t *testing.T, broker *testAttestTunnelBroker, credentials *testAttestTunnelCredentials, settings *AttestSettings) *AttestTunnel {
	inferSettings := DefaultInferSettings()
	inferSettings.ComputeServiceRetryCount = 0
	tunnel, err := NewAttestTunnel(&AttestTunnelArgs{
		BrokerUrl:        broker.server.URL,
		Credentials:      credentials,
		BrokerHttpClient: broker.server.Client(),
		InferSettings:    inferSettings,
		Settings:         settings,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tunnel
}

// The upgrade carries the compute token, the ClientKey's proof of the request's url without its query, the canonical
// target in host and no Origin; the stream carries the device's bytes and the broker's back.
func TestAttestTunnelSendsTokenAndProof(t *testing.T) {
	broker := newTestAttestTunnelBroker(t)
	tunnel := newTestAttestTunnel(t, broker, &testAttestTunnelCredentials{tokens: []string{"token-1"}}, nil)
	conn, err := tunnel.DialRaw(context.Background(), "203.0.113.7:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("SSH-2.0-test\r\n")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len("SSH-2.0-test\r\n"))
	if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != "SSH-2.0-test\r\n" {
		t.Fatalf("echo %q: %v", echo, err)
	}
	seen := broker.seen()
	if len(seen) != 1 {
		t.Fatalf("%d requests", len(seen))
	}
	request := seen[0]
	if request.URL.Path != attestTunnelPath || request.URL.Query().Get(AttestTunnelHostParameter) != "203.0.113.7:22" || len(request.URL.Query()) != 1 {
		t.Fatalf("the upgrade asked %s?%s", request.URL.Path, request.URL.RawQuery)
	}
	if request.Header.Get("Authorization") != "Bearer token-1" ||
		request.Header.Get(computeServiceDpopHeader) != "proof GET "+broker.server.URL+attestTunnelPath+" token-1" ||
		request.Header.Get("Origin") != "" {
		t.Fatalf("the upgrade's headers %v", request.Header)
	}
}

// A 401 drops the token and asks once more under a new one; a second 401 comes back as the refusal.
func TestAttestTunnelRenewsTokenAfter401(t *testing.T) {
	broker := newTestAttestTunnelBroker(t)
	broker.refusals = []*testAttestTunnelRefusal{{status: http.StatusUnauthorized, body: `{"code":"unauthenticated"}`}}
	credentials := &testAttestTunnelCredentials{tokens: []string{"token-1", "token-2"}}
	tunnel := newTestAttestTunnel(t, broker, credentials, nil)
	conn, err := tunnel.DialRaw(context.Background(), "203.0.113.7:22")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	seen := broker.seen()
	if credentials.forgotten != 1 || len(seen) != 2 || seen[1].Header.Get("Authorization") != "Bearer token-2" {
		t.Fatalf("forgotten %d, %d requests", credentials.forgotten, len(seen))
	}

	broker.stateLock.Lock()
	broker.refusals = []*testAttestTunnelRefusal{
		{status: http.StatusUnauthorized, body: `{"code":"unauthenticated"}`},
		{status: http.StatusUnauthorized, body: `{"code":"unauthenticated"}`},
	}
	broker.stateLock.Unlock()
	_, err = tunnel.DialRaw(context.Background(), "203.0.113.7:22")
	refusal := (*ComputeServiceError)(nil)
	if !errors.As(err, &refusal) || refusal.Status != http.StatusUnauthorized || refusal.Code != "unauthenticated" {
		t.Fatalf("err %v", err)
	}
}

// The broker's refusals come back as its code, reason and retry time, each asked once: the allowlist's tunnel_refused,
// the rate's rate_limited with the time until the window frees.
func TestAttestTunnelRefusalNamesItsCode(t *testing.T) {
	broker := newTestAttestTunnelBroker(t)
	broker.refusals = []*testAttestTunnelRefusal{
		{status: http.StatusForbidden, body: `{"code":"tunnel_refused"}`},
		{status: http.StatusTooManyRequests, body: `{"code":"rate_limited","retry_after_ms":60000}`},
	}
	tunnel := newTestAttestTunnel(t, broker, &testAttestTunnelCredentials{tokens: []string{"token-1"}}, nil)
	_, err := tunnel.DialTls(context.Background(), "evidence.example:443")
	refusal := (*ComputeServiceError)(nil)
	if !errors.As(err, &refusal) || refusal.Status != http.StatusForbidden || refusal.Code != "tunnel_refused" || refusal.Route != "GET "+attestTunnelPath {
		t.Fatalf("err %v", err)
	}
	_, err = tunnel.DialTls(context.Background(), "evidence.example:443")
	if !errors.As(err, &refusal) || refusal.Status != http.StatusTooManyRequests || refusal.Code != "rate_limited" || refusal.RetryAfter.Seconds() != 60 {
		t.Fatalf("err %v", err)
	}
	if len(broker.seen()) != 2 {
		t.Fatalf("%d requests", len(broker.seen()))
	}
}

// A write past the tunnel's message bound goes as messages of at most the bound, in order, and its echo reads back
// whole across them.
func TestAttestTunnelWritesBoundedMessages(t *testing.T) {
	broker := newTestAttestTunnelBroker(t)
	settings := DefaultAttestSettings()
	settings.TunnelMessageMaxByteCount = 1024
	tunnel := newTestAttestTunnel(t, broker, &testAttestTunnelCredentials{tokens: []string{"token-1"}}, settings)
	conn, err := tunnel.DialRaw(context.Background(), "203.0.113.7:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	data := []byte(strings.Repeat("0123456789", 500))
	if n, err := conn.Write(data); err != nil || n != len(data) {
		t.Fatalf("wrote %d: %v", n, err)
	}
	echo := make([]byte, len(data))
	if _, err := io.ReadFull(conn, echo); err != nil || string(echo) != string(data) {
		t.Fatalf("the echo differs: %v", err)
	}
	broker.stateLock.Lock()
	sizes := append([]int{}, broker.messageSizes...)
	broker.stateLock.Unlock()
	want := []int{1024, 1024, 1024, 1024, 904}
	if len(sizes) != len(want) {
		t.Fatalf("messages %v", sizes)
	}
	for i := range want {
		if sizes[i] != want[i] {
			t.Fatalf("messages %v", sizes)
		}
	}
	// and a settings bound of nothing opens no tunnel
	settings.TunnelMessageMaxByteCount = 0
	if _, err := newTestAttestTunnel(t, broker, &testAttestTunnelCredentials{tokens: []string{"token-1"}}, settings).DialRaw(context.Background(), "203.0.113.7:22"); !errors.Is(err, ErrAttestTunnelMessage) {
		t.Fatalf("err %v", err)
	}
}

// A text message, which no tunnel carries, ends the tunnel with ErrAttestTunnelMessage; the broker's normal close
// reads as io.EOF, so the session inside reads its end.
func TestAttestTunnelRefusesTextMessage(t *testing.T) {
	broker := newTestAttestTunnelBroker(t)
	broker.sendText = true
	tunnel := newTestAttestTunnel(t, broker, &testAttestTunnelCredentials{tokens: []string{"token-1"}}, nil)
	conn, err := tunnel.DialRaw(context.Background(), "203.0.113.7:22")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, ErrAttestTunnelMessage) {
		t.Fatalf("err %v", err)
	}
	conn.Close()

	broker.stateLock.Lock()
	broker.sendText, broker.closeAtOnce = false, true
	broker.stateLock.Unlock()
	conn, err = tunnel.DialRaw(context.Background(), "203.0.113.7:22")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, io.EOF) {
		t.Fatalf("err %v", err)
	}
}

// Targets are canonical host:port, so both ends name one by one string: a name lowercased, an address unmapped and
// bracketed where IPv6; a port, a zone, a bare label or a name of other characters refused before anything is sent;
// and a tunnel with no broker url, or one that is not https, opens nothing.
func TestAttestTunnelTargetsAreCanonical(t *testing.T) {
	for target, want := range map[string]string{
		"Evidence.Provider.Example:443": "evidence.provider.example:443",
		"[2001:db8::1]:22":              "[2001:db8::1]:22",
		"[::ffff:203.0.113.7]:2222":     "203.0.113.7:2222",
		"203.0.113.7:22":                "203.0.113.7:22",
	} {
		parsed, err := ParseAttestTunnelTarget(target)
		if err != nil || parsed.String() != want {
			t.Errorf("%s: %v %v", target, parsed, err)
		}
	}
	for _, target := range []string{"", "evidence.example", "evidence.example:0", "evidence.example:65536", "evidence.example:0443",
		"evidence.example:+443", "localhost:443", "-bad.example:443", "bad_name.example:443", "[fe80::1%eth0]:22", "evidence.example.:443"} {
		if _, err := ParseAttestTunnelTarget(target); !errors.Is(err, ErrAttestTunnelTarget) {
			t.Errorf("%q: %v", target, err)
		}
	}
	unconfigured, err := NewAttestTunnel(&AttestTunnelArgs{Credentials: &testAttestTunnelCredentials{tokens: []string{"token-1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unconfigured.DialRaw(context.Background(), "203.0.113.7:22"); !errors.Is(err, ErrComputeServiceUnconfigured) {
		t.Fatalf("err %v", err)
	}
	if _, err := NewAttestTunnel(&AttestTunnelArgs{BrokerUrl: "http://compute.example", Credentials: &testAttestTunnelCredentials{tokens: []string{"token-1"}}}); err == nil {
		t.Fatal("a tunnel over http")
	}
}
