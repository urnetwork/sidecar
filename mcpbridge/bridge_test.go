package mcpbridge

// AGENT-14 on fakes (DESIGN-MCP.md §51.9; D-AG-11): `ur mcp --enclave` dials with ECH, checks the evidence and the
// certificate's key, then carries tools/list and a call end to end; with a forged measurement, a certificate whose key
// the evidence doesn't bind, or no ECH where it is required, it ends with its reason before any request leaves; on
// Cathedral as offered it says so before carrying anything. The fake enclave is a Go TLS server holding the ECH key
// itself, so the client's ECH dial is real; the front's split, which forwards the inner hello unread, is the front's
// own test.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	testPublicName = "mcp.bringyour.test"
	testInnerName  = "mcp.testnet.ur.example"
	testMeasure    = "measurement-of-the-published-image"
)

// An ECH config for publicName with an X25519 key (draft-ietf-tls-esni's ECHConfig, version 0xfe0d), as its list and
// as the server's key.
func testEchKey(t *testing.T, configId uint8, publicName string) ([]byte, tls.EncryptedClientHelloKey) {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	contents := &bytes.Buffer{}
	contents.WriteByte(configId)
	binary.Write(contents, binary.BigEndian, uint16(0x0020)) // DHKEM(X25519, HKDF-SHA256)
	public := private.PublicKey().Bytes()
	binary.Write(contents, binary.BigEndian, uint16(len(public)))
	contents.Write(public)
	binary.Write(contents, binary.BigEndian, uint16(4))
	binary.Write(contents, binary.BigEndian, uint16(0x0001)) // HKDF-SHA256
	binary.Write(contents, binary.BigEndian, uint16(0x0001)) // AES-128-GCM
	contents.WriteByte(0)                                    // maximum_name_length
	contents.WriteByte(byte(len(publicName)))
	contents.WriteString(publicName)
	binary.Write(contents, binary.BigEndian, uint16(0)) // no extensions
	config := &bytes.Buffer{}
	binary.Write(config, binary.BigEndian, uint16(0xfe0d))
	binary.Write(config, binary.BigEndian, uint16(contents.Len()))
	config.Write(contents.Bytes())
	list := &bytes.Buffer{}
	binary.Write(list, binary.BigEndian, uint16(config.Len()))
	list.Write(config.Bytes())
	return list.Bytes(), tls.EncryptedClientHelloKey{Config: config.Bytes(), PrivateKey: private.Bytes(), SendAsRetry: true}
}

// A self-signed certificate for names.
func testCertificate(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// The fake evidence: a measurement and the TLS key it binds.
type testEvidence struct {
	Measurement  string `json:"measurement"`
	TlsKeySha256 string `json:"tls_key_sha256"`
}

// Checks testEvidence against testMeasure; cathedral says Cathedral's disclosure instead of an attestation.
type testVerifier struct {
	cathedral bool
}

func (self *testVerifier) VerifyEvidence(ctx context.Context, serverName string, evidence []byte) (*VerifiedEnclave, error) {
	parsed := &testEvidence{}
	if err := json.Unmarshal(evidence, parsed); err != nil {
		return nil, err
	}
	if parsed.Measurement != testMeasure || serverName != testInnerName {
		return nil, errors.New("not the published measurement")
	}
	key, err := hex.DecodeString(parsed.TlsKeySha256)
	if err != nil || len(key) != 32 {
		return nil, errors.New("no key")
	}
	verified := &VerifiedEnclave{}
	copy(verified.TlsKeySha256[:], key)
	if self.cathedral {
		verified.NoAttestationOfItsOwn = true
		verified.Disclosure = "Cathedral: URnetwork and Cathedral can run commands inside. This room has no attestation of its own."
	}
	return verified, nil
}

type testResolver struct {
	endpoint *EnclaveEndpoint
}

func (self *testResolver) ResolveEnclave(ctx context.Context, network string) (*EnclaveEndpoint, error) {
	if network != "testnet" {
		return nil, errors.New("no such network")
	}
	return self.endpoint, nil
}

type testTokens struct{}

func (testTokens) Token(ctx context.Context, resource string) (string, error) {
	return "token-for-" + resource, nil
}

// The fake MCP enclave: its TLS with an ECH key, its evidence, an MCP server with one tool, and what it saw.
type testEnclave struct {
	server        *httptest.Server
	certificate   tls.Certificate
	echConfigList []byte
	// what the evidence says
	evidence testEvidence

	// answers the evidence path in the enclave's place while set, true when it answered
	bootstrap atomic.Pointer[func(w http.ResponseWriter, r *http.Request) bool]
	// served at the evidence path in place of the fake evidence while set: an attestation document
	document atomic.Pointer[[]byte]
	// answers each MCP request in the server's place where set, before the bridge starts
	held http.HandlerFunc

	mcpRequests   atomic.Int64
	authorization atomic.Value
	helloLock     sync.Mutex
	// the first bytes each connection sent: its ClientHello
	hellos [][]byte
}

type recordingConn struct {
	net.Conn
	enclave *testEnclave
	first   bool
}

func (self *recordingConn) Read(b []byte) (int, error) {
	n, err := self.Conn.Read(b)
	if self.first && 0 < n {
		self.first = false
		self.enclave.helloLock.Lock()
		self.enclave.hellos = append(self.enclave.hellos, bytes.Clone(b[:n]))
		self.enclave.helloLock.Unlock()
	}
	return n, err
}

type recordingListener struct {
	net.Listener
	enclave *testEnclave
}

func (self *recordingListener) Accept() (net.Conn, error) {
	conn, err := self.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &recordingConn{Conn: conn, enclave: self.enclave, first: true}, nil
}

func newTestEnclave(t *testing.T, withEch bool) *testEnclave {
	t.Helper()
	enclave := &testEnclave{certificate: testCertificate(t, testInnerName, testPublicName)}
	keySha := sha256.Sum256(enclave.certificate.Leaf.RawSubjectPublicKeyInfo)
	enclave.evidence = testEvidence{Measurement: testMeasure, TlsKeySha256: hex.EncodeToString(keySha[:])}

	mcpServer := gomcp.NewServer(&gomcp.Implementation{Name: "fake-mcp-enclave", Version: "1"}, nil)
	type echoIn struct {
		Text string `json:"text"`
	}
	gomcp.AddTool(mcpServer, &gomcp.Tool{Name: "echo", Description: "echo"}, func(ctx context.Context, req *gomcp.CallToolRequest, in echoIn) (*gomcp.CallToolResult, any, error) {
		return &gomcp.CallToolResult{Content: []gomcp.Content{&gomcp.TextContent{Text: "enclave says " + in.Text}}}, nil, nil
	})
	mcpHandler := gomcp.NewStreamableHTTPHandler(func(*http.Request) *gomcp.Server { return mcpServer },
		&gomcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, DisableLocalhostProtection: true})
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+AttestationPath, func(w http.ResponseWriter, r *http.Request) {
		// the front's bootstrap answers in the enclave's place while one is set (bootstrap_test.go)
		if bootstrap := enclave.bootstrap.Load(); bootstrap != nil && (*bootstrap)(w, r) {
			return
		}
		if document := enclave.document.Load(); document != nil {
			w.Write(*document)
			return
		}
		json.NewEncoder(w).Encode(&enclave.evidence)
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		enclave.mcpRequests.Add(1)
		enclave.authorization.Store(r.Header.Get("Authorization"))
		if enclave.held != nil {
			enclave.held(w, r)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	})
	enclave.server = httptest.NewUnstartedServer(mux)
	enclave.server.Listener = &recordingListener{Listener: enclave.server.Listener, enclave: enclave}
	enclave.server.TLS = &tls.Config{Certificates: []tls.Certificate{enclave.certificate}, MinVersion: tls.VersionTLS13}
	if withEch {
		list, key := testEchKey(t, 7, testPublicName)
		enclave.echConfigList = list
		enclave.server.TLS.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{key}
	}
	enclave.server.StartTLS()
	t.Cleanup(enclave.server.Close)
	return enclave
}

func (self *testEnclave) bridge(cathedral bool) *Bridge {
	roots := x509.NewCertPool()
	roots.AddCert(self.certificate.Leaf)
	address := self.server.Listener.Addr().String()
	return &Bridge{
		Network:  "testnet",
		Resolver: &testResolver{endpoint: &EnclaveEndpoint{Url: "https://" + testInnerName + "/mcp", EchConfigList: self.echConfigList}},
		Verifier: &testVerifier{cathedral: cathedral},
		Tokens:   testTokens{},
		RootCAs:  roots,
		Dial: func(ctx context.Context, network string, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		RequestTimeout: 30 * time.Second,
	}
}

// The harness's side: what it writes, and the answers by id.
const testSession = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"harness","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}
`

func answersById(t *testing.T, stdout string) map[string]map[string]any {
	t.Helper()
	answers := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		if line == "" {
			continue
		}
		answer := map[string]any{}
		if err := json.Unmarshal([]byte(line), &answer); err != nil {
			t.Fatalf("an answer isn't JSON: %q", line)
		}
		id, _ := json.Marshal(answer["id"])
		answers[string(id)] = answer
	}
	return answers
}

func TestBridgeChecksThenCarries(t *testing.T) {
	enclave := newTestEnclave(t, true)
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	bridge := enclave.bridge(false)
	bridge.RequireEch = true
	if err := bridge.Run(context.Background(), strings.NewReader(testSession), stdout, stderr); err != nil {
		t.Fatal(err)
	}
	answers := answersById(t, stdout.String())
	if len(answers) != 3 {
		t.Fatalf("answers %s", stdout)
	}
	tools, _ := json.Marshal(answers["2"]["result"])
	if !strings.Contains(string(tools), `"echo"`) {
		t.Errorf("tools/list %s", tools)
	}
	called, _ := json.Marshal(answers["3"]["result"])
	if !strings.Contains(string(called), "enclave says hello") {
		t.Errorf("tools/call %s", called)
	}
	if got := enclave.authorization.Load(); got != "Bearer token-for-https://"+testInnerName {
		t.Errorf("the token %v isn't bound to the enclave's address", got)
	}
	if stderr.Len() != 0 {
		t.Errorf("said %q", stderr)
	}
	// the path sees the public name and never the network's: every hello was ECH
	enclave.helloLock.Lock()
	defer enclave.helloLock.Unlock()
	if len(enclave.hellos) < 2 {
		t.Fatalf("%d connections", len(enclave.hellos))
	}
	for _, hello := range enclave.hellos {
		if !bytes.Contains(hello, []byte(testPublicName)) || bytes.Contains(hello, []byte(testInnerName)) {
			t.Error("a ClientHello shows the network's name, or not the public name")
		}
	}
}

// A harness that leaves while a request of its is open, as a subscription stays open, leaves no bridge behind: the bridge
// ends EndTimeout later, and the request with it.
func TestBridgeEndsWithItsHarness(t *testing.T) {
	enclave := newTestEnclave(t, true)
	opened, ended := make(chan struct{}), make(chan struct{})
	enclave.held = func(w http.ResponseWriter, r *http.Request) {
		// read whole, so that the server sees the connection end
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		close(opened)
		<-r.Context().Done()
		close(ended)
	}
	bridge := enclave.bridge(false)
	bridge.Settings = DefaultBridgeSettings()
	bridge.Settings.EndTimeout = 50 * time.Millisecond
	stdin, harness := io.Pipe()
	finished := make(chan error, 1)
	go func() { finished <- bridge.Run(context.Background(), stdin, io.Discard, io.Discard) }()
	io.WriteString(harness, `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{}}`+"\n")
	<-opened
	harness.Close()
	select {
	case err := <-finished:
		if err != nil {
			t.Errorf("the bridge ended with %v", err)
		}
	case <-time.After(bridge.RequestTimeout / 2):
		t.Fatal("the bridge still runs after its harness left")
	}
	<-ended
}

// Each bad enclave ends the bridge with its reason, and no MCP request reaches it.
func TestBridgeRefusesBeforeSendingAnything(t *testing.T) {
	cases := []struct {
		name  string
		setup func(enclave *testEnclave, bridge *Bridge)
		want  error
	}{
		{"forged measurement", func(enclave *testEnclave, bridge *Bridge) {
			enclave.evidence.Measurement = "forged"
		}, ErrEvidence},
		{"a key the evidence doesn't bind", func(enclave *testEnclave, bridge *Bridge) {
			other := testCertificate(t, testInnerName)
			sum := sha256.Sum256(other.Leaf.RawSubjectPublicKeyInfo)
			enclave.evidence.TlsKeySha256 = hex.EncodeToString(sum[:])
		}, ErrCertificateKey},
		{"no ECH where it is required", func(enclave *testEnclave, bridge *Bridge) {
			bridge.Resolver = &testResolver{endpoint: &EnclaveEndpoint{Url: "https://" + testInnerName + "/mcp"}}
			bridge.RequireEch = true
		}, ErrNoEch},
		{"an address that isn't https", func(enclave *testEnclave, bridge *Bridge) {
			bridge.Resolver = &testResolver{endpoint: &EnclaveEndpoint{Url: "http://" + testInnerName + "/mcp", EchConfigList: enclave.echConfigList}}
		}, ErrNotHttps},
	}
	for _, c := range cases {
		enclave := newTestEnclave(t, true)
		bridge := enclave.bridge(false)
		c.setup(enclave, bridge)
		stdout := &bytes.Buffer{}
		err := bridge.Run(context.Background(), strings.NewReader(testSession), stdout, io.Discard)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: ended with %v, want %v", c.name, err, c.want)
		}
		if n := enclave.mcpRequests.Load(); n != 0 || stdout.Len() != 0 {
			t.Errorf("%s: %d MCP requests reached the enclave, %d bytes answered", c.name, n, stdout.Len())
		}
	}
}

// The session's key exchange is the hybrid, post-quantum group alone: an enclave with only X25519 ends the bridge before
// anything of a session is sent.
func TestBridgeTakesTheHybridKeyExchangeAlone(t *testing.T) {
	enclave := newTestEnclave(t, true)
	bridge := &bridgeTls{serverName: testInnerName, rootCAs: enclave.bridge(false).RootCAs, dial: enclave.bridge(false).Dial, echConfigList: enclave.echConfigList}
	conn, err := bridge.dialTls(context.Background(), "tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if curve := conn.(*tls.Conn).ConnectionState().CurveID; curve != tls.X25519MLKEM768 {
		t.Fatalf("the session's key exchange is %s", curve)
	}

	classical := newTestEnclave(t, true)
	classical.server.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
	stdout := &bytes.Buffer{}
	if err := classical.bridge(false).Run(context.Background(), strings.NewReader(testSession), stdout, io.Discard); err == nil {
		t.Fatal("the bridge carried a session over X25519 alone")
	}
	if n := classical.mcpRequests.Load(); n != 0 || stdout.Len() != 0 {
		t.Fatalf("%d MCP requests reached the enclave, %d bytes answered", n, stdout.Len())
	}
}

// A front that doesn't accept the offered config: its retry configs are tried once; with none, the bridge ends.
func TestBridgeEchRetryConfigs(t *testing.T) {
	enclave := newTestEnclave(t, true)
	bridge := enclave.bridge(false)
	// a stale config, another key under another id: the server's retry configs carry the live one
	stale, _ := testEchKey(t, 9, testPublicName)
	bridge.Resolver = &testResolver{endpoint: &EnclaveEndpoint{Url: "https://" + testInnerName + "/mcp", EchConfigList: stale}}
	stdout := &bytes.Buffer{}
	if err := bridge.Run(context.Background(), strings.NewReader(testSession), stdout, io.Discard); err != nil {
		t.Fatalf("with retry configs: %v", err)
	}
	if len(answersById(t, stdout.String())) != 3 {
		t.Errorf("answers %s", stdout)
	}
}

// Without ECH configs, and not required, the bridge says the name is visible on the path, then carries.
func TestBridgeWithoutEchSaysSo(t *testing.T) {
	enclave := newTestEnclave(t, false)
	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	if err := enclave.bridge(false).Run(context.Background(), strings.NewReader(testSession), stdout, stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), NoEchNotice) || len(answersById(t, stdout.String())) != 3 {
		t.Errorf("said %q, answered %s", stderr, stdout)
	}
}

// On Cathedral as offered, the disclosure is said before anything is carried.
func TestBridgeSaysCathedralFirst(t *testing.T) {
	enclave := newTestEnclave(t, true)
	stderr := &bytes.Buffer{}
	carrier, err := enclave.bridge(true).Check(context.Background(), stderr)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "URnetwork and Cathedral can run commands inside") || enclave.mcpRequests.Load() != 0 {
		t.Errorf("said %q with %d requests carried", stderr, enclave.mcpRequests.Load())
	}
	if err := carrier.Carry(context.Background(), strings.NewReader(testSession), io.Discard); err != nil {
		t.Fatal(err)
	}
}

// Once pinned, a connection presenting another key ends.
func TestBridgePinRefusesAnotherKey(t *testing.T) {
	good := testCertificate(t, testInnerName)
	other := testCertificate(t, testInnerName)
	pinned := &bridgeTls{serverName: testInnerName}
	pinned.pin(sha256.Sum256(good.Leaf.RawSubjectPublicKeyInfo))
	verify := pinned.config().VerifyConnection
	if err := verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{good.Leaf}}); err != nil {
		t.Errorf("the pinned key: %v", err)
	}
	if err := verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{other.Leaf}}); !errors.Is(err, ErrCertificateKey) {
		t.Errorf("another key: %v", err)
	}
}
