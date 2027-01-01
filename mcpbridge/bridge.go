// Package mcpbridge is `ur mcp --enclave <net>`'s stdio bridge to a network's MCP enclave (DESIGN-MCP.md §51.9; D-AG-11;
// CO-151; AGENT-14): any harness that runs a stdio MCP server reaches the hosted catalog through one line of its
// config, end to end, and nothing is carried before the enclave is checked.
//
// In order:
//
//	resolve   the enclave's address, https://mcp.<net>.<root>/mcp, and the ECH config list for its name
//	          (EnclaveResolver: enclave_status, or the name's HTTPS record)
//	dial      TLS 1.3 to that name with Go's EncryptedClientHelloConfigList, so the path sees only the config's public
//	          name, mcp.bringyour.com; a rejection's retry configs are tried once. Until the enclave key set is live
//	          (G-ECH-enclave) an endpoint may have no config list: the bridge then says on stderr that the network's
//	          name is visible on the path, or refuses with RequireEch
//	evidence  GET /.well-known/ur-attestation over that TLS, checked against the published measurement
//	          (EvidenceVerifier; on Cathedral as offered, the policy's host pins and the provisioning record, CO-161)
//	key       the certificate the connection presented has the key the evidence binds; from then on every connection
//	          must present that key, or it ends
//	carry     only then, each JSON-RPC message from stdin is posted to the enclave with a token audience-bound to its
//	          address (TokenSource, RFC 8707), and each answer, JSON or an SSE stream, goes to stdout
//
// A failed step ends the bridge with its reason and nothing read from stdin is sent. On Cathedral as offered it says,
// before carrying anything, that the room has no attestation of its own and that URnetwork and Cathedral can run
// commands inside (§51.7, §51.9).
//
// Before the enclave runs (§51.22; D-AG-25; AGENT-31), the front's bootstrap answers the network's name itself, under a
// certificate whose key no evidence binds, with 402 and the x402 terms for the start, 202 or 503 starting with
// Retry-After, or 421 once the enclave took the name. The bridge knows it by those answers: to it, it sends only the
// payment the 402 asks for (StartPayer), on a request with no body and no token, then waits, at most StartWait (K-141),
// and checks the enclave as above once the evidence answers. It pins nothing the bootstrap presents.
//
// The resolver, the verifier and the token source are interfaces: the MCP enclave's evidence and its address come
// with the enclave work, and the agent key's client_credentials token with the account work. The bridge carries
// what a stateless streamable HTTP server answers to a POST; it opens no standalone GET stream for server-initiated
// requests.
package mcpbridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Where the enclave serves its evidence on its own address (§51.15).
const AttestationPath = "/.well-known/ur-attestation"

// The most evidence the bridge reads.
const maxEvidenceBytes = 1 << 20

// The most one answer may hold.
const maxAnswerBytes = 32 << 20

// A network's MCP enclave as the bridge reaches it.
type EnclaveEndpoint struct {
	// https://mcp.<net>.<root>/mcp
	Url string
	// The ECH config list for the endpoint's name, its public name mcp.bringyour.com; empty until the enclave key
	// set is live (G-ECH-enclave).
	EchConfigList []byte
}

// Finds a network's MCP enclave.
type EnclaveResolver interface {
	ResolveEnclave(ctx context.Context, network string) (*EnclaveEndpoint, error)
}

// What checked evidence binds.
type VerifiedEnclave struct {
	// SHA-256 of the DER SubjectPublicKeyInfo of the TLS key the evidence binds for serverName.
	TlsKeySha256 [32]byte
	// Cathedral as offered: the room has no attestation of its own, and was checked against the policy's host pins
	// and the provisioning record instead (CO-161).
	NoAttestationOfItsOwn bool
	// The disclosure to say before carrying anything, where there is one.
	Disclosure string
}

// Checks an enclave's evidence for serverName against the published measurement.
type EvidenceVerifier interface {
	VerifyEvidence(ctx context.Context, serverName string, evidence []byte) (*VerifiedEnclave, error)
}

// A bearer token audience-bound to resource, the enclave's origin (RFC 8707).
type TokenSource interface {
	Token(ctx context.Context, resource string) (string, error)
}

// Why the bridge ended before carrying anything.
var (
	ErrNoEch             = errors.New("the enclave's address has no ECH config list, and ECH is required")
	ErrEchNotAccepted    = errors.New("the enclave's front did not accept ECH")
	ErrEvidence          = errors.New("the enclave's evidence does not check against the published measurement")
	ErrCertificateKey    = errors.New("the enclave's certificate key is not the key its evidence binds")
	ErrEvidenceFetch     = errors.New("the enclave's evidence could not be read")
	ErrNotHttps          = errors.New("the enclave's address is not https")
	ErrResolve           = errors.New("the network's MCP enclave could not be found")
	ErrToken             = errors.New("no token for the enclave's address")
	ErrPeerNoCertificate = errors.New("the enclave presented no certificate")
)

// The text said where ECH isn't available yet.
const NoEchNotice = "ur mcp --enclave: ECH isn't available for this enclave yet, so the network's name is visible " +
	"on the path; commands and results stay encrypted to the enclave."

// Pays the start the front's bootstrap asks for (§51.22): x402 terms in, the payment header's name and value out.
// Nothing of the session goes with it. The agent's x402 client, within its key's payment cap.
type StartPayer interface {
	Pay(ctx context.Context, terms []byte, paymentRequired string) (headerName string, headerValue string, err error)
}

// Why a start at the bootstrap ended the bridge before anything was carried.
var (
	ErrStartNeedsPayment = errors.New("the network's MCP enclave isn't running, and starting it needs a payment this bridge has no payer for")
	ErrStartRefused      = errors.New("the front's bootstrap refused the payment for the start")
	ErrStartTimeout      = errors.New("the network's MCP enclave did not start in time")
)

// The bridge's tunables: for a start at the bootstrap (§51.22, K-141), and for its own end.
type BridgeSettings struct {
	// The longest the bridge waits for the enclave to start: K-141's 3 minutes.
	StartWait time.Duration
	// The least and most it waits between tries, whatever Retry-After says: 1 and 30 seconds.
	RetryAfterMin time.Duration
	RetryAfterMax time.Duration
	// The most 421 answers it follows in one check: 8, past which the front is answering wrongly.
	MisdirectedMaxCount int
	// The most of a 402's terms it reads: 64 KiB.
	TermsMaxByteCount int64
	// How long the answers on their way may still take once stdin has ended: 10 s. A subscription's answer goes on for as
	// long as its request may, and a harness that left must leave no bridge behind.
	EndTimeout time.Duration
}

// The bridge's defaults, the only place one is set.
func DefaultBridgeSettings() *BridgeSettings {
	return &BridgeSettings{
		StartWait:           3 * time.Minute,
		RetryAfterMin:       1 * time.Second,
		RetryAfterMax:       30 * time.Second,
		MisdirectedMaxCount: 8,
		TermsMaxByteCount:   64 * 1024,
		EndTimeout:          10 * time.Second,
	}
}

// The bridge's settings.
type Bridge struct {
	Network  string
	Resolver EnclaveResolver
	Verifier EvidenceVerifier
	Tokens   TokenSource
	// Refuse an endpoint with no ECH config list.
	RequireEch bool
	// Roots for the enclave's certificate; nil for the system's.
	RootCAs *x509.CertPool
	// Dials the enclave's address; nil for net.Dialer.
	Dial func(ctx context.Context, network string, address string) (net.Conn, error)
	// Each request's bound; 0 for 5 minutes.
	RequestTimeout time.Duration
	// Pays a start the bootstrap asks for; nil answers ErrStartNeedsPayment.
	Payer StartPayer
	// Nil takes DefaultBridgeSettings.
	Settings *BridgeSettings
	// Waits between tries; nil waits on ctx and real time.
	Sleep func(ctx context.Context, wait time.Duration) error
	// The clock StartWait is read on; nil reads real time.
	Now func() time.Time
}

// The bridge's TLS: ECH when the endpoint has a config list, and, once pinned, only the evidence's key.
type bridgeTls struct {
	serverName string
	address    string
	dial       func(ctx context.Context, network string, address string) (net.Conn, error)
	rootCAs    *x509.CertPool

	stateLock     sync.Mutex
	echConfigList []byte
	pinned        *[32]byte
}

func spkiSha256(certificate *x509.Certificate) [32]byte {
	return sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
}

func (self *bridgeTls) config() *tls.Config {
	self.stateLock.Lock()
	echConfigList := self.echConfigList
	self.stateLock.Unlock()
	return &tls.Config{
		ServerName: self.serverName,
		MinVersion: tls.VersionTLS13,
		// the hybrid alone (D-PROTO-29, decision 821): an enclave or a path that has only X25519 is refused, never carried
		CurvePreferences:               []tls.CurveID{tls.X25519MLKEM768},
		RootCAs:                        self.rootCAs,
		NextProtos:                     []string{"http/1.1"},
		EncryptedClientHelloConfigList: echConfigList,
		VerifyConnection: func(state tls.ConnectionState) error {
			if 0 < len(echConfigList) && !state.ECHAccepted {
				return ErrEchNotAccepted
			}
			if len(state.PeerCertificates) == 0 {
				return ErrPeerNoCertificate
			}
			self.stateLock.Lock()
			pinned := self.pinned
			self.stateLock.Unlock()
			if pinned != nil && spkiSha256(state.PeerCertificates[0]) != *pinned {
				return ErrCertificateKey
			}
			return nil
		},
	}
}

// Dials the enclave with TLS, trying a rejection's retry configs once.
func (self *bridgeTls) dialTls(ctx context.Context, network string, _ string) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		raw, err := self.dial(ctx, network, self.address)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, self.config())
		err = conn.HandshakeContext(ctx)
		if err == nil {
			return conn, nil
		}
		raw.Close()
		var rejection *tls.ECHRejectionError
		if attempt == 0 && errors.As(err, &rejection) && 0 < len(rejection.RetryConfigList) {
			self.stateLock.Lock()
			self.echConfigList = rejection.RetryConfigList
			self.stateLock.Unlock()
			continue
		}
		return nil, err
	}
}

func (self *bridgeTls) pin(key [32]byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.pinned = &key
}

// Checks the enclave, then carries stdin's messages to it and its answers to stdout, until stdin ends or ctx does.
// stderr gets what the bridge says to the person. An error before carrying means nothing was sent.
func (self *Bridge) Run(ctx context.Context, stdin io.Reader, stdout io.Writer, stderr io.Writer) error {
	carrier, err := self.Check(ctx, stderr)
	if err != nil {
		return err
	}
	return carrier.Carry(ctx, stdin, stdout)
}

// A checked enclave, ready to carry a session.
type Carrier struct {
	endpoint   *url.URL
	resource   string
	client     *http.Client
	tokens     TokenSource
	timeout    time.Duration
	endTimeout time.Duration
	stateLock  sync.Mutex
	sessionId  string
	version    string
}

// Resolves, dials, fetches and checks the evidence and the certificate's key, and pins it; nothing of a session is
// sent.
func (self *Bridge) Check(ctx context.Context, stderr io.Writer) (*Carrier, error) {
	endpoint, err := self.Resolver.ResolveEnclave(ctx, self.Network)
	if err != nil || endpoint == nil {
		return nil, fmt.Errorf("%w: %v", ErrResolve, err)
	}
	endpointUrl, err := url.Parse(endpoint.Url)
	if err != nil || endpointUrl.Scheme != "https" || endpointUrl.Hostname() == "" {
		return nil, ErrNotHttps
	}
	if len(endpoint.EchConfigList) == 0 {
		if self.RequireEch {
			return nil, ErrNoEch
		}
		fmt.Fprintln(stderr, NoEchNotice)
	}
	port := endpointUrl.Port()
	if port == "" {
		port = "443"
	}
	dial := self.Dial
	if dial == nil {
		dialer := &net.Dialer{Timeout: 30 * time.Second}
		dial = dialer.DialContext
	}
	bridgeTls := &bridgeTls{
		serverName:    endpointUrl.Hostname(),
		address:       net.JoinHostPort(endpointUrl.Hostname(), port),
		dial:          dial,
		rootCAs:       self.RootCAs,
		echConfigList: endpoint.EchConfigList,
	}
	timeout := self.RequestTimeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialTLSContext:      bridgeTls.dialTls,
			TLSHandshakeTimeout: 30 * time.Second,
			// no proxy: the connection goes to the enclave's address alone
			Proxy: nil,
		},
		// a redirect leaves the checked address: never follow one
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}

	evidenceUrl := &url.URL{Scheme: "https", Host: endpointUrl.Host, Path: AttestationPath}
	evidence, err := self.fetchEvidence(ctx, client, evidenceUrl.String(), stderr)
	if err != nil {
		return nil, err
	}
	response := evidence.response
	verified, err := self.Verifier.VerifyEvidence(ctx, bridgeTls.serverName, evidence.body)
	if err != nil || verified == nil {
		return nil, fmt.Errorf("%w: %v", ErrEvidence, err)
	}
	if spkiSha256(response.TLS.PeerCertificates[0]) != verified.TlsKeySha256 {
		return nil, ErrCertificateKey
	}
	bridgeTls.pin(verified.TlsKeySha256)
	// the evidence's connection is done; every later one is checked against the pin
	client.CloseIdleConnections()
	if verified.NoAttestationOfItsOwn || verified.Disclosure != "" {
		fmt.Fprintln(stderr, verified.Disclosure)
	}
	settings := self.Settings
	if settings == nil {
		settings = DefaultBridgeSettings()
	}
	return &Carrier{
		endpoint:   endpointUrl,
		resource:   (&url.URL{Scheme: "https", Host: endpointUrl.Host}).String(),
		client:     client,
		tokens:     self.Tokens,
		timeout:    timeout,
		endTimeout: settings.EndTimeout,
	}, nil
}

// The evidence as the enclave answered it, and the answer, whose connection's certificate is compared.
type fetchedEvidence struct {
	body     []byte
	response *http.Response
}

// GETs the evidence, and while the front's bootstrap answers in the enclave's place, pays the start it asks for and
// waits for it (the file header). Every request carries no body and no token; the one after a 402 carries the payment.
func (self *Bridge) fetchEvidence(ctx context.Context, client *http.Client, evidenceUrl string, stderr io.Writer) (*fetchedEvidence, error) {
	settings := self.Settings
	if settings == nil {
		settings = DefaultBridgeSettings()
	}
	sleep := self.Sleep
	if sleep == nil {
		sleep = func(ctx context.Context, wait time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
				return nil
			}
		}
	}
	now := self.Now
	if now == nil {
		now = time.Now
	}
	deadline := now().Add(settings.StartWait)
	var paymentName, paymentValue string
	paid := false
	misdirected := 0
	starting := false
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, evidenceUrl, nil)
		if err != nil {
			return nil, ErrEvidenceFetch
		}
		if paymentName != "" {
			request.Header.Set(paymentName, paymentValue)
		}
		response, err := client.Do(request)
		if err != nil {
			var echErr *tls.ECHRejectionError
			switch {
			case errors.Is(err, ErrEchNotAccepted), errors.As(err, &echErr):
				return nil, ErrEchNotAccepted
			case errors.Is(err, ErrPeerNoCertificate):
				return nil, ErrPeerNoCertificate
			}
			return nil, fmt.Errorf("%w: %v", ErrEvidenceFetch, err)
		}
		switch response.StatusCode {
		case http.StatusOK:
			body, readErr := io.ReadAll(io.LimitReader(response.Body, maxEvidenceBytes))
			response.Body.Close()
			if readErr != nil || response.TLS == nil || len(response.TLS.PeerCertificates) == 0 {
				return nil, ErrEvidenceFetch
			}
			return &fetchedEvidence{body: body, response: response}, nil
		case http.StatusPaymentRequired:
			terms, _ := io.ReadAll(io.LimitReader(response.Body, settings.TermsMaxByteCount))
			response.Body.Close()
			if paid {
				return nil, ErrStartRefused
			}
			if self.Payer == nil {
				return nil, ErrStartNeedsPayment
			}
			paymentName, paymentValue, err = self.Payer.Pay(ctx, terms, response.Header.Get("PAYMENT-REQUIRED"))
			if err != nil || paymentName == "" {
				return nil, fmt.Errorf("%w: %v", ErrStartRefused, err)
			}
			paid = true
			// the payment goes on a fresh connection, as the next try does
			client.CloseIdleConnections()
			continue
		case http.StatusAccepted, http.StatusServiceUnavailable:
			response.Body.Close()
			// a settled payment is sent once
			paymentName, paymentValue = "", ""
			if !starting {
				starting = true
				fmt.Fprintln(stderr, StartingNotice)
			}
			wait := retryAfterOf(response.Header.Get("Retry-After"), settings)
			if deadline.Before(now().Add(wait)) {
				return nil, ErrStartTimeout
			}
			client.CloseIdleConnections()
			if err := sleep(ctx, wait); err != nil {
				return nil, err
			}
		case http.StatusMisdirectedRequest:
			response.Body.Close()
			// the enclave took the name: the next connection is split to it
			misdirected++
			if settings.MisdirectedMaxCount < misdirected {
				return nil, ErrEvidenceFetch
			}
			client.CloseIdleConnections()
		default:
			response.Body.Close()
			return nil, ErrEvidenceFetch
		}
	}
}

// The text said while the bridge waits for the enclave to start.
const StartingNotice = "ur mcp --enclave: the network's MCP enclave is starting; nothing is carried until it runs " +
	"and its keys check."

// Retry-After in seconds, held to the settings' bounds.
func retryAfterOf(header string, settings *BridgeSettings) time.Duration {
	wait := settings.RetryAfterMin
	if seconds, err := strconv.Atoi(strings.TrimSpace(header)); err == nil && 0 < seconds {
		wait = time.Duration(seconds) * time.Second
	}
	return min(max(wait, settings.RetryAfterMin), settings.RetryAfterMax)
}

// One JSON-RPC message's id and method, and an initialize result's protocol version.
type rpcHead struct {
	Id     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Meta map[string]any `json:"_meta"`
	} `json:"params"`
	Result struct {
		ProtocolVersion string `json:"protocolVersion"`
	} `json:"result"`
}

// Carries stdin's newline-delimited JSON-RPC messages to the enclave, each in its own POST, and writes each answer
// to stdout as a line, until stdin ends and the answers on their way are written, EndTimeout later at most.
func (self *Carrier) Carry(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	writeLock := &sync.Mutex{}
	write := func(message []byte) error {
		writeLock.Lock()
		defer writeLock.Unlock()
		if _, err := stdout.Write(append(bytes.TrimSpace(message), '\n')); err != nil {
			return err
		}
		return nil
	}
	reader := bufio.NewReaderSize(stdin, 64*1024)
	posts := &sync.WaitGroup{}
	defer posts.Wait()
	for {
		line, err := reader.ReadBytes('\n')
		line = bytes.TrimSpace(line)
		if 0 < len(line) {
			message := bytes.Clone(line)
			head := &rpcHead{}
			if json.Unmarshal(message, head) != nil {
				// not JSON-RPC: nothing to carry, and nothing to answer it with
				continue
			}
			if head.Method == "initialize" {
				// its answer sets the version later requests name; wait for it
				if err := self.post(ctx, message, head, write); err != nil {
					return err
				}
			} else {
				posts.Add(1)
				go func() {
					defer posts.Done()
					if err := self.post(ctx, message, head, write); err != nil && 0 < len(head.Id) {
						write(rpcErrorAnswer(head.Id, err))
					}
				}()
			}
		}
		if err != nil {
			// the harness closed its end, or it broke: what is still on its way gets a moment, and ends with ctx then
			end := time.AfterFunc(self.endTimeout, cancel)
			posts.Wait()
			end.Stop()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// A JSON-RPC error answer for id, the bridge's failure in its message.
func rpcErrorAnswer(id json.RawMessage, err error) []byte {
	answer, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": -32603, "message": "ur mcp --enclave: " + err.Error()},
	})
	return answer
}

// Posts one message and writes what answers it.
func (self *Carrier) post(ctx context.Context, message []byte, head *rpcHead, write func([]byte) error) error {
	ctx, cancel := context.WithTimeout(ctx, self.timeout)
	defer cancel()
	token, err := self.tokens.Token(ctx, self.resource)
	if err != nil {
		return ErrToken
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.endpoint.String(), bytes.NewReader(message))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("Authorization", "Bearer "+token)
	self.stateLock.Lock()
	sessionId, version := self.sessionId, self.version
	self.stateLock.Unlock()
	if metaVersion, ok := head.Params.Meta["io.modelcontextprotocol/protocolVersion"].(string); ok && metaVersion != "" {
		version = metaVersion
	}
	if version != "" {
		request.Header.Set("MCP-Protocol-Version", version)
	}
	if sessionId != "" {
		request.Header.Set("Mcp-Session-Id", sessionId)
	}
	response, err := self.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if id := response.Header.Get("Mcp-Session-Id"); id != "" {
		self.stateLock.Lock()
		self.sessionId = id
		self.stateLock.Unlock()
	}
	switch {
	case response.StatusCode == http.StatusAccepted:
		return nil
	case response.StatusCode < 200 || 300 <= response.StatusCode:
		return fmt.Errorf("the enclave answered HTTP %d", response.StatusCode)
	}
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	body := io.LimitReader(response.Body, maxAnswerBytes)
	if mediaType == "text/event-stream" {
		return self.carryEvents(body, head, write)
	}
	answer, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(answer)) == 0 {
		return nil
	}
	self.noteVersion(head, answer)
	return write(answer)
}

// Writes each SSE event's data as a message.
func (self *Carrier) carryEvents(body io.Reader, head *rpcHead, write func([]byte) error) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 64*1024), maxAnswerBytes)
	data := []string{}
	flush := func() error {
		if len(data) == 0 {
			return nil
		}
		message := []byte(strings.Join(data, "\n"))
		data = data[:0]
		self.noteVersion(head, message)
		return write(message)
	}
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			if err := flush(); err != nil {
				return err
			}
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if err := flush(); err != nil {
		return err
	}
	return scanner.Err()
}

// Notes an initialize result's protocol version, which later requests name.
func (self *Carrier) noteVersion(head *rpcHead, answer []byte) {
	if head.Method != "initialize" {
		return
	}
	result := &rpcHead{}
	if json.Unmarshal(answer, result) == nil && result.Result.ProtocolVersion != "" {
		self.stateLock.Lock()
		self.version = result.Result.ProtocolVersion
		self.stateLock.Unlock()
	}
}
