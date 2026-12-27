//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// `ur gateway run <h> -- <command>` (DESIGN-COMPUTE §8.8, Q-GW-6's answer (b); D-GW-3, IC-11, I-7; GW-M12-08): the
// runner of a harness that takes its key from a file or its environment, with no credential command to renew it (most
// Chat Completions harnesses), so no token outlives its hour and no credential reaches a file.
//
//	listener  a loopback port of the runner's own, 127.0.0.1 and [::1] where it binds, never another address, under
//	          §8.7's guard, the gateway's own (gateway_listener.go): Host first, 127.0.0.1, localhost or [::1] at the
//	          runner's port, else 421; a browser's Origin, or a Sec-Fetch-Site other than none, refused 403; the body
//	          and concurrency bounds; and no CORS header in any answer
//	child     the harness the runner starts, given the runner's base URL and session key in its environment alone
//	          (GatewayRunEnvironment). A connection is served only where the process at its far end, which the OS names
//	          at the connection's first request, is that child or one of its descendants; any other process's is
//	          refused 403 whatever it carries, and one the OS does not name is refused too
//	key       the session key, ur_gwrun_ and RunnerSessionKeyByteCount random bytes in base64url, drawn at the runner's
//	          start and held in its memory alone, a form no gateway token shares, compared in constant time against
//	          Authorization's bearer or x-api-key, a request without it refused 401. It ends with the runner
//	token     the hour-long gateway token the runner holds for the child (gateway.run_token, MintRunToken): the daemon
//	          checks the harness is the runner's own child, its parent the runner's pid and its start time the one the
//	          runner names, and binds the token to it as its run handle, the runner and the processes above it the
//	          handle's above, so the harness's calls carry its own grant, budget, marks and recording (§8.9). The mint
//	          proves the listener first (`ur gateway run`'s Mint), so a token goes only to a port the daemon holds; the
//	          runner mints the next one RunnerTokenRenewBefore before the hour ends, and while a mint fails asks again
//	          each RunnerMintRetryInterval, the current token standing until it expires. A call that finds no token in
//	          force waits up to RunnerTokenWait for the next mint, then answers 503; one that finds the token expired,
//	          as a computer that slept past the renewal leaves it, has the next minted at once
//	relay     each request goes to the gateway's own loopback port, its method and path as sent, its body streamed,
//	          its headers but the session key's, Host and the hop-by-hop ones, under the token; the answer is streamed
//	          back as it arrives, each read written on and flushed, never held whole; one that breaks off, as where
//	          the daemon ends mid-answer, breaks off for the harness too, never an end that reads as the answer's
//
// The runner sees each call's bytes in passing and keeps none. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The daemon method the runner mints its tokens through, and the session key's prefix, which no gateway token shares,
// so the gateway itself never takes a session key.
const (
	DaemonMethodGatewayRunToken = "gateway.run_token"
	GatewayRunKeyPrefix         = "ur_gwrun_"
)

// The environment variables the runner sets in its harness's environment, and only there: ur's own, then the names the
// harnesses §8.3 lists read a base URL and an OpenAI-compatible key from ([Rpt:bb]'s gateway_harness_compat.md, read
// 2026-11-23): OPENAI_BASE_URL (OpenAI's SDKs, OpenCode, Continue), OPENAI_API_BASE (Aider), OPENAI_HOST (Goose, the host
// alone) and OPENAI_API_KEY; UR_API_KEY is Zed's key for a provider named ur. Format values.
const (
	GatewayRunBaseUrlVariable       = "UR_GATEWAY_BASE_URL"
	GatewayRunKeyVariable           = "UR_GATEWAY_KEY"
	gatewayRunOpenaiBaseUrlVariable = "OPENAI_BASE_URL"
	gatewayRunOpenaiApiBaseVariable = "OPENAI_API_BASE"
	gatewayRunOpenaiHostVariable    = "OPENAI_HOST"
	gatewayRunOpenaiKeyVariable     = "OPENAI_API_KEY"
	gatewayRunZedKeyVariable        = "UR_API_KEY"
)

// The runner's refusals, each its error code.
const (
	gatewayRunErrorNotChild    = "not_the_harness"
	gatewayRunErrorKey         = "invalid_api_key"
	gatewayRunErrorNoToken     = "gateway_token_unavailable"
	gatewayRunErrorUnreachable = "gateway_unreachable"
)

// Headers the relay never carries on, either way: the hop-by-hop ones (RFC 9110 section 7.6.1), and on a request the
// session key's.
var gatewayRunHopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer",
	"Transfer-Encoding", "Upgrade"}

var (
	// A runner with nothing to relay to, or no way to mint.
	ErrGatewayRunnerInvalid = errors.New("gateway runner invalid")
	// The process a run token names is not the asker's child.
	ErrGatewayRunNotChild = errors.New("the harness is not the runner's child")
)

// Every variable the runner sets in its harness's environment for its base URL baseUrl and key (see the constants),
// in name=value form.
func GatewayRunEnvironment(baseUrl string, key string) []string {
	host := strings.TrimSuffix(baseUrl, "/v1")
	return []string{
		GatewayRunBaseUrlVariable + "=" + baseUrl,
		GatewayRunKeyVariable + "=" + key,
		gatewayRunOpenaiBaseUrlVariable + "=" + baseUrl,
		gatewayRunOpenaiApiBaseVariable + "=" + baseUrl,
		gatewayRunOpenaiHostVariable + "=" + host,
		gatewayRunOpenaiKeyVariable + "=" + key,
		gatewayRunZedKeyVariable + "=" + key,
		// the harness and what it starts are an agent's (agent_mark.go)
		AgentMarkEnvironment,
	}
}

// Whether an environment entry, name=value, sets a variable the runner sets, which the harness then takes from the
// runner alone.
func GatewayRunEnvironmentSets(entry string) bool {
	name, _, _ := strings.Cut(entry, "=")
	return slices.Contains([]string{GatewayRunBaseUrlVariable, GatewayRunKeyVariable, gatewayRunOpenaiBaseUrlVariable,
		gatewayRunOpenaiApiBaseVariable, gatewayRunOpenaiHostVariable, gatewayRunOpenaiKeyVariable, gatewayRunZedKeyVariable,
		agentMarkVariable}, name)
}

// A token the runner holds, as gateway.run_token answers it.
type GatewayRunnerToken struct {
	Token         string
	ExpiresMillis int64
}

// What a GatewayRunner runs on.
type GatewayRunnerArgs struct {
	Settings *GatewaySettings
	// The gateway's port, whose 127.0.0.1 address every call is relayed to.
	GatewayPort int
	// The runner's own port; 0 draws one the loopback addresses have free.
	Port int
	// Mints the token for child, the listener proved first: `ur gateway run` asks the daemon (gateway.run_token).
	Mint func(ctx context.Context, child ProcessIdentity) (*GatewayRunnerToken, error)
	// The pid of the process at the far end of an accepted connection; an error where the OS does not name it.
	Peer func(conn net.Conn) (int, error)
	// Where the far end's ancestry is read: the system's when nil.
	Processes ProcessTable
	Clock     Clock
	// What the session key is drawn from: crypto/rand's when nil.
	Random io.Reader
	Log    Logger
	// What carries the relay's requests to the gateway: a transport of its own when nil.
	Transport http.RoundTripper
	// net.Listen unless a test stands one in.
	Listen func(network string, address string) (net.Listener, error)
}

// The runner: see the file header.
type GatewayRunner struct {
	settings   *GatewaySettings
	port       int
	gatewayUrl string
	mint       func(ctx context.Context, child ProcessIdentity) (*GatewayRunnerToken, error)
	peer       func(conn net.Conn) (int, error)
	processes  ProcessTable
	clock      Clock
	log        Logger
	transport  http.RoundTripper
	key        string
	listeners  []net.Listener
	server     *http.Server
	ctx        context.Context
	cancel     context.CancelFunc

	stateLock    sync.Mutex
	child        ProcessIdentity
	started      bool
	token        *GatewayRunnerToken
	tokenChanged chan struct{}
	// a call found the token expired, so the next is minted now rather than at its renewal
	tokenLapsed chan struct{}
	served      sync.WaitGroup
}

// A runner over args, its listener bound and its key drawn, serving nothing until Start.
func NewGatewayRunner(args *GatewayRunnerArgs) (*GatewayRunner, error) {
	if args == nil || args.Settings == nil || args.Mint == nil || args.Peer == nil || args.GatewayPort <= 0 {
		return nil, fmt.Errorf("%w: a runner needs its settings, the gateway's port, a mint and a peer lookup", ErrGatewayRunnerInvalid)
	}
	settings := args.Settings
	for _, number := range []int64{int64(settings.RunnerSessionKeyByteCount), int64(settings.RunnerTokenRenewBefore),
		int64(settings.RunnerMintRetryInterval), int64(settings.RunnerTokenWait), int64(settings.RunnerAncestorDepthCount),
		int64(settings.RunnerRelayBufferByteCount), int64(settings.ConcurrentRequestCount)} {
		if number <= 0 {
			return nil, fmt.Errorf("%w: the runner's settings are not positive", ErrGatewayRunnerInvalid)
		}
	}
	random := args.Random
	if random == nil {
		random = rand.Reader
	}
	raw := make([]byte, settings.RunnerSessionKeyByteCount)
	if _, err := io.ReadFull(random, raw); err != nil {
		return nil, err
	}
	listen := args.Listen
	if listen == nil {
		listen = net.Listen
	}
	listeners, port, err := gatewayRunListen(listen, args.Port)
	if err != nil {
		return nil, err
	}
	processes := args.Processes
	if processes == nil {
		processes = SystemProcessTable()
	}
	transport := args.Transport
	if transport == nil {
		transport = &http.Transport{Proxy: nil, DisableCompression: true, MaxIdleConnsPerHost: settings.ConcurrentRequestCount}
	}
	ctx, cancel := context.WithCancel(context.Background())
	runner := &GatewayRunner{
		settings:     settings,
		port:         port,
		gatewayUrl:   "http://" + net.JoinHostPort(gatewayLoopbackIpv4, strconv.Itoa(args.GatewayPort)),
		mint:         args.Mint,
		peer:         args.Peer,
		processes:    processes,
		clock:        clockOrReal(args.Clock),
		log:          loggerOrDefault(args.Log),
		transport:    transport,
		key:          GatewayRunKeyPrefix + base64.RawURLEncoding.EncodeToString(raw),
		listeners:    listeners,
		ctx:          ctx,
		cancel:       cancel,
		tokenChanged: make(chan struct{}),
		tokenLapsed:  make(chan struct{}, 1),
	}
	clear(raw)
	testHookSecret("gateway_run_session_key", []byte(runner.key))
	runner.server = &http.Server{
		Handler:           newGatewayGuard(settings, port, http.HandlerFunc(runner.serveRelay)),
		ReadHeaderTimeout: settings.ReadHeaderTimeout,
		IdleTimeout:       settings.IdleTimeout,
		MaxHeaderBytes:    settings.HeaderByteCount,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			// the far end is read at the connection's first request, on its own goroutine, never in the accept loop
			return context.WithValue(ctx, gatewayRunConnKey{}, &gatewayRunConn{conn: conn})
		},
	}
	return runner, nil
}

// Binds 127.0.0.1 at port, a free one where 0, then [::1] at the same port where the host has it.
func gatewayRunListen(listen func(network string, address string) (net.Listener, error), port int) ([]net.Listener, int, error) {
	ipv4, err := listen("tcp4", net.JoinHostPort(gatewayLoopbackIpv4, strconv.Itoa(port)))
	if err != nil {
		return nil, 0, err
	}
	bound := ipv4.Addr().(*net.TCPAddr).Port
	listeners := []net.Listener{ipv4}
	if ipv6, err := listen("tcp6", net.JoinHostPort(gatewayLoopbackIpv6, strconv.Itoa(bound))); err == nil {
		listeners = append(listeners, ipv6)
	}
	return listeners, bound, nil
}

// The runner's port.
func (self *GatewayRunner) Port() int {
	return self.port
}

// The base URL the harness is given: the runner's IPv4 loopback address with /v1.
func (self *GatewayRunner) BaseUrl() string {
	return "http://" + net.JoinHostPort(gatewayLoopbackIpv4, strconv.Itoa(self.port)) + "/v1"
}

// The variables the harness's environment takes from the runner, its key among them: only the harness's.
func (self *GatewayRunner) Environment() []string {
	return GatewayRunEnvironment(self.BaseUrl(), self.key)
}

// Binds the harness the runner started, mints its first token, and serves its calls until Close.
func (self *GatewayRunner) Start(child ProcessIdentity) error {
	if !child.Known() {
		return fmt.Errorf("%w: no harness process", ErrGatewayRunnerInvalid)
	}
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.started {
			return true
		}
		self.started, self.child = true, child
		return false
	}()
	if started {
		return fmt.Errorf("%w: started already", ErrGatewayRunnerInvalid)
	}
	go self.run()
	for _, listener := range self.listeners {
		self.served.Add(1)
		go func() {
			defer self.served.Done()
			self.server.Serve(listener)
		}()
	}
	return nil
}

// Ends the runner: its listener, its calls and its renewals. The key is gone with it.
func (self *GatewayRunner) Close() {
	self.cancel()
	self.server.Close()
	for _, listener := range self.listeners {
		listener.Close()
	}
	self.served.Wait()
}

// Mints the child's token, then the next one RunnerTokenRenewBefore before each expires, or at once when a call finds
// it expired, asking again each RunnerMintRetryInterval while a mint fails.
func (self *GatewayRunner) run() {
	child := func() ProcessIdentity {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.child
	}()
	for {
		wait := self.settings.RunnerMintRetryInterval
		token, err := self.mint(self.ctx, child)
		if err == nil && token != nil && token.Token != "" {
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.token = token
				select {
				case <-self.tokenLapsed:
					// the token a call found expired is the one this replaces
				default:
				}
				close(self.tokenChanged)
				self.tokenChanged = make(chan struct{})
			}()
			wait = time.UnixMilli(token.ExpiresMillis).Sub(self.clock.Now()) - self.settings.RunnerTokenRenewBefore
		} else if self.ctx.Err() == nil {
			self.log.Warningf("[gateway]the runner's token was not renewed, and is asked again: %v", err)
		}
		if wait <= 0 {
			wait = self.settings.RunnerMintRetryInterval
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(wait):
		case <-self.tokenLapsed:
		}
	}
}

// The token a call is relayed under: the current one while it holds, else the next mint's, which a token found expired
// brings forward, waited for up to RunnerTokenWait; nil where none holds by then, or by the call's end.
func (self *GatewayRunner) currentToken(ctx context.Context) *GatewayRunnerToken {
	var deadline <-chan time.Time
	for {
		token, changed := func() (*GatewayRunnerToken, chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.token == nil {
				return nil, self.tokenChanged
			}
			if self.clock.Now().UnixMilli() < self.token.ExpiresMillis {
				return self.token, nil
			}
			// the renewal's timer stops while the computer sleeps, and the token's hour does not; asked once a call
			if deadline == nil {
				select {
				case self.tokenLapsed <- struct{}{}:
				default:
				}
			}
			return nil, self.tokenChanged
		}()
		if token != nil {
			return token
		}
		if deadline == nil {
			deadline = self.clock.After(self.settings.RunnerTokenWait)
		}
		select {
		case <-changed:
		case <-deadline:
			return nil
		case <-ctx.Done():
			return nil
		case <-self.ctx.Done():
			return nil
		}
	}
}

// The context key a connection's verdict rides under.
type gatewayRunConnKey struct{}

// One accepted connection and whether its far end is the runner's harness or one of its descendants, read once, at its
// first request.
type gatewayRunConn struct {
	conn    net.Conn
	once    sync.Once
	allowed bool
}

// Whether conn's far end is the runner's harness or one of its descendants (fromChild), read at its first request.
func (self *GatewayRunner) connFromChild(conn *gatewayRunConn) bool {
	if conn == nil {
		return false
	}
	conn.once.Do(func() {
		conn.allowed = self.fromChild(conn.conn)
	})
	return conn.allowed
}

// Whether the process at conn's far end is the runner's harness or one of its descendants: false where the OS does not
// name it, or its ancestry does not read.
func (self *GatewayRunner) fromChild(conn net.Conn) bool {
	child := func() ProcessIdentity {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.child
	}()
	if !child.Known() {
		return false
	}
	pid, err := self.peer(conn)
	if err != nil || pid <= 0 {
		return false
	}
	ancestors, err := ProcessAncestors(self.processes, pid, self.settings.RunnerAncestorDepthCount)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(ancestors, func(process *ProcessInfo) bool { return process.Identity == child })
}

// Whether request carries the session key, in Authorization's bearer or x-api-key, compared in constant time.
func (self *GatewayRunner) keyMatches(request *http.Request) bool {
	presented := ""
	if authorization := request.Header.Get(gatewayHeaderAuthorization); authorization != "" {
		if len(authorization) <= len(gatewayAuthorizationBearer) || !strings.EqualFold(authorization[:len(gatewayAuthorizationBearer)], gatewayAuthorizationBearer) {
			return false
		}
		presented = strings.TrimSpace(authorization[len(gatewayAuthorizationBearer):])
	} else {
		presented = strings.TrimSpace(request.Header.Get(gatewayHeaderApiKey))
	}
	return strings.HasPrefix(presented, GatewayRunKeyPrefix) && subtle.ConstantTimeCompare([]byte(presented), []byte(self.key)) == 1
}

// A refusal in the error shape every front's harness reads.
func writeGatewayRunError(writer http.ResponseWriter, status int, code string, message string) {
	encoded, _ := json.Marshal(map[string]any{"error": map[string]string{"type": code, "code": code, "message": message}})
	writer.Header().Set("Content-Type", gatewayGuardContentType)
	writer.WriteHeader(status)
	writer.Write(encoded)
}

// One call: the far end and the key checked, then relayed under the token (see the file header).
func (self *GatewayRunner) serveRelay(writer http.ResponseWriter, request *http.Request) {
	if conn, _ := request.Context().Value(gatewayRunConnKey{}).(*gatewayRunConn); !self.connFromChild(conn) {
		writeGatewayRunError(writer, http.StatusForbidden, gatewayRunErrorNotChild, "this runner answers only the harness it started")
		return
	}
	if !self.keyMatches(request) {
		writer.Header().Set("WWW-Authenticate", "Bearer")
		writeGatewayRunError(writer, http.StatusUnauthorized, gatewayRunErrorKey, "the runner's session key is the harness's alone")
		return
	}
	token := self.currentToken(request.Context())
	if token == nil {
		writeGatewayRunError(writer, http.StatusServiceUnavailable, gatewayRunErrorNoToken,
			"the runner holds no gateway token now: the daemon did not give one")
		return
	}
	outbound, err := http.NewRequestWithContext(request.Context(), request.Method, self.gatewayUrl+request.URL.RequestURI(), request.Body)
	if err != nil {
		writeGatewayRunError(writer, http.StatusBadRequest, gatewayRunErrorUnreachable, "the request does not relay")
		return
	}
	for name, values := range request.Header {
		canonical := http.CanonicalHeaderKey(name)
		if canonical == "Authorization" || canonical == "X-Api-Key" || canonical == "Host" || slices.Contains(gatewayRunHopHeaders, canonical) {
			continue
		}
		outbound.Header[canonical] = slices.Clone(values)
	}
	outbound.Header.Set("Authorization", "Bearer "+token.Token)
	outbound.ContentLength = request.ContentLength
	response, err := self.transport.RoundTrip(outbound)
	if err != nil {
		writeGatewayRunError(writer, http.StatusBadGateway, gatewayRunErrorUnreachable, "the gateway did not answer")
		return
	}
	defer response.Body.Close()
	for name, values := range response.Header {
		if slices.Contains(gatewayRunHopHeaders, http.CanonicalHeaderKey(name)) {
			continue
		}
		writer.Header()[http.CanonicalHeaderKey(name)] = slices.Clone(values)
	}
	writer.WriteHeader(response.StatusCode)
	controller := http.NewResponseController(writer)
	buffer := make([]byte, self.settings.RunnerRelayBufferByteCount)
	for {
		count, err := response.Body.Read(buffer)
		if 0 < count {
			if _, writeErr := writer.Write(buffer[:count]); writeErr != nil {
				return
			}
			if flushErr := controller.Flush(); flushErr != nil && flushErr != http.ErrNotSupported {
				return
			}
		}
		if err == io.EOF {
			return
		}
		if err != nil {
			// the answer is cut: the connection is dropped, since a return would end the stream as a whole one's ends
			panic(http.ErrAbortHandler)
		}
	}
}

// gateway.run_token's params: the grant's harness and agent, and the harness process the runner started.
type GatewayRunTokenParams struct {
	Harness string `json:"harness"`
	Agent   string `json:"agent,omitempty"`
	Network string `json:"network,omitempty"`
	// The child, by its pid and start time.
	Child ProcessIdentity `json:"child"`
}

// Mints a token of params' grant bound to the runner's child (gateway.run_token): only while the port is served; only
// where params' child runs, started when params says, as a child of the caller the daemon reads from its socket's peer.
// The handle's above are the caller and the processes above it, so the child's calls are checked against their runs'
// marks too (§8.9).
func (self *GatewayServer) MintRunToken(ctx context.Context, hello *DaemonHello, params *GatewayRunTokenParams) (*GatewayTokenReply, error) {
	if status := self.Status(); !status.Serving {
		return nil, fmt.Errorf("%w: %s", ErrGatewayNotServing, status.Reason)
	}
	if params.Harness == "" {
		return nil, fmt.Errorf("%w: a token names its harness", ErrGatewayGrantInvalid)
	}
	if hello == nil || hello.PeerPid <= 0 {
		return nil, fmt.Errorf("%w: the daemon cannot name the runner", ErrGatewayRunNotChild)
	}
	child, err := self.processes.Process(params.Child.Pid)
	if err != nil || child.Identity != params.Child || child.ParentPid != int(hello.PeerPid) {
		return nil, ErrGatewayRunNotChild
	}
	agentLabel := params.Agent
	if agentLabel == "" {
		agentLabel = params.Harness
	}
	_, store, grant, err := self.grantOf(hello, params.Network, params.Harness, agentLabel)
	if err != nil {
		return nil, err
	}
	ancestors, err := ProcessAncestors(self.processes, int(hello.PeerPid), self.settings.RunnerAncestorDepthCount)
	if err != nil || !hello.PeerIs(ancestors[0].Identity) {
		// the runner has ended, and nobody can say what is above the child
		return nil, ErrGatewayRunNotChild
	}
	above := []ProcessIdentity{}
	for _, ancestor := range ancestors {
		above = append(above, ancestor.Identity)
	}
	handle := &GatewayRunHandle{Process: child.Identity, Above: above}
	token, record, err := store.Mint(ctx, grant.GrantId, handle)
	if err != nil {
		return nil, err
	}
	return &GatewayTokenReply{Token: token, ExpiresMillis: record.ExpiresMillis, GrantId: grant.GrantId, Bound: true}, nil
}

// The runner's control method, gateway.run_token, which the daemon registers beside the gateway's others.
func (self *GatewayServer) RunnerDaemonMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name: DaemonMethodGatewayRunToken,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &GatewayRunTokenParams{}
				if err := decodeGatewayParams(call, params); err != nil {
					return nil, err
				}
				return self.MintRunToken(ctx, call.Hello, params)
			},
		},
	}
}
