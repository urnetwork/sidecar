// The parts of ur mcp --enclave (cmd_mcp_enclave.go; DESIGN-MCP.md §51.9; owner decision 1596):
//
//	where      the daemon says what URnetwork provisioned for the network's MCP enclave: its address, its ECH config list
//	           and its keys (Sidecar.McpEnclave)
//	evidence   the bridge compares what the enclave says of itself with that record. A key that the record doesn't have ends
//	           the session: nothing is carried that couldn't be compared
//	token      from the enclave itself, after the person's yes on a device of theirs, over the connection whose evidence was
//	           checked. The daemon signs in, keeps the sign-in sealed and refreshes it; the bridge, which runs under a
//	           harness, is handed a token of an hour and nothing that outlives it. A run that asks for one counts as having
//	           read private content (daemon_method_rules.go)
//
// The person opens the enclave's page in a browser of this computer, since it comes back to 127.0.0.1, to a listener of the
// daemon's that takes one return and ends with the sign-in. The page and the device that they approve on show one code.
//
// A harness asks the person once: after a no, or a page that nobody answered, the daemon opens no other page for an
// agent, whatever process asks, until the person signs in with ur mcp --enclave in a terminal of their own.

package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcpbridge"
)

const (
	urMethodMcpEnclave      = "mcp.enclave"
	urMethodMcpEnclaveToken = "mcp.enclave.token"
)

// The enclave's sign-in tunables.
type urMcpEnclaveSettings struct {
	// How long the person has for the page and their yes: 10 minutes.
	SignInTimeout time.Duration
	// How long before its end a token isn't handed out any more: 1 minute.
	TokenEndMargin time.Duration
	// How long the listener reads a return's header: 10 seconds.
	ReturnTimeout time.Duration
}

func defaultUrMcpEnclaveSettings() *urMcpEnclaveSettings {
	return &urMcpEnclaveSettings{SignInTimeout: 10 * time.Minute, TokenEndMargin: 1 * time.Minute, ReturnTimeout: 10 * time.Second}
}

var (
	errUrMcpEnclaveKeys = errors.New("URnetwork's record of this enclave has no keys to compare it with, so nothing is carried")
	errUrMcpEnclaveLate = errors.New("nobody finished the sign-in at the enclave in time: run the command again")
	// what an agent hears after its page got no yes
	errUrMcpEnclaveAsked = errors.New("the person was asked to sign in at the enclave and didn't. They can do it themselves: ur mcp --enclave and the network's name, in a terminal")
)

type urMcpEnclaveParams struct {
	Network string `json:"network,omitempty"`
	// Waits for a sign-in that stands open.
	Wait bool `json:"wait,omitempty"`
}

// mcp.enclave.token's reply: a token, or the page on which the person signs in.
type urMcpEnclaveTokenReply struct {
	AccessToken  string `json:"access_token,omitempty"`
	EndMs        int64  `json:"end_ms,omitempty"`
	AuthorizeUrl string `json:"authorize_url,omitempty"`
	// The port on 127.0.0.1 that the page comes back to.
	Port int `json:"port,omitempty"`
}

// Reads the network's MCP enclave: the daemon's for the bridge, a Sidecar's for the daemon.
type urMcpEnclaveRead func(ctx context.Context) (*sidecar.McpEnclaveProvisioned, error)

// The address of the network's enclave, whose network the daemon has made of the name that the person typed.
func (self urMcpEnclaveRead) ResolveEnclave(ctx context.Context, network string) (*mcpbridge.EnclaveEndpoint, error) {
	provisioned, err := self(ctx)
	if err != nil {
		return nil, err
	}
	return &mcpbridge.EnclaveEndpoint{Url: provisioned.Address, EchConfigList: provisioned.EchConfigList}, nil
}

// The keys that URnetwork provisioned, read again at each check, since a start gives the enclave new ones.
func (self urMcpEnclaveRead) ProvisionedEnclave(ctx context.Context, network string) (*mcpbridge.ProvisionedEnclave, error) {
	provisioned, err := self(ctx)
	if err != nil {
		return nil, err
	}
	enclave := &mcpbridge.ProvisionedEnclave{EnclaveId: provisioned.EnclaveId, Incarnation: provisioned.Incarnation}
	spki, spkiErr := hex.DecodeString(provisioned.TlsSpkiSha256)
	hostKey, hostKeyErr := hex.DecodeString(provisioned.SshHostKey)
	if spkiErr != nil || hostKeyErr != nil || len(spki) != len(enclave.TlsSpkiSha256) || len(hostKey) == 0 || enclave.EnclaveId == "" || enclave.Incarnation == 0 {
		return nil, errUrMcpEnclaveKeys
	}
	copy(enclave.TlsSpkiSha256[:], spki)
	enclave.SshHostKey = hostKey
	return enclave, nil
}

// One network's sign-in at its MCP enclave, the daemon's. Safe for concurrent use.
type urMcpEnclaveSignIn struct {
	running  *sidecar.Sidecar
	settings *urMcpEnclaveSettings
	read     urMcpEnclaveRead
	// The sign-in that is kept (Sidecar.McpEnclaveSignIn, KeepMcpEnclaveSignIn).
	held func(resource string) (*sidecar.McpEnclaveSignIn, error)
	keep func(signIn *sidecar.McpEnclaveSignIn) error
	// The checked enclave. Tests replace it.
	check func(ctx context.Context) (*mcpbridge.Carrier, error)
	now   func() time.Time

	// one refresh or start at a time
	workLock sync.Mutex

	stateLock sync.Mutex
	token     *urMcpEnclaveTokenReply
	open      *urMcpEnclaveOpen
	// the last page got a no or no answer, so no agent opens another
	asked bool
}

// A sign-in that waits for the person.
type urMcpEnclaveOpen struct {
	reply *urMcpEnclaveTokenReply
	done  chan struct{}
	// set before done is closed
	err error
}

func newUrMcpEnclaveSignIn(running *sidecar.Sidecar) *urMcpEnclaveSignIn {
	signIn := &urMcpEnclaveSignIn{
		running: running, settings: defaultUrMcpEnclaveSettings(), read: running.McpEnclave,
		held: running.McpEnclaveSignIn, keep: running.KeepMcpEnclaveSignIn, now: time.Now,
	}
	signIn.check = func(ctx context.Context) (*mcpbridge.Carrier, error) {
		bridge := &mcpbridge.Bridge{Resolver: signIn.read, Verifier: &mcpbridge.DocumentVerifier{Record: signIn.read}}
		// what the bridge says to a person, ur mcp says for its own session
		return bridge.Check(ctx, io.Discard)
	}
	return signIn
}

// The token that stands, nil for none; and the sign-in that is open.
func (self *urMcpEnclaveSignIn) standing() (*urMcpEnclaveTokenReply, *urMcpEnclaveOpen) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.token != nil && self.token.EndMs <= self.now().Add(self.settings.TokenEndMargin).UnixMilli() {
		self.token = nil
	}
	return self.token, self.open
}

// Whether an agent may open no page now. The person themselves always may, and an agent again after them.
func (self *urMcpEnclaveSignIn) refusesPage(byAgent bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !byAgent {
		self.asked = false
	}
	return self.asked
}

// A token, or the page to sign in on. With wait it waits for a sign-in that stands open, until it ends or ctx does.
// byAgent says that a harness's process asks, or one that can't be told from it.
func (self *urMcpEnclaveSignIn) get(ctx context.Context, wait bool, byAgent bool) (*urMcpEnclaveTokenReply, error) {
	token, open := self.standing()
	if token == nil && open != nil && wait {
		select {
		case <-open.done:
			if open.err != nil {
				return nil, open.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	self.workLock.Lock()
	defer self.workLock.Unlock()
	token, open = self.standing()
	switch {
	case token != nil:
		return token, nil
	case open != nil:
		return open.reply, nil
	}
	carrier, err := self.check(ctx)
	if err != nil {
		return nil, err
	}
	defer carrier.CloseIdle()
	held, err := self.held(carrier.Resource())
	if err != nil && !errors.Is(err, sidecar.ErrMcpEnclaveNoSignIn) {
		return nil, err
	}
	if held != nil {
		tokens, err := carrier.SignInRefresh(ctx, held.ClientId, held.RefreshToken)
		if err == nil {
			return self.take(carrier.Resource(), held.ClientId, tokens)
		}
		if !errors.Is(err, mcpbridge.ErrSignInOver) {
			return nil, err
		}
		if err := self.keep(nil); err != nil {
			return nil, err
		}
	}
	if self.refusesPage(byAgent) {
		return nil, errUrMcpEnclaveAsked
	}
	return self.start(ctx, carrier)
}

// Keeps the next refresh token, then hands out the token that came with it.
func (self *urMcpEnclaveSignIn) take(resource string, clientId string, tokens *mcpbridge.SignInTokens) (*urMcpEnclaveTokenReply, error) {
	if err := self.keep(&sidecar.McpEnclaveSignIn{Resource: resource, ClientId: clientId, RefreshToken: tokens.RefreshToken}); err != nil {
		return nil, err
	}
	token := &urMcpEnclaveTokenReply{AccessToken: tokens.AccessToken, EndMs: self.now().Add(tokens.ExpiresIn).UnixMilli()}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.token = token
	return token, nil
}

// Opens a sign-in and answers its page.
func (self *urMcpEnclaveSignIn) start(ctx context.Context, carrier *mcpbridge.Carrier) (*urMcpEnclaveTokenReply, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	name := "ur"
	if host, err := os.Hostname(); err == nil && host != "" {
		name = "ur on " + host
	}
	attempt, err := carrier.SignInStart(ctx, name, fmt.Sprintf("http://127.0.0.1:%d/callback", port))
	if err != nil {
		listener.Close()
		return nil, err
	}
	open := &urMcpEnclaveOpen{reply: &urMcpEnclaveTokenReply{AuthorizeUrl: attempt.AuthorizeUrl, Port: port}, done: make(chan struct{})}
	self.stateLock.Lock()
	self.open = open
	self.stateLock.Unlock()
	// it outlives the call that opened it, and ends by itself. After the network was erased here nothing is kept
	waitCtx := context.WithoutCancel(ctx)
	go func() {
		defer close(open.done)
		open.err = self.await(waitCtx, listener, carrier, attempt)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.open = nil
		self.asked = errors.Is(open.err, mcpbridge.ErrSignInRefused) || errors.Is(open.err, errUrMcpEnclaveLate)
	}()
	return open.reply, nil
}

// Waits for the browser's return and changes it for tokens.
func (self *urMcpEnclaveSignIn) await(ctx context.Context, listener net.Listener, carrier *mcpbridge.Carrier, attempt *mcpbridge.SignInAttempt) error {
	waitCtx, cancel := context.WithTimeout(ctx, self.settings.SignInTimeout)
	defer cancel()
	defer carrier.CloseIdle()
	returned := make(chan url.Values, 1)
	server := &http.Server{
		ReadHeaderTimeout: self.settings.ReturnTimeout,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			query := r.URL.Query()
			if r.Method != http.MethodGet || r.URL.Path != "/callback" || !attempt.Returned(query) {
				// another page's, or none of ours: it changes nothing
				http.NotFound(w, r)
				return
			}
			select {
			case returned <- query:
			default:
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			io.WriteString(w, "<!doctype html><title>ur</title><p>You may close this window and go back to your work.</p>")
		}),
	}
	go server.Serve(listener)
	defer func() {
		closeCtx, cancel := context.WithTimeout(ctx, self.settings.ReturnTimeout)
		defer cancel()
		server.Shutdown(closeCtx)
	}()
	select {
	case query := <-returned:
		tokens, err := carrier.SignInFinish(waitCtx, attempt, query)
		if err != nil {
			return err
		}
		_, err = self.take(carrier.Resource(), attempt.ClientId, tokens)
		return err
	case <-waitCtx.Done():
		return errUrMcpEnclaveLate
	}
}

// The daemon's sign-ins, by network.
type urMcpEnclaveSignIns struct {
	stateLock sync.Mutex
	signIns   map[sidecar.Id]*urMcpEnclaveSignIn
}

// running's, a new one where the network was started again.
func (self *urMcpEnclaveSignIns) of(running *sidecar.Sidecar) *urMcpEnclaveSignIn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	networkId := sidecar.Id{}
	if id := running.NetworkId(); id != nil {
		networkId = *id
	}
	signIn := self.signIns[networkId]
	if signIn == nil || signIn.running != running {
		signIn = newUrMcpEnclaveSignIn(running)
		self.signIns[networkId] = signIn
	}
	return signIn
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMcpEnclaveMethods)
	urMcpEnclaveParts = urMcpEnclaveDaemonParts
}

func urMcpEnclaveMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	signIns := &urMcpEnclaveSignIns{signIns: map[sidecar.Id]*urMcpEnclaveSignIn{}}
	running := func(call *sidecar.DaemonCall) (*sidecar.Sidecar, *urMcpEnclaveParams, error) {
		params := &urMcpEnclaveParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, nil, err
		}
		running, err := network.enclaveNetwork(call, params.Network)
		return running, params, err
	}
	return []*sidecar.DaemonMethod{
		{Name: urMethodMcpEnclave, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			running, _, err := running(call)
			if err != nil {
				return nil, err
			}
			return running.McpEnclave(ctx)
		}},
		{Name: urMethodMcpEnclaveToken, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			running, params, err := running(call)
			if err != nil {
				return nil, err
			}
			return signIns.of(running).get(ctx, params.Wait, call.UnderHarness(ctx))
		}},
	}
}

// The bridge's tokens: the daemon's, and the page that the person signs in on, once for a sign-in.
type urMcpEnclaveTokens struct {
	cli     *urCli
	network string
	open    func(page string) error

	workLock sync.Mutex
	held     *urMcpEnclaveTokenReply
	shown    string
	// how a sign-in ended without a token: one no is enough for this process, which opens no other page after it
	ended error
}

func (self *urMcpEnclaveTokens) Token(ctx context.Context, resource string) (string, error) {
	self.workLock.Lock()
	defer self.workLock.Unlock()
	settings := defaultUrMcpEnclaveSettings()
	if self.held != nil && time.Now().Add(settings.TokenEndMargin).UnixMilli() < self.held.EndMs {
		return self.held.AccessToken, nil
	}
	if self.ended != nil {
		return "", self.ended
	}
	params := &urMcpEnclaveParams{Network: self.network}
	for {
		reply := &urMcpEnclaveTokenReply{}
		if err := self.cli.callDaemonWithin(ctx, settings.SignInTimeout+self.cli.settings.CallTimeout, urMethodMcpEnclaveToken, params, false, reply); err != nil {
			fmt.Fprintf(self.cli.stderr, "ur mcp --enclave: %s\n", err)
			if params.Wait && ctx.Err() == nil {
				self.ended = err
			}
			return "", err
		}
		if reply.AccessToken != "" {
			self.held = reply
			return reply.AccessToken, nil
		}
		if reply.AuthorizeUrl != self.shown {
			self.shown = reply.AuthorizeUrl
			self.show(reply)
		}
		params.Wait = true
	}
}

func (self *urMcpEnclaveTokens) show(reply *urMcpEnclaveTokenReply) {
	fmt.Fprintf(self.cli.stderr, "ur mcp --enclave: sign in on this page, in a browser on this computer, and approve it on a device of yours:\n\n  %s\n\n", reply.AuthorizeUrl)
	if self.cli.noBrowser() {
		fmt.Fprintf(self.cli.stderr, "There is no browser here. From another computer, run ssh -L %d:127.0.0.1:%d to this one, and open the page there.\n", reply.Port, reply.Port)
		return
	}
	if err := self.open(reply.AuthorizeUrl); err != nil {
		fmt.Fprintln(self.cli.stderr, "ur couldn't open a browser: open the page yourself.")
	}
}

// ur mcp --enclave's parts, all through the daemon.
func urMcpEnclaveDaemonParts(ctx context.Context, cli *urCli, network string) (mcpbridge.EnclaveResolver, mcpbridge.EvidenceVerifier, mcpbridge.TokenSource, error) {
	read := urMcpEnclaveRead(func(ctx context.Context) (*sidecar.McpEnclaveProvisioned, error) {
		provisioned := &sidecar.McpEnclaveProvisioned{}
		if err := cli.callDaemon(ctx, urMethodMcpEnclave, &urMcpEnclaveParams{Network: network}, false, provisioned); err != nil {
			return nil, err
		}
		return provisioned, nil
	})
	return read, &mcpbridge.DocumentVerifier{Network: network, Record: read}, &urMcpEnclaveTokens{cli: cli, network: network, open: openUrcliBrowser}, nil
}
