// The evidence tunnel at the broker (DESIGN-COMPUTE §5.7, §11.7, §14.3; R-ATTEST-1, D-ATTEST-6, D-ENC-18, IC-13;
// ATTEST-M14-03). GET /v1/tunnel?host=<host:port> upgrades to a WebSocket and relays bytes, unchanged and unread, between
// the device and one far end the allowlist holds for it, inside which the device runs its own session: TLS to a
// provider's evidence host, checking the host's certificate itself, or SSH to an enclave's setup address, checking the
// server-bound report (sidecar's AttestTunnel). The broker can refuse a tunnel but neither read nor alter one.
//
// In order, every refusal answered before any byte is relayed and before the far end is dialed:
//
//  1. the guard's (engine.go): a sidecar's compute token, its network's state, the gate;
//  2. host, exactly one query parameter, a target as sidecar.ParseAttestTunnelTarget writes it (400 invalid);
//  3. the allowlist: a provider's evidence host on 443 in the current verified policy, NRAS, or, through
//     ComputeTunnelAllowlist (ENC's orchestrator), an enclave VM's setup address for a sidecar of the enclave's network
//     while its incarnation is creating or attesting; anything else 403 tunnel_refused, the same for a host no list
//     names, another network's setup address and one whose incarnation has moved on, so the answer says nothing of
//     whose address it is; an orchestrator that cannot tell answers 503;
//  4. a WebSocket handshake a device's client makes, with no Origin, which a browser's page always sends (400);
//  5. §5.7's 20 tunnels a minute per sidecar, counted as each is admitted here (429 rate_limited, with the time until
//     the window frees), and this broker's bound on tunnels open at once (503);
//  6. the far end dialed: a name resolved, every address it resolved to public by connect's egress check, so a host
//     whose name points inward reaches nothing of URnetwork's (503 when none answers).
//
// Then the upgrade, the request's one answer (101), and the relay: each binary message from the device written to the
// far end as it came, each read of the far end sent as one message, a text message or one past the message bound ending
// the tunnel. One tunnel is one connection: it ends when either end closes, after IdleTimeout with no byte either way,
// at MaxDuration, at the engine's drain, at the signed policy's expiry, or at a recheck that finds the policy or
// setup entry changed.
//
// What it keeps: each tunnel's kind, evidence or setup, never its host (QD-1686; D-OPS-8, I-13), and its sizes and
// times, in metrics alone (compute-5, IC-13); the request's line in the service log is its route, 101 and duration,
// with a setup tunnel's enclave id among its rows, never a byte, a byte count or an address. The rate is this broker's
// memory, as compute-5 keeps the tunnel.
//
// Safe for concurrent use. No lock is held across I/O or a barrier.

package computeservice

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/urnetwork/sidecar"
)

// What a sidecar's tunnel to an enclave's setup address asks of ENC's orchestrator (§11.7, D-ENC-18): the allowlist's
// second kind of entry. Implementations are safe for concurrent use.
type ComputeTunnelAllowlist interface {
	// Whether caller may hold a tunnel to target: Allowed with its entry where an incarnation of an enclave of caller's
	// network, creating or attesting, was given target as its setup address by its provider's CreateVm and auto egress
	// does not carry its port (ENC's EnclaveSetupRoute); Denied for any other target, caller or state; Unknown where the
	// orchestrator cannot tell now, which the broker answers 503. Asked before the tunnel opens and again every
	// SetupRecheckInterval while it stands.
	SetupAddress(ctx context.Context, caller *ComputeCaller, target *sidecar.AttestTunnelTarget) (*ComputeTunnelSetupEntry, ComputeAuthAnswer)
}

// One setup address the allowlist holds for a caller.
type ComputeTunnelSetupEntry struct {
	// The enclave whose incarnation was given the address, by its opaque id, which the request's log line names among
	// its rows.
	EnclaveId sidecar.Id
}

// What the tunnel reaches its far end with: the system's resolver and a plain dialer, or a test's pointed at its own
// listeners. Implementations are safe for concurrent use.
type ComputeTunnelDialer interface {
	// A name's addresses.
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
	// A TCP connection to address.
	Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error)
}

// The system's resolver and a plain dialer.
type computeTunnelSystemDialer struct{}

// See ComputeTunnelDialer.
func (self computeTunnelSystemDialer) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// See ComputeTunnelDialer.
func (self computeTunnelSystemDialer) Dial(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
	dialer := &net.Dialer{}
	return dialer.DialContext(ctx, "tcp", address.String())
}

// The kind of far end a tunnel reaches, the one label its opened, bytes and seconds series carry (QD-1686): a closed
// set, so no host, address or enclave becomes a label's value (D-OPS-8, I-13), and server's registry, which refuses a
// label named for a host, takes it.
const (
	computeTunnelKindEvidence = "evidence"
	computeTunnelKindSetup    = "setup"
)

// Why a tunnel was refused before any byte, the refusals metric's closed set.
const (
	computeTunnelRefusedTarget     = "target"
	computeTunnelRefusedHost       = "host"
	computeTunnelRefusedAllowlist  = "allowlist_unknown"
	computeTunnelRefusedHandshake  = "handshake"
	computeTunnelRefusedRate       = "rate"
	computeTunnelRefusedConcurrent = "concurrent"
	computeTunnelRefusedDial       = "dial"
)

// The directions the bytes metric counts.
const (
	computeTunnelDirectionUp   = "up"
	computeTunnelDirectionDown = "down"
)

// The upgrade's writer took no body.
var errComputeTunnelUpgradeWrite = errors.New("the tunnel's upgrade writes no body")

var errComputeTunnelEvidenceWithdrawn = errors.New("the policy no longer authorizes the evidence host")

// The tunnel's series: labels from closed sets alone, a tunnel's kind, a direction, a refusal's reason.
type computeTunnelMetrics struct {
	opened    sidecar.MetricsCounter
	refused   sidecar.MetricsCounter
	byteCount sidecar.MetricsHistogram
	seconds   sidecar.MetricsHistogram
}

// One engine's tunnel. See the file header.
type computeTunnel struct {
	engine         *ComputeEngine
	settings       *ComputeTunnelSettings
	allowlist      ComputeTunnelAllowlist
	dialer         ComputeTunnelDialer
	nrasEvidence   bool
	evidenceReader chan struct{}
	limiter        *computeWindowLimiter[sidecar.Id]
	openCount      atomic.Int64
	metrics        *computeTunnelMetrics
}

// The tunnel over engine's settings and deps.
func newComputeTunnel(engine *ComputeEngine) *computeTunnel {
	settings := engine.tunnelSettings()
	dialer := engine.deps.TunnelDialer
	if dialer == nil {
		dialer = computeTunnelSystemDialer{}
	}
	metrics := engine.host.Metrics
	return &computeTunnel{
		engine:         engine,
		settings:       settings,
		allowlist:      engine.deps.TunnelAllowlist,
		dialer:         dialer,
		nrasEvidence:   slices.Contains(settings.EvidenceHosts, computeTunnelNrasAuthority),
		evidenceReader: make(chan struct{}, 1),
		limiter:        newComputeWindowLimiter[sidecar.Id](settings.OpenWindow, settings.OpenMaxCount),
		metrics: &computeTunnelMetrics{
			opened:    metrics.Counter("urnetwork_compute_tunnel_opened_total", "evidence tunnels opened, by kind", "kind"),
			refused:   metrics.Counter("urnetwork_compute_tunnel_refused_total", "evidence tunnels refused before any byte, by reason", "reason"),
			byteCount: metrics.Histogram("urnetwork_compute_tunnel_bytes", "bytes one evidence tunnel carried, by kind and direction", settings.ByteCountBuckets, "kind", "direction"),
			seconds:   metrics.Histogram("urnetwork_compute_tunnel_seconds", "seconds one evidence tunnel stayed open, by kind", settings.SecondsBuckets, "kind"),
		},
	}
}

// The tunnel's settings, the defaults where none are set.
func (self *ComputeEngine) tunnelSettings() *ComputeTunnelSettings {
	if self.settings.Tunnel == nil {
		return DefaultComputeTunnelSettings()
	}
	return self.settings.Tunnel
}

// Registers the tunnel's route.
func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteTunnel: serveComputeTunnel,
	})
}

// GET /v1/tunnel?host=: see the file header.
func serveComputeTunnel(request *ComputeRequest) {
	request.Engine().tunnel.serve(request)
}

// The authority for one allowed tunnel. Policy and setup entries are checked again while the tunnel is open.
type computeTunnelAccess struct {
	kind              string
	target            *sidecar.AttestTunnelTarget
	evidenceDeadline  time.Time
	evidenceSignature []byte
	setup             *ComputeTunnelSetupEntry
}

// Owns the two connections from the moment they leave Dial and Hijack. Cancellation aborts either an open or
// an opening tunnel.
type computeTunnelLifetime struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	clock    sidecar.Clock
	deadline time.Time

	stateLock sync.Mutex
	conns     []*computeTunnelConn
}

func (self *computeTunnelLifetime) err() error {
	if !self.deadline.IsZero() && !self.clock.Now().Before(self.deadline) {
		return errComputeTunnelEvidenceWithdrawn
	}
	return context.Cause(self.ctx)
}

func (self *computeTunnelLifetime) own(conn net.Conn) (net.Conn, error) {
	wrapped := &computeTunnelConn{Conn: conn, lifetime: self}
	self.stateLock.Lock()
	err := self.err()
	if err == nil {
		self.conns = append(self.conns, wrapped)
	}
	self.stateLock.Unlock()
	if err != nil {
		wrapped.Close()
		return nil, err
	}
	return wrapped, nil
}

func (self *computeTunnelLifetime) close(cause error) {
	self.cancel(cause)
	self.stateLock.Lock()
	conns := self.conns
	self.conns = nil
	self.stateLock.Unlock()
	for _, conn := range conns {
		conn.Close()
	}
}

// Gorilla writes the upgrade response directly to the connection returned by Hijack.
type computeTunnelConn struct {
	net.Conn
	lifetime   *computeTunnelLifetime
	closeOnce  sync.Once
	closeError error
}

func (self *computeTunnelConn) Write(data []byte) (int, error) {
	if err := self.lifetime.err(); err != nil {
		return 0, err
	}
	return self.Conn.Write(data)
}

func (self *computeTunnelConn) Close() error {
	self.closeOnce.Do(func() { self.closeError = self.Conn.Close() })
	return self.closeError
}

// Steps 2 to 6, the upgrade and the relay.
func (self *computeTunnel) serve(request *ComputeRequest) {
	query := request.Http.URL.Query()
	hosts := query[sidecar.AttestTunnelHostParameter]
	if len(query) != 1 || len(hosts) != 1 {
		self.refuse(request, computeTunnelRefusedTarget, NewComputeRefusal(ComputeRefusalInvalid))
		return
	}
	target, err := sidecar.ParseAttestTunnelTarget(hosts[0])
	if err != nil {
		self.refuse(request, computeTunnelRefusedTarget, NewComputeRefusal(ComputeRefusalInvalid))
		return
	}
	access := self.allow(request, target)
	if access == nil {
		return
	}
	ctx, cancel := context.WithCancelCause(request.Ctx)
	lifetime := &computeTunnelLifetime{ctx: ctx, cancel: cancel, clock: self.engine.clock, deadline: access.evidenceDeadline}
	defer lifetime.close(nil)
	stopDrain := context.AfterFunc(request.Ctx, func() { lifetime.close(context.Cause(request.Ctx)) })
	defer stopDrain()
	if !lifetime.deadline.IsZero() {
		stopExpiry := sidecar.ClockAfterFuncAt(lifetime.clock, lifetime.deadline, func() {
			lifetime.close(errComputeTunnelEvidenceWithdrawn)
		})
		defer stopExpiry()
	}

	if !computeTunnelHandshake(request.Http) {
		self.refuse(request, computeTunnelRefusedHandshake, NewComputeRefusal(ComputeRefusalInvalid))
		return
	}
	requestKey := sidecar.EvsKeyId(request.RequestId)
	testHookBarrier(BarrierComputeTunnelAdmitBefore, requestKey)
	retryAfter, admitted := self.limiter.take(request.Caller.SidecarId, request.Now())
	testHookBarrier(BarrierComputeTunnelAdmitAfter, requestKey)
	if !admitted {
		self.refuse(request, computeTunnelRefusedRate, &ComputeRefusal{Code: ComputeRefusalRateLimited, RetryAfter: retryAfter})
		return
	}
	if !self.reserve() {
		self.refuse(request, computeTunnelRefusedConcurrent, NewComputeRefusal(ComputeRefusalUnavailable))
		return
	}
	defer self.openCount.Add(-1)
	far, err := self.dial(lifetime.ctx, access)
	if err == nil {
		far, err = lifetime.own(far)
	}
	if err != nil {
		if errors.Is(err, errComputeTunnelEvidenceWithdrawn) || errors.Is(lifetime.err(), errComputeTunnelEvidenceWithdrawn) {
			self.refuse(request, computeTunnelRefusedHost, NewComputeRefusal(ComputeRefusalTunnelRefused))
		} else {
			self.refuse(request, computeTunnelRefusedDial, NewComputeRefusal(ComputeRefusalUnavailable))
		}
		return
	}
	testHookBarrier(BarrierComputeTunnelUpgradeBefore, requestKey)
	if !self.currentEvidence(lifetime.ctx, access) {
		self.refuse(request, computeTunnelRefusedHost, NewComputeRefusal(ComputeRefusalTunnelRefused))
		return
	}
	socket, err := self.upgrade(request, lifetime)
	testHookBarrier(BarrierComputeTunnelUpgradeAfter, requestKey)
	if err != nil {
		// The upgrade answered a refusal or the connection ended.
		return
	}
	self.metrics.opened.Add(1, access.kind)
	self.relay(request, socket, far, access, lifetime)
}

// Answers refusal, counting it by reason.
func (self *computeTunnel) refuse(request *ComputeRequest, reason string, refusal *ComputeRefusal) {
	self.metrics.refused.Add(1, reason)
	request.Refuse(refusal)
}

// Step 3: the far end's authority, or a refusal.
func (self *computeTunnel) allow(request *ComputeRequest, target *sidecar.AttestTunnelTarget) *computeTunnelAccess {
	if self.nrasEvidence && target.String() == computeTunnelNrasAuthority {
		return &computeTunnelAccess{kind: computeTunnelKindEvidence, target: target}
	}
	if policy := self.providerEvidencePolicy(request.Ctx, target); policy != nil {
		return &computeTunnelAccess{
			kind:              computeTunnelKindEvidence,
			target:            target,
			evidenceDeadline:  policy.NotAfter(),
			evidenceSignature: policy.Signature(),
		}
	}
	refused := NewComputeRefusal(ComputeRefusalTunnelRefused)
	if self.allowlist == nil || request.Caller.EnclaveIncarnation {
		// an enclave sets up no enclave, so no setup address is its to reach
		self.refuse(request, computeTunnelRefusedHost, refused)
		return nil
	}
	entry, answer := self.allowlist.SetupAddress(request.Ctx, request.Caller, target)
	switch {
	case answer == ComputeAuthAllowed && entry != nil:
		request.NoteRowIds(entry.EnclaveId)
		return &computeTunnelAccess{kind: computeTunnelKindSetup, target: target, setup: entry}
	case answer == ComputeAuthDenied:
		self.refuse(request, computeTunnelRefusedHost, refused)
		return nil
	}
	// An orchestrator that cannot tell, or an allow with no entry, answers unavailable.
	self.refuse(request, computeTunnelRefusedAllowlist, NewComputeRefusal(ComputeRefusalUnavailable))
	return nil
}

// Transport.Evidence identifies the host the device may use for its independent instance list and evidence.
func (self *computeTunnel) providerEvidencePolicy(ctx context.Context, target *sidecar.AttestTunnelTarget) *sidecar.ComputePolicy {
	source := self.engine.deps.Policy
	if target.Port != 443 || target.IsAddress() || source == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.DialTimeout)
	defer cancel()

	// The policy source has no context argument. Hold one slot per engine until the read returns, so a tunnel can
	// stop waiting even when the source is stuck.
	select {
	case self.evidenceReader <- struct{}{}:
	case <-ctx.Done():
		return nil
	}
	if ctx.Err() != nil {
		<-self.evidenceReader
		return nil
	}
	answer := make(chan *sidecar.ComputePolicy, 1)
	go func() {
		defer func() { <-self.evidenceReader }()
		defer func() {
			if recover() != nil {
				answer <- nil
			}
		}()
		answer <- source()
	}()

	var policy *sidecar.ComputePolicy
	select {
	case policy = <-answer:
	case <-ctx.Done():
		return nil
	}
	if ctx.Err() != nil || policy == nil || policy.Signer().Fingerprint == "" || !policy.Current(self.engine.clock.Now()) {
		return nil
	}
	for _, provider := range policy.Providers {
		if provider != nil && provider.Transport != nil && provider.Transport.Evidence.Host == target.Host {
			return policy
		}
	}
	return nil
}

func (self *computeTunnel) currentEvidence(ctx context.Context, access *computeTunnelAccess) bool {
	if access.evidenceDeadline.IsZero() {
		return true
	}
	policy := self.providerEvidencePolicy(ctx, access.target)
	return policy != nil && bytes.Equal(policy.Signature(), access.evidenceSignature) &&
		self.engine.clock.Now().Before(access.evidenceDeadline)
}

// Step 4: a WebSocket handshake a device's tunnel client makes: an upgrade to websocket, version 13, a 16-byte key, and
// no Origin, which every browser's page sends and no device's client does.
func computeTunnelHandshake(httpRequest *http.Request) bool {
	if !websocket.IsWebSocketUpgrade(httpRequest) || httpRequest.Header.Get("Sec-Websocket-Version") != "13" {
		return false
	}
	key, err := base64.StdEncoding.DecodeString(httpRequest.Header.Get("Sec-Websocket-Key"))
	if err != nil || len(key) != 16 {
		return false
	}
	return len(httpRequest.Header.Values("Origin")) == 0
}

// Takes one of the broker's open tunnels, false where all ConcurrentMaxCount are taken.
func (self *computeTunnel) reserve() bool {
	if int64(self.settings.ConcurrentMaxCount) < self.openCount.Add(1) {
		self.openCount.Add(-1)
		return false
	}
	return true
}

// Step 6: a connection to target, within DialTimeout: a name resolved, every address public, then each address in
// turn until one answers.
func (self *computeTunnel) dial(ctx context.Context, access *computeTunnelAccess) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.DialTimeout)
	defer cancel()
	if !self.currentEvidence(ctx, access) {
		return nil, errComputeTunnelEvidenceWithdrawn
	}
	target := access.target
	addrs := []netip.Addr{target.Address}
	if !target.IsAddress() {
		var err error
		if addrs, err = self.dialer.Resolve(ctx, target.Host); err != nil {
			return nil, err
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("the far end resolved to no address")
	}
	// one address that is not public refuses the whole answer, a rebinding's shape (§22.4's rule)
	check := &sidecar.EgressAddressCheck{}
	for _, addr := range addrs {
		if err := check.Check(addr); err != nil {
			return nil, err
		}
	}
	var lastErr error
	for _, addr := range addrs {
		if !self.currentEvidence(ctx, access) {
			return nil, errComputeTunnelEvidenceWithdrawn
		}
		conn, err := self.dialer.Dial(ctx, netip.AddrPortFrom(addr.Unmap(), target.Port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("the far end did not answer: %w", lastErr)
}

// The upgrade's writer: its Hijack is the request's, so the request's line records 101 and the engine knows it has
// answered; a handshake the upgrader refuses answers through the request, never through this.
type computeTunnelUpgradeWriter struct {
	request  *ComputeRequest
	header   http.Header
	lifetime *computeTunnelLifetime
}

// See http.ResponseWriter.
func (self *computeTunnelUpgradeWriter) Header() http.Header {
	return self.header
}

// See http.ResponseWriter: nothing is written here.
func (self *computeTunnelUpgradeWriter) Write(data []byte) (int, error) {
	return 0, errComputeTunnelUpgradeWrite
}

// See http.ResponseWriter: nothing is written here.
func (self *computeTunnelUpgradeWriter) WriteHeader(status int) {}

// The request owns the HTTP connection until Hijack succeeds. Transfer it before any upgrade bytes are written.
func (self *computeTunnelUpgradeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if err := self.lifetime.err(); err != nil {
		return nil, nil, err
	}
	conn, readWriter, err := self.request.Hijack()
	if err != nil {
		return nil, nil, err
	}
	conn, err = self.lifetime.own(conn)
	return conn, readWriter, err
}

// The WebSocket, its read bound the tunnel's message bound. An error once the upgrade answered a refusal or the
// connection is gone.
func (self *computeTunnel) upgrade(request *ComputeRequest, lifetime *computeTunnelLifetime) (*websocket.Conn, error) {
	upgrader := &websocket.Upgrader{
		HandshakeTimeout: self.settings.UpgradeTimeout,
		CheckOrigin: func(httpRequest *http.Request) bool {
			return len(httpRequest.Header.Values("Origin")) == 0
		},
		Error: func(writer http.ResponseWriter, httpRequest *http.Request, status int, reason error) {
			if errors.Is(lifetime.err(), errComputeTunnelEvidenceWithdrawn) {
				self.refuse(request, computeTunnelRefusedHost, NewComputeRefusal(ComputeRefusalTunnelRefused))
			} else {
				self.refuse(request, computeTunnelRefusedHandshake, NewComputeRefusal(ComputeRefusalInvalid))
			}
		},
	}
	writer := &computeTunnelUpgradeWriter{request: request, header: http.Header{}, lifetime: lifetime}
	socket, err := upgrader.Upgrade(writer, request.Http, nil)
	if err != nil {
		return nil, err
	}
	socket.SetReadLimit(int64(self.settings.attest().TunnelMessageMaxByteCount))
	return socket, nil
}

// The relay: both directions until one ends, then the other, its sizes and time counted under the tunnel's kind.
func (self *computeTunnel) relay(request *ComputeRequest, socket *websocket.Conn, far net.Conn, access *computeTunnelAccess, lifetime *computeTunnelLifetime) {
	clock := self.engine.clock
	started := clock.Now()
	end := func() { lifetime.close(nil) }
	stopMax := clock.AfterFunc(self.settings.MaxDuration, end)
	defer stopMax()
	if !self.currentEvidence(lifetime.ctx, access) {
		end()
		return
	}
	var upByteCount, downByteCount atomic.Int64
	var activity atomic.Uint64
	var wait sync.WaitGroup
	wait.Add(3)
	go func() {
		defer wait.Done()
		defer end()
		self.relayUp(socket, far, &upByteCount, &activity)
	}()
	go func() {
		defer wait.Done()
		defer end()
		self.relayDown(socket, far, &downByteCount, &activity)
	}()
	go func() {
		defer wait.Done()
		self.watch(lifetime.ctx, request.Caller, access, &activity, end)
	}()
	wait.Wait()
	self.metrics.byteCount.Observe(float64(upByteCount.Load()), access.kind, computeTunnelDirectionUp)
	self.metrics.byteCount.Observe(float64(downByteCount.Load()), access.kind, computeTunnelDirectionDown)
	self.metrics.seconds.Observe(clock.Now().Sub(started).Seconds(), access.kind)
}

// The device to the far end: each binary message's bytes as they came; a text message, one past the bound or the
// device's close ends it.
func (self *computeTunnel) relayUp(socket *websocket.Conn, far net.Conn, byteCount *atomic.Int64, activity *atomic.Uint64) {
	for {
		messageType, reader, err := socket.NextReader()
		if err != nil || messageType != websocket.BinaryMessage {
			return
		}
		n, err := io.Copy(far, reader)
		byteCount.Add(n)
		activity.Add(1)
		if err != nil {
			return
		}
	}
}

// The far end to the device: each read as one binary message; the far end's close sent on as a normal close, so the
// session inside reads its end.
func (self *computeTunnel) relayDown(socket *websocket.Conn, far net.Conn, byteCount *atomic.Int64, activity *atomic.Uint64) {
	buffer := make([]byte, self.settings.ReadByteCount)
	for {
		n, err := far.Read(buffer)
		if 0 < n {
			if err := socket.WriteMessage(websocket.BinaryMessage, buffer[:n]); err != nil {
				return
			}
			byteCount.Add(int64(n))
			activity.Add(1)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				// this goroutine is the socket's one writer, so the close frame waits on no other write
				socket.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Time{})
			}
			return
		}
	}
}

// Idle tunnels close at IdleTimeout. Setup entries and signed evidence hosts are checked while the tunnel is open.
func (self *computeTunnel) watch(ctx context.Context, caller *ComputeCaller, access *computeTunnelAccess, activity *atomic.Uint64, end func()) {
	clock := self.engine.clock
	seen := activity.Load()
	idle := clock.After(self.settings.IdleTimeout)
	var setupRecheck, evidenceRecheck <-chan time.Time
	if access.setup != nil {
		setupRecheck = clock.After(self.settings.SetupRecheckInterval)
	}
	if !access.evidenceDeadline.IsZero() {
		evidenceRecheck = clock.After(self.settings.SetupRecheckInterval)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-idle:
			if now := activity.Load(); now != seen {
				seen = now
				idle = clock.After(self.settings.IdleTimeout)
				continue
			}
			end()
			return
		case <-setupRecheck:
			entry, answer := self.allowlist.SetupAddress(ctx, caller, access.target)
			if answer != ComputeAuthAllowed || entry == nil || entry.EnclaveId != access.setup.EnclaveId {
				end()
				return
			}
			setupRecheck = clock.After(self.settings.SetupRecheckInterval)
		case <-evidenceRecheck:
			if !self.currentEvidence(ctx, access) {
				end()
				return
			}
			evidenceRecheck = clock.After(self.settings.SetupRecheckInterval)
		}
	}
}

// A rate in this broker's memory: the times of each key's events in the last window, §5.7's tunnels by sidecar and the
// collateral cache's vendor fetches by vendor. Safe for concurrent use.
type computeWindowLimiter[K comparable] struct {
	window   time.Duration
	maxCount int

	stateLock sync.Mutex
	keyTimes  map[K][]time.Time
	// when every key's list was last cut to the window
	swept time.Time
}

// A limiter of maxCount events a window.
func newComputeWindowLimiter[K comparable](window time.Duration, maxCount int) *computeWindowLimiter[K] {
	return &computeWindowLimiter[K]{window: window, maxCount: maxCount, keyTimes: map[K][]time.Time{}}
}

// Counts one event for key at now, or answers how long until one more fits: the oldest event in the window leaving it.
func (self *computeWindowLimiter[K]) take(key K, now time.Time) (time.Duration, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.swept.IsZero() || self.window <= now.Sub(self.swept) {
		// a key gone quiet holds nothing past a window
		for otherKey, times := range self.keyTimes {
			if kept := self.inWindow(times, now); len(kept) == 0 {
				delete(self.keyTimes, otherKey)
			} else {
				self.keyTimes[otherKey] = kept
			}
		}
		self.swept = now
	}
	times := self.inWindow(self.keyTimes[key], now)
	if self.maxCount <= len(times) {
		self.keyTimes[key] = times
		return times[0].Add(self.window).Sub(now), false
	}
	self.keyTimes[key] = append(times, now)
	return 0, true
}

// The events still inside the window ending at now.
func (self *computeWindowLimiter[K]) inWindow(times []time.Time, now time.Time) []time.Time {
	first := 0
	for first < len(times) && !now.Before(times[first].Add(self.window)) {
		first += 1
	}
	return times[first:]
}
