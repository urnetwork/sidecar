// The web front of a party outside URnetwork, which each of INTEGRATION.md 10.8's small stand-ins is built on: a
// support workspace, a company's log collector, a chat service's incoming webhook, a hostile lookalike site. It serves
// named .example hosts on loopback, over TLS and over plain HTTP, logs every call it was sent, and carries the faults
// a test plans.
//
// Its TLS keeps the rule every chain a sidecar meets is held to: an authority and leaves on P-384, made per party and
// held only in memory, and X25519MLKEM768 alone for the key exchange, so a client that offers no post-quantum group
// fails its handshake here as it would in production. A client reaches a host by its own name through DialContext, or
// a world mounts Handler behind its ingress; both log alike.
//
// A fault acts on the calls it matches, in the order planned, and counts where it acted: a refusal, or a drop before
// the party did anything; an answer lost after the party did its part, which a sender must not repeat; and a hold,
// before or after, that a test releases. SetDown is the whole party gone. A call the party was not scripted for is
// answered 501 and kept, and one for a host it does not serve 421; Check answers ErrOutsidePartyUnscripted or
// ErrOutsidePartyUnserved for it, so a test that ends with Check cannot pass over a request nobody planned.
//
// HTTP/1.1 only, so a dropped answer closes its connection. Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

var (
	// A dial or a request named a host the party does not serve.
	ErrOutsidePartyUnserved = errors.New("sidecartest: the outside party serves no such host")
	// A dial reached a party that is down.
	ErrOutsidePartyDown = errors.New("sidecartest: the outside party is down")
	// A call the party was not scripted for.
	ErrOutsidePartyUnscripted = errors.New("sidecartest: a call the outside party was not scripted for")
)

type OutsidePartySettings struct {
	// The hosts served over TLS and over plain HTTP, .example names. A lookalike host is written as a resolver sees
	// it, in Punycode.
	Hosts      []string
	PlainHosts []string
	// Where both listeners listen: a loopback port the kernel picks.
	ListenAddress string
	// The groups the TLS side accepts.
	KeyExchangeGroups []tls.CurveID
	// The most of one request's body the party reads. A longer one is answered 413 and reaches no handler.
	RequestMaxByteCount int64
	// How long the authority and its leaves are valid, from the start of 2000, so a client on a test's clock and one
	// on real time accept them alike.
	CertificateLifetime time.Duration
	// How long a connection may take over a request's headers.
	ReadHeaderTimeout time.Duration
}

// Loopback, X25519MLKEM768 and 16 MiB a request, which holds a support message's largest attachment.
func DefaultOutsidePartySettings() *OutsidePartySettings {
	return &OutsidePartySettings{
		ListenAddress:       "127.0.0.1:0",
		KeyExchangeGroups:   sidecar.DefaultServiceKeyExchangeSettings().Groups,
		RequestMaxByteCount: 16 * 1024 * 1024,
		CertificateLifetime: 100 * 365 * 24 * time.Hour,
		ReadHeaderTimeout:   30 * time.Second,
	}
}

// What a fault does to a call.
type OutsidePartyFaultKind string

const (
	// The party answers the fault's status, header and body, and does nothing else.
	OutsidePartyFaultRefuse OutsidePartyFaultKind = "refuse"
	// The connection closes before the party does anything.
	OutsidePartyFaultDrop OutsidePartyFaultKind = "drop"
	// The party does its part, and its answer is lost.
	OutsidePartyFaultLoseAnswer OutsidePartyFaultKind = "lose_answer"
	// The call waits for Release before the party does its part.
	OutsidePartyFaultHold OutsidePartyFaultKind = "hold"
	// The party does its part, and its answer waits for Release.
	OutsidePartyFaultHoldAnswer OutsidePartyFaultKind = "hold_answer"
)

// A fault as a test plans it. Each empty field matches every call.
type OutsidePartyFaultArgs struct {
	Kind OutsidePartyFaultKind
	// Which calls it acts on.
	Host       string
	Method     string
	PathPrefix string
	Match      func(call *OutsidePartyCall) bool
	// How many calls it acts on: 0 for every one until Clear.
	Count int
	// When it stops acting by the party's clock: zero for never. An outage of a day ends when the day has.
	Until time.Time
	// A refusal's answer. RetryAfter is sent in whole seconds, rounded up.
	Status      int
	RetryAfter  time.Duration
	ContentType string
	Body        string
}

// A fault in place.
type OutsidePartyFault struct {
	party    *OutsideParty
	args     OutsidePartyFaultArgs
	released chan struct{}

	// under the party's stateLock
	actedCount  int
	cleared     bool
	releaseOnce sync.Once
}

// How many calls the fault acted on.
func (self *OutsidePartyFault) ActedCount() int {
	self.party.stateLock.Lock()
	defer self.party.stateLock.Unlock()
	return self.actedCount
}

// Lets every call the fault holds go on, and ends a hold for later calls.
func (self *OutsidePartyFault) Release() {
	self.Clear()
	self.releaseOnce.Do(func() { close(self.released) })
}

// Ends the fault for later calls; one it holds stays held until Release.
func (self *OutsidePartyFault) Clear() {
	self.party.stateLock.Lock()
	defer self.party.stateLock.Unlock()
	self.cleared = true
}

// One call the party was sent.
type OutsidePartyCall struct {
	// From 1, in the order the party read them.
	Index int
	// The connection it came on, counted from 1 across both listeners; 0 through Handler in another server.
	ConnectionId uint64
	// By the party's clock.
	Time time.Time
	// Whether it came over TLS, and the group that connection agreed.
	Tls              bool
	KeyExchangeGroup tls.CurveID
	Method           string
	Host             string
	Path             string
	RawQuery         string
	Header           http.Header
	Body             []byte
	// What the party answered; 0 while it has not, or when no answer went.
	Status int
	// The fault that acted on it, "" for none.
	Fault OutsidePartyFaultKind
	// Why the party could not answer it as scripted: ErrOutsidePartyUnscripted or ErrOutsidePartyUnserved, nil for a
	// call it knew.
	Err error
}

// The party.
type OutsideParty struct {
	name      string
	settings  *OutsidePartySettings
	clock     Clock
	handler   http.Handler
	authority *outsidePartyAuthority
	server    *http.Server
	serving   sync.WaitGroup

	tlsListener   *outsidePartyListener
	plainListener *outsidePartyListener

	stateLock       sync.Mutex
	hosts           map[string]bool
	plainHosts      map[string]bool
	calls           []*OutsidePartyCall
	faults          []*OutsidePartyFault
	conns           map[net.Conn]bool
	connectionCount uint64
	refusedCount    int
	down            bool
	closed          bool
	// closed and made again at every change, for Await
	changed chan struct{}
	// closed by Close, so a held call does not outlive the party
	done chan struct{}
}

// The party called name, answering by handler, at once and until Close. A nil clock is real time, and a nil settings
// the default.
func NewOutsideParty(name string, clock Clock, handler http.Handler, settings *OutsidePartySettings) (*OutsideParty, error) {
	if settings == nil {
		settings = DefaultOutsidePartySettings()
	}
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	authority, err := newOutsidePartyAuthority(name, settings.CertificateLifetime)
	if err != nil {
		return nil, err
	}
	self := &OutsideParty{
		name:       name,
		settings:   settings,
		clock:      clock,
		handler:    handler,
		authority:  authority,
		hosts:      map[string]bool{},
		plainHosts: map[string]bool{},
		conns:      map[net.Conn]bool{},
		changed:    make(chan struct{}),
		done:       make(chan struct{}),
	}
	for _, host := range settings.Hosts {
		self.hosts[strings.ToLower(host)] = true
	}
	for _, host := range settings.PlainHosts {
		self.plainHosts[strings.ToLower(host)] = true
	}
	self.server = &http.Server{
		Handler:           http.HandlerFunc(self.serveOwn),
		ReadHeaderTimeout: settings.ReadHeaderTimeout,
		// a client that hangs up mid-handshake is the client's to report
		ErrorLog: log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, outsidePartyConnectionKey{}, outsidePartyConnectionId(conn))
		},
	}
	self.tlsListener, err = self.listen()
	if err != nil {
		return nil, err
	}
	self.plainListener, err = self.listen()
	if err != nil {
		self.tlsListener.Close()
		return nil, err
	}
	config := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"http/1.1"},
		CurvePreferences: settings.KeyExchangeGroups,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := strings.ToLower(hello.ServerName)
			if host == "" {
				// a client that dialed the loopback address itself names no host
				host, _, _ = net.SplitHostPort(self.TlsAddress())
			} else if !self.serves(host, true) {
				return nil, fmt.Errorf("%w: %q", ErrOutsidePartyUnserved, host)
			}
			return self.authority.leaf(host)
		},
	}
	self.serving.Go(func() { self.server.Serve(tls.NewListener(self.tlsListener, config)) })
	self.serving.Go(func() { self.server.Serve(self.plainListener) })
	return self, nil
}

// The party's name, for a test's own messages.
func (self *OutsideParty) Name() string {
	return self.name
}

// Where the TLS side and the plain side listen, for a client that dials an address: 127.0.0.1 and a port.
func (self *OutsideParty) TlsAddress() string {
	return self.tlsListener.Addr().String()
}

func (self *OutsideParty) PlainAddress() string {
	return self.plainListener.Addr().String()
}

// The authority that signs the party's leaves, which nothing outside this process trusts: as a pool, and as PEM for
// a program that reads its roots from a file.
func (self *OutsideParty) RootCas() *x509.CertPool {
	return self.authority.pool()
}

func (self *OutsideParty) RootPem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: self.authority.root.Raw})
}

// Serves host from now on too, over TLS or plain HTTP.
func (self *OutsideParty) AddHost(host string, isTls bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if isTls {
		self.hosts[strings.ToLower(host)] = true
	} else {
		self.plainHosts[strings.ToLower(host)] = true
	}
}

// Whether host is served on that side.
func (self *OutsideParty) serves(host string, isTls bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if isTls {
		return self.hosts[strings.ToLower(host)]
	}
	return self.plainHosts[strings.ToLower(host)]
}

// Dials the party for a host it serves: the plain side for port 80, or for a host served only there, else the TLS
// side. The listeners' own addresses dial as they are. Any other address fails with ErrOutsidePartyUnserved, so a
// client built on it reaches nothing else.
func (self *OutsideParty) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	target := ""
	switch {
	case address == self.TlsAddress() || address == self.PlainAddress():
		target = address
	case port == "80" && self.serves(host, false):
		target = self.PlainAddress()
	case port != "80" && self.serves(host, true):
		target = self.TlsAddress()
	case port != "443" && self.serves(host, false):
		target = self.PlainAddress()
	default:
		return nil, fmt.Errorf("%w: %q", ErrOutsidePartyUnserved, address)
	}
	if self.isDown() {
		self.countRefused()
		return nil, fmt.Errorf("%w: %s", ErrOutsidePartyDown, self.name)
	}
	dialer := &net.Dialer{}
	return dialer.DialContext(ctx, "tcp", target)
}

// DialContext with the TLS handshake done, for a sender that keeps its own dialer: an http.Transport calls its
// DialTLSContext for an https target and leaves the rest of the sender as it is.
func (self *OutsideParty) DialTlsContext(ctx context.Context, network string, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	conn, err := self.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	config := self.clientTlsConfig()
	config.ServerName = host
	tlsConn := tls.Client(conn, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func (self *OutsideParty) clientTlsConfig() *tls.Config {
	return &tls.Config{
		RootCAs:          self.RootCas(),
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: self.settings.KeyExchangeGroups,
	}
}

// A client that reaches the party alone and trusts its authority alone, following no redirect: what it receives is
// what the party answered.
func (self *OutsideParty) HttpClient() *http.Client {
	return &http.Client{
		Transport: self.HttpTransport(),
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// The transport of HttpClient, for a client that brings its own redirect rule and timeouts.
func (self *OutsideParty) HttpTransport() *http.Transport {
	return &http.Transport{
		DialContext:     self.DialContext,
		TLSClientConfig: self.clientTlsConfig(),
	}
}

// Plans a fault for the calls to come.
func (self *OutsideParty) AddFault(args OutsidePartyFaultArgs) *OutsidePartyFault {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	fault := &OutsidePartyFault{party: self, args: args, released: make(chan struct{})}
	self.faults = append(self.faults, fault)
	return fault
}

// The party gone, or back: while it is down every open connection is closed, a new one is closed as it arrives, and
// no call reaches the party or its log.
func (self *OutsideParty) SetDown(down bool) {
	conns := func() []net.Conn {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.down = down
		if !down {
			return nil
		}
		conns := make([]net.Conn, 0, len(self.conns))
		for conn := range self.conns {
			conns = append(conns, conn)
		}
		return conns
	}()
	for _, conn := range conns {
		conn.Close()
	}
}

func (self *OutsideParty) isDown() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.down
}

// Every call so far, in order. A call still in progress has no Status yet.
func (self *OutsideParty) Calls() []*OutsidePartyCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := make([]*OutsidePartyCall, 0, len(self.calls))
	for _, call := range self.calls {
		callCopy := *call
		calls = append(calls, &callCopy)
	}
	return calls
}

// How many calls match, nil matching every one.
func (self *OutsideParty) CallCount(match func(call *OutsidePartyCall) bool) int {
	count := 0
	for _, call := range self.Calls() {
		if match == nil || match(call) {
			count += 1
		}
	}
	return count
}

// How many connections reached the party, and how many were turned away while it was down.
func (self *OutsideParty) ConnectionCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return int(self.connectionCount)
}

func (self *OutsideParty) RefusedConnectionCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refusedCount
}

// nil when nothing ever reached the party: no call, and no connection that sent none. What a lookalike host's test
// asserts.
func (self *OutsideParty) CheckUntouched() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.calls) != 0 || self.connectionCount != 0 || self.refusedCount != 0 {
		return fmt.Errorf("%s was reached: %d calls, %d connections, %d refused", self.name, len(self.calls), self.connectionCount, self.refusedCount)
	}
	return nil
}

// nil when every call was one the party knew; otherwise each other one's error, with its method and path.
func (self *OutsideParty) Check() error {
	errs := []error{}
	for _, call := range self.Calls() {
		if call.Err != nil {
			errs = append(errs, fmt.Errorf("%s call %d, %s %s%s: %w", self.name, call.Index, call.Method, call.Host, call.Path, call.Err))
		}
	}
	return errors.Join(errs...)
}

// Waits until ready holds, asking again after every call the party answers and every change a fake on it notes.
func (self *OutsideParty) Await(ctx context.Context, ready func() bool) error {
	for {
		changed := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.changed
		}()
		if ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s: %w", self.name, ctx.Err())
		case <-changed:
		}
	}
}

// Wakes every Await.
func (self *OutsideParty) notify() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.notifyWithLock()
}

func (self *OutsideParty) notifyWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// Ends the party: its listeners, its connections and every held call.
func (self *OutsideParty) Close() {
	isFirst := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.closed = true
		close(self.done)
		return true
	}()
	if isFirst {
		self.server.Close()
	}
	self.serving.Wait()
}

// The party behind another server's TLS: the same answers, faults and log. Such a call has no connection number, and
// which hosts reach the party is that server's to say.
func (self *OutsideParty) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { self.serveHttp(w, r, 0, nil) })
}

// A call on one of the party's own listeners, which a client may have dialed by address while naming any host.
func (self *OutsideParty) serveOwn(w http.ResponseWriter, r *http.Request) {
	connectionId, _ := r.Context().Value(outsidePartyConnectionKey{}).(uint64)
	host := outsidePartyHost(r)
	address, _, _ := net.SplitHostPort(self.settings.ListenAddress)
	var hostErr error
	if host != address && !self.serves(host, r.TLS != nil) {
		hostErr = fmt.Errorf("%w: %q", ErrOutsidePartyUnserved, host)
	}
	self.serveHttp(w, r, connectionId, hostErr)
}

// The host a request names, without its port.
func outsidePartyHost(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.Host); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(r.Host)
}

// An answer held back until the party knows whether it goes.
type outsidePartyAnswer struct {
	header http.Header
	status int
	body   bytes.Buffer
	err    error
}

func (self *outsidePartyAnswer) Header() http.Header {
	return self.header
}

func (self *outsidePartyAnswer) WriteHeader(status int) {
	if self.status == 0 {
		self.status = status
	}
}

func (self *outsidePartyAnswer) Write(data []byte) (int, error) {
	self.WriteHeader(http.StatusOK)
	return self.body.Write(data)
}

// The place in the party's log of the call a handler is answering, from the request's context; 0 for none.
type outsidePartyCallKey struct{}

func outsidePartyCallIndex(ctx context.Context) int {
	index, _ := ctx.Value(outsidePartyCallKey{}).(int)
	return index
}

// A party that takes whatever it is sent and answers 200 to it: a hostile site's collector, whose test asserts that
// nothing came (CheckUntouched) or reads what did (Calls).
func OutsidePartyAccept() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

// Answers a call the party was not scripted for, and marks it for Check.
func outsidePartyUnscripted(w http.ResponseWriter, detail string) {
	err := fmt.Errorf("%w: %s", ErrOutsidePartyUnscripted, detail)
	if answer, ok := w.(*outsidePartyAnswer); ok {
		answer.err = err
	}
	http.Error(w, err.Error(), http.StatusNotImplemented)
}

func (self *OutsideParty) serveHttp(w http.ResponseWriter, r *http.Request, connectionId uint64, hostErr error) {
	body, readErr := io.ReadAll(io.LimitReader(r.Body, self.settings.RequestMaxByteCount+1))
	isTooLong := self.settings.RequestMaxByteCount < int64(len(body))
	if isTooLong {
		body = body[:self.settings.RequestMaxByteCount]
	}
	call := &OutsidePartyCall{
		ConnectionId: connectionId,
		Time:         self.clock.Now(),
		Tls:          r.TLS != nil,
		Method:       r.Method,
		Host:         outsidePartyHost(r),
		Path:         r.URL.Path,
		RawQuery:     r.URL.RawQuery,
		Header:       r.Header.Clone(),
		Body:         body,
	}
	if r.TLS != nil {
		call.KeyExchangeGroup = r.TLS.CurveID
	}
	fault := func() *OutsidePartyFault {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls = append(self.calls, call)
		call.Index = len(self.calls)
		if hostErr != nil {
			return nil
		}
		fault := self.takeFaultWithLock(call)
		if fault != nil {
			call.Fault = fault.args.Kind
		}
		return fault
	}()
	finish := func(status int, err error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		call.Status = status
		call.Err = err
		self.notifyWithLock()
	}

	answer := &outsidePartyAnswer{header: http.Header{}}
	kind := OutsidePartyFaultKind("")
	if fault != nil {
		kind = fault.args.Kind
	}
	switch {
	case readErr != nil:
		// the client hung up inside its body: nothing whole arrived
		finish(0, nil)
		panic(http.ErrAbortHandler)
	case kind == OutsidePartyFaultDrop:
		finish(0, nil)
		panic(http.ErrAbortHandler)
	case hostErr != nil:
		answer.err = hostErr
		http.Error(answer, hostErr.Error(), http.StatusMisdirectedRequest)
	case kind == OutsidePartyFaultRefuse:
		fault.writeRefusal(answer)
	case isTooLong:
		http.Error(answer, "too large", http.StatusRequestEntityTooLarge)
	default:
		if kind == OutsidePartyFaultHold {
			// wakes a test waiting for the call to be held
			self.notify()
			if !self.awaitRelease(r.Context(), fault) {
				finish(0, nil)
				panic(http.ErrAbortHandler)
			}
		}
		request := r.WithContext(context.WithValue(r.Context(), outsidePartyCallKey{}, call.Index))
		request.Body = io.NopCloser(bytes.NewReader(body))
		self.handler.ServeHTTP(answer, request)
		if kind == OutsidePartyFaultLoseAnswer {
			finish(0, answer.err)
			panic(http.ErrAbortHandler)
		}
		if kind == OutsidePartyFaultHoldAnswer {
			self.notify()
			if !self.awaitRelease(r.Context(), fault) {
				finish(0, answer.err)
				panic(http.ErrAbortHandler)
			}
		}
	}
	answer.WriteHeader(http.StatusOK)
	for name, values := range answer.header {
		w.Header()[name] = values
	}
	// noted before the bytes go, so a client that has its answer finds the call finished
	finish(answer.status, answer.err)
	w.WriteHeader(answer.status)
	w.Write(answer.body.Bytes())
}

// The first fault in place that matches call, counted as acting on it.
func (self *OutsideParty) takeFaultWithLock(call *OutsidePartyCall) *OutsidePartyFault {
	for _, fault := range self.faults {
		args := fault.args
		switch {
		case fault.cleared || 0 < args.Count && args.Count <= fault.actedCount:
		case !args.Until.IsZero() && !call.Time.Before(args.Until):
		case args.Host != "" && strings.ToLower(args.Host) != call.Host:
		case args.Method != "" && args.Method != call.Method:
		case !strings.HasPrefix(call.Path, args.PathPrefix):
		case args.Match != nil && !args.Match(call):
		default:
			fault.actedCount += 1
			return fault
		}
	}
	return nil
}

// Waits for the fault's Release, false when the client or the party ended first.
func (self *OutsideParty) awaitRelease(ctx context.Context, fault *OutsidePartyFault) bool {
	select {
	case <-fault.released:
		return true
	case <-ctx.Done():
	case <-self.done:
	}
	return false
}

func (self *OutsidePartyFault) writeRefusal(w http.ResponseWriter) {
	if 0 < self.args.RetryAfter {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int64((self.args.RetryAfter+time.Second-1)/time.Second)))
	}
	if self.args.ContentType != "" {
		w.Header().Set("Content-Type", self.args.ContentType)
	}
	status := self.args.Status
	if status == 0 {
		status = http.StatusServiceUnavailable
	}
	w.WriteHeader(status)
	io.WriteString(w, self.args.Body)
}

// The connection number a request came on, from its context.
type outsidePartyConnectionKey struct{}

// A connection the party counts and can close.
type outsidePartyConn struct {
	net.Conn
	id    uint64
	party *OutsideParty
}

func (self *outsidePartyConn) Close() error {
	func() {
		self.party.stateLock.Lock()
		defer self.party.stateLock.Unlock()
		delete(self.party.conns, self)
	}()
	return self.Conn.Close()
}

func outsidePartyConnectionId(conn net.Conn) uint64 {
	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}
	if counted, ok := conn.(*outsidePartyConn); ok {
		return counted.id
	}
	return 0
}

// One loopback listener, which closes what arrives while the party is down.
type outsidePartyListener struct {
	net.Listener
	party *OutsideParty
}

func (self *OutsideParty) listen() (*outsidePartyListener, error) {
	listener, err := net.Listen("tcp", self.settings.ListenAddress)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", self.name, err)
	}
	return &outsidePartyListener{Listener: listener, party: self}, nil
}

func (self *outsidePartyListener) Accept() (net.Conn, error) {
	for {
		conn, err := self.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if counted := self.party.admit(conn); counted != nil {
			return counted, nil
		}
		conn.Close()
	}
}

// Counts conn, nil while the party is down.
func (self *OutsideParty) admit(conn net.Conn) net.Conn {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.down {
		self.refusedCount += 1
		self.notifyWithLock()
		return nil
	}
	self.connectionCount += 1
	counted := &outsidePartyConn{Conn: conn, id: self.connectionCount, party: self}
	self.conns[counted] = true
	return counted
}

func (self *OutsideParty) countRefused() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusedCount += 1
	self.notifyWithLock()
}

// The party's own authority: a P-384 root, and one P-384 key whose leaves are issued as hosts are asked for.
type outsidePartyAuthority struct {
	root     *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	leafKey  *ecdsa.PrivateKey
	lifetime time.Duration

	stateLock  sync.Mutex
	hostLeaves map[string]*tls.Certificate
}

func newOutsidePartyAuthority(name string, lifetime time.Duration) (*outsidePartyAuthority, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	notBefore := time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sidecartest authority of " + name},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(lifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, rootKey.Public(), rootKey)
	if err != nil {
		return nil, err
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &outsidePartyAuthority{
		root:       root,
		rootKey:    rootKey,
		leafKey:    leafKey,
		lifetime:   lifetime,
		hostLeaves: map[string]*tls.Certificate{},
	}, nil
}

// A fresh pool each call, so a caller may add its own roots.
func (self *outsidePartyAuthority) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(self.root)
	return pool
}

// A leaf for host, a name or an address, issued once and kept.
func (self *outsidePartyAuthority) leaf(host string) (*tls.Certificate, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if leaf, ok := self.hostLeaves[host]; ok {
		return leaf, nil
	}
	serialHash := sha256.Sum256([]byte("outside party leaf " + host))
	template := &x509.Certificate{
		SerialNumber: new(big.Int).SetUint64(binary.BigEndian.Uint64(serialHash[:8]) >> 1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    self.root.NotBefore,
		NotAfter:     self.root.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if address := net.ParseIP(host); address != nil {
		template.IPAddresses = []net.IP{address}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, self.root, self.leafKey.Public(), self.rootKey)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{Certificate: slices.Clone([][]byte{der, self.root.Raw}), PrivateKey: self.leafKey}
	self.hostLeaves[host] = leaf
	return leaf, nil
}
