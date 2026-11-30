// An edge's client of its host's signer (owner decision 809): the DnsZskSigner a connect block's
// dnsedge signs through, over a small pool of HTTP/1.1 connections to the signer's unix socket
// (signer_wire.go). Each call is bounded by signer.timeout_ms on the host's clock.
//
// A call that cannot reach the signer, times out, or finds it with no key marks the signer down, and
// every call after fails at once with ErrDnsSignerUnavailable, with no dial, until the client reads the
// signer's key again: first signer.retry_min_ms later, doubling with each failure to retry_max_ms, all
// on the host's clock. So a dead signer costs an answer nothing but the cache lookup that serves it, and
// a hung one at most one timeout. While the signer answers, the client reads its key every
// signer.key_poll_s, and at once, though no sooner than retry_min_ms after its last reading, when the
// signer answers that it holds another key than the one a call named. A down signer keeps the last key
// read, since its key is no less known.
//
// Changed's channel closes at each new key, the first included, and also when a signer that was down
// answers again, so a caller whose check failed meanwhile, a feed loop waiting out its backoff, tries
// again at once. Either closes only once the key is published and the signer marked up, so a caller
// woken by it finds the signer usable.
//
// Nothing here logs a call or a name. Safe for concurrent use.

package dnsservice

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/urnetwork/sidecar"
)

var _ DnsZskSigner = (*DnsSignerClient)(nil)

// What a client takes beyond its host and settings.
type DnsSignerClientDeps struct {
	// Makes one connection to the signer. nil dials settings' signer.socket.
	Dial func(ctx context.Context) (net.Conn, error)
	// Lifecycle only. nil discards.
	Log sidecar.Logger
}

// One reading of the signer's key: its DNSKEY field, canonical, and the key it is.
type dnsSignerKey struct {
	text   string
	public *ecdsa.PublicKey
}

// The client. Runs until ctx ends or Close.
type DnsSignerClient struct {
	ctx       context.Context
	cancel    context.CancelFunc
	settings  *DnsSettings
	clock     sidecar.Clock
	log       sidecar.Logger
	metrics   *dnsMetrics
	transport *http.Transport
	client    *http.Client
	// The newest key read, nil before the first; a new value only on a new key.
	key *sidecar.MonitorValue[*dnsSignerKey]
	// Whether the signer answered the last call or reading.
	up *sidecar.MonitorValue[bool]
	// Bumped at a new key or a signer up again, each after both are published: what Changed watches.
	changes *sidecar.MonitorValue[uint64]
	// Bumped when a call finds the signer down or holding another key, so the run loop reads the key.
	wake  *sidecar.MonitorValue[uint64]
	group sync.WaitGroup
}

// A client of the signer settings name, reading its key at once. host needs Metrics; its Clock times
// every call and wait.
func NewDnsSignerClient(ctx context.Context, host *sidecar.ServiceHost, settings *DnsSettings, deps *DnsSignerClientDeps) (*DnsSignerClient, error) {
	if host == nil || host.Metrics == nil {
		return nil, errors.New("dns signer client needs a host with Metrics")
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if deps == nil {
		deps = &DnsSignerClientDeps{}
	}
	dial := deps.Dial
	if dial == nil {
		if settings.Signer.Socket == "" {
			return nil, errors.New("dns signer client needs signer.socket or a dial")
		}
		socket := settings.Signer.Socket
		dialer := &net.Dialer{}
		dial = func(ctx context.Context) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		}
	}
	logger := deps.Log
	if logger == nil {
		logger = sidecar.NewNoopLogger()
	}
	connectionCount := settings.Signer.ConnectionCount
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return dial(ctx)
		},
		MaxConnsPerHost:     connectionCount,
		MaxIdleConns:        connectionCount,
		MaxIdleConnsPerHost: connectionCount,
		IdleConnTimeout:     dnsSeconds(settings.Signer.IdleTimeoutSeconds),
		DisableCompression:  true,
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &DnsSignerClient{
		ctx:       cancelCtx,
		cancel:    cancel,
		settings:  settings,
		clock:     host.ClockOrReal(),
		log:       logger,
		metrics:   newDnsMetrics(host.Metrics),
		transport: transport,
		client:    &http.Client{Transport: transport},
		key:       sidecar.NewMonitorValue[*dnsSignerKey](nil),
		up:        sidecar.NewMonitorValue(false),
		changes:   sidecar.NewMonitorValue[uint64](0),
		wake:      sidecar.NewMonitorValue[uint64](0),
	}
	self.metrics.signerUp.Set(0)
	self.group.Add(1)
	go func() {
		defer self.group.Done()
		self.run()
	}()
	return self, nil
}

func (self *DnsSignerClient) Public() crypto.PublicKey {
	key := self.key.Value()
	if key == nil {
		return nil
	}
	return key.public
}

func (self *DnsSignerClient) Changed() <-chan struct{} {
	_, changed := self.changes.Get()
	return changed
}

// Whether the signer answered the last call or reading, and a channel that closes when that changes:
// what a block's report says of its signer.
func (self *DnsSignerClient) Up() (bool, chan struct{}) {
	return self.up.Get()
}

// Reads the key at once, then again on a timer or a wake, backing off while the signer fails.
func (self *DnsSignerClient) run() {
	retryMin := time.Duration(self.settings.Signer.RetryMinMilliseconds) * time.Millisecond
	retryMax := time.Duration(self.settings.Signer.RetryMaxMilliseconds) * time.Millisecond
	backoff := time.Duration(0)
	for {
		_, woken := self.wake.Get()
		wait := dnsSeconds(self.settings.Signer.KeyPollSeconds)
		if key, err := self.readKey(); err != nil {
			if self.ctx.Err() != nil {
				return
			}
			self.setUp(false)
			backoff = min(max(2*backoff, retryMin), retryMax)
			wait = backoff
			// a signer that failed is tried again at the backoff's end, whatever calls find meanwhile
			woken = nil
		} else {
			self.publish(key)
			backoff = 0
		}
		testHookBarrier("dnsservice.signer_client_wait", "")
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(wait):
		case <-woken:
			// a burst of calls that each found the signer down or holding another key reads it once
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(retryMin):
			}
		}
	}
}

// Marks whether the signer answers, reporting whether that changed.
func (self *DnsSignerClient) setUp(up bool) bool {
	if !self.up.Set(up) {
		return false
	}
	value := 0.0
	if up {
		value = 1
	}
	self.metrics.signerUp.Set(value)
	return true
}

// Publishes a reading of the key from a signer that answered: the key when it is new, then the signer
// as up, and only then, when either changed, Changed's wake, so whoever it wakes finds both.
func (self *DnsSignerClient) publish(key *dnsSignerKey) {
	keyChanged := false
	if current := self.key.Value(); current == nil || current.text != key.text {
		testHookBarrier("dnsservice.signer_client_key.before", "")
		self.key.Set(key)
		self.metrics.signerKeyChanges.Add(1)
		keyChanged = true
		testHookBarrier("dnsservice.signer_client_key.after", "")
	}
	upChanged := self.setUp(true)
	if keyChanged || upChanged {
		self.changes.Update(func(generation uint64) uint64 { return generation + 1 })
	}
}

// Marks the signer down after a call that could not reach it, and has the run loop read its key.
func (self *DnsSignerClient) markDown() {
	self.setUp(false)
	self.wakeRun()
}

func (self *DnsSignerClient) wakeRun() {
	self.wake.Update(func(generation uint64) uint64 { return generation + 1 })
}

// A context for one call: ctx, ended signer.timeout_ms on from now on the host's clock.
func (self *DnsSignerClient) callContext(ctx context.Context) (context.Context, func()) {
	callCtx, cancel := context.WithCancel(ctx)
	stop := self.clock.AfterFunc(time.Duration(self.settings.Signer.TimeoutMilliseconds)*time.Millisecond, cancel)
	return callCtx, func() {
		stop()
		cancel()
	}
}

// One GET /key: the key the signer holds.
func (self *DnsSignerClient) readKey() (*dnsSignerKey, error) {
	callCtx, done := self.callContext(self.ctx)
	defer done()
	request, err := http.NewRequestWithContext(callCtx, http.MethodGet, dnsSignerBaseUrl+dnsSignerKeyPath, nil)
	if err != nil {
		return nil, err
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDnsSignerUnavailable, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: the key answered %d", ErrDnsSignerUnavailable, response.StatusCode)
	}
	data, err := readDnsSignerBody(response.Body, self.settings)
	if err != nil {
		return nil, err
	}
	text, err := decodeDnsSignerKeyAnswer(data, self.settings)
	if err != nil {
		return nil, err
	}
	public, err := dnsP256PublicKeyFromText(text)
	if err != nil {
		return nil, err
	}
	return &dnsSignerKey{text: text, public: public}, nil
}

// A body read whole under signer.message_max_bytes.
func readDnsSignerBody(body io.Reader, settings *DnsSettings) ([]byte, error) {
	limit := settings.Signer.MessageMaxByteCount
	data, err := io.ReadAll(io.LimitReader(body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDnsSignerUnavailable, err)
	}
	if limit < len(data) {
		return nil, dnsSignerMalformed("an answer past signer.message_max_bytes")
	}
	return data, nil
}

func (self *DnsSignerClient) SignRrsets(ctx context.Context, purpose DnsSignPurpose, root string, zsk *dns.DNSKEY, notAfter time.Time, rrsets [][]dns.RR) ([]*dns.RRSIG, error) {
	if !self.up.Value() {
		return nil, fmt.Errorf("%w: the signer is down", ErrDnsSignerUnavailable)
	}
	signRequest := &dnsSignerRequest{purpose: purpose, root: root, zsk: zsk, notAfter: notAfter, rrsets: rrsets}
	body, err := encodeDnsSignerSignRequest(signRequest)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDnsSignerRefused, err)
	}
	callCtx, done := self.callContext(ctx)
	defer done()
	request, err := http.NewRequestWithContext(callCtx, http.MethodPost, dnsSignerBaseUrl+dnsSignerSignPath, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDnsSignerRefused, err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := self.client.Do(request)
	if err != nil {
		// the caller ending its own call says nothing of the signer
		if ctx.Err() == nil {
			self.markDown()
		}
		return nil, fmt.Errorf("%w: %v", ErrDnsSignerUnavailable, err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return nil, ErrDnsSignerCapped
	case http.StatusForbidden, http.StatusBadRequest:
		return nil, fmt.Errorf("%w: the signer answered %d", ErrDnsSignerRefused, response.StatusCode)
	case http.StatusConflict:
		self.wakeRun()
		return nil, errDnsSignerOtherKey
	default:
		self.markDown()
		return nil, fmt.Errorf("%w: the signer answered %d", ErrDnsSignerUnavailable, response.StatusCode)
	}
	data, err := readDnsSignerBody(response.Body, self.settings)
	if err != nil {
		if ctx.Err() == nil && errors.Is(err, ErrDnsSignerUnavailable) {
			self.markDown()
		}
		return nil, err
	}
	rrsigs, err := decodeDnsSignerSignAnswer(data, signRequest, self.settings)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDnsSignerRefused, err)
	}
	return rrsigs, nil
}

// Stops the run loop and closes every idle connection. Safe more than once.
func (self *DnsSignerClient) Close() {
	self.cancel()
	self.group.Wait()
	self.transport.CloseIdleConnections()
}
