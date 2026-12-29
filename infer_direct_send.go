//go:build !ios_extension && !sidecar_http

// One direct call's attempt on the wire (DESIGN-COMPUTE §6.6's steps 2 and 3; INFER-M12-03), infer_direct.go's steps 2
// to 5:
//
//   - the connection: a window of auto egress (ServiceEgressDialer, FETCH-M13-01's), preferring an exit other than the
//     last call's, the policy's host resolved by DoH through it and dialed at the checked addresses, then TLS to that
//     host under the system's roots, HTTP/1.1 alone; one connection an attempt, closed with it, never reused;
//   - the upload's bound: the rate the latest sends measured (InferUploadMeter); a body it cannot deliver within
//     DirectUploadMaxDuration is not sent (context_length), and each send's own rate is measured on its connection, under
//     the TLS layer, for the next;
//   - the authorization: the request id, the catalog version, the declared maxima, the hash and a nonce from the broker's
//     clock; a nonce the broker finds off its clock is proposed again once from the clock its refusal carried, and one it
//     took already, by the ask whose answer was lost on the way and which the client sent again, gives way to a new one;
//     the broker's held, an earlier nonce of the request with its window still open, is waited out within
//     DirectRetryAfterMaxDuration; the answer must sign the policy's receiver, the half's target and the request's nonce;
//   - the request: the half's headers, the six btauth/1 headers and the very bytes hashed, written once, the write held to
//     the nonce's DirectNonceMaxAge on the broker's clock by a timer on the path's clock that cuts the connection where
//     the body is not yet read whole; a write cut so, or the provider's 401, is a missed window, which the caller asks
//     again for with a new nonce on a new connection;
//   - the stream: the half reads the answer, ended DirectCallMaxDuration after the nonce, which the path's clock times.
//
// Safe for concurrent use: each attempt holds its own connection and state.

package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// HTTPS's port, which every direct provider's host serves on: the protocol's.
const inferDirectHttpsPort uint16 = 443

// The broker's refusal words the attempt acts on: identifiers of the broker's closed sets (computeservice's
// ComputeDirectInvalidNonce, ComputeDirectInvalidNonceReused and ComputeDirectHeldWindow).
const (
	inferDirectBrokerInvalid            = "invalid"
	inferDirectBrokerInvalidNonce       = "nonce"
	inferDirectBrokerInvalidNonceReused = "nonce_reused"
	inferDirectBrokerHeld               = "held"
	inferDirectBrokerHeldWindow         = "window"
)

// An attempt whose request did not arrive inside btauth/1's window: the caller asks again with a new nonce.
var errInferDirectWindowMissed = errors.New("btauth/1's window missed")

// What one authorized attempt leaves: the authorization's material, which settles the call whatever came of it, and the
// stream's end where the provider answered.
type inferDirectResult struct {
	catalogVersion  uint64
	opKey           Id
	nonce           int64
	settlementTag   []byte
	settlementEpoch uint64
	// nil where the provider's stream was never read
	end *InferProviderStreamEnd
	// whether the path ended the stream at DirectCallMaxDuration from the nonce
	bounded bool
}

// Steps 2 to 5 on a new connection: the result of an authorized attempt, beside errInferDirectWindowMissed for a window
// missed or the call's error; no result where the attempt ended before an authorization.
func (self *InferDirectPath) attempt(ctx context.Context, call *InferCall, plan *inferDirectPlan, emit InferEmit) (*inferDirectResult, error) {
	conn, err := self.open(ctx, call, plan.direct.ApiHost)
	if err != nil {
		return nil, err
	}
	defer conn.close()
	if rate, known := self.meter.Rate(); known {
		seconds := self.settings.DirectUploadMaxDuration.Seconds()
		if rate <= 0 || seconds*rate < float64(len(plan.request.Body)) {
			return nil, &InferError{Code: InferErrorContextLength, Model: call.Name, Message: "the request is larger than this link uploads inside btauth/1's window"}
		}
	}
	answer, request, err := self.authorize(ctx, call, plan)
	if err != nil {
		return nil, err
	}
	answeredAt := self.clock.Now()
	headers := answer.GetHeaders()
	opKey, opKeyErr := IdFromBytes(answer.GetOpKey())
	result := &inferDirectResult{
		catalogVersion:  request.GetCatalogVersion(),
		opKey:           opKey,
		nonce:           request.GetNonce(),
		settlementTag:   answer.GetSettlementTag(),
		settlementEpoch: answer.GetSettlementEpoch(),
	}
	if headers == nil || headers.GetVersion() == "" || headers.GetHotkey() == "" || headers.GetSignature() == "" ||
		headers.GetReceiver() != plan.direct.ReceiverHotkey || headers.GetNonce() != request.GetNonce() ||
		answer.GetMethod() != plan.request.Method || answer.GetTarget() != plan.request.Path ||
		opKeyErr != nil || len(answer.GetSettlementTag()) == 0 {
		return result, inferDirectRefused(call, InferRefusedRulePolicy, "the broker's authorization does not sign the policy's receiver, the request's target and its nonce")
	}
	brokerAtAnswer := time.UnixMilli(answer.GetBrokerTimeMs())
	if answer.GetBrokerTimeMs() <= 0 {
		brokerAtAnswer = time.Unix(0, request.GetNonce())
	}
	nonceTime := time.Unix(0, request.GetNonce())
	windowLeft := nonceTime.Add(self.settings.DirectNonceMaxAge).Sub(brokerAtAnswer)
	if windowLeft <= 0 {
		return result, errInferDirectWindowMissed
	}
	callEnd := answeredAt.Add(nonceTime.Add(self.settings.DirectCallMaxDuration).Sub(brokerAtAnswer))
	result.end, result.bounded, err = self.send(ctx, call, plan, conn, headers, windowLeft, callEnd, emit)
	return result, err
}

// The authorization (step 3): the answer and the request it answered, or the call's error.
func (self *InferDirectPath) authorize(ctx context.Context, call *InferCall, plan *inferDirectPlan) (*protocol.InferAuthorizeAnswer, *protocol.InferAuthorizeRequest, error) {
	var sent *protocol.InferAuthorizeRequest
	ask := func(version uint64, brokerNow time.Time) *protocol.InferAuthorizeRequest {
		sent = &protocol.InferAuthorizeRequest{
			CatalogVersion:  version,
			Model:           call.Name,
			RequestId:       plan.requestId.Bytes(),
			MaxInputTokens:  inferDirectTokens(call.Entry.ContextWindow),
			MaxOutputTokens: inferDirectTokens(call.Entry.MaxOutput),
			BodySha256:      plan.bodySha256,
			Nonce:           brokerNow.UnixNano(),
		}
		if 0 < call.Request.MaxOutput && int64(call.Request.MaxOutput) < call.Entry.MaxOutput {
			sent.MaxOutputTokens = inferDirectTokens(int64(call.Request.MaxOutput))
		}
		if agentId := call.Request.agentForBilling(); agentId != nil {
			sent.AgentId = agentId.Bytes()
		}
		return sent
	}
	nonceRetried, reuseRetried := false, false
	waited := time.Duration(0)
	for {
		answer, err := self.broker.Authorize(ctx, ask)
		if err == nil {
			return answer, sent, nil
		}
		var refusal *ComputeServiceError
		if errors.As(err, &refusal) {
			switch {
			case refusal.Code == inferDirectBrokerInvalid && refusal.Reason == inferDirectBrokerInvalidNonce && !nonceRetried:
				// the refusal carried the broker's clock: propose from it once more
				nonceRetried = true
				continue
			case refusal.Code == inferDirectBrokerInvalid && refusal.Reason == inferDirectBrokerInvalidNonceReused && !reuseRetried:
				// The broker took this nonce, and its answer was lost: the client sent the same ask again. Under a new nonce
				// the broker finds the request's earlier one, and signs again once that was never served, so its hold does
				// not stay in the way of the person's next call.
				reuseRetried = true
				continue
			case refusal.Code == inferDirectBrokerHeld && refusal.Reason == inferDirectBrokerHeldWindow && 0 < refusal.RetryAfter &&
				waited+refusal.RetryAfter <= self.settings.DirectRetryAfterMaxDuration:
				// the earlier nonce's window is still open: the broker signs again once its lookup reads unknown
				waited += refusal.RetryAfter
				wait := &HarnessWait{Row: "K-9", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall,
					On: "what became of the model call whose answer was lost", Deadline: self.clock.Now().Add(refusal.RetryAfter)}
				if err := WaitRegistered(ctx, self.clock, wait, nil, func() error { return nil }); err != nil {
					return nil, nil, inferErrorOf(err)
				}
				continue
			}
		}
		return nil, nil, inferDirectBrokerError(call, err, self.clock.Now())
	}
}

// tokens as a declared maximum's field, at most its type's largest.
func inferDirectTokens(tokens int64) uint32 {
	if tokens <= 0 {
		return 0
	}
	return uint32(min(tokens, int64(^uint32(0))))
}

// One attempt's connection.
type inferDirectConn struct {
	session ServiceEgressDialSession
	metered *inferMeteredConn
	tls     *tls.Conn
}

// Closes the connection and its egress window.
func (self *inferDirectConn) close() {
	self.tls.Close()
	self.session.Close()
}

// Step 2's connection to host, by the choice checked at admission. Auto
// prefers an exit other than the last call's, in the same selected country.
func (self *InferDirectPath) open(ctx context.Context, call *InferCall, host string) (*inferDirectConn, error) {
	choice := call.Egress
	if choice == "" {
		choice = ModelEgressAuto
	}
	lastExit := func() *Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.lastExit
	}()
	session, err := self.egress.open(ctx, &modelEgressRequest{choice: choice, provider: call.Entry.Provider, avoid: lastExit})
	if err != nil {
		if ctx.Err() != nil {
			return nil, inferErrorOf(ctx.Err())
		}
		if call.Egress != "" {
			return nil, newInferError(InferErrorEgressUnavailable, "%s", err)
		}
		// A legacy caller with no bound choice reports provider capacity.
		return nil, newInferError(InferErrorCapacity, "%s", err)
	}
	connectCtx, cancel := context.WithTimeout(ctx, self.settings.DirectConnectTimeout)
	defer cancel()
	var addrs []netip.Addr
	if addrs, err = session.Resolve(connectCtx, host); err == nil {
		var raw net.Conn
		if raw, err = session.DialPinned(connectCtx, host, inferDirectHttpsPort, addrs); err == nil {
			metered := &inferMeteredConn{Conn: raw, clock: RealClock{}}
			tlsConn := tls.Client(metered, &tls.Config{
				ServerName: host,
				RootCAs:    self.rootCAs,
				NextProtos: []string{"http/1.1"},
				MinVersion: tls.VersionTLS12,
			})
			if err = tlsConn.HandshakeContext(connectCtx); err == nil {
				if clientId, _ := session.Exit(); clientId != (Id{}) {
					func() {
						self.stateLock.Lock()
						defer self.stateLock.Unlock()
						self.lastExit = &clientId
					}()
				}
				return &inferDirectConn{session: session, metered: metered, tls: tlsConn}, nil
			}
			tlsConn.Close()
		}
	}
	session.Close()
	if ctx.Err() != nil {
		return nil, inferErrorOf(ctx.Err())
	}
	return nil, newInferError(InferErrorCapacity, "%s", inferDirectLeftBy(call, "the provider's host did not answer: "+err.Error()))
}

// message with the choice that call left by, where the person made one: what failed may be the exit, not the provider.
func inferDirectLeftBy(call *InferCall, message string) string {
	if call.Egress == "" {
		return message
	}
	return message + ": " + modelEgressLeftBy(call.Egress)
}

// Steps 4 and 5: the request written once on conn inside windowLeft, then the stream read until callEnd on the path's
// clock. The stream's end, nil where it was never read, and whether callEnd ended it.
func (self *InferDirectPath) send(ctx context.Context, call *InferCall, plan *inferDirectPlan, conn *inferDirectConn, headers *protocol.InferBtauthHeaders, windowLeft time.Duration, callEnd time.Time, emit InferEmit) (*InferProviderStreamEnd, bool, error) {
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var bounded atomic.Bool
	stop := self.clock.AfterFunc(callEnd.Sub(self.clock.Now()), func() {
		bounded.Store(true)
		cancel()
	})
	defer stop()
	body := &inferDirectBody{reader: bytes.NewReader(plan.request.Body)}
	httpRequest, err := http.NewRequestWithContext(callCtx, plan.request.Method, "https://"+plan.direct.ApiHost+plan.request.Path, body)
	if err != nil {
		return nil, false, inferDirectRefused(call, InferRefusedRulePolicy, "the provider's request does not form")
	}
	// the very bytes hashed, once: nothing may write them again
	httpRequest.GetBody = nil
	httpRequest.ContentLength = int64(len(plan.request.Body))
	// the bytes sent, for the caller's cache miss label (infer_cache_miss.go)
	inferObserveCacheBody(ctx, plan.request.Body)
	for name, values := range plan.request.Header {
		for _, value := range values {
			httpRequest.Header.Add(name, value)
		}
	}
	httpRequest.Header.Set(inferDirectHeaderVersion, headers.GetVersion())
	httpRequest.Header.Set(inferDirectHeaderHotkey, headers.GetHotkey())
	httpRequest.Header.Set(inferDirectHeaderReceiver, headers.GetReceiver())
	httpRequest.Header.Set(inferDirectHeaderNonce, strconv.FormatInt(headers.GetNonce(), 10))
	if headers.GetCrypto() != "" {
		httpRequest.Header.Set(inferDirectHeaderCrypto, headers.GetCrypto())
	}
	httpRequest.Header.Set(inferDirectHeaderSignature, headers.GetSignature())
	var dialed atomic.Bool
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialTLSContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
				if !dialed.CompareAndSwap(false, true) {
					return nil, errInferDirectConnUsed
				}
				return conn.tls, nil
			},
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: int64(self.settings.DirectAnswerHeaderMaxByteCount),
		},
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	// the request's write held to the nonce's window: a body not yet read whole when it passes is cut, and asked again
	// for with a new nonce
	var missed atomic.Bool
	stopWindow := self.clock.AfterFunc(windowLeft, func() {
		if !body.read.Load() {
			missed.Store(true)
			conn.tls.Close()
		}
	})
	defer stopWindow()
	conn.metered.reset()
	response, err := client.Do(httpRequest)
	written, writing := conn.metered.measure()
	self.meter.Observe(written, writing)
	if err != nil {
		switch {
		case bounded.Load():
			return &InferProviderStreamEnd{}, true, nil
		case missed.Load():
			return nil, false, errInferDirectWindowMissed
		case ctx.Err() != nil:
			return nil, false, inferErrorOf(ctx.Err())
		}
		failure := newInferError(InferErrorCapacity, "%s", inferDirectLeftBy(call, "the provider did not answer the request"))
		if written == 0 {
			// the connection had ended, so nothing of the request left the device
			return nil, false, failure
		}
		// it may have the whole request, and nobody can tell what it did with it
		return nil, false, inferMaybeCharged(failure)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		// the provider refused btauth/1: a nonce past its window, the very case a new nonce answers
		return nil, false, errInferDirectWindowMissed
	}
	if response.StatusCode == http.StatusOK {
		emit(&InferEvent{Kind: InferEventStart, requestId: plan.requestId})
	}
	answer := &InferProviderAnswer{StatusCode: response.StatusCode, Header: response.Header, Body: response.Body}
	end, err := plan.half.ReadStream(callCtx, answer, emit)
	failed := func(err error) error {
		if response.StatusCode == http.StatusOK || inferStatusFailedInside(response.StatusCode) {
			return inferMaybeCharged(err)
		}
		return err
	}
	switch {
	case bounded.Load():
		if end == nil {
			end = &InferProviderStreamEnd{}
		}
		end.Complete = false
		return end, true, nil
	case err != nil && ctx.Err() != nil:
		return end, false, inferErrorOf(ctx.Err())
	case err != nil && InferErrorCodeOf(err) == "":
		return end, false, failed(inferDirectStatusError(call, response.StatusCode))
	case err != nil:
		return end, false, failed(err)
	case response.StatusCode != http.StatusOK || end == nil:
		return end, false, failed(inferDirectStatusError(call, response.StatusCode))
	}
	return end, false, nil
}

// A provider's answer of status that its half could not say more of.
func inferDirectStatusError(call *InferCall, status int) *InferError {
	switch status {
	case http.StatusPaymentRequired, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return &InferError{Code: InferErrorCapacity, Model: call.Name, Message: "the provider is at capacity: " + strconv.Itoa(status)}
	case http.StatusNotFound:
		return &InferError{Code: InferErrorModelRefused, Model: call.Name, Message: "the provider does not serve the model"}
	case http.StatusRequestEntityTooLarge:
		return &InferError{Code: InferErrorContextLength, Model: call.Name, Message: "the provider refused the request's size"}
	}
	return &InferError{Code: InferErrorEngineFailed, Model: call.Name, Message: "the provider answered " + strconv.Itoa(status)}
}

// The request's body, which says once the transport has read it whole: the window's timer cuts a write that has not.
type inferDirectBody struct {
	reader *bytes.Reader
	read   atomic.Bool
}

// See io.Reader.
func (self *inferDirectBody) Read(data []byte) (int, error) {
	n, err := self.reader.Read(data)
	if self.reader.Len() == 0 {
		self.read.Store(true)
	}
	return n, err
}

// btauth/1's headers on the provider's request (the guide's): identifiers of the format.
const (
	inferDirectHeaderVersion   = "X-Bittensor-Version"
	inferDirectHeaderHotkey    = "X-Bittensor-Hotkey"
	inferDirectHeaderReceiver  = "X-Bittensor-Receiver"
	inferDirectHeaderNonce     = "X-Bittensor-Nonce"
	inferDirectHeaderCrypto    = "X-Bittensor-Crypto"
	inferDirectHeaderSignature = "X-Bittensor-Signature"
)

// The transport asked to dial again: an attempt's connection carries one request.
var errInferDirectConnUsed = errors.New("the direct call's connection carries one request")

// A connection that measures what is written on it: the bytes since the last reset, and the time from the first write
// to the last's end.
type inferMeteredConn struct {
	net.Conn
	clock Clock

	stateLock sync.Mutex
	written   int64
	first     time.Time
	last      time.Time
}

// See net.Conn.
func (self *inferMeteredConn) Write(data []byte) (int, error) {
	started := self.clock.Now()
	n, err := self.Conn.Write(data)
	ended := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.first.IsZero() {
		self.first = started
	}
	self.last = ended
	self.written += int64(n)
	return n, err
}

// Starts a measurement.
func (self *inferMeteredConn) reset() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.written = 0
	self.first = time.Time{}
	self.last = time.Time{}
}

// The bytes written since the reset and the time writing them took.
func (self *inferMeteredConn) measure() (int64, time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.first.IsZero() {
		return 0, 0
	}
	return self.written, self.last.Sub(self.first)
}

// The upload rate the direct path measures, a running weighted mean of each send's rate. Safe for concurrent use.
type inferUploadRate struct {
	settings *InferSettings

	stateLock sync.Mutex
	rate      float64
	known     bool
}

// A meter with no measurement yet.
func newInferUploadRate(settings *InferSettings) *inferUploadRate {
	return &inferUploadRate{settings: settings}
}

// See InferUploadMeter.
func (self *inferUploadRate) Rate() (float64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.rate, self.known
}

// See InferUploadMeter: a send shorter than DirectUploadMeasureMinByteCount measures buffers rather than the link, and
// is passed over.
func (self *inferUploadRate) Observe(byteCount int64, duration time.Duration) {
	if byteCount < int64(self.settings.DirectUploadMeasureMinByteCount) || duration <= 0 {
		return
	}
	sample := float64(byteCount) / duration.Seconds()
	weight := min(max(self.settings.DirectUploadRateWeight, 0), 1)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.known {
		self.rate = sample
		self.known = true
		return
	}
	self.rate = weight*sample + (1-weight)*self.rate
}
