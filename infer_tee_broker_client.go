//go:build !ios_extension && !sidecar_http

// The device's client of the broker's TEE routes (DESIGN-COMPUTE §6.6's TEE path, steps 2 and 5; §14.3; R-INFER-3,
// R-INFER-5; QD-1831, QD-1832): the inferTeeBroker the TEE path (infer_tee_path.go) asks, over the Sidecar's compute
// service client (infer_compute_client.go) and its remote catalog, each looked up at use. It registers with
// registerInferTeeBroker, so every Sidecar's router constructs the TEE path.
//
//	prepare  POST compute/v1/infer/prepare with InferPrepareRequest: the catalog version the device's remote catalog
//	         holds (asked again once under a newer one at catalog_stale, as the direct path's authorize is), the
//	         canonical name, the call's request id, the agent that pays and the signed policy's version, and the beacon
//	         authority where the device asks for the broker's evidence (infer_tee_assignment.go). The answer is
//	         read on this device's clock at its arrival (inferTeePrepareAnswerOf), with the catalog version it was
//	         asked under, which the invoke repeats, since the broker grants the nonces to that exact selection.
//	invoke   POST compute/v1/infer once: the call's ComputeInferHeader in Ur-Compute-Infer, unpadded base64url of its
//	         deterministic encoding, and the sealed envelope as InferInvokeRequest's body. No retry, no redirect and
//	         no token renewal within the call, since the envelope's nonce is one-use: a 401 drops the token for the
//	         next call. A refusal before the stream opens is the broker's JSON refusal (*ComputeServiceError); once
//	         the stream opens (200, text/event-stream) it is read frame by frame:
//	           - the broker's keep-alive comment, dropped;
//	           - in place of an answer, one ur_refused event, whose data is a status of 400 to 599: the provider
//	             refused the call, or it never went out, so nothing ran and nothing is charged. Invoke reads on to
//	             the stream's first event for it, so the path has the status before it opens an answer;
//	           - a buffered call's (stream false) one e2e_buffered event, whose unpadded base64url data is the
//	             provider's sealed answer whole (QD-1832): the answer's body;
//	           - a streamed call's provider frames, byte for byte: the answer's body;
//	           - where the provider refused the call, one ur_provider_status event in place of any answer, whose data
//	             is its status in decimal digits (QD-1831): the relayed answer's status;
//	           - the closing ur_usage event, InferInvokeUsage, the broker's charge for the call (Charge), after
//	             which only the keep-alive may follow.
//
// The route: the broker relays only to the invoke route the signed policy pins (computeservice's broker_tee_prepare.go
// admits nothing else), and its stream names no route, so the relayed answer reports the request's own method and
// route. What holds the answer to that route on the device is the envelope, which opens only what the verified instance
// sealed (D-TEEP-4). The provider's headers do not reach the device. A refusal does, since the broker opens its own 200
// before the provider answers: Invoke reads as far as the stream's first event to know it, so the path sees the status
// and moves the call where it says at capacity (429, 503 or 529) or gone (404). It comes as ur_refused where the broker
// says that nothing ran, and as ur_provider_status where only the provider's status is known, which proves nothing of
// what ran. Any other failure once the stream opened reaches the path as an answer with no body, which fails closed
// there (tee_unverified) and never moves the call, since it may have run.
//
// Bounds: a frame past InferTeeSettings.RelayFrameMaxByteCount, an answer past RelayAnswerMaxByteCount, a broken frame, a
// second e2e_buffered, a provider frame in a buffered call or an e2e_buffered in a streamed one, a ur_refused after any
// of the answer or whose status does not read, or anything after ur_usage but the broker's keep-alive fails the body's read, which the path refuses tee_unverified (the answer stopped
// opening). So does a broker that gives no sign of life for RelayIdleTimeout, its keep-alive included: the connection is
// dead then, and the call may have run. A ur_usage whose request id, catalog version, charge id or amount does not read as the call's is no charge:
// the path then logs the charge as unchecked.
//
// Safe for concurrent use: the client holds only what it was built over; each call's stream is its own.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The broker's TEE routes, its request header and its stream's words: identifiers of the wire (QD-1831, QD-1832),
// which computeservice's broker_tee_routes.go and broker_infer_relay.go name on the broker's side.
const (
	// The route a TEE call's instances and nonces are prepared on.
	inferTeePreparePath = "/v1/infer/prepare"
	// The route a TEE call's envelope is invoked on.
	inferTeeInvokePath = "/v1/infer"
	// The request header that carries a TEE call's ComputeInferHeader.
	inferTeeInvokeHeaderName = "Ur-Compute-Infer"
	// An SSE response's media type.
	inferTeeEventStreamContentType = "text/event-stream"
	// The broker's charge, which ends the stream.
	inferTeeUsageEvent = "ur_usage"
	// The status of a call that nothing ran for, in place of its answer.
	inferTeeRefusedEvent = "ur_refused"
	// A buffered call's one answer.
	inferTeeBufferedEvent = "e2e_buffered"
	// The provider's status where it refused the call, its only event.
	inferTeeStatusEvent = "ur_provider_status"
)

// The broker's keep-alive: an SSE comment, which carries nothing.
var inferTeeKeepAlive = []byte(":\n\n")

// The broker's stream did not read as its wire: a frame too long or broken, an event out of place, or an answer past its
// bound. The answer's read fails with it.
var errInferTeeRelayStream = errors.New("the broker's TEE stream broke its framing")

// The broker gave no sign of life for RelayIdleTimeout, its keep-alive included. The call may have run.
var errInferTeeRelaySilent = errors.New("the broker's connection went silent")

// The remote catalog's versions as a TEE call asks under them: inferRemoteCatalog's.
type inferTeeCatalogVersions interface {
	WithVersion(ctx context.Context, ask func(version uint64) error) error
}

// What newInferComputeTeeBroker builds on.
type inferComputeTeeBrokerArgs struct {
	// Required: the TEE path's settings, whose Tee bounds the stream (a nil Tee reads DefaultInferTeeSettings), and the
	// compute client's answer bound.
	Settings *InferSettings
	// Required: the compute service client and the remote catalog, looked up at each call.
	Client  func() (*ComputeServiceClient, error)
	Catalog func() (inferTeeCatalogVersions, error)
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// The device's client of the broker's TEE routes. See the file header.
type inferComputeTeeBroker struct {
	settings    *InferSettings
	teeSettings *InferTeeSettings
	client      func() (*ComputeServiceClient, error)
	catalog     func() (inferTeeCatalogVersions, error)
	clock       Clock
	log         Logger
}

var _ inferTeeBroker = (*inferComputeTeeBroker)(nil)

// A client over args.
func newInferComputeTeeBroker(args *inferComputeTeeBrokerArgs) (*inferComputeTeeBroker, error) {
	if args == nil || args.Settings == nil || args.Client == nil || args.Catalog == nil {
		return nil, errors.New("TEE broker client: settings, a compute client and a catalog")
	}
	teeSettings := args.Settings.Tee
	if teeSettings == nil {
		teeSettings = DefaultInferTeeSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	return &inferComputeTeeBroker{
		settings:    args.Settings,
		teeSettings: teeSettings,
		client:      args.Client,
		catalog:     args.Catalog,
		clock:       clock,
		log:         log,
	}, nil
}

// Registers the client, which every Sidecar's TEE path then asks.
func init() {
	registerInferTeeBroker(newSidecarInferTeeBroker)
}

// The client over sidecar's compute service client and remote catalog, on its clock; nil where it cannot be built,
// which leaves the TEE path unconstructed.
func newSidecarInferTeeBroker(sidecar *Sidecar, settings *InferSettings) inferTeeBroker {
	broker, err := newInferComputeTeeBroker(&inferComputeTeeBrokerArgs{
		Settings: settings,
		Client:   sidecar.ComputeServiceClient,
		Catalog: func() (inferTeeCatalogVersions, error) {
			return sidecar.inferRemoteCatalog()
		},
		Clock: sidecar.inferClock(),
		Log:   sidecar.log,
	})
	if err != nil {
		return nil
	}
	return broker
}

// An agent id's bytes on the wire: empty for none.
func inferTeeAgentBytes(agentId *Id) []byte {
	if agentId == nil || *agentId == (Id{}) {
		return nil
	}
	return agentId.Bytes()
}

// See inferTeeBroker: the file header's prepare.
func (self *inferComputeTeeBroker) Prepare(ctx context.Context, request *inferTeePrepareRequest) (*inferTeePrepareAnswer, error) {
	if request == nil || request.Name == "" || request.RequestId == (Id{}) || request.PolicyVersion == 0 {
		return nil, fmt.Errorf("%w: a TEE prepare names its model, request and policy version", ErrComputeServiceRequest)
	}
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	catalog, err := self.catalog()
	if err != nil {
		return nil, err
	}
	wire := &protocol.InferPrepareAnswer{}
	authority, maxByteCount := protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_UNSPECIFIED, self.settings.ComputeServiceAnswerMaxByteCount
	if request.NonceAuthority == inferTeeNonceAuthorityBeacon {
		authority, maxByteCount = protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON, self.teeSettings.PrepareEvidenceMaxByteCount
	}
	var version uint64
	err = catalog.WithVersion(ctx, func(asked uint64) error {
		version = asked
		return client.Post(ctx, inferTeePreparePath, &protocol.InferPrepareRequest{
			CatalogVersion: asked,
			Model:          request.Name,
			RequestId:      request.RequestId.Bytes(),
			AgentId:        inferTeeAgentBytes(request.AgentId),
			PolicyVersion:  request.PolicyVersion,
			NonceAuthority: authority,
		}, wire, maxByteCount)
	})
	if err != nil {
		return nil, err
	}
	answer := inferTeePrepareAnswerOf(wire, self.clock.Now())
	answer.CatalogVersion = version
	return answer, nil
}

// See inferTeeBroker: the file header's invoke.
func (self *inferComputeTeeBroker) Invoke(ctx context.Context, request *inferTeeInvokeRequest) (*inferTeeRelayedAnswer, error) {
	if request == nil || request.Name == "" || request.RequestId == (Id{}) || request.CatalogVersion == 0 ||
		request.InstanceId == "" || request.Nonce == "" || len(request.Envelope) == 0 {
		return nil, fmt.Errorf("%w: a TEE invoke names its model, catalog version, request, instance and nonce, and carries its envelope", ErrComputeServiceRequest)
	}
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	header, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ComputeInferHeader{
		CatalogVersion:  request.CatalogVersion,
		Model:           request.Name,
		InstanceId:      request.InstanceId,
		E2ENonce:        request.Nonce,
		MaxInputTokens:  request.MaxInputTokens,
		MaxOutputTokens: request.MaxOutputTokens,
		RequestId:       request.RequestId.Bytes(),
		AgentId:         inferTeeAgentBytes(request.AgentId),
		Stream:          request.Stream,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrComputeServiceRequest, err)
	}
	watch := newProviderKeyWatch(ctx, self.clock)
	response, err := client.postStream(watch.ctx, inferTeeInvokePath,
		http.Header{inferTeeInvokeHeaderName: []string{base64.RawURLEncoding.EncodeToString(header)}},
		&protocol.InferInvokeRequest{Envelope: request.Envelope}, func() { watch.within(self.teeSettings.RelayIdleTimeout) })
	if err != nil {
		if watch.tookTooLong(ctx) {
			// not wrapped: the call's own context has not ended
			err = fmt.Errorf("%w: %v", errInferTeeRelaySilent, err)
		}
		watch.stop()
		return nil, err
	}
	// from here the time runs only while a read waits, so an app that is slow to take the answer doesn't end it
	watch.within(0)
	watched := &inferTeeWatchedBody{ctx: ctx, body: response.Body, watch: watch, timeout: self.teeSettings.RelayIdleTimeout}
	body := &inferTeeRelayBody{
		input:          bufio.NewReader(watched),
		closer:         watched,
		buffered:       !request.Stream,
		requestId:      request.RequestId,
		catalogVersion: request.CatalogVersion,
		frameMax:       self.teeSettings.RelayFrameMaxByteCount,
		remaining:      self.teeSettings.RelayAnswerMaxByteCount,
		log:            self.log,
	}
	statusCode := body.begin()
	return &inferTeeRelayedAnswer{
		Method:     request.Method,
		Route:      request.Route,
		StatusCode: statusCode,
		Refused:    body.refused,
		// the provider's own headers do not cross the broker's stream
		Header: http.Header{},
		Body:   body,
		Charge: body.charge,
	}, nil
}

// One POST of request to path whose answer is a stream (§6.6's TEE invoke), header beside the client's own: sent once,
// with no retry and no renewal of the token within the call, since what it carries may be spent at its first send; a
// 401 drops the token for the next call. The stream's response, its body open for the caller to read and close, where
// the broker answered 200 with an event stream; the broker's refusal as a *ComputeServiceError otherwise. No request
// timeout applies: the caller's context bounds the stream (InferSettings.ComputeServiceRequestTimeout), and alive is
// called as the request sets out and as each piece of it leaves, for a caller that ends one nothing moves.
func (self *ComputeServiceClient) postStream(ctx context.Context, path string, header http.Header, request proto.Message, alive func()) (*http.Response, error) {
	route := http.MethodPost + " " + path
	if self.base == nil {
		return nil, ErrComputeServiceUnconfigured
	}
	if !strings.HasPrefix(path, "/v1/") || strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("%w: %s is no compute/v1 route", ErrComputeServiceRequest, route)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrComputeServiceRequest, route, err)
	}
	if self.settings.ComputeServiceRequestMaxByteCount < len(body) {
		return nil, fmt.Errorf("%w: %s: a body of %d bytes, past %d", ErrComputeServiceRequest, route, len(body), self.settings.ComputeServiceRequestMaxByteCount)
	}
	target := *self.base
	target.Path = path
	accessToken, err := self.credentials.token(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errComputeServiceCredentials, err)
	}
	proof, err := self.credentials.proof(http.MethodPost, target.String(), accessToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errComputeServiceCredentials, err)
	}
	alive()
	sending := func() io.ReadCloser {
		return io.NopCloser(&inferTeeSendingBody{body: bytes.NewReader(body), alive: alive})
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), sending())
	if err != nil {
		return nil, err
	}
	httpRequest.ContentLength = int64(len(body))
	httpRequest.GetBody = func() (io.ReadCloser, error) { return sending(), nil }
	for name, values := range header {
		for _, value := range values {
			httpRequest.Header.Add(name, value)
		}
	}
	httpRequest.Header.Set("Authorization", "Bearer "+accessToken)
	httpRequest.Header.Set(computeServiceDpopHeader, proof)
	httpRequest.Header.Set("Accept", inferTeeEventStreamContentType+", "+computeServiceJsonContentType)
	httpRequest.Header.Set("Content-Type", computeServiceProtobufContentType)
	sent := self.clock.Now()
	response, err := self.client.Do(httpRequest)
	if err != nil {
		// the error names the url, which holds no id beyond the route's
		return nil, fmt.Errorf("compute %s %s: %w", http.MethodPost, httpRequest.URL.Path, err)
	}
	self.observeClock(response.Header, sent, self.clock.Now())
	if response.StatusCode == http.StatusOK {
		if !strings.HasPrefix(response.Header.Get("Content-Type"), inferTeeEventStreamContentType) {
			response.Body.Close()
			return nil, fmt.Errorf("%w: %s answered no event stream", ErrComputeServiceAnswer, route)
		}
		return response, nil
	}
	defer response.Body.Close()
	maxByteCount := self.settings.ComputeServiceAnswerMaxByteCount
	answerBody, err := io.ReadAll(io.LimitReader(response.Body, int64(maxByteCount)+1))
	if err != nil {
		return nil, fmt.Errorf("compute %s %s: the answer was cut: %w", http.MethodPost, httpRequest.URL.Path, err)
	}
	if maxByteCount < len(answerBody) {
		return nil, fmt.Errorf("%w: compute %s %s: past %d bytes", ErrComputeServiceAnswer, http.MethodPost, httpRequest.URL.Path, maxByteCount)
	}
	if response.StatusCode == http.StatusUnauthorized {
		// the token no longer authenticates there: the next call takes a new one
		self.credentials.forget()
	}
	return nil, self.refusal(route, response.StatusCode, response.Header, answerBody)
}

// A request's body that calls alive at each read, which the transport makes as the bytes before it leave.
type inferTeeSendingBody struct {
	body  io.Reader
	alive func()
}

// See io.Reader.
func (self *inferTeeSendingBody) Read(out []byte) (int, error) {
	self.alive()
	return self.body.Read(out)
}

// The broker's stream under the call's watch: each read may wait timeout for a byte, the keep-alive's too. ctx is the
// call's own.
type inferTeeWatchedBody struct {
	ctx     context.Context
	body    io.ReadCloser
	watch   *providerKeyWatch
	timeout time.Duration
}

// See io.Reader.
func (self *inferTeeWatchedBody) Read(out []byte) (int, error) {
	self.watch.within(self.timeout)
	count, err := self.body.Read(out)
	self.watch.within(0)
	if err != nil && !errors.Is(err, io.EOF) && self.watch.tookTooLong(self.ctx) {
		err = errInferTeeRelaySilent
	}
	return count, err
}

// See io.Closer.
func (self *inferTeeWatchedBody) Close() error {
	defer self.watch.stop()
	return self.body.Close()
}

// The relayed answer's body: the broker's stream read as the file header says, the answer's bytes alone. Close unblocks
// a Read. Read is for one reader; charge is safe beside it.
type inferTeeRelayBody struct {
	input          *bufio.Reader
	closer         io.Closer
	buffered       bool
	requestId      Id
	catalogVersion uint64
	frameMax       int
	remaining      int64
	log            Logger

	// the answer's bytes not yet read, the stream's end once true, and the error every later read answers
	pending      []byte
	tookBuffered bool
	ended        bool
	err          error
	// whether an event has been taken, and the status where the first was a refusal
	begun  bool
	status int
	// whether that refusal was the broker's, a ur_refused: nothing ran
	refused bool

	stateLock sync.Mutex
	charged   *inferTeeCharge
}

// Reads as far as the stream's first event, past any keep-alive, and answers the status the provider or the broker
// refused the call with, or 200 for a stream that starts any other way, whose bytes or error the reads after it give.
// Before the first Read.
func (self *inferTeeRelayBody) begin() int {
	for !self.begun && self.err == nil {
		self.err = self.next()
	}
	if self.status != 0 {
		return self.status
	}
	return http.StatusOK
}

// See io.Reader.
func (self *inferTeeRelayBody) Read(out []byte) (int, error) {
	for len(self.pending) == 0 {
		if self.err != nil {
			return 0, self.err
		}
		self.err = self.next()
	}
	count := copy(out, self.pending)
	self.pending = self.pending[count:]
	return count, nil
}

// See io.Closer.
func (self *inferTeeRelayBody) Close() error {
	return self.closer.Close()
}

// The broker's charge, once the stream reached its ur_usage; nil before, or where none read as the call's.
func (self *inferTeeRelayBody) charge() *inferTeeCharge {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.charged
}

// Reads the stream's next frame into pending, or answers the error that ends the body: io.EOF at the stream's end.
func (self *inferTeeRelayBody) next() error {
	frame, event, err := self.readFrame()
	if err != nil {
		return err
	}
	if bytes.Equal(frame, inferTeeKeepAlive) {
		return nil
	}
	if self.ended {
		// nothing but the stream's keep-alive follows the charge or the provider's refusal
		return fmt.Errorf("%w: data after the stream's last event", errInferTeeRelayStream)
	}
	first := !self.begun
	self.begun = true
	switch {
	case event == inferTeeStatusEvent && first:
		data, ok := inferTeeEventData(frame)
		status, err := strconv.Atoi(string(data))
		if !ok || err != nil || string(data) != strconv.Itoa(status) || status < 100 || 599 < status || status == http.StatusOK {
			return fmt.Errorf("%w: a provider's status that does not read", errInferTeeRelayStream)
		}
		self.status = status
		self.ended = true
		return nil
	case event == inferTeeStatusEvent:
		return fmt.Errorf("%w: a provider's status after an answer", errInferTeeRelayStream)
	case event == inferTeeRefusedEvent:
		status, ok := inferTeeRefusedStatus(frame)
		if !first || !ok {
			return fmt.Errorf("%w: a refusal out of place", errInferTeeRelayStream)
		}
		self.status, self.refused = status, true
		self.ended = true
		return nil
	case event == inferTeeUsageEvent:
		self.ended = true
		self.takeCharge(frame)
		return nil
	case self.buffered && event == inferTeeBufferedEvent && !self.tookBuffered:
		self.tookBuffered = true
		data, ok := inferTeeEventData(frame)
		if !ok {
			return fmt.Errorf("%w: a buffered answer of other lines", errInferTeeRelayStream)
		}
		answer, err := base64.RawURLEncoding.Strict().DecodeString(string(data))
		if err != nil || len(answer) == 0 {
			return fmt.Errorf("%w: a buffered answer that does not decode", errInferTeeRelayStream)
		}
		if self.remaining < int64(len(answer)) {
			return fmt.Errorf("%w: an answer past %d bytes", errInferTeeRelayStream, self.remaining)
		}
		self.remaining -= int64(len(answer))
		self.pending = answer
		return nil
	case self.buffered || event == inferTeeBufferedEvent:
		return fmt.Errorf("%w: an event out of place", errInferTeeRelayStream)
	}
	if self.remaining < int64(len(frame)) {
		return fmt.Errorf("%w: an answer past its bound", errInferTeeRelayStream)
	}
	self.remaining -= int64(len(frame))
	self.pending = frame
	return nil
}

// One frame, LF-delimited through its blank line, and the event its first line names, if any: at most frameMax bytes,
// or the base64url of the answer's remaining bound for a buffered call's answer event. io.EOF between frames ends the
// stream; a frame cut short, a carriage return or a frame past its bound is the stream's error.
func (self *inferTeeRelayBody) readFrame() ([]byte, string, error) {
	limit := int64(self.frameMax)
	frame := []byte{}
	event := ""
	lineStart := 0
	for {
		next, err := self.input.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && 0 < len(frame) {
				return nil, "", io.ErrUnexpectedEOF
			}
			return nil, "", err
		}
		if next == '\r' {
			return nil, "", fmt.Errorf("%w: a carriage return", errInferTeeRelayStream)
		}
		if limit <= int64(len(frame)) {
			return nil, "", fmt.Errorf("%w: a frame past %d bytes", errInferTeeRelayStream, limit)
		}
		frame = append(frame, next)
		if next != '\n' {
			continue
		}
		line := frame[lineStart : len(frame)-1]
		if len(line) == 0 {
			return frame, event, nil
		}
		if lineStart == 0 {
			if name, ok := bytes.CutPrefix(line, []byte("event:")); ok {
				event = string(bytes.TrimPrefix(name, []byte(" ")))
				if self.buffered && event == inferTeeBufferedEvent {
					// its one data line: the answer's base64url within what is left of the answer's bound
					limit = max(limit, int64(len(frame))+int64(len("data: \n\n"))+
						int64(base64.RawURLEncoding.EncodedLen(int(min(self.remaining, math.MaxInt32/2)))))
				}
			}
		}
		lineStart = len(frame)
	}
}

// The status a ur_refused frame names, a decimal of 400 to 599: false for any other.
func inferTeeRefusedStatus(frame []byte) (int, bool) {
	data, ok := inferTeeEventData(frame)
	if !ok || len(data) != 3 {
		return 0, false
	}
	status, err := strconv.Atoi(string(data))
	return status, err == nil && 400 <= status && status <= 599
}

// A frame's one data line's value, after its event line: false for a frame of other lines.
func inferTeeEventData(frame []byte) ([]byte, bool) {
	lines := bytes.Split(bytes.TrimSuffix(frame, []byte("\n\n")), []byte("\n"))
	if len(lines) != 2 || !bytes.HasPrefix(lines[0], []byte("event:")) {
		return nil, false
	}
	return bytes.CutPrefix(lines[1], []byte("data: "))
}

// Keeps the charge a ur_usage frame holds where it reads as the call's: its request id and catalog version the call's,
// a 16-byte charge id, its usage, and an amount no less than 0. A charge that does not read is logged and kept as none.
func (self *inferTeeRelayBody) takeCharge(frame []byte) {
	data, ok := inferTeeEventData(frame)
	encoded := []byte{}
	if ok {
		var err error
		encoded, err = base64.RawURLEncoding.Strict().DecodeString(string(data))
		ok = err == nil
	}
	usage := &protocol.InferInvokeUsage{}
	if ok && proto.Unmarshal(encoded, usage) == nil && bytes.Equal(usage.GetRequestId(), self.requestId.Bytes()) &&
		usage.GetCatalogVersion() == self.catalogVersion && usage.GetUsage() != nil && 0 <= usage.GetChargeNanoUsd() {
		chargeId, err := IdFromBytes(usage.GetChargeId())
		if err == nil && chargeId != (Id{}) {
			counts := usage.GetUsage()
			// The broker emits deterministic verified usage. Keep an
			// independent witness for the local savings read. Neither
			// old encodings nor an omitted write price may create it.
			canonical, encodeErr := proto.MarshalOptions{Deterministic: true}.Marshal(usage)
			exact := encodeErr == nil && bytes.Equal(encoded, canonical) && len(usage.ProtoReflect().GetUnknown()) == 0 &&
				len(counts.ProtoReflect().GetUnknown()) == 0 && counts.GetCacheWriteTokens() == 0 && counts.GetCacheWriteLongTokens() == 0 &&
				counts.GetInputTokens() > 0 && counts.GetCachedTokens() <= counts.GetInputTokens() &&
				counts.GetReasoningTokens() <= counts.GetOutputTokens() && usage.GetChargeNanoUsd() > 0
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.charged = &inferTeeCharge{
				exact:    exact,
				ChargeId: chargeId,
				Usage: &InferUsage{
					InputTokens:     counts.GetInputTokens(),
					OutputTokens:    counts.GetOutputTokens(),
					CachedTokens:    counts.GetCachedTokens(),
					ReasoningTokens: counts.GetReasoningTokens(),
					ChargeNanoUsd:   uint64(usage.GetChargeNanoUsd()),
					// the TEE path's whole charge is what the network was charged: nothing is covered (§9.7)
					ProviderChargeNanoUsd: uint64(usage.GetChargeNanoUsd()),
				},
			}
			return
		}
	}
	self.log.Infof("[infer]the broker's charge for a TEE call did not read as the call's")
}
