// The TEE routes through their normal entry: a device's HTTP/1 requests to the engine's handler, behind the whole guard
// (token, rev/, auth state, gate, admission checks), served by net/http over in-memory connections, with the broker's
// synthetic authority, adapter, account and operation store (broker_tee_prepare_test.go). No socket, port, provider,
// account, database or service: the server's listener hands out net.Pipe ends.
package computeservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Hands the server each connection the client dials, one end of an in-memory pipe.
type testTeeRouteListener struct {
	conns     chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func (self *testTeeRouteListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.conns:
		return conn, nil
	case <-self.done:
		return nil, net.ErrClosed
	}
}

func (self *testTeeRouteListener) Close() error {
	self.closeOnce.Do(func() { close(self.done) })
	return nil
}

func (self *testTeeRouteListener) Addr() net.Addr {
	return testTeeRouteAddr{}
}

// The pipe's address.
type testTeeRouteAddr struct{}

func (testTeeRouteAddr) Network() string { return "pipe" }
func (testTeeRouteAddr) String() string  { return "pipe" }

// Dials one new pipe and hands the server its other end.
func (self *testTeeRouteListener) dial(ctx context.Context, network string, address string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case self.conns <- server:
		return client, nil
	case <-self.done:
	case <-ctx.Done():
	}
	client.Close()
	server.Close()
	return nil, net.ErrClosed
}

// One engine with the real registered TEE handlers over the relay fixture's broker, served by net/http, and a device's
// client of it.
type testTeeRoutes struct {
	t       *testing.T
	relay   *testTeeRelay
	fixture *computeFixture
	client  *http.Client
	// one value as each request's handler returns
	handled chan struct{}
}

// The fixture's admitted sidecar is the relay's caller, and the relay's broker is the engine's.
func newTestTeeRoutes(t *testing.T) *testTeeRoutes {
	t.Helper()
	relay := newTestTeeRelay(t)
	self := &testTeeRoutes{t: t, relay: relay, handled: make(chan struct{}, 16)}
	self.fixture = newComputeFixture(t, &computeFixtureOptions{
		handlers: registeredComputeRouteHandlers(),
		editDeps: func(deps *ComputeEngineDeps) { deps.testTee = &relay.broker },
	})
	relay.terms.request.networkId = self.fixture.networkId
	relay.terms.request.sidecarId = self.fixture.sidecarId
	relay.caller = &ComputeCaller{NetworkId: self.fixture.networkId, SidecarId: self.fixture.sidecarId}

	listener := &testTeeRouteListener{conns: make(chan net.Conn), done: make(chan struct{})}
	engineHandler := self.fixture.engine.Handler()
	server := &http.Server{
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			defer func() { self.handled <- struct{}{} }()
			engineHandler.ServeHTTP(writer, request)
		}),
	}
	served := make(chan error, 1)
	go func() {
		served <- server.Serve(listener)
	}()
	transport := &http.Transport{DialContext: listener.dial, DisableCompression: true}
	self.client = &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		server.Close()
		<-served
	})
	return self
}

// One request as the device's client sends it: the compute token, the address the lb forwards, the headers given and a
// protobuf body.
func (self *testTeeRoutes) post(ctx context.Context, path string, message proto.Message, headers http.Header) *http.Response {
	self.t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		self.t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://compute.example"+path, bytes.NewReader(body))
	if err != nil {
		self.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+self.fixture.token())
	request.Header.Set("Content-Type", computeContentTypeProtobuf)
	request.Header.Set(computeForwardedForHeader, "192.0.2.10")
	for name, values := range headers {
		for _, value := range values {
			request.Header.Add(name, value)
		}
	}
	response, err := self.client.Do(request)
	if err != nil {
		self.t.Fatal(err)
	}
	return response
}

// Waits for the request's handler to return, so the broker's state can be read.
func (self *testTeeRoutes) awaitHandled() {
	self.t.Helper()
	select {
	case <-self.handled:
	case <-time.After(10 * time.Second):
		self.t.Fatal("the handler did not return")
	}
}

// The prepare request for the relay's selection.
func (self *testTeeRoutes) prepareRequest() *protocol.InferPrepareRequest {
	request := self.relay.terms.request
	return &protocol.InferPrepareRequest{
		CatalogVersion: request.catalogVersion,
		Model:          request.model,
		RequestId:      request.requestId[:],
		AgentId:        request.agentId[:],
		PolicyVersion:  self.relay.policy.Version,
	}
}

// POST /v1/infer/prepare, answered whole.
func (self *testTeeRoutes) prepare(request *protocol.InferPrepareRequest) (int, *protocol.InferPrepareAnswer, string) {
	self.t.Helper()
	response := self.post(context.Background(), "/v1/infer/prepare", request, nil)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	self.awaitHandled()
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil, testTeeRouteRefusal(response, body)
	}
	answer := &protocol.InferPrepareAnswer{}
	if response.Header.Get("Content-Type") != computeContentTypeProtobuf || proto.Unmarshal(body, answer) != nil {
		self.t.Fatalf("prepare answered %q", body)
	}
	return response.StatusCode, answer, ""
}

// One TEE call as the device's client sends it: its ComputeInferHeader, which travels in Ur-Compute-Infer, and its body.
type testTeeInvoke struct {
	header *protocol.ComputeInferHeader
	body   *protocol.InferInvokeRequest
	// the Ur-Compute-Infer values sent in place of the header's encoding, where not nil
	headerValues []string
}

// The header's deterministic encoding.
func (self *testTeeInvoke) encodedHeader(t *testing.T) []byte {
	t.Helper()
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(self.header)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The relay's header and the synthetic envelope.
func (self *testTeeRoutes) invokeRequest() *testTeeInvoke {
	return &testTeeInvoke{
		header: proto.Clone(self.relay.header).(*protocol.ComputeInferHeader),
		body:   &protocol.InferInvokeRequest{Envelope: []byte{255, 0, 1}},
	}
}

// POST /v1/infer with call's header and body.
func (self *testTeeRoutes) send(ctx context.Context, call *testTeeInvoke) *http.Response {
	self.t.Helper()
	values := call.headerValues
	if values == nil {
		values = []string{base64.RawURLEncoding.EncodeToString(call.encodedHeader(self.t))}
	}
	return self.post(ctx, "/v1/infer", call.body, http.Header{ComputeInferHeaderName: values})
}

// POST /v1/infer, its stream read to its end.
func (self *testTeeRoutes) invoke(call *testTeeInvoke) (int, string, string) {
	self.t.Helper()
	response := self.send(context.Background(), call)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	self.awaitHandled()
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, "", testTeeRouteRefusal(response, body)
	}
	if response.Header.Get("Content-Type") != computeContentTypeEventStream {
		self.t.Fatalf("invoke answered %s", response.Header.Get("Content-Type"))
	}
	return response.StatusCode, string(body), ""
}

// A refusal's code, or what was answered in its place.
func testTeeRouteRefusal(response *http.Response, body []byte) string {
	if response.Header.Get("Content-Type") != computeContentTypeJson {
		return "not a refusal: " + string(body)
	}
	return string(body)
}

// The charge the stream's one ur_usage event carries after the provider's frames, or the failure.
func testTeeRouteCharge(t *testing.T, frames string, stream string) *protocol.InferInvokeUsage {
	t.Helper()
	rest, ok := strings.CutPrefix(stream, frames)
	if !ok {
		t.Fatalf("the provider's frames did not arrive byte for byte: %q", stream)
	}
	data, ok := strings.CutPrefix(rest, "event: "+computeInferUsageEvent+"\ndata: ")
	data, end := strings.CutSuffix(data, "\n\n")
	if !ok || !end || strings.Contains(data, "\n") {
		t.Fatalf("the stream did not end with one ur_usage event: %q", rest)
	}
	encoded, err := base64.RawURLEncoding.DecodeString(data)
	usage := &protocol.InferInvokeUsage{}
	if err != nil || proto.Unmarshal(encoded, usage) != nil {
		t.Fatalf("the ur_usage event does not decode: %q", data)
	}
	return usage
}

// A device prepares through the route, takes one granted nonce, invokes through the route and receives the provider's
// frames byte for byte, then the charge booked from the provider's authenticated usage, once. The same call again, and
// a second grant for the same request, reach no provider and carry no charge.
func TestComputeTeeRoutesServeOneCallOnceThroughTheAllowedRoute(t *testing.T) {
	routes := newTestTeeRoutes(t)
	relay := routes.relay
	relay.broker.settings.AnswerMaxByteCount = int64(len(relay.body))

	status, answer, refusal := routes.prepare(routes.prepareRequest())
	if status != http.StatusOK {
		t.Fatalf("prepare refused: %d %s", status, refusal)
	}
	if answer.GetNonceAuthority() != protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_DEVICE ||
		answer.GetNonceLifetimeMs() != uint64(relay.until.Sub(relay.now)/time.Millisecond) || len(answer.GetInstances()) != 2 {
		t.Fatalf("prepare answered %v", answer)
	}
	for i, instance := range answer.GetInstances() {
		want := relay.keys[i]
		if instance.GetInstanceId() != want.InstanceId || !bytes.Equal(instance.GetE2EPublicKey(), want.E2ePublicKey) ||
			!slices.Equal(instance.GetNonces(), want.Nonces) || instance.GetLoadHintMilli() != 0 {
			t.Fatalf("instance %d answered %v", i, instance)
		}
	}
	if len(relay.operations.grants) != 3 || len(relay.calls) != 0 {
		t.Fatal("prepare did not grant every nonce, or reached the invoke route")
	}

	status, stream, refusal := routes.invoke(routes.invokeRequest())
	if status != http.StatusOK {
		t.Fatalf("invoke refused: %d %s", status, refusal)
	}
	usage := testTeeRouteCharge(t, relay.body, stream)
	op := relay.operations.op
	if !bytes.Equal(usage.GetRequestId(), relay.terms.request.requestId[:]) || !bytes.Equal(usage.GetChargeId(), op.opKey[:]) ||
		usage.GetChargeNanoUsd() != 110 || usage.GetCatalogVersion() != relay.terms.request.catalogVersion ||
		usage.GetUsage().GetInputTokens() != 100 || usage.GetUsage().GetCachedTokens() != 20 ||
		usage.GetUsage().GetOutputTokens() != 10 || usage.GetUsage().GetReasoningTokens() != 4 {
		t.Fatalf("the charge does not match the settled usage: %v", usage)
	}
	if len(relay.calls) != 1 || relay.calls[0].ModelId != relay.pinned.modelId || relay.calls[0].InstanceId != "first" ||
		relay.calls[0].E2eNonce != "same" || !bytes.Equal(relay.calls[0].Envelope, []byte{255, 0, 1}) ||
		relay.submitted != relay.confirmed || !relay.operations.finished || relay.operations.decision.release ||
		relay.response.closeCount.Load() != 1 {
		t.Fatal("the call did not reach the pinned route once, or did not settle")
	}
	exposure, held := relay.accountStore.exposure()
	if held != 0 || exposure.unreflectedUnits != 5 {
		t.Fatal("the account did not move the hold to served cost")
	}
	lines := routes.fixture.serviceLog.lines()
	last := lines[len(lines)-1]
	if last.Route != ComputeRouteInfer || last.Status != http.StatusOK || !slices.Equal(last.RowIds, []sidecar.Id{op.opKey}) {
		t.Fatalf("the service log line is %+v", last)
	}

	// the same call again: its grant is spent, so nothing reaches the provider and no charge is shown
	status, stream, _ = routes.invoke(routes.invokeRequest())
	if status != http.StatusOK || strings.Contains(stream, computeInferUsageEvent) || len(relay.calls) != 1 {
		t.Fatalf("a replayed nonce reached the provider or carried a charge: %d %q", status, stream)
	}
	// another granted nonce for the same request: the request is spent
	second := routes.invokeRequest()
	second.header.E2ENonce = "second"
	status, stream, _ = routes.invoke(second)
	if status != http.StatusOK || strings.Contains(stream, computeInferUsageEvent) || len(relay.calls) != 1 ||
		relay.operations.op != op {
		t.Fatalf("a second grant spent the same request: %d %q", status, stream)
	}
}

// A device that asks for the beacon's evidence is answered the window's for each prepared instance that has it, within
// the answer's bound, under the beacon's authority; one that does not ask is answered none and the window is not read. A
// broker that serves none refuses before it grants a nonce, saying so, and one whose window has none for any prepared
// instance refuses capacity.
func TestComputeTeeRoutesRelayTheBeaconsEvidence(t *testing.T) {
	routes := newTestTeeRoutes(t)
	broker := &routes.relay.broker
	request := routes.prepareRequest()
	request.NonceAuthority = protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON
	status, _, refusal := routes.prepare(request)
	if status != http.StatusServiceUnavailable || !strings.Contains(refusal, string(ComputeRefusalCapacity)) ||
		!strings.Contains(refusal, `"`+ComputeTeeNoBeacon+`"`) || len(routes.relay.operations.grants) != 0 {
		t.Fatalf("a broker with no beacon answered %d %s with %d grants", status, refusal, len(routes.relay.operations.grants))
	}

	fetch := &computeBeaconModelFetch{
		round: &sidecar.AttestBeaconRound{Round: 9, Signature: []byte{1, 2}},
		evidence: map[string]*ComputeEvidence{
			"first":    {Scheme: sidecar.ComputePolicySchemeChutesE2e, Document: []byte("first's")},
			"other":    {Scheme: sidecar.ComputePolicySchemeChutesE2e, Document: []byte("other's")},
			"unlisted": {Scheme: sidecar.ComputePolicySchemeChutesE2e, Document: []byte("unlisted's")},
		},
	}
	asked := [][]string{}
	broker.beacon = func(ctx context.Context, instanceIds []string) (*computeBeaconModelFetch, error) {
		asked = append(asked, instanceIds)
		return fetch, nil
	}
	status, answer, refusal := routes.prepare(routes.prepareRequest())
	if status != http.StatusOK || answer.GetNonceAuthority() != protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_DEVICE ||
		len(answer.GetBeaconEvidence()) != 0 || len(asked) != 0 {
		t.Fatalf("a prepare that asked for no evidence: %d %s, %v", status, refusal, answer)
	}

	ids := []string{routes.relay.keys[0].InstanceId, routes.relay.keys[1].InstanceId}
	prepare := func() (int, *protocol.InferPrepareAnswer) {
		routes = newTestTeeRoutes(t)
		routes.relay.broker.beacon = broker.beacon
		routes.relay.broker.settings.BeaconAnswerMaxByteCount = broker.settings.BeaconAnswerMaxByteCount
		request := routes.prepareRequest()
		request.NonceAuthority = protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON
		status, answer, _ := routes.prepare(request)
		return status, answer
	}
	status, answer = prepare()
	if status != http.StatusOK || answer.GetNonceAuthority() != protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON ||
		len(answer.GetInstances()) != 2 || len(answer.GetBeaconEvidence()) != 2 || len(asked) != 1 || !slices.Equal(asked[0], ids) {
		t.Fatalf("a prepare that asked for evidence: %d, %v, asked %v", status, answer, asked)
	}
	for i, evidence := range answer.GetBeaconEvidence() {
		if evidence.GetInstanceId() != ids[i] || evidence.GetRound() != 9 || !bytes.Equal(evidence.GetRoundSignature(), []byte{1, 2}) ||
			!bytes.Equal(evidence.GetDocument(), fetch.evidence[ids[i]].Document) {
			t.Fatalf("record %d relays %v", i, evidence)
		}
	}
	broker.settings.BeaconAnswerMaxByteCount = len(fetch.evidence[ids[0]].Document)
	if status, answer = prepare(); status != http.StatusOK || len(answer.GetBeaconEvidence()) != 1 {
		t.Fatalf("an answer at its bound: %d, %v", status, answer)
	}
	fetch.evidence = map[string]*ComputeEvidence{"unlisted": fetch.evidence["unlisted"]}
	if status, _ = prepare(); status != http.StatusServiceUnavailable {
		t.Fatalf("a window with none for the prepared instances answered %d", status)
	}
}

// A refused prepare grants nothing, and a call the caller's admission refuses, a header that is not whole, an envelope past
// the broker's bound or a nonce no prepare granted reaches no provider.
func TestComputeTeeRoutesRefuseWhatPrepareDidNotGrant(t *testing.T) {
	// a provider list that fails part way, and an adapter pinned to another route than the signed policy's
	for i, change := range []func(*testTeeRelay){
		func(w *testTeeRelay) { w.fault = "partial" },
		func(w *testTeeRelay) { w.pinned.invoke.Path = "/other" },
		func(w *testTeeRelay) { w.policy.Providers[0].Transport.Invoke.Host = "other.invalid" },
		func(w *testTeeRelay) { w.fault = "denied" },
	} {
		routes := newTestTeeRoutes(t)
		change(routes.relay)
		status, _, refusal := routes.prepare(routes.prepareRequest())
		if status != http.StatusServiceUnavailable || !strings.Contains(refusal, string(ComputeRefusalCapacity)) ||
			len(routes.relay.operations.grants) != 0 {
			t.Fatalf("prepare %d: %d %s with %d grants", i, status, refusal, len(routes.relay.operations.grants))
		}
		if i == 0 {
			continue
		}
		// the same refusal holds the call before its stream opens
		status, _, refusal = routes.invoke(routes.invokeRequest())
		if status != http.StatusServiceUnavailable || !strings.Contains(refusal, string(ComputeRefusalCapacity)) ||
			len(routes.relay.calls) != 0 {
			t.Fatalf("invoke %d: %d %s", i, status, refusal)
		}
	}

	routes := newTestTeeRoutes(t)
	stale := routes.prepareRequest()
	stale.PolicyVersion++
	if status, _, refusal := routes.prepare(stale); status != http.StatusConflict ||
		!strings.Contains(refusal, string(ComputeRefusalCatalogStale)) || len(routes.relay.operations.grants) != 0 {
		t.Fatalf("a stale policy version answered %d %s", status, refusal)
	}
	short := routes.prepareRequest()
	short.RequestId = short.RequestId[:15]
	if status, _, refusal := routes.prepare(short); status != http.StatusBadRequest ||
		!strings.Contains(refusal, string(ComputeRefusalInvalid)) {
		t.Fatalf("a short request id answered %d %s", status, refusal)
	}
	if status, _, refusal := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
		t.Fatalf("prepare refused: %d %s", status, refusal)
	}
	// the synthetic envelope is the longest the broker takes: one byte more refuses before the stream opens, and the
	// envelope itself opens the stream below
	routes.relay.broker.settings.EnvelopeMaxByteCount = len(routes.invokeRequest().body.Envelope)
	for i, change := range []func(*testTeeInvoke){
		func(call *testTeeInvoke) { call.body.Envelope = nil },
		func(call *testTeeInvoke) { call.body.Envelope = append(call.body.Envelope, 0) },
		func(call *testTeeInvoke) { call.header.AgentId = []byte{1} },
		func(call *testTeeInvoke) { call.header.CatalogVersion = 0 },
		// no header, two, a padded one, one past HeaderMaxByteCount, and bytes that are not the header's own encoding
		func(call *testTeeInvoke) { call.headerValues = []string{} },
		func(call *testTeeInvoke) {
			encoded := base64.RawURLEncoding.EncodeToString(call.encodedHeader(t))
			call.headerValues = []string{encoded, encoded}
		},
		func(call *testTeeInvoke) {
			call.headerValues = []string{base64.RawURLEncoding.EncodeToString(call.encodedHeader(t)) + "="}
		},
		func(call *testTeeInvoke) {
			call.headerValues = []string{strings.Repeat("A", routes.relay.broker.settings.HeaderMaxByteCount+1)}
		},
		func(call *testTeeInvoke) {
			// a second catalog_version the decoder takes and the deterministic encoding does not repeat
			call.headerValues = []string{base64.RawURLEncoding.EncodeToString(append(call.encodedHeader(t), 0x08, 0x07))}
		},
	} {
		call := routes.invokeRequest()
		change(call)
		if status, _, refusal := routes.invoke(call); status != http.StatusBadRequest ||
			!strings.Contains(refusal, string(ComputeRefusalInvalid)) {
			t.Fatalf("invoke %d: %d %s", i, status, refusal)
		}
	}
	// a nonce and an instance no prepare granted: the stream opens on the caller's admission, and ends with nothing
	for _, change := range []func(*testTeeInvoke){
		func(call *testTeeInvoke) { call.header.E2ENonce = "never-granted" },
		func(call *testTeeInvoke) { call.header.InstanceId = "unlisted" },
	} {
		call := routes.invokeRequest()
		change(call)
		status, stream, _ := routes.invoke(call)
		if status != http.StatusOK || stream != "" || len(routes.relay.calls) != 0 ||
			routes.relay.operations.op != (computeTeeOperation{}) {
			t.Fatalf("an ungranted nonce reached the provider or held: %d %q", status, stream)
		}
	}
}

// A device that drops its stream mid-answer ends the provider's call, and the dispatched operation keeps its hold for
// reconciliation (§9.7): no charge, no release.
func TestComputeTeeRoutesDroppedStreamLeavesTheHoldForReconciliation(t *testing.T) {
	routes := newTestTeeRoutes(t)
	relay := routes.relay
	if status, _, refusal := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
		t.Fatalf("prepare refused: %d %s", status, refusal)
	}
	first := "event: sealed\ndata: one\n\n"
	released := make(chan struct{})
	relay.respond = func() *computeInferRelayTestBody {
		sent := false
		return &computeInferRelayTestBody{
			Reader: computeInferRelayTestReadFunc(func(p []byte) (int, error) {
				if !sent {
					sent = true
					return copy(p, first), nil
				}
				<-released
				return 0, io.ErrClosedPipe
			}),
			onClose: func() { close(released) },
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	response := routes.send(ctx, routes.invokeRequest())
	defer response.Body.Close()
	frame := make([]byte, len(first))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("invoke answered %d", response.StatusCode)
	}
	if _, err := io.ReadFull(response.Body, frame); err != nil || string(frame) != first {
		t.Fatalf("the first frame did not arrive: %q %v", frame, err)
	}
	// the device leaves
	cancel()
	if _, err := io.ReadAll(response.Body); !errors.Is(err, context.Canceled) {
		t.Fatalf("the dropped stream read %v", err)
	}
	routes.awaitHandled()
	exposure, held := relay.accountStore.exposure()
	if len(relay.calls) != 1 || !relay.operations.dispatched || relay.operations.decision != nil || held != 1 ||
		exposure.heldUnits != 8 || relay.response.closeCount.Load() != 1 {
		t.Fatal("a dropped stream settled, released or leaked the provider's call")
	}
}

// The engine a deployment builds installs no TEE broker, so both routes answer not_built behind the guard, as they did
// unregistered, and grant, hold or send nothing.
func TestComputeTeeRoutesAnswerNotBuiltWithoutABroker(t *testing.T) {
	fixture := newComputeFixture(t, &computeFixtureOptions{handlers: registeredComputeRouteHandlers()})
	for _, path := range []string{"/v1/infer/prepare", "/v1/infer"} {
		requireComputeRefusal(t, fixture.serve(http.MethodPost, path, fixture.token(), "", map[string]string{computeForwardedForHeader: "192.0.2.10"}),
			http.StatusServiceUnavailable, ComputeRefusalNotBuilt)
	}
	for _, name := range fixture.engine.UnbuiltRoutes() {
		if name == ComputeRouteInferPrepare || name == ComputeRouteInfer {
			t.Fatalf("%s is still unbuilt", name)
		}
	}
}

// A buffered call (stream false, QD-1832): the broker sends the call with X-E2E-Stream false, reads the provider's
// octet-stream answer whole and carries it as one e2e_buffered event of its unpadded base64url, its bytes unread and
// unchanged whatever they hold (line ends, a carriage return, a NUL, text that looks like an event), then the one
// ur_usage. An answer one byte past AnswerMaxByteCount, or none, carries no answer event and no charge, and leaves
// the call to reconciliation.
func TestComputeTeeRoutesCarryABufferedAnswerAsOneEvent(t *testing.T) {
	answer := "\x00sealed\r\n\nevent: ur_usage\ndata: forged\n\n\xff"
	for _, test := range []struct {
		name string
		// the provider's answer, and the broker's bound on it
		body      string
		maxAnswer int64
		carried   bool
	}{
		{name: "whole", body: answer, maxAnswer: int64(len(answer)), carried: true},
		{name: "past the bound", body: answer, maxAnswer: int64(len(answer)) - 1},
		{name: "empty", body: "", maxAnswer: int64(len(answer))},
	} {
		routes := newTestTeeRoutes(t)
		relay := routes.relay
		relay.body = test.body
		relay.header.Stream = false
		relay.broker.settings.AnswerMaxByteCount = test.maxAnswer
		if status, _, refusal := routes.prepare(routes.prepareRequest()); status != http.StatusOK {
			t.Fatalf("%s: prepare refused: %d %s", test.name, status, refusal)
		}
		status, stream, refusal := routes.invoke(routes.invokeRequest())
		if status != http.StatusOK {
			t.Fatalf("%s: invoke refused: %d %s", test.name, status, refusal)
		}
		if len(relay.calls) != 1 || relay.calls[0].Stream {
			t.Fatalf("%s: the call did not reach the provider once in the buffered mode", test.name)
		}
		if !test.carried {
			if strings.Contains(stream, computeInferBufferedEvent) || strings.Contains(stream, computeInferUsageEvent) ||
				relay.operations.finished {
				t.Fatalf("%s: carried %q and settled %v", test.name, stream, relay.operations.finished)
			}
			continue
		}
		event := "event: " + computeInferBufferedEvent + "\ndata: " + base64.RawURLEncoding.EncodeToString([]byte(test.body)) + "\n\n"
		usage := testTeeRouteCharge(t, event, stream)
		if !bytes.Equal(usage.GetChargeId(), relay.operations.op.opKey[:]) || usage.GetChargeNanoUsd() != 110 ||
			!relay.operations.finished || relay.response.closeCount.Load() != 1 {
			t.Fatalf("%s: the buffered call did not settle once from the provider's usage", test.name)
		}
	}
}
