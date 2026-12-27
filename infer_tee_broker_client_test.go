//go:build !ios_extension && !sidecar_http && !js

// The device's client of the broker's TEE routes (infer_tee_broker_client.go) against a stand-in of the routes' wire
// over TLS: prepare's request and answer, invoke's one request with its Ur-Compute-Infer header, the stream read back
// to the answer and the charge, every refusal and broken stream; and the TEE path through the router on the registered
// Chutes half with this client as its broker, the stand-in relaying to the synthetic Chutes instance as the broker's
// routes do (computeservice's broker_tee_routes.go and broker_infer_relay.go, whose own tests hold the broker's side of
// the same wire).

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The catalog version the stand-in catalog holds.
const testTeeClientCatalogVersion = 7

// A remote catalog that asks under one version, recording how often.
type testTeeCatalogVersions struct {
	version uint64

	stateLock sync.Mutex
	asks      int
}

// See inferTeeCatalogVersions.
func (self *testTeeCatalogVersions) WithVersion(ctx context.Context, ask func(version uint64) error) error {
	self.stateLock.Lock()
	self.asks += 1
	self.stateLock.Unlock()
	return ask(self.version)
}

// A client of broker's routes over a test compute client, on clock.
func newTestTeeBrokerClient(t *testing.T, broker *testComputeBroker, credentials *testComputeCredentials, settings *InferSettings, clock Clock) *inferComputeTeeBroker {
	t.Helper()
	if settings == nil {
		settings = DefaultInferSettings()
	}
	client := newTestComputeServiceClient(t, broker, credentials, settings, clock)
	catalog := &testTeeCatalogVersions{version: testTeeClientCatalogVersion}
	teeBroker, err := newInferComputeTeeBroker(&inferComputeTeeBrokerArgs{
		Settings: settings,
		Client:   func() (*ComputeServiceClient, error) { return client, nil },
		Catalog:  func() (inferTeeCatalogVersions, error) { return catalog, nil },
		Clock:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return teeBroker
}

// One SSE event as the broker writes it.
func testTeeSseEvent(event string, data string) string {
	return "event: " + event + "\ndata: " + data + "\n\n"
}

// The ur_usage event for usage.
func testTeeUsageEvent(t *testing.T, usage *protocol.InferInvokeUsage) string {
	t.Helper()
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(usage)
	if err != nil {
		t.Fatal(err)
	}
	return testTeeSseEvent(inferTeeUsageEvent, base64.RawURLEncoding.EncodeToString(encoded))
}

// Writes stream as the broker's open TEE stream.
func testTeeWriteStream(writer http.ResponseWriter, stream string) {
	writer.Header().Set("Content-Type", inferTeeEventStreamContentType)
	writer.WriteHeader(http.StatusOK)
	writer.Write([]byte(stream))
}

// A sealed call for the client, to the route given.
func testTeeClientInvoke(stream bool) *inferTeeInvokeRequest {
	agentId := Id{0xa9}
	return &inferTeeInvokeRequest{
		Name:            "chutes-synth-27b-off",
		RequestId:       Id{0x51},
		CatalogVersion:  testTeeClientCatalogVersion,
		PolicyVersion:   3,
		Provider:        inferChutesProvider,
		ProviderModelId: "chute-0001",
		InstanceId:      "instance-1",
		Nonce:           "nonce-1",
		MaxInputTokens:  1000,
		MaxOutputTokens: 200,
		AgentId:         &agentId,
		Stream:          stream,
		Method:          http.MethodPost,
		Route:           ComputePolicyTeeEndpoint{Host: "api.chutes.test", Path: InferChutesInvokePath},
		Headers:         []string{"x-chute-id", "x-instance-id", "x-e2e-nonce", "x-e2e-stream"},
		Envelope:        []byte{0x01, 0x02, 0x03},
	}
}

// The usage the broker books for a call of request.
func testTeeClientUsage(request *inferTeeInvokeRequest) *protocol.InferInvokeUsage {
	return &protocol.InferInvokeUsage{
		RequestId:      request.RequestId.Bytes(),
		ChargeId:       testTeeChargeId.Bytes(),
		Usage:          &protocol.InferSettleUsage{InputTokens: 100, OutputTokens: 20, CachedTokens: 30, ReasoningTokens: 5},
		ChargeNanoUsd:  1234,
		CatalogVersion: request.CatalogVersion,
	}
}

// Prepare asks the broker's route with the selection's names alone, under the catalog's version, the call's request id,
// its paying agent and the policy's version, and reads the answer on the device's clock at its arrival, with the
// version it was asked under.
func TestTeeBrokerClientPreparesUnderTheCatalogVersion(t *testing.T) {
	clock := newTestEnvelopeClock()
	lifetime := 45 * time.Second
	broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		testComputeAnswer(writer, &protocol.InferPrepareAnswer{
			Instances: []*protocol.InferPreparedInstance{
				{InstanceId: "instance-1", E2EPublicKey: []byte{1, 2}, Nonces: []string{"nonce-1", "nonce-2"}, LoadHintMilli: 1500},
				{InstanceId: "instance-2", E2EPublicKey: []byte{3}, Nonces: []string{"nonce-3"}},
			},
			NonceLifetimeMs: uint64(lifetime / time.Millisecond),
			NonceAuthority:  protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_DEVICE,
		}, clock.Now())
	})
	client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, nil, clock)
	agentId := Id{0xa9}
	answer, err := client.Prepare(context.Background(), &inferTeePrepareRequest{
		Name:            "chutes-synth-27b-off",
		RequestId:       Id{0x51},
		PolicyVersion:   3,
		Provider:        inferChutesProvider,
		ProviderModelId: "chute-0001",
		InstanceList:    ComputePolicyTeeEndpoint{Host: "api.chutes.test", Path: "/e2e/instances/chute-0001"},
		AgentId:         &agentId,
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := broker.seen()
	if len(seen) != 1 || seen[0].method != http.MethodPost || seen[0].path != inferTeePreparePath ||
		seen[0].authorization != "Bearer token-1" || seen[0].dpop == "" || seen[0].contentType != computeServiceProtobufContentType {
		t.Fatalf("prepare sent %+v", seen)
	}
	sent := &protocol.InferPrepareRequest{}
	if err := proto.Unmarshal(seen[0].body, sent); err != nil {
		t.Fatal(err)
	}
	if sent.GetCatalogVersion() != testTeeClientCatalogVersion || sent.GetModel() != "chutes-synth-27b-off" ||
		!bytes.Equal(sent.GetRequestId(), (&Id{0x51}).Bytes()) || !bytes.Equal(sent.GetAgentId(), agentId.Bytes()) ||
		sent.GetPolicyVersion() != 3 {
		t.Fatalf("prepare asked %v", sent)
	}
	if answer.CatalogVersion != testTeeClientCatalogVersion || answer.NonceAuthority != inferTeeNonceAuthorityDevice ||
		!answer.NoncesExpire.Equal(clock.Now().Add(lifetime)) || len(answer.Instances) != 2 ||
		answer.Instances[0].InstanceId != "instance-1" || answer.Instances[0].LoadHint != 1.5 ||
		!slices.Equal(answer.Instances[0].Nonces, []string{"nonce-1", "nonce-2"}) {
		t.Fatalf("prepare answered %+v", answer)
	}

	// without an agent the request names none
	if _, err := client.Prepare(context.Background(), &inferTeePrepareRequest{Name: "chutes-synth-27b-off", RequestId: Id{0x52}, PolicyVersion: 3}); err != nil {
		t.Fatal(err)
	}
	sent = &protocol.InferPrepareRequest{}
	if err := proto.Unmarshal(broker.seen()[1].body, sent); err != nil || len(sent.GetAgentId()) != 0 {
		t.Fatalf("a call without an agent named %x", sent.GetAgentId())
	}
	if sent.GetNonceAuthority() != protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_UNSPECIFIED {
		t.Fatalf("a prepare that asks for no evidence named the authority %s", sent.GetNonceAuthority())
	}
}

// A prepare that asks for the broker's beacon evidence says so on the wire, and reads an answer as large as the
// evidence a device takes, past the bound of every other compute answer; the one that asks for none does not.
func TestTeeBrokerClientAsksForBeaconEvidence(t *testing.T) {
	clock := newTestEnvelopeClock()
	settings := DefaultInferSettings()
	document := bytes.Repeat([]byte{7}, settings.ComputeServiceAnswerMaxByteCount+1)
	broker := newTestComputeBroker(t, func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		testComputeAnswer(writer, &protocol.InferPrepareAnswer{
			NonceLifetimeMs: 1000,
			NonceAuthority:  protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON,
			BeaconEvidence:  []*protocol.InferBeaconEvidence{{InstanceId: "instance-1", Round: 9, RoundSignature: []byte{1}, Document: document}},
		}, clock.Now())
	})
	client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, nil, clock)
	request := &inferTeePrepareRequest{Name: "chutes-synth-27b-off", RequestId: Id{0x51}, PolicyVersion: 3, NonceAuthority: inferTeeNonceAuthorityBeacon}
	answer, err := client.Prepare(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if answer.NonceAuthority != inferTeeNonceAuthorityBeacon || len(answer.Beacon) != 1 || !bytes.Equal(answer.Beacon[0].Document, document) {
		t.Fatalf("prepare answered %d records under %q", len(answer.Beacon), answer.NonceAuthority)
	}
	sent := &protocol.InferPrepareRequest{}
	if err := proto.Unmarshal(broker.seen()[0].body, sent); err != nil ||
		sent.GetNonceAuthority() != protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_BEACON {
		t.Fatalf("prepare asked %v: %v", sent, err)
	}
	request.NonceAuthority = inferTeeNonceAuthorityDevice
	if _, err := client.Prepare(context.Background(), request); err == nil {
		t.Fatal("a prepare that asked for no evidence read an answer past the compute answer's bound")
	}
}

// A buffered call's invoke is one request carrying the call's header in Ur-Compute-Infer, unpadded base64url of its
// deterministic encoding, and the envelope as its body; the stream's keep-alives are dropped, its one e2e_buffered event
// is the answer's body byte for byte whatever bytes it holds, and its ur_usage the charge, ready once the body ends.
func TestTeeBrokerClientUnwrapsTheBufferedAnswerAndItsCharge(t *testing.T) {
	request := testTeeClientInvoke(false)
	answer := "\x00a sealed\r\nanswer\n\nevent: ur_usage\n\xff"
	broker := newTestComputeBroker(t, func(index int, seen *testComputeRequest, writer http.ResponseWriter) {
		testTeeWriteStream(writer, ":\n\n"+testTeeSseEvent(inferTeeBufferedEvent, base64.RawURLEncoding.EncodeToString([]byte(answer)))+
			":\n\n"+testTeeUsageEvent(t, testTeeClientUsage(request)))
	})
	client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, nil, newTestEnvelopeClock())
	relayed, err := client.Invoke(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if relayed.Charge() != nil {
		t.Fatal("a charge before the answer was read")
	}
	body, err := io.ReadAll(relayed.Body)
	if err != nil || string(body) != answer {
		t.Fatalf("the answer read %q, %v", body, err)
	}
	relayed.Body.Close()
	if relayed.StatusCode != http.StatusOK || relayed.Method != http.MethodPost || relayed.Route != request.Route {
		t.Fatalf("relayed %d %s %v", relayed.StatusCode, relayed.Method, relayed.Route)
	}
	charge := relayed.Charge()
	if charge == nil || charge.ChargeId != testTeeChargeId || charge.Usage.InputTokens != 100 || charge.Usage.OutputTokens != 20 ||
		charge.Usage.CachedTokens != 30 || charge.Usage.ReasoningTokens != 5 || charge.Usage.ChargeNanoUsd != 1234 ||
		charge.Usage.ProviderChargeNanoUsd != 1234 || charge.Usage.CoveredNanoUsd != 0 {
		t.Fatalf("the charge read %+v", charge)
	}

	seen := broker.seen()
	if len(seen) != 1 || seen[0].path != inferTeeInvokePath || seen[0].authorization != "Bearer token-1" || seen[0].dpop == "" {
		t.Fatalf("invoke sent %+v", seen)
	}
	sentBody := &protocol.InferInvokeRequest{}
	if err := proto.Unmarshal(seen[0].body, sentBody); err != nil || !bytes.Equal(sentBody.GetEnvelope(), request.Envelope) {
		t.Fatal("the envelope was not the body")
	}
	values := seen[0].header.Values(inferTeeInvokeHeaderName)
	if len(values) != 1 {
		t.Fatalf("invoke sent %d Ur-Compute-Infer values", len(values))
	}
	encoded, err := base64.RawURLEncoding.Strict().DecodeString(values[0])
	sentHeader := &protocol.ComputeInferHeader{}
	if err != nil || proto.Unmarshal(encoded, sentHeader) != nil {
		t.Fatalf("the header %q does not decode", values[0])
	}
	canonical, _ := proto.MarshalOptions{Deterministic: true}.Marshal(sentHeader)
	if !bytes.Equal(canonical, encoded) || sentHeader.GetCatalogVersion() != testTeeClientCatalogVersion ||
		sentHeader.GetModel() != request.Name || sentHeader.GetInstanceId() != request.InstanceId ||
		sentHeader.GetE2ENonce() != request.Nonce || sentHeader.GetMaxInputTokens() != 1000 || sentHeader.GetMaxOutputTokens() != 200 ||
		!bytes.Equal(sentHeader.GetRequestId(), request.RequestId.Bytes()) || !bytes.Equal(sentHeader.GetAgentId(), request.AgentId.Bytes()) ||
		sentHeader.GetStream() {
		t.Fatalf("the header carried %v", sentHeader)
	}
}

// A streamed call's provider frames reach the body byte for byte, without the broker's keep-alives or its charge.
func TestTeeBrokerClientRelaysAStreamedCallsFrames(t *testing.T) {
	request := testTeeClientInvoke(true)
	frames := "event: e2e_init\ndata: one\n\n" + "data: two\ndata: three\n\n"
	broker := newTestComputeBroker(t, func(index int, seen *testComputeRequest, writer http.ResponseWriter) {
		testTeeWriteStream(writer, ":\n\nevent: e2e_init\ndata: one\n\n:\n\ndata: two\ndata: three\n\n"+testTeeUsageEvent(t, testTeeClientUsage(request)))
	})
	client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, nil, newTestEnvelopeClock())
	relayed, err := client.Invoke(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer relayed.Body.Close()
	body, err := io.ReadAll(relayed.Body)
	if err != nil || string(body) != frames {
		t.Fatalf("the frames read %q, %v", body, err)
	}
	if charge := relayed.Charge(); charge == nil || charge.Usage.ChargeNanoUsd != 1234 {
		t.Fatalf("the charge read %+v", charge)
	}
}

// A provider's refusal reaches the path as its status, with no answer and no charge, behind any keep-alives, for a
// buffered call and a streamed one: a 429 there is what moves a call to its run's second instance.
func TestTeeBrokerClientReadsTheProvidersRefusal(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			broker := newTestComputeBroker(t, func(index int, seen *testComputeRequest, writer http.ResponseWriter) {
				testTeeWriteStream(writer, ":\n\n:\n\n"+testTeeSseEvent(inferTeeStatusEvent, strconv.Itoa(status))+":\n\n")
			})
			client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, nil, newTestEnvelopeClock())
			relayed, err := client.Invoke(context.Background(), testTeeClientInvoke(stream))
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(relayed.Body)
			relayed.Body.Close()
			if relayed.StatusCode != status || err != nil || len(body) != 0 || relayed.Charge() != nil {
				t.Fatalf("a refusal with %d read %d, %q, %v, %v", status, relayed.StatusCode, body, err, relayed.Charge())
			}
		}
	}
}

// A stream that breaks the wire fails the body's read, never a clean end: data after the charge, a second answer event,
// a provider frame in a buffered call, an answer event in a streamed one, a frame past RelayFrameMaxByteCount, an
// answer past RelayAnswerMaxByteCount, a carriage return, a frame cut short, and an answer that does not decode.
func TestTeeBrokerClientFailsABrokenStream(t *testing.T) {
	settings := DefaultInferSettings()
	tee := *settings.Tee
	tee.RelayFrameMaxByteCount = 64
	tee.RelayAnswerMaxByteCount = 32
	settings.Tee = &tee
	buffered := func(answer string) string {
		return testTeeSseEvent(inferTeeBufferedEvent, base64.RawURLEncoding.EncodeToString([]byte(answer)))
	}
	for _, test := range []struct {
		name   string
		stream bool
		body   func(usage string) string
	}{
		{name: "data after the charge", body: func(usage string) string { return buffered("answer") + usage + ":\n\ndata: x\n\n" }},
		{name: "a second charge", body: func(usage string) string { return buffered("answer") + usage + usage }},
		{name: "a second answer", body: func(usage string) string { return buffered("one") + buffered("two") + usage }},
		{name: "a provider frame in a buffered call", body: func(usage string) string { return "data: plain\n\n" + usage }},
		{name: "an answer event in a streamed call", stream: true, body: func(usage string) string { return buffered("answer") + usage }},
		{name: "a frame past its bound", stream: true, body: func(usage string) string {
			return "data: " + strings.Repeat("x", 64) + "\n\n" + usage
		}},
		{name: "a streamed answer past its bound", stream: true, body: func(usage string) string {
			return "data: " + strings.Repeat("x", 20) + "\n\n" + "data: " + strings.Repeat("y", 20) + "\n\n" + usage
		}},
		{name: "a buffered answer past its bound", body: func(usage string) string { return buffered(strings.Repeat("z", 33)) + usage }},
		{name: "a carriage return", stream: true, body: func(usage string) string { return "data: x\r\n\r\n" + usage }},
		{name: "a frame cut short", body: func(usage string) string { return buffered("answer") + "event: ur_usage\ndata: " }},
		{name: "an answer that does not decode", body: func(usage string) string { return testTeeSseEvent(inferTeeBufferedEvent, "not base64!") + usage }},
		{name: "an empty answer", body: func(usage string) string { return testTeeSseEvent(inferTeeBufferedEvent, "") + usage }},
		{name: "a status after an answer", body: func(usage string) string { return buffered("answer") + testTeeSseEvent(inferTeeStatusEvent, "429") }},
		{name: "a status after a frame", stream: true, body: func(usage string) string { return "data: x\n\n" + testTeeSseEvent(inferTeeStatusEvent, "429") }},
		{name: "a status before an answer", body: func(usage string) string { return testTeeSseEvent(inferTeeStatusEvent, "429") + buffered("answer") }},
		{name: "a status before a charge", body: func(usage string) string { return testTeeSseEvent(inferTeeStatusEvent, "429") + usage }},
		{name: "a status of 200", body: func(usage string) string { return testTeeSseEvent(inferTeeStatusEvent, "200") }},
		{name: "a status that is no number", body: func(usage string) string { return testTeeSseEvent(inferTeeStatusEvent, "busy") }},
		{name: "a status written another way", body: func(usage string) string { return testTeeSseEvent(inferTeeStatusEvent, "+429") }},
	} {
		request := testTeeClientInvoke(test.stream)
		usage := testTeeUsageEvent(t, testTeeClientUsage(request))
		broker := newTestComputeBroker(t, func(index int, seen *testComputeRequest, writer http.ResponseWriter) {
			testTeeWriteStream(writer, test.body(usage))
		})
		client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, settings, newTestEnvelopeClock())
		relayed, err := client.Invoke(context.Background(), request)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if _, err := io.ReadAll(relayed.Body); err == nil {
			t.Fatalf("%s: the body read to a clean end", test.name)
		}
		relayed.Body.Close()
	}
}

// A broker that gives no sign of life ends the call as a broken stream does, with what came of the answer kept: before
// it opens its stream, and in the middle of one. Its keep-alive is a sign of life, so an answer the provider takes its
// time over goes on, and so does one whose reader is slow. The caller's own end is told as that.
func TestTeeBrokerClientEndsASilentStream(t *testing.T) {
	for _, test := range []testTeeSilentStream{
		{name: "before the stream"},
		{name: "before the answer", opens: true},
		{name: "in the answer", opens: true, answers: true},
		{name: "after keep-alives", opens: true, answers: true, keepAliveCount: 4},
		{name: "keep-alives, then the end", opens: true, answers: true, keepAliveCount: 4, ends: true},
		{name: "a slow reader", opens: true, answers: true, ends: true, isSlow: true},
		{name: "a caller that leaves", opens: true, answers: true, leaves: true},
	} {
		t.Log(test.name)
		test.check(t)
	}
}

// One call of TestTeeBrokerClientEndsASilentStream.
type testTeeSilentStream struct {
	name string
	// what the broker does: opens its stream, writes the answer, and keeps it alive so many times, each time after half
	// of what the client waits
	opens, answers bool
	keepAliveCount int
	// whether its stream then ends with the charge, or goes silent
	ends bool
	// whether the reader takes twice what the client waits before it reads, and whether the caller leaves
	isSlow, leaves bool
}

// Makes the call, the clock moved on by the broker alone while the client waits for it.
func (self *testTeeSilentStream) check(t *testing.T) {
	t.Helper()
	const answer = "data: one\n\n"
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(30*time.Second))
	defer cancel()
	clock := newHarnessTestClock()
	settings := DefaultInferSettings()
	idle := settings.Tee.RelayIdleTimeout
	request := testTeeClientInvoke(true)
	usage := testTeeUsageEvent(t, testTeeClientUsage(request))
	broker := newTestComputeBroker(t, func(index int, seen *testComputeRequest, writer http.ResponseWriter) {
		// moves the clock on once the client waits for what comes next, which it hasn't done for any time yet
		pass := func(by time.Duration) {
			if clock.AwaitTimerAt(ctx, clock.Now().Add(idle)) == nil {
				clock.Advance(by)
			}
		}
		if self.opens {
			pass(time.Second)
			testTeeWriteStream(writer, "")
			writer.(http.Flusher).Flush()
		}
		if self.answers {
			pass(time.Second)
			io.WriteString(writer, answer)
			writer.(http.Flusher).Flush()
		}
		for range self.keepAliveCount {
			pass(idle / 2)
			writer.Write(inferTeeKeepAlive)
			writer.(http.Flusher).Flush()
		}
		if self.ends {
			io.WriteString(writer, usage)
			return
		}
		pass(idle)
		<-ctx.Done()
	})
	client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, settings, clock)
	callerCtx, leave := context.WithCancel(ctx)
	defer leave()
	relayed, err := client.Invoke(callerCtx, request)
	if !self.opens {
		if relayed != nil || !errors.Is(err, errInferTeeRelaySilent) || errors.Is(err, context.Canceled) {
			t.Fatalf("a silent broker answered %+v, %v", relayed, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer relayed.Body.Close()
	if self.leaves {
		leave()
	}
	if self.isSlow {
		clock.Advance(2 * idle)
	}
	got, err := io.ReadAll(relayed.Body)
	switch {
	case self.leaves:
		if err == nil || errors.Is(err, errInferTeeRelaySilent) {
			t.Fatalf("a caller that left read %v", err)
		}
	case self.ends:
		if err != nil || string(got) != answer || relayed.Charge() == nil {
			t.Fatalf("the answer read %q, %v", got, err)
		}
	case !errors.Is(err, errInferTeeRelaySilent) || self.answers != (string(got) == answer):
		t.Fatalf("a stream that went silent read %q, %v", got, err)
	}
}

// A ur_usage that does not read as the call's is no charge, and the answer still ends cleanly: another request id or
// catalog version, no charge id, a negative amount, no usage, and data that does not decode.
func TestTeeBrokerClientTakesNoChargeThatIsNotTheCalls(t *testing.T) {
	for i, change := range []func(usage *protocol.InferInvokeUsage) string{
		func(usage *protocol.InferInvokeUsage) string { usage.RequestId = (&Id{0x99}).Bytes(); return "" },
		func(usage *protocol.InferInvokeUsage) string { usage.CatalogVersion += 1; return "" },
		func(usage *protocol.InferInvokeUsage) string { usage.ChargeId = nil; return "" },
		func(usage *protocol.InferInvokeUsage) string { usage.ChargeNanoUsd = -1; return "" },
		func(usage *protocol.InferInvokeUsage) string { usage.Usage = nil; return "" },
		func(usage *protocol.InferInvokeUsage) string { return testTeeSseEvent(inferTeeUsageEvent, "!") },
	} {
		request := testTeeClientInvoke(false)
		usage := testTeeClientUsage(request)
		event := change(usage)
		if event == "" {
			event = testTeeUsageEvent(t, usage)
		}
		broker := newTestComputeBroker(t, func(index int, seen *testComputeRequest, writer http.ResponseWriter) {
			testTeeWriteStream(writer, testTeeSseEvent(inferTeeBufferedEvent, base64.RawURLEncoding.EncodeToString([]byte("answer")))+event)
		})
		client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, nil, newTestEnvelopeClock())
		relayed, err := client.Invoke(context.Background(), request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(relayed.Body)
		relayed.Body.Close()
		if err != nil || string(body) != "answer" || relayed.Charge() != nil {
			t.Fatalf("case %d: read %q, %v, charge %+v", i, body, err, relayed.Charge())
		}
	}
}

// An invoke is sent once whatever the broker answers: a 503 is not sent again, a 401 drops the token for the next call
// and is not sent again, a refusal is the broker's code, and a 200 that is no event stream is refused. A call that is
// not whole is refused before anything is sent.
func TestTeeBrokerClientInvokesOnce(t *testing.T) {
	for _, test := range []struct {
		name   string
		answer func(writer http.ResponseWriter)
		code   string
		forget int
	}{
		{name: "unavailable", answer: func(writer http.ResponseWriter) {
			testComputeRefuse(writer, http.StatusServiceUnavailable, `{"code":"not_built"}`)
		}, code: "not_built"},
		{name: "unauthenticated", answer: func(writer http.ResponseWriter) {
			testComputeRefuse(writer, http.StatusUnauthorized, `{"code":"unauthenticated"}`)
		}, code: "unauthenticated", forget: 1},
		{name: "capacity", answer: func(writer http.ResponseWriter) {
			testComputeRefuse(writer, http.StatusServiceUnavailable, `{"code":"capacity","retry_after_ms":2000}`)
		}, code: "capacity"},
		{name: "invalid", answer: func(writer http.ResponseWriter) {
			testComputeRefuse(writer, http.StatusBadRequest, `{"code":"invalid","reason":"request"}`)
		}, code: "invalid"},
		{name: "no event stream", answer: func(writer http.ResponseWriter) {
			testComputeAnswer(writer, &protocol.InferPrepareAnswer{}, newTestEnvelopeClock().Now())
		}},
	} {
		broker := newTestComputeBroker(t, func(index int, seen *testComputeRequest, writer http.ResponseWriter) {
			test.answer(writer)
		})
		credentials := &testComputeCredentials{tokens: []string{"token-1", "token-2"}}
		client := newTestTeeBrokerClient(t, broker, credentials, nil, newTestEnvelopeClock())
		relayed, err := client.Invoke(context.Background(), testTeeClientInvoke(false))
		if relayed != nil || err == nil || len(broker.seen()) != 1 || credentials.forgotten != test.forget {
			t.Fatalf("%s: %v after %d requests and %d forgets", test.name, err, len(broker.seen()), credentials.forgotten)
		}
		var refusal *ComputeServiceError
		if test.code == "" {
			if !errors.Is(err, ErrComputeServiceAnswer) {
				t.Fatalf("%s: %v", test.name, err)
			}
		} else if !errors.As(err, &refusal) || refusal.Code != test.code {
			t.Fatalf("%s: %v", test.name, err)
		}
	}

	broker := newTestComputeBroker(t, func(index int, seen *testComputeRequest, writer http.ResponseWriter) {
		t.Error("a call that was not whole was sent")
	})
	client := newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, nil, newTestEnvelopeClock())
	for i, change := range []func(request *inferTeeInvokeRequest){
		func(request *inferTeeInvokeRequest) { request.CatalogVersion = 0 },
		func(request *inferTeeInvokeRequest) { request.Envelope = nil },
		func(request *inferTeeInvokeRequest) { request.Nonce = "" },
		func(request *inferTeeInvokeRequest) { request.InstanceId = "" },
		func(request *inferTeeInvokeRequest) { request.RequestId = Id{} },
	} {
		request := testTeeClientInvoke(false)
		change(request)
		if _, err := client.Invoke(context.Background(), request); !errors.Is(err, ErrComputeServiceRequest) {
			t.Fatalf("case %d: %v", i, err)
		}
	}
}

// This build registers the client, and a Sidecar's TEE path constructs over it.
func TestTeeBrokerClientIsRegistered(t *testing.T) {
	if inferTeeBrokerRegistration == nil ||
		reflect.ValueOf(inferTeeBrokerRegistration).Pointer() != reflect.ValueOf(newSidecarInferTeeBroker).Pointer() {
		t.Fatal("the device's client of the broker's TEE routes is not the registered one")
	}
	sidecar := testComputeSidecar()
	broker, ok := newSidecarInferTeeBroker(sidecar, DefaultInferSettings()).(*inferComputeTeeBroker)
	if !ok || broker == nil {
		t.Fatal("no client over a Sidecar")
	}
	if _, err := broker.client(); err == nil {
		t.Fatal("a Sidecar without compute components answered a compute client")
	}
}

// A stand-in of the broker's TEE routes on the wire, relaying to world's synthetic providers through the world's broker
// fake as the broker's routes relay to the provider the signed policy pins: prepare's request and answer, invoke's
// header and body, and the stream back with a keep-alive, a buffered call's one e2e_buffered event, and ur_usage from
// the provider's clear usage. It records what crossed the wire.
type testTeeWireBroker struct {
	world *testTeePathWorld

	stateLock sync.Mutex
	prepares  []*protocol.InferPrepareRequest
	headers   []*protocol.ComputeInferHeader
	bodies    [][]byte
}

// The provider whose model the canonical name is, as the broker's policy names it.
func (self *testTeeWireBroker) provider(name string) *testTeeProvider {
	for _, provider := range self.world.providers {
		if self.world.request(provider.id).Model == name {
			return provider
		}
	}
	return nil
}

// See testComputeBroker's answer.
func (self *testTeeWireBroker) answer(t *testing.T) func(index int, request *testComputeRequest, writer http.ResponseWriter) {
	return func(index int, request *testComputeRequest, writer http.ResponseWriter) {
		self.stateLock.Lock()
		self.bodies = append(self.bodies, request.body)
		self.stateLock.Unlock()
		switch request.path {
		case inferTeePreparePath:
			self.prepare(t, request, writer)
		case inferTeeInvokePath:
			self.invoke(t, request, writer)
		default:
			testComputeRefuse(writer, http.StatusNotFound, `{"code":"not_found"}`)
		}
	}
}

// POST /v1/infer/prepare.
func (self *testTeeWireBroker) prepare(t *testing.T, request *testComputeRequest, writer http.ResponseWriter) {
	wire := &protocol.InferPrepareRequest{}
	if err := proto.Unmarshal(request.body, wire); err != nil {
		testComputeRefuse(writer, http.StatusBadRequest, `{"code":"invalid","reason":"request"}`)
		return
	}
	self.stateLock.Lock()
	self.prepares = append(self.prepares, wire)
	self.stateLock.Unlock()
	provider := self.provider(wire.GetModel())
	requestId, err := IdFromBytes(wire.GetRequestId())
	if provider == nil || err != nil {
		testComputeRefuse(writer, http.StatusBadRequest, `{"code":"invalid","reason":"request"}`)
		return
	}
	list := provider.transport.InstanceList
	list.Path = strings.Replace(list.Path, "{model}", provider.modelId, 1)
	prepared, err := self.world.broker.Prepare(context.Background(), &inferTeePrepareRequest{
		Name: wire.GetModel(), RequestId: requestId, PolicyVersion: wire.GetPolicyVersion(), Provider: provider.id,
		ProviderModelId: provider.modelId, InstanceList: list,
	})
	if err != nil {
		testComputeRefuse(writer, http.StatusServiceUnavailable, `{"code":"capacity"}`)
		return
	}
	now := self.world.chutes.tdx.clock.Now()
	answer := &protocol.InferPrepareAnswer{
		NonceLifetimeMs: uint64(prepared.NoncesExpire.Sub(now) / time.Millisecond),
		NonceAuthority:  protocol.InferNonceAuthority_INFER_NONCE_AUTHORITY_DEVICE,
	}
	for _, instance := range prepared.Instances {
		answer.Instances = append(answer.Instances, &protocol.InferPreparedInstance{
			InstanceId: instance.InstanceId, E2EPublicKey: instance.E2ePublicKey, Nonces: instance.Nonces,
			LoadHintMilli: uint32(instance.LoadHint * inferTeeLoadHintMilli),
		})
	}
	testComputeAnswer(writer, answer, now)
}

// POST /v1/infer.
func (self *testTeeWireBroker) invoke(t *testing.T, request *testComputeRequest, writer http.ResponseWriter) {
	header := &protocol.ComputeInferHeader{}
	encoded, err := base64.RawURLEncoding.Strict().DecodeString(request.header.Get(inferTeeInvokeHeaderName))
	body := &protocol.InferInvokeRequest{}
	if err != nil || proto.Unmarshal(encoded, header) != nil || proto.Unmarshal(request.body, body) != nil {
		testComputeRefuse(writer, http.StatusBadRequest, `{"code":"invalid","reason":"request"}`)
		return
	}
	self.stateLock.Lock()
	self.headers = append(self.headers, header)
	self.stateLock.Unlock()
	provider := self.provider(header.GetModel())
	requestId, err := IdFromBytes(header.GetRequestId())
	if provider == nil || err != nil || header.GetStream() {
		testComputeRefuse(writer, http.StatusBadRequest, `{"code":"invalid","reason":"request"}`)
		return
	}
	relayed, err := self.world.broker.Invoke(context.Background(), &inferTeeInvokeRequest{
		Name: header.GetModel(), RequestId: requestId, CatalogVersion: header.GetCatalogVersion(),
		Provider: provider.id, ProviderModelId: provider.modelId, InstanceId: header.GetInstanceId(),
		Nonce: header.GetE2ENonce(), Stream: header.GetStream(), Method: http.MethodPost,
		Route: provider.transport.Invoke, Headers: provider.transport.InvokeHeaders, Envelope: body.GetEnvelope(),
	})
	if err != nil {
		testComputeRefuse(writer, http.StatusServiceUnavailable, `{"code":"capacity"}`)
		return
	}
	// the stream opens before the provider's answer is read, as the broker's does
	stream := ":\n\n"
	answer, err := io.ReadAll(relayed.Body)
	relayed.Body.Close()
	if err == nil && relayed.StatusCode == http.StatusOK && 0 < len(answer) {
		stream += testTeeSseEvent(inferTeeBufferedEvent, base64.RawURLEncoding.EncodeToString(answer)) + ":\n\n"
		if charge := relayed.Charge(); charge != nil {
			stream += testTeeUsageEvent(t, &protocol.InferInvokeUsage{
				RequestId: header.GetRequestId(), ChargeId: charge.ChargeId.Bytes(),
				Usage: &protocol.InferSettleUsage{InputTokens: charge.Usage.InputTokens, OutputTokens: charge.Usage.OutputTokens,
					CachedTokens: charge.Usage.CachedTokens, ReasoningTokens: charge.Usage.ReasoningTokens},
				ChargeNanoUsd: int64(charge.Usage.ChargeNanoUsd), CatalogVersion: header.GetCatalogVersion(),
			})
		}
	}
	testTeeWriteStream(writer, stream)
}

// A request for the synthetic Chutes model runs through the router on the registered Chutes half with the device's
// client of the broker's routes as the path's broker: prepare and invoke cross the wire as the broker's routes take
// them (the catalog version, the request id, the signed policy's version, the chosen instance and its nonce, the
// buffered mode), the instance opens the sealed body, the buffered answer the stream carries opens under the call's
// envelope with the attestation before the first token, and the usage shown carries the charge the stream's ur_usage
// booked from the provider's clear usage, within the tolerance. Nothing that crossed the wire holds the prompt.
func TestTeePathServesAChutesModelThroughTheBrokerClient(t *testing.T) {
	instance := &testChutesAdapterInstance{}
	wire := &testTeeWireBroker{}
	world := newTestChutesAdapterWorld(t, instance, func(world *testTeePathWorld) {
		wire.world = world
		broker := newTestComputeBroker(t, wire.answer(t))
		world.pathBroker = newTestTeeBrokerClient(t, broker, &testComputeCredentials{tokens: []string{"token-1"}}, world.settings,
			world.chutes.tdx.clock)
	})
	provider := world.provider(inferChutesProvider)
	events, err := world.infer(t, inferChutesProvider)
	if err != nil {
		_, refusals := instance.seen()
		t.Fatalf("%v (the instance refused %v)", err, refusals)
	}
	attestations := testTeeEventsOf(events, InferEventAttestation)
	texts := testTeeEventsOf(events, InferEventText)
	if len(attestations) != 1 || len(texts) == 0 || slices.Index(events, attestations[0]) > slices.Index(events, texts[0]) {
		t.Fatal("the attestation did not come once, before the first token")
	}
	answer := ""
	for _, text := range texts {
		answer += text.Text
	}
	if answer != strings.Join(provider.answer, "") {
		t.Fatalf("answered %q", answer)
	}

	wire.stateLock.Lock()
	prepares, headers, bodies := slices.Clone(wire.prepares), slices.Clone(wire.headers), slices.Clone(wire.bodies)
	wire.stateLock.Unlock()
	if len(prepares) != 1 || len(headers) != 1 {
		t.Fatalf("%d prepares and %d invokes crossed the wire", len(prepares), len(headers))
	}
	prepare, header := prepares[0], headers[0]
	if prepare.GetModel() != testChutesAdapterName || prepare.GetCatalogVersion() != testTeeClientCatalogVersion ||
		prepare.GetPolicyVersion() != world.policy.Version || len(prepare.GetRequestId()) != 16 || len(prepare.GetAgentId()) != 0 {
		t.Fatalf("prepare asked %v", prepare)
	}
	chosen := provider.instance(header.GetInstanceId())
	if chosen == nil || header.GetModel() != testChutesAdapterName || header.GetCatalogVersion() != testTeeClientCatalogVersion ||
		!bytes.Equal(header.GetRequestId(), prepare.GetRequestId()) || header.GetStream() || chosen.useNonce(header.GetE2ENonce()) {
		t.Fatalf("invoke carried %v", header)
	}
	for _, body := range bodies {
		if bytes.Contains(body, []byte(testTeePathPrompt)) {
			t.Fatal("the prompt crossed the broker's wire in the clear")
		}
	}
	requests, refusals := instance.seen()
	if len(requests) != 1 || 0 < len(refusals) {
		t.Fatalf("the instance opened %d requests and refused %v", len(requests), refusals)
	}

	usages := testTeeEventsOf(events, InferEventUsage)
	if len(usages) != 1 || usages[0].Usage.InputTokens != provider.sealedUsage.InputTokens ||
		usages[0].Usage.OutputTokens != provider.sealedUsage.OutputTokens ||
		usages[0].Usage.ChargeNanoUsd != (provider.clearUsage.InputTokens+provider.clearUsage.OutputTokens)*1000 {
		t.Fatalf("the usage shown is %+v", usages)
	}
	if endpoints := world.endpointsOf(inferChutesProvider); !slices.Equal(endpoints, []string{"evidence", "instances", "invoke"}) {
		t.Fatalf("the call reached %v", endpoints)
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
	world.watch.Wait()
	if 0 < len(world.watch.Mismatches()) || 0 < len(world.disputes.filed()) {
		t.Fatal("a charge within the tolerance raised charge_mismatch")
	}
}

// The next call can use a prefetched grant only for the same billing agent, under
// its exact catalog version. A different agent can still use the run's instance.
func TestTeePathPrefetchCarriesTheCatalogAndBillingAgent(t *testing.T) {
	wire := &testTeeWireBroker{}
	world := newTestChutesAdapterWorld(t, &testChutesAdapterInstance{}, func(world *testTeePathWorld) {
		wire.world = world
		world.ahead = func(fetch func()) { fetch() }
		world.pathBroker = newTestTeeBrokerClient(t, newTestComputeBroker(t, wire.answer(t)),
			&testComputeCredentials{tokens: []string{"token-1"}}, world.settings, world.chutes.tdx.clock)
	})
	runId, sessionId, firstAgent, nextAgent := NewId(), NewId(), NewId(), NewId()
	var instanceId string
	for index, agent := range []*Id{&firstAgent, &firstAgent, &nextAgent, nil} {
		request := world.request(inferChutesProvider)
		request.RunId, request.AgentId, request.billingAgentId = &runId, &sessionId, agent
		request.affinity = &InferAffinity{RunId: runId}
		call := world.pinCallOf(t, request)
		testTeePinServed(t, "call through the registered transport", call, instanceId)
		instanceId = call.instanceId
		if call.sealedAhead != (index == 1) || call.preparedAhead != 1 {
			t.Fatalf("call %d reused a grant %t and prepared %d ahead", index, call.sealedAhead, call.preparedAhead)
		}
	}
	wire.stateLock.Lock()
	defer wire.stateLock.Unlock()
	if len(wire.prepares) != 7 || len(wire.headers) != 4 {
		t.Fatalf("got %d prepares and %d invokes", len(wire.prepares), len(wire.headers))
	}
	for index, expected := range []Id{firstAgent, firstAgent, nextAgent, sessionId} {
		header := wire.headers[index]
		prepare := wire.prepares[[]int{0, 1, 3, 5}[index]]
		if !bytes.Equal(prepare.GetRequestId(), header.GetRequestId()) || prepare.GetCatalogVersion() != testTeeClientCatalogVersion ||
			header.GetCatalogVersion() != prepare.GetCatalogVersion() || !bytes.Equal(prepare.GetAgentId(), expected.Bytes()) ||
			!bytes.Equal(header.GetAgentId(), expected.Bytes()) {
			t.Fatalf("call %d lost its prepared catalog, request or billing agent", index)
		}
	}
}
