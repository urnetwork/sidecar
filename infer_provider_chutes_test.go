//go:build !ios_extension && !sidecar_http && !js

// Chutes' device half (infer_provider_chutes.go) through the TEE path's normal entry, the router, over the real checks:
// one signed test policy with one synthetic Chutes deployment on Chutes' documented routes (evidence
// /chutes/{chute_id}/evidence, instances /e2e/instances/{chute_id}, invoke /e2e/invoke) under a .test host, its
// evidence in Chutes' wrapper (attest_chutes_test.go's world: a per-VM certificate under a test VM root the policy pins,
// the attested body RSA-signed), the registered Chutes half and its buffered envelope, and the TEE path's broker fake
// (infer_tee_path_test.go). The synthetic instance opens the request frame as chutes-e2ee-transport 874061f0 describes
// it, with its own ML-KEM-768 key and Go's primitives, and answers one chat.completion sealed to the request's response
// key; it is a fixture of the published format, not a provider capture, so interoperability with Chutes' live API stays
// unconfirmed.

package sidecar

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// The synthetic deployment: the chute the test policy pins, Chutes' documented routes under a .test host, and the
// host its plain API answers on.
const (
	testChutesAdapterChuteId   = "chute-adapter-0001"
	testChutesAdapterHost      = "api.chutes.test"
	testChutesAdapterPlainHost = "llm.chutes.test"
	testChutesAdapterName      = inferChutesProvider + "-" + testTeePathModel + "-off"
)

// One synthetic Chutes instance's invoke route, with the ways it can misbehave.
type testChutesAdapterInstance struct {
	// the model its answer names; empty names the pinned chute
	model string
	// the label its answer is sealed under; empty seals under Chutes' response label
	label string
	// seal the answer to a key of its own, not the request's response key
	otherKey bool
	// changes the sealed answer frame before it is written
	tamper func(frame []byte) []byte

	stateLock sync.Mutex
	// each request it opened, its fields as read
	requests []map[string]json.RawMessage
	// why it refused a request, where it did
	refusals []string
}

// The requests it opened and the refusals it gave.
func (self *testChutesAdapterInstance) seen() ([]map[string]json.RawMessage, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests), slices.Clone(self.refusals)
}

// Refuses a request, saying why.
func (self *testChutesAdapterInstance) refuse(writer http.ResponseWriter, status int, why string) {
	self.stateLock.Lock()
	self.refusals = append(self.refusals, why)
	self.stateLock.Unlock()
	writer.WriteHeader(status)
}

// The frame's AEAD for one direction, as the transport derives it: HKDF-SHA256 of the shared secret, salted by the
// KEM ciphertext's first 16 bytes, under the direction's label, keying ChaCha20-Poly1305.
func testChutesAdapterAead(secret []byte, kemCiphertext []byte, label string) (*testChutesAdapterCipher, error) {
	key, err := hkdf.Key(sha256.New, secret, kemCiphertext[:16], label, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &testChutesAdapterCipher{seal: aead.Seal, open: aead.Open}, nil
}

// One direction's ChaCha20-Poly1305.
type testChutesAdapterCipher struct {
	seal func(dst []byte, nonce []byte, plaintext []byte, additionalData []byte) []byte
	open func(dst []byte, nonce []byte, ciphertext []byte, additionalData []byte) ([]byte, error)
}

// Chutes' invoke route on the instance the headers name: the chute, the instance, its one-use nonce once and the
// buffered mode checked; the request frame opened under the instance's key; the body's fields read; then one
// chat.completion naming the chute, with the provider's answer and its sealed usage, gzipped and sealed to the
// response key the request carried, and its clear usage in the header the broker fake charges from.
func (self *testChutesAdapterInstance) serve(world *testTeePathWorld, writer http.ResponseWriter, request *http.Request, envelope []byte) {
	provider := world.provider(inferChutesProvider)
	instance := provider.instance(request.Header.Get("x-instance-id"))
	switch {
	case request.Method != http.MethodPost || request.Header.Get("x-chute-id") != provider.modelId || instance == nil:
		self.refuse(writer, http.StatusForbidden, "another method, chute or instance")
		return
	case request.Header.Get("x-e2e-stream") != "false":
		self.refuse(writer, http.StatusBadRequest, "not the buffered mode")
		return
	case !instance.useNonce(request.Header.Get("x-e2e-nonce")):
		self.refuse(writer, http.StatusForbidden, "a nonce not handed out, or used")
		return
	case provider.busy[instance.id]:
		writer.WriteHeader(http.StatusTooManyRequests)
		return
	case len(envelope) <= inferChutesFrameOverhead:
		self.refuse(writer, http.StatusBadRequest, "a short frame")
		return
	}
	kemCiphertext := envelope[:mlkem.CiphertextSize768]
	secret, err := instance.key.Decapsulate(kemCiphertext)
	if err != nil {
		self.refuse(writer, http.StatusBadRequest, "a KEM ciphertext that does not decapsulate")
		return
	}
	requestCipher, err := testChutesAdapterAead(secret, kemCiphertext, "e2e-req-v1")
	if err != nil {
		self.refuse(writer, http.StatusInternalServerError, "no request key")
		return
	}
	compressed, err := requestCipher.open(nil, envelope[mlkem.CiphertextSize768:inferChutesFramePrefixSize], envelope[inferChutesFramePrefixSize:], nil)
	if err != nil {
		self.refuse(writer, http.StatusBadRequest, "a frame that does not open")
		return
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		self.refuse(writer, http.StatusBadRequest, "no gzip member")
		return
	}
	plain, err := io.ReadAll(reader)
	if err != nil {
		self.refuse(writer, http.StatusBadRequest, "a gzip member that does not read")
		return
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(plain, &fields); err != nil {
		self.refuse(writer, http.StatusBadRequest, "a body that is not a JSON object")
		return
	}
	responseKeyText := ""
	messages := []*testTeeMessage{}
	if json.Unmarshal(fields["e2e_response_pk"], &responseKeyText) != nil || json.Unmarshal(fields["messages"], &messages) != nil {
		self.refuse(writer, http.StatusBadRequest, "no response key or messages")
		return
	}
	responsePublic, err := base64.StdEncoding.DecodeString(responseKeyText)
	if err != nil {
		self.refuse(writer, http.StatusBadRequest, "a response key that is not base64")
		return
	}
	responseKey, err := mlkem.NewEncapsulationKey768(responsePublic)
	if err != nil {
		self.refuse(writer, http.StatusBadRequest, "a response key that is not ML-KEM-768")
		return
	}
	if string(fields["model"]) != `"`+provider.modelId+`"` || string(fields["stream"]) != "false" || len(messages) == 0 ||
		messages[0].Role != string(InferRoleSystem) || !testTeeSaltLine.MatchString(strings.SplitN(messages[0].Content, "\n", 2)[0]) {
		self.refuse(writer, http.StatusBadRequest, "not the pinned chute's buffered body with its salt line first")
		return
	}
	self.stateLock.Lock()
	self.requests = append(self.requests, fields)
	self.stateLock.Unlock()
	provider.stateLock.Lock()
	provider.opened = append(provider.opened, string(plain))
	provider.stateLock.Unlock()

	model := self.model
	if model == "" {
		model = provider.modelId
	}
	completion := map[string]any{
		"id":     "chatcmpl-test",
		"object": "chat.completion",
		"model":  model,
		"choices": []map[string]any{{
			"index":         0,
			"message":       map[string]any{"role": "assistant", "content": strings.Join(provider.answer, "")},
			"finish_reason": "stop",
		}},
	}
	if provider.sealedUsage != nil {
		completion["usage"] = map[string]any{"prompt_tokens": provider.sealedUsage.InputTokens, "completion_tokens": provider.sealedUsage.OutputTokens}
	}
	answer, err := json.Marshal(completion)
	if err != nil {
		self.refuse(writer, http.StatusInternalServerError, "no answer")
		return
	}
	packed := &bytes.Buffer{}
	gzipWriter := gzip.NewWriter(packed)
	gzipWriter.Write(answer)
	gzipWriter.Close()
	if self.otherKey {
		own, err := mlkem.GenerateKey768()
		if err != nil {
			self.refuse(writer, http.StatusInternalServerError, "no key of its own")
			return
		}
		responseKey = own.EncapsulationKey()
	}
	answerSecret, answerCiphertext := responseKey.Encapsulate()
	label := self.label
	if label == "" {
		label = "e2e-resp-v1"
	}
	answerCipher, err := testChutesAdapterAead(answerSecret, answerCiphertext, label)
	if err != nil {
		self.refuse(writer, http.StatusInternalServerError, "no answer key")
		return
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	rand.Read(nonce)
	frame := answerCipher.seal(append(slices.Clone(answerCiphertext), nonce...), nonce, packed.Bytes(), nil)
	if self.tamper != nil {
		frame = self.tamper(frame)
	}
	clearUsage, _ := json.Marshal(provider.clearUsage)
	writer.Header().Set("X-Test-Clear-Usage", string(clearUsage))
	writer.Header().Set("Content-Type", "application/octet-stream")
	writer.WriteHeader(http.StatusOK)
	writer.Write(frame)
}

// A path world over one synthetic Chutes deployment of three instances, its signed transport on Chutes' documented
// routes and the buffered envelope's format id, the registered halves, and instance's invoke route; change edits the
// world before the policy is signed over it.
func newTestChutesAdapterWorld(t *testing.T, instance *testChutesAdapterInstance, change func(world *testTeePathWorld)) *testTeePathWorld {
	t.Helper()
	return newTestTeePathWorld(t, func(world *testTeePathWorld) {
		provider := newTestTeeProvider(t, inferChutesProvider, testChutesAdapterChuteId, "instance-c1", "instance-c2", "instance-c3")
		provider.transport = &ComputePolicyTeeTransport{
			Evidence:      ComputePolicyTeeEndpoint{Host: testChutesAdapterHost, Path: "/chutes/{model}/evidence"},
			InstanceList:  ComputePolicyTeeEndpoint{Host: testChutesAdapterHost, Path: "/e2e/instances/{model}"},
			Invoke:        ComputePolicyTeeEndpoint{Host: testChutesAdapterHost, Path: InferChutesInvokePath},
			BindingScheme: ComputePolicySchemeChutesE2e,
			Envelope:      InferChutesEnvelopeId,
			InvokeHeaders: []string{"x-chute-id", "x-instance-id", "x-e2e-nonce", "x-e2e-stream"},
		}
		provider.plainHost = testChutesAdapterPlainHost
		provider.invoke = instance.serve
		world.providers = []*testTeeProvider{provider}
		world.halves = inferProviderHalfFor
		if change != nil {
			change(world)
		}
	})
}

// Fails unless the call refused tee_unverified after its one invoke reached the instance, with no token and no usage
// shown, and the call went nowhere else.
func testChutesAdapterRequireRefusedAnswer(t *testing.T, world *testTeePathWorld, events []*InferEvent, err error) {
	t.Helper()
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	if _, invokes := world.broker.asked(); len(invokes) != 1 {
		t.Fatalf("%d invokes", len(invokes))
	}
	if 0 < len(testTeeEventsOf(events, InferEventText)) || 0 < len(testTeeEventsOf(events, InferEventUsage)) {
		t.Fatal("a refused answer reached the caller")
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
}

// A request for the synthetic Chutes model runs through the router on the registered Chutes half: the device reads
// the chute's evidence over its own TLS from the pinned host, takes prepare's key and nonce for an instance that evidence
// lists and binds under its per-VM certificate and signature, seals the buffered body to it with the chute's envelope,
// and the broker relays it to /e2e/invoke with the four signed headers, X-E2E-Stream false. The instance opens a body
// for the pinned chute in the buffered mode with the salt line first, a fresh response key and no caller field; its
// answer opens under that key, the attestation comes before the first token, and the usage shown is the sealed usage
// with the broker's charge, within the tolerance.
func TestTeePathServesAChutesModelThroughTheRouter(t *testing.T) {
	instance := &testChutesAdapterInstance{}
	world := newTestChutesAdapterWorld(t, instance, nil)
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

	_, invokes := world.broker.asked()
	if len(invokes) != 1 {
		t.Fatalf("%d invokes", len(invokes))
	}
	invoke := invokes[0]
	chosen := provider.instance(invoke.InstanceId)
	if chosen == nil {
		t.Fatal("the call went to an instance the chute's evidence does not list")
	}
	if invoke.Method != http.MethodPost || invoke.Route != (ComputePolicyTeeEndpoint{Host: testChutesAdapterHost, Path: "/e2e/invoke"}) ||
		!slices.Equal(invoke.Headers, provider.transport.InvokeHeaders) || invoke.ProviderModelId != testChutesAdapterChuteId ||
		invoke.Name != testChutesAdapterName || invoke.Stream {
		t.Fatal("the invoke did not take the signed route and headers in the buffered mode")
	}
	key := sha256.Sum256(chosen.publicKey())
	attest := attestations[0].Attest
	if attest.GetProvider() != inferChutesProvider || attest.GetProviderModelId() != testChutesAdapterChuteId ||
		attest.GetInstanceId() != invoke.InstanceId || !bytes.Equal(attest.GetKeySha256(), key[:]) {
		t.Fatal("the attestation does not name the verified instance and its key")
	}
	if chosen.useNonce(invoke.Nonce) {
		t.Fatal("the call's one-use nonce was not prepare's for the chosen instance, or was not used")
	}

	requests, refusals := instance.seen()
	if len(requests) != 1 || 0 < len(refusals) {
		t.Fatalf("the instance opened %d requests and refused %v", len(requests), refusals)
	}
	body := requests[0]
	if _, user := body["user"]; user || string(body["reasoning_effort"]) != `"none"` || !bytes.Contains(body["messages"], []byte(testTeePathPrompt)) {
		t.Fatal("the sealed body carried a caller field, another effort, or not the prompt")
	}
	if _, streamOptions := body["stream_options"]; streamOptions {
		t.Fatal("the buffered body asked for stream options")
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
	if asked := world.dialer.asked(); !slices.Equal(asked, []string{testChutesAdapterHost + ":443"}) {
		t.Fatalf("the device's own TLS addressed %v", asked)
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
	world.watch.Wait()
	if 0 < len(world.watch.Mismatches()) || 0 < len(world.disputes.filed()) {
		t.Fatal("a charge within the tolerance raised charge_mismatch")
	}
}

// A per-VM certificate that chains to a root other than the VM root the policy pins fails every instance's evidence:
// tee_unverified, and nothing is sealed or sent.
func TestChutesAdapterRefusesACertificateOffThePinnedRoot(t *testing.T) {
	world := newTestChutesAdapterWorld(t, &testChutesAdapterInstance{}, func(world *testTeePathWorld) {
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		otherRoot := newTestChutesPki(t, "sek8s-vm-root-ca", otherKey, nil, true)
		world.chutes.leaf = newTestChutesPki(t, "attestation-service", testChutesRsaKey(), otherRoot, false)
		world.chutes.reportSpki = world.chutes.leaf.certificate.RawSubjectPublicKeyInfo
	})
	events, err := world.infer(t, inferChutesProvider)
	refused := testInferErrorOf(t, err, InferErrorTeeUnverified)
	if !strings.Contains(refused.Message, "verified 0 of 3") {
		t.Fatalf("refused with %q", refused.Message)
	}
	world.requireNothingSent(t, events)
}

// An attested body whose RSA signature does not verify under the per-VM certificate fails every instance's evidence:
// tee_unverified, and nothing is sealed or sent.
func TestChutesAdapterRefusesABodySignatureThatDoesNotVerify(t *testing.T) {
	world := newTestChutesAdapterWorld(t, &testChutesAdapterInstance{}, func(world *testTeePathWorld) {
		world.provider(inferChutesProvider).breakEvidence = true
	})
	events, err := world.infer(t, inferChutesProvider)
	refused := testInferErrorOf(t, err, InferErrorTeeUnverified)
	if !strings.Contains(refused.Message, "verified 0 of 3") {
		t.Fatalf("refused with %q", refused.Message)
	}
	world.requireNothingSent(t, events)
}

// An answer that opens but names a model other than the chute the policy pins is tee_unverified before any of it
// reaches the caller.
func TestChutesAdapterRefusesAnAnswerForAnotherModel(t *testing.T) {
	instance := &testChutesAdapterInstance{model: "chute-adapter-0002"}
	world := newTestChutesAdapterWorld(t, instance, nil)
	events, err := world.infer(t, inferChutesProvider)
	testChutesAdapterRequireRefusedAnswer(t, world, events, err)
	if requests, _ := instance.seen(); len(requests) != 1 {
		t.Fatal("the instance did not open the one request")
	}
}

// A signed transport that pins another invoke route than Chutes' /e2e/invoke refuses tee_unverified before any evidence
// read or prepare; an answer the broker relays from Chutes' plain API, outside the TEE, is tee_unverified before any of
// it is read.
func TestChutesAdapterRefusesARouteThePolicyDoesNotPin(t *testing.T) {
	world := newTestChutesAdapterWorld(t, &testChutesAdapterInstance{}, func(world *testTeePathWorld) {
		world.provider(inferChutesProvider).transport.Invoke.Path = "/e2e/invoke-other"
	})
	events, err := world.infer(t, inferChutesProvider)
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	if prepares, _ := world.broker.asked(); 0 < len(prepares) || 0 < len(world.requests()) || 0 < len(world.dialer.asked()) {
		t.Fatal("a call for an unpinned route left the device")
	}
	world.requireNothingSent(t, events)

	world = newTestChutesAdapterWorld(t, &testChutesAdapterInstance{}, nil)
	world.broker.offRoute = true
	events, err = world.infer(t, inferChutesProvider)
	testChutesAdapterRequireRefusedAnswer(t, world, events, err)
	if !slices.Equal(world.endpointsOf(inferChutesProvider), []string{"evidence", "instances", "plain"}) {
		t.Fatalf("the call reached %v", world.endpointsOf(inferChutesProvider))
	}
	if 0 < len(testTeeEventsOf(events, InferEventAttestation)) {
		t.Fatal("an answer from another route reached the caller")
	}
}

// An answer frame that fails the envelope's integrity is tee_unverified before any of it reaches the caller: its tag
// altered, cut short, extended, sealed under the request's label, or sealed to another key than the request's own.
func TestChutesAdapterRefusesAnAnswerThatFailsItsIntegrity(t *testing.T) {
	for _, instance := range []*testChutesAdapterInstance{
		{tamper: func(frame []byte) []byte { frame[len(frame)-1] ^= 1; return frame }},
		{tamper: func(frame []byte) []byte { return frame[:len(frame)-1] }},
		{tamper: func(frame []byte) []byte { return append(frame, 0) }},
		{tamper: func(frame []byte) []byte { return frame[:inferChutesFrameOverhead] }},
		{label: "e2e-req-v1"},
		{otherKey: true},
	} {
		world := newTestChutesAdapterWorld(t, instance, nil)
		events, err := world.infer(t, inferChutesProvider)
		testChutesAdapterRequireRefusedAnswer(t, world, events, err)
		if 0 < len(testTeeEventsOf(events, InferEventAttestation)) {
			t.Fatal("an answer that does not open reached the caller")
		}
		if requests, _ := instance.seen(); len(requests) != 1 {
			t.Fatal("the instance did not open the one request")
		}
	}
}

// A policy that pins another envelope format for Chutes, its streamed form included, which this build does not seal,
// refuses tee_unverified before anything leaves the device.
func TestChutesAdapterRefusesAnEnvelopeFormatThePolicyDoesNotPin(t *testing.T) {
	world := newTestChutesAdapterWorld(t, &testChutesAdapterInstance{}, func(world *testTeePathWorld) {
		world.provider(inferChutesProvider).transport.Envelope = "chutes-e2e-stream-v1"
	})
	events, err := world.infer(t, inferChutesProvider)
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	if 0 < len(world.requests()) || 0 < len(world.dialer.asked()) {
		t.Fatal("a call under another envelope format left the device")
	}
	world.requireNothingSent(t, events)
}

// A complete answer that seals no usage is tee_unverified, though its text came: the charge has nothing inside the
// ciphertext to be held to.
func TestChutesAdapterRefusesAnAnswerThatSealedNoUsage(t *testing.T) {
	world := newTestChutesAdapterWorld(t, &testChutesAdapterInstance{}, func(world *testTeePathWorld) {
		world.provider(inferChutesProvider).sealedUsage = nil
	})
	_, err := world.infer(t, inferChutesProvider)
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	world.requireNoOtherPath(t)
}

// The call for a Chutes request as the half writes it: the buffered body for the policy's chute on /e2e/invoke, the
// salt line first, the effort mapped, no caller field and no stream; a caller value, upstreams or an effort the table
// lacks are refused.
func TestInferChutesHalfWritesTheBufferedBody(t *testing.T) {
	half, err := inferProviderHalfFor(inferChutesProvider, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	if half.Envelope() == nil || half.Envelope().Id() != InferChutesEnvelopeId {
		t.Fatal("the registered half has no buffered envelope")
	}
	for _, effort := range []InferEffort{InferEffortMinimal, InferEffortXhigh, InferEffortMax} {
		if _, listed := half.Efforts()[effort]; listed {
			t.Fatalf("the table maps %s", effort)
		}
	}
	call := &InferCall{
		Name:   testChutesAdapterName,
		Effort: InferEffortHigh,
		Entry:  &InferCatalogEntry{Kind: InferCatalogKindTee, Provider: inferChutesProvider, Efforts: []InferEffort{InferEffortHigh}, MaxOutput: 4096},
		Request: &InferRequest{Messages: []*InferMessage{
			{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: "be brief"}}},
			{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: testTeePathPrompt}}},
		}},
	}
	effort, err := inferProviderEffort(half, call)
	if err != nil || effort != "high" {
		t.Fatalf("effort %q: %v", effort, err)
	}
	salt := "[ur:" + strings.Repeat("ab", 32) + "]"
	args := &InferProviderRequestArgs{Call: call, ProviderModelId: testChutesAdapterChuteId, EffortParameter: effort, CacheSaltLine: salt}
	request, err := half.BuildRequest(args)
	if err != nil {
		t.Fatal(err)
	}
	if request.Method != http.MethodPost || request.Path != "/e2e/invoke" || request.Stream {
		t.Fatalf("a request for %s %s, stream %v", request.Method, request.Path, request.Stream)
	}
	body := struct {
		Model           string            `json:"model"`
		Messages        []*testTeeMessage `json:"messages"`
		Stream          *bool             `json:"stream"`
		User            *string           `json:"user"`
		ReasoningEffort string            `json:"reasoning_effort"`
		MaxTokens       int64             `json:"max_tokens"`
	}{}
	if err := json.Unmarshal(request.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Model != testChutesAdapterChuteId || body.Stream == nil || *body.Stream || body.User != nil ||
		body.ReasoningEffort != "high" || body.MaxTokens != 4096 || len(body.Messages) != 2 ||
		body.Messages[0].Content != salt+"\nbe brief" || body.Messages[1].Content != testTeePathPrompt {
		t.Fatalf("the body %s", request.Body)
	}
	// the envelope takes the half's body as it is
	instance, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	if sealed, opener, err := half.Envelope().Seal(instance.EncapsulationKey().Bytes(), "nonce-1", request.Body); err != nil || len(sealed) == 0 || opener == nil {
		t.Fatalf("the envelope did not seal the half's body: %v", err)
	}
	if _, _, err := half.Envelope().Seal(instance.EncapsulationKey().Bytes(), "", request.Body); err == nil {
		t.Fatal("the envelope sealed without a one-use nonce")
	}

	withCaller := *args
	withCaller.CallerValue = []byte{1}
	withUpstreams := *args
	withUpstreams.Upstreams = []string{"other"}
	for _, refused := range []*InferProviderRequestArgs{&withCaller, &withUpstreams, nil} {
		if _, err := half.BuildRequest(refused); err == nil {
			t.Fatal("a call the half cannot write was written")
		}
	}
}

// The half reads one opened chat.completion: reasoning, text and tool calls in order, the usage and the served model,
// complete at its finish_reason; an answer for another model, one that is not the API's JSON, names an error, has no
// first choice or two, or runs past its bound fails before anything is emitted.
func TestInferChutesHalfReadsTheOpenedAnswer(t *testing.T) {
	half, err := newInferProviderChutes(DefaultInferProviderOpenAiSettings(), DefaultInferChutesSettings())
	if err != nil {
		t.Fatal(err)
	}
	read := func(document string) ([]*InferEvent, *InferProviderStreamEnd, error) {
		events := []*InferEvent{}
		end, err := half.ReadStream(context.Background(), &InferProviderAnswer{
			StatusCode:      http.StatusOK,
			Body:            strings.NewReader(document),
			ProviderModelId: testChutesAdapterChuteId,
		}, func(event *InferEvent) { events = append(events, event) })
		return events, end, err
	}
	events, end, err := read(`{"model":"` + testChutesAdapterChuteId + `","choices":[{"index":0,"message":{"role":"assistant",` +
		`"reasoning_content":"thought","content":"said","tool_calls":[{"id":"call-a","type":"function",` +
		`"function":{"name":"lookup","arguments":"{\"q\":1}"}}]},"finish_reason":"tool_calls"}],` +
		`"usage":{"prompt_tokens":7,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":2},` +
		`"completion_tokens_details":{"reasoning_tokens":3}},"system_fingerprint":"ignored"}`)
	if err != nil {
		t.Fatal(err)
	}
	kinds := []InferEventKind{}
	for _, event := range events {
		kinds = append(kinds, event.Kind)
	}
	if !slices.Equal(kinds, []InferEventKind{InferEventReasoning, InferEventText, InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd}) ||
		events[4].ToolCall.Id != "call-a" || events[4].ToolCall.Arguments != `{"q":1}` {
		t.Fatalf("emitted %v", kinds)
	}
	if !end.Complete || end.ServedModelId != testChutesAdapterChuteId ||
		*end.Usage != (InferUsage{InputTokens: 7, OutputTokens: 5, CachedTokens: 2, ReasoningTokens: 3}) {
		t.Fatalf("the end %+v", end)
	}
	if _, end, err := read(`{"model":"` + testChutesAdapterChuteId + `","choices":[{"index":0,"message":{"content":null},"finish_reason":null}]}`); err != nil || end.Complete || end.Usage != nil {
		t.Fatalf("an unfinished answer without usage read as %+v: %v", end, err)
	}

	tooLong := `{"model":"` + testChutesAdapterChuteId + `","choices":[{"index":0,"message":{"content":"` +
		strings.Repeat("x", half.chutes.ResponsePlaintextMaxByteCount) + `"}}]}`
	for i, document := range []string{
		`{"model":"chute-adapter-0002","choices":[{"index":0,"message":{"content":"said"},"finish_reason":"stop"}]}`,
		`{"choices":[{"index":0,"message":{"content":"said"},"finish_reason":"stop"}]}`,
		`not json`,
		`{"model":"` + testChutesAdapterChuteId + `","error":{"message":"busy"}}`,
		`{"model":"` + testChutesAdapterChuteId + `","choices":[]}`,
		`{"model":"` + testChutesAdapterChuteId + `","choices":[{"index":0,"message":{"content":"a"}},{"index":0,"message":{"content":"b"}}]}`,
		`{"model":"` + testChutesAdapterChuteId + `","choices":[{"index":0,"message":{"content":["parts"]}}]}`,
		`{"model":"` + testChutesAdapterChuteId + `","choices":[{"index":0,"message":{"tool_calls":[{"function":{"arguments":"{}"}}]}}]}`,
		tooLong,
	} {
		events, _, err := read(document)
		if err == nil || 0 < len(events) {
			t.Fatalf("answer %d read, emitting %d events", i, len(events))
		}
	}
	if _, _, err := read(`{"model":"chute-adapter-0002","choices":[]}`); InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("an answer for another model refused %v", err)
	}
	failing := errors.New("the envelope's read failed")
	if _, err := half.ReadStream(context.Background(), &InferProviderAnswer{
		StatusCode: http.StatusOK, Body: io.MultiReader(strings.NewReader("{"), testChutesAdapterFailingReader{err: failing}), ProviderModelId: testChutesAdapterChuteId,
	}, func(*InferEvent) {}); !errors.Is(err, failing) {
		t.Fatalf("a failed read answered %v", err)
	}
	if _, err := half.ReadStream(context.Background(), &InferProviderAnswer{StatusCode: http.StatusOK, Body: strings.NewReader("{}")}, func(*InferEvent) {}); InferErrorCodeOf(err) != InferErrorTeeUnverified {
		t.Fatalf("an answer with no pinned model answered %v", err)
	}
}

// A reader that fails with err.
type testChutesAdapterFailingReader struct {
	err error
}

// See io.Reader.
func (self testChutesAdapterFailingReader) Read([]byte) (int, error) {
	return 0, self.err
}

// The defaults validate and fill the broker's envelope bound exactly; each bound no envelope could seal or open under is
// refused, and the half does not build over it.
func TestInferChutesSettingsValidate(t *testing.T) {
	settings := DefaultInferChutesSettings()
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if settings.RequestCompressedMaxByteCount+inferChutesFrameOverhead != settings.RequestWireMaxByteCount {
		t.Fatal("the compressed request bound does not fill the frame bound")
	}
	for i, change := range []func(settings *InferChutesSettings){
		func(settings *InferChutesSettings) { settings.RequestPlaintextMaxByteCount = 0 },
		func(settings *InferChutesSettings) { settings.RequestCompressedMaxByteCount = -1 },
		func(settings *InferChutesSettings) { settings.RequestWireMaxByteCount = inferChutesFrameOverhead },
		func(settings *InferChutesSettings) { settings.ResponsePlaintextMaxByteCount = 0 },
		func(settings *InferChutesSettings) { settings.ResponseCompressedMaxByteCount = 0 },
		func(settings *InferChutesSettings) { settings.ResponseWireMaxByteCount = 1 },
		func(settings *InferChutesSettings) { settings.JsonDepthMaxCount = 0 },
	} {
		changed := DefaultInferChutesSettings()
		change(changed)
		if changed.Validate() == nil {
			t.Errorf("change %d validated", i)
		}
		if half, err := newInferProviderChutes(DefaultInferProviderOpenAiSettings(), changed); err == nil || half != nil {
			t.Errorf("a half built under change %d", i)
		}
	}
	if (*InferChutesSettings)(nil).Validate() == nil {
		t.Error("no settings validated")
	}
	if _, err := newInferProviderChutes(nil, DefaultInferChutesSettings()); err == nil {
		t.Error("a half built without its OpenAI-shaped bounds")
	}
}
