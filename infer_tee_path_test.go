//go:build !ios_extension && !sidecar_http && !js

// The TEE path through its normal entry, the router, over the real checks: one signed test policy with two synthetic TEE
// providers, each with its own signed transport, instances and ML-KEM-768 keys. A broker fake prepares from their
// instance endpoints and relays to the route it is given. The device reads evidence through the verifier's tunnel.
// The registered Sidecar test uses in-memory TLS and a broker recorder. The other router tests share a loopback
// listener across the synthetic hosts, including for the stalled stream.
//
// Both providers share the one remote binding the signed transport reads today, chutes-e2e-v1 with its invoke header
// set, each under its own identity, hosts, model pins, profile and keys; the envelope is a synthetic ML-KEM-768 one under
// a format id of its own.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The synthetic envelope's format id, which both providers' signed transports pin, and the model both serve.
const (
	testTeePathEnvelope = "test-tee-envelope-v1"
	testTeePathModel    = "synth-27b"
	testTeePathInvoke   = "/e2e/invoke"
	testTeePathPlain    = "/v1/chat/completions"
)

// The words only the TEE may read.
const testTeePathPrompt = "the plaintext only a verified instance may read"

// The synthetic envelope's frame kinds.
const (
	testTeeFrameInit = 'i'
	testTeeFrameData = 'd'
	testTeeFrameEnd  = 'e'
)

// A cache salt's line, as the system text's first line.
var testTeeSaltLine = regexp.MustCompile(`^\[ur:[0-9a-f]{64}\]$`)

// The AEAD of one direction of the synthetic envelope: AES-256-GCM under HKDF-SHA256 of secret, salted by the
// provider's one-use nonce.
func testTeeAead(secret []byte, nonce string, label string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, []byte(nonce), testTeePathEnvelope+" "+label, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// The counter nonce of a frame.
func testTeeFrameNonce(aead cipher.AEAD, counter uint64) []byte {
	nonce := make([]byte, aead.NonceSize())
	binary.BigEndian.PutUint64(nonce[len(nonce)-8:], counter)
	return nonce
}

// The synthetic envelope on the device: ML-KEM-768 to the instance's key, the request and a fresh response key sealed
// under the shared secret, the answer in sealed frames under the response key, ending with a sealed end frame.
type testTeeEnvelope struct {
	id string
}

// See InferProviderEnvelope.
func (self *testTeeEnvelope) Id() string {
	return self.id
}

// See InferProviderEnvelope.
func (self *testTeeEnvelope) Seal(instanceKey []byte, nonce string, body []byte) ([]byte, InferProviderEnvelopeOpener, error) {
	encapsulationKey, err := mlkem.NewEncapsulationKey768(instanceKey)
	if err != nil {
		return nil, nil, err
	}
	shared, kemCiphertext := encapsulationKey.Encapsulate()
	aead, err := testTeeAead(shared, nonce, "request")
	if err != nil {
		return nil, nil, err
	}
	responseKey := make([]byte, 32)
	if _, err := rand.Read(responseKey); err != nil {
		return nil, nil, err
	}
	sealed := aead.Seal(nil, testTeeFrameNonce(aead, 0), append(slices.Clone(responseKey), body...), []byte(nonce))
	return append(kemCiphertext, sealed...), &testTeeOpener{key: responseKey, nonce: nonce}, nil
}

// Opens one call's answer under its response key.
type testTeeOpener struct {
	key   []byte
	nonce string
}

// See InferProviderEnvelopeOpener.
func (self *testTeeOpener) Open(relayed io.Reader) (io.Reader, error) {
	aead, err := testTeeAead(self.key, self.nonce, "response")
	if err != nil {
		return nil, err
	}
	frames := &testTeeFrames{relayed: bufio.NewReader(relayed), aead: aead}
	kind, _, err := frames.next()
	if err != nil || kind != testTeeFrameInit {
		return nil, errors.New("the answer's first frame does not open")
	}
	return frames, nil
}

// The opened frames of one answer.
type testTeeFrames struct {
	relayed *bufio.Reader
	aead    cipher.AEAD
	counter uint64
	pending []byte
	ended   bool
}

// The next frame's kind and payload.
func (self *testTeeFrames) next() (byte, []byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(self.relayed, header); err != nil {
		return 0, nil, io.ErrUnexpectedEOF
	}
	size := binary.BigEndian.Uint32(header)
	if 1<<20 < size {
		return 0, nil, errors.New("a frame past its bound")
	}
	sealed := make([]byte, size)
	if _, err := io.ReadFull(self.relayed, sealed); err != nil {
		return 0, nil, io.ErrUnexpectedEOF
	}
	plain, err := self.aead.Open(nil, testTeeFrameNonce(self.aead, self.counter), sealed, nil)
	if err != nil || len(plain) == 0 {
		return 0, nil, errors.New("a frame does not open")
	}
	self.counter += 1
	return plain[0], plain[1:], nil
}

// See io.Reader: the data frames' payloads, and io.EOF only after the sealed end frame with nothing past it.
func (self *testTeeFrames) Read(out []byte) (int, error) {
	for len(self.pending) == 0 {
		if self.ended {
			return 0, io.EOF
		}
		kind, payload, err := self.next()
		if err != nil {
			return 0, err
		}
		switch kind {
		case testTeeFrameData:
			self.pending = payload
		case testTeeFrameEnd:
			if _, err := self.relayed.ReadByte(); !errors.Is(err, io.EOF) {
				return 0, errors.New("bytes past the answer's end")
			}
			self.ended = true
		default:
			return 0, errors.New("a frame of no known kind")
		}
	}
	count := copy(out, self.pending)
	self.pending = self.pending[count:]
	return count, nil
}

// Writes an answer's sealed frames.
type testTeeFrameWriter struct {
	writer  io.Writer
	aead    cipher.AEAD
	counter uint64
}

// Writes one frame.
func (self *testTeeFrameWriter) frame(kind byte, payload []byte) error {
	sealed := self.aead.Seal(nil, testTeeFrameNonce(self.aead, self.counter), append([]byte{kind}, payload...), nil)
	self.counter += 1
	_, err := self.writer.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(sealed))), sealed...))
	return err
}

// The synthetic providers' device half: a Chat Completions body with the salt as the system text's first line, the
// opened answer read as JSON lines.
type testTeeHalf struct {
	provider string
	envelope *testTeeEnvelope
}

// See InferProviderHalf.
func (self *testTeeHalf) Provider() string {
	return self.provider
}

// See InferProviderHalf.
func (self *testTeeHalf) Efforts() map[InferEffort]string {
	return map[InferEffort]string{InferEffortOff: ""}
}

// One message of the synthetic body.
type testTeeMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// The synthetic body.
type testTeeBody struct {
	Model    string            `json:"model"`
	Messages []*testTeeMessage `json:"messages"`
	Stream   bool              `json:"stream"`
}

// See InferProviderHalf.
func (self *testTeeHalf) BuildRequest(args *InferProviderRequestArgs) (*InferProviderRequest, error) {
	body := &testTeeBody{Model: args.ProviderModelId, Stream: true, Messages: []*testTeeMessage{{Role: string(InferRoleSystem), Content: args.CacheSaltLine}}}
	for _, message := range args.Call.Request.Messages {
		body.Messages = append(body.Messages, &testTeeMessage{Role: string(message.Role), Content: message.Text()})
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &InferProviderRequest{Method: http.MethodPost, Path: testTeePathInvoke, Body: encoded, Stream: true}, nil
}

// One line of the synthetic answer.
type testTeeAnswerLine struct {
	Text  string      `json:"text,omitempty"`
	Usage *InferUsage `json:"usage,omitempty"`
	Done  bool        `json:"done,omitempty"`
	Cut   bool        `json:"cut,omitempty"`
}

// See InferProviderHalf.
func (self *testTeeHalf) ReadStream(ctx context.Context, answer *InferProviderAnswer, emit InferEmit) (*InferProviderStreamEnd, error) {
	end := &InferProviderStreamEnd{}
	lines := bufio.NewReader(answer.Body)
	for {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			return end, err
		}
		parsed := &testTeeAnswerLine{}
		if err := json.Unmarshal(line, parsed); err != nil {
			return end, err
		}
		emit(&InferEvent{Kind: InferEventText, Text: parsed.Text})
		if parsed.Usage != nil {
			end.Usage = parsed.Usage
		}
		if parsed.Done {
			end.Complete, end.CutByLength = true, parsed.Cut
			return end, nil
		}
	}
}

// See InferProviderHalf.
func (self *testTeeHalf) CheckReceipt(args *InferProviderReceiptArgs) (*InferProviderReceipt, error) {
	return nil, newInferError(InferErrorModelRefused, "a TEE provider signs no receipt")
}

// See InferProviderHalf.
func (self *testTeeHalf) Envelope() InferProviderEnvelope {
	return self.envelope
}

// One synthetic TEE instance: its key, made in the TEE, and the one-use nonces handed out for it.
type testTeeInstance struct {
	id  string
	key *mlkem.DecapsulationKey768

	stateLock sync.Mutex
	// unused nonces
	nonces map[string]bool
}

// The instance's E2E public key.
func (self *testTeeInstance) publicKey() []byte {
	return self.key.EncapsulationKey().Bytes()
}

// A fresh one-use nonce.
func (self *testTeeInstance) mintNonce() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	nonce := rand.Text()
	self.nonces[nonce] = true
	return nonce
}

// Uses nonce once: false where it was never handed out or was used.
func (self *testTeeInstance) useNonce(nonce string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.nonces[nonce] {
		return false
	}
	delete(self.nonces, nonce)
	return true
}

// Opens a sealed request: its response key and body.
func (self *testTeeInstance) open(nonce string, envelope []byte) ([]byte, []byte, error) {
	if len(envelope) < mlkem.CiphertextSize768 {
		return nil, nil, errors.New("a short envelope")
	}
	shared, err := self.key.Decapsulate(envelope[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, nil, err
	}
	aead, err := testTeeAead(shared, nonce, "request")
	if err != nil {
		return nil, nil, err
	}
	plain, err := aead.Open(nil, testTeeFrameNonce(aead, 0), envelope[mlkem.CiphertextSize768:], []byte(nonce))
	if err != nil || len(plain) < 32 {
		return nil, nil, errors.New("the envelope does not open")
	}
	return plain[:32], plain[32:], nil
}

// One synthetic TEE provider.
type testTeeProvider struct {
	id        string
	modelId   string
	transport *ComputePolicyTeeTransport
	plainHost string
	instances []*testTeeInstance
	// the answer's text, the usage it seals and the usage it reports in the clear; nil seals none
	answer      []string
	sealedUsage *InferUsage
	clearUsage  InferUsage
	// its policy line signed without the transport it serves, as before readers of the descriptor shipped
	unsigned bool
	// its evidence's signatures broken
	breakEvidence bool
	// its answer cut before its sealed end
	truncate bool
	// its answer's end names a token limit, as a provider's finish_reason length does
	cut bool
	// the instances that answer at capacity
	busy map[string]bool
	// the instances taken down after their admission, by id: each still verifies and answers 404
	gone map[string]bool
	// where set, the status its TEE route answers in place of its answer
	status int
	// where set, its answer stops after the first token until the request ends, which closes it
	stall chan struct{}
	// where set, its TEE route in place of the synthetic envelope's (the Chutes adapter's tests serve Chutes' own)
	invoke func(world *testTeePathWorld, writer http.ResponseWriter, request *http.Request, envelope []byte)

	stateLock sync.Mutex
	// each request body an instance opened, as it read it
	opened []string
	// Optional instance-local cache. Each entry is the prefix before the last message,
	// kept until the test simulates eviction by a competing prefix.
	prefixes map[string]string
}

// A provider of id serving the model under modelId on the instances named, each with a key of its own, its hosts named
// for it.
func newTestTeeProvider(t *testing.T, id string, modelId string, instanceIds ...string) *testTeeProvider {
	t.Helper()
	provider := &testTeeProvider{
		id:      id,
		modelId: modelId,
		transport: &ComputePolicyTeeTransport{
			Evidence:      ComputePolicyTeeEndpoint{Host: "evidence." + id + ".test", Path: "/evidence/{model}"},
			InstanceList:  ComputePolicyTeeEndpoint{Host: "instances." + id + ".test", Path: "/instances/{model}"},
			Invoke:        ComputePolicyTeeEndpoint{Host: "invoke." + id + ".test", Path: testTeePathInvoke},
			BindingScheme: ComputePolicySchemeChutesE2e,
			Envelope:      testTeePathEnvelope,
			InvokeHeaders: []string{"x-chute-id", "x-instance-id", "x-e2e-nonce", "x-e2e-stream"},
		},
		plainHost:   "api." + id + ".test",
		answer:      []string{"verified ", "answer from " + id},
		sealedUsage: &InferUsage{InputTokens: 1000, OutputTokens: 2000},
		clearUsage:  InferUsage{InputTokens: 1000, OutputTokens: 2030},
	}
	for _, instanceId := range instanceIds {
		key, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		provider.instances = append(provider.instances, &testTeeInstance{id: instanceId, key: key, nonces: map[string]bool{}})
	}
	return provider
}

// The instance of id, or nil.
func (self *testTeeProvider) instance(id string) *testTeeInstance {
	for _, instance := range self.instances {
		if instance.id == id {
			return instance
		}
	}
	return nil
}

// The request bodies its instances opened.
func (self *testTeeProvider) openedBodies() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.opened)
}

// One request any synthetic endpoint received.
type testTeeReceived struct {
	provider string
	endpoint string
	host     string
	path     string
	header   http.Header
	body     []byte
}

// The broker fake: prepare reads a provider's instance endpoint, invoke relays to the route it is given, each with a
// way to misbehave.
type testTeeBroker struct {
	world *testTeePathWorld

	stateLock sync.Mutex
	prepares  []*inferTeePrepareRequest
	invokes   []*inferTeeInvokeRequest
	// prepare answers only the first keep instances, where positive
	keep int
	// prepare answers keys of the broker's own
	swapKeys bool
	// invoke relays to the provider's plain route, reporting the signed one where reportSigned
	offRoute     bool
	reportSigned bool
	// run once prepare is asked, and as each invoke is asked, before it is relayed
	onPrepare func()
	onInvoke  func()
	// where set, prepare and invoke fail with these, after their hooks and before any provider is asked
	prepareErr error
	invokeErr  error
	// the lifetime prepare relays for its nonces, from its answer; zero relays testTeeNoncesLifetime
	noncesLifetime time.Duration
	// where set, rewrites prepare's answer before the path reads it (the beacon tests' relay)
	answer func(request *inferTeePrepareRequest, answer *inferTeePrepareAnswer) (*inferTeePrepareAnswer, error)
}

// The lifetime the broker fake relays for the provider's nonces by default: past every deadline these tests reach, so
// none but those that set their own ends on it.
const testTeeNoncesLifetime = time.Hour

// The catalog version the broker fake says prepare was asked under.
const testTeeCatalogVersion = 41

// See inferTeeBroker.
func (self *testTeeBroker) Prepare(ctx context.Context, request *inferTeePrepareRequest) (*inferTeePrepareAnswer, error) {
	self.stateLock.Lock()
	self.prepares = append(self.prepares, request)
	keep, swapKeys, onPrepare, prepareErr := self.keep, self.swapKeys, self.onPrepare, self.prepareErr
	noncesLifetime, rewrite := self.noncesLifetime, self.answer
	self.stateLock.Unlock()
	if onPrepare != nil {
		onPrepare()
	}
	if prepareErr != nil {
		return nil, prepareErr
	}
	answer, err := self.world.brokerRequest(ctx, http.MethodGet, request.InstanceList.Host, request.InstanceList.Path, nil, nil)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	listed := &struct {
		Instances []struct {
			InstanceId   string   `json:"instance_id"`
			E2ePublicKey string   `json:"e2e_public_key"`
			Nonces       []string `json:"nonces"`
			LoadHint     float64  `json:"load_hint"`
		} `json:"instances"`
	}{}
	if err := json.NewDecoder(answer.Body).Decode(listed); err != nil {
		return nil, err
	}
	prepared := []inferTeePreparedInstance{}
	for _, instance := range listed.Instances {
		key, err := base64.StdEncoding.DecodeString(instance.E2ePublicKey)
		if err != nil {
			return nil, err
		}
		if swapKeys {
			own, err := mlkem.GenerateKey768()
			if err != nil {
				return nil, err
			}
			key = own.EncapsulationKey().Bytes()
		}
		prepared = append(prepared, inferTeePreparedInstance{InstanceId: instance.InstanceId, E2ePublicKey: key, Nonces: instance.Nonces, LoadHint: instance.LoadHint})
	}
	if 0 < keep && keep < len(prepared) {
		prepared = prepared[:keep]
	}
	if noncesLifetime == 0 {
		noncesLifetime = testTeeNoncesLifetime
	}
	answered := &inferTeePrepareAnswer{
		CatalogVersion: testTeeCatalogVersion,
		NonceAuthority: inferTeeNonceAuthorityDevice,
		Instances:      prepared,
		NoncesExpire:   self.world.chutes.tdx.clock.Now().Add(noncesLifetime),
	}
	if rewrite != nil {
		return rewrite(request, answered)
	}
	return answered, nil
}

// See inferTeeBroker.
func (self *testTeeBroker) Invoke(ctx context.Context, request *inferTeeInvokeRequest) (*inferTeeRelayedAnswer, error) {
	self.stateLock.Lock()
	spent := slices.ContainsFunc(self.invokes, func(invoke *inferTeeInvokeRequest) bool { return invoke.RequestId == request.RequestId })
	self.invokes = append(self.invokes, request)
	offRoute, reportSigned, onInvoke, invokeErr := self.offRoute, self.reportSigned, self.onInvoke, self.invokeErr
	self.stateLock.Unlock()
	if onInvoke != nil {
		onInvoke()
	}
	if invokeErr != nil {
		return nil, invokeErr
	}
	if spent {
		// the broker's grants spend a request id with its first send, and a replay's stream ends with no event
		return &inferTeeRelayedAnswer{
			Method: request.Method, Route: request.Route, StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody,
		}, nil
	}
	route := request.Route
	if offRoute {
		route = ComputePolicyTeeEndpoint{Host: self.world.provider(request.Provider).plainHost, Path: testTeePathPlain}
	}
	header := http.Header{}
	for _, name := range request.Headers {
		switch name {
		case "x-chute-id":
			header.Set(name, request.ProviderModelId)
		case "x-instance-id":
			header.Set(name, request.InstanceId)
		case "x-e2e-nonce":
			header.Set(name, request.Nonce)
		case "x-e2e-stream":
			header.Set(name, strconv.FormatBool(request.Stream))
		}
	}
	answer, err := self.world.brokerRequest(ctx, request.Method, route.Host, route.Path, header, request.Envelope)
	if err != nil {
		return nil, err
	}
	var charge *inferTeeCharge
	if clear := answer.Header.Get("X-Test-Clear-Usage"); clear != "" {
		usage := &InferUsage{}
		if err := json.Unmarshal([]byte(clear), usage); err != nil {
			answer.Body.Close()
			return nil, err
		}
		usage.ProviderChargeNanoUsd = (usage.InputTokens + usage.OutputTokens) * 1000
		usage.ChargeNanoUsd = usage.ProviderChargeNanoUsd
		charge = &inferTeeCharge{ChargeId: testTeeChargeId, Usage: usage}
	}
	if reportSigned {
		route = request.Route
	}
	return &inferTeeRelayedAnswer{
		Method:     request.Method,
		Route:      route,
		StatusCode: answer.StatusCode,
		Header:     answer.Header,
		Body:       answer.Body,
		Charge:     func() *inferTeeCharge { return charge },
	}, nil
}

// What the broker was asked.
func (self *testTeeBroker) asked() ([]*inferTeePrepareRequest, []*inferTeeInvokeRequest) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.prepares), slices.Clone(self.invokes)
}

// The path's own remote-work gate, which can lapse after the router's check passed.
type testTeeGate struct {
	stateLock sync.Mutex
	err       error
	asked     int
	// where set, run after each ask with the count so far, outside the lock: the plan asks first and each send after
	// (the beacon tests move the clock between the admission and the send)
	onAsk func(asked int)
}

// See inferTeeGate.
func (self *testTeeGate) RemoteWork(ctx context.Context, operation ComputeRemoteOperation) error {
	self.stateLock.Lock()
	if operation != ComputeRemoteModelCallTee {
		self.stateLock.Unlock()
		return errors.New("a TEE call asked for another operation")
	}
	self.asked += 1
	asked, err, onAsk := self.asked, self.err, self.onAsk
	self.stateLock.Unlock()
	if onAsk != nil {
		onAsk(asked)
	}
	return err
}

// Lapses the ticket with err from now on.
func (self *testTeeGate) lapse(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

// How many times the gate was asked.
func (self *testTeeGate) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asked
}

// The charge's operation key the broker fake gives.
var testTeeChargeId = Id{0x7e, 0xe0, 0x01}

// The dispute route, recording what it was sent.
type testTeeDisputes struct {
	stateLock sync.Mutex
	disputes  []*protocol.InferDispute
}

// See InferDisputeBroker.
func (self *testTeeDisputes) Dispute(ctx context.Context, dispute *protocol.InferDispute) (*protocol.InferDisputeAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.disputes = append(self.disputes, dispute)
	return &protocol.InferDisputeAnswer{Recorded: true}, nil
}

// What was filed.
func (self *testTeeDisputes) filed() []*protocol.InferDispute {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.disputes)
}

// The test can read back the evidence addresses the device dialed.
type testTeePathDialer interface {
	attestTlsDialer
	asked() []string
}

// The router over the real checks and the TEE path, the two synthetic providers, and the broker fake.
type testTeePathWorld struct {
	t         *testing.T
	settings  *InferSettings
	chutes    *testChutesWorld
	providers []*testTeeProvider
	// the envelope format the halves name
	envelopeId string
	policy     *ComputePolicy
	dialer     testTeePathDialer
	verifier   *AttestVerifier
	gate       *testInferPolicySource
	pathGate   *testTeeGate
	broker     *testTeeBroker
	disputes   *testTeeDisputes
	watch      *InferChargeWatch
	direct     *testInferPath
	engine     *testInferEngine
	router     *inferRouter
	// nil serves broker requests directly to a recorder.
	brokerServer *httptest.Server
	// the support log the path writes to, none where nil
	supportLog *SupportLog
	// the path is built with no charge check
	noChargeCheck bool
	// the path's nonce record; a fresh one over a test network's store where nil
	nonces *inferTeeNonceStore
	// where set, writes each instance's entry of the device's own evidence read in place of the shared fixture's (the
	// beacon tests give each instance a VM key of its own)
	evidenceEntry func(provider *testTeeProvider, instance *testTeeInstance, nonce []byte) map[string]any
	// where set, answers the device's evidence read itself where it answers true (a host past its rate)
	evidenceRefused func(writer http.ResponseWriter) bool
	// where set, the providers' halves in place of the synthetic one (the Chutes adapter's tests take the registered
	// halves)
	halves func(provider string, settings *InferSettings) (InferProviderHalf, error)
	// where set, the broker the path asks in place of broker, which then serves only the provider's side (the broker
	// client's tests put the device's client of the broker's routes here, over a stand-in of the routes' wire)
	pathBroker inferTeeBroker
	// where set, the path's runner of each fetch ahead (the pin's tests run it in place); a goroutine where nil
	ahead func(fetch func())
	// where set, the prompt cache the catalog lists for each model
	cache *InferRemoteCache
	// the TEE path the router dispatches to
	path *inferTeePath

	stateLock sync.Mutex
	received  []*testTeeReceived
}

// The synthetic endpoints, with change made to the providers before the policy is signed over them.
func newTestTeePathEndpoints(t *testing.T, chutes *testChutesWorld, change func(world *testTeePathWorld)) *testTeePathWorld {
	t.Helper()
	world := &testTeePathWorld{
		t:          t,
		settings:   DefaultInferSettings(),
		chutes:     chutes,
		envelopeId: testTeePathEnvelope,
		providers: []*testTeeProvider{
			newTestTeeProvider(t, "teeone", "synth-0001", "instance-a1", "instance-a2", "instance-a3"),
			newTestTeeProvider(t, "teetwo", "synth-0002", "instance-b1", "instance-b2"),
		},
		disputes: &testTeeDisputes{},
		direct:   &testInferPath{script: testInferAnswer("direct")},
		engine: &testInferEngine{
			capabilities: testInferDevice("darwin/arm64", InferDeviceClassDesktop, 64, true, InferAcceleratorGpu),
			script:       testInferAnswer("local"),
		},
	}
	world.broker = &testTeeBroker{world: world}
	world.pathGate = &testTeeGate{}
	if change != nil {
		change(world)
	}

	// one synthetic platform: each provider line with the image's profile under an id of its own
	tdx := world.chutes.tdx
	lines := []*ComputePolicyProvider{}
	for i, provider := range world.providers {
		line := *tdx.provider
		profile := *tdx.profile
		profile.Id = fmt.Sprintf("tdx-synth-%d", i+1)
		line.Id = provider.id
		line.Profiles = []*ComputePolicyProfile{&profile}
		line.Models = []*ComputePolicyModel{{Model: testTeePathModel, ProviderModelId: provider.modelId}}
		line.Transport = provider.transport
		if provider.unsigned {
			line.Transport = nil
		}
		lines = append(lines, &line)
	}
	tdx.policy.Providers = lines
	world.policy = testInferTeeAdmissionSign(t, tdx.policy)
	tdx.policy = world.policy
	tdx.serve()
	return world
}

// A single HTTP/1.1 exchange per pipe, with an ephemeral test root and a certificate for the fixture's hosts.
type testTeePipeDialer struct {
	t       *testing.T
	roots   *x509.CertPool
	server  *tls.Config
	handler http.Handler

	stateLock sync.Mutex
	addresses []string
}

// The verifier and collateral client each trust only their own test root.
func newTestTeePipeDialer(t *testing.T, handler http.Handler, hosts ...string) *testTeePipeDialer {
	t.Helper()
	root := newTestCollateralPki(t, "TEE fixture root", nil, true, nil)
	leaf := newTestCollateralPki(t, hosts[0], root, false, func(template *x509.Certificate) {
		template.DNSNames = hosts
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	roots := x509.NewCertPool()
	roots.AddCert(root.certificate)
	return &testTeePipeDialer{
		t:       t,
		roots:   roots,
		handler: handler,
		server: &tls.Config{
			Certificates:           []tls.Certificate{{Certificate: [][]byte{leaf.certificate.Raw}, PrivateKey: leaf.key}},
			NextProtos:             []string{"http/1.1"},
			SessionTicketsDisabled: true,
		},
	}
}

// The device gets a handshaken TLS connection to the named evidence or collateral host.
func (self *testTeePipeDialer) DialTls(ctx context.Context, address string) (*tls.Conn, error) {
	self.stateLock.Lock()
	self.addresses = append(self.addresses, address)
	self.stateLock.Unlock()
	target, err := ParseAttestTunnelTarget(address)
	if err != nil || target.Port != 443 {
		return nil, fmt.Errorf("unexpected fixture address %q", address)
	}
	client, server := net.Pipe()
	done := make(chan struct{})
	self.t.Cleanup(func() {
		server.Close()
		client.Close()
		<-done
	})
	go func() {
		defer close(done)
		// Close the raw end after the response. Two simultaneous close alerts can block on an unbuffered pipe.
		defer server.Close()
		if err := server.SetDeadline(time.Now().Add(testInferWait)); err != nil {
			self.t.Error(err)
			return
		}
		conn := tls.Server(server, self.server)
		if err := conn.Handshake(); err != nil {
			self.t.Errorf("%s TLS handshake: %v", address, err)
			return
		}
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			self.t.Errorf("%s HTTP request: %v", address, err)
			return
		}
		defer request.Body.Close()
		state := conn.ConnectionState()
		if state.ServerName != target.Host || request.Host != target.Host ||
			state.NegotiatedProtocol != "http/1.1" || request.Proto != "HTTP/1.1" {
			self.t.Errorf("unexpected TLS or HTTP target for %s", address)
			return
		}
		request.TLS = &state
		recorder := httptest.NewRecorder()
		self.handler.ServeHTTP(recorder, request)
		response := recorder.Result()
		response.Close = true
		response.ContentLength = int64(recorder.Body.Len())
		if err := response.Write(conn); err != nil {
			self.t.Errorf("%s HTTP response: %v", address, err)
		}
	}()
	conn := tls.Client(client, &tls.Config{
		ServerName: target.Host,
		RootCAs:    self.roots,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		Time:       func() time.Time { return testAttestNow },
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		client.Close()
		return nil, err
	}
	return conn, nil
}

// All requested tunnel addresses in order.
func (self *testTeePipeDialer) asked() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.addresses)
}

// Serve the four signed items testTdxWorld.serve scripts, with the original path, query and issuer headers.
func newTestTeePipeCache(t *testing.T, tdx *testTdxWorld) {
	t.Helper()
	cache := &testCollateralServer{answers: map[string]*testCollateralAnswer{}}
	handler := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		cache.stateLock.Lock()
		cache.requests = append(cache.requests, request.Clone(context.Background()))
		answer := cache.answers[request.URL.Path+"?"+request.URL.RawQuery]
		cache.stateLock.Unlock()
		if request.Method != http.MethodGet || answer == nil {
			http.NotFound(writer, request)
			return
		}
		for name, value := range answer.header {
			writer.Header().Set(name, value)
		}
		writer.WriteHeader(answer.status)
		writer.Write(answer.body)
	})
	dialer := newTestTeePipeDialer(t, handler, "collateral.test")
	client, err := NewAttestCollateralClient(&AttestCollateralClientArgs{
		Settings:        tdx.settings,
		CacheUrl:        "https://collateral.test",
		CacheHttpClient: attestTunnelHttpClient(dialer),
		Clock:           tdx.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	tdx.cache = cache
	tdx.client = client
}

// newTestChutesWorld starts a TCP collateral server during construction. Assemble the same synthetic platform
// with its test PKI, measurements, quote builder and signed collateral, using pipes for both verifier transports.
func newTestTeePipeEndpoints(t *testing.T) *testTeePathWorld {
	t.Helper()
	root := testTdxPki(t, "Intel SGX Root CA", nil, true, func(template *x509.Certificate) {
		template.CRLDistributionPoints = []string{testTdxRootCrlPoint}
	})
	platformCa := testTdxPki(t, "Intel SGX PCK Platform CA", root, true, nil)
	fmspc, err := hex.DecodeString(testTdxFmspc)
	if err != nil {
		t.Fatal(err)
	}
	pceId, err := hex.DecodeString(testTdxPceId)
	if err != nil {
		t.Fatal(err)
	}
	pck := testTdxPki(t, "Intel SGX PCK Certificate", platformCa, false, func(template *x509.Certificate) {
		template.SubjectKeyId = bytes.Repeat([]byte{0x7c}, 20)
		template.BasicConstraintsValid = true
		template.CRLDistributionPoints = []string{"https://pcs.vendor.example/sgx/certification/v4/pckcrl?ca=platform"}
		template.ExtraExtensions = []pkix.Extension{testTdxSgxExtension(t, testTdxPpid, 5, 13, pceId, fmspc)}
	})
	attestationKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tdx := &testTdxWorld{
		t:              t,
		clock:          newTestAttestClock(testAttestNow),
		settings:       DefaultAttestSettings(),
		root:           root,
		platformCa:     platformCa,
		tcbSigner:      testTdxPki(t, "Intel SGX TCB Signing", root, false, nil),
		pck:            pck,
		attestationKey: attestationKey,
		collateral: testTdxCollateral{
			issued:       testAttestNow.Add(-time.Hour),
			nextUpdate:   testAttestNow.Add(29 * 24 * time.Hour),
			evaluation:   17,
			status:       ComputePolicyTdxUpToDate,
			moduleStatus: ComputePolicyTdxUpToDate,
		},
	}
	newTestTeePipeCache(t, tdx)
	body := &tdx.body
	copy(body.teeTcbSvn[:], []byte{3, 0, 2})
	body.tdAttributes = attestTdxAttributeSeptVeDisable
	copy(body.xfam[:], []byte{0xe7, 0x1a, 0x06})
	copy(body.mrTd[:], bytes.Repeat([]byte{0x11}, len(body.mrTd)))
	for i, value := range []byte{0x21, 0x22, 0x23} {
		copy(body.rtmrs[i][:], bytes.Repeat([]byte{value}, len(body.rtmrs[i])))
	}
	bootstrap := sha256.Sum256([]byte("a test enclave's bootstrap bundle"))
	image := sha512.Sum384(append(make([]byte, sha512.Size384), bytes.Repeat([]byte{0x31}, sha512.Size384)...))
	body.rtmrs[3] = sha512.Sum384(append(image[:], attestRtmrEventDigest(bootstrap[:])...))
	tdx.profile = &ComputePolicyProfile{
		GuestVersion: "1.0.0",
		Cpu:          ComputePolicyCpuTdx,
		Mrtd:         hex.EncodeToString(body.mrTd[:]),
		Rtmr0:        hex.EncodeToString(body.rtmrs[0][:]),
		Rtmr1:        hex.EncodeToString(body.rtmrs[1][:]),
		Rtmr2:        hex.EncodeToString(body.rtmrs[2][:]),
		Rtmr3:        hex.EncodeToString(body.rtmrs[3][:]),
		Xfam:         hex.EncodeToString(body.xfam[:]),
		ExpiresMs:    testAttestNow.Add(30 * 24 * time.Hour).UnixMilli(),
		Review:       ComputePolicyReviewReproduced,
	}
	tdx.policy = &ComputePolicy{
		Version:    3,
		NotAfterMs: testAttestNow.Add(60 * 24 * time.Hour).UnixMilli(),
		Roots:      ComputePolicyRoots{IntelSgx: []string{root.sha256()}},
		Tcb: ComputePolicyTcb{
			Tdx:     ComputePolicyTdxTcb{Statuses: []string{ComputePolicyTdxUpToDate}, MinTcbEvaluationDataNumber: 17},
			MaxAges: []*ComputePolicyMaxAge{{Vendor: ComputePolicyVendorIntel, CollateralDays: 7, RevocationDays: 7}},
		},
	}
	vmKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vmRoot := newTestChutesPki(t, "sek8s-vm-root-ca", vmKey, nil, true)
	leaf := newTestChutesPki(t, "attestation-service", testChutesRsaKey(), vmRoot, false)
	tdx.provider = &ComputePolicyProvider{
		Cpus:    []string{ComputePolicyCpuTdx},
		Schemes: []string{ComputePolicySchemeChutesE2e},
		Label:   ComputeLabelAp,
		Roots:   []*ComputePolicyProviderRoot{{Name: "sek8s-vm-root-ca", Sha256: vmRoot.sha256()}},
	}
	platform := &testChutesWorld{t: t, tdx: tdx, root: vmRoot, leaf: leaf, reportSpki: leaf.certificate.RawSubjectPublicKeyInfo}
	world := newTestTeePathEndpoints(t, platform, nil)
	hosts := []string{}
	for _, provider := range world.providers {
		hosts = append(hosts, provider.transport.Evidence.Host)
	}
	world.dialer = newTestTeePipeDialer(t, http.HandlerFunc(world.serve), hosts...)
	return world
}

// The endpoints and a router with test-owned path and check sources.
func newTestTeePathWorld(t *testing.T, change func(world *testTeePathWorld)) *testTeePathWorld {
	t.Helper()
	world := newTestTeePathEndpoints(t, newTestChutesWorld(t), change)
	dialer := newTestAttestDialer(t, http.HandlerFunc(world.serve))
	world.dialer = dialer
	world.brokerServer = dialer.server
	return testTeePathWithRouter(t, world)
}

// The same router for the TCP and in-memory endpoints.
func testTeePathWithRouter(t *testing.T, world *testTeePathWorld) *testTeePathWorld {
	t.Helper()
	tdx := world.chutes.tdx
	verifier, err := NewAttestVerifier(&AttestVerifierArgs{
		Policy:     func() (*ComputePolicy, error) { return world.gate.PolicyCurrent() },
		Collateral: tdx.client,
		Dialer:     world.dialer,
		Settings:   tdx.settings,
		Clock:      tdx.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.verifier = verifier
	world.gate = &testInferPolicySource{policy: world.policy, now: testAttestNow}
	world.watch, err = NewInferChargeWatch(context.Background(), &InferChargeWatchArgs{
		Settings: world.settings,
		Disputes: world.disputes,
		Clock:    tdx.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	salts, err := NewInferRunSalts(world.settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	var charges inferTeeChargeCheck = world.watch
	if world.noChargeCheck {
		charges = nil
	}
	if world.nonces == nil {
		world.nonces = testInferTeeNonceStore(t, world.settings.Tee, testInferTeeNonceSidecarStore(t))
	}
	var pathBroker inferTeeBroker = world.broker
	if world.pathBroker != nil {
		pathBroker = world.pathBroker
	}
	path, err := newInferTeePath(&inferTeePathArgs{
		Settings:   world.settings,
		Broker:     pathBroker,
		Gate:       world.pathGate,
		Salts:      salts,
		Verifier:   func() (*AttestVerifier, error) { return world.verifier, nil },
		Nonces:     world.nonces,
		Charges:    charges,
		Halves:     world.half,
		SupportLog: world.supportLog,
		Ahead:      world.ahead,
	})
	if err != nil {
		t.Fatal(err)
	}
	world.path = path

	paths := &inferRemotePaths{
		paths: map[InferCatalogKind]InferRemotePath{InferCatalogKindTee: path, InferCatalogKindDirect: world.direct},
		errs:  map[InferCatalogKind]error{},
	}
	router, err := newInferRouter(&inferRouterArgs{
		Settings:      world.settings,
		Manifest:      testInferManifest(),
		RemotePaths:   paths,
		RemoteCatalog: &testInferRemoteCatalog{entries: world.catalogEntries()},
		Checker:       newInferSourceChecker(world.settings, testTeeCheckSources(world.gate), nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	router.setLocalEngine(world.engine)
	world.router = router
	return world
}

// The catalog models joined with their signed policy.
func (self *testTeePathWorld) catalogEntries() []*InferCatalogEntry {
	self.t.Helper()
	now := self.chutes.tdx.clock.Now()
	entries := []*InferCatalogEntry{}
	for _, provider := range self.providers {
		model := &protocol.InferCatalogModel{
			Provider:        provider.id,
			Model:           testTeePathModel,
			Kind:            protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE,
			Label:           string(ComputeLabelAp),
			Efforts:         []string{string(InferEffortOff)},
			DefaultEffort:   string(InferEffortOff),
			ContextWindow:   32768,
			MaxOutput:       4096,
			Modalities:      []string{string(InferModalityText)},
			ProviderModelId: "unsigned-catalog-id",
		}
		entry := inferJoinCatalogEntry(&InferCatalogAnswerEntry{Model: model, Entry: inferCatalogModelEntry(model)}, self.policy, now)
		if entry == nil {
			self.t.Fatalf("signed catalog omitted the path fixture for %q", provider.id)
		}
		if self.cache != nil {
			entry.Remote.Cache = self.cache.clone()
		}
		entries = append(entries, entry)
	}
	return entries
}

// The account and network facts for test calls under policy.
func testTeeCheckSources(policy InferPolicySource) *InferCheckSources {
	network := DefaultComputeNetworkModels()
	network.outsideEuAndUk = true
	return &InferCheckSources{
		Policy:          policy,
		ModelsKey:       &testInferModelsKey{read: &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}},
		ComputeBlock:    &testInferComputeBlock{network: network},
		Budgets:         &testInferBudgets{},
		Acknowledgments: &testInferAcknowledgments{scope: InferAcknowledgmentPerson, versions: map[string]uint32{}},
		Marks:           &testInferMarks{runs: map[Id][]string{}, bindings: map[string][]string{}},
		Asker:           &testInferAsker{attached: map[Id]bool{}},
	}
}

// The provider of id, or nil.
func (self *testTeePathWorld) provider(id string) *testTeeProvider {
	for _, provider := range self.providers {
		if provider.id == id {
			return provider
		}
	}
	return nil
}

// See inferTeePathArgs.Halves: the synthetic half of each provider, with the envelope format the world names.
func (self *testTeePathWorld) half(provider string, settings *InferSettings) (InferProviderHalf, error) {
	if self.provider(provider) == nil {
		return nil, newInferError(InferErrorModelRefused, "this build reaches no provider %q", provider)
	}
	if self.halves != nil {
		return self.halves(provider, settings)
	}
	return &testTeeHalf{provider: provider, envelope: &testTeeEnvelope{id: self.envelopeId}}, nil
}

// Both broker transports dispatch the requested host, headers and body to the same provider handler.
func (self *testTeePathWorld) brokerRequest(ctx context.Context, method string, host string, path string, header http.Header, body []byte) (*http.Response, error) {
	base := "https://" + host
	if self.brokerServer != nil {
		base = self.brokerServer.URL
	}
	request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Host = host
	for name, values := range header {
		request.Header[name] = values
	}
	if self.brokerServer != nil {
		return self.brokerServer.Client().Do(request)
	}
	defer request.Body.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	recorder := httptest.NewRecorder()
	self.serve(recorder, request)
	return recorder.Result(), nil
}

// Record every synthetic request, including attempts that miss all signed routes.
func (self *testTeePathWorld) recordRequest(received *testTeeReceived) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.received = append(self.received, received)
}

// Every synthetic host's answers, by the host and path each request names.
func (self *testTeePathWorld) serve(writer http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(io.LimitReader(request.Body, 1<<20))
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	received := &testTeeReceived{host: request.Host, path: request.URL.Path, header: request.Header.Clone(), body: body}
	var serve func(provider *testTeeProvider)
	for _, provider := range self.providers {
		transport := provider.transport
		resolve := func(endpoint ComputePolicyTeeEndpoint) ComputePolicyTeeEndpoint {
			endpoint.Path = strings.Replace(endpoint.Path, "{model}", provider.modelId, 1)
			return endpoint
		}
		at := ComputePolicyTeeEndpoint{Host: request.Host, Path: request.URL.Path}
		switch at {
		case resolve(transport.Evidence):
			received.endpoint = "evidence"
			serve = func(provider *testTeeProvider) { self.serveEvidence(provider, writer, request) }
		case resolve(transport.InstanceList):
			received.endpoint = "instances"
			serve = func(provider *testTeeProvider) { self.serveInstances(provider, writer) }
		case transport.Invoke:
			received.endpoint = "invoke"
			serve = func(provider *testTeeProvider) {
				if provider.invoke != nil {
					provider.invoke(self, writer, request, body)
					return
				}
				self.serveInvoke(provider, writer, request, body)
			}
		case ComputePolicyTeeEndpoint{Host: provider.plainHost, Path: testTeePathPlain}:
			received.endpoint = "plain"
			serve = func(provider *testTeeProvider) { self.servePlain(provider, writer) }
		default:
			continue
		}
		received.provider = provider.id
		self.recordRequest(received)
		serve(provider)
		return
	}
	self.recordRequest(received)
	writer.WriteHeader(http.StatusNotFound)
}

// The provider's evidence for its whole instance list, bound to the device's nonce.
func (self *testTeePathWorld) serveEvidence(provider *testTeeProvider, writer http.ResponseWriter, request *http.Request) {
	nonce, err := hex.DecodeString(request.URL.Query().Get("nonce"))
	if request.Method != http.MethodGet || err != nil || len(nonce) != 32 {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	if self.evidenceRefused != nil && self.evidenceRefused(writer) {
		return
	}
	response := *self.chutes
	tdx := *self.chutes.tdx
	response.tdx = &tdx
	response.nonce = nonce
	response.bodyNonce = hex.EncodeToString(nonce)
	response.breakSignature = provider.breakEvidence
	entries := []any{}
	for _, instance := range provider.instances {
		if self.evidenceEntry != nil {
			entries = append(entries, self.evidenceEntry(provider, instance, nonce))
			continue
		}
		response.instanceId = instance.id
		response.e2eKey = instance.publicKey()
		response.reportE2eKey = response.e2eKey
		entries = append(entries, response.entry())
	}
	json.NewEncoder(writer).Encode(map[string]any{"evidence": entries, "failed_instance_ids": []string{}, "excluded_instance_ids": []string{}})
}

// The provider's authenticated instance endpoint: each instance's key and a fresh one-use nonce.
func (self *testTeePathWorld) serveInstances(provider *testTeeProvider, writer http.ResponseWriter) {
	instances := []map[string]any{}
	for _, instance := range provider.instances {
		instances = append(instances, map[string]any{
			"instance_id":    instance.id,
			"e2e_public_key": base64.StdEncoding.EncodeToString(instance.publicKey()),
			"nonces":         []string{instance.mintNonce()},
			"load_hint":      0.25,
		})
	}
	json.NewEncoder(writer).Encode(map[string]any{"instances": instances})
}

// The provider's TEE route: the instance the headers name opens the envelope under the nonce, once, and answers in
// sealed frames, with its usage sealed and in the clear.
func (self *testTeePathWorld) serveInvoke(provider *testTeeProvider, writer http.ResponseWriter, request *http.Request, envelope []byte) {
	instance := provider.instance(request.Header.Get("x-instance-id"))
	nonce := request.Header.Get("x-e2e-nonce")
	if request.Method != http.MethodPost || request.Header.Get("x-chute-id") != provider.modelId || instance == nil || !instance.useNonce(nonce) {
		writer.WriteHeader(http.StatusForbidden)
		return
	}
	if provider.gone[instance.id] {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	if provider.busy[instance.id] {
		writer.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if provider.status != 0 {
		writer.WriteHeader(provider.status)
		return
	}
	responseKey, plain, err := instance.open(nonce, envelope)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	body := &testTeeBody{}
	if err := json.Unmarshal(plain, body); err != nil || body.Model != provider.modelId || len(body.Messages) == 0 ||
		body.Messages[0].Role != string(InferRoleSystem) || !testTeeSaltLine.MatchString(body.Messages[0].Content) {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}
	clearUsage, sealedUsage := provider.clearUsage, provider.sealedUsage
	func() {
		provider.stateLock.Lock()
		defer provider.stateLock.Unlock()
		provider.opened = append(provider.opened, string(plain))
		if provider.prefixes != nil && sealedUsage != nil {
			prefix, _ := json.Marshal(body.Messages[:len(body.Messages)-1])
			usage := *sealedUsage
			// This fake counts one token per byte.
			usage.InputTokens = uint64(len(plain))
			if provider.prefixes[instance.id] == string(prefix) {
				usage.CachedTokens = uint64(len(prefix))
			}
			provider.prefixes[instance.id] = string(prefix)
			clearUsage, sealedUsage = usage, &usage
		}
	}()
	aead, err := testTeeAead(responseKey, nonce, "response")
	if err != nil {
		writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	clear, _ := json.Marshal(clearUsage)
	writer.Header().Set("X-Test-Clear-Usage", string(clear))
	writer.WriteHeader(http.StatusOK)
	frames := &testTeeFrameWriter{writer: writer, aead: aead}
	frames.frame(testTeeFrameInit, nil)
	for i, text := range provider.answer {
		line, _ := json.Marshal(&testTeeAnswerLine{Text: text})
		frames.frame(testTeeFrameData, append(line, '\n'))
		if i == 0 && provider.stall != nil {
			if flusher, ok := writer.(http.Flusher); ok {
				flusher.Flush()
			}
			select {
			case <-request.Context().Done():
				close(provider.stall)
			case <-time.After(testInferWait):
				self.t.Errorf("%s's stalled answer was still open %s on", provider.id, testInferWait)
			}
			return
		}
	}
	last, _ := json.Marshal(&testTeeAnswerLine{Usage: sealedUsage, Done: true, Cut: provider.cut})
	frames.frame(testTeeFrameData, append(last, '\n'))
	if !provider.truncate {
		frames.frame(testTeeFrameEnd, nil)
	}
}

// The provider's plain route, outside its TEE: it answers in the clear.
func (self *testTeePathWorld) servePlain(provider *testTeeProvider, writer http.ResponseWriter) {
	clear, _ := json.Marshal(provider.clearUsage)
	writer.Header().Set("X-Test-Clear-Usage", string(clear))
	writer.WriteHeader(http.StatusOK)
	line, _ := json.Marshal(&testTeeAnswerLine{Text: "an answer from outside the TEE", Usage: &provider.clearUsage, Done: true})
	writer.Write(append(line, '\n'))
}

// Every request the synthetic hosts received.
func (self *testTeePathWorld) requests() []*testTeeReceived {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.received)
}

// The endpoints of provider's that received requests, in order.
func (self *testTeePathWorld) endpointsOf(provider string) []string {
	endpoints := []string{}
	for _, received := range self.requests() {
		if received.provider == provider {
			endpoints = append(endpoints, received.endpoint)
		}
	}
	return endpoints
}

// A request for the model of provider, the prompt its one message.
func (self *testTeePathWorld) request(provider string) *InferRequest {
	return &InferRequest{
		Model:    provider + "-" + testTeePathModel + "-" + string(InferEffortOff),
		Messages: []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: testTeePathPrompt}}}},
	}
}

// The world's policy at the next version, signed, for a test to make current.
func (self *testTeePathWorld) newerPolicy(t *testing.T) *ComputePolicy {
	t.Helper()
	newer := *self.policy
	newer.Version += 1
	return testInferTeeAdmissionSign(t, &newer)
}

// Infers the model of provider through the router, draining the stream: its events, and the stream's terminal error,
// nil for end.
func (self *testTeePathWorld) infer(t *testing.T, provider string) ([]*InferEvent, error) {
	t.Helper()
	events, err := self.router.Infer(context.Background(), self.request(provider))
	if err != nil {
		return nil, err
	}
	all := testInferDrain(t, events)
	if last := all[len(all)-1]; last.Kind == InferEventError {
		return all, last.Error
	}
	return all, nil
}

// Fails unless nothing past the prepare left the device: no invoke, no request at any invoke or plain route, no prompt
// in any request, and no other path, model or provider reached.
func (self *testTeePathWorld) requireNothingSent(t *testing.T, events []*InferEvent) {
	t.Helper()
	if _, invokes := self.broker.asked(); len(invokes) != 0 {
		t.Fatalf("%d invokes after a failed admission", len(invokes))
	}
	self.requireNoPromptOutside(t)
	for _, received := range self.requests() {
		if received.endpoint == "invoke" || received.endpoint == "plain" {
			t.Fatalf("%s's %s route received a request", received.provider, received.endpoint)
		}
	}
	for _, event := range events {
		if event.Kind == InferEventAttestation || event.Kind == InferEventText {
			t.Fatalf("a %s event from a call that sent nothing", event.Kind)
		}
	}
	self.requireNoOtherPath(t)
}

// Fails where the prompt appears in any request a synthetic host received: only an instance that opened an envelope
// reads it.
func (self *testTeePathWorld) requireNoPromptOutside(t *testing.T) {
	t.Helper()
	for _, received := range self.requests() {
		if bytes.Contains(received.body, []byte(testTeePathPrompt)) {
			t.Fatalf("%s's %s route received the prompt in the clear", received.provider, received.endpoint)
		}
	}
}

// Fails where the direct path or the local engine was called.
func (self *testTeePathWorld) requireNoOtherPath(t *testing.T) {
	t.Helper()
	if 0 < len(self.direct.called()) || 0 < len(self.engine.called()) {
		t.Fatal("a TEE call reached another path")
	}
}

// The events of kind.
func testTeeEventsOf(events []*InferEvent, kind InferEventKind) []*InferEvent {
	found := []*InferEvent{}
	for _, event := range events {
		if event.Kind == kind {
			found = append(found, event)
		}
	}
	return found
}

// Invoke spends the signed Harness agent's budget when present. The live agent stays on the request
// for the session and disclosures, and a call without an agent carries no agent to the broker.
func TestTeePathBillsTheRegisteredAgentWithoutChangingTheSession(t *testing.T) {
	for _, tc := range []struct {
		why                 string
		live, billing, want *Id
	}{
		{why: "registered Harness", live: &Id{1}, billing: &Id{2}, want: &Id{2}},
		{why: "plain call", live: &Id{1}, billing: nil, want: &Id{1}},
		{why: "empty registration", live: &Id{1}, billing: &Id{}, want: &Id{1}},
		{why: "no agent", live: nil, billing: nil, want: nil},
	} {
		world := testTeePathWithRouter(t, newTestTeePipeEndpoints(t))
		request := world.request("teeone")
		if tc.live != nil {
			live := *tc.live
			request.AgentId = &live
		}
		request.billingAgentId = tc.billing
		call, stream, err := world.router.inferWithCall(context.Background(), request)
		if err != nil {
			t.Fatalf("%s: %v", tc.why, err)
		}
		events := testInferDrain(t, stream)
		world.watch.Wait()
		if len(events) == 0 || events[len(events)-1].Kind != InferEventEnd {
			t.Fatalf("%s did not complete: %v", tc.why, testInferKinds(events))
		}
		prepares, invokes := world.broker.asked()
		if len(prepares) != 1 || len(invokes) != 1 {
			t.Fatalf("%s: got %d prepares and %d invokes", tc.why, len(prepares), len(invokes))
		}
		if !reflect.DeepEqual(invokes[0].AgentId, tc.want) {
			t.Fatalf("%s: broker agent %v, want %v", tc.why, invokes[0].AgentId, tc.want)
		}
		if call == nil || call.Request == nil || !reflect.DeepEqual(call.Request.AgentId, tc.live) ||
			!reflect.DeepEqual(request.AgentId, tc.live) {
			t.Fatalf("%s: the router did not preserve the live session agent", tc.why)
		}
	}
}

// A TEE model in a signed test policy runs through the router: the device reads its provider's evidence over its own
// TLS from the pinned host, takes prepare's key and nonce for an instance that evidence lists and binds, seals to it,
// and the broker relays to the signed route with the signed headers. The attestation event comes before the first
// token, the answer opens to its authenticated end, the usage shown is the sealed usage with the broker's charge, and a
// charge within the tolerance raises nothing. The second provider, alongside in the same policy, serves its own call on
// its own transport the same way, and neither call reaches the other provider, another route or another path.
func TestTeePathServesSignedModelsOfTwoProvidersThroughTheRouter(t *testing.T) {
	world := newTestTeePathWorld(t, nil)
	for _, id := range []string{"teeone", "teetwo"} {
		provider := world.provider(id)
		before := len(world.requests())
		events, err := world.infer(t, id)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		attestations := testTeeEventsOf(events, InferEventAttestation)
		texts := testTeeEventsOf(events, InferEventText)
		if len(attestations) != 1 || len(texts) == 0 || slices.Index(events, attestations[0]) > slices.Index(events, texts[0]) {
			t.Fatalf("%s: the attestation did not come once, before the first token", id)
		}
		answer := ""
		for _, text := range texts {
			answer += text.Text
		}
		if answer != strings.Join(provider.answer, "") {
			t.Fatalf("%s answered %q", id, answer)
		}
		_, invokes := world.broker.asked()
		invoke := invokes[len(invokes)-1]
		attest := attestations[0].Attest
		instance := provider.instance(invoke.InstanceId)
		if instance == nil {
			t.Fatalf("%s: the call went to an instance the provider does not list", id)
		}
		key := sha256.Sum256(instance.publicKey())
		if attest.GetProvider() != id || attest.GetProviderModelId() != provider.modelId || attest.GetInstanceId() != invoke.InstanceId ||
			!bytes.Equal(attest.GetKeySha256(), key[:]) || attest.GetPolicyVersion() != world.policy.Version {
			t.Fatalf("%s: the attestation does not name the verified instance and its key", id)
		}
		if invoke.Method != http.MethodPost || invoke.Route != provider.transport.Invoke ||
			!slices.Equal(invoke.Headers, provider.transport.InvokeHeaders) || invoke.ProviderModelId != provider.modelId ||
			invoke.Name != id+"-"+testTeePathModel+"-off" || !invoke.Stream {
			t.Fatalf("%s: the invoke did not take the signed route and headers", id)
		}
		if instance.useNonce(invoke.Nonce) {
			t.Fatalf("%s: the call's one-use nonce was not prepare's for the chosen instance, or was not used", id)
		}
		opened := provider.openedBodies()
		if len(opened) == 0 || !strings.Contains(opened[len(opened)-1], testTeePathPrompt) {
			t.Fatalf("%s: the chosen instance did not open the prompt", id)
		}
		usages := testTeeEventsOf(events, InferEventUsage)
		if len(usages) != 1 {
			t.Fatalf("%s: %d usage events", id, len(usages))
		}
		usage := usages[0].Usage
		if usage.InputTokens != provider.sealedUsage.InputTokens || usage.OutputTokens != provider.sealedUsage.OutputTokens ||
			usage.ChargeNanoUsd != (provider.clearUsage.InputTokens+provider.clearUsage.OutputTokens)*1000 {
			t.Fatalf("%s: the usage shown is %+v", id, usage)
		}
		endpoints := []string{}
		for _, received := range world.requests()[before:] {
			if received.provider != id {
				t.Fatalf("%s's call reached %s's %s route", id, received.provider, received.endpoint)
			}
			endpoints = append(endpoints, received.endpoint)
		}
		if !slices.Equal(endpoints, []string{"evidence", "instances", "invoke"}) {
			t.Fatalf("%s: the call reached %v", id, endpoints)
		}
	}
	if asked := world.dialer.asked(); !slices.Equal(asked, []string{"evidence.teeone.test:443", "evidence.teetwo.test:443"}) {
		t.Fatalf("the device's own TLS addressed %v", asked)
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
	world.watch.Wait()
	if 0 < len(world.watch.Mismatches()) || 0 < len(world.disputes.filed()) {
		t.Fatal("a charge within the tolerance raised charge_mismatch")
	}
}

// A prepare whose keys cover fewer than half of the instances the device's own evidence lists refuses tee_unverified,
// and nothing is sealed or sent.
func TestTeePathRefusesPrepareBelowHalfTheList(t *testing.T) {
	world := newTestTeePathWorld(t, nil)
	world.broker.keep = 1
	events, err := world.infer(t, "teeone")
	refused := testInferErrorOf(t, err, InferErrorTeeUnverified)
	if !strings.Contains(refused.Message, "covers 1 of 3") {
		t.Fatalf("refused with %q", refused.Message)
	}
	world.requireNothingSent(t, events)
}

// A broker that swaps in keys of its own, which no instance's evidence binds, gets tee_unverified, and nothing is sealed
// to its keys.
func TestTeePathRefusesKeysNoEvidenceBinds(t *testing.T) {
	world := newTestTeePathWorld(t, nil)
	world.broker.swapKeys = true
	events, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	world.requireNothingSent(t, events)
}

// Evidence whose signatures do not verify refuses tee_unverified, naming the failed checks, and nothing is sent.
func TestTeePathRefusesInvalidEvidence(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").breakEvidence = true
	})
	events, err := world.infer(t, "teeone")
	refused := testInferErrorOf(t, err, InferErrorTeeUnverified)
	if !strings.Contains(refused.Message, "verified 0 of 3") {
		t.Fatalf("refused with %q", refused.Message)
	}
	world.requireNothingSent(t, events)
}

// An answer the broker relayed from another route than the signed invoke route is tee_unverified before any of it is
// read, and the call moves nowhere else: one invoke, no other provider, path or model.
func TestTeePathRefusesAnAnswerFromAnotherRoute(t *testing.T) {
	world := newTestTeePathWorld(t, nil)
	world.broker.offRoute = true
	events, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	if _, invokes := world.broker.asked(); len(invokes) != 1 {
		t.Fatalf("%d invokes", len(invokes))
	}
	if len(testTeeEventsOf(events, InferEventAttestation)) != 0 || len(testTeeEventsOf(events, InferEventText)) != 0 {
		t.Fatal("an answer from another route reached the caller")
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
	if 0 < len(world.endpointsOf("teetwo")) {
		t.Fatal("the call reached the other provider")
	}
}

// An answer from another route that the broker reports as the signed one does not open under the call's envelope:
// tee_unverified, no attestation and no token, and nothing else tried.
func TestTeePathRefusesAnAnswerThatDoesNotOpen(t *testing.T) {
	world := newTestTeePathWorld(t, nil)
	world.broker.offRoute = true
	world.broker.reportSigned = true
	events, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	if len(testTeeEventsOf(events, InferEventAttestation)) != 0 || len(testTeeEventsOf(events, InferEventText)) != 0 {
		t.Fatal("an answer that does not open reached the caller")
	}
	if _, invokes := world.broker.asked(); len(invokes) != 1 {
		t.Fatalf("%d invokes", len(invokes))
	}
	if !slices.Equal(world.endpointsOf("teeone"), []string{"evidence", "instances", "plain"}) {
		t.Fatalf("the call reached %v", world.endpointsOf("teeone"))
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
}

// An answer cut before the envelope's sealed end fails tee_unverified once the cut shows, though its tokens came.
func TestTeePathRefusesAnAnswerCutBeforeItsEnd(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").truncate = true
	})
	_, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	world.requireNoOtherPath(t)
}

// TEEP-5's vector: the broker's charge, made from clear usage 5% over the usage sealed inside the ciphertext, raises
// charge_mismatch and files the dispute with both counts.
func TestTeePathChecksTheChargeAgainstTheSealedUsage(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").clearUsage = InferUsage{InputTokens: 1000, OutputTokens: 2100}
	})
	events, err := world.infer(t, "teeone")
	if err != nil {
		t.Fatal(err)
	}
	usages := testTeeEventsOf(events, InferEventUsage)
	if len(usages) != 1 || usages[0].Usage.OutputTokens != 2000 {
		t.Fatal("the usage shown is not the sealed usage")
	}
	// the call's model_call names the catalog version its prepare did
	attested := testTeeEventsOf(events, InferEventAttestation)
	if len(attested) != 1 {
		t.Fatalf("%d attestations, wanted 1", len(attested))
	}
	body, err := InferModelCall(&InferModelCallArgs{Usage: usages[0].Usage, Attestation: attested[0].Attest,
		Call: testInferResolvedCall(t, testInferRemoteEntry("teeone", "teeone-model", ComputeLabelAp, InferEffortHigh), InferEffortHigh)})
	if err != nil {
		t.Fatal(err)
	}
	if body.GetCatalogVersion() != testTeeCatalogVersion {
		t.Fatalf("the record names catalog version %d, wanted %d", body.GetCatalogVersion(), testTeeCatalogVersion)
	}
	world.watch.Wait()
	mismatches := world.watch.Mismatches()
	if len(mismatches) != 1 || mismatches[0].Device.OutputTokens != 2000 || mismatches[0].Charged.OutputTokens != 2100 ||
		mismatches[0].Provider != "teeone" {
		t.Fatalf("mismatches %+v", mismatches)
	}
	if filed := world.disputes.filed(); len(filed) != 1 || !bytes.Equal(filed[0].GetChargeId(), testTeeChargeId.Bytes()) {
		t.Fatal("no dispute filed with the charge's id")
	}
}

// A signed policy whose TEE provider pins no transport, as one signed before readers of the descriptor shipped, leaves
// its models refused tee_unverified before the device reads any evidence or asks the broker anything.
func TestTeePathRefusesAProviderWithoutASignedTransport(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").unsigned = true
	})
	events, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	if prepares, _ := world.broker.asked(); 0 < len(prepares) || 0 < len(world.requests()) || 0 < len(world.dialer.asked()) {
		t.Fatal("a call with no signed transport left the device")
	}
	world.requireNothingSent(t, events)
}

// A provider half whose envelope is not the format the policy pins refuses tee_unverified before anything leaves.
func TestTeePathRefusesAnEnvelopeThePolicyDoesNotPin(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.envelopeId = "other-envelope-v1"
	})
	events, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	if 0 < len(world.requests()) || 0 < len(world.dialer.asked()) {
		t.Fatal("a call with another envelope left the device")
	}
	world.requireNothingSent(t, events)
}

// A remote-work ticket that lapsed after the router's checks passed refuses the call at the path, before anything
// leaves the device.
func TestTeePathRefusesWithoutARemoteWorkTicket(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.pathGate.err = errors.New("the remote-work ticket lapsed")
	})
	events, err := world.infer(t, "teeone")
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if refused.Reason != InferRefusedRulePolicy || world.pathGate.count() != 1 {
		t.Fatalf("refused %q under %q after %d asks", refused.Message, refused.Reason, world.pathGate.count())
	}
	if 0 < len(world.requests()) || 0 < len(world.dialer.asked()) {
		t.Fatal("a call without a ticket left the device")
	}
	world.requireNothingSent(t, events)
}

// Without a registered client of the broker's TEE routes, the registered TEE path does not construct, and the router
// refuses the kind before any evidence read or prompt leaves.
func TestTeePathDoesNotConstructWithoutABrokerClient(t *testing.T) {
	// Keep this registration confined to this nonparallel test.
	previousBroker := inferTeeBrokerRegistration
	t.Cleanup(func() { inferTeeBrokerRegistration = previousBroker })
	inferTeeBrokerRegistration = nil
	if _, err := newSidecarInferTeePath(nil, DefaultInferSettings()); !errors.Is(err, errInferTeeNoBroker) {
		t.Fatalf("constructed without a broker client: %v", err)
	}
	registrations := slices.DeleteFunc(slices.Clone(inferRemotePathRegistrations), func(registration *inferRemotePathRegistration) bool {
		return registration.kind != InferCatalogKindTee
	})
	if len(registrations) != 1 {
		t.Fatal("no TEE path is registered")
	}
	path, refused := newInferRemotePaths(nil, DefaultInferSettings(), registrations).path(InferCatalogKindTee)
	if path != nil || refused == nil || refused.Code != InferErrorModelRefused || !strings.Contains(refused.Message, errInferTeeNoBroker.Error()) {
		t.Fatalf("the router's TEE kind answered %v", refused)
	}
}

// A budget fixture can move the clock between the router's check and dispatch.
type testTeeBudgetFunc func(context.Context, *InferCall) error

// See InferBudgetGate.
func (self testTeeBudgetFunc) Admit(ctx context.Context, call *InferCall) error {
	return self(ctx, call)
}

// One Sidecar router serves the same model on two signed providers. A crossed model pin or a ticket that lapses
// between the router's check and dispatch stops the registered path before evidence.
func TestTeePathServesThroughRegisteredSidecarRouter(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	world := newTestTeePipeEndpoints(t)
	if len(world.providers) != 2 || world.providers[0].id == world.providers[1].id ||
		world.providers[0].modelId == world.providers[1].modelId {
		t.Fatal("the fixture needs two distinct providers and model pins")
	}
	tdx := world.chutes.tdx
	attest := &testAttestGateWorld{testAttestStoreWorld: newTestAttestStoreWorld(t)}
	attest.clock = tdx.clock
	attest.reopen(t)
	policy, err := attest.policyStore.Offer(world.policy.document, world.policy.signature)
	if err != nil {
		t.Fatal(err)
	}
	world.policy = policy
	ticket := attest.batch(t, testAttestSitting, policy.Version, false)[0]
	attest.clock.Set(ticket.ticket.NotBefore)
	attest.keep(t, ticket)

	sidecar := testComputeSidecar()
	sidecar.ctx = ctx
	sidecar.clock = attest.clock
	sidecar.settings.Infer = world.settings
	// an enrolled test network, whose store holds the path's nonce record
	instance, _, _ := enrolledInstance(t)
	networkId := testNetworkId
	sidecar.instance, sidecar.networkId = instance, &networkId
	index := slices.IndexFunc(inferRemotePathRegistrations, func(registration *inferRemotePathRegistration) bool {
		return registration.kind == InferCatalogKindTee
	})
	if index < 0 || reflect.ValueOf(inferRemotePathRegistrations[index].construct).Pointer() != reflect.ValueOf(newSidecarInferTeePath).Pointer() {
		t.Fatal("the router did not register the Sidecar TEE constructor")
	}

	// Keep these registrations confined to this nonparallel test.
	previousBroker := inferTeeBrokerRegistration
	t.Cleanup(func() { inferTeeBrokerRegistration = previousBroker })
	inferTeeBrokerRegistration = nil
	brokerConstructions := 0
	registerInferTeeBroker(func(gotSidecar *Sidecar, settings *InferSettings) inferTeeBroker {
		if gotSidecar != sidecar || settings != world.settings {
			t.Fatal("the TEE broker constructor received another Sidecar or settings")
		}
		brokerConstructions++
		return world.broker
	})
	for _, provider := range world.providers {
		registerInferProviderHalf(provider.id, func(settings *InferSettings) (InferProviderHalf, error) {
			return world.half(provider.id, settings)
		})
		t.Cleanup(func() { delete(inferProviderHalfRegistrations, provider.id) })
	}

	registrations := slices.DeleteFunc(slices.Clone(sidecarComputeRegistrations), func(registration *sidecarComputeRegistration) bool {
		return registration.name != computeInferComponentName && registration.name != inferRunSaltsComponentName &&
			registration.name != inferChargeWatchComponentName
	})
	registrations = append(registrations,
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: attest.policyStore, gate: attest.gate}, nil
		}, nil),
		newSidecarComputeRegistration(attestVerifierComponentName, func(sidecar *Sidecar) (*AttestVerifier, error) {
			return NewAttestVerifier(&AttestVerifierArgs{
				Policy:     (&inferSidecarPolicy{sidecar: sidecar}).PolicyCurrent,
				Collateral: tdx.client,
				Dialer:     world.dialer,
				Settings:   tdx.settings,
				Clock:      tdx.clock,
			})
		}, nil),
	)
	sidecar.compute.Store(newSidecarComputeComponents(sidecar, registrations))
	t.Cleanup(sidecar.closeComputeComponents)
	router, err := sidecar.InferRouter()
	if err != nil {
		t.Fatal(err)
	}
	internalRouter := router.(*inferRouter)
	path, pathRefusal := internalRouter.remotePaths.path(InferCatalogKindTee)
	tee, ok := path.(*inferTeePath)
	if pathRefusal != nil || !ok || tee.broker != world.broker || brokerConstructions != 1 {
		t.Fatalf("registered path %T, refusal %v, broker constructions %d", path, pathRefusal, brokerConstructions)
	}

	// Supply the catalog and account facts locally. The checker reads the Sidecar's real policy gate.
	catalog := &testInferRemoteCatalog{entries: world.catalogEntries()}
	internalRouter.remoteCatalog, internalRouter.remoteCatalogErr = catalog, nil
	checker := internalRouter.checker.(*inferSourceChecker)
	checker.sources = testTeeCheckSources(checker.sources.Policy)
	salts, err := sidecar.InferRunSalts()
	if err != nil {
		t.Fatal(err)
	}

	// A real pin of the other provider still breaks the first provider's signed selection.
	request := world.request(world.providers[0].id)
	request.RunId = &Id{0x1}
	catalog.entries[0].Remote.ProviderModelId = world.providers[1].modelId
	stream, err := router.Infer(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	events := testInferDrain(t, stream)
	if len(events) != 1 || events[0].Kind != InferEventError {
		t.Fatalf("a crossed provider pin produced %v", testInferKinds(events))
	}
	testInferErrorOf(t, events[0].Error, InferErrorTeeUnverified)
	prepares, invokes := world.broker.asked()
	if len(prepares) != 0 || len(invokes) != 0 || len(world.requests()) != 0 || len(world.dialer.asked()) != 0 {
		t.Fatal("a crossed provider pin reached the fixture endpoints")
	}
	catalog.entries = world.catalogEntries()

	routes := []string{"evidence", "instances", "invoke"}
	for i, provider := range world.providers {
		request := world.request(provider.id)
		request.RunId = &Id{byte(i + 1)}
		prompt := testTeePathPrompt + " for " + provider.id
		request.Messages[0].Parts[0].Text = prompt
		saltLine := testInferSaltLineOf(t, salts, request)
		stream, err := router.Infer(ctx, request)
		if err != nil {
			t.Fatalf("%s: %v", provider.id, err)
		}
		events := testInferDrain(t, stream)
		if len(events) == 0 || events[len(events)-1].Kind != InferEventEnd || testInferText(events) != strings.Join(provider.answer, "") {
			t.Fatalf("%s did not complete its own answer: %v", provider.id, testInferKinds(events))
		}
		attestations := testTeeEventsOf(events, InferEventAttestation)
		texts := testTeeEventsOf(events, InferEventText)
		if len(attestations) != 1 || len(texts) == 0 || slices.Index(events, attestations[0]) >= slices.Index(events, texts[0]) {
			t.Fatalf("%s did not attest once before the first token", provider.id)
		}
		usage := testTeeEventsOf(events, InferEventUsage)
		if len(usage) != 1 || usage[0].Usage.InputTokens != provider.sealedUsage.InputTokens ||
			usage[0].Usage.OutputTokens != provider.sealedUsage.OutputTokens {
			t.Fatalf("%s did not show its sealed usage", provider.id)
		}
		prepares, invokes := world.broker.asked()
		if len(prepares) != i+1 || len(invokes) != i+1 {
			t.Fatalf("after %s the broker received %d prepares and %d invokes", provider.id, len(prepares), len(invokes))
		}
		prepare, invoke := prepares[i], invokes[i]
		instance := provider.instance(invoke.InstanceId)
		result := attestations[0].Attest
		if instance == nil || result.GetInstanceId() != invoke.InstanceId || result.GetProvider() != provider.id ||
			result.GetProviderModelId() != provider.modelId || result.GetPolicyVersion() != policy.Version {
			t.Fatalf("%s's attestation did not identify its signed selection", provider.id)
		}
		instances := provider.transport.InstanceList
		instances.Path = strings.Replace(instances.Path, "{model}", provider.modelId, 1)
		if prepare.Name != request.Model || prepare.Provider != provider.id || prepare.ProviderModelId != provider.modelId ||
			prepare.PolicyVersion != policy.Version || prepare.InstanceList != instances {
			t.Fatalf("%s's prepare did not use its signed model and instance list", provider.id)
		}
		key := sha256.Sum256(instance.publicKey())
		if !bytes.Equal(result.GetKeySha256(), key[:]) || prepare.RequestId != invoke.RequestId ||
			invoke.Name != request.Model || invoke.Provider != provider.id || invoke.ProviderModelId != provider.modelId ||
			invoke.PolicyVersion != policy.Version || invoke.Method != http.MethodPost || !invoke.Stream ||
			invoke.Route != provider.transport.Invoke || !slices.Equal(invoke.Headers, provider.transport.InvokeHeaders) {
			t.Fatalf("%s's invoke did not use the attested key and signed selection", provider.id)
		}
		opened := provider.openedBodies()
		var body testTeeBody
		if len(opened) != 1 || json.Unmarshal([]byte(opened[0]), &body) != nil || body.Model != provider.modelId ||
			len(body.Messages) != 2 || body.Messages[0].Content != saltLine || body.Messages[1].Content != prompt {
			t.Fatalf("%s did not open its own model, prompt and run salt", provider.id)
		}
		if got := world.endpointsOf(provider.id); !slices.Equal(got, routes) || len(world.requests()) != (i+1)*len(routes) {
			t.Fatalf("%s's call used unexpected routes: %v", provider.id, got)
		}
		if got := world.dialer.asked(); len(got) != i+1 || got[i] != provider.transport.Evidence.Host+":443" {
			t.Fatalf("%s's evidence tunnel addressed %v", provider.id, got)
		}
	}
	world.requireNoPromptOutside(t)

	checker.sources.Budgets = testTeeBudgetFunc(func(context.Context, *InferCall) error {
		attest.clock.Set(ticket.ticket.NotAfter)
		return nil
	})
	stream, err = router.Infer(ctx, request)
	if err != nil {
		t.Fatalf("the expiring call did not dispatch past the router's check: %v", err)
	}
	events = testInferDrain(t, stream)
	if len(events) != 1 || events[0].Kind != InferEventError {
		t.Fatalf("a lapsed ticket produced %v", testInferKinds(events))
	}
	refused := testInferErrorOf(t, events[0].Error, InferErrorModelRefused)
	gateErr := attest.gate.RemoteWork(ctx, ComputeRemoteModelCallTee)
	var lapse *ComputeRemoteLapsedError
	if !errors.As(gateErr, &lapse) || lapse.Reason != ComputeRemoteLapseTicketExpired ||
		refused.Reason != InferRefusedRulePolicy || refused.Message != gateErr.Error() {
		t.Fatalf("the registered path refused %v with gate lapse %v", refused, gateErr)
	}
	prepares, invokes = world.broker.asked()
	if len(prepares) != 2 || len(invokes) != 2 || len(world.requests()) != 2*len(routes) || len(world.dialer.asked()) != 2 {
		t.Fatal("a call with a lapsed ticket reached the fixture endpoints")
	}
	if sharedRouter, err := sidecar.InferRouter(); err != nil || sharedRouter != router || brokerConstructions != 1 {
		t.Fatalf("router lookup returned %v after %d broker constructions", err, brokerConstructions)
	}
}

// An instance that answers at capacity moves the call to another verified instance, under an admission and a request id
// of its own, sealed afresh to that instance's own key and nonce, on the signed route: the call is served by the one
// instance that was not busy, its attestation the only one the caller sees.
func TestTeePathMovesToAnotherVerifiedInstanceAtCapacity(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").busy = map[string]bool{"instance-a1": true, "instance-a2": true}
	})
	events, err := world.infer(t, "teeone")
	if err != nil {
		t.Fatal(err)
	}
	prepares, invokes := world.broker.asked()
	if len(prepares) != len(invokes) {
		t.Fatalf("%d prepares for %d sends", len(prepares), len(invokes))
	}
	instances := []string{}
	for i, invoke := range invokes {
		if invoke.Route != world.provider("teeone").transport.Invoke || slices.Contains(instances, invoke.InstanceId) {
			t.Fatal("a move left the signed route or went to an instance twice")
		}
		if invoke.RequestId != prepares[i].RequestId {
			t.Fatal("a move was not sent under its own prepare's request id")
		}
		instances = append(instances, invoke.InstanceId)
	}
	if len(instances) == 0 || 3 < len(instances) || instances[len(instances)-1] != "instance-a3" {
		t.Fatalf("the call went to %v", instances)
	}
	attestations := testTeeEventsOf(events, InferEventAttestation)
	if len(attestations) != 1 || attestations[0].Attest.GetInstanceId() != "instance-a3" {
		t.Fatal("the caller did not see the serving instance's attestation alone")
	}
	if attestations[0].requestId != invokes[len(invokes)-1].RequestId {
		t.Fatal("the attestation does not name the request the serving instance was sent")
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
	if 0 < len(world.endpointsOf("teetwo")) {
		t.Fatal("a move reached the other provider")
	}
}

// An instance the provider took down after its admission answers that it is not there: the call moves to another verified
// instance under an admission of its own. Where every one it was sent to is gone it ends model_refused, and capacity
// where one of them only had no room, within the same tries and nowhere else.
func TestTeePathMovesPastAnInstanceTakenDown(t *testing.T) {
	for _, test := range []struct {
		why        string
		gone, busy []string
		// the error's code, empty for a call the third instance serves
		want InferErrorCode
	}{
		{why: "two gone", gone: []string{"instance-a1", "instance-a2"}},
		{why: "one gone and one busy", gone: []string{"instance-a1"}, busy: []string{"instance-a2"}},
		{why: "all gone", gone: []string{"instance-a1", "instance-a2", "instance-a3"}, want: InferErrorModelRefused},
		{why: "gone or busy", gone: []string{"instance-a1", "instance-a2"}, busy: []string{"instance-a3"}, want: InferErrorCapacity},
	} {
		world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
			provider := world.provider("teeone")
			provider.gone, provider.busy = map[string]bool{}, map[string]bool{}
			for _, id := range test.gone {
				provider.gone[id] = true
			}
			for _, id := range test.busy {
				provider.busy[id] = true
			}
		})
		events, err := world.infer(t, "teeone")
		prepares, invokes := world.broker.asked()
		instances, requestIds := map[string]bool{}, map[Id]bool{}
		for _, invoke := range invokes {
			instances[invoke.InstanceId], requestIds[invoke.RequestId] = true, true
		}
		if len(instances) != len(invokes) || len(requestIds) != len(invokes) || 3 < len(invokes) {
			t.Fatalf("%s: %d sends went to %v under %d request ids", test.why, len(invokes), instances, len(requestIds))
		}
		for _, invoke := range invokes {
			if !slices.ContainsFunc(prepares, func(prepare *inferTeePrepareRequest) bool { return prepare.RequestId == invoke.RequestId }) {
				t.Fatalf("%s: a send had no prepare of its own", test.why)
			}
		}
		attestations := testTeeEventsOf(events, InferEventAttestation)
		if test.want == "" {
			if err != nil || len(attestations) != 1 || attestations[0].Attest.GetInstanceId() != "instance-a3" {
				t.Fatalf("%s: the call ended %v with %d attestations", test.why, err, len(attestations))
			}
		} else {
			testInferErrorOf(t, err, test.want)
			if len(invokes) != 3 || len(attestations) != 0 {
				t.Fatalf("%s: %d sends and %d attestations", test.why, len(invokes), len(attestations))
			}
		}
		world.requireNoPromptOutside(t)
		world.requireNoOtherPath(t)
		if 0 < len(world.endpointsOf("teetwo")) {
			t.Fatalf("%s: the call reached the other provider", test.why)
		}
	}
}

// With every instance of the selection at capacity the call ends capacity after trying each once, and nothing moves to
// another provider, route or path.
func TestTeePathEndsCapacityWhenEveryInstanceIsBusy(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").busy = map[string]bool{"instance-a1": true, "instance-a2": true, "instance-a3": true}
	})
	events, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorCapacity)
	_, invokes := world.broker.asked()
	instances := []string{}
	for _, invoke := range invokes {
		if slices.Contains(instances, invoke.InstanceId) {
			t.Fatal("the call went to an instance twice")
		}
		instances = append(instances, invoke.InstanceId)
	}
	if len(instances) != 3 {
		t.Fatalf("the call went to %v", instances)
	}
	if len(testTeeEventsOf(events, InferEventAttestation)) != 0 || len(testTeeEventsOf(events, InferEventText)) != 0 {
		t.Fatal("a busy instance's answer reached the caller")
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
	if 0 < len(world.endpointsOf("teetwo")) {
		t.Fatal("the call reached the other provider")
	}
}

// A remote-work ticket that lapses while prepare is out refuses the call at the send, where the path asks the gate
// again, before anything is sealed or sent.
func TestTeePathRechecksTheTicketAtTheSend(t *testing.T) {
	world := newTestTeePathWorld(t, nil)
	world.broker.onPrepare = func() {
		world.pathGate.lapse(errors.New("the remote-work ticket lapsed"))
	}
	events, err := world.infer(t, "teeone")
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if refused.Reason != InferRefusedRulePolicy || world.pathGate.count() != 2 {
		t.Fatalf("refused %q under %q after %d asks", refused.Message, refused.Reason, world.pathGate.count())
	}
	world.requireNothingSent(t, events)
}

// A policy replaced while prepare is out refuses the call tee_unverified before anything is sealed: the selection was
// admitted under a policy that is no longer the current one.
func TestTeePathRefusesAPolicyReplacedBeforeTheSend(t *testing.T) {
	world := newTestTeePathWorld(t, nil)
	newer := world.newerPolicy(t)
	world.broker.onPrepare = func() {
		world.gate.setPolicy(newer, nil)
	}
	events, err := world.infer(t, "teeone")
	refused := testInferErrorOf(t, err, InferErrorTeeUnverified)
	if !strings.Contains(refused.Message, "no longer current") {
		t.Fatalf("refused with %q", refused.Message)
	}
	world.requireNothingSent(t, events)
}

// The send checks the exact signed policy again at each instance it moves to: a policy replaced after the first
// instance answered at capacity refuses the call tee_unverified before anything is sealed to the next.
func TestTeePathRechecksThePolicyAtEachMove(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").busy = map[string]bool{"instance-a1": true, "instance-a2": true, "instance-a3": true}
	})
	newer := world.newerPolicy(t)
	world.broker.onInvoke = func() {
		world.gate.setPolicy(newer, nil)
	}
	events, err := world.infer(t, "teeone")
	refused := testInferErrorOf(t, err, InferErrorTeeUnverified)
	if !strings.Contains(refused.Message, "no longer current") {
		t.Fatalf("refused with %q", refused.Message)
	}
	if _, invokes := world.broker.asked(); len(invokes) != 1 {
		t.Fatalf("%d invokes", len(invokes))
	}
	if len(testTeeEventsOf(events, InferEventAttestation)) != 0 || len(testTeeEventsOf(events, InferEventText)) != 0 {
		t.Fatal("a busy instance's answer reached the caller")
	}
	world.requireNoPromptOutside(t)
	world.requireNoOtherPath(t)
}

// A completed answer without sealed usage keeps its authenticated events and ends tee_unverified even with a broker
// charge. It provides no usage counts to display or compare.
func TestTeePathRefusesAnAnswerThatSealedNoUsage(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").sealedUsage = nil
	})
	events, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorTeeUnverified)
	attestations := testTeeEventsOf(events, InferEventAttestation)
	texts := testTeeEventsOf(events, InferEventText)
	if len(attestations) != 1 || len(texts) == 0 || slices.Index(events, attestations[0]) > slices.Index(events, texts[0]) {
		t.Fatal("the authenticated events did not arrive with the attestation first")
	}
	if len(testTeeEventsOf(events, InferEventUsage)) != 0 || len(testTeeEventsOf(events, InferEventEnd)) != 0 {
		t.Fatal("an answer without sealed usage reported usage or completed successfully")
	}
	world.watch.Wait()
	if len(world.watch.Mismatches()) != 0 || len(world.disputes.filed()) != 0 {
		t.Fatal("the device compared a charge without sealed counts")
	}
	_, invokes := world.broker.asked()
	if len(invokes) != 1 {
		t.Fatalf("%d invokes", len(invokes))
	}
	// the broker charged it, so the attestation names the id its record needs (§6.8)
	if id := attestations[0].requestId; id == (Id{}) || id != invokes[0].RequestId {
		t.Fatalf("the attestation names the request %s, the broker charged %s", id, invokes[0].RequestId)
	}
	world.requireNoOtherPath(t)
}

// An answer can seal explicit zero counts. They reach the caller and a larger broker charge raises a mismatch.
func TestTeePathAcceptsAnAnswerThatSealedZeroUsage(t *testing.T) {
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").sealedUsage = &InferUsage{}
	})
	events, err := world.infer(t, "teeone")
	if err != nil {
		t.Fatal(err)
	}
	clear := world.provider("teeone").clearUsage
	charge := (clear.InputTokens + clear.OutputTokens) * 1000
	want := InferUsage{catalogVersion: testTeeCatalogVersion, ChargeNanoUsd: charge, ProviderChargeNanoUsd: charge}
	// the id the broker charged the call under rides on it (§6.8)
	_, invokes := world.broker.asked()
	if len(invokes) != 1 || invokes[0].RequestId == (Id{}) {
		t.Fatalf("%d invokes", len(invokes))
	}
	want.requestId = invokes[0].RequestId
	usages := testTeeEventsOf(events, InferEventUsage)
	if len(usages) != 1 || *usages[0].Usage != want {
		t.Fatal("the usage event did not carry the sealed zero counts and the broker's charge")
	}
	world.watch.Wait()
	if mismatches := world.watch.Mismatches(); len(mismatches) != 1 || mismatches[0].Device != (InferUsage{}) ||
		mismatches[0].Charged.OutputTokens != clear.OutputTokens {
		t.Fatalf("mismatches %+v", mismatches)
	}
	if filed := world.disputes.filed(); len(filed) != 1 || !bytes.Equal(filed[0].GetChargeId(), testTeeChargeId.Bytes()) {
		t.Fatal("no dispute filed with the charge's id")
	}
}

// A caller that cancels mid-answer ends the call canceled, and the path lets go of the provider's answer: the TEE
// route's request ends with the call, nothing moves elsewhere, and the support log holds no refusal.
func TestTeePathLetsGoOfTheAnswerWhenTheCallerCancels(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.provider("teeone").stall = make(chan struct{})
		world.supportLog = log
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, err := world.router.Infer(ctx, world.request("teeone"))
	if err != nil {
		t.Fatal(err)
	}
	for first := false; !first; {
		select {
		case event, ok := <-events:
			if !ok || event.Kind == InferEventError {
				t.Fatalf("the call ended before its first token: %v", event)
			}
			first = event.Kind == InferEventText
		case <-time.After(testInferWait):
			t.Fatal("no first token")
		}
	}
	cancel()
	all := testInferDrain(t, events)
	if len(all) == 0 || all[len(all)-1].Kind != InferEventError || all[len(all)-1].Error.Code != InferErrorCanceled {
		t.Fatalf("the call ended with %v", all)
	}
	select {
	case <-world.provider("teeone").stall:
	case <-time.After(testInferWait):
		t.Fatal("the TEE route's request outlived the call")
	}
	if _, invokes := world.broker.asked(); len(invokes) != 1 {
		t.Fatalf("%d invokes", len(invokes))
	}
	world.requireNoOtherPath(t)
	if 0 < len(world.endpointsOf("teetwo")) {
		t.Fatal("the call reached the other provider")
	}
	if codes := testTeeSupportLogCodes(t, log); len(codes) != 0 {
		t.Fatalf("a call its caller ended wrote %q to the support log", codes)
	}
}

// A broker can report any load. Both choices must still be uniform,
// including an endpoint the broker depicts as effectively unusable.
func TestTeePathIgnoresUnverifiedLoadHints(t *testing.T) {
	idle := &inferTeeVerifiedInvocation{instanceId: "idle", publicKey: []byte("idle")}
	busy := &inferTeeVerifiedInvocation{instanceId: "busy", publicKey: []byte("busy")}
	const draws = 3000
	for _, hint := range []float64{0, 1, 1e9} {
		busy.loadHint = hint
		first := 0
		for range draws {
			pair, err := inferDrawTeePair([]*inferTeeVerifiedInvocation{idle, busy}, rand.Reader, nil)
			if err != nil || pair.first == nil || pair.second == nil || pair.first == pair.second {
				t.Fatalf("incomplete placement %+v: %v", pair, err)
			}
			if pair.first == idle {
				first++
			}
		}
		if first < 1300 || first > 1700 {
			t.Fatalf("the broker steered %d/%d choices at hint %v", first, draws, hint)
		}
	}
	if _, err := inferDrawTeePair(nil, rand.Reader, nil); err == nil {
		t.Fatal("an empty selection ordered")
	}
	if _, err := inferDrawTeePair([]*inferTeeVerifiedInvocation{idle, busy}, bytes.NewReader(nil), nil); err == nil {
		t.Fatal("a pair drawn without randomness")
	}
}

// The path's limits are the inference settings' Tee, the defaults' own by default: a call moves at capacity only as far
// as CapacityMoveCount lets it, and a body past BodyMaxByteCount refuses context_length before anything leaves.
func TestTeePathReadsItsLimitsFromTheInferenceSettings(t *testing.T) {
	if tee := DefaultInferSettings().Tee; tee == nil || *tee != *DefaultInferTeeSettings() {
		t.Fatal("the inference defaults do not hold the TEE path's")
	}
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.settings.Tee.CapacityMoveCount = 1
		world.provider("teeone").busy = map[string]bool{"instance-a1": true, "instance-a2": true, "instance-a3": true}
	})
	events, err := world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorCapacity)
	if _, invokes := world.broker.asked(); len(invokes) != 2 || invokes[0].InstanceId == invokes[1].InstanceId {
		t.Fatalf("%d invokes where the settings allow one move", len(invokes))
	}
	if len(testTeeEventsOf(events, InferEventAttestation)) != 0 {
		t.Fatal("a busy instance's answer reached the caller")
	}

	world = newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.settings.Tee.BodyMaxByteCount = 64
	})
	events, err = world.infer(t, "teeone")
	testInferErrorOf(t, err, InferErrorContextLength)
	if 0 < len(world.requests()) || 0 < len(world.dialer.asked()) {
		t.Fatal("a body past the settings' bound left the device")
	}
	world.requireNothingSent(t, events)
}

// The infer component's codes, by code and their one field where they have one, in the order the path wrote them.
func testTeeSupportLogCodes(t *testing.T, log *SupportLog) []string {
	t.Helper()
	codes := []string{}
	for _, event := range testSupportLogBundle(t, log, nil).Document.Events {
		if event.Component != "infer" {
			continue
		}
		code := event.Code
		for _, name := range []string{"tee_refusal", "tee_charge", "count"} {
			if value, ok := event.Fields[name]; ok {
				code += " " + fmt.Sprint(value)
			}
		}
		codes = append(codes, code)
	}
	return codes
}

// Each refusal writes tee_refused with the class of the step that refused it, and nothing of the call; a move at
// capacity, a call that ends at capacity, an answer that seals no usage and a charge with no watch to check it write their
// own codes; a call served whole writes none. A refused field is a code the registry does not declare for it.
func TestTeePathWritesItsCodesToTheSupportLog(t *testing.T) {
	newerPolicy := func(world *testTeePathWorld) {
		newer := world.newerPolicy(t)
		world.broker.onPrepare = func() {
			world.gate.setPolicy(newer, nil)
		}
	}
	for _, test := range []struct {
		why    string
		change func(world *testTeePathWorld)
		// run once the world is built, before the call
		before func(world *testTeePathWorld)
		want   []string
		// the broker took the call and did not refuse it, so its error says that it may have been charged
		taken bool
	}{
		{why: "a call served whole", want: []string{}},
		{why: "no signed transport", change: func(world *testTeePathWorld) { world.provider("teeone").unsigned = true },
			want: []string{"tee_refused transport"}},
		{why: "another envelope", change: func(world *testTeePathWorld) { world.envelopeId = "other-envelope-v1" },
			want: []string{"tee_refused provider"}},
		{why: "no ticket", change: func(world *testTeePathWorld) { world.pathGate.err = errors.New("lapsed") },
			want: []string{"tee_refused ticket"}},
		{why: "a body past the bound", change: func(world *testTeePathWorld) { world.settings.Tee.BodyMaxByteCount = 64 },
			want: []string{"tee_refused too_long"}},
		{why: "prepare below half", before: func(world *testTeePathWorld) { world.broker.keep = 1 },
			want: []string{"tee_refused coverage"}},
		{why: "keys no evidence binds", before: func(world *testTeePathWorld) { world.broker.swapKeys = true },
			want: []string{"tee_refused evidence_invalid"}},
		{why: "invalid evidence", change: func(world *testTeePathWorld) { world.provider("teeone").breakEvidence = true },
			want: []string{"tee_refused evidence_invalid"}},
		{why: "a policy replaced", before: newerPolicy, want: []string{"tee_refused selection"}},
		{why: "evidence lapsed by the selection", before: func(world *testTeePathWorld) {
			world.broker.onPrepare = func() { world.chutes.tdx.clock.Set(testAttestNow.Add(world.chutes.tdx.settings.PassLifetime)) }
		}, want: []string{"tee_refused expired"}},
		{why: "prepare refused", before: func(world *testTeePathWorld) { world.broker.prepareErr = errors.New("refused") },
			want: []string{"tee_refused prepare"}},
		{why: "invoke refused", before: func(world *testTeePathWorld) { world.broker.invokeErr = errors.New("refused") },
			want: []string{"tee_refused invoke"}, taken: true},
		{why: "refused by the broker", before: func(world *testTeePathWorld) {
			world.broker.invokeErr = &ComputeServiceError{Route: "POST /v1/infer", Status: http.StatusServiceUnavailable, Code: "capacity"}
		}, want: []string{"tee_refused invoke"}},
		{why: "a server error in nobody's words", before: func(world *testTeePathWorld) {
			world.broker.invokeErr = &ComputeServiceError{Route: "POST /v1/infer", Status: http.StatusGatewayTimeout, Code: "unavailable"}
		}, want: []string{"tee_refused invoke"}, taken: true},
		{why: "an answer of another status", change: func(world *testTeePathWorld) { world.provider("teeone").status = http.StatusBadGateway },
			want: []string{"tee_refused answer_status"}, taken: true},
		{why: "a ticket lapsed at the send", before: func(world *testTeePathWorld) {
			world.broker.onPrepare = func() { world.pathGate.lapse(errors.New("lapsed")) }
		}, want: []string{"tee_refused ticket"}},
		{why: "an answer from another route", before: func(world *testTeePathWorld) { world.broker.offRoute = true },
			want: []string{"tee_refused answer_route"}, taken: true},
		{why: "an answer that does not open", before: func(world *testTeePathWorld) {
			world.broker.offRoute = true
			world.broker.reportSigned = true
		}, want: []string{"tee_refused answer_sealing"}, taken: true},
		{why: "an answer cut before its end", change: func(world *testTeePathWorld) { world.provider("teeone").truncate = true },
			want: []string{"tee_refused answer_sealing"}, taken: true},
		{why: "every instance busy", change: func(world *testTeePathWorld) {
			world.provider("teeone").busy = map[string]bool{"instance-a1": true, "instance-a2": true, "instance-a3": true}
		}, want: []string{"tee_instance_busy", "tee_instance_busy", "tee_capacity 2-9"}},
		{why: "every instance gone", change: func(world *testTeePathWorld) {
			world.provider("teeone").gone = map[string]bool{"instance-a1": true, "instance-a2": true, "instance-a3": true}
		}, want: []string{"tee_instance_gone", "tee_instance_gone", "tee_instance_gone", "tee_refused answer_status"}},
		{why: "no sealed usage", change: func(world *testTeePathWorld) { world.provider("teeone").sealedUsage = nil },
			want: []string{"tee_usage_unsealed", "tee_refused answer_sealing"}, taken: true},
	} {
		log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
		world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
			world.supportLog = log
			if test.change != nil {
				test.change(world)
			}
		})
		if test.before != nil {
			test.before(world)
		}
		_, err := world.infer(t, "teeone")
		if failure := (*InferError)(nil); errors.As(err, &failure) && failure.taken != test.taken || err == nil && test.taken {
			t.Fatalf("%s: the call ended with %+v, want one that may have been charged: %v", test.why, err, test.taken)
		}
		world.watch.Wait()
		if codes := testTeeSupportLogCodes(t, log); !slices.Equal(codes, test.want) {
			t.Fatalf("%s: the support log holds %q, want %q", test.why, codes, test.want)
		}
		if refused := testSupportLogEvents(testSupportLogBundle(t, log, nil).Document, "support_log.field_refused"); 0 < len(refused) {
			t.Fatalf("%s: the path wrote a field its code does not declare", test.why)
		}
	}

	// a path with no charge check writes that the charge went unchecked
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
		world.supportLog = log
		world.noChargeCheck = true
	})
	if _, err := world.infer(t, "teeone"); err != nil {
		t.Fatal(err)
	}
	if codes := testTeeSupportLogCodes(t, log); !slices.Equal(codes, []string{"tee_charge_unchecked no_watch"}) {
		t.Fatalf("with no charge check the support log holds %q", codes)
	}
}

func init() {
	registerSupportLogCanaryDriver("infer", testTeePathSupportLogCanary)
}

// The TEE path's inputs, with the canary corpus in them: a prompt and an agent of the corpus's, through a call served
// whole, a call whose evidence fails, a call every instance answers busy and an answer that seals no usage, each writing
// its codes to log.
func testTeePathSupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	agentId, err := IdFromBytes(testSupportLogCanaryIds[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(world *testTeePathWorld){
		nil,
		func(world *testTeePathWorld) { world.provider("teeone").breakEvidence = true },
		func(world *testTeePathWorld) {
			world.provider("teeone").busy = map[string]bool{"instance-a1": true, "instance-a2": true, "instance-a3": true}
		},
		func(world *testTeePathWorld) { world.provider("teeone").sealedUsage = nil },
	} {
		world := newTestTeePathWorld(t, func(world *testTeePathWorld) {
			world.supportLog = log
			if change != nil {
				change(world)
			}
		})
		request := world.request("teeone")
		request.AgentId = &agentId
		request.Messages = append(request.Messages, &InferMessage{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: strings.Join(testSupportLogCanaryStrings, "\n")}}})
		events, err := world.router.Infer(context.Background(), request)
		if err != nil {
			t.Fatal(err)
		}
		testInferDrain(t, events)
		world.watch.Wait()
	}
}

// Withdraw a current billing outcome or Owner authorization after the
// draw. A previously valid anonymous dispatch cannot seal or invoke.
func TestTeePathRechecksAnonymousAtSend(t *testing.T) {
	for _, viaOwner := range []bool{false, true} {
		world := newTestTeePathWorld(t, nil)
		source := world.router.checker.(*inferSourceChecker).sources.ComputeBlock.(*testInferComputeBlock)
		network := source.network
		network.outsideEuAndUk = !viaOwner
		network.AnonymousEu = viaOwner
		network.ownerApprovedAnonymousEu = viaOwner
		world.pathGate.onAsk = func(asked int) {
			if asked == 2 {
				next := *network
				next.ownerApprovedAnonymousEu = false
				next.outsideEuAndUk = false
				source.network = &next
			}
		}
		events, err := world.infer(t, "teeone")
		refused := testInferErrorOf(t, err, InferErrorTeeUnverified)
		if !strings.Contains(refused.Message, "anonymous_eu") || source.network == network {
			t.Fatalf("wrong send refusal %q", refused.Message)
		}
		world.requireNothingSent(t, events)
	}
}

// The broker relayed an answer and gave no charge: the usage says so, since a cost of nothing would read as a free call.
func TestInferTeeUsageSaysItsChargeHasNotCome(t *testing.T) {
	path := &inferTeePath{log: NewNoopLogger(), supportLog: SupportLogOrNone(nil)}
	sealed := &InferUsage{InputTokens: 12, OutputTokens: 3, ChargeNanoUsd: 7}
	for _, sample := range []struct {
		charge  func() *inferTeeCharge
		cost    uint64
		unknown bool
	}{
		{charge: nil, unknown: true},
		{charge: func() *inferTeeCharge { return nil }, unknown: true},
		{charge: func() *inferTeeCharge { return &inferTeeCharge{} }, unknown: true},
		{charge: func() *inferTeeCharge { return &inferTeeCharge{Usage: &InferUsage{ChargeNanoUsd: 250}} }, cost: 250},
	} {
		events := []*InferEvent{}
		path.finish(&InferCall{Name: "engy-glm-5.2-high"}, &inferTeePlan{}, &inferTeeRelayedAnswer{Charge: sample.charge}, sealed, func(event *InferEvent) {
			events = append(events, event)
		})
		if len(events) != 1 || events[0].Kind != InferEventUsage {
			t.Fatalf("the call ended with %+v", events)
		}
		if usage := events[0].Usage; usage.InputTokens != 12 || usage.ChargeNanoUsd != sample.cost || usage.ChargeUnknown() != sample.unknown {
			t.Errorf("the usage reads %+v, want a charge of %d, unknown %t", usage, sample.cost, sample.unknown)
		}
	}
}
