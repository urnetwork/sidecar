//go:build !js

// FakeTeeService's invoke route (CTEST-M15-01; DESIGN-COMPUTE §6.6): one sealed call opened inside the named instance,
// answered from the script and sealed to the response key the request carried.
//
// The envelope is written here from Chutes' published construction and shares no code with INFER's client, so a mistake
// in either shows as a frame the other cannot open:
//
//	frame     ML-KEM-768 ciphertext (1088 bytes), then a 12-byte nonce, then ChaCha20-Poly1305's ciphertext and tag
//	key       HKDF-SHA256 (RFC 5869) of the shared secret, salted by the KEM ciphertext's first 16 bytes, its info
//	          e2e-req-v1 for a request and e2e-resp-v1 for an answer; no associated data
//	plaintext one gzip member of a JSON object; a request's also holds e2e_response_pk, the caller's ML-KEM-768 key in
//	          standard base64
//
// A signed call is paid from its hotkey's balance (provider_tee.go), one under the API key from no balance held here.
// A call takes the next FakeTeeTurn once its nonce is spent, its instance has room and its envelope opened; one with no
// turn left answers 500 with ErrFakeProviderUnscripted. A turn may tamper with its answer (FakeTeeTamper), counted in
// FaultCount as it is sent. Each call that ran leaves a usage record under its invocation id (Records), which the turn
// may set apart from the usage it sealed, or leave out. A service that streams answers as provider_tee_stream.go says.

package computetest

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// The invoke route and the envelope's sizes and labels: identifiers of Chutes' format.
const (
	fakeTeeInvokePath           = "/e2e/invoke"
	fakeEnvelopeCiphertextSize  = 1088
	fakeEnvelopeNonceSize       = 12
	fakeEnvelopeTagSize         = 16
	fakeEnvelopeRequestLabel    = "e2e-req-v1"
	fakeEnvelopeResponseLabel   = "e2e-resp-v1"
	fakeEnvelopeResponseKeyName = "e2e_response_pk"
)

// What a turn does to its sealed answer on its way out.
type FakeTeeTamper string

const (
	// One byte of the sealed text flipped.
	FakeTeeTamperFlip FakeTeeTamper = "flip"
	// The frame's last bytes dropped, or bytes added after it.
	FakeTeeTamperCut    FakeTeeTamper = "cut"
	FakeTeeTamperAppend FakeTeeTamper = "append"
	// The service's previous answer sent again in place of this one.
	FakeTeeTamperReplay FakeTeeTamper = "replay"
	// Sealed to another response key, or under a request's label.
	FakeTeeTamperKey   FakeTeeTamper = "other_key"
	FakeTeeTamperLabel FakeTeeTamper = "other_label"
	// The answer's JSON as it is, unsealed.
	FakeTeeTamperPlain FakeTeeTamper = "plain"
)

// Every tamper.
var FakeTeeTampers = []FakeTeeTamper{
	FakeTeeTamperFlip,
	FakeTeeTamperCut,
	FakeTeeTamperAppend,
	FakeTeeTamperReplay,
	FakeTeeTamperKey,
	FakeTeeTamperLabel,
	FakeTeeTamperPlain,
}

// One tool call of an answer.
type FakeTeeToolCall struct {
	Id        string
	Name      string
	Arguments string
}

// One scripted answer to one opened call.
type FakeTeeTurn struct {
	// The model whose next call it answers, by the provider's id; empty answers the next call of any.
	ModelId string
	// Text the opened request holds, so calls made at once each take their own turn; empty answers any call.
	Match string
	// The model id the answer names; empty names the one asked for.
	ServedModel string
	Reasoning   string
	Text        string
	ToolCalls   []*FakeTeeToolCall
	// Empty is stop, or tool_calls where the answer calls tools.
	FinishReason string
	// The usage sealed inside the answer; UsageNone seals none. Under a cache, its input and cached tokens are the
	// cache's, whatever it says of them.
	Usage     *FakeInferenceUsage
	UsageNone bool
	// The usage the provider records and bills in the clear; nil is the sealed usage. RecordNone records nothing.
	RecordedUsage *FakeInferenceUsage
	RecordNone    bool
	// An error status in place of an answer, once the envelope opened; nothing billed.
	ErrorStatus int
	ErrorBody   string
	// Holds the answer until released, or until the caller goes: a whole one, or a streamed one after AfterDeltas chunks.
	Stall *ScriptedStall
	// Empty for none.
	Tamper FakeTeeTamper
	// The answer names no invocation id.
	InvocationIdNone bool
	// Sees the opened request.
	OnOpen func(body []byte)
}

// One call that reached an instance.
type FakeTeeCall struct {
	InvocationId string
	ModelId      string
	InstanceId   string
	Nonce        string
	// The hotkey that signed it by btauth/1 and pays for it; empty for a call under the API key.
	Hotkey string
	// The request as sealed, and as the instance opened it, its response key among its members.
	Envelope []byte
	Body     []byte
	// The answer's JSON, or a streamed one's text, before it was sealed, and the bytes sent.
	Answer []byte
	Sent   []byte
	Usage  *FakeInferenceUsage
	Tamper FakeTeeTamper
	Err    error
	// On the provider's clock.
	Started time.Time
	Ended   time.Time
	header  http.Header
}

// The clear headers the provider saw.
func (self *FakeTeeCall) Header() http.Header {
	return self.header.Clone()
}

// Appends turns: an opened call takes the first one left that names its model, or none, and whose text it holds.
func (self *FakeTeeService) Script(turns ...*FakeTeeTurn) error {
	for _, turn := range turns {
		switch {
		case turn == nil:
			return fmt.Errorf("%w: a nil turn", ErrFakeProviderInvalid)
		case turn.ErrorStatus == 0 && turn.Usage == nil && !turn.UsageNone:
			return fmt.Errorf("%w: a turn that neither seals usage nor says it seals none", ErrFakeProviderInvalid)
		case turn.UsageNone && !turn.RecordNone && turn.RecordedUsage == nil && turn.ErrorStatus == 0:
			return fmt.Errorf("%w: a turn that seals no usage says what it records", ErrFakeProviderInvalid)
		case turn.Tamper != "" && !slices.Contains(FakeTeeTampers, turn.Tamper):
			return fmt.Errorf("%w: no tamper %q", ErrFakeProviderInvalid, turn.Tamper)
		case turn.Tamper != "" && self.streams:
			return fmt.Errorf("%w: a streamed answer's chunks are changed by FakeBrokerFaults", ErrFakeProviderInvalid)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.turns = append(self.turns, turns...)
	return nil
}

// The turns no call has taken.
func (self *FakeTeeService) Remaining() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.turns)
}

// Every call that reached an instance with a nonce it took, oldest first, copies.
func (self *FakeTeeService) Calls() []*FakeTeeCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	calls := []*FakeTeeCall{}
	for _, call := range self.calls {
		copied := *call
		calls = append(calls, &copied)
	}
	return calls
}

// The provider's usage records of the calls it ran.
func (self *FakeTeeService) Records() *FakeUsageRecords {
	return self.records
}

// HKDF-SHA256 for one 32-byte key: extract, then the first block of expand.
func fakeEnvelopeKey(secret []byte, salt []byte, label string) []byte {
	extract := hmac.New(sha256.New, salt)
	extract.Write(secret)
	expand := hmac.New(sha256.New, extract.Sum(nil))
	expand.Write([]byte(label))
	expand.Write([]byte{1})
	return expand.Sum(nil)
}

// Opens a frame sealed to key under label: the JSON inside, at most maxByteCount bytes.
func fakeEnvelopeOpen(key *mlkem.DecapsulationKey768, frame []byte, label string, maxByteCount int64) ([]byte, error) {
	head := fakeEnvelopeCiphertextSize + fakeEnvelopeNonceSize
	if len(frame) <= head+fakeEnvelopeTagSize {
		return nil, fmt.Errorf("%w: a frame of %d bytes", ErrFakeTeeEnvelope, len(frame))
	}
	ciphertext := frame[:fakeEnvelopeCiphertextSize]
	secret, err := key.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFakeTeeEnvelope, err)
	}
	aead, err := chacha20poly1305.New(fakeEnvelopeKey(secret, ciphertext[:16], label))
	if err != nil {
		return nil, err
	}
	compressed, err := aead.Open(nil, frame[fakeEnvelopeCiphertextSize:head], frame[head:], nil)
	if err != nil {
		return nil, fmt.Errorf("%w: it does not authenticate", ErrFakeTeeEnvelope)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFakeTeeEnvelope, err)
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxByteCount+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrFakeTeeEnvelope, err)
	case maxByteCount < int64(len(body)):
		return nil, fmt.Errorf("%w: past %d bytes", ErrFakeTeeEnvelope, maxByteCount)
	}
	return body, nil
}

// Seals body to publicKey under label.
func fakeEnvelopeSeal(publicKey []byte, body []byte, label string) ([]byte, error) {
	key, err := mlkem.NewEncapsulationKey768(publicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: its response key: %w", ErrFakeTeeEnvelope, err)
	}
	compressed := &bytes.Buffer{}
	writer := gzip.NewWriter(compressed)
	if _, err := writer.Write(body); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	secret, ciphertext := key.Encapsulate()
	aead, err := chacha20poly1305.New(fakeEnvelopeKey(secret, ciphertext[:16], label))
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, fakeEnvelopeNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	frame := append(slices.Clone(ciphertext), nonce...)
	return aead.Seal(frame, nonce, compressed.Bytes(), nil), nil
}

// Opens a request sealed to the instance's current key, as the instance does: for a test holding a client's sealer to
// Chutes' construction.
func (self *FakeTeeInstance) OpenRequest(frame []byte) ([]byte, error) {
	self.service.stateLock.Lock()
	key := self.key
	self.service.stateLock.Unlock()
	return fakeEnvelopeOpen(key, frame, fakeEnvelopeRequestLabel, self.service.settings.PlaintextMaxByteCount)
}

// Seals answer to the response key request carries, as the instance does.
func (self *FakeTeeInstance) SealAnswer(request []byte, answer []byte) ([]byte, error) {
	key, err := fakeEnvelopeResponseKey(request)
	if err != nil {
		return nil, err
	}
	return fakeEnvelopeSeal(key, answer, fakeEnvelopeResponseLabel)
}

// The response key an opened request carries.
func fakeEnvelopeResponseKey(request []byte) ([]byte, error) {
	members := map[string]json.RawMessage{}
	encoded := ""
	if err := json.Unmarshal(request, &members); err != nil {
		return nil, fmt.Errorf("%w: not a JSON object", ErrFakeTeeEnvelope)
	}
	if err := json.Unmarshal(members[fakeEnvelopeResponseKeyName], &encoded); err != nil {
		return nil, fmt.Errorf("%w: it carries no response key", ErrFakeTeeEnvelope)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != mlkem.EncapsulationKeySize768 {
		return nil, fmt.Errorf("%w: its response key is no ML-KEM-768 key", ErrFakeTeeEnvelope)
	}
	return key, nil
}

// Spends the nonce of a call for modelId on instanceId and takes the instance's room: the instance, or why not. The
// nonce is spent by its first use whatever follows, but not by a call that names another instance than its own. hotkey
// pays for the call; empty for one that no balance here pays for.
func (self *FakeTeeService) admit(modelId string, instanceId string, nonce string, hotkey string, now time.Time) (*FakeTeeInstance, int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	instance := self.instanceWithLock(instanceId)
	if instance == nil || instance.withdrawn || instance.modelId != modelId {
		if given := self.nonces[nonce]; given != nil && given.instance == instance && !given.spent {
			// taken down since it gave the nonce
			given.spent = true
			self.records.unserved(nonce)
		}
		return nil, http.StatusNotFound, fmt.Errorf("%w: instance %q of model %q", ErrFakeTeeUnserved, instanceId, modelId)
	}
	given := self.nonces[nonce]
	switch {
	case given == nil:
		return nil, http.StatusForbidden, fmt.Errorf("%w: it was never given", ErrFakeTeeNonce)
	case given.instance != instance:
		return nil, http.StatusForbidden, fmt.Errorf("%w: it is another instance's", ErrFakeTeeNonce)
	case given.spent:
		return nil, http.StatusForbidden, fmt.Errorf("%w: it is spent", ErrFakeTeeNonce)
	case !now.Before(given.expires):
		return nil, http.StatusForbidden, fmt.Errorf("%w: it has expired", ErrFakeTeeNonce)
	}
	given.spent = true
	if hotkey != "" && self.provider.Balance(hotkey) <= 0 {
		self.records.unserved(nonce)
		return nil, http.StatusPaymentRequired, ErrFakeTeeBalance
	}
	if instance.capacity < 0 || 0 < instance.capacity && instance.capacity <= instance.activeCount {
		self.records.unserved(nonce)
		return nil, http.StatusTooManyRequests, fmt.Errorf("%w: instance %q", ErrFakeTeeCapacity, instanceId)
	}
	instance.activeCount += 1
	return instance, 0, nil
}

// One sealed call. See the file header.
func (self *FakeTeeService) serveInvoke(writer http.ResponseWriter, request *http.Request) {
	envelope, err := io.ReadAll(io.LimitReader(request.Body, self.settings.RequestMaxByteCount+1))
	if err != nil {
		self.refuse(writer, request, http.StatusBadRequest, err)
		return
	}
	header := request.Header
	switch {
	case self.settings.RequestMaxByteCount < int64(len(envelope)):
		self.refuse(writer, request, http.StatusRequestEntityTooLarge, fmt.Errorf("%w: past %d bytes", ErrFakeTeeEnvelope, self.settings.RequestMaxByteCount))
		return
	case header.Get("X-E2E-Stream") == strconv.FormatBool(!self.streams):
		self.refuse(writer, request, http.StatusNotImplemented, ErrFakeTeeStream)
		return
	case header.Get("X-E2E-Stream") != strconv.FormatBool(self.streams) || header.Get("Content-Type") != "application/octet-stream":
		self.refuse(writer, request, http.StatusBadRequest, fmt.Errorf("%w: its headers are not a sealed call's", ErrFakeTeeEnvelope))
		return
	}
	hotkey, status, err := self.authorized(request, envelope)
	if err != nil {
		self.refuse(writer, request, status, err)
		return
	}
	modelId, nonce := header.Get("X-Chute-Id"), header.Get("X-E2E-Nonce")
	started := self.clock.Now()
	instance, status, err := self.admit(modelId, header.Get("X-Instance-Id"), nonce, hotkey, started)
	if err != nil {
		self.refuse(writer, request, status, err)
		return
	}
	self.stateLock.Lock()
	call := &FakeTeeCall{
		InvocationId: "inv-" + hex.EncodeToString(fakeBytes(self.seed, fmt.Sprintf("invocation %d", len(self.calls)), 12)),
		ModelId:      modelId, InstanceId: instance.id, Nonce: nonce, Hotkey: hotkey, Envelope: envelope, Started: started, header: header.Clone(),
	}
	self.calls = append(self.calls, call)
	key, firstToken := instance.key, instance.firstToken
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		instance.activeCount -= 1
		call.Ended = self.clock.Now()
	}()
	fail := func(status int, err error) {
		self.stateLock.Lock()
		call.Err = err
		self.stateLock.Unlock()
		self.records.unserved(nonce)
		self.refuse(writer, request, status, err)
	}

	body, err := fakeEnvelopeOpen(key, envelope, fakeEnvelopeRequestLabel, self.settings.PlaintextMaxByteCount)
	if err != nil {
		fail(http.StatusBadRequest, err)
		return
	}
	self.stateLock.Lock()
	call.Body = body
	self.stateLock.Unlock()
	responseKey, err := fakeEnvelopeResponseKey(body)
	if err != nil {
		fail(http.StatusBadRequest, err)
		return
	}
	asked := &struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}{}
	if err := json.Unmarshal(body, asked); err != nil || asked.Stream != self.streams || asked.Model != modelId {
		fail(http.StatusBadRequest, fmt.Errorf("%w: it asks model %q, streaming %t, under the header's %q", ErrFakeTeeUnserved, asked.Model, asked.Stream, modelId))
		return
	}
	self.stateLock.Lock()
	var turn *FakeTeeTurn
	if index := slices.IndexFunc(self.turns, func(turn *FakeTeeTurn) bool {
		return (turn.ModelId == "" || turn.ModelId == modelId) && bytes.Contains(body, []byte(turn.Match))
	}); 0 <= index {
		turn = self.turns[index]
		self.turns = slices.Delete(self.turns, index, index+1)
	}
	self.stateLock.Unlock()
	if turn == nil {
		fail(http.StatusInternalServerError, ErrFakeProviderUnscripted)
		return
	}
	if turn.OnOpen != nil {
		turn.OnOpen(slices.Clone(body))
	}
	if turn.ErrorStatus != 0 {
		fail(turn.ErrorStatus, errors.New(turn.ErrorBody))
		return
	}
	if 0 < firstToken {
		select {
		case <-self.clock.After(firstToken):
		case <-request.Context().Done():
		}
	}
	if turn.Stall != nil && !self.streams {
		turn.Stall.hold(request.Context())
	}
	if err := request.Context().Err(); err != nil {
		fail(http.StatusServiceUnavailable, fmt.Errorf("the caller went: %w", err))
		return
	}
	if self.streams {
		self.answerStreamed(writer, request, call, turn, responseKey, fail)
		return
	}
	self.answer(writer, request, call, turn, responseKey, fail)
}

// The usage turn's answer to call seals: under a cache, its input and cached tokens are the cache's.
func (self *FakeTeeService) turnUsage(call *FakeTeeCall, turn *FakeTeeTurn) (*FakeInferenceUsage, error) {
	if turn.Usage == nil || self.cache == nil {
		return turn.Usage, nil
	}
	read, err := self.cache.Observe(FakePrefixCacheKey{Instance: call.InstanceId, Account: self.slug}, call.Body)
	if err != nil {
		return nil, err
	}
	return &FakeInferenceUsage{
		InputTokens: uint64(read.InputTokenCount), CachedInputTokens: uint64(read.ReadTokenCount),
		OutputTokens: turn.Usage.OutputTokens, ReasoningTokens: turn.Usage.ReasoningTokens,
	}, nil
}

// Seals, tampers with and sends turn's answer to call, and records its usage.
func (self *FakeTeeService) answer(writer http.ResponseWriter, request *http.Request, call *FakeTeeCall, turn *FakeTeeTurn, responseKey []byte, fail func(status int, err error)) {
	usage, err := self.turnUsage(call, turn)
	if err != nil {
		fail(http.StatusInternalServerError, err)
		return
	}
	answer, err := fakeTeeCompletion(call, turn, usage, self.clock.Now())
	if err != nil {
		fail(http.StatusInternalServerError, err)
		return
	}
	label := fakeEnvelopeResponseLabel
	switch turn.Tamper {
	case FakeTeeTamperKey:
		other, err := self.instanceKey("another response key", 0)
		if err != nil {
			fail(http.StatusInternalServerError, err)
			return
		}
		responseKey = other.EncapsulationKey().Bytes()
	case FakeTeeTamperLabel:
		label = fakeEnvelopeRequestLabel
	}
	frame, err := fakeEnvelopeSeal(responseKey, answer, label)
	if err != nil {
		fail(http.StatusInternalServerError, err)
		return
	}
	sent := slices.Clone(frame)
	self.stateLock.Lock()
	previous := self.lastFrame
	self.lastFrame = frame
	self.stateLock.Unlock()
	switch turn.Tamper {
	case FakeTeeTamperFlip:
		sent[len(sent)-fakeEnvelopeTagSize-1] ^= 0x01
	case FakeTeeTamperCut:
		sent = sent[:len(sent)-fakeEnvelopeTagSize]
	case FakeTeeTamperAppend:
		sent = append(sent, make([]byte, fakeEnvelopeTagSize)...)
	case FakeTeeTamperReplay:
		if previous == nil {
			fail(http.StatusInternalServerError, fmt.Errorf("%w: no earlier answer to replay", ErrFakeProviderInvalid))
			return
		}
		sent = previous
	case FakeTeeTamperPlain:
		sent = answer
	}
	recorded := turn.RecordedUsage
	if recorded == nil {
		recorded = usage
	}
	self.keepAnswer(call, turn, answer, sent, usage, recorded)
	writer.Header().Set("Content-Type", "application/octet-stream")
	if !turn.InvocationIdNone {
		writer.Header().Set(self.settings.InvocationIdHeader, call.InvocationId)
	}
	writer.WriteHeader(http.StatusOK)
	writer.Write(sent)
}

// Keeps what call was answered, the usage it sealed and, unless turn records none, what the provider bills for it.
func (self *FakeTeeService) keepAnswer(call *FakeTeeCall, turn *FakeTeeTurn, answer []byte, sent []byte, usage *FakeInferenceUsage, recorded *FakeInferenceUsage) {
	nonceDigest := sha256.Sum256([]byte(call.Nonce))
	record := &FakeUsageRecord{
		ProviderRequestId: call.InvocationId, ModelId: call.ModelId, InstanceId: call.InstanceId, NonceDigest: nonceDigest[:],
		Usage: recorded, Started: call.Started,
	}
	self.stateLock.Lock()
	model := self.modelWithLock(call.ModelId)
	if model != nil && recorded != nil {
		record.ChargeMicroUsd = model.Model.chargeMicro(recorded)
	}
	call.Answer, call.Sent, call.Usage, call.Tamper = answer, sent, usage, turn.Tamper
	if turn.Tamper != "" {
		self.faultCounts[string(turn.Tamper)] += 1
	}
	self.stateLock.Unlock()
	if !turn.RecordNone {
		self.records.Add(record)
		if call.Hotkey != "" {
			self.provider.debit(call.Hotkey, record.ChargeMicroUsd)
		}
	}
}

// The model that turn's answer to call names, and why it finished.
func (self *FakeTeeTurn) names(call *FakeTeeCall) (string, string) {
	served, finish := self.ServedModel, self.FinishReason
	if served == "" {
		served = call.ModelId
	}
	switch {
	case finish != "":
	case 0 < len(self.ToolCalls):
		finish = "tool_calls"
	default:
		finish = "stop"
	}
	return served, finish
}

// turn as one chat.completion.
func fakeTeeCompletion(call *FakeTeeCall, turn *FakeTeeTurn, usage *FakeInferenceUsage, now time.Time) ([]byte, error) {
	served, finish := turn.names(call)
	message := map[string]any{"role": "assistant", "content": nil}
	if turn.Text != "" {
		message["content"] = turn.Text
	}
	if turn.Reasoning != "" {
		message["reasoning_content"] = turn.Reasoning
	}
	if 0 < len(turn.ToolCalls) {
		toolCalls := []map[string]any{}
		for _, toolCall := range turn.ToolCalls {
			toolCalls = append(toolCalls, map[string]any{
				"id": toolCall.Id, "type": "function", "function": map[string]string{"name": toolCall.Name, "arguments": toolCall.Arguments},
			})
		}
		message["tool_calls"] = toolCalls
	}
	completion := map[string]any{
		"id": call.InvocationId, "object": "chat.completion", "created": now.Unix(), "model": served,
		"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
	}
	if usage != nil {
		completion["usage"] = fakeProviderUsageOf(usage)
	}
	return json.Marshal(completion)
}
