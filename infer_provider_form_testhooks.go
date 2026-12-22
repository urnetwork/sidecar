//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// A provider's device half with some of its models on the Messages or Responses API, for the CACHE tests (INTEGRATION.md
// 10.8; DESIGN-COMPUTE §50.10). No registered seller speaks either yet: entry 20's frontier routes bring them, and the
// build's own writers (infer_provider_cache_form.go) and usage forms (infer_provider_usage.go) wait for them. This half
// joins the two on the direct path, so a test's provider is reached by the device's router, checks, authorization,
// salts and settlement, and the bytes it receives are the ones this build writes. It reads each API's stream. No real
// seller signs a receipt on either API; the stand-in signs one in engy's framing whose usage is the API's own member, a
// write's lifetimes apart, so a call settles at the broker from what the provider counted (InferFormReceiptRead, which
// computeservice's provider_form_testhooks.go reads it by too). A model it is given no API for keeps the registered
// half, Chat Completions. Only the sidecar_testhooks build has it (§22.4).

package sidecar

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
)

// What NewInferFormHalfForTest builds on.
type InferFormHalfForTestArgs struct {
	// The provider's slug, which a registered half serves.
	Provider string
	// The API each model speaks, by the provider's own id for it: Messages or Responses. A model not here speaks Chat
	// Completions through the registered half.
	Apis map[string]InferApiForm
	// The key its receipts on those APIs are signed under; nil refuses one.
	ReceiptKey ed25519.PublicKey
	// Nil takes DefaultInferSettings, whose CacheForm sets the markers.
	Settings *InferSettings
	// The clock a request is written at; nil reads real time.
	Clock Clock
}

// See the file header.
type inferFormHalfForTest struct {
	InferProviderHalf
	apis       map[string]InferApiForm
	receiptKey ed25519.PublicKey
	settings   *InferSettings
	clock      Clock
}

var _ InferProviderHalf = (*inferFormHalfForTest)(nil)

// A half over args.
func NewInferFormHalfForTest(args *InferFormHalfForTestArgs) (InferProviderHalf, error) {
	if args == nil {
		return nil, errors.New("a test's provider half: a provider")
	}
	for model, api := range args.Apis {
		if model == "" || (api != InferApiMessages && api != InferApiResponses) {
			return nil, fmt.Errorf("a test's provider half: model %q on %q", model, api)
		}
	}
	half := &inferFormHalfForTest{apis: maps.Clone(args.Apis), receiptKey: args.ReceiptKey, settings: args.Settings, clock: args.Clock}
	if half.settings == nil {
		half.settings = DefaultInferSettings()
	}
	if half.clock == nil {
		half.clock = RealClock{}
	}
	registered, err := inferProviderHalfFor(args.Provider, half.settings)
	if err != nil {
		return nil, err
	}
	half.InferProviderHalf = registered
	return half, nil
}

// The API the model speaks.
func (self *inferFormHalfForTest) ApiForm(providerModelId string) InferApiForm {
	if api, ok := self.apis[providerModelId]; ok {
		return api
	}
	return InferApiChatCompletions
}

// The request in the model's own API, by this build's writers, and by the registered half on Chat Completions.
func (self *inferFormHalfForTest) BuildRequest(args *InferProviderRequestArgs) (*InferProviderRequest, error) {
	if args == nil || self.ApiForm(args.ProviderModelId) == InferApiChatCompletions {
		return self.InferProviderHalf.BuildRequest(args)
	}
	formSettings := self.settings.CacheForm
	if formSettings == nil {
		formSettings = DefaultInferCacheFormSettings()
	}
	formArgs := *args
	if formArgs.Call != nil && formArgs.Call.Effort == InferEffortOff {
		// neither API has a word for no reasoning: it sends none
		formArgs.EffortParameter = ""
	}
	form := &InferCacheForm{Api: self.ApiForm(args.ProviderModelId), Settings: formSettings, Now: self.clock.Now(), Efforts: self.Efforts()}
	return form.BuildRequest(&formArgs)
}

// One event of either API, as far as the half reads it.
type inferFormEventForTest struct {
	Type string `json:"type"`
	// Messages: message_start's message, a block's start, its deltas, and the end's usage.
	Message *struct {
		Model string              `json:"model"`
		Usage *InferMessagesUsage `json:"usage"`
	} `json:"message"`
	Index        int `json:"index"`
	ContentBlock *struct {
		Type string `json:"type"`
		Id   string `json:"id"`
		Name string `json:"name"`
	} `json:"content_block"`
	// Responses' text delta is a string, Messages' delta an object.
	Delta json.RawMessage     `json:"delta"`
	Usage *InferMessagesUsage `json:"usage"`
	// Responses: a finished item, and the response at its end.
	Item *struct {
		Type      string `json:"type"`
		CallId    string `json:"call_id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"item"`
	Response *struct {
		Model string               `json:"model"`
		Usage *InferResponsesUsage `json:"usage"`
	} `json:"response"`
}

// One stream's state.
type inferFormReadForTest struct {
	emit InferEmit
	end  *InferProviderStreamEnd
	// Messages' open tool_use block, by its index
	calls map[int]*InferToolCall
}

// Messages' and Responses' streams name each event on a line of its own, which Chat Completions' never do: the first
// line says which reader the answer takes.
const inferFormEventLineForTest = "event: "

// Reads Messages' and Responses' streams here, and any other answer by the registered half.
func (self *inferFormHalfForTest) ReadStream(ctx context.Context, answer *InferProviderAnswer, emit InferEmit) (*InferProviderStreamEnd, error) {
	if answer == nil || answer.Body == nil {
		return nil, inferOpenAiStreamFailed("no answer to read")
	}
	body := bufio.NewReader(answer.Body)
	first, _ := body.Peek(len(inferFormEventLineForTest))
	if answer.StatusCode != http.StatusOK || string(first) != inferFormEventLineForTest {
		copied := *answer
		copied.Body = body
		return self.InferProviderHalf.ReadStream(ctx, &copied, emit)
	}
	maxByteCount := DefaultInferProviderOpenAiSettings().StreamEventMaxByteCount
	read := &inferFormReadForTest{emit: emit, end: &InferProviderStreamEnd{}, calls: map[int]*InferToolCall{}}
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 4096), maxByteCount)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return read.end, inferErrorOf(err)
		}
		if receipt, found := strings.CutPrefix(scanner.Text(), ": "+inferEngyReceiptComment+" "); found && len(read.end.Receipt) == 0 {
			read.end.Receipt = []byte(receipt)
			continue
		}
		data, found := strings.CutPrefix(scanner.Text(), "data: ")
		if !found || read.end.Complete {
			continue
		}
		event := &inferFormEventForTest{}
		if err := json.Unmarshal([]byte(data), event); err != nil {
			return read.end, inferOpenAiStreamFailed("an event that is not the API's JSON")
		}
		if err := read.event(event); err != nil {
			return read.end, err
		}
	}
	if err := ctx.Err(); err != nil {
		return read.end, inferErrorOf(err)
	}
	if err := scanner.Err(); errors.Is(err, bufio.ErrTooLong) {
		return read.end, inferOpenAiStreamFailed("a line past %d bytes", maxByteCount)
	}
	return read.end, nil
}

// A whole call's three events.
func (self *inferFormReadForTest) call(call *InferToolCall) {
	self.emit(&InferEvent{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: call.Id, Name: call.Name}})
	self.emit(&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: call.Id, Arguments: call.Arguments}})
	self.emit(&InferEvent{Kind: InferEventToolCallEnd, ToolCall: call})
}

// Takes one event into the call's end, emitting what it carries.
func (self *inferFormReadForTest) event(event *inferFormEventForTest) error {
	switch event.Type {
	case "message_start":
		if event.Message == nil {
			return inferOpenAiStreamFailed("a message_start without its message")
		}
		self.end.ServedModelId = event.Message.Model
	case "content_block_start":
		if event.ContentBlock != nil && event.ContentBlock.Type == "tool_use" {
			self.calls[event.Index] = &InferToolCall{Id: event.ContentBlock.Id, Name: event.ContentBlock.Name}
		}
	case "content_block_delta":
		delta := struct {
			Type        string `json:"type"`
			Text        string `json:"text"`
			PartialJson string `json:"partial_json"`
		}{}
		if err := json.Unmarshal(event.Delta, &delta); err != nil {
			return inferOpenAiStreamFailed("a content delta that does not read")
		}
		if call := self.calls[event.Index]; call != nil {
			call.Arguments += delta.PartialJson
		} else if delta.Text != "" {
			self.emit(&InferEvent{Kind: InferEventText, Text: delta.Text})
		}
	case "content_block_stop":
		if call := self.calls[event.Index]; call != nil {
			delete(self.calls, event.Index)
			self.call(call)
		}
	case "message_delta":
		if event.Usage != nil {
			self.end.Usage = event.Usage.Counts()
		}
	case "message_stop":
		self.end.Complete = true
	case "response.output_text.delta":
		text := ""
		if err := json.Unmarshal(event.Delta, &text); err != nil {
			return inferOpenAiStreamFailed("a text delta that does not read")
		}
		self.emit(&InferEvent{Kind: InferEventText, Text: text})
	case "response.output_item.done":
		if item := event.Item; item != nil && item.Type == "function_call" {
			self.call(&InferToolCall{Id: item.CallId, Name: item.Name, Arguments: item.Arguments})
		}
	case "response.completed":
		if event.Response == nil {
			return inferOpenAiStreamFailed("a response.completed without its response")
		}
		self.end.ServedModelId = event.Response.Model
		if event.Response.Usage != nil {
			self.end.Usage = event.Response.Usage.Counts(false)
		}
		self.end.Complete = true
	case "error", "response.failed":
		return inferOpenAiStreamFailed("the provider's stream ended with an error")
	}
	return nil
}

// The form receipt's identifiers.
const (
	InferFormReceiptKindForTest    = "form-receipt"
	InferFormReceiptVersionForTest = 1
)

// What a form receipt that does not hold answers.
var ErrInferFormReceiptForTest = errors.New("form receipt refused")

// The stand-in's receipt of one call on Messages or Responses.
type InferFormReceiptForTest struct {
	Version   int    `json:"v"`
	Kind      string `json:"kind"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	ReqSha256 string `json:"req_sha256"`
	RequestId string `json:"request_id"`
	Model     string `json:"model"`
	// The API's own usage member, as its stream carried it.
	Usage json.RawMessage `json:"usage"`
	// What the provider billed, in micro-USD of its credit.
	ChargedMicro int64 `json:"charged_micro"`
	Zdr          bool  `json:"zdr"`
}

// receipt, held to key's signature and to the body whose SHA-256 is bodySha256, and the counts of its usage as this
// build reads that API's.
func InferFormReceiptReadForTest(receipt []byte, key ed25519.PublicKey, bodySha256 []byte) (*InferFormReceiptForTest, *InferUsage, error) {
	token, signatureHex, found := strings.Cut(strings.TrimSpace(string(receipt)), ".")
	payload, err := base64.RawURLEncoding.DecodeString(token)
	if !found || err != nil {
		return nil, nil, fmt.Errorf("%w: not a token and a signature", ErrInferFormReceiptForTest)
	}
	signature, err := hex.DecodeString(signatureHex)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, payload, signature) {
		return nil, nil, fmt.Errorf("%w: its signature", ErrInferFormReceiptForTest)
	}
	parsed := &InferFormReceiptForTest{}
	if err := json.Unmarshal(payload, parsed); err != nil || parsed.Kind != InferFormReceiptKindForTest ||
		parsed.Version != InferFormReceiptVersionForTest || parsed.Status != http.StatusOK || parsed.Model == "" {
		return nil, nil, fmt.Errorf("%w: its JSON", ErrInferFormReceiptForTest)
	}
	covered, err := hex.DecodeString(parsed.ReqSha256)
	if err != nil || len(bodySha256) == 0 || subtle.ConstantTimeCompare(covered, bodySha256) != 1 {
		return nil, nil, fmt.Errorf("%w: another request's body", ErrInferFormReceiptForTest)
	}
	switch parsed.Path {
	case "/v1/messages":
		usage := &InferMessagesUsage{}
		if err := json.Unmarshal(parsed.Usage, usage); err != nil {
			return nil, nil, fmt.Errorf("%w: its usage", ErrInferFormReceiptForTest)
		}
		return parsed, usage.Counts(), nil
	case "/v1/responses":
		usage := &InferResponsesUsage{}
		if err := json.Unmarshal(parsed.Usage, usage); err != nil {
			return nil, nil, fmt.Errorf("%w: its usage", ErrInferFormReceiptForTest)
		}
		return parsed, usage.Counts(false), nil
	}
	return nil, nil, fmt.Errorf("%w: its path", ErrInferFormReceiptForTest)
}

// The registered half's check on Chat Completions; the stand-in's own receipt on the other two, held to the call's body
// and the policy's entry as engy's is.
func (self *inferFormHalfForTest) CheckReceipt(args *InferProviderReceiptArgs) (*InferProviderReceipt, error) {
	if args == nil || args.Model == nil || self.ApiForm(args.Model.ProviderModelId) == InferApiChatCompletions {
		return self.InferProviderHalf.CheckReceipt(args)
	}
	receipt, usage, err := InferFormReceiptReadForTest(args.Receipt, self.receiptKey, args.BodyHash)
	if err != nil {
		return nil, newInferError(InferErrorModelRefused, "the provider's receipt does not hold")
	}
	charge, err := InferEngyNanoGamma(receipt.ChargedMicro, DefaultInferEngySettings())
	if err != nil {
		return nil, newInferError(InferErrorModelRefused, "the provider's receipt states a charge that does not read")
	}
	vouched := &InferProviderReceipt{ServedModelId: receipt.Model, ZeroRetention: receipt.Zdr, Usage: usage, ChargeNanoGamma: charge}
	return vouched, inferProviderCheckReceiptModel(vouched, args.Model)
}

// path's halves with a test's own in place of the registered ones of their slugs.
func (self *InferDirectPath) plantHalvesForTest(halves map[string]InferProviderHalf) error {
	for provider, half := range halves {
		if half == nil || half.Provider() != provider {
			return fmt.Errorf("a test's provider half for %q", provider)
		}
	}
	registered := self.halves
	planted := maps.Clone(halves)
	self.halves = func(provider string, settings *InferSettings) (InferProviderHalf, error) {
		if half, ok := planted[provider]; ok {
			return half, nil
		}
		return registered(provider, settings)
	}
	return nil
}
