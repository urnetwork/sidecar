//go:build !ios_extension && !sidecar_http

// Chutes' device half (DESIGN-COMPUTE §4.4's Chutes row, §4.6, §6.4 and §6.6's TEE path; DESIGN-SECOND-PASS Entry 10's
// D-TEEP-3 and D-TEEP-4; R-PROV-2, R-INFER-5; PROV-M15-01 as M12b's teep-m12b-chutes-adapter builds it): what the TEE
// path (infer_tee_path.go) needs of Chutes beyond its evidence wrapper, the per-VM certificate under the pinned VM root
// and the RSA signature over the attested body (attest_chutes.go), which the path's admission reads. A half holds:
//
//	efforts   §6.3's words onto Chutes' reasoning_effort, the OpenAI-compatible parameter its endpoints list (research
//	          notes §3, 2026-11-23): off as none, low, medium and high as themselves. minimal, xhigh and max are not
//	          in the table, so the router never sends them (§6.4). Unconfirmed against Chutes' serving.
//	body      the Chat Completions body for the chute the signed policy pins (its provider model id, Chutes'
//	          chute_id, or the name the policy says the chute serves it under), the run's cache salt as the system
//	          text's first line (Q-INFER-3, Chutes' issue #78), no user field, since the envelope seals the body and
//	          only the direct path's body hash needs a caller value, and stream as the form has it
//	route     POST /e2e/invoke, Chutes' documented invoke route: the TEE path sends a call only where the signed
//	          transport pins exactly this route, and the broker sets its invoke headers (X-Chute-Id, X-Instance-Id,
//	          X-E2E-Nonce, X-E2E-Stream, and X-E2E-Path)
//	form      which of Chutes' two answers a call asks for, by the envelope id the signed transport pins and nothing
//	          else (owner decision 1268): chutes-e2e-stream-v1 or chutes-e2e-buffered-v1. A policy that pins another
//	          id for Chutes is refused before anything leaves the device
//	envelope  ML-KEM-768 to the verified instance's key, HKDF-SHA256 and ChaCha20-Poly1305 over the gzip of the body
//	          with a fresh response key in e2e_response_pk (infer_provider_chutes_envelope.go). Buffered, the answer
//	          is one frame sealed to that key; streamed, its chunks are (infer_provider_chutes_stream.go)
//	answer    buffered, the opened chat.completion: the model it names held to the pinned chute before anything is
//	          emitted, then its reasoning, its text and its tool calls in order, and the usage inside the ciphertext,
//	          which the path shows with the broker's charge and compares (§6.7). A finish_reason marks it complete.
//	          Streamed, the same from its chunks, whose order and number Chutes' format doesn't seal: what is checked
//	          in its place, and what that cannot find, is infer_provider_chutes_stream.go's header
//
// Each format here is the provider's published one as research_notes' chutes_sn64.md (2026-11-23) and
// chutes-e2ee-transport 874061f0 describe it. None has met Chutes' live API: the framing, the body's model field and
// the test vectors stay unconfirmed until a recorded provider capture, which K-112's technical check requires.
// Production lists no Chutes line until K-112's USDC-account and technical gates both pass (computeservice's
// chutes_usdc_gate.go and the catalog's TEE eligibility), so no person's call reaches this half before then.
//
// A half holds no state but its settings, so it is safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// Chutes' slug (§6.3), its envelopes' format ids as a signed TEE transport pins one, and the route its half writes the
// call for: identifiers of the formats.
const (
	inferChutesProvider         = "chutes"
	InferChutesEnvelopeId       = "chutes-e2e-buffered-v1"
	InferChutesStreamEnvelopeId = "chutes-e2e-stream-v1"
	InferChutesInvokeMethod     = http.MethodPost
	InferChutesInvokePath       = "/e2e/invoke"
)

// Registers Chutes' half.
func init() {
	registerInferProviderHalf(inferChutesProvider, func(settings *InferSettings) (InferProviderHalf, error) {
		half, err := newInferProviderChutes(DefaultInferProviderOpenAiSettings(), DefaultInferChutesSettings())
		if err != nil {
			return nil, err
		}
		return half, nil
	})
}

// The bounds of Chutes' E2E envelope and of its opened answer (QD-702).
type InferChutesSettings struct {
	// The largest request JSON the envelope seals, the inserted response key included: 32 MiB, the TEE path's own
	// body bound. It must be positive.
	RequestPlaintextMaxByteCount int
	// The largest compressed request: 4 MiB, less the frame's overhead, which fills the broker's envelope bound. It
	// must be positive.
	RequestCompressedMaxByteCount int
	// The largest request frame, the KEM ciphertext, AEAD nonce and tag included: 4 MiB, the broker's
	// EnvelopeMaxByteCount, so no frame is sealed that the broker would refuse. It must exceed the frame's overhead.
	RequestWireMaxByteCount int
	// The largest opened answer's JSON: 16 MiB, past any answer a model's output window holds. Longer fails the call.
	// It must be positive.
	ResponsePlaintextMaxByteCount int
	// The largest compressed answer: 16 MiB. It must be positive.
	ResponseCompressedMaxByteCount int
	// The most of the relayed answer frame read: 16 MiB. A longer frame fails the call. It must exceed the frame's
	// overhead.
	ResponseWireMaxByteCount int
	// The deepest JSON either direction nests, the root included: 1024 containers, the provider's reader's own
	// limit (orjson's yyjson), a format limit whose default is the reader's. It must be positive.
	JsonDepthMaxCount int
	// The longest line of a relayed stream, and of the text its chunks open to: 1 MiB, the broker's own frame bound. A
	// longer one fails the call. It must be positive.
	StreamLineMaxByteCount int
	// How many tokens an instance may count past what the text since its last count can hold before the call fails as
	// missing a piece (infer_provider_chutes_stream.go): 32, room for the markup its parsers count and don't send,
	// a tool call's opening above all. A smaller one finds smaller gaps and fails more whole answers. It must not be
	// negative.
	StreamUnsentTokenMaxCount int
}

// The defaults, the only place one is set.
func DefaultInferChutesSettings() *InferChutesSettings {
	return &InferChutesSettings{
		RequestPlaintextMaxByteCount:   32 * 1024 * 1024,
		RequestCompressedMaxByteCount:  4*1024*1024 - inferChutesFrameOverhead,
		RequestWireMaxByteCount:        4 * 1024 * 1024,
		ResponsePlaintextMaxByteCount:  16 * 1024 * 1024,
		ResponseCompressedMaxByteCount: 16 * 1024 * 1024,
		ResponseWireMaxByteCount:       16 * 1024 * 1024,
		JsonDepthMaxCount:              1024,
		StreamLineMaxByteCount:         1024 * 1024,
		StreamUnsentTokenMaxCount:      32,
	}
}

// An error for settings no half may seal or open under: a bound not positive, or a frame bound that leaves no room
// past the frame's overhead.
func (self *InferChutesSettings) Validate() error {
	if self == nil || !self.requestLimits().valid() || !self.responseLimits().valid() || self.StreamLineMaxByteCount <= 0 {
		return errors.New("chutes: every envelope bound must be positive, the frame bounds past the frame's overhead")
	}
	if self.StreamUnsentTokenMaxCount < 0 {
		return errors.New("chutes: a stream's unsent tokens cannot be fewer than none")
	}
	return nil
}

// The envelope's limits for a request.
func (self *InferChutesSettings) requestLimits() inferChutesEnvelopeLimits {
	return inferChutesEnvelopeLimits{
		PlaintextMaxByteCount:  self.RequestPlaintextMaxByteCount,
		CompressedMaxByteCount: self.RequestCompressedMaxByteCount,
		WireMaxByteCount:       self.RequestWireMaxByteCount,
		JsonDepthMaxCount:      self.JsonDepthMaxCount,
	}
}

// The envelope's limits for an answer.
func (self *InferChutesSettings) responseLimits() inferChutesEnvelopeLimits {
	return inferChutesEnvelopeLimits{
		PlaintextMaxByteCount:  self.ResponsePlaintextMaxByteCount,
		CompressedMaxByteCount: self.ResponseCompressedMaxByteCount,
		WireMaxByteCount:       self.ResponseWireMaxByteCount,
		JsonDepthMaxCount:      self.JsonDepthMaxCount,
	}
}

// Chutes' half in one form. See the file header.
type inferProviderChutes struct {
	openAi *InferProviderOpenAiSettings
	chutes *InferChutesSettings
	// whether it asks for a stream, and the envelope of that form
	stream   bool
	envelope InferProviderEnvelope
}

var (
	_ InferProviderHalf  = (*inferProviderChutes)(nil)
	_ InferProviderForms = (*inferProviderChutes)(nil)
)

// Chutes' half over its settings in its buffered form, refused where they are not whole; Form answers the other.
func newInferProviderChutes(openAi *InferProviderOpenAiSettings, chutes *InferChutesSettings) (*inferProviderChutes, error) {
	if err := inferOpenAiValidate(openAi); err != nil {
		return nil, err
	}
	if err := chutes.Validate(); err != nil {
		return nil, err
	}
	return &inferProviderChutes{openAi: openAi, chutes: chutes, envelope: &inferChutesEnvelope{settings: chutes}}, nil
}

// See InferProviderForms: the file header's form row.
func (self *inferProviderChutes) Form(envelopeId string) InferProviderHalf {
	form := *self
	switch envelopeId {
	case InferChutesEnvelopeId:
		form.stream, form.envelope = false, &inferChutesEnvelope{settings: self.chutes}
	case InferChutesStreamEnvelopeId:
		form.stream, form.envelope = true, &inferChutesStreamEnvelope{settings: self.chutes}
	default:
		return nil
	}
	return &form
}

// Chutes' slug.
func (self *inferProviderChutes) Provider() string {
	return inferChutesProvider
}

// §6.3's efforts onto Chutes' reasoning_effort, a fresh map (the file header's efforts row).
func (self *inferProviderChutes) Efforts() map[InferEffort]string {
	return map[InferEffort]string{
		InferEffortOff:    "none",
		InferEffortLow:    "low",
		InferEffortMedium: "medium",
		InferEffortHigh:   "high",
	}
}

// Chutes' sealed body for the invoke route (the file header's body and route rows). An entry the policy gives
// upstreams is refused: Chutes routes to none.
func (self *inferProviderChutes) BuildRequest(args *InferProviderRequestArgs) (*InferProviderRequest, error) {
	if args != nil && 0 < len(args.Upstreams) {
		return nil, inferOpenAiRefused("the policy names upstreams for a Chutes model, and Chutes routes to none")
	}
	body, err := inferOpenAiSealedRequestBody(args)
	if err != nil {
		return nil, err
	}
	if args.ServedModel != "" {
		body.Model = args.ServedModel
	}
	body.Stream = self.stream
	if self.stream {
		body.StreamOptions.ContinuousUsageStats = true
	} else {
		body.StreamOptions = nil
	}
	encoded, err := body.encode()
	if err != nil {
		return nil, err
	}
	return &InferProviderRequest{
		Method: InferChutesInvokeMethod,
		Path:   InferChutesInvokePath,
		Header: http.Header{"Content-Type": []string{inferOpenAiContentType}},
		Body:   encoded,
		Stream: self.stream,
	}, nil
}

// The opened chat.completion as far as the half reads it. Members it does not read are ignored, since the answer is
// the provider's API, not URnetwork's format.
type inferChutesCompletion struct {
	Model   string               `json:"model"`
	Choices []*inferChutesChoice `json:"choices"`
	Usage   *InferOpenAiUsage    `json:"usage"`
	// Any error the provider answered in place of a completion.
	Error json.RawMessage `json:"error"`
}

// One choice: its index, its message and why it finished.
type inferChutesChoice struct {
	Index        int                 `json:"index"`
	Message      *inferChutesMessage `json:"message"`
	FinishReason *string             `json:"finish_reason"`
}

// The answer's message: its text, which the API writes as a string or null, its reasoning and its tool calls.
type inferChutesMessage struct {
	Content          json.RawMessage        `json:"content"`
	ReasoningContent string                 `json:"reasoning_content"`
	Reasoning        string                 `json:"reasoning"`
	ToolCalls        []*inferOpenAiToolCall `json:"tool_calls"`
}

// Whether an opened answer that names model is the pinned model's: its chute_id, or the name the policy says its
// instances serve it under.
func inferChutesServes(answer *InferProviderAnswer, model string) bool {
	return model != "" && (model == answer.ProviderModelId || model == answer.ServedModel)
}

// Reads the opened answer and emits it (the file header's answer row): the stream as it arrives, or the one answer
// whole, within the settings' bound. A model other than the pinned one is tee_unverified before anything is emitted, an
// answer that is not the API's JSON or that names an error engine_failed, and a failure of the opened reader its own
// error, which the path reads as the envelope's.
func (self *inferProviderChutes) ReadStream(ctx context.Context, answer *InferProviderAnswer, emit InferEmit) (*InferProviderStreamEnd, error) {
	if answer == nil || answer.Body == nil {
		return nil, inferOpenAiStreamFailed("no answer to read")
	}
	if answer.StatusCode != http.StatusOK {
		return nil, inferOpenAiStatusError(answer, self.openAi)
	}
	if answer.ProviderModelId == "" {
		return nil, newInferError(InferErrorTeeUnverified, "no pinned model to hold Chutes' answer to")
	}
	if self.stream {
		return self.readStream(ctx, answer, emit)
	}
	document, err := io.ReadAll(io.LimitReader(answer.Body, int64(self.chutes.ResponsePlaintextMaxByteCount)+1))
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, inferErrorOf(ctxErr)
	}
	if err != nil {
		return nil, err
	}
	if self.chutes.ResponsePlaintextMaxByteCount < len(document) {
		return nil, inferOpenAiStreamFailed("an answer past %d bytes", self.chutes.ResponsePlaintextMaxByteCount)
	}
	completion := &inferChutesCompletion{}
	if err := attestJsonOne(document, completion); err != nil {
		return nil, inferOpenAiStreamFailed("an answer that is not the API's JSON")
	}
	if 0 < len(completion.Error) && string(completion.Error) != "null" {
		return nil, inferOpenAiStreamFailed("the provider answered an error")
	}
	if !inferChutesServes(answer, completion.Model) {
		return nil, newInferError(InferErrorTeeUnverified, "Chutes' answer names another model than the one the signed policy pins")
	}
	var choice *inferChutesChoice
	for _, candidate := range completion.Choices {
		// one choice is asked for: any other index is none of this call's
		if candidate != nil && candidate.Index == 0 {
			if choice != nil {
				return nil, inferOpenAiStreamFailed("an answer with two first choices")
			}
			choice = candidate
		}
	}
	if choice == nil || choice.Message == nil {
		return nil, inferOpenAiStreamFailed("an answer with no message")
	}
	text := ""
	if 0 < len(choice.Message.Content) && string(choice.Message.Content) != "null" {
		if err := json.Unmarshal(choice.Message.Content, &text); err != nil {
			return nil, inferOpenAiStreamFailed("a message whose content is not text")
		}
	}
	if len(choice.Message.ToolCalls) > self.openAi.ToolCallMaxCount {
		return nil, inferOpenAiStreamFailed("more than %d tool calls", self.openAi.ToolCallMaxCount)
	}
	for _, toolCall := range choice.Message.ToolCalls {
		switch {
		case toolCall == nil || toolCall.Function == nil || toolCall.Function.Name == "":
			return nil, inferOpenAiStreamFailed("a tool call that names no tool")
		case self.openAi.ToolCallArgumentsMaxByteCount < len(toolCall.Function.Arguments):
			return nil, inferOpenAiStreamFailed("a tool call's arguments past %d bytes", self.openAi.ToolCallArgumentsMaxByteCount)
		}
	}

	end := &InferProviderStreamEnd{ServedModelId: completion.Model}
	if choice.Message.ReasoningContent != "" {
		emit(&InferEvent{Kind: InferEventReasoning, Text: choice.Message.ReasoningContent})
	} else if choice.Message.Reasoning != "" {
		emit(&InferEvent{Kind: InferEventReasoning, Text: choice.Message.Reasoning})
	}
	if text != "" {
		emit(&InferEvent{Kind: InferEventText, Text: text})
	}
	for _, toolCall := range choice.Message.ToolCalls {
		id := toolCall.Id
		if id == "" {
			id = inferFreshToolCallId()
		}
		emit(&InferEvent{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: id, Name: toolCall.Function.Name}})
		if toolCall.Function.Arguments != "" {
			emit(&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: id, Arguments: toolCall.Function.Arguments}})
		}
		emit(&InferEvent{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: id, Name: toolCall.Function.Name, Arguments: toolCall.Function.Arguments}})
	}
	if completion.Usage != nil {
		end.Usage = completion.Usage.Counts()
	}
	end.Complete = choice.FinishReason != nil && *choice.FinishReason != ""
	end.CutByLength = end.Complete && *choice.FinishReason == inferOpenAiFinishLength
	return end, nil
}

// Chutes signs no receipt: model_refused for every one, as for any TEE provider.
func (self *inferProviderChutes) CheckReceipt(args *InferProviderReceiptArgs) (*InferProviderReceipt, error) {
	return nil, inferOpenAiRefused("Chutes signs no receipt: its calls take the TEE path")
}

// The form's envelope (the file header's envelope row).
func (self *inferProviderChutes) Envelope() InferProviderEnvelope {
	return self.envelope
}

// Chutes' buffered E2E envelope, as the TEE path seals with it.
type inferChutesEnvelope struct {
	settings *InferChutesSettings
}

var _ InferProviderEnvelope = (*inferChutesEnvelope)(nil)

// See InferProviderEnvelope: chutes-e2e-buffered-v1.
func (self *inferChutesEnvelope) Id() string {
	return InferChutesEnvelopeId
}

// See InferProviderEnvelope. The one-use nonce rides the invoke's X-E2E-Nonce header, which the broker sets; the frame
// draws its own AEAD nonce (infer_provider_chutes_envelope.go), so the nonce is only required here.
func (self *inferChutesEnvelope) Seal(instanceKey []byte, nonce string, body []byte) ([]byte, InferProviderEnvelopeOpener, error) {
	if nonce == "" {
		return nil, nil, errors.New("chutes E2E: no one-use nonce for the call")
	}
	frame, key, err := inferSealChutesRequest(instanceKey, body, self.settings.requestLimits())
	if err != nil {
		return nil, nil, err
	}
	return frame, &inferChutesOpener{key: key, limits: self.settings.responseLimits()}, nil
}

// Opens one call's buffered answer under the response key its request carried.
type inferChutesOpener struct {
	key    *inferChutesResponseKey
	limits inferChutesEnvelopeLimits
}

// See InferProviderEnvelopeOpener: the whole frame read and authenticated before Open returns, so the plaintext ends
// with io.EOF only at the envelope's authenticated end. A frame cut short, extended, altered or sealed for another
// request fails Open; the response key is spent on the first attempt either way.
func (self *inferChutesOpener) Open(relayed io.Reader) (io.Reader, error) {
	body, err := self.key.openBuffered(relayed, self.limits)
	if err != nil {
		return nil, fmt.Errorf("chutes E2E answer: %w", err)
	}
	return bytes.NewReader(body), nil
}
