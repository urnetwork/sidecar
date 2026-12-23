// The APIs a FakeInferenceProvider speaks (INTEGRATION.md 10.8's one provider serving Messages, Responses and Chat
// Completions; DESIGN-COMPUTE §50.5 and §50.10): how it reads a request, and the events it streams its answer as.
//
//	chat_completions  a chunk a delta, each tool call in one chunk, then the finish with the usage, and [DONE]
//	responses         response.created, an output_text delta each, each function call added and done, and
//	                  response.completed with the usage
//	messages          message_start with the input's usage, a text block's deltas, a tool_use block a call, and
//	                  message_delta with the output's usage, then message_stop
//
// An engy-like provider's receipt on Messages or Responses is a form receipt, engy's shape with the usage member the API
// itself reports, so a cache write's lifetimes reach the settlement apart: no real seller signs one on these APIs, and
// sidecar's infer_provider_form_testhooks.go holds the reader the stand-in's two halves share.
//
// Each reports usage in its own fields, as FakePrefixCacheUsageJson writes them. A request's path says which API it
// speaks, so one provider serves models on all three. A provider built with none speaks Chat Completions alone, as engy
// and SayGM do; the other two stand in for the frontier labs, whose routes entry 20 brings.

package computetest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The path an API is called on: a name of the format.
func FakeInferenceApiPath(api sidecar.InferApiForm) (string, error) {
	switch api {
	case sidecar.InferApiChatCompletions:
		return "/v1/chat/completions", nil
	case sidecar.InferApiResponses:
		return "/v1/responses", nil
	case sidecar.InferApiMessages:
		return "/v1/messages", nil
	}
	return "", fmt.Errorf("%w: a provider speaking %q", ErrFakeProviderInvalid, api)
}

// The API path speaks, Chat Completions for a path that is no API's own.
func fakeProviderFormOf(path string) sidecar.InferApiForm {
	for _, api := range []sidecar.InferApiForm{sidecar.InferApiResponses, sidecar.InferApiMessages} {
		if own, err := FakeInferenceApiPath(api); err == nil && own == path {
			return api
		}
	}
	return sidecar.InferApiChatCompletions
}

// body as api's request names its model, output bound and caller.
func fakeProviderReadRequest(api sidecar.InferApiForm, body []byte) (*fakeProviderChatRequest, error) {
	request := &fakeProviderChatRequest{}
	if err := json.Unmarshal(body, request); err != nil {
		return nil, err
	}
	switch api {
	case sidecar.InferApiResponses:
		request.MaxTokens = request.MaxOutputTokens
	case sidecar.InferApiMessages:
		if request.Metadata != nil {
			request.User = request.Metadata.UserId
		}
	}
	return request, nil
}

// One streamed answer's frames in a provider's API.
type fakeProviderFrames interface {
	// What the stream opens with, before any delta.
	start() [][]byte
	text(delta string) [][]byte
	// The answer's calls, whole, and its end, with the usage.
	finish(calls []*ScriptedToolCall) ([][]byte, error)
	// The frame after which nothing more is the answer's.
	last() []byte
}

// The frames of call's answer in the API it was made on; engy's block rides Chat Completions' last chunk.
func fakeProviderFramesOf(call *FakeInferenceCall, engy *fakeProviderEngyJson) fakeProviderFrames {
	switch call.Api {
	case sidecar.InferApiResponses:
		return &fakeProviderResponsesFrames{call: call}
	case sidecar.InferApiMessages:
		return &fakeProviderMessagesFrames{call: call}
	}
	return &fakeProviderChatFrames{call: call, engy: engy}
}

// call's usage in form's own fields.
func fakeProviderFormUsage(form FakePrefixCacheForm, usage *FakeInferenceUsage) (json.RawMessage, error) {
	return FakePrefixCacheUsageJson(form, &FakePrefixCacheUsage{
		InputTokenCount: int64(usage.InputTokens), ReadTokenCount: int64(usage.CachedInputTokens),
		WriteTokenCount: int64(usage.CacheWriteTokens), LongWriteTokenCount: int64(usage.CacheLongWriteTokens),
	}, int64(usage.OutputTokens), int64(usage.ReasoningTokens))
}

// The id of the call at index in call's answer, its script's or one of the call's own.
func fakeProviderToolCallId(call *FakeInferenceCall, toolCall *ScriptedToolCall, index int) string {
	if toolCall.Id != "" {
		return toolCall.Id
	}
	return fmt.Sprintf("call_%s_%d", call.RequestId, index+1)
}

// A tool call's arguments, {} where the script gives none.
func fakeProviderToolCallArguments(toolCall *ScriptedToolCall) string {
	if toolCall.Arguments == "" {
		return "{}"
	}
	return toolCall.Arguments
}

// One server-sent event of the named kind, or an unnamed one, over value.
func fakeProviderEventFrame(event string, value any) []byte {
	body, _ := json.Marshal(value)
	frame := []byte{}
	if event != "" {
		frame = append(frame, "event: "+event+"\n"...)
	}
	return append(append(append(frame, "data: "...), body...), '\n', '\n')
}

// Chat Completions' chunks.
type fakeProviderChatFrames struct {
	call *FakeInferenceCall
	engy *fakeProviderEngyJson
}

func (self *fakeProviderChatFrames) chunk(delta map[string]any, finishReason any, usage *fakeProviderUsageJson, engy *fakeProviderEngyJson) []byte {
	value := map[string]any{
		"id":      "chatcmpl-" + self.call.RequestId,
		"object":  "chat.completion.chunk",
		"created": self.call.Started.Unix(),
		"model":   self.call.ServedModel,
		"choices": []map[string]any{{"index": 0, "delta": delta, "finish_reason": finishReason}},
	}
	if usage != nil {
		value["usage"] = usage
	}
	if engy != nil {
		value["x_engy"] = engy
	}
	return fakeProviderEventFrame("", value)
}

func (self *fakeProviderChatFrames) start() [][]byte {
	return nil
}

// An open model's reasoning, in the field the engines that serve one write it in.
func (self *fakeProviderChatFrames) reasoning(delta string) [][]byte {
	return [][]byte{self.chunk(map[string]any{"reasoning_content": delta}, nil, nil, nil)}
}

func (self *fakeProviderChatFrames) text(delta string) [][]byte {
	return [][]byte{self.chunk(map[string]any{"content": delta}, nil, nil, nil)}
}

func (self *fakeProviderChatFrames) finish(calls []*ScriptedToolCall) ([][]byte, error) {
	frames := [][]byte{}
	reason := "stop"
	for index, toolCall := range calls {
		reason = "tool_calls"
		frames = append(frames, self.chunk(map[string]any{"tool_calls": []map[string]any{{
			"index": index, "id": fakeProviderToolCallId(self.call, toolCall, index), "type": "function",
			"function": map[string]string{"name": toolCall.Name, "arguments": fakeProviderToolCallArguments(toolCall)},
		}}}, nil, nil, nil))
	}
	return append(frames, self.chunk(map[string]any{}, reason, fakeProviderUsageOf(self.call.Usage), self.engy)), nil
}

func (self *fakeProviderChatFrames) last() []byte {
	return []byte("data: [DONE]\n\n")
}

// Responses' events.
type fakeProviderResponsesFrames struct {
	call *FakeInferenceCall
	// response.completed, which ends the stream
	completed []byte
}

func (self *fakeProviderResponsesFrames) response(status string, usage json.RawMessage) map[string]any {
	response := map[string]any{"id": "resp_" + self.call.RequestId, "object": "response", "created_at": self.call.Started.Unix(),
		"status": status, "model": self.call.ServedModel}
	if usage != nil {
		response["usage"] = usage
	}
	return response
}

func (self *fakeProviderResponsesFrames) start() [][]byte {
	return [][]byte{fakeProviderEventFrame("response.created", map[string]any{"type": "response.created", "response": self.response("in_progress", nil)})}
}

func (self *fakeProviderResponsesFrames) text(delta string) [][]byte {
	return [][]byte{fakeProviderEventFrame("response.output_text.delta", map[string]any{"type": "response.output_text.delta",
		"item_id": "msg_" + self.call.RequestId, "output_index": 0, "content_index": 0, "delta": delta})}
}

func (self *fakeProviderResponsesFrames) finish(calls []*ScriptedToolCall) ([][]byte, error) {
	frames := [][]byte{}
	for index, toolCall := range calls {
		item := map[string]any{"id": fmt.Sprintf("fc_%s_%d", self.call.RequestId, index+1), "type": "function_call",
			"call_id": fakeProviderToolCallId(self.call, toolCall, index), "name": toolCall.Name, "arguments": ""}
		frames = append(frames, fakeProviderEventFrame("response.output_item.added", map[string]any{
			"type": "response.output_item.added", "output_index": index + 1, "item": item}))
		item["arguments"] = fakeProviderToolCallArguments(toolCall)
		frames = append(frames, fakeProviderEventFrame("response.output_item.done", map[string]any{
			"type": "response.output_item.done", "output_index": index + 1, "item": item}))
	}
	usage, err := fakeProviderFormUsage(FakePrefixCacheResponses, self.call.Usage)
	if err != nil {
		return nil, err
	}
	self.completed = fakeProviderEventFrame("response.completed", map[string]any{"type": "response.completed", "response": self.response("completed", usage)})
	return frames, nil
}

func (self *fakeProviderResponsesFrames) last() []byte {
	return self.completed
}

// Messages' events.
type fakeProviderMessagesFrames struct {
	call *FakeInferenceCall
	// whether the text block, always the first, is open
	textOpen bool
}

func (self *fakeProviderMessagesFrames) start() [][]byte {
	// the start's usage is the input's: no output token is counted yet
	input := *self.call.Usage
	input.OutputTokens, input.ReasoningTokens = 0, 0
	usage, err := fakeProviderFormUsage(FakePrefixCacheMessages, &input)
	if err != nil {
		return nil
	}
	return [][]byte{fakeProviderEventFrame("message_start", map[string]any{"type": "message_start", "message": map[string]any{
		"id": "msg_" + self.call.RequestId, "type": "message", "role": "assistant", "model": self.call.ServedModel, "content": []any{}, "usage": usage,
	}})}
}

func (self *fakeProviderMessagesFrames) text(delta string) [][]byte {
	frames := [][]byte{}
	if !self.textOpen {
		self.textOpen = true
		frames = append(frames, fakeProviderEventFrame("content_block_start", map[string]any{"type": "content_block_start", "index": 0,
			"content_block": map[string]string{"type": "text", "text": ""}}))
	}
	return append(frames, fakeProviderEventFrame("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0,
		"delta": map[string]string{"type": "text_delta", "text": delta}}))
}

func (self *fakeProviderMessagesFrames) finish(calls []*ScriptedToolCall) ([][]byte, error) {
	frames := [][]byte{}
	block := 0
	stop := func() {
		frames = append(frames, fakeProviderEventFrame("content_block_stop", map[string]any{"type": "content_block_stop", "index": block}))
		block += 1
	}
	if self.textOpen {
		stop()
	}
	reason := "end_turn"
	for index, toolCall := range calls {
		reason = "tool_use"
		frames = append(frames, fakeProviderEventFrame("content_block_start", map[string]any{"type": "content_block_start", "index": block,
			"content_block": map[string]any{"type": "tool_use", "id": fakeProviderToolCallId(self.call, toolCall, index), "name": toolCall.Name, "input": map[string]any{}}}))
		frames = append(frames, fakeProviderEventFrame("content_block_delta", map[string]any{"type": "content_block_delta", "index": block,
			"delta": map[string]string{"type": "input_json_delta", "partial_json": fakeProviderToolCallArguments(toolCall)}}))
		stop()
	}
	usage, err := fakeProviderFormUsage(FakePrefixCacheMessages, self.call.Usage)
	if err != nil {
		return nil, err
	}
	return append(frames, fakeProviderEventFrame("message_delta", map[string]any{"type": "message_delta",
		"delta": map[string]any{"stop_reason": reason}, "usage": usage})), nil
}

func (self *fakeProviderMessagesFrames) last() []byte {
	return fakeProviderEventFrame("message_stop", map[string]string{"type": "message_stop"})
}

// An answer not streamed in an API whose whole answers the fake does not write.
var errFakeProviderFormUnstreamed = fmt.Errorf("%w: this API's answer is streamed", ErrFakeProviderInvalid)

// Whether the provider writes a whole answer for call: only Chat Completions has one here.
func (self *FakeInferenceProvider) refuseUnstreamed(writer http.ResponseWriter, request *http.Request, call *FakeInferenceCall) bool {
	if call.Api == sidecar.InferApiChatCompletions {
		return false
	}
	self.endCall(call, FakeInferenceCallFailed, 0)
	self.refuse(writer, request, http.StatusBadRequest, fakeProviderErrorInvalidRequest, errFakeProviderFormUnstreamed)
	return true
}

// The form receipt's identifiers.
const (
	fakeFormReceiptKind    = "form-receipt"
	fakeFormReceiptVersion = 1
)

// A receipt of a call on Messages or Responses, its JSON.
type fakeFormReceipt struct {
	Version      int             `json:"v"`
	Kind         string          `json:"kind"`
	Path         string          `json:"path"`
	Status       int             `json:"status"`
	ReqSha256    string          `json:"req_sha256"`
	RequestId    string          `json:"request_id"`
	Model        string          `json:"model"`
	Usage        json.RawMessage `json:"usage"`
	ChargedMicro int64           `json:"charged_micro"`
	Zdr          bool            `json:"zdr"`
}

// The signed form receipt of call at charge, in engy's framing: base64url of its JSON, a dot, the hex signature.
func (self *FakeInferenceProvider) formReceipt(call *FakeInferenceCall, chargeMicro int64) (string, error) {
	usage, err := fakeProviderFormUsage(FakePrefixCacheForm(call.Api), call.Usage)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(&fakeFormReceipt{
		Version: fakeFormReceiptVersion, Kind: fakeFormReceiptKind, Path: strings.SplitN(call.Target, "?", 2)[0], Status: http.StatusOK,
		ReqSha256: hex.EncodeToString(call.BodySha256), RequestId: call.RequestId, Model: call.ServedModel, Usage: usage,
		ChargedMicro: chargeMicro, Zdr: call.ZeroRetentionServed,
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + hex.EncodeToString(ed25519.Sign(self.receiptKey, payload)), nil
}
