//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Supplies the narrow Messages wire adapter needed to replay Claude Code before the release Messages front lands.
// It is mounted explicitly by conformance tests behind the normal listener and grant checks. The existing gateway
// dispatches and records the streamed model calls and writes the keepalives. Its hosted-search filter answers the
// side request itself. The adapter handles the fixture vocabulary and supplies the token count estimate.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The keepalive frame the fixture sends through the gateway's stream follower.
var gatewayMessagesFixturePing = gatewaySseEvent("ping", []byte(`{"type":"ping"}`))

// Mounts the fixture only for routes the gateway has yet to supply. Set frameWritten before making any requests.
func (self *GatewayFronts) MountMessagesConformanceFixture(frameWritten func([]byte)) bool {
	self.followWritten = frameWritten
	usedFixture := false
	for _, route := range []*gatewayFrontRoute{
		{pattern: "POST /v1/messages", serve: (*GatewayFronts).serveMessagesFixture},
		{pattern: "POST /v1/messages/count_tokens", serve: (*GatewayFronts).countMessagesFixture},
	} {
		if slices.ContainsFunc(gatewayFrontRoutes, func(mounted *gatewayFrontRoute) bool { return mounted.pattern == route.pattern }) {
			continue
		}
		self.server.Handle(route.pattern, func(writer http.ResponseWriter, request *http.Request, caller *GatewayCaller) {
			route.serve(self, writer, request, caller)
		})
		usedFixture = true
	}
	return usedFixture
}

// Handles the gateway's local WebSearch result and passes the remaining calls to the existing pipeline.
func (self *GatewayFronts) serveMessagesFixture(writer http.ResponseWriter, request *http.Request, caller *GatewayCaller) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		gatewayReadError(err, self.settings.RequestByteCount).write(writer, SessionGatewayApiMessages)
		return
	}
	answer, filtered, err := self.hostedSearch.AnswerMessages(caller.Grant.Harness, body)
	if err != nil {
		gatewayInvalidRequest(GatewayErrorCodeInvalidValue, "", "%s", err.Error()).write(writer, SessionGatewayApiMessages)
		return
	}
	if answer != nil {
		writer.Header().Set("Content-Type", answer.ContentType())
		writer.Write(answer.Bytes())
		return
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	self.serve(writer, request, caller, gatewayMessagesFixtureFront{filtered: filtered})
}

// Supplies a deterministic token estimate without dispatching a model call.
func (self *GatewayFronts) countMessagesFixture(writer http.ResponseWriter, request *http.Request, _ *GatewayCaller) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		gatewayReadError(err, self.settings.RequestByteCount).write(writer, SessionGatewayApiMessages)
		return
	}
	if _, _, refusal := (gatewayMessagesFixtureFront{}).translate(body); refusal != nil {
		refusal.write(writer, SessionGatewayApiMessages)
		return
	}
	writer.Header().Set("Content-Type", gatewayContentTypeJson)
	json.NewEncoder(writer).Encode(map[string]any{"input_tokens": (len(body)*2 + 6) / 7, "estimated": true})
}

// Adapts the synthetic request vocabulary to the regular gateway pipeline.
type gatewayMessagesFixtureFront struct {
	filtered []byte
}

// Selects the Messages wire format for the fixture.
func (self gatewayMessagesFixtureFront) api() SessionGatewayApi { return SessionGatewayApiMessages }

// Identifies fixture output in the recorded gateway session.
func (self gatewayMessagesFixtureFront) renderer() string { return "gateway-fixture-messages" }

// Uses the Messages prefix for response IDs.
func (self gatewayMessagesFixtureFront) responseIdPrefix() string {
	return gatewayMessageItemIdPrefix
}

// Supplies the ping event sent while the stream is idle.
func (self gatewayMessagesFixtureFront) keepaliveFrame() []byte { return gatewayMessagesFixturePing }

// The hosted-search decision has already been made before entering the shared inference path.
func (self gatewayMessagesFixtureFront) filter(*GatewayHostedSearch, string, []byte) ([]byte, *GatewayHostedSearchAnswer, error) {
	return self.filtered, nil, nil
}

// Drops the fixture's synthetic Claude attribution header from the routed system prompt.
func (self gatewayMessagesFixtureFront) route(_ *GatewaySettings, body []byte, _ []byte) ([]byte, *gatewayError) {
	value, err := gatewayDecodeValue(body)
	if err != nil {
		return nil, gatewayInvalidRequest(GatewayErrorCodeInvalidValue, "", "the Messages body does not read")
	}
	object, _ := value.(map[string]any)
	blocks, _ := object["system"].([]any)
	if len(blocks) == 0 {
		return body, nil
	}
	first, _ := blocks[0].(map[string]any)
	if text, _ := first["text"].(string); !strings.HasPrefix(text, "x-anthropic-billing-header:") || first["type"] != "text" {
		return body, nil
	}
	object["system"] = blocks[1:]
	routed, _ := gatewayMarshal(object)
	return routed, nil
}

// Reads text, local tool definitions and tool results as the scripted model's ordinary inference input.
func (self gatewayMessagesFixtureFront) translate(body []byte) (*InferRequest, *gatewayRequestOptions, *gatewayError) {
	value, err := gatewayDecodeValue(body)
	object, _ := value.(map[string]any)
	model, _ := object["model"].(string)
	messages, messagesErr := sessionGatewayObjects(object["messages"], "messages")
	if err != nil || model == "" || messagesErr != nil || len(messages) == 0 {
		return nil, nil, gatewayInvalidRequest(GatewayErrorCodeInvalidValue, "", "the Messages fixture needs a model and messages")
	}
	request := &InferRequest{Model: model}
	if count, ok := object["max_tokens"].(json.Number); ok {
		request.MaxOutput, _ = strconv.Atoi(count.String())
	}
	partsOf := func(content any) []*InferPart {
		blocks, _ := sessionMessagesBlocks(content)
		var parts []*InferPart
		for _, block := range blocks {
			if text, ok := block["text"].(string); ok && block["type"] == "text" {
				parts = append(parts, &InferPart{Kind: InferPartText, Text: text})
			}
		}
		return parts
	}
	if parts := partsOf(object["system"]); len(parts) != 0 {
		request.Messages = append(request.Messages, &InferMessage{Role: InferRoleSystem, Parts: parts})
	}
	for _, message := range messages {
		role, _ := message["role"].(string)
		if role != string(InferRoleUser) && role != string(InferRoleAssistant) {
			continue
		}
		input := &InferMessage{Role: InferRole(role), Parts: partsOf(message["content"])}
		blocks, _ := sessionMessagesBlocks(message["content"])
		var results []*InferMessage
		for _, block := range blocks {
			switch block["type"] {
			case "tool_use":
				id, _ := block["id"].(string)
				name, _ := block["name"].(string)
				arguments, _ := gatewayMarshal(block["input"])
				input.ToolCalls = append(input.ToolCalls, &InferToolCall{Id: id, Name: name, Arguments: string(arguments)})
			case "tool_result":
				id, _ := block["tool_use_id"].(string)
				results = append(results, &InferMessage{Role: InferRoleTool, ToolCallId: id, Parts: partsOf(block["content"])})
			}
		}
		request.Messages = append(request.Messages, results...)
		if len(input.Parts) != 0 || len(input.ToolCalls) != 0 {
			request.Messages = append(request.Messages, input)
		}
	}
	tools, _ := sessionGatewayObjects(object["tools"], "tools")
	for _, tool := range tools {
		name, _ := tool["name"].(string)
		description, _ := tool["description"].(string)
		schema, _ := gatewayMarshal(tool["input_schema"])
		request.Tools = append(request.Tools, &InferTool{Name: name, Description: description, Schema: schema})
	}
	stream, _ := object["stream"].(bool)
	return request, &gatewayRequestOptions{Stream: stream}, nil
}

// The fixture writes Messages blocks for the existing scripted nonreasoning model.
func (self gatewayMessagesFixtureFront) newProducer(run *gatewayCallRun) gatewayProducer {
	return &gatewayMessagesFixtureProducer{run: run, stopReason: "end_turn", used: &InferUsage{}, blocks: []any{}}
}

// One call's streamed blocks and token usage.
type gatewayMessagesFixtureProducer struct {
	run        *gatewayCallRun
	stopReason string
	blocks     []any
	block      map[string]any
	text       strings.Builder
	used       *InferUsage
}

// Serializes a Messages event on the gateway's normal SSE wire.
func gatewayMessagesFixtureFrame(kind string, data map[string]any) []byte {
	data["type"] = kind
	encoded, _ := gatewayMarshal(data)
	return gatewaySseEvent(kind, encoded)
}

// The current cumulative token usage.
func (self *gatewayMessagesFixtureProducer) usageObject() map[string]uint64 {
	return map[string]uint64{"input_tokens": self.used.InputTokens, "output_tokens": self.used.OutputTokens}
}

// The assistant message's metadata, shared by opening and whole responses.
func (self *gatewayMessagesFixtureProducer) message(blocks []any, stopReason any) map[string]any {
	return map[string]any{
		"id": self.run.responseId, "type": "message", "role": "assistant", "model": self.run.prepared.request.Model,
		"content": blocks, "usage": self.usageObject(), "stop_reason": stopReason, "stop_sequence": nil,
	}
}

// Starts the stream with an empty message before any content blocks arrive.
func (self *gatewayMessagesFixtureProducer) open() [][]byte {
	return [][]byte{gatewayMessagesFixtureFrame("message_start", map[string]any{"message": self.message([]any{}, nil)})}
}

// Whether a content block is open or has already finished.
func (self *gatewayMessagesFixtureProducer) began() bool {
	return self.block != nil || len(self.blocks) != 0
}

// Reports usage accumulated by the fixture without attestation results.
func (self *gatewayMessagesFixtureProducer) usage() (*InferUsage, []*protocol.AttestationResult) {
	return self.used, nil
}

// Writes the model's text and tool events and accumulates each completed block for the recorder.
func (self *gatewayMessagesFixtureProducer) event(ctx context.Context, event *InferEvent) ([][]byte, error) {
	var frames [][]byte
	start := func(block map[string]any) {
		self.block = block
		frames = append(frames, gatewayMessagesFixtureFrame("content_block_start", map[string]any{"index": len(self.blocks), "content_block": block}))
	}
	delta := func(kind string, field string, text string) {
		self.text.WriteString(text)
		frames = append(frames, gatewayMessagesFixtureFrame("content_block_delta", map[string]any{
			"index": len(self.blocks), "delta": map[string]string{"type": kind, field: text},
		}))
	}
	var err error
	switch event.Kind {
	case InferEventText:
		if self.block == nil {
			start(map[string]any{"type": "text", "text": ""})
		}
		delta("text_delta", "text", event.Text)
	case InferEventToolCallStart:
		frames, err = self.closeBlock(ctx)
		if err == nil {
			self.stopReason = "tool_use"
			start(map[string]any{"type": "tool_use", "id": event.ToolCall.Id, "name": event.ToolCall.Name, "input": map[string]any{}})
		}
	case InferEventToolCallArgs:
		delta("input_json_delta", "partial_json", event.ToolCall.Arguments)
	case InferEventToolCallEnd:
		if self.text.Len() == 0 && event.ToolCall.Arguments != "" {
			delta("input_json_delta", "partial_json", event.ToolCall.Arguments)
		}
		last, closeErr := self.closeBlock(ctx)
		frames, err = append(frames, last...), closeErr
	case InferEventUsage:
		self.used = event.Usage
	}
	if !self.run.prepared.options.Stream {
		return nil, err
	}
	return frames, err
}

// Records a block before announcing that its stream is complete.
func (self *gatewayMessagesFixtureProducer) closeBlock(ctx context.Context) ([][]byte, error) {
	if self.block == nil {
		return nil, nil
	}
	index := len(self.blocks)
	if self.block["type"] == "text" {
		self.block["text"] = self.text.String()
	} else if self.text.Len() != 0 {
		self.block["input"] = json.RawMessage(self.text.String())
	}
	item, err := gatewayMarshal(sessionMessagesOutput(self.block, index == 0))
	if err != nil {
		return nil, err
	}
	if _, err := self.run.record.ResponseItem(ctx, item); err != nil {
		return nil, err
	}
	self.blocks = append(self.blocks, self.block)
	self.block = nil
	self.text.Reset()
	return [][]byte{gatewayMessagesFixtureFrame("content_block_stop", map[string]any{"index": index})}, nil
}

// Closes the last block and returns either the complete message or the final stream events.
func (self *gatewayMessagesFixtureProducer) complete(ctx context.Context) ([][]byte, error) {
	frames, err := self.closeBlock(ctx)
	if err != nil {
		return nil, err
	}
	if !self.run.prepared.options.Stream {
		body, err := gatewayMarshal(self.message(self.blocks, self.stopReason))
		return [][]byte{body}, err
	}
	return append(frames,
		gatewayMessagesFixtureFrame("message_delta", map[string]any{
			"delta": map[string]any{"stop_reason": self.stopReason, "stop_sequence": nil}, "usage": self.usageObject(),
		}),
		gatewayMessagesFixtureFrame("message_stop", map[string]any{}),
	), nil
}

// Encodes the gateway failure as a Messages error event.
func (self *gatewayMessagesFixtureProducer) fail(failure *gatewayError, _ bool) [][]byte {
	return [][]byte{gatewaySseEvent("error", failure.body(SessionGatewayApiMessages))}
}
