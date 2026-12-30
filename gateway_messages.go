//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The Messages front (DESIGN-COMPUTE §8.3's Claude Code row, §8.4, §8.5's Messages column; R-GW-1, R-GW-2, D-GW-1,
// D-GW-4, D-GW-5; GW-M13-01): POST /v1/messages for Claude Code, ?beta=true accepted, streaming and not, on the shared
// pipeline (gateway_responses.go), its refusals and failures in Anthropic's words.
//
//	search     WebSearch's side request, whose tools are all web_search_* server tools, is answered at once by SRCH's
//	           filter with a web_search_tool_result whose error is unavailable: no model call, record, hold or charge
//	           (gateway_search.go, §21.7); a web_search_* server tool among other tools is dropped
//	route      Claude Code's attribution block, the first block of the system text, one line naming its version and a
//	           conversation fingerprint after x-anthropic-billing-header:, is dropped by that place and form, as
//	           Anthropic's API drops it, so no provider receives the fingerprint and no record holds it; each thinking
//	           block whose signature is the gateway's own blob is given the blob's text, and every other thinking block
//	           and each redacted_thinking block is dropped (gateway_reasoning.go: a signature from anywhere else gives
//	           the model nothing); each base64 image is re-encoded to the input size (gateway_images.go), and an image
//	           by URL or by file refused 400, since the gateway fetches and keeps nothing; a document is taken only as
//	           text, any other refused 400, the gateway sending a model text and images alone
//	translate  the system text, then each message in order: a user's text and images as one user message, each
//	           tool_result a tool message naming its call; an assistant's text, its thinking as its reasoning and its
//	           tool_use blocks as its tool calls, each input in RFC 8785 form so a render of the record gives the
//	           request that was sent. Custom tools alone reach a model; tool_choice auto, any (required), tool (its
//	           name) and none; max_tokens, temperature, top_p and stop_sequences. Fields Claude Code sends for model ids
//	           it does not know are accepted and ignored: thinking (adaptive among its types), output_config,
//	           context_management, strict, metadata and a system message
//	           mid-conversation (§8.3's Claude Code row). No member is refused for being unknown, since a
//	           refusal makes Claude Code retry without each field one by one. A canonical name carries its effort, so
//	           thinking and output_config's effort change nothing (§8.8)
//    cache      preserve cache_control and defer_loading in the live request only. The provider writer
//               chooses whether these can be sent and drops pre-salt markers on shared accounts (§50.10).
//	window     the prompt's tokens (gateway_count_tokens.go's count) past the model's context window are refused 400
//	           invalid_request_error "prompt is too long: <n> tokens > <max> maximum" before anything binds, and the
//	           router's own context_length is answered in the same words, <n> at least the window and one, since
//	           Claude Code compacts only on those words and stops compacting where a gateway rewords them (§8.5)
//	errors     an empty balance is 402 billing_error (D-GW-4), disclosure_required 403 permission_error naming the
//	           disclosure and its fix (D-GW-6), tee_unverified 503 naming the model (gateway_errors.go)
//	stream     message_start; then each content block's content_block_start, its deltas (text_delta, thinking_delta
//	           and the signature_delta that carries the gateway's sealed blob, input_json_delta) and its
//	           content_block_stop, one block at a time in the order the blocks began, a block that began while another
//	           streams held whole until that one stops; then message_delta with stop_reason (max_tokens where the
//	           output limit cut the answer, whatever tools it calls, else tool_use where the model called a tool, else
//	           end_turn, the router giving no other) and the whole usage, and message_stop. A
//	           block is recorded whole before its content_block_stop (IC-19), and a thinking block's signature names
//	           the node that recorded it (§24.8). No block opens empty: a text or thinking block opens at its first
//	           text. A ping event goes out after each KeepaliveInterval of silence; a failure after the stream began
//	           is an error event, of a type Claude Code does not retry once the model's output began
//	whole      one message: its content blocks, its stop_reason and its usage
//
// Retries and joins are the shared pipeline's, keyed on the run handle (gateway_retry.go). Usage's input_tokens leaves
// out what a cache gave, which cache_read_input_tokens counts, as Anthropic counts them. Package-level functions are
// safe for concurrent use; a producer is its call's run's alone.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The route, the session renderer, and the Messages API's members, block types, events and values: format values.
const (
	GatewayRouteMessages = "POST /v1/messages"

	// the Messages front's session renderer (session_render.go)
	GatewayRendererMessages = "gateway-messages-1"

	gatewayMessagesIdPrefix = "msg_"

	gatewayMessagesMemberSystem    = "system"
	gatewayMessagesMemberMessages  = "messages"
	gatewayMessagesMemberContent   = "content"
	gatewayMessagesMemberRole      = "role"
	gatewayMessagesMemberType      = "type"
	gatewayMessagesMemberText      = "text"
	gatewayMessagesMemberThinking  = "thinking"
	gatewayMessagesMemberSignature = "signature"
	gatewayMessagesMemberSource    = "source"
	gatewayMessagesMemberData      = "data"
	gatewayMessagesMemberMediaType = "media_type"
	// the recorded form's members (session_gateway_messages.go): a block, and whether it starts its message
	gatewayMessagesMemberBlock = "block"
	gatewayMessagesMemberStart = "start"

	gatewayMessagesBlockText             = "text"
	gatewayMessagesBlockThinking         = "thinking"
	gatewayMessagesBlockRedactedThinking = "redacted_thinking"
	gatewayMessagesBlockImage            = "image"
	gatewayMessagesBlockDocument         = "document"
	gatewayMessagesBlockToolUse          = "tool_use"
	gatewayMessagesBlockToolResult       = "tool_result"

	gatewayMessagesSourceBase64 = "base64"
	gatewayMessagesSourceText   = "text"
	gatewayMessagesSourceFile   = "file"

	gatewayMessagesToolTypeCustom = "custom"

	gatewayMessagesChoiceAny  = "any"
	gatewayMessagesChoiceTool = "tool"
	gatewayMessagesChoiceNone = "none"

	gatewayMessagesObjectMessage = "message"

	gatewayMessagesEventMessageStart      = "message_start"
	gatewayMessagesEventContentBlockStart = "content_block_start"
	gatewayMessagesEventContentBlockDelta = "content_block_delta"
	gatewayMessagesEventContentBlockStop  = "content_block_stop"
	gatewayMessagesEventMessageDelta      = "message_delta"
	gatewayMessagesEventMessageStop       = "message_stop"
	gatewayMessagesEventPing              = "ping"
	gatewayMessagesEventError             = "error"

	gatewayMessagesDeltaText      = "text_delta"
	gatewayMessagesDeltaThinking  = "thinking_delta"
	gatewayMessagesDeltaSignature = "signature_delta"
	gatewayMessagesDeltaInputJson = "input_json_delta"

	gatewayMessagesStopEndTurn = "end_turn"
	gatewayMessagesStopToolUse = "tool_use"
	gatewayMessagesStopLength  = "max_tokens"

	// what Claude Code's attribution block begins with, its version and the conversation's fingerprint after it
	gatewayMessagesAttributionPrefix = "x-anthropic-billing-header:"
)

// Registers the front's route and its session renderer.
func init() {
	if !daemonBuild {
		return
	}
	gatewayFrontRoutes = append(gatewayFrontRoutes, &gatewayFrontRoute{
		pattern: GatewayRouteMessages,
		serve: func(fronts *GatewayFronts, writer http.ResponseWriter, request *http.Request, caller *GatewayCaller) {
			fronts.serve(writer, request, caller, gatewayMessagesFront{})
		},
	})
	RegisterSessionRenderer(gatewayMessagesRenderer{})
}

// The routed body of a Messages request (see the file header's route row): the request's own bytes where nothing
// changed. key is the network's reasoning key; nil opens no signature, so every thinking block is dropped.
func gatewayRouteMessages(settings *GatewaySettings, body []byte, key []byte) ([]byte, *gatewayError) {
	value, err := gatewayDecodeValue(body)
	if err != nil {
		return nil, gatewayInvalidRequest(GatewayErrorCodeInvalidJson, "", "the request's body is not JSON")
	}
	request, ok := value.(map[string]any)
	if !ok {
		return nil, gatewayInvalidRequest(GatewayErrorCodeInvalidJson, "", "the request's body is not a JSON object")
	}
	changed := false
	if system, dropped := gatewayMessagesDropAttribution(request[gatewayMessagesMemberSystem]); dropped {
		request[gatewayMessagesMemberSystem] = system
		changed = true
	}
	if messages, ok := request[gatewayMessagesMemberMessages].([]any); ok {
		for index, element := range messages {
			message, ok := element.(map[string]any)
			if !ok {
				continue
			}
			blocks, ok := message[gatewayMessagesMemberContent].([]any)
			if !ok {
				continue
			}
			routed, blocksChanged, refusal := gatewayRouteMessagesBlocks(settings, blocks, key, fmt.Sprintf("messages[%d].content", index))
			if refusal != nil {
				return nil, refusal
			}
			if blocksChanged {
				message[gatewayMessagesMemberContent] = routed
				changed = true
			}
		}
	}
	if !changed {
		return body, nil
	}
	encoded, err := gatewayMarshal(request)
	if err != nil {
		return nil, gatewayInvalidRequest(GatewayErrorCodeInvalidJson, "", "the request does not encode again")
	}
	return encoded, nil
}

// The system text without Claude Code's attribution block, and whether it held one (see the file header's route row):
// a system array's first block, where it is a text block of the attribution's form; or a system string's first line of
// that form.
func gatewayMessagesDropAttribution(system any) (any, bool) {
	isAttribution := func(text string) bool {
		trimmed := strings.TrimSpace(text)
		return strings.HasPrefix(trimmed, gatewayMessagesAttributionPrefix) && !strings.ContainsAny(trimmed, "\r\n")
	}
	switch typed := system.(type) {
	case []any:
		if len(typed) == 0 {
			return system, false
		}
		block, ok := typed[0].(map[string]any)
		if !ok || block[gatewayMessagesMemberType] != gatewayMessagesBlockText {
			return system, false
		}
		if text, _ := block[gatewayMessagesMemberText].(string); !isAttribution(text) {
			return system, false
		}
		return slices.Clone(typed[1:]), true
	case string:
		line, rest, _ := strings.Cut(typed, "\n")
		if !isAttribution(line) {
			return system, false
		}
		return rest, true
	}
	return system, false
}

// A content array's blocks as they are sent (see the file header's route row), and whether any changed; param names
// the array in a refusal.
func gatewayRouteMessagesBlocks(settings *GatewaySettings, blocks []any, key []byte, param string) ([]any, bool, *gatewayError) {
	routed := make([]any, 0, len(blocks))
	changed := false
	for index, element := range blocks {
		block, ok := element.(map[string]any)
		if !ok {
			routed = append(routed, element)
			continue
		}
		blockParam := fmt.Sprintf("%s[%d]", param, index)
		blockType, _ := block[gatewayMessagesMemberType].(string)
		switch blockType {
		case gatewayMessagesBlockThinking:
			signature, _ := block[gatewayMessagesMemberSignature].(string)
			opened, authentic := (*GatewayReasoningBlob)(nil), false
			if key != nil && signature != "" {
				opened, authentic = OpenGatewayReasoningBlob(key, signature)
			}
			if !authentic {
				// a signature from anywhere else gives the model nothing
				changed = true
				continue
			}
			if text, _ := block[gatewayMessagesMemberThinking].(string); text != opened.Text {
				block[gatewayMessagesMemberThinking] = opened.Text
				changed = true
			}
		case gatewayMessagesBlockRedactedThinking:
			// another provider's sealed reasoning, which no open model reads
			changed = true
			continue
		case gatewayMessagesBlockImage:
			imageChanged, refusal := gatewayRouteMessagesImage(settings, block, blockParam)
			if refusal != nil {
				return nil, false, refusal
			}
			changed = changed || imageChanged
		case gatewayMessagesBlockDocument:
			source, _ := block[gatewayMessagesMemberSource].(map[string]any)
			if sourceType, _ := source[gatewayMessagesMemberType].(string); sourceType != gatewayMessagesSourceText {
				return nil, false, gatewayInvalidRequest(GatewayErrorCodeUnsupportedParameter, blockParam,
					"the gateway sends a model text and images; a document goes only as text")
			}
		case gatewayMessagesBlockToolResult:
			if inner, ok := block[gatewayMessagesMemberContent].([]any); ok {
				innerRouted, innerChanged, refusal := gatewayRouteMessagesBlocks(settings, inner, key, blockParam+".content")
				if refusal != nil {
					return nil, false, refusal
				}
				if innerChanged {
					block[gatewayMessagesMemberContent] = innerRouted
					changed = true
				}
			}
		}
		routed = append(routed, block)
	}
	return routed, changed, nil
}

// An image block as it is sent, and whether it changed: its base64 data re-encoded to the input size where it passes
// it. An image by URL or by file is refused, since the gateway fetches and keeps nothing.
func gatewayRouteMessagesImage(settings *GatewaySettings, block map[string]any, param string) (bool, *gatewayError) {
	source, ok := block[gatewayMessagesMemberSource].(map[string]any)
	if !ok {
		return false, gatewayInvalidRequest(GatewayErrorCodeInvalidImage, param, "an image block names its source")
	}
	switch sourceType, _ := source[gatewayMessagesMemberType].(string); sourceType {
	case gatewayMessagesSourceBase64:
	case gatewayMessagesSourceFile:
		return false, gatewayUnsupportedParameter(param+".source", "the gateway keeps no files")
	default:
		return false, gatewayInvalidRequest(GatewayErrorCodeInvalidImage, param, "an image is sent as base64; the gateway fetches no URL")
	}
	encoded, _ := source[gatewayMessagesMemberData].(string)
	data, ok := gatewayMessagesBase64(encoded)
	if !ok {
		return false, gatewayInvalidRequest(GatewayErrorCodeInvalidImage, param, "an image's data is not base64")
	}
	mediaType, reencoded, err := gatewayReencodeImage(settings, data)
	if err != nil {
		if gatewayErr, ok := err.(*gatewayError); ok {
			gatewayErr.Param = param
			return false, gatewayErr
		}
		return false, gatewayInvalidRequest(GatewayErrorCodeInvalidImage, param, "%s", err.Error())
	}
	if bytes.Equal(reencoded, data) {
		return false, nil
	}
	source[gatewayMessagesMemberData] = base64.StdEncoding.EncodeToString(reencoded)
	source[gatewayMessagesMemberMediaType] = mediaType
	return true, nil
}

// encoded's bytes, its padding there or not; false for no base64.
func gatewayMessagesBase64(encoded string) ([]byte, bool) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(encoded, "="))
		if err != nil {
			return nil, false
		}
	}
	return data, true
}

// One content block of a Messages request, as the translation reads it. Every other member is accepted and ignored.
type gatewayMessagesRequestBlock struct {
	ToolName     string                 `json:"tool_name"`
	CacheControl json.RawMessage        `json:"cache_control"`
	Type         string                 `json:"type"`
	Text         string                 `json:"text"`
	Thinking     string                 `json:"thinking"`
	Signature    string                 `json:"signature"`
	Id           string                 `json:"id"`
	Name         string                 `json:"name"`
	Input        json.RawMessage        `json:"input"`
	ToolUseId    string                 `json:"tool_use_id"`
	Content      json.RawMessage        `json:"content"`
	Source       *gatewayMessagesSource `json:"source"`
}

// An image's or a document's source, as the translation reads it.
type gatewayMessagesSource struct {
	Type      string `json:"type"`
	MediaType string `json:"media_type"`
	Data      string `json:"data"`
}

// One message of a Messages request, as the translation reads it.
type gatewayMessagesRequestMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// One tool of a Messages request: a custom tool's name, description and input schema, or a server tool's type.
type gatewayMessagesTool struct {
	CacheControl json.RawMessage `json:"cache_control"`
	DeferLoading *bool           `json:"defer_loading"`
	Type         string          `json:"type"`
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	InputSchema  json.RawMessage `json:"input_schema"`
}

// A Messages request as the translation reads it; every other member is accepted and ignored (see the file header's
// translate row).
type gatewayMessagesRequest struct {
	CacheControl  json.RawMessage                  `json:"cache_control"`
	Model         string                           `json:"model"`
	System        json.RawMessage                  `json:"system"`
	Messages      []*gatewayMessagesRequestMessage `json:"messages"`
	Tools         []*gatewayMessagesTool           `json:"tools"`
	ToolChoice    json.RawMessage                  `json:"tool_choice"`
	MaxTokens     *int64                           `json:"max_tokens"`
	Temperature   *float64                         `json:"temperature"`
	TopP          *float64                         `json:"top_p"`
	StopSequences []string                         `json:"stop_sequences"`
	Stream        bool                             `json:"stream"`
}

// A content member's blocks: a string is one text block, null none.
func gatewayMessagesBlocksOf(content json.RawMessage) ([]*gatewayMessagesRequestBlock, error) {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '"' {
		text := ""
		if err := json.Unmarshal(trimmed, &text); err != nil {
			return nil, err
		}
		return []*gatewayMessagesRequestBlock{{Type: gatewayMessagesBlockText, Text: text}}, nil
	}
	blocks := []*gatewayMessagesRequestBlock{}
	if err := json.Unmarshal(trimmed, &blocks); err != nil {
		return nil, err
	}
	return blocks, nil
}

// The parts blocks give a model, in order: text, a document's text and images; every other block gives none.
func gatewayMessagesParts(blocks []*gatewayMessagesRequestBlock) []*InferPart {
	parts := []*InferPart{}
	for _, block := range blocks {
		if block == nil {
			continue
		}
		switch block.Type {
		case gatewayMessagesBlockText:
			parts = append(parts, &InferPart{Kind: InferPartText, Text: block.Text, cacheMarker: string(block.CacheControl)})
		case gatewayMessagesBlockDocument:
			if block.Source != nil && block.Source.Type == gatewayMessagesSourceText {
				parts = append(parts, &InferPart{Kind: InferPartText, Text: block.Source.Data, cacheMarker: string(block.CacheControl)})
			}
		case gatewayMessagesBlockImage:
			if block.Source == nil {
				continue
			}
			data, ok := gatewayMessagesBase64(block.Source.Data)
			if !ok {
				// a recorded part's reference in a request hash's render, taken as opaque bytes, so the render is a
				// function of what was recorded
				data = []byte(block.Source.Data)
			}
			parts = append(parts, &InferPart{Kind: InferPartImage, MediaType: block.Source.MediaType, Data: data, cacheMarker: string(block.CacheControl)})
		}
	}
	return parts
}

// A tool_use block's input as a tool call's arguments: the JSON object in RFC 8785 form, so a render of the record,
// which holds items in that form, gives the request that was sent; a JSON string's own text, which is how a model's
// arguments that are no JSON object are recorded (the producer's stop); {} for none.
func gatewayMessagesArguments(input json.RawMessage) string {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "{}"
	}
	if trimmed[0] == '"' {
		text := ""
		if json.Unmarshal(trimmed, &text) == nil {
			return text
		}
	}
	if canonical, err := CanonicalJson(trimmed); err == nil {
		return string(canonical)
	}
	return string(trimmed)
}

// The InferRequest a routed Messages body asks for, and the front's options (see the file header's translate row).
// Pure: the same body always translates to the same request, which the session renderer relies on.
func gatewayTranslateMessages(body []byte) (*InferRequest, *gatewayRequestOptions, *gatewayError) {
	request := &gatewayMessagesRequest{}
	if err := json.Unmarshal(body, request); err != nil {
		return nil, nil, gatewayInvalidRequest(GatewayErrorCodeInvalidValue, "", "the request does not read as Messages: %s", gatewayJsonErrorText(err))
	}
	if request.Model == "" {
		return nil, nil, gatewayInvalidRequest(GatewayErrorCodeMissingParameter, "model", "the request names no model")
	}
	if len(request.Messages) == 0 {
		return nil, nil, gatewayInvalidRequest(GatewayErrorCodeMissingParameter, gatewayMessagesMemberMessages, "the request has no messages")
	}
	builder := &gatewayMessageBuilder{}
	systemBlocks, err := gatewayMessagesBlocksOf(request.System)
	if err != nil {
		return nil, nil, gatewayInvalidRequest(GatewayErrorCodeInvalidValue, gatewayMessagesMemberSystem, "the system text does not read: %s", gatewayJsonErrorText(err))
	}
	systemParts := []*InferPart{}
	for _, part := range gatewayMessagesParts(systemBlocks) {
		if part.Kind == InferPartText && part.Text != "" {
			systemParts = append(systemParts, part)
		}
	}
	if 0 < len(systemParts) {
		builder.add(&InferMessage{Role: InferRoleSystem, Parts: systemParts})
	}
	for index, message := range request.Messages {
		if message == nil {
			continue
		}
		param := fmt.Sprintf("messages[%d].content", index)
		blocks, err := gatewayMessagesBlocksOf(message.Content)
		if err != nil {
			return nil, nil, gatewayInvalidRequest(GatewayErrorCodeInvalidValue, param, "the content does not read: %s", gatewayJsonErrorText(err))
		}
		switch message.Role {
		case gatewayRoleAssistant:
			// an assistant's blocks gather into one assistant message, none where it holds nothing a model reads
			for _, block := range blocks {
				if block == nil {
					continue
				}
				switch block.Type {
				case gatewayMessagesBlockText:
					assistant := builder.assistantMessage()
					assistant.Parts = append(assistant.Parts, &InferPart{Kind: InferPartText, Text: block.Text, cacheMarker: string(block.CacheControl)})
				case gatewayMessagesBlockThinking:
					if block.Thinking != "" {
						assistant := builder.assistantMessage()
						assistant.Reasoning += block.Thinking
					}
				case gatewayMessagesBlockToolUse:
					assistant := builder.assistantMessage()
					assistant.ToolCalls = append(assistant.ToolCalls, &InferToolCall{Id: block.Id, Name: block.Name, Arguments: gatewayMessagesArguments(block.Input),
						cacheMarker: string(block.CacheControl), afterParts: len(assistant.Parts)})
				}
			}
		case gatewayRoleSystem:
			// a system message mid-conversation is among what Claude Code sends for a model id it does not know,
			// accepted and ignored (DESIGN-COMPUTE §8.3): it reaches no model
		default:
			// a user's text and images as one message, each tool result a tool message, in their order
			pending := []*gatewayMessagesRequestBlock{}
			flush := func() {
				if parts := gatewayMessagesParts(pending); 0 < len(parts) {
					builder.add(&InferMessage{Role: InferRoleUser, Parts: parts})
				}
				pending = nil
			}
			for _, block := range blocks {
				if block == nil {
					continue
				}
				if block.Type != gatewayMessagesBlockToolResult {
					pending = append(pending, block)
					continue
				}
				flush()
				inner, err := gatewayMessagesBlocksOf(block.Content)
				if err != nil {
					return nil, nil, gatewayInvalidRequest(GatewayErrorCodeInvalidValue, param, "a tool_result's content does not read: %s", gatewayJsonErrorText(err))
				}
				result := &InferMessage{Role: InferRoleTool, ToolCallId: block.ToolUseId, cacheMarker: string(block.CacheControl)}
				for i, part := range inner {
					if part != nil && part.Type == "tool_reference" && part.ToolName != "" {
						result.cacheToolReferences = append(result.cacheToolReferences, inferCacheToolReference{afterParts: len(result.Parts), name: part.ToolName})
						continue
					}
					result.Parts = append(result.Parts, gatewayMessagesParts(inner[i:i+1])...)
				}
				builder.add(result)
			}
			flush()
		}
	}
	inferRequest := &InferRequest{Model: request.Model, Messages: builder.messages,
		gatewayForm: InferApiMessages, gatewayCacheControl: string(request.CacheControl)}
	tools := []*InferTool{}
	for _, tool := range request.Tools {
		// a server tool, of any type but custom, never reaches a model
		if tool == nil || tool.Name == "" || (tool.Type != "" && tool.Type != gatewayMessagesToolTypeCustom) {
			continue
		}
		schema := tool.InputSchema
		if bytes.Equal(bytes.TrimSpace(schema), []byte("null")) {
			schema = nil
		}
		tools = append(tools, &InferTool{Name: tool.Name, Description: tool.Description, Schema: schema,
			cacheMarker: string(tool.CacheControl), deferLoading: tool.DeferLoading})
	}
	if 0 < len(tools) {
		inferRequest.Tools = tools
	}
	if choice := bytes.TrimSpace(request.ToolChoice); 0 < len(choice) && !bytes.Equal(choice, []byte("null")) {
		object := &struct {
			Type string `json:"type"`
			Name string `json:"name"`
		}{}
		if err := json.Unmarshal(choice, object); err != nil {
			return nil, nil, gatewayInvalidRequest(GatewayErrorCodeInvalidValue, "tool_choice", "tool_choice does not read")
		}
		// a tool the model is not offered, and a type this build does not know, read auto, accepted as unknown
		// members are
		inferRequest.ToolChoice = "auto"
		switch object.Type {
		case gatewayMessagesChoiceAny:
			inferRequest.ToolChoice = "required"
		case gatewayMessagesChoiceNone:
			inferRequest.ToolChoice = "none"
		case gatewayMessagesChoiceTool:
			if slices.ContainsFunc(tools, func(tool *InferTool) bool { return tool.Name == object.Name }) {
				inferRequest.ToolChoice = object.Name
			}
		}
	}
	if request.MaxTokens != nil {
		if *request.MaxTokens < 0 {
			return nil, nil, gatewayInvalidRequest(GatewayErrorCodeInvalidValue, "max_tokens", "max_tokens is negative")
		}
		inferRequest.MaxOutput = int(*request.MaxTokens)
	}
	if request.Temperature != nil || request.TopP != nil || 0 < len(request.StopSequences) {
		inferRequest.Sampling = &InferSampling{Temperature: request.Temperature, TopP: request.TopP}
		if 0 < len(request.StopSequences) {
			inferRequest.Sampling.Stops = slices.Clone(request.StopSequences)
		}
	}
	return inferRequest, &gatewayRequestOptions{Stream: request.Stream}, nil
}

// The session renderer of the Messages front: the translation of the body its recorded items rebuild, its system text
// and tools from its system item and each content block an item, a message's first marked as its start
// (session_gateway_messages.go).
type gatewayMessagesRenderer struct{}

// See SessionRenderer.
func (gatewayMessagesRenderer) Id() string {
	return GatewayRendererMessages
}

// See SessionRenderer.
func (gatewayMessagesRenderer) Context(path []*SessionRenderNode, systemNodeId *Id, nodeOf func(nodeId Id) (*SessionRenderNode, bool)) (*SessionRenderInput, error) {
	return gatewaySessionContext(path, systemNodeId, nodeOf)
}

// See SessionRenderer: the items gathered back into messages, a new one at each start or change of role.
func (gatewayMessagesRenderer) Render(context *SessionRenderContext) (*InferRequest, error) {
	body, err := gatewayRecordedBody(context, gatewayMessagesMemberMessages)
	if err != nil {
		return nil, err
	}
	value, err := gatewayDecodeValue(body)
	if err != nil {
		return nil, fmt.Errorf("%w: a body that is no JSON", ErrSessionRenderRefused)
	}
	request, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: a body that is no object", ErrSessionRenderRefused)
	}
	items, _ := request[gatewayMessagesMemberMessages].([]any)
	messages := []any{}
	role := ""
	content := []any(nil)
	for _, element := range items {
		item, ok := element.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: an item that is no object", ErrSessionRenderRefused)
		}
		itemRole, _ := item[gatewayMessagesMemberRole].(string)
		start, _ := item[gatewayMessagesMemberStart].(bool)
		if content == nil || start || itemRole != role {
			if content != nil {
				messages = append(messages, map[string]any{gatewayMessagesMemberRole: role, gatewayMessagesMemberContent: content})
			}
			role, content = itemRole, []any{}
		}
		content = append(content, item[gatewayMessagesMemberBlock])
	}
	if content != nil {
		messages = append(messages, map[string]any{gatewayMessagesMemberRole: role, gatewayMessagesMemberContent: content})
	}
	request[gatewayMessagesMemberMessages] = messages
	encoded, err := gatewayMarshal(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSessionRenderRefused, err)
	}
	translated, _, refusal := gatewayTranslateMessages(encoded)
	if refusal != nil {
		return nil, fmt.Errorf("%w: %s", ErrSessionRenderRefused, refusal.Message)
	}
	return translated, nil
}

// Messages' overflow: 400 invalid_request_error in exactly the words Claude Code compacts on (§8.5).
func gatewayMessagesOverflowError(tokenCount int64, window int64) *gatewayError {
	return &gatewayError{
		Status:       http.StatusBadRequest,
		Type:         gatewayErrorTypeInvalidRequest,
		Code:         GatewayErrorCodeContextLength,
		Param:        gatewayMessagesMemberMessages,
		MessagesType: gatewayErrorTypeInvalidRequest,
		Message:      gatewayMessagesOverflow(tokenCount, window),
	}
}

// The prompt's tokens and the window of the model a prepared call names, as the catalog resolves it now; false where
// it does not resolve, which the router's check refuses.
func gatewayMessagesWindow(ctx context.Context, settings *GatewaySettings, prepared *gatewayPreparedCall) (int64, int64, bool) {
	catalog, err := prepared.router.Catalog(ctx)
	if err != nil {
		return 0, 0, false
	}
	resolution, err := catalog.Resolve(prepared.request.Model, prepared.request.Reasoning)
	if err != nil || resolution.Entry.ContextWindow <= 0 {
		return 0, 0, false
	}
	count, _ := gatewayCountTokens(ctx, settings, prepared.caller.Network, resolution.Entry, prepared.request)
	return count, resolution.Entry.ContextWindow, true
}

// The Messages front (see the file header).
type gatewayMessagesFront struct{}

// See gatewayFront.
func (gatewayMessagesFront) api() SessionGatewayApi {
	return SessionGatewayApiMessages
}

// See gatewayFront.
func (gatewayMessagesFront) renderer() string {
	return GatewayRendererMessages
}

// See gatewayFront.
func (gatewayMessagesFront) responseIdPrefix() string {
	return gatewayMessagesIdPrefix
}

// See gatewayFront: SRCH's filter for Messages, which answers WebSearch's side request at once.
func (gatewayMessagesFront) filter(hostedSearch *GatewayHostedSearch, harness string, body []byte) ([]byte, *GatewayHostedSearchAnswer, error) {
	answer, filtered, err := hostedSearch.AnswerMessages(harness, body)
	return filtered, answer, err
}

// See gatewayFront.
func (gatewayMessagesFront) route(settings *GatewaySettings, body []byte, key []byte) ([]byte, *gatewayError) {
	return gatewayRouteMessages(settings, body, key)
}

// See gatewayFront.
func (gatewayMessagesFront) translate(body []byte) (*InferRequest, *gatewayRequestOptions, *gatewayError) {
	return gatewayTranslateMessages(body)
}

// See gatewayFront: a ping event.
func (gatewayMessagesFront) keepaliveFrame() []byte {
	return gatewaySseEvent(gatewayMessagesEventPing, []byte(`{"type":"ping"}`))
}

// See gatewayFront.
func (gatewayMessagesFront) newProducer(run *gatewayCallRun) gatewayProducer {
	return &gatewayMessagesProducer{run: run, toolBlocks: map[string]*gatewayMessagesOutputBlock{}}
}

// See gatewayCheckingFront: a prompt past its model's window refused in Messages' overflow words, before it binds.
func (gatewayMessagesFront) check(ctx context.Context, settings *GatewaySettings, prepared *gatewayPreparedCall) *gatewayError {
	count, window, ok := gatewayMessagesWindow(ctx, settings, prepared)
	if !ok || count <= window {
		return nil
	}
	return gatewayMessagesOverflowError(count, window)
}

// See gatewayWordingFront: the router's context_length in Messages' overflow words, the prompt's tokens at least the
// window and one, since the router found it past the window whatever the count says. The rest stay the shared words.
func (gatewayMessagesFront) word(ctx context.Context, settings *GatewaySettings, prepared *gatewayPreparedCall, refusal *gatewayError) *gatewayError {
	if refusal.Code != GatewayErrorCodeContextLength {
		return refusal
	}
	count, window, ok := gatewayMessagesWindow(ctx, settings, prepared)
	if !ok {
		return refusal
	}
	worded := gatewayMessagesOverflowError(max(count, window+1), window)
	worded.RetryAfter = refusal.RetryAfter
	return worded
}

// One content block of the answer from its first event to its content_block_stop (see the producer).
type gatewayMessagesOutputBlock struct {
	planCarry *planReasoning
	// text, thinking or tool_use
	blockType string
	// its index in the message's content, set as it opens
	index  int
	opened bool
	// a text or thinking block's text as it came
	text bytes.Buffer
	// a tool_use block's call id, name and arguments as they came, and the arguments whole once its end came
	callId    string
	name      string
	arguments bytes.Buffer
	ended     bool
	whole     string
	// how many bytes of its text or arguments were sent in deltas
	sent int
}

// What of the block's text or arguments no delta has sent yet.
func (self *gatewayMessagesOutputBlock) unsent() string {
	if self.blockType == gatewayMessagesBlockToolUse {
		return string(self.arguments.Bytes()[self.sent:])
	}
	return string(self.text.Bytes()[self.sent:])
}

// The Messages front's producer: §8.5's Messages column (see the file header's stream and whole rows). The blocks begun
// and not stopped wait in the order they began; the first streams, and each later one opens once those before it
// stopped, so one block streams at a time as the API's do.
type gatewayMessagesProducer struct {
	run *gatewayCallRun
	// the blocks begun and not stopped, in the order they began
	pending []*gatewayMessagesOutputBlock
	// the pending tool_use blocks, by their call's id
	toolBlocks map[string]*gatewayMessagesOutputBlock
	// the stopped blocks, whole, in order, as the whole message holds them
	content   []any
	nextIndex int
	toolUse   bool
	used      *InferUsage
	attested  []*protocol.AttestationResult
	begun     bool
}

// Whether the answer streams.
func (self *gatewayMessagesProducer) streaming() bool {
	return self.run.prepared.options.Stream
}

// One event's frame: its type first, then members.
func (self *gatewayMessagesProducer) frame(eventType string, members ...gatewayJsonMember) []byte {
	object := append(gatewayJsonObject{{Key: "type", Value: eventType}}, members...)
	encoded, _ := object.MarshalJSON()
	return gatewaySseEvent(eventType, encoded)
}

// A content_block_delta of the block at index.
func (self *gatewayMessagesProducer) deltaFrame(index int, delta gatewayJsonObject) []byte {
	return self.frame(gatewayMessagesEventContentBlockDelta, gatewayJsonMember{Key: "index", Value: index}, gatewayJsonMember{Key: "delta", Value: delta})
}

// Messages' usage of usage, zeros where it is nil: input_tokens without what a cache gave, which
// cache_read_input_tokens counts, or took, which cache_creation_input_tokens counts, so the three sum to all the
// call's input, as Messages' own do (entry 25 §50.5).
func gatewayMessagesUsage(usage *InferUsage) gatewayJsonObject {
	if usage == nil {
		usage = &InferUsage{}
	}
	cached := min(usage.CachedTokens, usage.InputTokens)
	written := min(usage.CacheWriteTokens, usage.InputTokens-cached)
	return gatewayJsonObject{
		{Key: "input_tokens", Value: usage.InputTokens - cached - written},
		{Key: "cache_creation_input_tokens", Value: written},
		{Key: "cache_read_input_tokens", Value: cached},
		{Key: "output_tokens", Value: usage.OutputTokens},
	}
}

// The message with content, stopReason and usage.
func (self *gatewayMessagesProducer) message(content []any, stopReason any, usage gatewayJsonObject) gatewayJsonObject {
	run := self.run
	if content == nil {
		content = []any{}
	}
	return gatewayJsonObject{
		{Key: "id", Value: run.responseId},
		{Key: "type", Value: gatewayMessagesObjectMessage},
		{Key: "role", Value: gatewayRoleAssistant},
		{Key: "model", Value: run.prepared.request.Model},
		{Key: "content", Value: content},
		{Key: "stop_reason", Value: stopReason},
		{Key: "stop_sequence", Value: nil},
		{Key: "usage", Value: usage},
	}
}

// See gatewayProducer: message_start, its message empty, its usage zeros until message_delta gives it whole.
func (self *gatewayMessagesProducer) open() [][]byte {
	return [][]byte{self.frame(gatewayMessagesEventMessageStart, gatewayJsonMember{Key: "message", Value: self.message(nil, nil, gatewayMessagesUsage(nil))})}
}

// See gatewayProducer.
func (self *gatewayMessagesProducer) began() bool {
	return self.begun
}

// See gatewayProducer.
func (self *gatewayMessagesProducer) usage() (*InferUsage, []*protocol.AttestationResult) {
	return self.used, self.attested
}

// See gatewayProducer: the event joins its block, a new one where it begins one, and the pending blocks send what they
// can (advance).
func (self *gatewayMessagesProducer) event(ctx context.Context, event *InferEvent) ([][]byte, error) {
	switch event.Kind {
	case InferEventText, InferEventReasoning:
		if event.Text == "" {
			// no block opens empty
			break
		}
		self.begun = true
		blockType := gatewayMessagesBlockText
		if event.Kind == InferEventReasoning {
			blockType = gatewayMessagesBlockThinking
		}
		var block *gatewayMessagesOutputBlock
		if 0 < len(self.pending) {
			block = self.pending[len(self.pending)-1]
		}
		if block == nil || block.blockType != blockType {
			block = &gatewayMessagesOutputBlock{blockType: blockType}
			self.pending = append(self.pending, block)
		}
		block.text.WriteString(event.Text)
	case InferEventToolCallStart:
		self.begun = true
		if _, open := self.toolBlocks[event.ToolCall.Id]; open {
			break
		}
		block := &gatewayMessagesOutputBlock{blockType: gatewayMessagesBlockToolUse, callId: event.ToolCall.Id, name: event.ToolCall.Name}
		self.pending = append(self.pending, block)
		self.toolBlocks[block.callId] = block
		self.toolUse = true
	case InferEventToolCallArgs:
		block, open := self.toolBlocks[event.ToolCall.Id]
		if !open || block.ended {
			// arguments of a call that never started, or after its end, are no block's
			break
		}
		block.arguments.WriteString(event.ToolCall.Arguments)
	case InferEventToolCallEnd:
		block, open := self.toolBlocks[event.ToolCall.Id]
		if !open || block.ended {
			break
		}
		if event.ToolCall.Name != "" {
			block.name = event.ToolCall.Name
		}
		block.ended, block.whole = true, event.ToolCall.Arguments
	case InferEventUsage:
		usage := *event.Usage
		self.used = &usage
		if usage.planReasoning != nil {
			self.pending = append(self.pending, &gatewayMessagesOutputBlock{blockType: gatewayMessagesBlockThinking, planCarry: usage.planReasoning})
		}
	case InferEventAttestation:
		self.attested = append(self.attested, event.Attest)
	}
	frames, err := self.advance(ctx, false)
	if err != nil {
		return nil, err
	}
	if !self.streaming() {
		// a whole answer keeps its blocks and sends nothing until its end
		return nil, nil
	}
	return frames, nil
}

// The frames the pending blocks can send now: the first opens and sends what it holds unsent, and while the first is
// done (ending, a later block begun after a text or thinking block, a tool call's end) it stops, recorded first, and
// the next becomes first.
func (self *gatewayMessagesProducer) advance(ctx context.Context, ending bool) ([][]byte, error) {
	frames := [][]byte{}
	for 0 < len(self.pending) {
		block := self.pending[0]
		if !block.opened {
			block.index, block.opened = self.nextIndex, true
			self.nextIndex++
			start := gatewayJsonObject{{Key: "type", Value: block.blockType}}
			switch block.blockType {
			case gatewayMessagesBlockText:
				start = append(start, gatewayJsonMember{Key: "text", Value: ""})
			case gatewayMessagesBlockThinking:
				start = append(start, gatewayJsonMember{Key: "thinking", Value: ""}, gatewayJsonMember{Key: "signature", Value: ""})
			case gatewayMessagesBlockToolUse:
				start = append(start, gatewayJsonMember{Key: "id", Value: block.callId}, gatewayJsonMember{Key: "name", Value: block.name},
					gatewayJsonMember{Key: "input", Value: gatewayJsonObject{}})
			}
			frames = append(frames, self.frame(gatewayMessagesEventContentBlockStart,
				gatewayJsonMember{Key: "index", Value: block.index}, gatewayJsonMember{Key: "content_block", Value: start}))
		}
		if unsent := block.unsent(); unsent != "" {
			switch block.blockType {
			case gatewayMessagesBlockText:
				frames = append(frames, self.deltaFrame(block.index, gatewayJsonObject{{Key: "type", Value: gatewayMessagesDeltaText}, {Key: "text", Value: unsent}}))
			case gatewayMessagesBlockThinking:
				frames = append(frames, self.deltaFrame(block.index, gatewayJsonObject{{Key: "type", Value: gatewayMessagesDeltaThinking}, {Key: "thinking", Value: unsent}}))
			case gatewayMessagesBlockToolUse:
				frames = append(frames, self.deltaFrame(block.index, gatewayJsonObject{{Key: "type", Value: gatewayMessagesDeltaInputJson}, {Key: "partial_json", Value: unsent}}))
			}
			block.sent += len(unsent)
		}
		done := ending || 1 < len(self.pending)
		if block.blockType == gatewayMessagesBlockToolUse {
			done = ending || block.ended
		}
		if !done {
			break
		}
		stopped, err := self.stop(ctx, block)
		if err != nil {
			return nil, err
		}
		frames = append(frames, stopped...)
		self.pending = self.pending[1:]
		if block.blockType == gatewayMessagesBlockToolUse {
			delete(self.toolBlocks, block.callId)
		}
	}
	return frames, nil
}

// Records block whole before the event that stops it (IC-19): its node.
func (self *gatewayMessagesProducer) record(ctx context.Context, block gatewayJsonObject) (Id, error) {
	encoded, err := block.MarshalJSON()
	if err != nil {
		return Id{}, err
	}
	return self.run.record.ResponseItem(ctx, encoded)
}

// Stops the first block: recorded whole, then a thinking block's signature, the gateway's blob naming the node that
// recorded it, or what a tool call's whole arguments add to what streamed; then content_block_stop. An error where
// recording failed, or where a tool call's arguments do not extend what streamed of them, which the harness could not
// assemble into what is recorded.
func (self *gatewayMessagesProducer) stop(ctx context.Context, block *gatewayMessagesOutputBlock) ([][]byte, error) {
	frames := [][]byte{}
	var whole gatewayJsonObject
	switch block.blockType {
	case gatewayMessagesBlockText:
		whole = gatewayJsonObject{{Key: "type", Value: gatewayMessagesBlockText}, {Key: "text", Value: block.text.String()}}
		if _, err := self.record(ctx, whole); err != nil {
			return nil, err
		}
	case gatewayMessagesBlockThinking:
		text := block.text.String()
		whole = gatewayJsonObject{{Key: "type", Value: gatewayMessagesBlockThinking}, {Key: "thinking", Value: text}}
		recorded := slices.Clone(whole)
		if block.planCarry != nil {
			recorded = append(recorded, gatewayJsonMember{Key: "sidecar_plan_carry", Value: block.planCarry})
		}
		nodeId, err := self.record(ctx, recorded)
		if err != nil {
			return nil, err
		}
		signature := ""
		run := self.run
		if run.prepared.key != nil {
			if block.planCarry != nil {
				signature, err = run.sealPlanCarry(nodeId, block.planCarry)
			} else {
				signature, err = (&GatewayReasoningBlob{NodeId: nodeId, Text: text}).Seal(run.prepared.key, run.fronts.random)
			}
			if err != nil {
				return nil, err
			}
			frames = append(frames, self.deltaFrame(block.index, gatewayJsonObject{{Key: "type", Value: gatewayMessagesDeltaSignature}, {Key: "signature", Value: signature}}))
		}
		whole = append(whole, gatewayJsonMember{Key: "signature", Value: signature})
	case gatewayMessagesBlockToolUse:
		streamed := block.arguments.String()
		arguments := streamed
		if block.ended && block.whole != "" {
			arguments = block.whole
		}
		if arguments == "" {
			arguments = "{}"
		}
		sent := streamed[:block.sent]
		rest, extends := strings.CutPrefix(arguments, sent)
		if !extends {
			return nil, fmt.Errorf("tool call %s's whole arguments do not extend what streamed of them", block.callId)
		}
		// arguments that are no JSON object are recorded as their own text, which a harness's own check refuses
		var input any = arguments
		if value, err := gatewayDecodeValue([]byte(arguments)); err == nil {
			if _, ok := value.(map[string]any); ok {
				input = json.RawMessage(arguments)
			}
		}
		whole = gatewayJsonObject{
			{Key: "type", Value: gatewayMessagesBlockToolUse}, {Key: "id", Value: block.callId},
			{Key: "name", Value: block.name}, {Key: "input", Value: input},
		}
		if _, err := self.record(ctx, whole); err != nil {
			return nil, err
		}
		if rest != "" {
			frames = append(frames, self.deltaFrame(block.index, gatewayJsonObject{{Key: "type", Value: gatewayMessagesDeltaInputJson}, {Key: "partial_json", Value: rest}}))
		}
	}
	self.content = append(self.content, whole)
	return append(frames, self.frame(gatewayMessagesEventContentBlockStop, gatewayJsonMember{Key: "index", Value: block.index})), nil
}

// See gatewayProducer: every pending block stopped, in the order they began, then message_delta with the stop reason and
// the whole usage, and message_stop; or, for a whole answer, the message alone.
func (self *gatewayMessagesProducer) complete(ctx context.Context) ([][]byte, error) {
	frames, err := self.advance(ctx, true)
	if err != nil {
		return nil, err
	}
	stopReason := gatewayMessagesStopEndTurn
	if self.toolUse {
		stopReason = gatewayMessagesStopToolUse
	}
	if self.used.CutByLength(self.run.prepared.maxOutput) {
		stopReason = gatewayMessagesStopLength
	}
	usage := gatewayMessagesUsage(self.used)
	if !self.streaming() {
		encoded, err := self.message(self.content, stopReason, usage).MarshalJSON()
		if err != nil {
			return nil, err
		}
		return [][]byte{encoded}, nil
	}
	return append(frames,
		self.frame(gatewayMessagesEventMessageDelta,
			gatewayJsonMember{Key: "delta", Value: gatewayJsonObject{{Key: "stop_reason", Value: stopReason}, {Key: "stop_sequence", Value: nil}}},
			gatewayJsonMember{Key: "usage", Value: usage}),
		self.frame(gatewayMessagesEventMessageStop),
	), nil
}

// See gatewayProducer: an error event, which ends the stream. Once the model's output began its type is one Claude
// Code does not retry, invalid_request_error, but for billing_error and the overflow's, which it does not retry
// either; before, the failure's own. Its words lead with the code, but for the overflow's exact words.
func (self *gatewayMessagesProducer) fail(failure *gatewayError, began bool) [][]byte {
	errorType := failure.MessagesType
	if began && failure.Code != GatewayErrorCodeContextLength && failure.MessagesType != gatewayErrorTypeBilling {
		errorType = gatewayErrorTypeInvalidRequest
	}
	message := failure.Message
	if failure.Code != GatewayErrorCodeContextLength && failure.Code != "" {
		message = failure.Code + ": " + message
	}
	return [][]byte{self.frame(gatewayMessagesEventError,
		gatewayJsonMember{Key: "error", Value: gatewayJsonObject{{Key: "type", Value: errorType}, {Key: "message", Value: message}}})}
}
