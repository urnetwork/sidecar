//go:build !ios_extension && !sidecar_http

// The body of one call on a person's own provider key (DESIGN-THIRD-PASS §56.2, §56.8), in the form its provider's own
// API has: Anthropic's Messages, the Responses of OpenAI and xAI, and Chat Completions for Google's compatible API,
// OpenRouter and an address.
//
// A body holds the model, the messages, the tools as functions, and the limits, and nothing else. No field names the
// person, the device, the run or the network, no salt is added, since the key is the person's alone, and none of a
// provider's hosted tools is ever asked for. What a provider refuses is left out: a temperature at Anthropic, a stop
// sequence at Responses. What a request asks for and its form can't say is refused before anything is sent.
//
// Reasoning goes back to the provider that made it and to no other (providerKeyCarry): the carry names its key's slug,
// and a message whose carry names another is sent without. Functions here are pure.

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// One call as the key's path has decided it.
type providerKeyCall struct {
	definition *ProviderKeyDefinition
	// The slug of the key, which a carry of reasoning names.
	slug  string
	model *ProviderKeyModel
	// One of the model's, or empty for a model with none.
	effort  InferEffort
	request *InferRequest
}

// The kinds of a carry's items that no provider names itself.
const (
	// A whole block of Anthropic's, thinking or redacted_thinking.
	providerKeyCarryBlock = "messages_block"
	// OpenRouter's reasoning_details, one of them.
	providerKeyCarryDetail = "reasoning_detail"
	// What Google's compatible API puts beside a tool call, its thought signature.
	providerKeyCarryExtra = "tool_call_extra"
)

// One item of a carry in planReasoning's bytes. A Responses item is kept as it came, without this around it.
type providerKeyCarryItem struct {
	Kind string `json:"provider_key_carry"`
	// The call an extra belongs to.
	ToolCallId string `json:"tool_call_id,omitempty"`
	// Where a block stood in its answer: after how many bytes of the answer's text and how many of its tool calls.
	AfterTextByteCount int             `json:"after_text,omitempty"`
	AfterToolCallCount int             `json:"after_tool_calls,omitempty"`
	Value              json.RawMessage `json:"value"`
}

// The most tokens one answer may take: the request's, never past the model's, and the settings' where neither says.
func (self *providerKeyCall) maxOutput(settings *ProviderKeySettings) int64 {
	most := int64(settings.MaxOutputAssumed)
	if 0 < self.model.MaxOutput {
		most = self.model.MaxOutput
	}
	if 0 < self.request.MaxOutput {
		most = min(most, int64(self.request.MaxOutput))
	}
	return most
}

// A refusal of this device's own, before anything is sent.
func providerKeyFormRefused(message string) *InferError {
	return newInferError(InferErrorModelRefused, "%s", message)
}

// The call's body.
func (self *providerKeyCall) body(settings *ProviderKeySettings) ([]byte, error) {
	if self.request == nil || len(self.request.Messages) == 0 {
		return nil, providerKeyFormRefused("a call without a message")
	}
	body := map[string]any{"model": self.model.Id, "stream": true}
	var err error
	switch self.definition.Form {
	case InferApiMessages:
		err = self.messages(body, settings)
	case InferApiResponses:
		err = self.responses(body, settings)
	case InferApiChatCompletions:
		err = self.chat(body, settings)
	default:
		err = providerKeyFormRefused("a form no provider key has")
	}
	if err != nil {
		return nil, err
	}
	encoded := &bytes.Buffer{}
	encoder := json.NewEncoder(encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(body); err != nil {
		return nil, providerKeyFormRefused("the call can't be written")
	}
	return bytes.TrimSuffix(encoded.Bytes(), []byte("\n")), nil
}

// The items of message's carry that kind names, where this key's provider made them.
func (self *providerKeyCall) carried(message *InferMessage, kind string) []*providerKeyCarryItem {
	if message.planReasoning == nil || message.planReasoning.Provider != self.slug {
		return nil
	}
	items := []*providerKeyCarryItem{}
	for _, raw := range message.planReasoning.Items {
		item := &providerKeyCarryItem{}
		if json.Unmarshal(raw, item) == nil && item.Kind == kind && json.Valid(item.Value) {
			items = append(items, item)
		}
	}
	return items
}

// A tool's schema, or that of no arguments.
func providerKeyToolSchema(tool *InferTool) (json.RawMessage, error) {
	if tool == nil || tool.Name == "" {
		return nil, providerKeyFormRefused("a tool without a name")
	}
	if len(tool.Schema) == 0 {
		return json.RawMessage(`{"type":"object","properties":{}}`), nil
	}
	if !json.Valid(tool.Schema) {
		return nil, providerKeyFormRefused("a tool whose schema is no JSON")
	}
	return tool.Schema, nil
}

// An image as base64, where its type is one a data URL can carry.
func (self *providerKeyCall) image(part *InferPart) (string, error) {
	if !self.model.Images {
		return "", providerKeyFormRefused("this model takes no images")
	}
	if !inferOpenAiMediaTypePattern.MatchString(part.MediaType) || !strings.HasPrefix(part.MediaType, "image/") || len(part.Data) == 0 {
		return "", providerKeyFormRefused("an image without its type or its bytes")
	}
	return base64.StdEncoding.EncodeToString(part.Data), nil
}

// The arguments of a tool call as the object they are; a call without any has the empty one.
func providerKeyArguments(toolCall *InferToolCall) (json.RawMessage, error) {
	if toolCall == nil || toolCall.Id == "" || toolCall.Name == "" {
		return nil, providerKeyFormRefused("a tool call without its id or name")
	}
	if strings.TrimSpace(toolCall.Arguments) == "" {
		return json.RawMessage(`{}`), nil
	}
	object := map[string]json.RawMessage{}
	if json.Unmarshal([]byte(toolCall.Arguments), &object) != nil || object == nil {
		return nil, providerKeyFormRefused("a tool call whose arguments are no object")
	}
	return json.RawMessage(toolCall.Arguments), nil
}

// Anthropic's Messages. The system text at the head is the system field; a later one joins the turn beside it as text,
// since not every model takes one there. Turns of one role in a row are one message. The newest model decides how much
// it thinks, and an older one is asked to; no other thinking is asked for, and no temperature, which this version of the
// API has none of.
func (self *providerKeyCall) messages(body map[string]any, settings *ProviderKeySettings) error {
	request := self.request
	system := []any{}
	turns := []map[string]any{}
	add := func(role string, blocks ...any) {
		if len(blocks) == 0 {
			return
		}
		if len(turns) == 0 || turns[len(turns)-1]["role"] != role {
			turns = append(turns, map[string]any{"role": role, "content": []any{}})
		}
		last := turns[len(turns)-1]
		last["content"] = append(last["content"].([]any), blocks...)
	}
	parts := func(message *InferMessage) ([]any, error) {
		blocks := []any{}
		for _, part := range message.Parts {
			switch {
			case part == nil:
				return nil, providerKeyFormRefused("an empty part")
			case part.Kind == InferPartText:
				// an empty text block is refused there
				if strings.TrimSpace(part.Text) != "" {
					blocks = append(blocks, map[string]any{"type": "text", "text": part.Text})
				}
			case part.Kind == InferPartImage:
				data, err := self.image(part)
				if err != nil {
					return nil, err
				}
				blocks = append(blocks, map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": part.MediaType, "data": data}})
			default:
				return nil, providerKeyFormRefused("a part of a kind this provider doesn't take")
			}
		}
		return blocks, nil
	}
	for _, message := range request.Messages {
		if message == nil {
			return providerKeyFormRefused("an empty message")
		}
		if message.Role == InferRoleAssistant {
			blocks, err := self.messagesAssistant(message)
			if err != nil {
				return err
			}
			add("assistant", blocks...)
			continue
		}
		blocks, err := parts(message)
		if err != nil {
			return err
		}
		switch message.Role {
		case InferRoleSystem:
			if len(turns) == 0 {
				system = append(system, blocks...)
				continue
			}
			add("user", blocks...)
		case InferRoleUser:
			add("user", blocks...)
		case InferRoleTool:
			if message.ToolCallId == "" {
				return providerKeyFormRefused("a tool's result that names no call")
			}
			add("user", map[string]any{"type": "tool_result", "tool_use_id": message.ToolCallId, "content": blocks})
		default:
			return providerKeyFormRefused("a message of no role this provider has")
		}
	}
	if len(turns) == 0 || turns[len(turns)-1]["role"] != "user" {
		// words put in its mouth are refused by its models since 4.6
		return providerKeyFormRefused("the conversation doesn't end with the person or a tool")
	}
	body["messages"] = turns
	if 0 < len(system) {
		body["system"] = system
	}
	body["max_tokens"] = self.maxOutput(settings)
	// its own choice of where to mark the prefix, at the lifetime a write costs least for
	body["cache_control"] = map[string]any{"type": "ephemeral"}
	output := map[string]any{}
	if self.effort != "" && self.effort != InferEffortOff {
		output["effort"] = string(self.effort)
	}
	if 0 < len(request.Schema) {
		if !json.Valid(request.Schema) {
			return providerKeyFormRefused("a schema that is no JSON")
		}
		output["format"] = map[string]any{"type": "json_schema", "schema": request.Schema}
	}
	if 0 < len(output) {
		body["output_config"] = output
	}
	if self.model.Adaptive {
		body["thinking"] = map[string]any{"type": "adaptive"}
	}
	if request.Sampling != nil && 0 < len(request.Sampling.Stops) {
		body["stop_sequences"] = request.Sampling.Stops
	}
	tools := []any{}
	for _, tool := range request.Tools {
		schema, err := providerKeyToolSchema(tool)
		if err != nil {
			return err
		}
		tools = append(tools, map[string]any{"name": tool.Name, "description": tool.Description, "input_schema": schema})
	}
	if 0 < len(tools) {
		body["tools"] = tools
		if choice := inferCacheToolChoice(request, false); choice != nil {
			body["tool_choice"] = choice
		}
	}
	return nil
}

// An assistant's turn as Anthropic's blocks: its text, its tool calls, and its thinking, unchanged and where it stood,
// since a block that moved is refused there. None for a turn of thinking alone, which is refused too.
func (self *providerKeyCall) messagesAssistant(message *InferMessage) ([]any, error) {
	if slices.ContainsFunc(message.Parts, func(part *InferPart) bool { return part.Kind != InferPartText }) {
		return nil, providerKeyFormRefused("an answer that isn't text")
	}
	text := message.Text()
	blocks := []any{}
	said := 0
	write := func(until int) {
		// a cut inside a character would change the text, so it moves to the character's end
		until = min(max(until, said), len(text))
		for until < len(text) && !utf8.RuneStart(text[until]) {
			until += 1
		}
		if piece := text[said:until]; strings.TrimSpace(piece) != "" {
			blocks = append(blocks, map[string]any{"type": "text", "text": piece})
		}
		said = until
	}
	called := 0
	call := func(until int) error {
		for ; called < min(until, len(message.ToolCalls)); called += 1 {
			toolCall := message.ToolCalls[called]
			arguments, err := providerKeyArguments(toolCall)
			if err != nil {
				return err
			}
			blocks = append(blocks, map[string]any{"type": "tool_use", "id": toolCall.Id, "name": toolCall.Name, "input": arguments})
		}
		return nil
	}
	thought := 0
	for _, item := range self.carried(message, providerKeyCarryBlock) {
		write(item.AfterTextByteCount)
		if err := call(item.AfterToolCallCount); err != nil {
			return nil, err
		}
		blocks = append(blocks, item.Value)
		thought += 1
	}
	write(len(text))
	if err := call(len(message.ToolCalls)); err != nil {
		return nil, err
	}
	if len(blocks) == thought {
		return nil, nil
	}
	return blocks, nil
}

// Responses, as OpenAI and xAI have it: nothing is stored there, and the reasoning comes back sealed for this device to
// send again.
func (self *providerKeyCall) responses(body map[string]any, settings *ProviderKeySettings) error {
	request := self.request
	input := []any{}
	for _, message := range request.Messages {
		if message == nil {
			return providerKeyFormRefused("an empty message")
		}
		content := []any{}
		for _, part := range message.Parts {
			switch {
			case part == nil:
				return providerKeyFormRefused("an empty part")
			case part.Kind == InferPartText:
				kind := "input_text"
				if message.Role == InferRoleAssistant {
					kind = "output_text"
				}
				content = append(content, map[string]any{"type": kind, "text": part.Text})
			case part.Kind == InferPartImage && message.Role != InferRoleAssistant:
				data, err := self.image(part)
				if err != nil {
					return err
				}
				content = append(content, map[string]any{"type": "input_image", "image_url": "data:" + part.MediaType + ";base64," + data})
			default:
				return providerKeyFormRefused("a part of a kind this provider doesn't take")
			}
		}
		switch message.Role {
		case InferRoleSystem, InferRoleUser:
			if 0 < len(content) {
				input = append(input, map[string]any{"type": "message", "role": string(message.Role), "content": content})
			}
		case InferRoleTool:
			if message.ToolCallId == "" {
				return providerKeyFormRefused("a tool's result that names no call")
			}
			output := any(message.Text())
			if slices.ContainsFunc(message.Parts, func(part *InferPart) bool { return part.Kind == InferPartImage }) {
				output = content
			}
			input = append(input, map[string]any{"type": "function_call_output", "call_id": message.ToolCallId, "output": output})
		case InferRoleAssistant:
			input = message.planReasoning.appendTo(input, self.slug)
			if 0 < len(content) {
				input = append(input, map[string]any{"type": "message", "role": "assistant", "content": content})
			}
			for _, toolCall := range message.ToolCalls {
				arguments, err := providerKeyArguments(toolCall)
				if err != nil {
					return err
				}
				input = append(input, map[string]any{"type": "function_call", "call_id": toolCall.Id, "name": toolCall.Name, "arguments": string(arguments)})
			}
		default:
			return providerKeyFormRefused("a message of no role this provider has")
		}
	}
	body["input"] = input
	body["store"] = false
	body["include"] = []string{"reasoning.encrypted_content"}
	body["max_output_tokens"] = self.maxOutput(settings)
	switch self.effort {
	case "":
	case InferEffortOff:
		body["reasoning"] = map[string]any{"effort": inferRequestEffortNone}
	default:
		body["reasoning"] = map[string]any{"effort": string(self.effort)}
	}
	if 0 < len(request.Schema) {
		if !json.Valid(request.Schema) {
			return providerKeyFormRefused("a schema that is no JSON")
		}
		body["text"] = map[string]any{"format": map[string]any{"type": "json_schema", "name": inferOpenAiSchemaName, "schema": request.Schema}}
	}
	if request.Sampling != nil && 0 < len(request.Sampling.Stops) {
		return providerKeyFormRefused("this provider takes no stop sequences")
	}
	tools := []any{}
	for _, tool := range request.Tools {
		schema, err := providerKeyToolSchema(tool)
		if err != nil {
			return err
		}
		tools = append(tools, map[string]any{"type": "function", "name": tool.Name, "description": tool.Description, "parameters": schema})
	}
	if 0 < len(tools) {
		body["tools"] = tools
		// allowed_tools is OpenAI's own; the Harness's gate refuses a call outside the list everywhere else
		if choice := inferCacheToolChoice(request, self.definition.Id == ProviderKeyOpenAi); choice != nil {
			if self.definition.Id != ProviderKeyOpenAi {
				choice = request.ToolChoice
				if !slices.Contains(inferOpenAiToolChoiceWords, request.ToolChoice) {
					choice = map[string]any{"type": "function", "name": request.ToolChoice}
				}
			}
			body["tool_choice"] = choice
		}
	}
	return nil
}

// Chat Completions, for Google's compatible API, OpenRouter and an address. Only a provider that takes an effort is
// given one, each in its own member.
func (self *providerKeyCall) chat(body map[string]any, settings *ProviderKeySettings) error {
	request := self.request
	messages := []any{}
	for _, message := range request.Messages {
		if message == nil {
			return providerKeyFormRefused("an empty message")
		}
		content := []any{}
		images := false
		for _, part := range message.Parts {
			switch {
			case part == nil:
				return providerKeyFormRefused("an empty part")
			case part.Kind == InferPartText:
				content = append(content, map[string]any{"type": "text", "text": part.Text})
			case part.Kind == InferPartImage && message.Role == InferRoleUser:
				data, err := self.image(part)
				if err != nil {
					return err
				}
				images = true
				content = append(content, map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:" + part.MediaType + ";base64," + data}})
			default:
				return providerKeyFormRefused("a part of a kind this provider doesn't take")
			}
		}
		text := any(message.Text())
		switch message.Role {
		case InferRoleSystem, InferRoleUser:
			if images {
				text = content
			}
			messages = append(messages, map[string]any{"role": string(message.Role), "content": text})
		case InferRoleTool:
			if message.ToolCallId == "" {
				return providerKeyFormRefused("a tool's result that names no call")
			}
			messages = append(messages, map[string]any{"role": "tool", "tool_call_id": message.ToolCallId, "content": text})
		case InferRoleAssistant:
			fields := map[string]any{"role": "assistant"}
			if message.Text() != "" || len(message.ToolCalls) == 0 {
				fields["content"] = text
			}
			extras := map[string]json.RawMessage{}
			for _, item := range self.carried(message, providerKeyCarryExtra) {
				extras[item.ToolCallId] = item.Value
			}
			toolCalls := []any{}
			for _, toolCall := range message.ToolCalls {
				arguments, err := providerKeyArguments(toolCall)
				if err != nil {
					return err
				}
				written := map[string]any{"id": toolCall.Id, "type": "function", "function": map[string]any{"name": toolCall.Name, "arguments": string(arguments)}}
				if extra := extras[toolCall.Id]; extra != nil {
					written["extra_content"] = extra
				}
				toolCalls = append(toolCalls, written)
			}
			if 0 < len(toolCalls) {
				fields["tool_calls"] = toolCalls
			}
			details := []json.RawMessage{}
			for _, item := range self.carried(message, providerKeyCarryDetail) {
				details = append(details, item.Value)
			}
			if 0 < len(details) {
				fields["reasoning_details"] = details
			}
			messages = append(messages, fields)
		default:
			return providerKeyFormRefused("a message of no role this provider has")
		}
	}
	body["messages"] = messages
	body["max_tokens"] = self.maxOutput(settings)
	effort := string(self.effort)
	if self.effort == InferEffortOff {
		effort = inferRequestEffortNone
	}
	if self.definition.Id == ProviderKeyOpenRouter {
		// it picks the host: only one that keeps nothing for training, and never another model
		body["provider"] = map[string]any{"data_collection": "deny"}
		if effort != "" {
			body["reasoning"] = map[string]any{"effort": effort}
		}
	} else {
		body["stream_options"] = map[string]any{"include_usage": true}
		if effort != "" {
			body["reasoning_effort"] = effort
		}
	}
	if 0 < len(request.Schema) {
		if !json.Valid(request.Schema) {
			return providerKeyFormRefused("a schema that is no JSON")
		}
		body["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": inferOpenAiSchemaName, "schema": request.Schema}}
	}
	if sampling := request.Sampling; sampling != nil {
		if sampling.Temperature != nil {
			body["temperature"] = *sampling.Temperature
		}
		if sampling.TopP != nil {
			body["top_p"] = *sampling.TopP
		}
		if 0 < len(sampling.Stops) {
			body["stop"] = sampling.Stops
		}
	}
	tools := []any{}
	for _, tool := range request.Tools {
		schema, err := providerKeyToolSchema(tool)
		if err != nil {
			return err
		}
		tools = append(tools, map[string]any{"type": "function", "function": map[string]any{"name": tool.Name, "description": tool.Description, "parameters": schema}})
	}
	if 0 < len(tools) {
		body["tools"] = tools
		switch {
		case request.ToolChoice == "":
		case slices.Contains(inferOpenAiToolChoiceWords, request.ToolChoice):
			body["tool_choice"] = request.ToolChoice
		default:
			body["tool_choice"] = map[string]any{"type": "function", "function": map[string]any{"name": request.ToolChoice}}
		}
	}
	return nil
}
