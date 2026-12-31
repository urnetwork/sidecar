//go:build !ios_extension && !sidecar_http

// The local engine on desktops (DESIGN-COMPUTE §6.5, D-INFER-2, R-INFER-2): LiteRT-LM runs in ur-engine, a second
// executable beside ur, never linked into ur or the sdk, so a crash, a leak or a hostile model file takes the helper and
// never the daemon that holds the keys, and the engine's C++ parses model files and untrusted text with no key, no
// token and no network. The daemon's side is infer_engine_process.go, the helper's protocol infer_engine_protocol.go,
// its loop infer_engine_helper.go, and LiteRT-LM's C API through purego infer_engine_litert.go, which only the ur_engine
// build tag builds, so ur links no binding.
//
// This file holds what the helper's loop drives, the shape of LiteRT-LM's C API (§6.5: JSON messages and
// tools, a streaming callback, cancel): an inferEngineBackend loads a model into engines, an engine opens conversations,
// and a conversation sends a message and streams the answer's chunks. Its rules come from the engine's known faults
// (§6.5, [Rpt:bb], v0.19.1): a conversation lives on one engine, which runs one call at a time with one live
// conversation, since interleaved conversations lose state (#2807); a conversation is only closed after a cancel, never
// reused; a conversation takes tools or a schema, never both; multi-token prediction is never turned on, since it fails
// beside copies of a conversation (#4641, #5301), which each new agent starts from (inferEngineOpening,
// infer_engine_opening.go).
//
// It also turns a call into the engine's JSON: §6.4's messages as the engine's messages, the tools as OpenAI's function
// tools, the effort as thinking on or off. The engine renders them by the model's own template, which puts every text
// into the prompt as it is, so a web page or a tool's answer holding one of the model's control tokens would open a turn
// of the person's or a call of the model's: inferEngineDefused breaks each one in every text, name and value sent.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// A conversation's mode: one per conversation (§6.5).
type inferEngineMode string

const (
	inferEngineModePlain  inferEngineMode = "plain"
	inferEngineModeTools  inferEngineMode = "tools"
	inferEngineModeSchema inferEngineMode = "schema"
)

// What a conversation opens with.
type inferEngineConversationConfig struct {
	// The system text, every system message's text joined.
	System string
	// The messages before the one sent, a JSON array of inferEngineMessage; nil for none.
	History json.RawMessage
	Mode    inferEngineMode
	// tools: OpenAI-style function tools, JSON array, their call syntax constrained.
	Tools json.RawMessage
	// schema: the JSON schema the answer follows (LLGuidance).
	Schema json.RawMessage
	// Whether the model reasons (thinking), from the call's effort.
	Thinking bool
	// The temperature and top-p, which the engine takes for a whole conversation; nil for the model's own.
	Sampling *InferSampling
}

// One send's arguments.
type inferEngineSendArgs struct {
	// The most tokens the answer may hold; 0 for as many as the window takes.
	MaxOutput int
	// auto, none, required or a tool's name; tools mode only.
	ToolChoice string
}

// One chunk of a streamed answer: a delta of its text or reasoning, or whole tool calls, which the engine parses before
// it delivers them.
type inferEngineChunk struct {
	Text      string
	Reasoning string
	ToolCalls []*inferEngineToolCall
}

// A tool call as the engine parses it: its name and its arguments, a JSON object.
type inferEngineToolCall struct {
	Name      string
	Arguments json.RawMessage
}

// What loads a model: LiteRT-LM's C API (infer_engine_litert.go), or a test's stand-in.
type inferEngineBackend interface {
	// Loads the library params names, already checked against its pins, and the model into instance engines.
	load(params *inferEngineLoadParams) ([]inferEngineModel, error)
}

// One engine over a loaded model. Not safe for concurrent use: the helper's pool gives an engine one call at a time.
type inferEngineModel interface {
	open(config *inferEngineConversationConfig) (inferEngineConversation, error)
	// Config's opening, its system text and tools without its earlier turns, of which nothing is read yet.
	// errInferEngineOpeningUnfit from an engine that keeps none.
	opening(config *inferEngineConversationConfig) (inferEngineOpening, error)
	close()
}

// An opening on an engine, read once, for conversations to start from. Every method but cancel runs on the caller's
// goroutine, one at a time, and no other call of the engine meanwhile; cancel may run from any goroutine while read runs.
type inferEngineOpening interface {
	// What a copy is sent first in place of message, config's earlier turns in it, so that the model reads to the byte what
	// it reads in a conversation that open gives. Nothing is read. errInferEngineOpeningUnfit where there is no such message.
	first(config *inferEngineConversationConfig, message json.RawMessage) (json.RawMessage, error)
	// Reads the opening, once, before the first copy.
	read() error
	// Stops a read in flight, which then returns errInferEngineCanceled; the opening is then only closed.
	cancel()
	// A conversation of config's that has read the opening and nothing else. It is its caller's, shares nothing that another
	// could see or change, and stays when the opening is closed.
	copy(config *inferEngineConversationConfig) (inferEngineConversation, error)
	close()
}

// One conversation on an engine. send and close run on the caller's goroutine one at a time; cancel may run from any
// goroutine while send runs.
type inferEngineConversation interface {
	// Sends message, an inferEngineMessage's JSON, streaming the answer's chunks, and returns its usage at its end.
	send(message json.RawMessage, args *inferEngineSendArgs, chunk func(chunk *inferEngineChunk)) (*InferUsage, error)
	// Stops a send in flight, which then returns errInferEngineCanceled; the conversation is then only closed.
	cancel()
	close()
}

// What a send stopped by cancel returns.
var errInferEngineCanceled = errors.New("the engine's call was canceled")

// No conversation starts from this opening, and it is opened the plain way.
var errInferEngineOpeningUnfit = errors.New("the conversation starts from no kept opening")

// One content part: a text, an image, or in a tool's message one call's result.
type inferEngineContentPart struct {
	// text or image; empty for a tool's result
	Type string `json:"type,omitempty"`
	Text string `json:"text,omitempty"`
	// an image's bytes in base64
	Blob string `json:"blob,omitempty"`
	// a tool's result: the name of the tool that was called, by which the model finds its call, and its answer
	Name     string  `json:"name,omitempty"`
	Response *string `json:"response,omitempty"`
}

// A text part says its text where that is empty too: LiteRT-LM ends its whole process at a text part without one.
func (self *inferEngineContentPart) MarshalJSON() ([]byte, error) {
	type part inferEngineContentPart
	if self.Type != "text" {
		return json.Marshal((*part)(self))
	}
	return json.Marshal(&struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}{Type: self.Type, Text: self.Text})
}

// One OpenAI-style function call in an assistant message.
type inferEngineFunctionCall struct {
	Id       string                      `json:"id,omitempty"`
	Type     string                      `json:"type"`
	Function inferEngineFunctionCallBody `json:"function"`
}

// A function call's name and arguments.
type inferEngineFunctionCallBody struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// One message, as the engine's conversation takes it. A tool's message holds the results of every call of the turn before
// it, one part each, since the model answers once it has them all.
type inferEngineMessage struct {
	Role      string                     `json:"role"`
	Content   []*inferEngineContentPart  `json:"content,omitempty"`
	ToolCalls []*inferEngineFunctionCall `json:"tool_calls,omitempty"`
}

// One OpenAI-style function tool.
type inferEngineTool struct {
	Type     string              `json:"type"`
	Function inferEngineToolBody `json:"function"`
}

// A function tool's name, description and argument schema.
type inferEngineToolBody struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// The control tokens of the models a manifest lists, by their form: Gemma 4's <|turn>, <turn|>, <|tool_response>, <|"|>,
// <|image|> and their like, Gemma 3's <start_of_turn> and <end_of_turn>, and the ends of a text.
var inferEngineControlTokenPattern = &lazyRegexp{expression: `<\|[A-Za-z_"]+\|?>|<[A-Za-z_]+\|>|<(?:start|end)_of_[a-z]+>|<(?:bos|eos)>`}

// text with every control token broken by a space after its <, so the tokenizer reads it as the text it is.
func inferEngineDefused(text string) string {
	return inferEngineControlTokenPattern.ReplaceAllStringFunc(text, func(token string) string {
		return "< " + token[1:]
	})
}

// value, a decoded JSON value, with every key and text in it defused.
func inferEngineDefusedValue(value any) any {
	switch value := value.(type) {
	case string:
		return inferEngineDefused(value)
	case []any:
		for i, element := range value {
			value[i] = inferEngineDefusedValue(element)
		}
		return value
	case map[string]any:
		defused := make(map[string]any, len(value))
		for key, element := range value {
			defused[inferEngineDefused(key)] = inferEngineDefusedValue(element)
		}
		return defused
	}
	return value
}

// encoded, a JSON value, defused, its numbers as they are written; false where it is no JSON value.
func inferEngineDefusedJson(encoded []byte) (json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil || decoder.More() {
		return nil, false
	}
	defused, err := json.Marshal(inferEngineDefusedValue(value))
	return defused, err == nil
}

// A tool call's arguments as a JSON object, as the engine takes them. Where the text is no object, as in a call that was
// cut, they are none: the models' own templates fail on anything else, and with them every later request of the
// conversation. The call's result tells the model what was wrong with it.
func inferEngineArguments(arguments string) json.RawMessage {
	if defused, ok := inferEngineDefusedJson([]byte(arguments)); ok && defused[0] == '{' {
		return defused
	}
	return json.RawMessage("{}")
}

// message as the engine takes it, toolNames the name of the tool each earlier call named, by its id. An assistant's
// reasoning is not sent back: the engine's thinking channel is its own, and a sent-back think prefix confuses long
// conversations (#3445). A tool's result is its text: the model's template takes no image in one.
func inferEngineMessageOf(message *InferMessage, toolNames map[string]string) (*inferEngineMessage, error) {
	converted := &inferEngineMessage{Role: string(message.Role)}
	switch message.Role {
	case InferRoleUser, InferRoleAssistant:
	case InferRoleTool:
		name, ok := toolNames[message.ToolCallId]
		if !ok {
			// its call was cut from the conversation
			name = "unknown"
		}
		response := inferEngineDefused(message.Text())
		converted.Content = []*inferEngineContentPart{{Name: name, Response: &response}}
		return converted, nil
	default:
		return nil, fmt.Errorf("a %q message among the conversation's turns", message.Role)
	}
	for _, part := range message.Parts {
		switch {
		case part == nil:
		case part.Kind == InferPartText:
			converted.Content = append(converted.Content, &inferEngineContentPart{Type: "text", Text: inferEngineDefused(part.Text)})
		case part.Kind == InferPartImage:
			converted.Content = append(converted.Content, &inferEngineContentPart{Type: "image", Blob: base64.StdEncoding.EncodeToString(part.Data)})
		default:
			return nil, fmt.Errorf("a part of kind %q", part.Kind)
		}
	}
	for _, call := range message.ToolCalls {
		if call == nil {
			continue
		}
		converted.ToolCalls = append(converted.ToolCalls, &inferEngineFunctionCall{
			Id:       call.Id,
			Type:     "function",
			Function: inferEngineFunctionCallBody{Name: inferEngineDefused(call.Name), Arguments: inferEngineArguments(call.Arguments)},
		})
	}
	return converted, nil
}

// A call's conversation as the engine takes it: the system text, every system message's joined; the turns before the
// last; and the last, which is sent. The results of one turn's tool calls, a message each here, are one turn there. A
// call whose last message is not the person's or a tool's has nothing to answer.
func inferEngineConversationOf(messages []*InferMessage) (string, []*inferEngineMessage, *inferEngineMessage, error) {
	system := ""
	turns := []*inferEngineMessage{}
	toolNames := map[string]string{}
	for _, message := range messages {
		if message == nil {
			continue
		}
		if message.Role == InferRoleSystem {
			if system != "" {
				system += "\n\n"
			}
			system += inferEngineDefused(message.Text())
			continue
		}
		turn, err := inferEngineMessageOf(message, toolNames)
		if err != nil {
			return "", nil, nil, err
		}
		for _, call := range turn.ToolCalls {
			toolNames[call.Id] = call.Function.Name
		}
		if turn.Role == string(InferRoleTool) && 0 < len(turns) && turns[len(turns)-1].Role == turn.Role {
			turns[len(turns)-1].Content = append(turns[len(turns)-1].Content, turn.Content...)
			continue
		}
		turns = append(turns, turn)
	}
	if len(turns) == 0 {
		return "", nil, nil, errors.New("no message to answer")
	}
	last := turns[len(turns)-1]
	if last.Role != string(InferRoleUser) && last.Role != string(InferRoleTool) {
		return "", nil, nil, errors.New("the last message is the model's own")
	}
	return system, turns[:len(turns)-1], last, nil
}

// The tools as the engine takes them, a JSON array. Every tool has a description, which the model's template writes out
// whether there is one or not.
func inferEngineToolsJson(tools []*InferTool) (json.RawMessage, error) {
	converted := []*inferEngineTool{}
	for _, tool := range tools {
		if tool == nil {
			continue
		}
		body := inferEngineToolBody{Name: inferEngineDefused(tool.Name), Description: inferEngineDefused(tool.Description)}
		if tool.Schema != nil {
			parameters, ok := inferEngineDefusedJson(tool.Schema)
			if !ok {
				return nil, fmt.Errorf("the arguments of the tool %q are no JSON schema", tool.Name)
			}
			body.Parameters = parameters
		}
		converted = append(converted, &inferEngineTool{Type: "function", Function: body})
	}
	return json.Marshal(converted)
}

// The longest answer that call asks its engine for: the request's, never past the model's own, which stands where the
// request names none. An engine that is told none goes on with an answer that doesn't end until the window is full, and the
// call fails for the conversation's length, not its answer's.
func inferEngineMaxOutput(call *InferCall) int {
	maxOutput, longest := call.Request.MaxOutput, int(call.Entry.MaxOutput)
	if 0 < longest && (maxOutput <= 0 || longest < maxOutput) {
		return longest
	}
	return maxOutput
}

// A call's tool choice as the engine takes it, OpenAI's JSON: the word, or the one tool it names.
func inferEngineToolChoiceJson(toolChoice string) (json.RawMessage, error) {
	if slices.Contains(inferOpenAiToolChoiceWords, toolChoice) {
		return json.Marshal(toolChoice)
	}
	return json.Marshal(map[string]any{"type": "function", "function": map[string]string{"name": inferEngineDefused(toolChoice)}})
}

// How Gemma 4 and Qwen open a tool call, and how they close it.
var (
	inferEngineCallOpeningPattern = &lazyRegexp{expression: `<\|?tool_call>`}
	inferEngineCallClosingPattern = &lazyRegexp{expression: `<tool_call\|>|</tool_call>`}
)

// A call's opening up to the arguments, once its tool's name is whole: Gemma 4's call:name{, Qwen3.5's <function=name>, and
// the {"name": "name", "arguments": of Qwen3 before it.
var inferEngineCallNamePattern = &lazyRegexp{expression: `^<\|?tool_call>\s*(?:call:([^\s{]+)(?:\{)|<function=([^\s>]+)>|\{\s*"name"\s*:\s*"([^"]+)"\s*,\s*"arguments"\s*:)`}

// What a text that ends within a call's opening, before its tool's name is whole, has from the mark on. More of the text may
// make a call of it, or show that it is none.
var inferEngineCallBeginningPattern = &lazyRegexp{expression: `^<\|?tool_call>\s*(?:c|ca|cal|call|call:[^\s{]*|<[a-z]*|<function=[^\s>]*|\{[^{}]*)?$`}

// An answer's text without the tool call that it ends in the middle of, and that call from its opening mark on, "" where
// there is none. The engine parses the calls that are closed, and gives one that its longest answer cut as the text it is.
// An answer about calls has the marks too, and is a text: there something else than a call follows the mark, or the call is
// closed.
func inferEngineCutCallOf(text string) (string, string) {
	for from := 0; ; {
		opening := inferEngineCallOpeningPattern.FindStringSubmatchIndex(text[from:])
		if opening == nil {
			return text, ""
		}
		begin, end := from+opening[0], from+opening[1]
		switch {
		case inferEngineCallNamePattern.MatchString(text[begin:]):
			closing := inferEngineCallClosingPattern.FindStringSubmatchIndex(text[end:])
			if closing == nil {
				return text[:begin], text[begin:]
			}
			from = end + closing[1]
		case inferEngineCallBeginningPattern.MatchString(text[begin:]):
			return text[:begin], text[begin:]
		default:
			from = end
		}
	}
}

// The tool of a call that was cut, and its arguments as far as they were written; false where the cut came before the
// name's end. The arguments are never a whole JSON object, so that no reader can run them: some start a call before the
// answer's end says that it was cut.
func inferEngineCutCallParts(cut string) (string, string, bool) {
	found := inferEngineCallNamePattern.FindStringSubmatchIndex(cut)
	if found == nil {
		return "", "", false
	}
	name, arguments := "", cut[found[1]:]
	for group := 2; group < len(found); group += 2 {
		if 0 <= found[group] {
			name = cut[found[group]:found[group+1]]
		}
	}
	if 0 <= found[2] {
		// Gemma's own quote is a control token
		arguments = "{" + strings.ReplaceAll(arguments, `<|"|>`, `"`)
	}
	arguments = strings.TrimSpace(arguments)
	if json.Valid([]byte(arguments)) {
		arguments = arguments[:len(arguments)-1]
	}
	if arguments == "" {
		// nothing at all would read as a call without arguments
		arguments = "{"
	}
	return name, arguments, true
}

// A chunk of a stream as the engine gives it, a message's JSON: its text, whose content is parts or a string; its
// reasoning, the text of its channels; and its tool calls, whole.
func inferEngineChunkOf(encoded string) (*inferEngineChunk, error) {
	message := &struct {
		Content   json.RawMessage            `json:"content"`
		Channels  map[string]string          `json:"channels"`
		ToolCalls []*inferEngineFunctionCall `json:"tool_calls"`
	}{}
	if err := json.Unmarshal([]byte(encoded), message); err != nil {
		return nil, errors.New("the engine's answer does not read")
	}
	chunk := &inferEngineChunk{}
	parts := []*inferEngineContentPart{}
	if 0 < len(message.Content) && json.Unmarshal(message.Content, &chunk.Text) != nil {
		if err := json.Unmarshal(message.Content, &parts); err != nil {
			return nil, errors.New("the engine's answer does not read")
		}
	}
	for _, part := range parts {
		if part != nil {
			chunk.Text += part.Text
		}
	}
	for _, name := range slices.Sorted(maps.Keys(message.Channels)) {
		chunk.Reasoning += message.Channels[name]
	}
	for _, call := range message.ToolCalls {
		if call == nil || call.Function.Name == "" {
			return nil, errors.New("the engine's tool call names no tool")
		}
		chunk.ToolCalls = append(chunk.ToolCalls, &inferEngineToolCall{Name: call.Function.Name, Arguments: call.Function.Arguments})
	}
	return chunk, nil
}

// The tokens a turn decoded, by the stats LiteRT-LM gives its final chunk; 0 where they name none.
func inferEngineOutputTokenCount(encoded string) uint64 {
	stats := &struct {
		Metrics struct {
			PlainSteps uint64 `json:"plain_steps"`
		} `json:"metrics"`
	}{}
	if err := json.Unmarshal([]byte(encoded), stats); err != nil {
		return 0
	}
	return stats.Metrics.PlainSteps
}

// A fault of the engine's, by its text: a conversation past the model's window is context_length, which its caller
// answers by compacting, and any other engine_failed.
func inferEngineFault(text string) *InferError {
	if inferEngineWindowFullPattern.MatchString(text) {
		return newInferError(InferErrorContextLength, "the conversation is past the model's window")
	}
	return newInferError(InferErrorEngineFailed, "%s", text)
}

// How LiteRT-LM says that a conversation is past its window.
var inferEngineWindowFullPattern = &lazyRegexp{expression: `(?i)context window is full|maximum number of tokens|max number of tokens`}

// A hash of a conversation as the engine holds it, so a call that continues it is told from one that does not: what it
// opened with, whose tools, thinking and sampling the engine takes only then, and each turn's JSON, reasoning left out as
// the engine never takes it.
func inferEngineHistoryHash(config *inferEngineConversationConfig, turns []*inferEngineMessage) ([sha256.Size]byte, error) {
	encoded, err := json.Marshal(struct {
		System   string                `json:"system"`
		Mode     inferEngineMode       `json:"mode"`
		Tools    json.RawMessage       `json:"tools"`
		Schema   json.RawMessage       `json:"schema"`
		Thinking bool                  `json:"thinking"`
		Sampling *InferSampling        `json:"sampling"`
		Turns    []*inferEngineMessage `json:"turns"`
	}{System: config.System, Mode: config.Mode, Tools: config.Tools, Schema: config.Schema, Thinking: config.Thinking, Sampling: config.Sampling, Turns: turns})
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}
