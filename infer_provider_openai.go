//go:build !ios_extension && !sidecar_http

// The OpenAI Chat Completions shape a direct provider's device half speaks (DESIGN-COMPUTE §4.3's N5, §4.4, §6.6;
// PROV-M12-02, PROV-M12-03): engy's and SayGM's halves (infer_provider_engy.go, infer_provider_saygm.go) build one call's
// body and read its stream here, each adding only what its provider differs by: engy's provider.zdr and receipt
// comment, SayGM's upstream header.
//
//	body     POST /v1/chat/completions, JSON: the model the policy's map names; the system text first, the call's
//	         cache salt its first line and the request's system messages after it, a line each; user messages with
//	         their text and images (data URLs); assistant messages with their text and tool calls, their reasoning
//	         sent back as reasoning_content on the bench probe's calls alone (harness_probe.go); tool results
//	         naming their call; the tools, tool_choice and a JSON schema as response_format; max_tokens the
//	         call's declared maximum, as the broker holds for it (the request's own
//	         where it is the smaller); the request's sampling; stream with its usage; the caller value in user, as
//	         hex; the run's routing key in prompt_cache_key where the path gives one (entry 25 §50.6); and the
//	         effort's parameter as reasoning_effort where the half's table gives one. encoding/json writes
//	         it, so one call's args make one byte string, which the path hashes as it sends it
//	stream   text/event-stream: an event's data lines joined, one JSON chunk or [DONE]; delta.content as text;
//	         delta.reasoning_content, or reasoning, as reasoning; delta.tool_calls by index as a call's start, its
//	         argument deltas and, at a finish_reason or [DONE], its end; the last usage block; the model the chunks
//	         name; a comment the provider marks as its receipt; an error chunk fails the call
//	status   an answer other than 200 is read no further than ErrorBodyMaxByteCount and fails by its status: 402, 403,
//	         429, 502, 503 and 504 capacity, 404 model_refused, 413 or an error naming context_length_exceeded
//	         context_length, anything else engine_failed
//
// Nothing a provider sent reaches an error's message: the half says what it found in its own words (infer_errors.go).
// Every bound is a field of InferProviderOpenAiSettings. Functions here hold no state, so they are safe for concurrent
// use.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// The route every OpenAI-compatible direct provider is called on, its method and path: the API's identifiers, which the
// server halves' DirectTarget names too, so the broker signs for the very target the half writes.
const (
	InferProviderChatCompletionsMethod = http.MethodPost
	InferProviderChatCompletionsPath   = "/v1/chat/completions"
)

// The API's words: identifiers of the format.
const (
	inferOpenAiContentType       = "application/json"
	inferOpenAiStreamContentType = "text/event-stream"
	inferOpenAiRoleSystem        = "system"
	inferOpenAiRoleUser          = "user"
	inferOpenAiRoleAssistant     = "assistant"
	inferOpenAiRoleTool          = "tool"
	inferOpenAiPartText          = "text"
	inferOpenAiPartImageUrl      = "image_url"
	inferOpenAiTypeFunction      = "function"
	inferOpenAiFormatJsonSchema  = "json_schema"
	// the name a request's schema goes by, which the API requires and nothing reads
	inferOpenAiSchemaName = "answer"
	inferOpenAiDone       = "[DONE]"
	// the finish_reason of an answer that ended at a token limit rather than where the model ended it
	inferOpenAiFinishLength = "length"
	// the error word a provider answers a request past the model's window with
	inferOpenAiContextLengthExceeded = "context_length_exceeded"
)

// tool_choice's words the API takes as they are; any other is a tool's name.
var inferOpenAiToolChoiceWords = []string{"auto", "none", "required"}

// An image part's media type, as a data URL may carry it without breaking its form.
var inferOpenAiMediaTypePattern = &lazyRegexp{expression: `^[a-z]+/[a-z0-9.+-]+$`}

// A routing key's form, InferCacheSaltRoutingKey's hex.
var inferOpenAiRoutingKeyPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[0-9a-f]{64}$`)
})

// The bounds an OpenAI-shaped half reads a provider's answer within.
type InferProviderOpenAiSettings struct {
	// The longest event a stream may carry, its data lines joined, and so the longest line, in bytes: 1 MiB, well
	// past a chunk's few hundred bytes and a usage block, so one runaway line cannot grow without bound. A longer one
	// fails the call engine_failed. It must be positive.
	StreamEventMaxByteCount int
	// The most of an answer other than 200 that is read before its status fails the call, in bytes: 64 KiB, room for
	// any error object; the rest is left unread. It must be positive.
	ErrorBodyMaxByteCount int
	// The most tool calls one answer may make: 128, past any model's parallel calls. More fails the call. It must be
	// positive.
	ToolCallMaxCount int
	// The longest one tool call's arguments, in bytes: 1 MiB, since the call's end carries them whole. Longer fails
	// the call. It must be positive.
	ToolCallArgumentsMaxByteCount int
}

// The defaults, the only place one is set.
func DefaultInferProviderOpenAiSettings() *InferProviderOpenAiSettings {
	return &InferProviderOpenAiSettings{
		StreamEventMaxByteCount:       1024 * 1024,
		ErrorBodyMaxByteCount:         64 * 1024,
		ToolCallMaxCount:              128,
		ToolCallArgumentsMaxByteCount: 1024 * 1024,
	}
}

// One call's body, before its provider's own fields: the fields a provider adds are its halves', set before encode.
type inferOpenAiBody struct {
	Model          string                    `json:"model"`
	Messages       []*inferOpenAiMessage     `json:"messages"`
	Tools          []*inferOpenAiTool        `json:"tools,omitempty"`
	ToolChoice     any                       `json:"tool_choice,omitempty"`
	ResponseFormat *inferOpenAiFormat        `json:"response_format,omitempty"`
	MaxTokens      int64                     `json:"max_tokens,omitempty"`
	Temperature    *float64                  `json:"temperature,omitempty"`
	TopP           *float64                  `json:"top_p,omitempty"`
	Stop           []string                  `json:"stop,omitempty"`
	Stream         bool                      `json:"stream"`
	StreamOptions  *inferOpenAiStreamOptions `json:"stream_options,omitempty"`
	User           string                    `json:"user,omitempty"`
	// The run's routing key, where the path gives one (entry 25 §50.6, D-CACHE-8): a hint where to route the call, never
	// a namespace; empty sends none.
	PromptCacheKey string `json:"prompt_cache_key,omitempty"`
	// The dated Gemini 4 one-shot opt-out. Other automatic caches set no marker.
	CacheControl json.RawMessage `json:"cache_control,omitempty"`
	// The provider's own reasoning parameter, from its half's table; empty sends none.
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	// engy's routing object, provider.zdr (Q-PROV-6); nil for a call without it.
	Provider *inferOpenAiRouting `json:"provider,omitempty"`
}

// One message as the API takes it: content a string, an array of parts, or null beside tool calls.
type inferOpenAiMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
	// The assistant's reasoning, as the engines that take it back name it. Never the person's words, and never sent
	// outside the bench's probe.
	ReasoningContent string                 `json:"reasoning_content,omitempty"`
	ToolCalls        []*inferOpenAiToolCall `json:"tool_calls,omitempty"`
	ToolCallId       string                 `json:"tool_call_id,omitempty"`
}

// One part of a user message's content.
type inferOpenAiPart struct {
	Type     string               `json:"type"`
	Text     string               `json:"text,omitempty"`
	ImageUrl *inferOpenAiImageUrl `json:"image_url,omitempty"`
}

// An image part's data URL.
type inferOpenAiImageUrl struct {
	Url string `json:"url"`
}

// An assistant's tool call, sent back as the model made it.
type inferOpenAiToolCall struct {
	Id       string               `json:"id"`
	Type     string               `json:"type"`
	Function *inferOpenAiFunction `json:"function"`
}

// A tool call's function: the tool's name and its arguments as JSON text.
type inferOpenAiFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// A tool the model may call.
type inferOpenAiTool struct {
	Type     string                   `json:"type"`
	Function *inferOpenAiToolFunction `json:"function"`
}

// A tool's function: its name, what it does and the JSON schema of its arguments.
type inferOpenAiToolFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// tool_choice naming one tool.
type inferOpenAiNamedToolChoice struct {
	Type     string                        `json:"type"`
	Function *inferOpenAiNamedToolFunction `json:"function"`
}

// The tool tool_choice names.
type inferOpenAiNamedToolFunction struct {
	Name string `json:"name"`
}

// response_format for a JSON schema.
type inferOpenAiFormat struct {
	Type       string                 `json:"type"`
	JsonSchema *inferOpenAiJsonSchema `json:"json_schema"`
}

// The schema response_format holds the answer to, under the name the API requires.
type inferOpenAiJsonSchema struct {
	Name   string          `json:"name"`
	Schema json.RawMessage `json:"schema"`
}

// What the stream carries beyond its deltas: the usage block, asked for though engy sends it unasked.
type inferOpenAiStreamOptions struct {
	IncludeUsage bool `json:"include_usage"`
	// The usage so far on every chunk, which Chutes' serving engines take (vLLM's and SGLang's own option): the running
	// token count a stream without sequence numbers is checked by. False sends none.
	ContinuousUsageStats bool `json:"continuous_usage_stats,omitempty"`
}

// engy's routing object (§4.4: "calls carry provider.zdr").
type inferOpenAiRouting struct {
	Zdr bool `json:"zdr"`
}

// model_refused for a call the half cannot write, saying why.
func inferOpenAiRefused(format string, a ...any) *InferError {
	return newInferError(InferErrorModelRefused, format, a...)
}

// The body of args' call (see the file header), before its provider's own fields, or an *InferError where the call
// cannot be written: no call, no model id from the policy, no caller value, or a part, tool or schema the API cannot
// carry.
func inferOpenAiRequestBody(args *InferProviderRequestArgs) (*inferOpenAiBody, error) {
	if args != nil && len(args.CallerValue) == 0 {
		// the direct path's caller value is what keeps the body's hash from confirming a guess (§6.6)
		return nil, newInferError(InferErrorEngineFailed, "the direct path gave no caller value")
	}
	return inferOpenAiBodyOf(args)
}

// The body of a TEE call, which the provider's envelope seals: inferOpenAiRequestBody's without the caller value, which
// only the direct path's body hash needs (§6.6), so its user field stays empty. A caller value given is refused, since
// it belongs to no TEE call.
func inferOpenAiSealedRequestBody(args *InferProviderRequestArgs) (*inferOpenAiBody, error) {
	if args != nil && 0 < len(args.CallerValue) {
		return nil, newInferError(InferErrorEngineFailed, "a caller value for a sealed call")
	}
	return inferOpenAiBodyOf(args)
}

// The body both forms share, its user field the caller value's hex where one is given.
func inferOpenAiBodyOf(args *InferProviderRequestArgs) (*inferOpenAiBody, error) {
	if args == nil || args.Call == nil || args.Call.Request == nil || args.Call.Entry == nil {
		return nil, inferOpenAiRefused("no call to write")
	}
	if args.ProviderModelId == "" {
		return nil, inferOpenAiRefused("the policy names no provider id for the model")
	}
	if args.CacheSaltLine == "" || strings.ContainsAny(args.CacheSaltLine, "\r\n") {
		// without its salt line the body would share the provider's cache with every other caller of URnetwork's
		// account (§6.6)
		return nil, newInferError(InferErrorEngineFailed, "the path gave no cache salt line")
	}
	if args.CacheRoutingKey != "" && !inferOpenAiRoutingKeyPattern().MatchString(args.CacheRoutingKey) {
		// the key is the run's derived hex (InferCacheSaltRoutingKey), never a caller's own words
		return nil, newInferError(InferErrorEngineFailed, "the path gave a cache routing key of another form")
	}
	request := args.Call.Request
	// the salt is the system text's first line, never appended (§6.6)
	systemLines := []string{args.CacheSaltLine}
	messages := []*inferOpenAiMessage{}
	for _, message := range request.Messages {
		if message == nil {
			continue
		}
		switch message.Role {
		case InferRoleSystem:
			systemLines = append(systemLines, message.Text())
		case InferRoleUser:
			content, err := inferOpenAiUserContent(message)
			if err != nil {
				return nil, err
			}
			messages = append(messages, &inferOpenAiMessage{Role: inferOpenAiRoleUser, Content: content})
		case InferRoleAssistant:
			assistant := &inferOpenAiMessage{Role: inferOpenAiRoleAssistant}
			if text := message.Text(); text != "" || len(message.ToolCalls) == 0 {
				assistant.Content = text
			}
			if request.harnessProbe {
				assistant.ReasoningContent = message.Reasoning
			}
			for _, toolCall := range message.ToolCalls {
				if toolCall == nil || toolCall.Id == "" || toolCall.Name == "" {
					return nil, inferOpenAiRefused("an assistant's tool call without its id and name")
				}
				assistant.ToolCalls = append(assistant.ToolCalls, &inferOpenAiToolCall{
					Id:       toolCall.Id,
					Type:     inferOpenAiTypeFunction,
					Function: &inferOpenAiFunction{Name: toolCall.Name, Arguments: toolCall.Arguments},
				})
			}
			messages = append(messages, assistant)
		case InferRoleTool:
			if message.ToolCallId == "" {
				return nil, inferOpenAiRefused("a tool result naming no call")
			}
			messages = append(messages, &inferOpenAiMessage{Role: inferOpenAiRoleTool, Content: message.Text(), ToolCallId: message.ToolCallId})
		default:
			return nil, inferOpenAiRefused("a message of a role the API does not take")
		}
	}
	body := &inferOpenAiBody{
		Model:           args.ProviderModelId,
		Messages:        append([]*inferOpenAiMessage{{Role: inferOpenAiRoleSystem, Content: strings.Join(systemLines, "\n")}}, messages...),
		Stream:          true,
		StreamOptions:   &inferOpenAiStreamOptions{IncludeUsage: true},
		User:            hex.EncodeToString(args.CallerValue),
		PromptCacheKey:  args.CacheRoutingKey,
		ReasoningEffort: args.EffortParameter,
	}
	if args.CacheWriteOptOut {
		body.CacheControl = json.RawMessage(`{"mode":"off"}`)
	}
	for _, tool := range request.Tools {
		if tool == nil || tool.Name == "" {
			return nil, inferOpenAiRefused("a tool without a name")
		}
		if 0 < len(tool.Schema) && !json.Valid(tool.Schema) {
			return nil, inferOpenAiRefused("a tool whose schema is not JSON")
		}
		body.Tools = append(body.Tools, &inferOpenAiTool{
			Type:     inferOpenAiTypeFunction,
			Function: &inferOpenAiToolFunction{Name: tool.Name, Description: tool.Description, Parameters: tool.Schema},
		})
	}
	switch {
	case request.ToolChoice == "":
	case slices.Contains(inferOpenAiToolChoiceWords, request.ToolChoice):
		body.ToolChoice = request.ToolChoice
	default:
		body.ToolChoice = &inferOpenAiNamedToolChoice{Type: inferOpenAiTypeFunction, Function: &inferOpenAiNamedToolFunction{Name: request.ToolChoice}}
	}
	if 0 < len(request.Schema) {
		if !json.Valid(request.Schema) {
			return nil, inferOpenAiRefused("a response schema that is not JSON")
		}
		body.ResponseFormat = &inferOpenAiFormat{Type: inferOpenAiFormatJsonSchema, JsonSchema: &inferOpenAiJsonSchema{Name: inferOpenAiSchemaName, Schema: request.Schema}}
	}
	// the declared maximum the broker holds the call's worst case for (infer_direct_send.go's authorization)
	body.MaxTokens = max(args.Call.Entry.MaxOutput, 0)
	if 0 < request.MaxOutput && int64(request.MaxOutput) < args.Call.Entry.MaxOutput {
		body.MaxTokens = int64(request.MaxOutput)
	}
	if request.Sampling != nil {
		body.Temperature = request.Sampling.Temperature
		body.TopP = request.Sampling.TopP
		body.Stop = slices.Clone(request.Sampling.Stops)
	}
	return body, nil
}

// A user message's content: its text alone as a string, or its parts in order where it holds an image.
func inferOpenAiUserContent(message *InferMessage) (any, error) {
	if !slices.ContainsFunc(message.Parts, func(part *InferPart) bool { return part != nil && part.Kind == InferPartImage }) {
		return message.Text(), nil
	}
	parts := []*inferOpenAiPart{}
	for _, part := range message.Parts {
		if part == nil {
			continue
		}
		switch part.Kind {
		case InferPartText:
			parts = append(parts, &inferOpenAiPart{Type: inferOpenAiPartText, Text: part.Text})
		case InferPartImage:
			if !inferOpenAiMediaTypePattern.MatchString(part.MediaType) || len(part.Data) == 0 {
				return nil, inferOpenAiRefused("an image part without a media type a data URL can carry, or without its bytes")
			}
			url := "data:" + part.MediaType + ";base64," + base64.StdEncoding.EncodeToString(part.Data)
			parts = append(parts, &inferOpenAiPart{Type: inferOpenAiPartImageUrl, ImageUrl: &inferOpenAiImageUrl{Url: url}})
		default:
			return nil, inferOpenAiRefused("a message part of a kind the API does not take")
		}
	}
	return parts, nil
}

// The body's bytes: JSON without HTML's escapes and without a trailing newline, one byte string for one body.
func (self *inferOpenAiBody) encode() ([]byte, error) {
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(self); err != nil {
		return nil, inferOpenAiRefused("the call does not encode as the API's JSON")
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

// The request a half sends for body: the route every OpenAI-compatible provider takes, its JSON, and header's own
// fields (a routing provider's upstream header), nil for none.
func inferOpenAiRequest(body *inferOpenAiBody, header http.Header) (*InferProviderRequest, error) {
	encoded, err := body.encode()
	if err != nil {
		return nil, err
	}
	requestHeader := http.Header{}
	for name, values := range header {
		requestHeader[name] = slices.Clone(values)
	}
	requestHeader.Set("Content-Type", inferOpenAiContentType)
	return &InferProviderRequest{
		Method: InferProviderChatCompletionsMethod,
		Path:   InferProviderChatCompletionsPath,
		Header: requestHeader,
		Body:   encoded,
	}, nil
}

// The API's usage block, as a stream's last chunk, engy's receipt and engy's usage lookup carry it.
type InferOpenAiUsage struct {
	PromptTokens            uint64                        `json:"prompt_tokens"`
	CompletionTokens        uint64                        `json:"completion_tokens"`
	PromptTokensDetails     *InferOpenAiPromptDetails     `json:"prompt_tokens_details,omitempty"`
	CompletionTokensDetails *InferOpenAiCompletionDetails `json:"completion_tokens_details,omitempty"`
}

// The prompt's tokens read from a cache, and where the provider reports them, written to one (entry 25 §50.5), both
// within prompt_tokens. OpenAI's models before GPT-5.6 and Chutes' SGLang models report reads in 128-token steps,
// which the miss labeler allows for (InferSettings.CacheReportStepTokenCount); an engine that caches by itself reports
// no write.
type InferOpenAiPromptDetails struct {
	CachedTokens     uint64 `json:"cached_tokens"`
	CacheWriteTokens uint64 `json:"cache_write_tokens,omitempty"`
}

// The completion's tokens spent reasoning, which completion_tokens counts.
type InferOpenAiCompletionDetails struct {
	ReasoningTokens uint64 `json:"reasoning_tokens"`
}

// The counts as the router carries them: all input, prompt_tokens, with what it read from a cache and wrote to one at
// the provider's one lifetime, since Chat Completions names no other; output with reasoning included, and the
// reasoning.
func (self *InferOpenAiUsage) Counts() *InferUsage {
	usage := &InferUsage{InputTokens: self.PromptTokens, OutputTokens: self.CompletionTokens}
	if self.PromptTokensDetails != nil {
		usage.CachedTokens = self.PromptTokensDetails.CachedTokens
		usage.CacheWriteTokens = self.PromptTokensDetails.CacheWriteTokens
	}
	if self.CompletionTokensDetails != nil {
		usage.ReasoningTokens = self.CompletionTokensDetails.ReasoningTokens
	}
	return usage
}

// One chunk of a stream, as far as the half reads it.
type inferOpenAiChunk struct {
	Model   string               `json:"model"`
	Choices []*inferOpenAiChoice `json:"choices"`
	Usage   *InferOpenAiUsage    `json:"usage"`
	// Any error the provider streamed in place of a chunk.
	Error json.RawMessage `json:"error"`
}

// One choice of a chunk: its index, its delta and, at its end, why it finished.
type inferOpenAiChoice struct {
	Index        int               `json:"index"`
	Delta        *inferOpenAiDelta `json:"delta"`
	FinishReason *string           `json:"finish_reason"`
}

// What one chunk adds to a choice: text, reasoning and tool call deltas.
type inferOpenAiDelta struct {
	Content          string                      `json:"content"`
	ReasoningContent string                      `json:"reasoning_content"`
	Reasoning        string                      `json:"reasoning"`
	ToolCalls        []*inferOpenAiToolCallDelta `json:"tool_calls"`
}

// One tool call's delta, by the index the call keeps across chunks: its id and name once, its arguments in pieces.
type inferOpenAiToolCallDelta struct {
	Index    int                  `json:"index"`
	Id       string               `json:"id"`
	Function *inferOpenAiFunction `json:"function"`
}

// One tool call as its deltas arrive.
type inferOpenAiStreamedCall struct {
	index     int
	id        string
	name      string
	arguments strings.Builder
	// whether its start was emitted, which waits for its name
	started bool
	ended   bool
}

// What reading one stream keeps.
type inferOpenAiStreamRead struct {
	settings *InferProviderOpenAiSettings
	emit     InferEmit
	// the comment word a receipt rides behind; empty for a provider that signs none
	receiptComment string
	end            *InferProviderStreamEnd
	calls          map[int]*inferOpenAiStreamedCall
	callOrder      []int
	done           bool
}

// The stream's failure, an *InferError: engine_failed, saying what the half found.
func inferOpenAiStreamFailed(format string, a ...any) *InferError {
	return newInferError(InferErrorEngineFailed, format, a...)
}

// Reads answer as the file header's stream row says, emitting its events, and answers its end: nil and the end where
// the stream reached its own end or closed, Complete saying which; the call's failure otherwise. receiptComment is the
// word of the SSE comment a provider's receipt rides behind (engy's "engy-receipt"), empty for a provider that signs
// none. Returns promptly once ctx ends, the path having cut the answer.
func inferOpenAiReadStream(ctx context.Context, answer *InferProviderAnswer, emit InferEmit, settings *InferProviderOpenAiSettings, receiptComment string) (*InferProviderStreamEnd, error) {
	if answer == nil || answer.Body == nil {
		return nil, inferOpenAiStreamFailed("no answer to read")
	}
	if answer.StatusCode != http.StatusOK {
		return nil, inferOpenAiStatusError(answer, settings)
	}
	if contentType := answer.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), inferOpenAiStreamContentType) {
		return nil, inferOpenAiStreamFailed("the provider answered other than an event stream")
	}
	read := &inferOpenAiStreamRead{
		settings:       settings,
		emit:           emit,
		receiptComment: receiptComment,
		end:            &InferProviderStreamEnd{},
		calls:          map[int]*inferOpenAiStreamedCall{},
	}
	scanner := bufio.NewScanner(answer.Body)
	scanner.Buffer(make([]byte, 0, min(64*1024, settings.StreamEventMaxByteCount)), settings.StreamEventMaxByteCount)
	data := &bytes.Buffer{}
	dispatch := func() error {
		if data.Len() == 0 {
			return nil
		}
		event := bytes.Clone(data.Bytes())
		data.Reset()
		return read.event(event)
	}
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return read.end, inferErrorOf(err)
		}
		line := scanner.Text()
		switch {
		case line == "":
			if err := dispatch(); err != nil {
				return read.end, err
			}
		case strings.HasPrefix(line, ":"):
			if err := read.comment(strings.TrimPrefix(line[1:], " ")); err != nil {
				return read.end, err
			}
		case strings.HasPrefix(line, "data:"):
			if 0 < data.Len() {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			if settings.StreamEventMaxByteCount < data.Len() {
				return read.end, inferOpenAiStreamFailed("an event past %d bytes", settings.StreamEventMaxByteCount)
			}
		}
		// event:, id: and retry: lines carry nothing the half reads
	}
	if err := ctx.Err(); err != nil {
		return read.end, inferErrorOf(err)
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return read.end, inferOpenAiStreamFailed("a line past %d bytes", settings.StreamEventMaxByteCount)
		}
		// the connection broke: the end says how far the stream got
		return read.end, nil
	}
	// an event the stream ended without its blank line
	if err := dispatch(); err != nil {
		return read.end, err
	}
	return read.end, nil
}

// A comment: the provider's receipt where it is the marked one, else nothing.
func (self *inferOpenAiStreamRead) comment(text string) error {
	if self.receiptComment == "" {
		return nil
	}
	receipt, found := strings.CutPrefix(text, self.receiptComment+" ")
	if !found {
		return nil
	}
	receipt = strings.TrimSpace(receipt)
	switch {
	case receipt == "":
		return inferOpenAiStreamFailed("an empty receipt")
	case self.end.Receipt == nil:
		self.end.Receipt = []byte(receipt)
	case string(self.end.Receipt) != receipt:
		// the same receipt twice is the same statement; two that differ are no statement at all
		return inferOpenAiStreamFailed("two receipts that differ")
	}
	return nil
}

// One event's data: [DONE], or a chunk.
func (self *inferOpenAiStreamRead) event(data []byte) error {
	if self.done {
		// nothing after the stream's own end is the answer
		return nil
	}
	if string(data) == inferOpenAiDone {
		if err := self.endCalls(); err != nil {
			return err
		}
		self.done = true
		self.end.Complete = true
		return nil
	}
	chunk := &inferOpenAiChunk{}
	if err := json.Unmarshal(data, chunk); err != nil {
		return inferOpenAiStreamFailed("a chunk that is not the API's JSON")
	}
	if 0 < len(chunk.Error) && string(chunk.Error) != "null" {
		return inferOpenAiStreamFailed("the provider's stream ended with an error")
	}
	if chunk.Model != "" {
		self.end.ServedModelId = chunk.Model
	}
	for _, choice := range chunk.Choices {
		// one choice is asked for: any other index is none of this call's
		if choice == nil || choice.Index != 0 {
			continue
		}
		if delta := choice.Delta; delta != nil {
			if delta.ReasoningContent != "" {
				self.emit(&InferEvent{Kind: InferEventReasoning, Text: delta.ReasoningContent})
			} else if delta.Reasoning != "" {
				self.emit(&InferEvent{Kind: InferEventReasoning, Text: delta.Reasoning})
			}
			if delta.Content != "" {
				self.emit(&InferEvent{Kind: InferEventText, Text: delta.Content})
			}
			for _, toolCall := range delta.ToolCalls {
				if err := self.toolCallDelta(toolCall); err != nil {
					return err
				}
			}
		}
		if choice.FinishReason != nil && *choice.FinishReason != "" {
			self.end.CutByLength = *choice.FinishReason == inferOpenAiFinishLength
			if err := self.endCalls(); err != nil {
				return err
			}
		}
	}
	if chunk.Usage != nil {
		self.end.Usage = chunk.Usage.Counts()
	}
	return nil
}

// One tool call delta: its call started once its name is known, its arguments emitted as they come.
func (self *inferOpenAiStreamRead) toolCallDelta(delta *inferOpenAiToolCallDelta) error {
	if delta == nil {
		return nil
	}
	call, found := self.calls[delta.Index]
	if !found {
		if self.settings.ToolCallMaxCount <= len(self.calls) {
			return inferOpenAiStreamFailed("more than %d tool calls", self.settings.ToolCallMaxCount)
		}
		call = &inferOpenAiStreamedCall{index: delta.Index, id: delta.Id}
		if call.id == "" {
			call.id = inferFreshToolCallId()
		}
		self.calls[delta.Index] = call
		self.callOrder = append(self.callOrder, delta.Index)
	}
	if call.ended {
		return inferOpenAiStreamFailed("a tool call's delta after its end")
	}
	arguments := ""
	if delta.Function != nil {
		if call.name == "" && delta.Function.Name != "" {
			call.name = delta.Function.Name
		}
		arguments = delta.Function.Arguments
	}
	if self.settings.ToolCallArgumentsMaxByteCount < call.arguments.Len()+len(arguments) {
		return inferOpenAiStreamFailed("a tool call's arguments past %d bytes", self.settings.ToolCallArgumentsMaxByteCount)
	}
	if !call.started {
		call.arguments.WriteString(arguments)
		if call.name == "" {
			// its start waits for its name, the arguments so far held
			return nil
		}
		call.started = true
		self.emit(&InferEvent{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: call.id, Name: call.name}})
		if held := call.arguments.String(); held != "" {
			self.emit(&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: call.id, Arguments: held}})
		}
		return nil
	}
	if arguments != "" {
		call.arguments.WriteString(arguments)
		self.emit(&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: call.id, Arguments: arguments}})
	}
	return nil
}

// Ends every open tool call in the order they began, each whole; a call that never named its tool fails the stream.
func (self *inferOpenAiStreamRead) endCalls() error {
	for _, index := range self.callOrder {
		call := self.calls[index]
		if call.ended {
			continue
		}
		if !call.started {
			return inferOpenAiStreamFailed("a tool call that names no tool")
		}
		call.ended = true
		self.emit(&InferEvent{Kind: InferEventToolCallEnd, ToolCall: &InferToolCall{Id: call.id, Name: call.name, Arguments: call.arguments.String()}})
	}
	return nil
}

// The call's failure for an answer other than 200, by its status and any context_length_exceeded its error names,
// read no further than the settings' bound.
func inferOpenAiStatusError(answer *InferProviderAnswer, settings *InferProviderOpenAiSettings) *InferError {
	body, _ := io.ReadAll(io.LimitReader(answer.Body, int64(settings.ErrorBodyMaxByteCount)))
	switch answer.StatusCode {
	case http.StatusPaymentRequired, http.StatusForbidden, http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return newInferError(InferErrorCapacity, "the provider answered %d", answer.StatusCode)
	case http.StatusNotFound:
		return newInferError(InferErrorModelRefused, "the provider does not serve the model")
	case http.StatusRequestEntityTooLarge:
		return newInferError(InferErrorContextLength, "the provider refused the request's size")
	}
	if inferOpenAiErrorNames(body, inferOpenAiContextLengthExceeded) {
		return newInferError(InferErrorContextLength, "the provider refused the request as past the model's window")
	}
	return newInferError(InferErrorEngineFailed, "the provider answered %d", answer.StatusCode)
}

// Whether an error body names word: as its error, {"error": "<word>"}, or as its error's code or type,
// {"error": {"code": "<word>"}}.
func inferOpenAiErrorNames(body []byte, word string) bool {
	value := struct {
		Error json.RawMessage `json:"error"`
	}{}
	if err := json.Unmarshal(body, &value); err != nil || len(value.Error) == 0 {
		return false
	}
	text := ""
	if err := json.Unmarshal(value.Error, &text); err == nil {
		return text == word
	}
	object := struct {
		Code string `json:"code"`
		Type string `json:"type"`
	}{}
	if err := json.Unmarshal(value.Error, &object); err != nil {
		return false
	}
	return object.Code == word || object.Type == word
}
