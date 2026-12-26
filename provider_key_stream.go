//go:build !ios_extension && !sidecar_http

// The answer of one call on a person's own provider key, read from its provider's stream (DESIGN-THIRD-PASS §56.2,
// §56.6 to §56.8), one reader for each form provider_key_form.go writes.
//
// Text goes out as it comes. A tool call goes out only once the whole answer has ended well, so an answer that was cut,
// refused or failed never runs a tool. The reasoning is kept as the provider sent it, for the next call to the same
// provider alone. The counts are the provider's own; an answer without them says so by a nil usage, and the caller then
// counts the most the call could have cost.
//
// A provider's error inside a stream is judged as one outside it is (judgeProviderKeyAnswer), so its words are cleaned of
// the key before anything holds them. Events nobody here knows are passed over, since providers add them without notice.
//
// Functions here are pure but for the events they emit.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strconv"
	"strings"
)

// What one answer came to. Not safe for concurrent use.
type providerKeyAnswer struct {
	// The provider's counts, with the reasoning to send back; nil where it reported none.
	usage *InferUsage
	// Whether the counts are of the answer's beginning alone, as Anthropic's first ones are, so they say nothing of what
	// the whole one cost.
	partial bool
	// What the provider says the call cost, in billionths of a dollar; nil where it doesn't say, as all but OpenRouter.
	costNanoUsd *int64
	// The model the provider says answered; empty where it doesn't say.
	servedModelId string
	// Whether the answer stopped at its longest length.
	cut bool

	// what was emitted, and what waits for the end
	text      strings.Builder
	calls     []*providerKeyStreamCall
	reasoning [][]byte
	// whether the provider said the answer is over
	ended bool
}

// One tool call as its pieces arrive.
type providerKeyStreamCall struct {
	id        string
	name      string
	arguments strings.Builder
	extra     json.RawMessage
}

// A stream nobody can use: nothing is known about the key.
func providerKeyStreamFailed(what string) error {
	return fmt.Errorf("%w: %s", ErrProviderKeyUnreachable, what)
}

// Reads the answer of self's call from body, emits its events, and answers what it came to, which is never nil: an
// answer that failed may have cost something. key is taken out of whatever the provider says in an error.
func (self *providerKeyCall) read(ctx context.Context, body io.Reader, key []byte, settings *ProviderKeySettings, emit InferEmit) (*providerKeyAnswer, error) {
	answer := &providerKeyAnswer{}
	var event func(data []byte) error
	var end func() error
	switch self.definition.Form {
	case InferApiMessages:
		reader := &providerKeyMessagesStream{answer: answer, settings: settings, emit: emit, blocks: map[int]*providerKeyMessagesBlock{}}
		event, end = reader.event, reader.end
	case InferApiResponses:
		reader := &providerKeyResponsesStream{answer: answer, settings: settings, emit: emit}
		event, end = reader.event, reader.end
	case InferApiChatCompletions:
		reader := &providerKeyChatStream{answer: answer, settings: settings, emit: emit}
		event, end = reader.event, reader.end
	default:
		return answer, providerKeyFormRefused("a form no provider key has")
	}
	emit(&InferEvent{Kind: InferEventStart})
	err := readProviderKeyEvents(ctx, body, settings, func(data []byte) error {
		if judged := self.streamError(data, key); judged != nil {
			return judged
		}
		return event(data)
	})
	if err == nil && !answer.ended {
		err = providerKeyStreamFailed("its answer was cut short")
	}
	if err == nil {
		err = end()
	}
	if len(answer.reasoning) != 0 && err == nil {
		if answer.usage == nil {
			// the reasoning still has to go back with the tool's result; the counts stay unknown to the caller
			return answer, answer.finish(self, emit, &InferUsage{planReasoning: &planReasoning{Provider: self.slug, Items: answer.reasoning}})
		}
		answer.usage.planReasoning = &planReasoning{Provider: self.slug, Items: answer.reasoning}
	}
	if err != nil {
		return answer, err
	}
	return answer, answer.finish(self, emit, answer.usage)
}

// Whether one event says the provider failed; the event is an error's own, or carries one beside its other members.
func (self *providerKeyCall) streamError(data []byte, key []byte) error {
	head := struct {
		Type     string          `json:"type"`
		Error    json.RawMessage `json:"error"`
		Response struct {
			Error json.RawMessage `json:"error"`
		} `json:"response"`
	}{}
	if json.Unmarshal(data, &head) != nil {
		return providerKeyStreamFailed("its answer can't be read")
	}
	held := func(raw json.RawMessage) bool { return 0 < len(raw) && string(raw) != "null" }
	content := data
	switch {
	case held(head.Error):
	case held(head.Response.Error):
		content, _ = json.Marshal(map[string]json.RawMessage{"error": head.Response.Error})
	case head.Type == "error":
		// Responses puts the code and the words beside the type
		content, _ = json.Marshal(map[string]json.RawMessage{"error": data})
	default:
		return nil
	}
	if judged := judgeProviderKeyAnswer(self.definition.Id, 200, nil, content, key); judged != nil {
		return judged
	}
	return &ProviderKeyError{Fault: ProviderKeyFaultServer, Provider: self.definition.Id, Status: 200}
}

// Emits the tool calls of an answer that ended well and its counts. A call whose arguments are no whole object, or that
// names a tool the request didn't offer, fails the answer before any of them goes out.
func (self *providerKeyAnswer) finish(call *providerKeyCall, emit InferEmit, usage *InferUsage) error {
	toolCalls := []*InferToolCall{}
	ids := map[string]bool{}
	for i, each := range self.calls {
		if each.id == "" {
			// Google's compatible API may give none; the id only has to be one's own within the answer
			each.id = inferOpenAiToolCallIdPrefix + strconv.Itoa(i)
		}
		toolCall := &InferToolCall{Id: each.id, Name: each.name, Arguments: each.arguments.String()}
		if strings.TrimSpace(toolCall.Arguments) == "" {
			toolCall.Arguments = "{}"
		}
		if _, err := providerKeyArguments(toolCall); err != nil {
			if self.cut {
				return providerKeyStreamFailed("its answer reached the longest it may be in the middle of a tool call")
			}
			return providerKeyStreamFailed("it called a tool without whole arguments")
		}
		if ids[toolCall.Id] || !slices.ContainsFunc(call.request.Tools, func(tool *InferTool) bool { return tool != nil && tool.Name == toolCall.Name }) {
			return providerKeyStreamFailed("it called a tool it wasn't given")
		}
		if allowed := call.request.callableTools(); allowed != nil && !slices.Contains(allowed, toolCall.Name) {
			return providerKeyStreamFailed("it called a tool it may not call now")
		}
		ids[toolCall.Id] = true
		toolCalls = append(toolCalls, toolCall)
	}
	for _, toolCall := range toolCalls {
		emit(&InferEvent{Kind: InferEventToolCallStart, ToolCall: &InferToolCall{Id: toolCall.Id, Name: toolCall.Name}})
		emit(&InferEvent{Kind: InferEventToolCallArgs, ToolCall: &InferToolCall{Id: toolCall.Id, Arguments: toolCall.Arguments}})
		emit(&InferEvent{Kind: InferEventToolCallEnd, ToolCall: toolCall})
	}
	if usage != nil {
		emit(&InferEvent{Kind: InferEventUsage, Usage: usage})
	}
	return nil
}

// Emits a piece of the answer's text.
func (self *providerKeyAnswer) say(text string, emit InferEmit) {
	if text != "" {
		self.text.WriteString(text)
		emit(&InferEvent{Kind: InferEventText, Text: text})
	}
}

// Opens a tool call, at most the settings' count.
func (self *providerKeyAnswer) open(id string, name string, settings *ProviderKeySettings) (*providerKeyStreamCall, error) {
	if settings.AnswerToolCallMaxCount <= len(self.calls) {
		return nil, providerKeyStreamFailed("it called too many tools at once")
	}
	opened := &providerKeyStreamCall{id: id, name: name}
	self.calls = append(self.calls, opened)
	return opened, nil
}

// Adds a piece of a call's arguments, at most the settings' bytes in all.
func (self *providerKeyStreamCall) add(piece string, settings *ProviderKeySettings) error {
	if settings.AnswerToolArgumentsMaxByteCount < self.arguments.Len()+len(piece) {
		return providerKeyStreamFailed("a tool call's arguments are too long")
	}
	self.arguments.WriteString(piece)
	return nil
}

// Keeps one item of the provider's own beside the answer.
func (self *providerKeyAnswer) keep(item *providerKeyCarryItem) error {
	raw, err := json.Marshal(item)
	if err != nil {
		return providerKeyStreamFailed("its reasoning can't be read")
	}
	self.reasoning = append(self.reasoning, raw)
	return nil
}

// Reads server-sent events from body and gives each one's data to event, [DONE] and comments left out. An event or a
// stream past the settings' bytes, and a connection that broke, are failures; the end of body is none.
func readProviderKeyEvents(ctx context.Context, body io.Reader, settings *ProviderKeySettings, event func(data []byte) error) error {
	limited := &io.LimitedReader{R: body, N: int64(settings.AnswerMaxByteCount) + 1}
	lines := bufio.NewScanner(limited)
	lines.Buffer(make([]byte, 0, min(64*1024, settings.AnswerEventMaxByteCount)), settings.AnswerEventMaxByteCount)
	data := []byte{}
	dispatch := func() error {
		one := bytes.TrimSpace(data)
		data = nil
		if len(one) == 0 || string(one) == inferOpenAiDone {
			return nil
		}
		return event(one)
	}
	for lines.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := lines.Bytes()
		if len(line) == 0 {
			if err := dispatch(); err != nil {
				return err
			}
			continue
		}
		piece, found := bytes.CutPrefix(line, []byte("data:"))
		if !found {
			// event:, id:, retry: and comments say nothing that the data doesn't
			continue
		}
		if settings.AnswerEventMaxByteCount < len(data)+len(piece)+1 {
			return providerKeyStreamFailed("its answer is too long")
		}
		if data != nil {
			data = append(data, '\n')
		}
		data = append(data, bytes.TrimPrefix(piece, []byte(" "))...)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := lines.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return providerKeyStreamFailed("its answer is too long")
		}
		return providerKeyStreamFailed("its answer was cut short")
	}
	if limited.N <= 0 {
		return providerKeyStreamFailed("its answer is too long")
	}
	return dispatch()
}

// Anthropic's stream: message_start, blocks that open, grow and close, message_delta with the reason and the counts so
// far, and message_stop. Not safe for concurrent use.
type providerKeyMessagesStream struct {
	answer   *providerKeyAnswer
	settings *ProviderKeySettings
	emit     InferEmit
	blocks   map[int]*providerKeyMessagesBlock
	counts   providerKeyMessagesCounts
	counted  bool
	stop     string
}

// One block of an answer as it grows.
type providerKeyMessagesBlock struct {
	kind string
	// a block of thinking, whole but for its two texts, and where it stands
	fields    map[string]json.RawMessage
	thinking  strings.Builder
	signature strings.Builder
	item      *providerKeyCarryItem
	call      *providerKeyStreamCall
	closed    bool
}

// The counts of message_start and message_delta. The later ones are of the whole answer so far and may leave out what
// didn't change, so each member that is there replaces the one before.
type providerKeyMessagesCounts struct {
	InferMessagesUsage
	OutputTokensDetails struct {
		ThinkingTokens uint64 `json:"thinking_tokens"`
	} `json:"output_tokens_details"`
}

// One event.
func (self *providerKeyMessagesStream) event(data []byte) error {
	event := struct {
		Type    string `json:"type"`
		Index   int    `json:"index"`
		Message struct {
			Model string          `json:"model"`
			Usage json.RawMessage `json:"usage"`
		} `json:"message"`
		ContentBlock json.RawMessage `json:"content_block"`
		Delta        struct {
			Type        string `json:"type"`
			Text        string `json:"text"`
			Thinking    string `json:"thinking"`
			Signature   string `json:"signature"`
			PartialJson string `json:"partial_json"`
			StopReason  string `json:"stop_reason"`
		} `json:"delta"`
		Usage json.RawMessage `json:"usage"`
	}{}
	if json.Unmarshal(data, &event) != nil {
		return providerKeyStreamFailed("its answer can't be read")
	}
	if self.answer.ended {
		return providerKeyStreamFailed("its answer went on after its end")
	}
	count := func(raw json.RawMessage, partial bool) error {
		if len(raw) == 0 || string(raw) == "null" {
			return nil
		}
		if json.Unmarshal(raw, &self.counts) != nil {
			return providerKeyStreamFailed("its counts can't be read")
		}
		self.counted = true
		usage := self.counts.Counts()
		usage.ReasoningTokens = min(self.counts.OutputTokensDetails.ThinkingTokens, usage.OutputTokens)
		self.answer.usage, self.answer.partial = usage, partial
		return nil
	}
	switch event.Type {
	case "message_start":
		self.answer.servedModelId = event.Message.Model
		return count(event.Message.Usage, true)
	case "content_block_start":
		return self.open(event.Index, event.ContentBlock)
	case "content_block_delta":
		block := self.blocks[event.Index]
		if block == nil || block.closed {
			return providerKeyStreamFailed("a piece of its answer belongs to nothing")
		}
		switch event.Delta.Type {
		case "text_delta":
			self.answer.say(event.Delta.Text, self.emit)
		case "thinking_delta":
			block.thinking.WriteString(event.Delta.Thinking)
			if event.Delta.Thinking != "" {
				self.emit(&InferEvent{Kind: InferEventReasoning, Text: event.Delta.Thinking})
			}
		case "signature_delta":
			block.signature.WriteString(event.Delta.Signature)
		case "input_json_delta":
			if block.call == nil {
				return providerKeyStreamFailed("a piece of its answer belongs to nothing")
			}
			return block.call.add(event.Delta.PartialJson, self.settings)
		}
	case "content_block_stop":
		if block := self.blocks[event.Index]; block != nil && !block.closed {
			return self.close(block)
		}
	case "message_delta":
		if event.Delta.StopReason != "" {
			self.stop = event.Delta.StopReason
		}
		return count(event.Usage, self.stop == "")
	case "message_stop":
		self.answer.ended = true
	}
	return nil
}

// Opens the block at index.
func (self *providerKeyMessagesStream) open(index int, raw json.RawMessage) error {
	head := struct {
		Type  string          `json:"type"`
		Text  string          `json:"text"`
		Id    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	}{}
	if json.Unmarshal(raw, &head) != nil || self.blocks[index] != nil {
		return providerKeyStreamFailed("its answer can't be read")
	}
	block := &providerKeyMessagesBlock{kind: head.Type}
	self.blocks[index] = block
	switch head.Type {
	case "text":
		self.answer.say(head.Text, self.emit)
	case "tool_use":
		if head.Id == "" || head.Name == "" {
			return providerKeyStreamFailed("it called a tool without a name")
		}
		opened, err := self.answer.open(head.Id, head.Name, self.settings)
		if err != nil {
			return err
		}
		block.call = opened
	case "thinking", "redacted_thinking":
		if json.Unmarshal(raw, &block.fields) != nil {
			return providerKeyStreamFailed("its reasoning can't be read")
		}
		block.item = &providerKeyCarryItem{Kind: providerKeyCarryBlock, AfterTextByteCount: self.answer.text.Len(), AfterToolCallCount: len(self.answer.calls)}
	}
	return nil
}

// Closes block: a block of thinking is kept as it was, its two texts whole.
func (self *providerKeyMessagesStream) close(block *providerKeyMessagesBlock) error {
	block.closed = true
	if block.item == nil {
		return nil
	}
	if block.kind == "thinking" {
		for name, text := range map[string]*strings.Builder{"thinking": &block.thinking, "signature": &block.signature} {
			began := ""
			if raw := block.fields[name]; 0 < len(raw) && json.Unmarshal(raw, &began) != nil {
				return providerKeyStreamFailed("its reasoning can't be read")
			}
			whole, err := json.Marshal(began + text.String())
			if err != nil {
				return providerKeyStreamFailed("its reasoning can't be read")
			}
			block.fields[name] = whole
		}
	}
	value, err := json.Marshal(block.fields)
	if err != nil {
		return providerKeyStreamFailed("its reasoning can't be read")
	}
	block.item.Value = value
	return self.answer.keep(block.item)
}

// The answer's end, by the reason it gave.
func (self *providerKeyMessagesStream) end() error {
	switch self.stop {
	case "end_turn", "stop_sequence", "tool_use":
		return nil
	case "max_tokens", "model_context_window_exceeded":
		self.answer.cut = true
		return nil
	case "refusal":
		return &ProviderKeyError{Fault: ProviderKeyFaultRequest, Provider: ProviderKeyAnthropic, Status: 200, Text: NewProviderWords("The model declined to answer.")}
	}
	return providerKeyStreamFailed("its answer ended in a way nobody here knows")
}

// The stream of Responses. The items are read from the events that finish them, or from the last event where a provider
// sends none of those. Not safe for concurrent use.
type providerKeyResponsesStream struct {
	answer   *providerKeyAnswer
	settings *ProviderKeySettings
	emit     InferEmit
	items    []json.RawMessage
	failed   error
}

// One event.
func (self *providerKeyResponsesStream) event(data []byte) error {
	event := struct {
		Type     string          `json:"type"`
		Delta    json.RawMessage `json:"delta"`
		Item     json.RawMessage `json:"item"`
		Response struct {
			Model             string               `json:"model"`
			Output            []json.RawMessage    `json:"output"`
			Usage             *InferResponsesUsage `json:"usage"`
			IncompleteDetails struct {
				Reason string `json:"reason"`
			} `json:"incomplete_details"`
		} `json:"response"`
	}{}
	if json.Unmarshal(data, &event) != nil {
		return providerKeyStreamFailed("its answer can't be read")
	}
	if self.answer.ended {
		return providerKeyStreamFailed("its answer went on after its end")
	}
	delta := ""
	_ = json.Unmarshal(event.Delta, &delta)
	switch event.Type {
	case "response.output_text.delta", "response.refusal.delta":
		self.answer.say(delta, self.emit)
	case "response.reasoning_summary_text.delta":
		if delta != "" {
			self.emit(&InferEvent{Kind: InferEventReasoning, Text: delta})
		}
	case "response.output_item.done":
		self.items = append(self.items, event.Item)
	case "response.completed", "response.incomplete", "response.failed":
		self.answer.ended = true
		self.answer.servedModelId = event.Response.Model
		if event.Response.Usage != nil {
			self.answer.usage = event.Response.Usage.Counts(false)
		}
		if len(self.items) == 0 {
			self.items = event.Response.Output
		}
		if event.Type == "response.failed" {
			return providerKeyStreamFailed("its answer failed")
		}
		if event.Type == "response.incomplete" {
			if event.Response.IncompleteDetails.Reason != "max_output_tokens" {
				return providerKeyStreamFailed("its answer was stopped before its end")
			}
			self.answer.cut = true
		}
	}
	return nil
}

// Reads the answer's items: the reasoning is kept, the calls wait, and text that never came as a piece goes out.
func (self *providerKeyResponsesStream) end() error {
	whole := strings.Builder{}
	for _, raw := range self.items {
		item := struct {
			Type      string `json:"type"`
			CallId    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			Content   []struct {
				Text    string `json:"text"`
				Refusal string `json:"refusal"`
			} `json:"content"`
		}{}
		if json.Unmarshal(raw, &item) != nil {
			return providerKeyStreamFailed("its answer can't be read")
		}
		switch item.Type {
		case "reasoning":
			self.answer.reasoning = append(self.answer.reasoning, raw)
		case "message":
			for _, part := range item.Content {
				whole.WriteString(part.Text + part.Refusal)
			}
		case "function_call":
			if item.CallId == "" || item.Name == "" {
				return providerKeyStreamFailed("it called a tool without a name")
			}
			opened, err := self.answer.open(item.CallId, item.Name, self.settings)
			if err != nil {
				return err
			}
			if err := opened.add(item.Arguments, self.settings); err != nil {
				return err
			}
		}
	}
	rest, found := strings.CutPrefix(whole.String(), self.answer.text.String())
	if !found {
		return providerKeyStreamFailed("its answer isn't the one it streamed")
	}
	self.answer.say(rest, self.emit)
	return nil
}

// The stream of Chat Completions. Not safe for concurrent use.
type providerKeyChatStream struct {
	answer   *providerKeyAnswer
	settings *ProviderKeySettings
	emit     InferEmit
	// the call each index has now
	indexes map[int]*providerKeyStreamCall
	details []map[string]json.RawMessage
	stop    string
}

// One chunk.
func (self *providerKeyChatStream) event(data []byte) error {
	chunk := struct {
		Model   string `json:"model"`
		Choices []struct {
			Index int `json:"index"`
			Delta struct {
				Content          string                       `json:"content"`
				Reasoning        string                       `json:"reasoning"`
				ReasoningContent string                       `json:"reasoning_content"`
				ReasoningDetails []map[string]json.RawMessage `json:"reasoning_details"`
				ToolCalls        []struct {
					Index        int                 `json:"index"`
					Id           string              `json:"id"`
					Function     inferOpenAiFunction `json:"function"`
					ExtraContent json.RawMessage     `json:"extra_content"`
				} `json:"tool_calls"`
			} `json:"delta"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage json.RawMessage `json:"usage"`
	}{}
	if json.Unmarshal(data, &chunk) != nil {
		return providerKeyStreamFailed("its answer can't be read")
	}
	if chunk.Model != "" {
		self.answer.servedModelId = chunk.Model
	}
	for _, choice := range chunk.Choices {
		if choice.Index != 0 {
			// one is asked for
			continue
		}
		if thought := choice.Delta.Reasoning; thought != "" || choice.Delta.ReasoningContent != "" {
			if thought == "" {
				thought = choice.Delta.ReasoningContent
			}
			self.emit(&InferEvent{Kind: InferEventReasoning, Text: thought})
		}
		for _, detail := range choice.Delta.ReasoningDetails {
			self.detail(detail)
		}
		self.answer.say(choice.Delta.Content, self.emit)
		for _, piece := range choice.Delta.ToolCalls {
			call := self.indexes[piece.Index]
			if call == nil || piece.Id != "" && call.id != "" && piece.Id != call.id {
				// calls made at once may all carry the first index and differ by their id
				opened, err := self.answer.open(piece.Id, piece.Function.Name, self.settings)
				if err != nil {
					return err
				}
				if self.indexes == nil {
					self.indexes = map[int]*providerKeyStreamCall{}
				}
				call = opened
				self.indexes[piece.Index] = call
			}
			if call.id == "" {
				call.id = piece.Id
			}
			if call.name == "" {
				call.name = piece.Function.Name
			}
			if 0 < len(piece.ExtraContent) && string(piece.ExtraContent) != "null" {
				call.extra = bytes.Clone(piece.ExtraContent)
			}
			if err := call.add(piece.Function.Arguments, self.settings); err != nil {
				return err
			}
		}
		if choice.FinishReason != "" {
			self.stop = choice.FinishReason
			self.answer.ended = true
		}
	}
	if 0 < len(chunk.Usage) && string(chunk.Usage) != "null" {
		return self.count(chunk.Usage)
	}
	return nil
}

// Joins a piece of OpenRouter's reasoning to the one before, as its own client does: text follows text until it is
// signed, a summary follows a summary, and an encrypted one stands alone.
func (self *providerKeyChatStream) detail(piece map[string]json.RawMessage) {
	text := func(detail map[string]json.RawMessage, name string) string {
		value := ""
		_ = json.Unmarshal(detail[name], &value)
		return value
	}
	member := map[string]string{"reasoning.text": "text", "reasoning.summary": "summary"}[text(piece, "type")]
	if member == "" || len(self.details) == 0 || text(self.details[len(self.details)-1], "type") != text(piece, "type") ||
		text(self.details[len(self.details)-1], "signature") != "" {
		self.details = append(self.details, piece)
		return
	}
	last := self.details[len(self.details)-1]
	joined, err := json.Marshal(text(last, member) + text(piece, member))
	if err != nil {
		return
	}
	for name, value := range piece {
		// a member the first piece left open, as the signature that comes last
		if held := string(last[name]); held == "" || held == "null" || held == `""` {
			last[name] = value
		}
	}
	last[member] = joined
}

// The counts, and what OpenRouter says the call cost: its own charge, and beside it the maker's where the person has
// the maker's key kept there.
func (self *providerKeyChatStream) count(raw json.RawMessage) error {
	usage := &InferOpenAiUsage{}
	cost := struct {
		Cost        json.Number `json:"cost"`
		IsByok      bool        `json:"is_byok"`
		CostDetails struct {
			Upstream json.Number `json:"upstream_inference_cost"`
		} `json:"cost_details"`
	}{}
	if json.Unmarshal(raw, usage) != nil || json.Unmarshal(raw, &cost) != nil {
		return providerKeyStreamFailed("its counts can't be read")
	}
	self.answer.usage = usage.Counts()
	total, ok := providerKeyDollars(cost.Cost.String())
	if !ok {
		return nil
	}
	if cost.IsByok {
		upstream, ok := providerKeyDollars(cost.CostDetails.Upstream.String())
		if !ok {
			// a part of the cost is missing, so none is known
			return nil
		}
		total += upstream
	}
	self.answer.costNanoUsd = &total
	return nil
}

// The answer's end, by the reason it gave, with the reasoning kept.
func (self *providerKeyChatStream) end() error {
	for _, detail := range self.details {
		value, err := json.Marshal(detail)
		if err != nil {
			return providerKeyStreamFailed("its reasoning can't be read")
		}
		if err := self.answer.keep(&providerKeyCarryItem{Kind: providerKeyCarryDetail, Value: value}); err != nil {
			return err
		}
	}
	for i, call := range self.answer.calls {
		if call.name == "" {
			return providerKeyStreamFailed("it called a tool without a name")
		}
		if call.id == "" {
			call.id = inferOpenAiToolCallIdPrefix + strconv.Itoa(i)
		}
		if call.extra != nil {
			if err := self.answer.keep(&providerKeyCarryItem{Kind: providerKeyCarryExtra, ToolCallId: call.id, Value: call.extra}); err != nil {
				return err
			}
		}
	}
	switch self.stop {
	case "length":
		self.answer.cut = true
	case "content_filter":
		return providerKeyStreamFailed("its answer was stopped before its end")
	case "error":
		return providerKeyStreamFailed("its answer failed")
	}
	return nil
}

// Dollars written as a decimal, as billionths of one, rounded up; false for none, a negative amount, and one past
// $1,000,000, which no call costs.
func providerKeyDollars(text string) (int64, bool) {
	if text == "" || 32 < len(text) || strings.ContainsAny(text, "/pPxX_") {
		return 0, false
	}
	if at := strings.IndexAny(text, "eE"); 0 <= at {
		// JSON writes a small cost as 1.2e-05
		if power, err := strconv.Atoi(text[at+1:]); err != nil || power < -30 || 30 < power {
			return 0, false
		}
	}
	amount, ok := new(big.Rat).SetString(text)
	if !ok || amount.Sign() < 0 {
		return 0, false
	}
	amount.Mul(amount, new(big.Rat).SetInt64(1_000_000_000))
	whole, rest := new(big.Int).QuoRem(amount.Num(), amount.Denom(), new(big.Int))
	if rest.Sign() != 0 {
		whole.Add(whole, big.NewInt(1))
	}
	if !whole.IsInt64() || 1_000_000*1_000_000_000 < whole.Int64() {
		return 0, false
	}
	return whole.Int64(), true
}
