//go:build !ios_extension && !sidecar_http

// The answers of calls on a person's own key (DESIGN-THIRD-PASS §56.2, §56.6 to §56.8; OWN-3): each provider's stream in
// its documented form, what is counted, the reasoning that goes back, and the answers that must not run a tool: cut,
// refused, failed or never finished.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// What a reader emitted.
type testProviderKeyHeard struct {
	text      string
	reasoning string
	calls     []*InferToolCall
	usage     *InferUsage
}

// Reads the stream as an answer to call.
func testProviderKeyRead(t testing.TB, call *providerKeyCall, stream string, settings *ProviderKeySettings) (*providerKeyAnswer, *testProviderKeyHeard, error) {
	t.Helper()
	heard := &testProviderKeyHeard{}
	started := map[string]string{}
	if settings == nil {
		settings = DefaultProviderKeySettings()
	}
	answer, err := call.read(t.Context(), strings.NewReader(stream), []byte(testProviderKeyCanary), settings, func(event *InferEvent) {
		switch event.Kind {
		case InferEventText:
			heard.text += event.Text
		case InferEventReasoning:
			heard.reasoning += event.Text
		case InferEventToolCallStart:
			started[event.ToolCall.Id] = ""
		case InferEventToolCallArgs:
			started[event.ToolCall.Id] += event.ToolCall.Arguments
		case InferEventToolCallEnd:
			if held, found := started[event.ToolCall.Id]; !found || held != event.ToolCall.Arguments {
				t.Errorf("a tool call ended as it never began: %+v", event.ToolCall)
			}
			heard.calls = append(heard.calls, event.ToolCall)
		case InferEventUsage:
			heard.usage = event.Usage
		}
	})
	if answer == nil {
		t.Fatal("no answer")
	}
	return answer, heard, err
}

// A request with the tool look.
func testProviderKeyAsk() *InferRequest {
	return &InferRequest{
		Messages: []*InferMessage{testProviderKeyText(InferRoleUser, "What is it?")},
		Tools:    []*InferTool{{Name: "look", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
}

// Events as server-sent ones, each data given.
func testProviderKeyEvents(events ...string) string {
	stream := strings.Builder{}
	for _, event := range events {
		stream.WriteString("data: " + event + "\n\n")
	}
	return stream.String()
}

// Anthropic's answer that thinks, says something, thinks again and calls a tool.
var testProviderKeyMessagesStream = "event: message_start\n" + testProviderKeyEvents(
	`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"usage":{"input_tokens":12,"cache_creation_input_tokens":300,"cache_read_input_tokens":4000,"output_tokens":1}}}`,
	`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
	`{"type":"ping"}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":""}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"c2lnbg=="}}`,
	`{"type":"content_block_stop","index":0}`,
	`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"I'll "}}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"look."}}`,
	`{"type":"content_block_stop","index":1}`,
	`{"type":"content_block_start","index":2,"content_block":{"type":"redacted_thinking","data":"ZGF0YQ=="}}`,
	`{"type":"content_block_stop","index":2}`,
	`{"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"toolu_1","name":"look","input":{}}}`,
	`{"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":"{\"at\""}}`,
	`{"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":":\"x\"}"}}`,
	`{"type":"content_block_stop","index":3}`,
	`{"type":"something_new","value":1}`,
	`{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":89,"output_tokens_details":{"thinking_tokens":40}}}`,
	`{"type":"message_stop"}`,
)

// The whole of Anthropic's answer, and the next body, which gives the thinking back where it stood.
func TestProviderKeyStreamMessages(t *testing.T) {
	call := testProviderKeyCall(ProviderKeyAnthropic, InferEffortHigh, testProviderKeyAsk())
	answer, heard, err := testProviderKeyRead(t, call, testProviderKeyMessagesStream, nil)
	if err != nil {
		t.Fatal(err)
	}
	if heard.text != "I'll look." || len(heard.calls) != 1 || heard.calls[0].Id != "toolu_1" || heard.calls[0].Arguments != `{"at":"x"}` {
		t.Errorf("heard %+v", heard)
	}
	usage := heard.usage
	if usage == nil || usage != answer.usage || usage.InputTokens != 4312 || usage.CachedTokens != 4000 || usage.CacheWriteTokens != 300 || usage.OutputTokens != 89 || usage.ReasoningTokens != 40 {
		t.Fatalf("the counts are %+v", usage)
	}
	if answer.servedModelId != "claude-opus-5-5" || answer.costNanoUsd != nil || answer.cut {
		t.Errorf("the answer is %+v", answer)
	}
	next := testProviderKeyAsk()
	next.Messages = append(next.Messages,
		&InferMessage{Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: heard.text}}, ToolCalls: heard.calls, planReasoning: usage.planReasoning},
		&InferMessage{Role: InferRoleTool, ToolCallId: "toolu_1", Parts: []*InferPart{{Kind: InferPartText, Text: "a cat"}}})
	body, err := testProviderKeyCall(ProviderKeyAnthropic, InferEffortHigh, next).body(DefaultProviderKeySettings())
	if err != nil {
		t.Fatal(err)
	}
	written := struct {
		Messages []json.RawMessage `json:"messages"`
	}{}
	if err := json.Unmarshal(body, &written); err != nil || len(written.Messages) != 3 {
		t.Fatalf("%v: %s", err, body)
	}
	testProviderKeyBody(t, written.Messages[1], `{"role":"assistant","content":[
		{"type":"thinking","thinking":"","signature":"c2lnbg=="},{"type":"text","text":"I'll look."},
		{"type":"redacted_thinking","data":"ZGF0YQ=="},{"type":"tool_use","id":"toolu_1","name":"look","input":{"at":"x"}}]}`)
}

// OpenAI's: the items come finished, the reasoning sealed, and the counts in the last event.
func TestProviderKeyStreamResponses(t *testing.T) {
	reasoning := `{"type":"reasoning","id":"rs_1","encrypted_content":"c2VhbGVk","summary":[]}`
	message := `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"I'll look."}]}`
	function := `{"type":"function_call","call_id":"call_1","name":"look","arguments":"{\"at\":\"x\"}"}`
	usage := `"usage":{"input_tokens":4312,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":300},"output_tokens":89,"output_tokens_details":{"reasoning_tokens":40}}`
	for name, stream := range map[string]string{
		"items as they finish": testProviderKeyEvents(
			`{"type":"response.created","sequence_number":0,"response":{"id":"resp_1","status":"in_progress","output":[]}}`,
			`{"type":"response.output_item.done","output_index":0,"item":`+reasoning+`}`,
			`{"type":"response.output_text.delta","delta":"I'll "}`, `{"type":"response.output_text.delta","delta":"look."}`,
			`{"type":"response.output_item.done","output_index":1,"item":`+message+`}`,
			`{"type":"response.function_call_arguments.delta","delta":"{\"at\""}`,
			`{"type":"response.output_item.done","output_index":2,"item":`+function+`}`,
			`{"type":"response.completed","response":{"id":"resp_1","model":"gpt-6.1-terra-2026-11-02","status":"completed","error":null,"output":[],`+usage+`}}`),
		"items in the last event alone": testProviderKeyEvents(
			`{"type":"response.completed","response":{"model":"gpt-6.1-terra-2026-11-02","status":"completed","output":[` + reasoning + `,` + message + `,` + function + `],` + usage + `}}`),
	} {
		answer, heard, err := testProviderKeyRead(t, testProviderKeyCall(ProviderKeyOpenAi, InferEffortHigh, testProviderKeyAsk()), stream, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if heard.text != "I'll look." || len(heard.calls) != 1 || heard.calls[0].Id != "call_1" || heard.calls[0].Arguments != `{"at":"x"}` {
			t.Errorf("%s: heard %+v", name, heard)
		}
		if usage := heard.usage; usage == nil || usage.InputTokens != 4312 || usage.CachedTokens != 4000 || usage.CacheWriteTokens != 300 || usage.OutputTokens != 89 || usage.ReasoningTokens != 40 {
			t.Fatalf("%s: the counts are %+v", name, usage)
		}
		if carry := heard.usage.planReasoning; carry == nil || carry.Provider != "openaikey" || len(carry.Items) != 1 || string(carry.Items[0]) != reasoning {
			t.Errorf("%s: the reasoning is %+v", name, carry)
		}
		if answer.servedModelId != "gpt-6.1-terra-2026-11-02" {
			t.Errorf("%s: answered by %q", name, answer.servedModelId)
		}
	}
}

// OpenRouter's: its comments passed over, the reasoning's pieces joined as its own client joins them, and its cost.
func TestProviderKeyStreamOpenRouter(t *testing.T) {
	stream := ": OPENROUTER PROCESSING\n\n" + testProviderKeyEvents(
		`{"model":"maker/model-1","choices":[{"index":0,"delta":{"role":"assistant","content":"","reasoning":"Let me ","reasoning_details":[{"type":"reasoning.text","text":"Let me ","signature":null,"format":null,"index":0}]}}]}`,
		`{"choices":[{"index":0,"delta":{"reasoning":"think.","reasoning_details":[{"type":"reasoning.text","text":"think.","signature":null,"index":0}]}}]}`,
		`{"choices":[{"index":0,"delta":{"reasoning_details":[{"type":"reasoning.text","text":"","signature":"c2ln","format":"maker-v1","index":0}]}}]}`,
		`{"choices":[{"index":0,"delta":{"reasoning_details":[{"type":"reasoning.encrypted","data":"ZGF0YQ==","index":1}]}}]}`,
		`{"choices":[{"index":0,"delta":{"content":"I'll look.","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"look","arguments":""}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"at\":\"x\"}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		`{"choices":[],"usage":{"prompt_tokens":4312,"completion_tokens":89,"prompt_tokens_details":{"cached_tokens":4000},"completion_tokens_details":{"reasoning_tokens":40},"cost":0.0012345678912,"is_byok":false,"cost_details":{"upstream_inference_cost":null}}}`,
		`[DONE]`)
	answer, heard, err := testProviderKeyRead(t, testProviderKeyCall(ProviderKeyOpenRouter, InferEffortHigh, testProviderKeyAsk()), stream, nil)
	if err != nil {
		t.Fatal(err)
	}
	if heard.text != "I'll look." || heard.reasoning != "Let me think." || len(heard.calls) != 1 || heard.calls[0].Arguments != `{"at":"x"}` {
		t.Errorf("heard %+v", heard)
	}
	if answer.costNanoUsd == nil || *answer.costNanoUsd != 1_234_568 {
		t.Errorf("the cost is %v", answer.costNanoUsd)
	}
	next := testProviderKeyAsk()
	next.Messages = append(next.Messages, &InferMessage{Role: InferRoleAssistant, ToolCalls: heard.calls, planReasoning: heard.usage.planReasoning})
	body, err := testProviderKeyCall(ProviderKeyOpenRouter, InferEffortHigh, next).body(DefaultProviderKeySettings())
	if err != nil {
		t.Fatal(err)
	}
	written := struct {
		Messages []struct {
			Details json.RawMessage `json:"reasoning_details"`
		} `json:"messages"`
	}{}
	if err := json.Unmarshal(body, &written); err != nil {
		t.Fatal(err)
	}
	testProviderKeyBody(t, written.Messages[1].Details, `[
		{"type":"reasoning.text","text":"Let me think.","signature":"c2ln","format":"maker-v1","index":0},
		{"type":"reasoning.encrypted","data":"ZGF0YQ==","index":1}]`)
}

// Google's: calls made at once that all carry the first index, one without an id, and their signatures.
func TestProviderKeyStreamGemini(t *testing.T) {
	stream := testProviderKeyEvents(
		`{"model":"gemini-4-carbon","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"look","arguments":"{\"at\":\"x\"}"},"extra_content":{"google":{"thought_signature":"c2ln"}}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"b","type":"function","function":{"name":"look","arguments":"{\"at\":\"y\"}"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"type":"function","function":{"name":"look"}}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`,
		`[DONE]`)
	answer, heard, err := testProviderKeyRead(t, testProviderKeyCall(ProviderKeyGemini, InferEffortLow, testProviderKeyAsk()), stream, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(heard.calls) != 3 || heard.calls[0].Arguments != `{"at":"x"}` || heard.calls[1].Arguments != `{"at":"y"}` || heard.calls[2].Arguments != `{}` || heard.calls[2].Id == "" {
		t.Fatalf("heard %+v", heard.calls)
	}
	if answer.costNanoUsd != nil {
		t.Errorf("a cost nobody said: %d", *answer.costNanoUsd)
	}
	carry := heard.usage.planReasoning
	if carry == nil || len(carry.Items) != 1 || !bytes.Contains(carry.Items[0], []byte(`"tool_call_id":"a"`)) || !bytes.Contains(carry.Items[0], []byte("c2ln")) {
		t.Errorf("the signatures are %+v", carry)
	}
}

// An address that reports no counts: the answer is whole, and the caller is told that nothing was counted.
func TestProviderKeyStreamWithoutCounts(t *testing.T) {
	stream := testProviderKeyEvents(`{"choices":[{"index":0,"delta":{"content":"Yes."},"finish_reason":"stop"}]}`, `[DONE]`)
	answer, heard, err := testProviderKeyRead(t, testProviderKeyCall(ProviderKeyCustom, "", testProviderKeyAsk()), stream, nil)
	if err != nil || heard.text != "Yes." || answer.usage != nil || heard.usage != nil {
		t.Errorf("%v: %+v, %+v", err, answer, heard)
	}
}

// OpenRouter with the maker's own key kept there: both charges count, and none where one is missing.
func TestProviderKeyStreamCostWithMakersKey(t *testing.T) {
	for upstream, want := range map[string]int64{"0.002": 2_100_000, "null": -1} {
		stream := testProviderKeyEvents(`{"choices":[{"index":0,"delta":{"content":"Yes."},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"cost":1e-4,"is_byok":true,"cost_details":{"upstream_inference_cost":` + upstream + `}}}`)
		answer, _, err := testProviderKeyRead(t, testProviderKeyCall(ProviderKeyOpenRouter, "", testProviderKeyAsk()), stream, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := answer.costNanoUsd; want < 0 && got != nil || 0 <= want && (got == nil || *got != want) {
			t.Errorf("%s upstream: %v", upstream, got)
		}
	}
}

// An answer that didn't end well runs no tool, whatever it had called by then.
func TestProviderKeyStreamRunsNoToolOfABadAnswer(t *testing.T) {
	cut := func(stream string, from string, to string) string {
		if !strings.Contains(stream, from) {
			t.Fatalf("the test's stream has no %q", from)
		}
		return strings.Replace(stream, from, to, 1)
	}
	chat := `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"look","arguments":"{\"at\":\"x\"}"}}]}}]}`
	responses := `{"type":"response.output_item.done","item":{"type":"function_call","call_id":"call_1","name":"look","arguments":"{}"}}`
	for _, test := range []struct {
		name     string
		provider string
		stream   string
		// what the error is; nil for ErrProviderKeyUnreachable
		fault ProviderKeyFault
		allow []string
	}{
		{name: "the connection ended", provider: ProviderKeyAnthropic, stream: cut(testProviderKeyMessagesStream, "data: {\"type\":\"message_stop\"}\n\n", "")},
		{name: "refused", provider: ProviderKeyAnthropic, stream: cut(testProviderKeyMessagesStream, `"stop_reason":"tool_use"`, `"stop_reason":"refusal"`), fault: ProviderKeyFaultRequest},
		{name: "a reason nobody knows", provider: ProviderKeyAnthropic, stream: cut(testProviderKeyMessagesStream, `"stop_reason":"tool_use"`, `"stop_reason":"schema_enforcement_failed"`)},
		{name: "cut inside the call", provider: ProviderKeyAnthropic, stream: cut(cut(testProviderKeyMessagesStream, `:\"x\"}`, ``), `"stop_reason":"tool_use"`, `"stop_reason":"max_tokens"`)},
		{name: "overloaded in the middle", provider: ProviderKeyAnthropic, stream: cut(testProviderKeyMessagesStream, `{"type":"message_stop"}`, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`), fault: ProviderKeyFaultServer},
		{name: "a tool it wasn't given", provider: ProviderKeyAnthropic, stream: cut(testProviderKeyMessagesStream, `"name":"look"`, `"name":"erase"`)},
		{name: "a tool it may not call now", provider: ProviderKeyAnthropic, stream: testProviderKeyMessagesStream, allow: []string{"touch"}},
		{name: "Responses failed", provider: ProviderKeyXai, stream: testProviderKeyEvents(responses, `{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error","message":"It failed."}}}`), fault: ProviderKeyFaultServer},
		{name: "Responses filtered", provider: ProviderKeyOpenAi, stream: testProviderKeyEvents(responses, `{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"content_filter"}}}`)},
		{name: "Responses never ended", provider: ProviderKeyOpenAi, stream: testProviderKeyEvents(responses)},
		{name: "Responses out of money", provider: ProviderKeyOpenAi, stream: testProviderKeyEvents(responses, `{"type":"error","code":"insufficient_quota","message":"You exceeded your current quota.","param":null}`), fault: ProviderKeyFaultLimit},
		{name: "a chunk that is an error", provider: ProviderKeyOpenRouter, stream: testProviderKeyEvents(chat, `{"error":{"code":402,"message":"Insufficient credits"},"choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]}`), fault: ProviderKeyFaultLimit},
		{name: "filtered", provider: ProviderKeyCustom, stream: testProviderKeyEvents(chat, `{"choices":[{"index":0,"delta":{},"finish_reason":"content_filter"}]}`)},
		{name: "never finished", provider: ProviderKeyCustom, stream: testProviderKeyEvents(chat, `[DONE]`)},
		{name: "no JSON", provider: ProviderKeyCustom, stream: testProviderKeyEvents(chat, `<html>`)},
	} {
		request := testProviderKeyAsk()
		if test.allow != nil {
			request.Tools = append(request.Tools, &InferTool{Name: "touch"})
			request.allowedTools = test.allow
		}
		_, heard, err := testProviderKeyRead(t, testProviderKeyCall(test.provider, InferEffortHigh, request), test.stream, nil)
		if len(heard.calls) != 0 || heard.usage != nil {
			t.Errorf("%s: heard %+v", test.name, heard)
		}
		judged := (*ProviderKeyError)(nil)
		switch {
		case test.fault == "" && !errors.Is(err, ErrProviderKeyUnreachable):
			t.Errorf("%s: %v", test.name, err)
		case test.fault != "" && (!errors.As(err, &judged) || judged.Fault != test.fault):
			t.Errorf("%s: %v", test.name, err)
		}
	}
}

// What was counted before an answer failed is still known, since the provider may bill it.
func TestProviderKeyStreamCountsAFailedAnswer(t *testing.T) {
	stream := strings.Replace(testProviderKeyMessagesStream, "data: {\"type\":\"message_stop\"}\n\n", "", 1)
	answer, _, err := testProviderKeyRead(t, testProviderKeyCall(ProviderKeyAnthropic, InferEffortHigh, testProviderKeyAsk()), stream, nil)
	if err == nil || answer.usage == nil || answer.usage.OutputTokens != 89 {
		t.Errorf("%v: %+v", err, answer.usage)
	}
	price := &ProviderKeyPrice{InputNanoUsdPerMillion: 1_000_000, OutputNanoUsdPerMillion: 1_000_000}
	if cost, reported := answer.cost(price, 1_000_000); !reported || cost == 1_000_000 {
		t.Errorf("counts of the whole answer cost %d, %v", cost, reported)
	}
	// Anthropic counts the input and one token of output as an answer begins: stopped there, nobody knows what it cost
	begun, _, found := strings.Cut(testProviderKeyMessagesStream, `data: {"type":"message_delta"`)
	if !found {
		t.Fatal("the stream has no message_delta")
	}
	if answer, _, err = testProviderKeyRead(t, testProviderKeyCall(ProviderKeyAnthropic, InferEffortHigh, testProviderKeyAsk()), begun, nil); err == nil || answer.usage == nil {
		t.Fatalf("%v: %+v", err, answer.usage)
	}
	if cost, reported := answer.cost(price, 1_000_000); reported || cost != 1_000_000 {
		t.Errorf("counts of the answer's beginning cost %d, %v", cost, reported)
	}
}

// A provider's words about a wrong key repeat a part of it; none of it is left in the error.
func TestProviderKeyStreamErrorHidesTheKey(t *testing.T) {
	stream := testProviderKeyEvents(`{"type":"error","error":{"type":"authentication_error","message":"Incorrect API key provided: ` + testProviderKeyCanary[:8] + `***WXYZ. Also ` + testProviderKeyCanary + ` was refused."}}`)
	_, _, err := testProviderKeyRead(t, testProviderKeyCall(ProviderKeyAnthropic, InferEffortHigh, testProviderKeyAsk()), stream, nil)
	answered := (*ProviderKeyError)(nil)
	if !errors.Is(err, ErrProviderKeyRefused) || !errors.As(err, &answered) {
		t.Fatalf("the error is %v", err)
	}
	if words := answered.Text.Shown(); testProviderKeyShows(words, testProviderKeyCanary) || strings.Contains(words, "WXYZ") || !strings.Contains(words, "Incorrect API key provided") {
		t.Errorf("the words are %q", words)
	}
}

// A stream or an event past its bound, too many calls, and arguments past theirs.
func TestProviderKeyStreamBounds(t *testing.T) {
	call := func() *providerKeyCall { return testProviderKeyCall(ProviderKeyCustom, "", testProviderKeyAsk()) }
	piece := `{"choices":[{"index":0,"delta":{"content":"0123456789012345678901234567890123456789"}}]}`
	tool := func(id string) string {
		return `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"` + id + `","function":{"name":"look","arguments":"{\"at\":\"0123456789\"}"}}]}}]}`
	}
	end := `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	for name, test := range map[string]struct {
		stream string
		change func(settings *ProviderKeySettings)
	}{
		"the stream":      {stream: testProviderKeyEvents(piece, piece, piece, end), change: func(settings *ProviderKeySettings) { settings.AnswerMaxByteCount = 200 }},
		"an event":        {stream: testProviderKeyEvents(piece, end), change: func(settings *ProviderKeySettings) { settings.AnswerEventMaxByteCount = 70 }},
		"an event's data": {stream: "data: {\"choices\":\ndata: [{\"index\":0,\"delta\":{},\ndata: \"finish_reason\":\"stop\"}]}\n\n", change: func(settings *ProviderKeySettings) { settings.AnswerEventMaxByteCount = 40 }},
		"the calls":       {stream: testProviderKeyEvents(tool("a"), tool("b"), end), change: func(settings *ProviderKeySettings) { settings.AnswerToolCallMaxCount = 1 }},
		"the arguments":   {stream: testProviderKeyEvents(tool("a"), end), change: func(settings *ProviderKeySettings) { settings.AnswerToolArgumentsMaxByteCount = 10 }},
	} {
		if _, _, err := testProviderKeyRead(t, call(), test.stream, nil); err != nil {
			t.Errorf("%s: refused within the bounds: %v", name, err)
		}
		settings := DefaultProviderKeySettings()
		test.change(settings)
		if _, heard, err := testProviderKeyRead(t, call(), test.stream, settings); !errors.Is(err, ErrProviderKeyUnreachable) || len(heard.calls) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A call the person stopped ends as stopped, not as a failure of the provider's.
func TestProviderKeyStreamStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := testProviderKeyCall(ProviderKeyCustom, "", testProviderKeyAsk()).read(ctx, strings.NewReader("data: {}\n\n"), nil, DefaultProviderKeySettings(), func(event *InferEvent) {})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}

// Dollars as the providers write them, rounded up to a billionth.
func TestProviderKeyDollars(t *testing.T) {
	for text, want := range map[string]int64{"0": 0, "0.95": 950_000_000, "1.2e-05": 12_000, "1e-10": 1, "12": 12_000_000_000} {
		if got, ok := providerKeyDollars(text); !ok || got != want {
			t.Errorf("%q: %d %v", text, got, ok)
		}
	}
	for _, text := range []string{"", "-1", "null", "1/3", "0x10", "1e999", "1e30", "9999999999"} {
		if got, ok := providerKeyDollars(text); ok {
			t.Errorf("%q: %d", text, got)
		}
	}
}
