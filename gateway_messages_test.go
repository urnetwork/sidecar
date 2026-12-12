//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// GW-M13-01's tests: the Messages front (DESIGN-COMPUTE §8.3's Claude Code row, §8.4, §8.5's Messages column). Each
// request is shaped from what Claude Code sends behind a custom base URL for a model id it does not know (research_notes'
// gateway_harness_compat.md: adaptive thinking, output_config, context_management, cache_control, defer_loading, strict,
// mid-conversation system messages, its attribution block first in the system text); each stream is the scripted
// router's (gateway_responses_test.go), as computetest.ScriptedModel plays a turn. Every model name, id and text is
// synthetic.

// The world with a claude grant, whose run handle's token is the world's token and caller.
func newTestGatewayClaudeWorld(t *testing.T, change func(settings *GatewaySettings)) *testGatewayFrontWorld {
	t.Helper()
	world := newTestGatewayFrontWorld(t, change)
	world.grant = world.make(&GatewayGrantsParams{Harness: "claude"}).Grants[0].Grant
	world.handle = &GatewayRunHandle{Process: ProcessIdentity{Pid: 4343, StartMillis: 9}}
	token, _, err := world.network.grants.Mint(context.Background(), world.grant.GrantId, world.handle)
	if err != nil {
		t.Fatal(err)
	}
	world.token = token
	world.caller = world.callerOf(token)
	return world
}

// Serves a Messages request for caller as Claude Code posts one, to /v1/messages?beta=true with anthropic-version.
func (self *testGatewayFrontWorld) serveMessages(caller *GatewayCaller, body string, headers map[string]string) *httptest.ResponseRecorder {
	self.t.Helper()
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/v1/messages?beta=true", strings.NewReader(body))
	request.Header.Set("Anthropic-Version", "2023-06-01")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	self.fronts.serve(recorder, request, caller, gatewayMessagesFront{})
	return recorder
}

// The attribution block Claude Code puts first in the system text, its version and a synthetic fingerprint.
const testGatewayAttribution = "x-anthropic-billing-header: cc_version=2.1.330.e3f; cc_entrypoint=cli;"

// A Messages request as Claude Code sends one for a model id it does not know: its attribution block, then its base
// prompt with cache_control; its Bash tool with cache_control, strict and defer_loading; adaptive thinking, effort,
// context management and metadata; the person's text with cache_control. extra members are added at the end.
func testGatewayClaudeBody(stream bool, extra ...string) string {
	members := []string{
		`"model":"chutes-kimi-k3-tee-high"`,
		`"max_tokens":32000`,
		`"system":[{"type":"text","text":"` + testGatewayAttribution + `"},` +
			`{"type":"text","text":"You are a synthetic coding agent.","cache_control":{"type":"ephemeral"}}]`,
		`"messages":[{"role":"user","content":[{"type":"text","text":"list the files","cache_control":{"type":"ephemeral"}}]}]`,
		`"tools":[{"name":"Bash","description":"runs a command","input_schema":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]},` +
			`"strict":true,"defer_loading":false,"cache_control":{"type":"ephemeral"}}]`,
		`"thinking":{"type":"adaptive"}`,
		`"output_config":{"effort":"high"}`,
		`"context_management":{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}`,
		`"metadata":{"user_id":"synthetic-user"}`,
		`"stream":` + strconv.FormatBool(stream),
	}
	return "{" + strings.Join(append(members, extra...), ",") + "}"
}

// A minimal Messages request: model, max_tokens and messages, then the members given.
func testGatewayMessagesBody(messages string, members ...string) string {
	return "{" + strings.Join(append([]string{`"model":"chutes-kimi-k3-tee-high"`, `"max_tokens":1024`, `"messages":` + messages}, members...), ",") + "}"
}

// The Messages API's rules for a stream, which every stream here passes: each event's field is its body's type;
// message_start first; each block's content_block_start, deltas and content_block_stop at its index, indexes counting
// from 0 by one and one block open at a time, no block without a delta and no delta empty, a delta's type its block's,
// a thinking block's signature_delta its last; then message_delta with stop_reason and integer usage and message_stop
// last, or an error event last.
func testGatewayMessagesConformance(t *testing.T, stream string) {
	t.Helper()
	events := testGatewayEvents(t, stream)
	if len(events) == 0 || events[0].name != "message_start" {
		t.Fatalf("a stream that does not open with message_start: %s", stream)
	}
	open, nextIndex := -1, 0
	blockTypes, lastDeltas, deltaCounts := map[int]string{}, map[int]string{}, map[int]int{}
	indexOf := func(event *testGatewaySseEvent) int {
		index, ok := event.data["index"].(float64)
		if !ok {
			t.Errorf("%s without its index", event.name)
		}
		return int(index)
	}
	for i, event := range events {
		if event.data["type"] != event.name {
			t.Errorf("event %d: its field %q is not its type %v", i, event.name, event.data["type"])
		}
		switch event.name {
		case "content_block_start":
			index := indexOf(event)
			if open != -1 || index != nextIndex {
				t.Errorf("block %d started while %d streams, the next being %d", index, open, nextIndex)
			}
			block, _ := event.data["content_block"].(map[string]any)
			blockTypes[index], _ = block["type"].(string)
			open, nextIndex = index, nextIndex+1
		case "content_block_delta":
			index := indexOf(event)
			if index != open {
				t.Errorf("a delta of block %d while %d streams", index, open)
			}
			delta, _ := event.data["delta"].(map[string]any)
			deltaType, _ := delta["type"].(string)
			allowed := map[string][]string{
				"text":     {"text_delta"},
				"thinking": {"thinking_delta", "signature_delta"},
				"tool_use": {"input_json_delta"},
			}[blockTypes[index]]
			if !slices.Contains(allowed, deltaType) {
				t.Errorf("a %s in a %s block", deltaType, blockTypes[index])
			}
			for _, member := range []string{"text", "thinking", "signature", "partial_json"} {
				if value, ok := delta[member].(string); ok && value == "" {
					t.Errorf("an empty %s", deltaType)
				}
			}
			deltaCounts[index]++
			lastDeltas[index] = deltaType
		case "content_block_stop":
			index := indexOf(event)
			if index != open {
				t.Errorf("block %d stopped while %d streams", index, open)
			}
			if deltaCounts[index] == 0 {
				t.Errorf("block %d (%s) stopped empty", index, blockTypes[index])
			}
			if blockTypes[index] == "thinking" && lastDeltas[index] != "signature_delta" {
				t.Errorf("thinking block %d stopped without its signature", index)
			}
			open = -1
		case "message_delta":
			delta, _ := event.data["delta"].(map[string]any)
			if reason, _ := delta["stop_reason"].(string); reason == "" {
				t.Errorf("message_delta without its stop_reason: %v", event.data)
			}
			usage, _ := event.data["usage"].(map[string]any)
			for _, member := range []string{"input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"} {
				if value, ok := usage[member].(float64); !ok || value != float64(int64(value)) {
					t.Errorf("usage.%s is not an integer: %v", member, usage[member])
				}
			}
		case "message_stop":
			if i != len(events)-1 || events[i-1].name != "message_delta" {
				t.Errorf("message_stop at %d of %d, after %s", i, len(events), events[i-1].name)
			}
		case "error":
			if i != len(events)-1 {
				t.Errorf("an error event at %d of %d", i, len(events))
			}
		case "message_start", "ping":
		default:
			t.Errorf("an event the API does not send: %s", event.name)
		}
	}
	if last := events[len(events)-1].name; last != "message_stop" && last != "error" {
		t.Errorf("the stream ends with %s", last)
	}
	if last := events[len(events)-1].name; last == "message_stop" && open != -1 {
		t.Errorf("block %d never stopped", open)
	}
}

// Golden transcripts of scripted streams: text alone, with cached tokens in its usage; thinking then text, its
// signature the gateway's blob naming the node that recorded it; and thinking, text and two tool calls, stop_reason
// tool_use. Each passes the API's rules, each block was recorded whole before its content_block_stop, and no recorded
// block holds a signature.
func TestMessagesGoldenTranscripts(t *testing.T) {
	cases := []struct {
		name string
		turn *testGatewayTurn
	}{
		{name: "text.sse", turn: &testGatewayTurn{
			text:  []string{"Here are ", "the files."},
			usage: &InferUsage{InputTokens: 1200, OutputTokens: 4, CachedTokens: 1024},
		}},
		{name: "thinking.sse", turn: &testGatewayTurn{
			reasoning: []string{"The person wants ", "a listing."},
			text:      []string{"Listing them now."},
			usage:     &InferUsage{InputTokens: 1200, OutputTokens: 20, ReasoningTokens: 12},
		}},
		{name: "tool_use.sse", turn: &testGatewayTurn{
			reasoning: []string{"Two commands."},
			text:      []string{"Running them."},
			tools: []*testGatewayToolCall{
				{id: "toolu_synthetic_1", name: "Bash", deltas: []string{`{"command":`, `"ls"}`}},
				{id: "toolu_synthetic_2", name: "Bash", deltas: []string{`{"command":"pwd"}`}},
			},
			usage: &InferUsage{InputTokens: 1300, OutputTokens: 40, ReasoningTokens: 6},
		}},
	}
	for _, each := range cases {
		world := newTestGatewayClaudeWorld(t, nil)
		world.router.script(each.turn)
		answer := world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
		if answer.Code != http.StatusOK || answer.Header().Get("Content-Type") != gatewayContentTypeEventStream {
			t.Fatalf("%s: %d %s", each.name, answer.Code, answer.Body.String())
		}
		testGatewayGolden(t, "messages", each.name, answer.Body.Bytes())
		testGatewayMessagesConformance(t, answer.Body.String())
		order := world.order.all()
		stops, records := 0, 0
		for _, entry := range order {
			switch {
			case strings.HasPrefix(entry, "record:"):
				records++
			case strings.HasPrefix(entry, "frame:content_block_stop"):
				stops++
				if records < stops {
					t.Errorf("%s: block %d stopped before it was recorded: %v", each.name, stops, order)
				}
			}
		}
		begins, items, ends := world.recorder.snapshot()
		if len(begins) != 1 || begins[0].Api != SessionGatewayApiMessages || begins[0].Renderer != GatewayRendererMessages {
			t.Errorf("%s: the record's begin %+v", each.name, begins)
		}
		if len(ends) != 1 || ends[0].Outcome != GatewayRecordCompleted || ends[0].Usage == nil || ends[0].Usage.InputTokens != each.turn.usage.InputTokens {
			t.Errorf("%s: the record's end %+v", each.name, ends)
		}
		if len(items) != stops {
			t.Errorf("%s: %d blocks recorded, %d stopped", each.name, len(items), stops)
		}
		for _, item := range items {
			if bytes.Contains(item, []byte("signature")) {
				t.Errorf("%s: a recorded block holds the signature: %s", each.name, item)
			}
		}
	}
}

// A whole answer: one message, every block with its thinking's signature and its tool call's input object, stop_reason
// tool_use and the usage, each block recorded before it.
func TestMessagesNotStreaming(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	world.router.script(&testGatewayTurn{
		reasoning: []string{"Short."},
		text:      []string{"Done."},
		tools:     []*testGatewayToolCall{{id: "toolu_synthetic_9", name: "Bash", deltas: []string{`{"command":"ls"}`}}},
		usage:     &InferUsage{InputTokens: 10, OutputTokens: 5, CachedTokens: 4},
	})
	answer := world.serveMessages(world.caller, testGatewayClaudeBody(false), nil)
	if answer.Code != http.StatusOK || answer.Header().Get("Content-Type") != gatewayContentTypeJson {
		t.Fatalf("%d %s", answer.Code, answer.Body.String())
	}
	testGatewayGolden(t, "messages", "not_streaming.json", answer.Body.Bytes())
	message := &struct {
		Id         string           `json:"id"`
		Type       string           `json:"type"`
		Role       string           `json:"role"`
		Content    []map[string]any `json:"content"`
		StopReason string           `json:"stop_reason"`
		Usage      map[string]int   `json:"usage"`
	}{}
	if err := json.Unmarshal(answer.Body.Bytes(), message); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(message.Id, "msg_") || message.Type != "message" || message.Role != "assistant" || message.StopReason != "tool_use" ||
		len(message.Content) != 3 {
		t.Fatalf("the message: %s", answer.Body.String())
	}
	if message.Content[0]["type"] != "thinking" || message.Content[0]["signature"] == "" || message.Content[1]["text"] != "Done." {
		t.Errorf("the blocks: %v", message.Content)
	}
	if input, _ := message.Content[2]["input"].(map[string]any); input["command"] != "ls" {
		t.Errorf("the tool call's input: %v", message.Content[2])
	}
	if message.Usage["input_tokens"] != 6 || message.Usage["cache_read_input_tokens"] != 4 || message.Usage["output_tokens"] != 5 {
		t.Errorf("the usage, input without what the cache gave: %v", message.Usage)
	}
	if _, items, _ := world.recorder.snapshot(); len(items) != 3 {
		t.Errorf("%d blocks recorded", len(items))
	}
}

// No thinking block opens empty: reasoning that is only empty deltas opens none, a thinking block opens at its first
// text and sends no empty delta, and a whole answer holds no thinking block where no reasoning text came.
func TestNoEmptyThinkingBlock(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	world.router.script(&testGatewayTurn{reasoning: []string{"", ""}, text: []string{"Done."}})
	none := world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
	if strings.Contains(none.Body.String(), `"type":"thinking"`) || !strings.Contains(none.Body.String(), `"text":"Done."`) {
		t.Errorf("empty reasoning opened a block: %s", none.Body.String())
	}
	testGatewayMessagesConformance(t, none.Body.String())

	world.router.script(&testGatewayTurn{reasoning: []string{"", "Plan.", ""}, text: []string{"Done."}})
	one := world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
	testGatewayMessagesConformance(t, one.Body.String())
	thinkingStarts := 0
	for _, event := range testGatewayEvents(t, one.Body.String()) {
		if block, _ := event.data["content_block"].(map[string]any); event.name == "content_block_start" && block["type"] == "thinking" {
			thinkingStarts++
		}
	}
	if thinkingStarts != 1 || !strings.Contains(one.Body.String(), `"thinking":"Plan."`) {
		t.Errorf("%d thinking blocks: %s", thinkingStarts, one.Body.String())
	}

	world.router.script(&testGatewayTurn{reasoning: []string{""}, text: []string{"Done."}})
	whole := world.serveMessages(world.caller, testGatewayClaudeBody(false), nil)
	content := &struct {
		Content []map[string]any `json:"content"`
	}{}
	if err := json.Unmarshal(whole.Body.Bytes(), content); err != nil || len(content.Content) != 1 || content.Content[0]["type"] != "text" {
		t.Errorf("a whole answer's blocks: %s", whole.Body.String())
	}
}

// Each field Claude Code sends for a model id it does not know is accepted and ignored, never refused: adaptive and
// enabled thinking, output_config, context_management, cache_control on the system text, a message and a tool,
// defer_loading and strict on a tool, metadata, a member no API defines; and a system message mid-conversation goes to
// the model as a system message where it stands.
func TestUnknownFieldsAccepted(t *testing.T) {
	user := `[{"role":"user","content":"hi"}]`
	tool := func(extra string) string {
		return `"tools":[{"name":"Bash","description":"runs a command","input_schema":{"type":"object"}` + extra + `}]`
	}
	cases := []struct {
		field string
		body  string
	}{
		{field: "thinking adaptive", body: testGatewayMessagesBody(user, `"thinking":{"type":"adaptive"}`)},
		{field: "thinking enabled", body: testGatewayMessagesBody(user, `"thinking":{"type":"enabled","budget_tokens":4096}`)},
		{field: "output_config", body: testGatewayMessagesBody(user, `"output_config":{"effort":"max","format":{"type":"json_schema","schema":{"type":"object"}}}`)},
		{field: "context_management", body: testGatewayMessagesBody(user, `"context_management":{"edits":[{"type":"clear_tool_uses_20250919"}]}`)},
		{field: "cache_control", body: testGatewayMessagesBody(`[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}]`,
			`"system":[{"type":"text","text":"synthetic system","cache_control":{"type":"ephemeral"}}]`, tool(`,"cache_control":{"type":"ephemeral"}`))},
		{field: "defer_loading", body: testGatewayMessagesBody(user, tool(`,"defer_loading":true`))},
		{field: "strict", body: testGatewayMessagesBody(user, tool(`,"strict":true`))},
		{field: "metadata", body: testGatewayMessagesBody(user, `"metadata":{"user_id":"synthetic-user"}`)},
		{field: "an unknown member", body: testGatewayMessagesBody(user, `"synthetic_future_member":{"anything":[1,2,3]}`)},
		{field: "role system mid-conversation", body: testGatewayMessagesBody(
			`[{"role":"user","content":"first"},{"role":"assistant","content":"an answer"},{"role":"system","content":"a synthetic reminder"},{"role":"user","content":"second"}]`)},
	}
	world := newTestGatewayClaudeWorld(t, nil)
	for i, each := range cases {
		world.router.script(&testGatewayTurn{text: []string{"ok"}})
		answer := world.serveMessages(world.caller, each.body, nil)
		if answer.Code != http.StatusOK || !strings.Contains(answer.Body.String(), `"text":"ok"`) {
			t.Errorf("%s: %d %s", each.field, answer.Code, answer.Body.String())
			continue
		}
		inferred := world.router.inferred()
		if len(inferred) != i+1 {
			t.Fatalf("%s: %d calls", each.field, len(inferred))
		}
		request := inferred[i]
		if strings.HasPrefix(each.field, "role system") {
			roles := []InferRole{}
			for _, message := range request.Messages {
				roles = append(roles, message.Role)
			}
			if !slices.Equal(roles, []InferRole{InferRoleUser, InferRoleAssistant, InferRoleSystem, InferRoleUser}) || request.Messages[2].Text() != "a synthetic reminder" {
				t.Errorf("the mid-conversation system message: %v", roles)
			}
		}
		if strings.Contains(each.body, `"tools"`) && (len(request.Tools) != 1 || request.Tools[0].Name != "Bash") {
			t.Errorf("%s: the tools %+v", each.field, request.Tools)
		}
		if request.Reasoning != "" {
			t.Errorf("%s: an effort from thinking or output_config: %q", each.field, request.Reasoning)
		}
	}
}

// Claude Code's attribution block reaches no provider and no record: the system array's first block of its form, and a
// system string's first line of it, are dropped; the same words anywhere else are the person's and stay.
func TestAttributionBlockDropped(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	for range 3 {
		world.router.script(&testGatewayTurn{text: []string{"ok"}})
	}
	bodies := []string{
		testGatewayClaudeBody(false),
		testGatewayMessagesBody(`[{"role":"user","content":"list the files"}]`,
			`"system":"`+testGatewayAttribution+`\nYou are a synthetic coding agent."`),
	}
	for i, body := range bodies {
		answer := world.serveMessages(world.caller, body, nil)
		if answer.Code != http.StatusOK {
			t.Fatalf("%d: %d %s", i, answer.Code, answer.Body.String())
		}
		request := world.router.inferred()[i]
		encoded, _ := json.Marshal(request)
		if bytes.Contains(encoded, []byte("x-anthropic-billing-header")) || bytes.Contains(encoded, []byte("cc_version")) {
			t.Errorf("%d: a provider's request holds the attribution block: %s", i, encoded)
		}
		if request.Messages[0].Role != InferRoleSystem || request.Messages[0].Text() != "You are a synthetic coding agent." {
			t.Errorf("%d: the system text %+v", i, request.Messages[0])
		}
		begins, _, _ := world.recorder.snapshot()
		if bytes.Contains(begins[i].Body, []byte("cc_version")) {
			t.Errorf("%d: the record holds the attribution block: %s", i, begins[i].Body)
		}
	}
	// its place makes it the block: the same line second in the system text is the person's
	kept := testGatewayMessagesBody(`[{"role":"user","content":"hi"}]`,
		`"system":[{"type":"text","text":"You are a synthetic coding agent."},{"type":"text","text":"`+testGatewayAttribution+`"}]`)
	if answer := world.serveMessages(world.caller, kept, nil); answer.Code != http.StatusOK {
		t.Fatalf("%d %s", answer.Code, answer.Body.String())
	}
	if encoded, _ := json.Marshal(world.router.inferred()[2]); !bytes.Contains(encoded, []byte("cc_version")) {
		t.Errorf("a line in second place was dropped: %s", encoded)
	}
}

// A prompt past its model's window is refused 400 in exactly the words Claude Code compacts on, before anything binds,
// is checked or recorded; the router's own context_length, at its check, at its dispatch, as the stream's first event
// and after the output began, gets the same words, the prompt's tokens at least the window and one. Responses keeps its
// own words.
func TestOverflowWordsExact(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	small := testInferRemoteEntry("chutes", "kimi-k3-tee", ComputeLabelAp, InferEffortHigh)
	small.ContextWindow, small.MaxOutput = 1000, 500
	catalog, err := NewInferCatalog([]*InferCatalogEntry{small}, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.router.catalog = catalog
	want := func(answer *httptest.ResponseRecorder, words string) {
		t.Helper()
		decoded := &struct {
			Type  string `json:"type"`
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}{}
		if err := json.Unmarshal(answer.Body.Bytes(), decoded); err != nil || answer.Code != http.StatusBadRequest ||
			decoded.Type != "error" || decoded.Error.Type != "invalid_request_error" || decoded.Error.Message != words {
			t.Errorf("%d %s, want %q", answer.Code, answer.Body.String(), words)
		}
	}
	// 7,000 bytes of text over 3.5 bytes a token: 2,000 tokens
	long := testGatewayMessagesBody(`[{"role":"user","content":"` + strings.Repeat("a", 7000) + `"}]`)
	want(world.serveMessages(world.caller, long, nil), "prompt is too long: 2000 tokens > 1000 maximum")
	if len(world.router.checked) != 0 || len(world.router.inferred()) != 0 || len(world.binder.unions) != 0 {
		t.Errorf("an overflow reached the binding or the router: %d checks, %d calls", len(world.router.checked), len(world.router.inferred()))
	}
	if begins, _, _ := world.recorder.snapshot(); len(begins) != 0 {
		t.Errorf("an overflow was recorded")
	}

	short := testGatewayMessagesBody(`[{"role":"user","content":"hi"}]`)
	refused := &InferError{Code: InferErrorContextLength, Model: "chutes-kimi-k3-tee-high", Message: "the provider refused the request as past the model's window"}
	world.router.checkRefusal = refused
	want(world.serveMessages(world.caller, short, nil), "prompt is too long: 1001 tokens > 1000 maximum")
	world.router.checkRefusal = nil
	world.router.script(&testGatewayTurn{refuse: refused}, &testGatewayTurn{first: refused})
	want(world.serveMessages(world.caller, short, nil), "prompt is too long: 1001 tokens > 1000 maximum")
	want(world.serveMessages(world.caller, short, nil), "prompt is too long: 1001 tokens > 1000 maximum")

	world.router.script(&testGatewayTurn{text: []string{"partial ", "answer"}, fail: refused, failAfter: 1})
	streamed := world.serveMessages(world.caller, testGatewayMessagesBody(`[{"role":"user","content":"hi"}]`, `"stream":true`), nil)
	testGatewayMessagesConformance(t, streamed.Body.String())
	events := testGatewayEvents(t, streamed.Body.String())
	last := events[len(events)-1]
	failure, _ := last.data["error"].(map[string]any)
	if last.name != "error" || failure["type"] != "invalid_request_error" || failure["message"] != "prompt is too long: 1001 tokens > 1000 maximum" {
		t.Errorf("an overflow after the output began: %v", last.data)
	}

	world.router.checkRefusal = refused
	responses := world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true), nil)
	if responses.Code != http.StatusBadRequest || !strings.Contains(responses.Body.String(), `"code":"context_length_exceeded"`) {
		t.Errorf("Responses' words: %d %s", responses.Code, responses.Body.String())
	}
}

// An empty balance is 402 billing_error in Messages, refused at the router's check or as the stream's first event, and
// stays billing_error once the output began; Responses keeps its 429 insufficient_quota.
func TestBillingError402(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	empty := &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBalance, Model: "chutes-kimi-k3-tee-high", Message: "the network cannot pay"}
	billing := func(answer *httptest.ResponseRecorder) {
		t.Helper()
		decoded := &struct {
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}{}
		if err := json.Unmarshal(answer.Body.Bytes(), decoded); err != nil || answer.Code != http.StatusPaymentRequired ||
			decoded.Error.Type != "billing_error" || !strings.HasPrefix(decoded.Error.Message, "insufficient_quota: ") {
			t.Errorf("%d %s", answer.Code, answer.Body.String())
		}
	}
	world.router.checkRefusal = empty
	billing(world.serveMessages(world.caller, testGatewayClaudeBody(true), nil))
	responses := world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true), nil)
	if responses.Code != http.StatusTooManyRequests || !strings.Contains(responses.Body.String(), `"code":"insufficient_quota"`) {
		t.Errorf("Responses' words: %d %s", responses.Code, responses.Body.String())
	}
	world.router.checkRefusal = nil
	world.router.script(&testGatewayTurn{first: empty})
	billing(world.serveMessages(world.caller, testGatewayClaudeBody(true), nil))

	world.router.script(&testGatewayTurn{text: []string{"partial ", "answer"}, fail: empty, failAfter: 1})
	streamed := world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
	events := testGatewayEvents(t, streamed.Body.String())
	failure, _ := events[len(events)-1].data["error"].(map[string]any)
	if failure["type"] != "billing_error" {
		t.Errorf("an empty balance after the output began: %v", events[len(events)-1].data)
	}
}

// A model whose disclosure is not acknowledged, one labeled none, is refused 403 permission_error before any provider is
// called or anything recorded, its words leading with disclosure_required and naming the disclosure, its summary line
// and the fix, which Claude Code shows its person (§8.4, D-GW-6): the router's own checks, its remote paths fakes that
// saw no request.
func TestMessagesDisclosureRequired403(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	checkWorld := newTestInferCheckWorld(t, nil)
	world.front.router = checkWorld.router
	disclosures := newTestDisclosureAckWorld(t)
	world.caller.Network = &testGatewayDisclosureNetwork{testGatewayFrontNetwork: world.front, check: disclosures.check}
	body := strings.Replace(testGatewayClaudeBody(true), "chutes-kimi-k3-tee-high", "engy-glm-5.2-high", 1)
	answer := world.serveMessages(world.caller, body, nil)
	decoded := &struct {
		Type  string `json:"type"`
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}{}
	if err := json.Unmarshal(answer.Body.Bytes(), decoded); err != nil || answer.Code != http.StatusForbidden || decoded.Type != "error" ||
		decoded.Error.Type != "permission_error" || !strings.HasPrefix(decoded.Error.Message, "disclosure_required: ") {
		t.Fatalf("%d %s", answer.Code, answer.Body.String())
	}
	summary, _ := disclosures.registry.Line("inference:engy", "")
	if summary == "" || !strings.Contains(decoded.Error.Message, summary) || !strings.Contains(decoded.Error.Message, "ur disclosures ack inference:engy") {
		t.Errorf("the words name not the disclosure, its summary %q and the fix: %s", summary, decoded.Error.Message)
	}
	if checkWorld.dispatched() != 0 {
		t.Error("a provider saw the call")
	}
	if begins, _, _ := world.recorder.snapshot(); len(begins) != 0 {
		t.Error("a refused call was recorded")
	}
}

// WebSearch's side request, whose only tool is a web_search_* server tool, is answered at once with unavailable, as a
// whole message or as the API's events: nothing checked, bound, recorded or called, so nothing is held or charged. A
// web_search_* tool among others is dropped and the call goes on.
func TestWebSearchSideRequestUnavailableNoCharge(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	side := func(stream bool) string {
		return testGatewayMessagesBody(`[{"role":"user","content":"Perform a web search for the query: synthetic weather"}]`,
			`"tools":[{"type":"web_search_20250305","name":"web_search","max_uses":8}]`, `"stream":`+strconv.FormatBool(stream))
	}
	whole := world.serveMessages(world.caller, side(false), nil)
	if whole.Code != http.StatusOK || whole.Header().Get("Content-Type") != gatewayContentTypeJson ||
		!strings.Contains(whole.Body.String(), `"error_code":"unavailable"`) || !strings.Contains(whole.Body.String(), `"type":"web_search_tool_result"`) {
		t.Errorf("the side request's answer: %d %s", whole.Code, whole.Body.String())
	}
	streamed := world.serveMessages(world.caller, side(true), nil)
	if streamed.Code != http.StatusOK || streamed.Header().Get("Content-Type") != gatewayContentTypeEventStream ||
		!strings.Contains(streamed.Body.String(), `"error_code":"unavailable"`) {
		t.Errorf("the side request's stream: %d %s", streamed.Code, streamed.Body.String())
	}
	if events := testGatewayEvents(t, streamed.Body.String()); events[0].name != "message_start" || events[len(events)-1].name != "message_stop" {
		t.Errorf("the side request's events: %s", streamed.Body.String())
	}
	begins, _, _ := world.recorder.snapshot()
	if len(world.router.checked) != 0 || len(world.router.inferred()) != 0 || len(begins) != 0 || len(world.binder.unions) != 0 {
		t.Errorf("the side request reached the router or the record: %d checks, %d calls, %d records", len(world.router.checked), len(world.router.inferred()), len(begins))
	}
	snapshot := world.fronts.HostedSearch().Notice().Snapshot()
	if len(snapshot.Harnesses) != 1 || snapshot.Harnesses[0].Harness != "claude" || snapshot.Harnesses[0].Answered != 2 {
		t.Errorf("the notice: %+v", snapshot.Harnesses)
	}

	world.router.script(&testGatewayTurn{text: []string{"no search"}})
	among := testGatewayMessagesBody(`[{"role":"user","content":"hi"}]`,
		`"tools":[{"type":"web_search_20250305","name":"web_search"},{"name":"Bash","input_schema":{"type":"object"}}]`)
	if answer := world.serveMessages(world.caller, among, nil); answer.Code != http.StatusOK || !strings.Contains(answer.Body.String(), "no search") {
		t.Fatalf("%d %s", answer.Code, answer.Body.String())
	}
	if request := world.router.inferred()[0]; len(request.Tools) != 1 || request.Tools[0].Name != "Bash" {
		t.Errorf("the tools a model was offered: %+v", request.Tools)
	}
}

// A thinking block's signature is the gateway's blob naming the node that recorded it; sent back, it gives the model its
// earlier reasoning, and a signature from anywhere else, and a redacted_thinking block, give the model nothing.
func TestMessagesThinkingSignatureRoundTrip(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	world.router.script(&testGatewayTurn{reasoning: []string{"Earlier ", "thoughts."}, text: []string{"Answer."}}, &testGatewayTurn{text: []string{"Again."}})
	first := world.serveMessages(world.caller, testGatewayClaudeBody(false), nil)
	content := &struct {
		Content []map[string]any `json:"content"`
	}{}
	if err := json.Unmarshal(first.Body.Bytes(), content); err != nil || len(content.Content) != 2 {
		t.Fatalf("%d %s", first.Code, first.Body.String())
	}
	signature, _ := content.Content[0]["signature"].(string)
	opened, authentic := OpenGatewayReasoningBlob(world.front.key, signature)
	_, items, _ := world.recorder.snapshot()
	nodeId := Id{}
	nodeId[15] = 1
	if !authentic || opened.Text != "Earlier thoughts." || opened.NodeId != nodeId || !bytes.Contains(items[0], []byte(`"thinking":"Earlier thoughts."`)) {
		t.Fatalf("the signature %q opened %+v, %v", signature, opened, authentic)
	}
	assistant := `{"role":"assistant","content":[` +
		`{"type":"thinking","thinking":"a harness's copy","signature":"` + signature + `"},` +
		`{"type":"thinking","thinking":"another provider's","signature":"EqQBCkYIBRgCKkBzeW50aGV0aWM="},` +
		`{"type":"redacted_thinking","data":"c3ludGhldGlj"},` +
		`{"type":"text","text":"Answer."}]}`
	again := testGatewayMessagesBody(`[{"role":"user","content":"first"},` + assistant + `,{"role":"user","content":"more"}]`)
	if answer := world.serveMessages(world.caller, again, nil); answer.Code != http.StatusOK {
		t.Fatalf("%d %s", answer.Code, answer.Body.String())
	}
	request := world.router.inferred()[1]
	if len(request.Messages) != 3 || request.Messages[1].Reasoning != "Earlier thoughts." || request.Messages[1].Text() != "Answer." {
		encoded, _ := json.Marshal(request)
		t.Errorf("the model's earlier reasoning: %s", encoded)
	}
	begins, _, _ := world.recorder.snapshot()
	if bytes.Contains(begins[1].Body, []byte("another provider's")) || bytes.Contains(begins[1].Body, []byte("redacted_thinking")) {
		t.Errorf("a foreign thinking block was recorded as sent: %s", begins[1].Body)
	}
}

// A failure after the output began ends the stream with an error event of a type Claude Code does not retry, no
// message_stop after it, and the record ended failed; one before any output keeps its own type.
func TestMessagesErrorMidStream(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	world.router.script(&testGatewayTurn{
		text:      []string{"Partial ", "answer"},
		fail:      &InferError{Code: InferErrorEngineFailed, Message: "the provider's stream broke"},
		failAfter: 1,
	})
	answer := world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
	testGatewayMessagesConformance(t, answer.Body.String())
	events := testGatewayEvents(t, answer.Body.String())
	last := events[len(events)-1]
	failure, _ := last.data["error"].(map[string]any)
	if last.name != "error" || failure["type"] != "invalid_request_error" || !strings.Contains(failure["message"].(string), "the provider's stream broke") ||
		strings.Contains(answer.Body.String(), "message_stop") {
		t.Errorf("the stream's end: %s", answer.Body.String())
	}
	if _, _, ends := world.recorder.snapshot(); len(ends) != 1 || ends[0].Outcome != GatewayRecordFailed {
		t.Errorf("the record's end: %+v", ends)
	}
	world.router.script(&testGatewayTurn{first: &InferError{Code: InferErrorTeeUnverified, Model: "chutes-kimi-k3-tee-high", Message: "no instance verified"}})
	first := world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
	if first.Code != http.StatusServiceUnavailable || !strings.Contains(first.Body.String(), `"type":"api_error"`) ||
		!strings.Contains(first.Body.String(), "tee_unverified: chutes-kimi-k3-tee-high") {
		t.Errorf("a first-event failure: %d %s", first.Code, first.Body.String())
	}
}

// Tool calls that interleave stream one block at a time, in the order they began: a call that began while another
// streams is held whole until that one stops, and what a call's end adds to what streamed is its last delta.
func TestMessagesToolUseBlocksSequential(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	call := func(kind InferEventKind, id string, name string, arguments string) *InferEvent {
		return &InferEvent{Kind: kind, ToolCall: &InferToolCall{Id: id, Name: name, Arguments: arguments}}
	}
	world.router.script(&testGatewayTurn{events: []*InferEvent{
		call(InferEventToolCallStart, "toolu_a", "Bash", ""),
		call(InferEventToolCallStart, "toolu_b", "Read", ""),
		call(InferEventToolCallArgs, "toolu_b", "", `{"path":`),
		call(InferEventToolCallArgs, "toolu_a", "", `{"command":`),
		call(InferEventToolCallEnd, "toolu_a", "Bash", `{"command":"ls"}`),
		call(InferEventToolCallArgs, "toolu_b", "", `"notes.md"}`),
		call(InferEventToolCallEnd, "toolu_b", "Read", `{"path":"notes.md"}`),
		{Kind: InferEventText, Text: "after the calls"},
	}})
	answer := world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
	testGatewayMessagesConformance(t, answer.Body.String())
	inputs := map[int]string{}
	ids := []string{}
	for _, event := range testGatewayEvents(t, answer.Body.String()) {
		switch event.name {
		case "content_block_start":
			block, _ := event.data["content_block"].(map[string]any)
			id, _ := block["id"].(string)
			ids = append(ids, id)
		case "content_block_delta":
			delta, _ := event.data["delta"].(map[string]any)
			if partial, ok := delta["partial_json"].(string); ok {
				inputs[int(event.data["index"].(float64))] += partial
			}
		}
	}
	if !slices.Equal(ids, []string{"toolu_a", "toolu_b", ""}) || inputs[0] != `{"command":"ls"}` || inputs[1] != `{"path":"notes.md"}` {
		t.Errorf("the blocks %v, their inputs %v", ids, inputs)
	}
	if !strings.Contains(answer.Body.String(), `"stop_reason":"tool_use"`) {
		t.Errorf("the stop reason: %s", answer.Body.String())
	}
}

// A paused stream carries a ping event every KeepaliveInterval on the gateway's clock, then goes on and ends.
func TestMessagesKeepaliveIsAPingEvent(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	turn := &testGatewayTurn{text: []string{"before ", "after"}, stallAfter: 1, release: make(chan struct{}), stalled: make(chan struct{})}
	world.router.script(turn)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
	}()
	await := func(what string, match func(written string) bool) {
		t.Helper()
		guard := time.After(testGatewayWait)
		for {
			select {
			case written := <-world.written:
				if match(written) {
					return
				}
			case <-guard:
				t.Fatalf("never %s", what)
			}
		}
	}
	interval := world.settings.KeepaliveInterval
	ping := string(gatewayMessagesFront{}.keepaliveFrame())
	await("streamed the first delta", func(written string) bool { return strings.Contains(written, `"text":"before "`) })
	await("armed the keepalive", func(written string) bool { return written == fmt.Sprintf("armed:%s", interval) })
	world.clock.advance(interval)
	await("pinged", func(written string) bool { return written == ping })
	close(turn.release)
	var answer *httptest.ResponseRecorder
	select {
	case answer = <-done:
	case <-time.After(testGatewayWait):
		t.Fatal("the stream never ended")
	}
	if strings.Count(answer.Body.String(), "event: ping\ndata: {\"type\":\"ping\"}\n\n") != 1 || strings.Contains(answer.Body.String(), gatewaySseKeepaliveComment) {
		t.Errorf("the keepalives: %s", answer.Body.String())
	}
	testGatewayMessagesConformance(t, answer.Body.String())
}

// Claude Code's resend of a request whose connection failed, the same bytes under the same run handle, joins the call
// that ran on: what streamed is replayed and the rest follows live as one well-formed Messages stream, one
// message_start and one text block, with no second provider call or record (§8.5's retries table; QD-1525, since
// ur-settings.json turns Claude Code's non-streaming fallback off). Once a caller had the answer whole, the same bytes
// again are a new call.
func TestMessagesCutCallResendJoinsOnce(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	turn := testGatewayStallingTurn("first ", "second")
	world.router.script(turn, &testGatewayTurn{text: []string{"a new call"}})
	world.serveAndLeave(world.caller, gatewayMessagesFront{}, testGatewayClaudeBody(true), nil, turn)
	joined := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		joined <- world.serveAs(context.Background(), world.caller, gatewayMessagesFront{}, testGatewayClaudeBody(true), nil)
	}()
	close(turn.release)
	var answer *httptest.ResponseRecorder
	select {
	case answer = <-joined:
	case <-time.After(testGatewayWait):
		t.Fatal("the join never ended")
	}
	if answer.Code != http.StatusOK || len(world.router.inferred()) != 1 {
		t.Fatalf("%d calls; the join's answer: %d %s", len(world.router.inferred()), answer.Code, answer.Body.String())
	}
	testGatewayMessagesConformance(t, answer.Body.String())
	text, starts, blocks := "", 0, 0
	for _, event := range testGatewayEvents(t, answer.Body.String()) {
		switch event.name {
		case "message_start":
			starts++
		case "content_block_start":
			blocks++
		case "content_block_delta":
			delta, _ := event.data["delta"].(map[string]any)
			piece, _ := delta["text"].(string)
			text += piece
		}
	}
	if text != "first second" || starts != 1 || blocks != 1 {
		t.Errorf("the joined stream: %q in %d blocks, %d message_starts: %s", text, blocks, starts, answer.Body.String())
	}
	if begins, _, _ := world.recorder.snapshot(); len(begins) != 1 {
		t.Errorf("a join recorded: %d begins", len(begins))
	}
	again := world.serveAs(context.Background(), world.caller, gatewayMessagesFront{}, testGatewayClaudeBody(true), nil)
	if len(world.router.inferred()) != 2 || !strings.Contains(again.Body.String(), "a new call") {
		t.Errorf("a resend after the whole answer arrived: %d calls, %s", len(world.router.inferred()), again.Body.String())
	}
}

// A synthetic PNG of width by height, gray.
func testGatewayPng(t *testing.T, width int, height int) []byte {
	t.Helper()
	picture := image.NewGray(image.Rect(0, 0, width, height))
	for i := range picture.Pix {
		picture.Pix[i] = byte(i % 251)
	}
	encoded := &bytes.Buffer{}
	if err := png.Encode(encoded, picture); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}

// The translation: the system text, a user's text, image and document text, an assistant's thinking, text and tool
// calls with their input in RFC 8785 form, tool results naming their calls before the user's next text; custom tools
// alone; tool_choice's four types; max_tokens and the sampling.
func TestMessagesTranslation(t *testing.T) {
	picture := base64.StdEncoding.EncodeToString(testGatewayPng(t, 4, 3))
	body := testGatewayMessagesBody(`[`+
		`{"role":"user","content":[{"type":"text","text":"look"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"`+picture+`"}},`+
		`{"type":"document","source":{"type":"text","media_type":"text/plain","data":"a synthetic note"}}]},`+
		`{"role":"assistant","content":[{"type":"thinking","thinking":"plan","signature":""},{"type":"text","text":"calling"},`+
		`{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"timeout":5,"command":"ls"}},{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}]},`+
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"main.go"},{"type":"tool_reference","tool_name":"Read"}]},`+
		`{"type":"tool_result","tool_use_id":"toolu_2","content":"error text","is_error":true},{"type":"text","text":"next"}]}]`,
		`"system":"synthetic system"`,
		`"tools":[{"name":"Bash","input_schema":{"type":"object"}},{"type":"custom","name":"Read","description":"reads","input_schema":{"type":"object"}},`+
			`{"type":"bash_20250124","name":"bash"},{"type":"code_execution_20250825","name":"code_execution"}]`,
		`"tool_choice":{"type":"tool","name":"Read","disable_parallel_tool_use":true}`,
		`"temperature":0.5`, `"top_p":0.9`, `"top_k":5`, `"stop_sequences":["END"]`)
	request, options, refusal := gatewayTranslateMessages([]byte(body))
	if refusal != nil {
		t.Fatal(refusal)
	}
	roles := []InferRole{}
	for _, message := range request.Messages {
		roles = append(roles, message.Role)
	}
	if !slices.Equal(roles, []InferRole{InferRoleSystem, InferRoleUser, InferRoleAssistant, InferRoleTool, InferRoleTool, InferRoleUser}) {
		encoded, _ := json.Marshal(request)
		t.Fatalf("the roles %v: %s", roles, encoded)
	}
	user, assistant := request.Messages[1], request.Messages[2]
	if len(user.Parts) != 3 || user.Parts[1].Kind != InferPartImage || user.Parts[1].MediaType != "image/png" || user.Parts[2].Text != "a synthetic note" {
		t.Errorf("the user's parts: %+v", user.Parts)
	}
	if assistant.Reasoning != "plan" || assistant.Text() != "calling" || len(assistant.ToolCalls) != 1 ||
		assistant.ToolCalls[0].Arguments != `{"command":"ls","timeout":5}` {
		t.Errorf("the assistant: %+v %+v", assistant, assistant.ToolCalls)
	}
	if request.Messages[3].ToolCallId != "toolu_1" || request.Messages[3].Text() != "main.go" || request.Messages[4].ToolCallId != "toolu_2" ||
		request.Messages[4].Text() != "error text" || request.Messages[5].Text() != "next" {
		t.Errorf("the tool results: %+v %+v %+v", request.Messages[3], request.Messages[4], request.Messages[5])
	}
	if len(request.Tools) != 2 || request.ToolChoice != "Read" || request.MaxOutput != 1024 || options.Stream ||
		request.Sampling == nil || *request.Sampling.Temperature != 0.5 || !slices.Equal(request.Sampling.Stops, []string{"END"}) {
		t.Errorf("the fields: %+v %+v", request, request.Sampling)
	}
	for choice, want := range map[string]string{`{"type":"auto"}`: "auto", `{"type":"any"}`: "required", `{"type":"none"}`: "none",
		`{"type":"tool","name":"bash"}`: "auto", `{"type":"a_future_type"}`: "auto"} {
		chosen, _, refusal := gatewayTranslateMessages([]byte(testGatewayMessagesBody(`[{"role":"user","content":"x"}]`,
			`"tools":[{"name":"Bash","input_schema":{"type":"object"}}]`, `"tool_choice":`+choice)))
		if refusal != nil || chosen.ToolChoice != want {
			t.Errorf("tool_choice %s: %q %v", choice, chosen.ToolChoice, refusal)
		}
	}
	for _, malformed := range []string{`[]`, `{"max_tokens":1,"messages":[{"role":"user","content":"x"}]}`, `{"model":"m","max_tokens":1,"messages":[]}`,
		`{"model":"m","max_tokens":-1,"messages":[{"role":"user","content":"x"}]}`, `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":7}]}`} {
		if _, _, refusal := gatewayTranslateMessages([]byte(malformed)); refusal == nil || refusal.Status != http.StatusBadRequest {
			t.Errorf("%s translated", malformed)
		}
	}
}

// The route refuses what the gateway cannot send, in Anthropic's words: an image by URL or by file, data that is not
// base64, a PDF document; and re-encodes an image past the input size, as Responses' route does.
func TestMessagesRouteRefusals(t *testing.T) {
	settings := DefaultGatewaySettings()
	block := func(content string) []byte {
		return []byte(testGatewayMessagesBody(`[{"role":"user","content":[` + content + `]}]`))
	}
	for _, each := range []struct {
		content string
		code    string
	}{
		{content: `{"type":"image","source":{"type":"url","url":"https://images.example/x.png"}}`, code: GatewayErrorCodeInvalidImage},
		{content: `{"type":"image","source":{"type":"file","file_id":"file_synthetic"}}`, code: GatewayErrorCodeUnsupportedParameter},
		{content: `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"not base64!"}}`, code: GatewayErrorCodeInvalidImage},
		{content: `{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}}`, code: GatewayErrorCodeUnsupportedParameter},
		{content: `{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"image","source":{"type":"url","url":"https://images.example/y.png"}}]}`, code: GatewayErrorCodeInvalidImage},
	} {
		_, refusal := gatewayRouteMessages(settings, block(each.content), nil)
		if refusal == nil || refusal.Code != each.code || refusal.Status != http.StatusBadRequest {
			t.Errorf("%s: %+v", each.content, refusal)
		}
	}
	large := testGatewayPng(t, 3200, 200)
	routed, refusal := gatewayRouteMessages(settings, block(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"`+
		base64.StdEncoding.EncodeToString(large)+`"}}`), nil)
	if refusal != nil {
		t.Fatal(refusal)
	}
	request, _, refusal := gatewayTranslateMessages(routed)
	if refusal != nil {
		t.Fatal(refusal)
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(request.Messages[0].Parts[0].Data))
	if err != nil || config.Width != settings.ImageMaxEdgePixelCount {
		t.Errorf("the image sent: %+v %v", config, err)
	}
	unchanged := block(`{"type":"text","text":"x"}`)
	if routed, refusal := gatewayRouteMessages(settings, unchanged, nil); refusal != nil || !bytes.Equal(routed, unchanged) {
		t.Errorf("a body nothing changed was not sent as it came")
	}
}

// The Messages renderer, rebuilding the body from the recorded form (each block an item, its message's first marked,
// the system text and tools in the system item, cache_control and signatures left out), gives the request the
// translation gave, so request_sha256 is what was sent.
func TestMessagesRendererMatchesTranslation(t *testing.T) {
	picture := base64.StdEncoding.EncodeToString(testGatewayPng(t, 2, 2))
	routed := []byte(testGatewayMessagesBody(`[`+
		`{"role":"user","content":[{"type":"text","text":"look","cache_control":{"type":"ephemeral"}},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"`+picture+`"}}]},`+
		`{"role":"assistant","content":[{"type":"thinking","thinking":"plan","signature":"urgw1.synthetic"},{"type":"text","text":"calling"},`+
		`{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"ls","timeout":5}}]},`+
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"main.go"}]},`+
		`{"role":"user","content":"again"}]`,
		`"system":[{"type":"text","text":"synthetic system","cache_control":{"type":"ephemeral"}}]`,
		`"tools":[{"name":"Bash","input_schema":{"type":"object","properties":{"command":{"type":"string"}}},"cache_control":{"type":"ephemeral"}}]`,
		`"stop_sequences":["END"]`, `"stream":true`))
	request, _, refusal := gatewayTranslateMessages(routed)
	if refusal != nil {
		t.Fatal(refusal)
	}
	items, err := sessionGatewayItemsOf(SessionGatewayApiMessages, routed)
	if err != nil {
		t.Fatal(err)
	}
	canonical := func(value any) []byte {
		t.Helper()
		encoded, _ := json.Marshal(value)
		canonical, err := CanonicalJson(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return canonical
	}
	context := &SessionRenderContext{Params: canonical(items.params)}
	if items.system != nil {
		context.System = []*SessionRenderItem{{Item: canonical(items.system)}}
	}
	for _, item := range items.input {
		context.Nodes = append(context.Nodes, &SessionRenderItem{Item: canonical(item)})
	}
	renderer, err := SessionRendererOf(GatewayRendererMessages)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := renderer.Render(context)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := SessionRequestSha256Of(request)
	got, _ := SessionRequestSha256Of(rendered)
	if want != got {
		a, _ := json.Marshal(request)
		b, _ := json.Marshal(rendered)
		t.Errorf("the render differs:\n%s\n%s", a, b)
	}
}

// The routes are on the gateway's mux behind the token: Claude Code's POST /v1/messages?beta=true with its x-api-key,
// and count_tokens; without a token, Anthropic's authentication_error.
func TestMessagesRoutesThroughTheMux(t *testing.T) {
	// Use the real grant store and mux in memory. The listener stays closed for the whole exchange.
	settings, clock := DefaultGatewaySettings(), newTestGatewayFrontClock()
	router := newTestGatewayRouter(t)
	network := &testGatewayFrontNetwork{
		testGatewayNetwork: newTestGatewayNetwork(t, settings, clock),
		router:             router,
		key:                bytes.Repeat([]byte{0x5a}, gatewayKeyByteCount),
	}
	grant, _, err := network.grants.Make(t.Context(), &GatewayGrantArgs{Harness: "claude", AgentLabel: "claude", AgentId: NewId()})
	if err != nil {
		t.Fatal(err)
	}
	handle := &GatewayRunHandle{Process: ProcessIdentity{Pid: 4343, StartMillis: 9}}
	token, _, err := network.grants.Mint(t.Context(), grant.GrantId, handle)
	if err != nil {
		t.Fatal(err)
	}
	server := NewGatewayServer(&GatewayServerArgs{
		StateDirectory: t.TempDir(),
		Settings:       settings,
		Clock:          clock,
		Processes:      &testGatewayProcessTable{},
		Listen: func(transport string, address string) (net.Listener, error) {
			t.Errorf("unexpected gateway listener on %s %s", transport, address)
			return nil, errors.New("in-process gateway has no listener")
		},
	})
	t.Cleanup(server.Close)
	server.SetHosts(&testGatewayHosts{networks: []GatewayHostedNetwork{{NetworkId: testNetworkId, Network: network}}})
	binder := &testGatewaySessionBinder{
		testGatewayBinder: &testGatewayBinder{union: &GatewayRunUnion{}},
		runs:              network.runs,
		sessionRunIds:     map[string]Id{},
	}
	server.SetRunBinder(binder)
	server.MountFronts(&GatewayFrontsArgs{
		Recorder: &testGatewayRecorder{order: &testGatewayOrder{}},
		Random:   &testGatewayCounter{},
	})
	router.script(&testGatewayTurn{text: []string{"through the mux"}})
	post := func(path string, body string, token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body))
		request.Header.Set("Anthropic-Version", "2023-06-01")
		request.Header.Set("Session-Id", "codex-session")
		request.Header.Set("X-Claude-Code-Session-Id", "claude-session")
		if token != "" {
			request.Header.Set("X-Api-Key", token)
		}
		recorder := httptest.NewRecorder()
		server.mux.ServeHTTP(recorder, request)
		return recorder
	}
	if answer := post("/v1/messages?beta=true", testGatewayClaudeBody(true), token); answer.Code != http.StatusOK ||
		!strings.Contains(answer.Body.String(), "through the mux") {
		t.Fatalf("messages: %d %s", answer.Code, answer.Body.String())
	}
	runId, ok := binder.sessionRunIds["claude-session"]
	if !ok || len(binder.sessionRunIds) != 1 {
		t.Fatalf("bound sessions: %v", binder.sessionRunIds)
	}
	run, err := network.runs.Get(runId)
	if err != nil || run.Harness != "claude" || !slices.Equal(run.SessionIds, []string{"claude-session"}) {
		t.Fatalf("bound run: %+v, %v", run, err)
	}
	calls := router.inferred()
	if len(calls) != 1 || calls[0].RunId == nil || *calls[0].RunId != runId || calls[0].Binding == nil ||
		calls[0].Binding.GrantId != grant.GrantId || calls[0].Binding.Handle != handle.Key() {
		t.Fatalf("router did not receive the bound Claude call: %+v", calls)
	}
	if answer := post("/v1/messages/count_tokens?beta=true", testGatewayMessagesBody(`[{"role":"user","content":"x"}]`), token); answer.Code != http.StatusOK ||
		!strings.Contains(answer.Body.String(), `"input_tokens":`) {
		t.Errorf("count_tokens: %d %s", answer.Code, answer.Body.String())
	}
	for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
		if answer := post(path, testGatewayClaudeBody(false), ""); answer.Code != http.StatusUnauthorized ||
			!strings.Contains(answer.Body.String(), `"type":"authentication_error"`) {
			t.Errorf("%s without a token: %d %s", path, answer.Code, answer.Body.String())
		}
	}
}

// GET /v1/models with anthropic-version answers Anthropic's shape, only what the grant admits, paged by limit,
// after_id and before_id with has_more, first_id and last_id; a limit out of range is refused in Anthropic's words, and
// so is a request without a token; without the header, OpenAI's shape stays.
func TestModelsAnthropicShape(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	catalog, err := NewInferCatalog([]*InferCatalogEntry{
		testInferRemoteEntry("chutes", "kimi-k3-tee", ComputeLabelAp, InferEffortHigh),
		testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortOff, InferEffortLow, InferEffortHigh),
		testInferSearchEntry("parallel", "search"),
	}, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.router.catalog = catalog
	world.caller.Grant.Models = []string{"engy-*"}
	type page struct {
		Data []struct {
			Type        string `json:"type"`
			Id          string `json:"id"`
			DisplayName string `json:"display_name"`
			CreatedAt   string `json:"created_at"`
		} `json:"data"`
		HasMore bool    `json:"has_more"`
		FirstId *string `json:"first_id"`
		LastId  *string `json:"last_id"`
	}
	list := func(query string) (*page, *httptest.ResponseRecorder) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/models"+query, nil)
		request.Header.Set("Anthropic-Version", "2023-06-01")
		recorder := httptest.NewRecorder()
		world.fronts.serveModels(recorder, request, world.caller)
		decoded := &page{}
		json.Unmarshal(recorder.Body.Bytes(), decoded)
		return decoded, recorder
	}
	ids := func(decoded *page) []string {
		names := []string{}
		for _, model := range decoded.Data {
			names = append(names, model.Id)
			if model.Type != "model" || model.DisplayName != model.Id || model.CreatedAt != "1970-01-01T00:00:00Z" {
				t.Errorf("an entry %+v", model)
			}
		}
		return names
	}
	all, answer := list("")
	if answer.Code != http.StatusOK || !slices.Equal(ids(all), []string{"engy-glm-5.2-off", "engy-glm-5.2-low", "engy-glm-5.2-high"}) || all.HasMore ||
		*all.FirstId != "engy-glm-5.2-off" || *all.LastId != "engy-glm-5.2-high" || strings.Contains(answer.Body.String(), `"object"`) {
		t.Errorf("the whole list: %d %s", answer.Code, answer.Body.String())
	}
	first, _ := list("?limit=1")
	second, _ := list("?limit=1&after_id=engy-glm-5.2-off")
	before, _ := list("?limit=1&before_id=engy-glm-5.2-high")
	unknown, _ := list("?after_id=no-such-model")
	if !slices.Equal(ids(first), []string{"engy-glm-5.2-off"}) || !first.HasMore || !slices.Equal(ids(second), []string{"engy-glm-5.2-low"}) || !second.HasMore ||
		!slices.Equal(ids(before), []string{"engy-glm-5.2-low"}) || !before.HasMore || len(unknown.Data) != 0 || unknown.FirstId != nil {
		t.Errorf("the pages: %v %v %v %v", ids(first), ids(second), ids(before), ids(unknown))
	}
	for _, query := range []string{"?limit=0", "?limit=1001", "?limit=many", "?after_id=a&before_id=b"} {
		if _, refused := list(query); refused.Code != http.StatusBadRequest || !strings.Contains(refused.Body.String(), `"type":"invalid_request_error"`) {
			t.Errorf("%s: %d %s", query, refused.Code, refused.Body.String())
		}
	}
	openAi := world.get((*GatewayFronts).serveModels, "/v1/models")
	if !strings.Contains(openAi.Body.String(), `"object":"list"`) || strings.Contains(openAi.Body.String(), "display_name") {
		t.Errorf("OpenAI's shape: %s", openAi.Body.String())
	}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/models", nil)
	request.Header.Set("Anthropic-Version", "2023-06-01")
	recorder := httptest.NewRecorder()
	world.server.mux.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized || !strings.Contains(recorder.Body.String(), `"type":"authentication_error"`) {
		t.Errorf("without a token: %d %s", recorder.Code, recorder.Body.String())
	}
}
