package harnessbench

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// A baseline request with the given operations and history, over tools a strict schema has to change.
func testBaselineRequest(operations BaselineOperations, messages ...BaselineMessage) BaselineRequest {
	request := BaselineRequest{Operations: operations, Api: DefaultBaselineApiSettings()}
	request.Messages = BaselineMessages{Model: "fixture-opus-5-5", MaxTokens: 8192, Stream: true, Messages: messages, Tools: []BaselineTool{
		{Name: "ur", InputSchema: json.RawMessage(`{"type":"object","properties":{"maximum":{"type":"string"},"why":{"type":"string","description":"Say why","minLength":1,"maxLength":300},"at":{"type":"array","maxItems":3,"items":{"type":"object","properties":{"line":{"type":"integer","minimum":1}}}},` +
			`"fields":{"type":"object","additionalProperties":{"type":"string"}},"answer":{"type":"object","description":"Any shape"}}}`), Strict: true},
		{Name: "web_fetch", InputSchema: json.RawMessage(`{"type":"object"}`), Strict: true, Deferred: true},
	}}
	request.Messages.OutputConfig.Effort, request.Messages.Thinking.Type, request.Messages.ToolChoice.Type = "low", "adaptive", "auto"
	return request
}

// The body holds what the API takes: closed schemas without limits, which their descriptions keep, and without the
// properties only an open one could say, tool search up front over the deferred tools, and each context edit with its beta. A compaction block in the history keeps its beta.
func TestBaselineWireForm(t *testing.T) {
	user := BaselineMessage{Role: "user", Content: json.RawMessage(`[{"type":"text","text":"Run the checks."}]`)}
	compacted := BaselineMessage{Role: "assistant", Content: json.RawMessage(`[{"type":"compaction","content":"So far."}]`)}
	for _, trial := range []struct {
		request BaselineRequest
		betas   string
		edits   []string
	}{
		{request: testBaselineRequest(BaselineOperations{ToolSearch: true}, user)},
		{request: testBaselineRequest(BaselineOperations{ToolSearch: true, ClearOldResults: true, Compact: true}, user),
			betas: "context-management-2025-06-27,compact-2026-01-12", edits: []string{"clear_tool_uses_20250919", "compact_20260112"}},
		{request: testBaselineRequest(BaselineOperations{ToolSearch: true}, user, compacted, user), betas: "compact-2026-01-12"},
	} {
		wire, header, err := trial.request.Wire()
		if err != nil {
			t.Fatal(err)
		}
		if header.Get("Anthropic-Beta") != trial.betas || header.Get("Anthropic-Version") != "2023-06-01" {
			t.Fatalf("headers %v, want the betas %q", header, trial.betas)
		}
		body := struct {
			BaselineMessages
			Tools             []map[string]any `json:"tools"`
			ContextManagement struct {
				Edits []baselineEdit `json:"edits"`
			} `json:"context_management"`
		}{}
		if err := json.Unmarshal(wire, &body); err != nil {
			t.Fatal(err)
		}
		edits := []string{}
		for _, edit := range body.ContextManagement.Edits {
			edits = append(edits, edit.Type)
		}
		if !slices.Equal(edits, trial.edits) || body.OutputConfig.Effort != "low" || len(body.Messages) != len(trial.request.Messages.Messages) {
			t.Fatalf("the body asks for the edits %v: %s", edits, wire)
		}
		if len(body.Tools) != 3 || body.Tools[0]["type"] != "tool_search_tool_bm25_20251119" || body.Tools[0]["defer_loading"] != nil || body.Tools[2]["defer_loading"] != true {
			t.Fatalf("the body's tools: %s", wire)
		}
		want := map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
			"maximum": map[string]any{"type": "string"},
			"why":     map[string]any{"type": "string", "description": "Say why (minLength 1, maxLength 300)"},
			"at": map[string]any{"type": "array", "description": "(maxItems 3)", "items": map[string]any{"type": "object", "additionalProperties": false,
				"properties": map[string]any{"line": map[string]any{"type": "integer", "description": "(minimum 1)"}}}},
		}}
		if !reflect.DeepEqual(body.Tools[1]["input_schema"], want) {
			t.Fatalf("a strict tool's schema: %v", body.Tools[1]["input_schema"])
		}
	}
	for _, schema := range []string{`{"type":"object","additionalProperties":true}`, `{"type":"object","properties":{"fields":{"type":"object"}},"required":["fields"]}`} {
		open := testBaselineRequest(BaselineOperations{})
		open.Messages.Tools[0].InputSchema = json.RawMessage(schema)
		if _, _, err := open.Wire(); err == nil {
			t.Fatalf("a tool that takes any property was sent as a strict one: %s", schema)
		}
	}
}

// A stream's blocks come back whole, to be sent again, and one that can't be read whole is an error.
func TestBaselineReplyStream(t *testing.T) {
	const start = `event: message_start
data: {"type":"message_start","message":{"model":"fixture-opus-5-5","usage":{"input_tokens":40,"cache_read_input_tokens":7,"output_tokens":1}}}

`
	const stop = `event: message_stop
data: {"type":"message_stop"}

`
	block := func(events ...string) string {
		return "data: " + strings.Join(events, "\n\ndata: ") + "\n\n"
	}
	whole := start + block(
		`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Look <first>"}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"signed"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"r","name":"ur","input":{}}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\":"}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\"help\"}"}}`,
		`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"s","name":"ls","input":{}}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":""}}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":90}}`)
	reply, err := DecodeBaselineReply(strings.NewReader(whole+stop), DefaultBaselineApiSettings())
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(reply.Content, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`[{"type":"thinking","thinking":"Look <first>","signature":"signed"},{"type":"tool_use","id":"r","name":"ur","input":{"command":"help"}},`+
		`{"type":"tool_use","id":"s","name":"ls","input":{}}]`), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) || reply.StopReason != "tool_use" || reply.Usage != (BaselineUsage{InputTokens: 40, CacheReadTokens: 7, OutputTokens: 90}) {
		t.Fatalf("the reply %+v holds %s", reply, reply.Content)
	}
	refused, err := DecodeBaselineReply(strings.NewReader(start+block(`{"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber"}}}`)+stop), DefaultBaselineApiSettings())
	if err != nil || refused.StopReason != "refusal" || refused.Category != "cyber" || len(refused.Content) != 0 {
		t.Fatalf("the refusal %+v: %v", refused, err)
	}
	for name, stream := range map[string]string{
		"cut":     whole,
		"unknown": start + block(`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`, `{"type":"content_block_delta","index":0,"delta":{"type":"later_delta"}}`) + stop,
		"failed":  start + block(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`) + stop,
		"orphan":  start + block(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"x"}}`) + stop,
	} {
		if reply, err := DecodeBaselineReply(strings.NewReader(stream), DefaultBaselineApiSettings()); err == nil {
			t.Fatalf("the %s stream reads as %+v", name, reply)
		}
	}
}
