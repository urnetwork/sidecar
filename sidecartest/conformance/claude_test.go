// Exercises the Messages profile against independently planted wire responses and checks the pinned request shapes.
package conformance

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

// A stream must complete both terminal events, close each correctly indexed block, and use a Messages ping.
func TestClaudeCodeProfileRejectsMalformedStreams(t *testing.T) {
	event := func(name, data string) *SseEvent { return &SseEvent{Event: name, Data: []byte(data)} }
	valid := []*SseEvent{
		event("message_start", `{"type":"message_start","message":{"id":"msg_fixture","type":"message","role":"assistant","model":"local-fixture-off","content":[],"stop_reason":null,"usage":{"input_tokens":4,"output_tokens":0}}}`),
		event("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`),
		event("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Fixture answer"}}`),
		event("ping", `{"type":"ping"}`),
		event("content_block_stop", `{"type":"content_block_stop","index":0}`),
		event("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}`),
		event("message_stop", `{"type":"message_stop"}`),
	}
	replace := func(index int, replacement ...*SseEvent) []*SseEvent {
		return slices.Replace(slices.Clone(valid), index, index+1, replacement...)
	}
	const body = `{"model":"local-fixture-off","stream":true}`
	profile := ProfileOf(HarnessClaudeCode)
	for _, test := range []struct {
		name, wantFailure string
		events            []*SseEvent
	}{
		{name: "complete", events: valid},
		{name: "missing stop", wantFailure: "without message_stop", events: valid[:6]},
		{name: "missing delta", wantFailure: "missing message_delta", events: replace(5)},
		{name: "ping comment only", wantFailure: "no ping event", events: replace(3)},
		{name: "delta outside its block", wantFailure: "no matching open block", events: replace(2,
			event("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Fixture answer"}}`))},
		{name: "fractional token count", wantFailure: "integer usage.output_tokens", events: replace(5,
			event("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1.5}}`))},
		{name: "empty thinking block", wantFailure: "empty thinking", events: replace(1,
			event("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":"opaque-fixture"}}`))},
		{name: "event after stop", wantFailure: "follows the terminal", events: append(slices.Clone(valid), valid[3])},
	} {
		request := &TranscriptRequest{Expect: &TranscriptExpect{Status: http.StatusOK, Output: []string{"text"}, Ping: true, StopReason: "end_turn"}}
		answer := &Answer{Status: http.StatusOK, Header: http.Header{"Content-Type": {"text/event-stream"}}, Events: test.events, CommentCount: 1}
		checked := profile.Check(request, []byte(body), answer)
		if test.wantFailure == "" {
			if len(checked.Failures) != 0 || checked.ResponseId != "msg_fixture" {
				t.Errorf("%s: valid stream failed: %+v", test.name, checked)
			}
		} else if !strings.Contains(strings.Join(checked.Failures, "\n"), test.wantFailure) {
			t.Errorf("%s: want %q in %v", test.name, test.wantFailure, checked.Failures)
		}
	}
}

// Token count replies carry the integer the caller consumes. A Messages error carries Anthropic's error type.
func TestClaudeCodeTokenCountAndErrorProfile(t *testing.T) {
	profile := ProfileOf(HarnessClaudeCode)
	request := &TranscriptRequest{Path: claudeCountTokensPath, Expect: &TranscriptExpect{Status: http.StatusOK}}
	for _, test := range []struct {
		body string
		pass bool
	}{
		{body: `{"input_tokens":24}`, pass: true},
		{body: `{"input_tokens":0}`},
		{body: `{"input_tokens":-1}`},
		{body: `{"input_tokens":2.5}`},
		{body: `{"input_tokens":"24"}`},
		{body: `{"output_tokens":24}`},
	} {
		answer := &Answer{Status: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(test.body)}
		got := profile.Check(request, []byte(`{"model":"local-fixture-off"}`), answer)
		if (len(got.Failures) == 0) != test.pass {
			t.Errorf("count %s: got %v, want pass=%v", test.body, got.Failures, test.pass)
		}
	}
	request.Expect = &TranscriptExpect{Status: http.StatusBadRequest, ErrorCode: "invalid_request_error"}
	for _, test := range []struct {
		body string
		pass bool
	}{
		{body: `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 32 tokens > 16 maximum"}}`, pass: true},
		{body: `{"error":{"type":"invalid_request_error","message":"prompt exceeds limit","code":"context_length_exceeded"}}`},
		{body: `{"type":"error","error":{"type":"overloaded_error","message":"try later"}}`},
		{body: `{"type":"error","error":{"type":"invalid_request_error"}}`},
	} {
		answer := &Answer{Status: http.StatusBadRequest, Body: []byte(test.body)}
		got := profile.Check(request, []byte(`{"model":"local-fixture-off"}`), answer)
		if (len(got.Failures) == 0) != test.pass {
			t.Errorf("error %s: got %v, want pass=%v", test.body, got.Failures, test.pass)
		}
	}
}

// The result must reference the hosted call and report zero usage.
func TestClaudeCodeProfileRejectsUnlinkedOrChargedSearch(t *testing.T) {
	const body = `{"model":"local-fixture-off","tools":[{"type":"web_search_20250305","name":"web_search"}]}`
	const valid = `{"id":"msg_fixture","type":"message","role":"assistant","model":"local-fixture-off","content":[{"type":"server_tool_use","name":"web_search","id":"srvtoolu_fixture","input":{}},{"type":"web_search_tool_result","tool_use_id":"srvtoolu_fixture","content":{"type":"web_search_tool_result_error","error_code":"unavailable"}}],"stop_reason":"end_turn","usage":{"input_tokens":0,"output_tokens":0,"server_tool_use":{"web_search_requests":0}}}`
	request := &TranscriptRequest{Expect: &TranscriptExpect{
		Status: http.StatusOK, Output: []string{"server_tool_use", "web_search_tool_result"}, StopReason: "end_turn", HostedSearchError: "unavailable",
	}}
	for _, test := range []struct {
		response, wantFailure string
	}{
		{response: valid},
		{response: strings.Replace(valid, `"tool_use_id":"srvtoolu_fixture"`, `"tool_use_id":"srvtoolu_other"`, 1), wantFailure: "must answer the hosted search"},
		{response: strings.Replace(valid, `"web_search_requests":0`, `"web_search_requests":1`, 1), wantFailure: "nonzero usage"},
		{response: strings.Replace(valid, `"unavailable"`, `"overloaded"`, 1), wantFailure: "must answer the hosted search"},
	} {
		answer := &Answer{Status: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(test.response)}
		checked := ProfileOf(HarnessClaudeCode).Check(request, []byte(body), answer)
		failures := strings.Join(checked.Failures, "\n")
		if test.wantFailure == "" && failures != "" || !strings.Contains(failures, test.wantFailure) {
			t.Errorf("search response %s: got %v, want %q", test.response, checked.Failures, test.wantFailure)
		}
	}
}

// Prevents accidental removal of the compatibility fields and routes that the pinned replay covers.
func TestClaudeCodeTranscriptCoversPinnedWireShapes(t *testing.T) {
	transcripts, err := LoadTranscripts("testdata", HarnessClaudeCode)
	if err != nil {
		t.Fatal(err)
	}
	current := TranscriptOfRole(transcripts, TranscriptRoleCurrent)
	if current == nil || current.Manifest.Path != claudeMessagesPath || current.Manifest.AuthHeader != "x-api-key" ||
		current.Manifest.SessionHeader != "X-Claude-Code-Session-Id" || current.Manifest.Headers["Anthropic-Version"] == "" {
		t.Fatalf("Claude Code's current pin lacks the beta endpoint, credential or session header: %v", current)
	}
	var stream, count, search bool
	for _, session := range current.Sessions {
		for _, request := range session.Requests {
			body := decodeObject(request.Body)
			switch {
			case request.Expect.Ping:
				stream = true
				if request.Model == nil || request.Path != "" || body["stream"] != true || stringOf(objectOf(body, "thinking"), "type") != "adaptive" {
					t.Errorf("%s must exercise adaptive options on a streamed model turn", request.Name)
				}
				for _, field := range []string{"output_config", "context_management", "cache_control", "defer_loading", "strict", `"role": "system"`} {
					if !strings.Contains(string(request.Body), field) {
						t.Errorf("%s leaves out %s", request.Name, field)
					}
				}
			case request.Path == claudeCountTokensPath:
				count = true
				if request.Model != nil || body["stream"] != nil {
					t.Errorf("%s must be a token count without inference", request.Name)
				}
			case request.Expect.HostedSearchError != "":
				search = true
				if request.Model != nil || body["stream"] != true || request.Expect.HostedSearchError != "unavailable" ||
					!strings.Contains(string(request.Body), `"web_search_20250305"`) || stringOf(objectOf(body, "tool_choice"), "name") != "web_search" {
					t.Errorf("%s must force the hosted server tool in a local side request", request.Name)
				}
			}
		}
	}
	if !stream || !count || !search {
		t.Errorf("the Claude Code pin must cover a paused stream, a token count and hosted search")
	}
}
