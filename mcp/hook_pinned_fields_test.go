//go:build !js && !ios && !android && !sdk_mobile_bind

// The fields that the pinned releases of Claude Code and Codex send with each event, as the releases themselves sent
// them in a closed container (sidecartest/conformance/ATTACHED.md). Every value is made up.

package mcp

import (
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Each release's events, whole. A payload that gains one more field is drift again.
func TestPinnedReleasesHookFieldsAreNoDrift(t *testing.T) {
	for harness, events := range map[string][]string{
		"claude": {
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","hook_event_name":"SessionStart","source":"startup","model":"claude-opus-5-5"}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","prompt_id":"p","permission_mode":"auto","hook_event_name":"UserPromptSubmit","prompt":"hello"}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","scratchpad_dir":"/s","prompt_id":"p","permission_mode":"auto","effort":{"level":"high"},"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"u"}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","prompt_id":"p","permission_mode":"auto","effort":{"level":"high"},"hook_event_name":"PreToolUse","tool_name":"mcp__ur__status","tool_input":{},"tool_use_id":"u","mcp_server":{"name":"ur","source":"user"}}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","prompt_id":"p","permission_mode":"auto","effort":{"level":"high"},"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":""},"tool_use_id":"u","duration_ms":12}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","prompt_id":"p","permission_mode":"default","effort":{"level":"high"},"hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"ls"},"permission_suggestions":[]}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","prompt_id":"p","permission_mode":"auto","effort":{"level":"high"},"hook_event_name":"Stop","stop_hook_active":false,"last_assistant_message":"done","background_tasks":[],"session_crons":[]}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","prompt_id":"p","permission_mode":"auto","agent_id":"a","agent_type":"Explore","effort":{"level":"high"},"hook_event_name":"SubagentStop","stop_hook_active":false,"agent_transcript_path":"/a","last_assistant_message":"done","background_tasks":[],"session_crons":[]}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","prompt_id":"p","hook_event_name":"SessionEnd","reason":"prompt_input_exit"}`,
		},
		"codex": {
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","hook_event_name":"SessionStart","model":"m","permission_mode":"default","source":"startup"}`,
			`{"session_id":"s","turn_id":"u","transcript_path":"/t","cwd":"/w","hook_event_name":"UserPromptSubmit","model":"m","permission_mode":"default","prompt":"hello"}`,
			`{"session_id":"s","turn_id":"u","agent_id":"a","agent_type":"worker","transcript_path":"/t","cwd":"/w","hook_event_name":"PreToolUse","model":"m","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"c"}`,
			`{"session_id":"s","turn_id":"u","transcript_path":"/t","cwd":"/w","hook_event_name":"PostToolUse","model":"m","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":"","tool_use_id":"c"}`,
			`{"session_id":"s","turn_id":"u","transcript_path":"/t","cwd":"/w","hook_event_name":"PermissionRequest","model":"m","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"ls"}}`,
			`{"kind":"sampling","request_id":"r","attempt_number":1,"session_id":"s","thread_id":"s","turn_id":"u","cwd":"/w","transcript_path":"/t","model":"m","hook_event_name":"PostModelRequest","status":"completed","error":null,"token_usage":null,"response_id":"resp"}`,
			`{"session_id":"s","turn_id":"u","transcript_path":"/t","cwd":"/w","hook_event_name":"Stop","model":"m","permission_mode":"default","stop_hook_active":false,"last_assistant_message":"done"}`,
			`{"session_id":"s","transcript_path":"/t","cwd":"/w","hook_event_name":"SessionEnd","reason":"exit"}`,
		},
	} {
		adapter, ok := HookAdapterFor(harness)
		if !ok {
			t.Fatal(harness, "has no hook reader")
		}
		for _, payload := range events {
			event, err := adapter.Parse([]byte(payload), sidecar.DefaultSidecarSettings().Ingest)
			if err != nil {
				t.Fatal(harness, err, payload)
			}
			if event.Unknown || event.Drifted || event.SessionId != "s" {
				t.Errorf("%s's own %s reads as unknown %v, drifted %v", harness, event.HarnessEvent, event.Unknown, event.Drifted)
			}
			fields := map[string]any{}
			if err := json.Unmarshal([]byte(payload), &fields); err != nil {
				t.Fatal(err)
			}
			fields["another_field"] = "x"
			more, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if event, err := adapter.Parse(more, sidecar.DefaultSidecarSettings().Ingest); err != nil || !event.Drifted {
				t.Errorf("%s's %s with a field that nobody pinned is no drift (%v)", harness, event.HarnessEvent, err)
			}
		}
	}
}

// Codex 0.172.0 counts a call in token_usage and names it as its provider does, which is how the gateway knows it.
func TestCodexModelCallReadsThePinnedRelease(t *testing.T) {
	call, ok := codexModelCall([]byte(`{"kind":"sampling","request_id":"generation","attempt_number":2,"session_id":"s","thread_id":"s","turn_id":"u","cwd":"/w","transcript_path":"/t",
		"model":"m","hook_event_name":"PostModelRequest","status":"completed","error":null,"response_id":"resp_1",
		"token_usage":{"input_tokens":300,"cached_input_tokens":200,"cache_write_input_tokens":7,"output_tokens":40,"reasoning_output_tokens":9,"total_tokens":340}}`))
	if !ok || call.requestId != "resp_1" || call.inputTokens != 300 || call.outputTokens != 40 || call.cacheReadTokens != 200 || call.cacheWrite != 7 {
		t.Fatalf("read %+v (%v)", call, ok)
	}
	// an attempt that failed names no answer and counts nothing
	call, ok = codexModelCall([]byte(`{"request_id":"generation","model":"m","status":"failed","error":"refused","response_id":null,"token_usage":null}`))
	if !ok || call.requestId != "generation" || call.inputTokens != 0 || call.outputTokens != 0 {
		t.Fatalf("read %+v (%v)", call, ok)
	}
}
