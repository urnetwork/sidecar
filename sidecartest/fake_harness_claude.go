//go:build !js && !ios && !android && !sdk_mobile_bind

// Claude Code's kind of FakeHarness, whose shape Codex's shares (fake_harness_codex.go): its payloads carry
// session_id, cwd, transcript_path, permission_mode and hook_event_name; its session starts with SessionStart's source
// and model and ends with SessionEnd's reason; its tool calls are PreToolUse and PostToolUse with tool_name,
// tool_input and tool_use_id.

package sidecartest

// `ur hook`'s argument for Claude Code, and its process's name.
const FakeHarnessClaudeCode = "claude"

// Registers Claude Code's kind.
func init() {
	registerFakeHarnessKind(FakeHarnessClaudeCode, fakeClaudeShape())
}

// The kind Claude Code's and Codex's payloads share.
func fakeClaudeShape() *fakeHarnessKind {
	return &fakeHarnessKind{
		payload:      fakeClaudePayload,
		sessionStart: fakeModelSessionStart,
		sessionEnd:   fakeReasonSessionEnd,
		toolPayload:  fakeClaudeToolPayload,
	}
}

// A Claude Code payload's common fields, its event's name among them.
func fakeClaudePayload(payload map[string]any, sessionId string, cwd string, event string) {
	payload["session_id"] = sessionId
	payload["cwd"] = cwd
	payload["transcript_path"] = cwd + "/.transcripts/" + sessionId + ".jsonl"
	payload["permission_mode"] = "default"
	payload["hook_event_name"] = event
}

// A SessionStart naming its source and the fixture's model, as Claude Code's, Codex's and Cursor's do.
func fakeModelSessionStart(source string) (string, map[string]any) {
	return "SessionStart", map[string]any{"source": source, "model": "test-model"}
}

// A SessionEnd naming its reason.
func fakeReasonSessionEnd(reason string) (string, map[string]any) {
	return "SessionEnd", map[string]any{"reason": reason}
}

// A Claude Code tool event's name and fields: PreToolUse before the tool runs, PostToolUse after, its id the
// session's.
func fakeClaudeToolPayload(sessionId string, pre bool, toolName string, toolInput map[string]any) (string, map[string]any) {
	event := "PostToolUse"
	if pre {
		event = "PreToolUse"
	}
	return event, map[string]any{
		"tool_name":   toolName,
		"tool_input":  toolInput,
		"tool_use_id": "toolu_" + sessionId,
	}
}
