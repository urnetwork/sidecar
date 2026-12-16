//go:build !js && !ios && !android && !sdk_mobile_bind

// Gemini CLI's kind of FakeHarness (§16.7's row, as mcp's hook_gemini.go reads it): its payloads carry session_id,
// cwd, hook_event_name and transcript_path; its session starts with SessionStart's source alone and ends with
// SessionEnd's reason; its tool calls are BeforeTool and AfterTool with tool_name and tool_input, and no tool id.

package sidecartest

// `ur hook`'s argument for Gemini CLI, and its process's name.
const FakeHarnessGemini = "gemini"

// Registers Gemini CLI's kind.
func init() {
	registerFakeHarnessKind(FakeHarnessGemini, &fakeHarnessKind{
		payload:      fakeGeminiPayload,
		sessionStart: fakeSourceSessionStart,
		sessionEnd:   fakeReasonSessionEnd,
		toolPayload:  fakeGeminiToolPayload,
	})
}

// A Gemini CLI payload's common fields, its event's name among them.
func fakeGeminiPayload(payload map[string]any, sessionId string, cwd string, event string) {
	payload["session_id"] = sessionId
	payload["cwd"] = cwd
	payload["transcript_path"] = cwd + "/.transcripts/" + sessionId + ".jsonl"
	payload["hook_event_name"] = event
}

// A SessionStart naming its source alone, as Gemini CLI's and Antigravity's do.
func fakeSourceSessionStart(source string) (string, map[string]any) {
	return "SessionStart", map[string]any{"source": source}
}

// A Gemini CLI tool event's name and fields: BeforeTool before the tool runs, AfterTool after.
func fakeGeminiToolPayload(sessionId string, pre bool, toolName string, toolInput map[string]any) (string, map[string]any) {
	event := "AfterTool"
	if pre {
		event = "BeforeTool"
	}
	return event, map[string]any{"tool_name": toolName, "tool_input": toolInput}
}
