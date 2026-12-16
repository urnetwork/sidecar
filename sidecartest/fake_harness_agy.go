//go:build !js && !ios && !android && !sdk_mobile_bind

// Antigravity's kind of FakeHarness (§16.7's row and DESIGN-COMPUTE §7.12's names, as mcp's hook_agy.go reads them):
// its payloads carry conversationId, cwd, hookEventName, transcriptPath and modelName; its session starts with
// SessionStart's source; its tool calls are PreToolUse and PostToolUse with toolName and toolInput, and no tool id. It
// names no session end, so a test ends a turn with Stop and leaves the session to idle: SessionEnd sends an event the
// reading does not name, a missed event.

package sidecartest

// `ur hook`'s argument for Antigravity, and its process's name.
const FakeHarnessAgy = "agy"

// The model an Antigravity fixture's conversation runs on, synthetic.
const fakeAgyModel = "fixture-model"

// Registers Antigravity's kind. It names no session end: its SessionEnd is a missed event.
func init() {
	registerFakeHarnessKind(FakeHarnessAgy, &fakeHarnessKind{
		payload:      fakeAgyPayload,
		sessionStart: fakeSourceSessionStart,
		sessionEnd:   fakeReasonSessionEnd,
		toolPayload:  fakeAgyToolPayload,
	})
}

// An Antigravity payload's common fields, its event's name among them.
func fakeAgyPayload(payload map[string]any, sessionId string, cwd string, event string) {
	payload["conversationId"] = sessionId
	payload["cwd"] = cwd
	payload["transcriptPath"] = cwd + "/.transcripts/" + sessionId + ".jsonl"
	payload["modelName"] = fakeAgyModel
	payload["hookEventName"] = event
}

// An Antigravity tool event's name and fields: PreToolUse before the tool runs, PostToolUse after.
func fakeAgyToolPayload(sessionId string, pre bool, toolName string, toolInput map[string]any) (string, map[string]any) {
	event := "PostToolUse"
	if pre {
		event = "PreToolUse"
	}
	return event, map[string]any{"toolName": toolName, "toolInput": toolInput}
}
