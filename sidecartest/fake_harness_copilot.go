//go:build !js && !ios && !android && !sdk_mobile_bind

// Copilot CLI's kind of FakeHarness (§16.7's row, as mcp's hook_copilot.go reads it): its payloads carry sessionId,
// hookEventName, cwd and timestamp, and no transcript, which §16.7 documents none of; its session starts with
// sessionStart's source and ends with sessionEnd's reason; its tool calls are preToolUse and postToolUse with toolName
// and toolArgs, and no tool id.

package sidecartest

// `ur hook`'s argument for Copilot CLI, and its process's name.
const FakeHarnessCopilot = "copilot"

// The synthetic time every Copilot CLI payload names, in Unix milliseconds.
const fakeCopilotTimestampMillis = 1798761600000

// Registers Copilot CLI's kind.
func init() {
	registerFakeHarnessKind(FakeHarnessCopilot, &fakeHarnessKind{
		payload:      fakeCopilotPayload,
		sessionStart: fakeCopilotSessionStart,
		sessionEnd:   fakeCopilotSessionEnd,
		toolPayload:  fakeCopilotToolPayload,
	})
}

// A Copilot CLI payload's common fields, its event's name among them.
func fakeCopilotPayload(payload map[string]any, sessionId string, cwd string, event string) {
	payload["sessionId"] = sessionId
	payload["cwd"] = cwd
	payload["timestamp"] = fakeCopilotTimestampMillis
	payload["hookEventName"] = event
}

// A session's start: sessionStart with its source, naming no model.
func fakeCopilotSessionStart(source string) (string, map[string]any) {
	return "sessionStart", map[string]any{"source": source}
}

// A session's end: sessionEnd with its reason.
func fakeCopilotSessionEnd(reason string) (string, map[string]any) {
	return "sessionEnd", map[string]any{"reason": reason}
}

// A Copilot CLI tool event's name and fields: preToolUse before the tool runs, postToolUse after.
func fakeCopilotToolPayload(sessionId string, pre bool, toolName string, toolArgs map[string]any) (string, map[string]any) {
	if pre {
		return "preToolUse", map[string]any{"toolName": toolName, "toolArgs": toolArgs}
	}
	return "postToolUse", map[string]any{
		"toolName":   toolName,
		"toolArgs":   toolArgs,
		"toolResult": map[string]any{"resultType": "success"},
	}
}
