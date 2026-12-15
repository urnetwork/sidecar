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

// A Copilot CLI payload's common fields; hookEventName is the caller's.
func fakeCopilotPayload(payload map[string]any, sessionId string, cwd string) {
	payload["sessionId"] = sessionId
	payload["cwd"] = cwd
	payload["timestamp"] = fakeCopilotTimestampMillis
}

// A Copilot CLI tool event's name and fields: preToolUse before the tool runs, postToolUse after.
func fakeCopilotToolPayload(pre bool, toolName string, toolArgs map[string]any) (string, map[string]any) {
	if pre {
		return "preToolUse", map[string]any{"toolName": toolName, "toolArgs": toolArgs}
	}
	return "postToolUse", map[string]any{
		"toolName":   toolName,
		"toolArgs":   toolArgs,
		"toolResult": map[string]any{"resultType": "success"},
	}
}
