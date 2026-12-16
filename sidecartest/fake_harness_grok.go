//go:build !js && !ios && !android && !sdk_mobile_bind

// Grok Build's kind of FakeHarness, Cursor's hooks: its payloads carry conversation_id, generation_id,
// workspace_roots, a null transcript_path and hook_event_name; its session starts with SessionStart's source and model
// and ends with stop's status; its tool calls are beforeMCPExecution and afterMCPExecution for ur's tools, the shell
// events for Bash and afterFileEdit for any other.

package sidecartest

import (
	"encoding/json"
	"strings"
)

// `ur hook`'s argument for Grok Build, and its process's name.
const FakeHarnessGrok = "grok"

// The delegated ingest fixture still uses this source name for Grok Build.
const FakeHarnessCursor = FakeHarnessGrok

// Registers Grok Build's kind.
func init() {
	registerFakeHarnessKind(FakeHarnessGrok, &fakeHarnessKind{
		payload:      fakeGrokPayload,
		sessionStart: fakeModelSessionStart,
		sessionEnd:   fakeGrokSessionEnd,
		toolPayload:  fakeGrokToolPayload,
	})
}

// A Cursor payload's common fields, its event's name among them.
func fakeGrokPayload(payload map[string]any, sessionId string, cwd string, event string) {
	payload["conversation_id"] = sessionId
	payload["generation_id"] = "generation-" + sessionId
	payload["workspace_roots"] = []string{cwd}
	payload["transcript_path"] = nil
	payload["hook_event_name"] = event
}

// A session's end: Cursor's stop with its status.
func fakeGrokSessionEnd(reason string) (string, map[string]any) {
	return "stop", map[string]any{"status": reason}
}

// A Cursor tool event's name and fields: an MCP tool of ur's (mcp__ur__<tool>) as beforeMCPExecution or
// afterMCPExecution, its input as JSON text; Bash as beforeShellExecution or afterShellExecution, its command alone;
// any other tool as afterFileEdit, its file_path alone.
func fakeGrokToolPayload(sessionId string, pre bool, toolName string, toolInput map[string]any) (string, map[string]any) {
	if tool, ok := strings.CutPrefix(toolName, "mcp__ur__"); ok {
		event := "afterMCPExecution"
		if pre {
			event = "beforeMCPExecution"
		}
		encodedInput, _ := json.Marshal(toolInput)
		return event, map[string]any{
			"tool_name":  tool,
			"tool_input": string(encodedInput),
			"command":    "/tmp/sidecartest/bin/ur mcp",
		}
	}
	if toolName == "Bash" {
		event := "afterShellExecution"
		if pre {
			event = "beforeShellExecution"
		}
		return event, map[string]any{"command": toolInput["command"]}
	}
	return "afterFileEdit", map[string]any{"file_path": toolInput["file_path"]}
}
