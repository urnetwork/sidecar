//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Grok Build (formerly Cursor) uses Cursor's hook payloads (§16.7's table; https://cursor.com/docs/agent/hooks, read 2026-11-03 and 2026-11-05):
// ~/.cursor/hooks.json version 1, one JSON object on stdin with conversation_id, generation_id, hook_event_name,
// workspace_roots and transcript_path (null when transcripts are off), and the event's own fields: beforeMCPExecution's
// and afterMCPExecution's tool_name, tool_input and the server's command or url, afterShellExecution's command, and
// afterFileEdit's file_path and edits. The conversation is the session. Version 1.
//
// Cursor reports no session's start, so a conversation's first event opens its run, which inherits its harness
// process's taint (plan-MCP-taint-new-session). An event this version does not name reads other, Unknown, and a field
// outside its event's schema below is drift (MCP-M3-28). beforeMCPExecution answers `ask` for ur's outward tools from the
// catalog built into this binary, so the answer needs no daemon (GrokHookAnswer).

package mcp

import (
	"encoding/json"
	"path"
	"strings"
	"sync/atomic"

	"github.com/urnetwork/sidecar"
)

// `ur hook`'s argument for Grok Build.
const grokHookHarness = "grok"

// The independently held Gateway planner and its fixture still use this source name.
const cursorHookHarness = grokHookHarness

// The MCP server name ur installs as, and the binary it runs (§16.7, §4.10).
const (
	urMcpServerName = "ur"
	urBinaryName    = "ur"
)

// Registers Grok Build: its hook parser, its local permission answer and its install.
func init() {
	registerMcpHarness(mcpHarness{
		name:       "Grok Build (formerly Cursor)",
		hook:       &grokHookAdapter{},
		hookAnswer: GrokHookAnswer,
		install:    &grokInstallAdapter{},
		ownModels:  "the models of its cloud",
		// Cursor names no permission mode: there the ask ur hook answered is the prompt
		evidenceEvent:    "beforeMCPExecution",
		evidenceByAnswer: true,
		restoreBefore:    grokRestoreBefore,
		versionField:     grokVersionField,
		toolInputOutput:  grokToolInputOutput,
		telemetryNone:    "Cursor's compatible setup documents no OpenTelemetry exporter setting, so Grok Build's model calls are not recorded",
		gatewayRefusal:   "Cursor calls custom endpoints from its own cloud, which cannot reach the gateway on this device's loopback; publishing the gateway would show Cursor's servers every prompt (Q-GW-2), so Cursor keeps its own models",
		failClosedNote:   harnessFailClosedStops,
		otlpNames:        []string{"cursor", "grok"},
	})
}

// Cursor's payload field for its own version.
const grokVersionField = "cursor_version"

// A tool event's input and output: Cursor's tool_input, else its command, and its result, else its output, each as
// JSON or text.
func grokToolInputOutput(payload []byte) ([]byte, []byte) {
	raw := json.RawMessage(payload)
	input := hookObjectRaw(raw, "tool_input")
	if input == nil {
		if command := hookObjectRaw(raw, "command"); command != nil {
			input = command
		}
	}
	output := hookObjectRaw(raw, "result")
	if output == nil {
		output = hookObjectRaw(raw, "output")
	}
	return ingestValueText(input), ingestValueText(output)
}

// A file's bytes before an afterFileEdit, its edits reversed on the bytes after (restoreCursorReverse): Cursor names no
// call before it runs, so nothing holds its paths.
func grokRestoreBefore(after []byte, payload []byte) ([]byte, bool) {
	return restoreCursorReverse(after, hookObjectRaw(payload, "edits"))
}

// Grok Build's adapter for version 1 of the hook protocol.
type grokHookAdapter struct{}

func (self *grokHookAdapter) Harness() string {
	return grokHookHarness
}

func (self *grokHookAdapter) Version() int {
	return 1
}

// Cursor's hooks name no session start.
func (self *grokHookAdapter) ReportsSessionStart() bool {
	return false
}

// The schema this version was written to (§16.7's sources, read 2026-11-03 and 2026-11-05; MCP-M3-28's recorded
// payloads, testdata/harness/grok/): the fields every event carries, then each event's own, by the event's name.
var grokHookCommonFields = []string{
	"conversation_id", "generation_id", "model", "hook_event_name", "cursor_version", "workspace_roots", "user_email", "transcript_path",
}

var grokHookEventFields = map[string][]string{
	"beforeMCPExecution":   {"tool_name", "tool_input", "url", "command", "server"},
	"afterMCPExecution":    {"tool_name", "tool_input", "result_json", "duration", "url", "command", "server"},
	"beforeShellExecution": {"command", "cwd"},
	"afterShellExecution":  {"command", "output", "duration", "cwd"},
	"afterFileEdit":        {"file_path", "edits"},
	"beforeSubmitPrompt":   {"prompt", "attachments"},
	"stop":                 {"status", "loop_count"},
}

// The fields this version reads.
type grokHookPayload struct {
	ConversationId string          `json:"conversation_id"`
	HookEventName  string          `json:"hook_event_name"`
	WorkspaceRoots []string        `json:"workspace_roots"`
	TranscriptPath *string         `json:"transcript_path"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	Command        string          `json:"command"`
	Url            string          `json:"url"`
	Server         string          `json:"server"`
	FilePath       string          `json:"file_path"`
	Model          string          `json:"model"`
}

func (self *grokHookAdapter) Parse(payload []byte, ingest *sidecar.SidecarIngestSettings) (*HookEvent, error) {
	read := &grokHookPayload{}
	if err := json.Unmarshal(payload, read); err != nil {
		return nil, hookPayloadError("json")
	}
	if read.ConversationId == "" {
		return nil, hookPayloadError("conversation_id")
	}
	if read.HookEventName == "" {
		return nil, hookPayloadError("hook_event_name")
	}
	event := &HookEvent{
		Harness:        grokHookHarness,
		AdapterVersion: self.Version(),
		HarnessEvent:   read.HookEventName,
		Kind:           HookEventOther,
		SessionId:      read.ConversationId,
		Model:          read.Model,
	}
	if 0 < len(read.WorkspaceRoots) {
		event.Cwd = read.WorkspaceRoots[0]
	}
	if read.TranscriptPath != nil {
		event.TranscriptPath = *read.TranscriptPath
	}
	fields, known := grokHookEventFields[read.HookEventName]
	event.Unknown = !known
	event.Drifted = known && hookPayloadDrifted(payload, grokHookCommonFields, fields)
	switch read.HookEventName {
	case "beforeMCPExecution", "afterMCPExecution":
		event.Kind = HookEventPreToolUse
		if read.HookEventName == "afterMCPExecution" {
			event.Kind = HookEventPostToolUse
		}
		event.ToolKind = HookToolMcp
		event.ToolName = read.ToolName
		event.ToolServer = grokMcpServer(read)
		if server, tool, ok := hookMcpToolName(read.ToolName); ok {
			event.ToolServer = server
			event.ToolName = tool
		}
		// Cursor may give the arguments as a JSON string of them
		input := read.ToolInput
		text := ""
		if json.Unmarshal(read.ToolInput, &text) == nil {
			input = json.RawMessage(text)
		}
		event.ToolInputSha256 = hookToolInputSha256(input)
	case "beforeShellExecution", "afterShellExecution":
		event.Kind = HookEventPreToolUse
		if read.HookEventName == "afterShellExecution" {
			event.Kind = HookEventPostToolUse
		}
		event.ToolKind = HookToolShell
		event.ToolName = "shell"
		event.WebTool = hookShellWebTool(read.Command, ingest.WebToolNames)
	case "afterFileEdit":
		event.Kind = HookEventPostToolUse
		event.ToolKind = HookToolEdit
		event.ToolName = "edit"
		if read.FilePath != "" {
			event.Paths = []string{read.FilePath}
		}
	case "beforeSubmitPrompt":
		event.Kind = HookEventUserPrompt
	case "stop":
		event.Kind = HookEventStop
	}
	return event, nil
}

// The MCP server of a Cursor MCP event: its name where the payload gives one, else ur's where its command runs the ur
// binary, else empty, which no rule reads as ur's.
func grokMcpServer(read *grokHookPayload) string {
	if read.Server != "" {
		return read.Server
	}
	if read.Url != "" {
		// ur's MCP is stdio alone
		return ""
	}
	fields := strings.Fields(read.Command)
	if len(fields) == 0 {
		return ""
	}
	program := strings.ToLower(path.Base(strings.ReplaceAll(strings.Trim(fields[0], `"'`), `\`, "/")))
	if strings.TrimSuffix(program, ".exe") == urBinaryName {
		return urMcpServerName
	}
	return ""
}

// The tier lookup SetHookToolTiers set, nil for hookToolTier's own.
var hookToolTiers atomic.Pointer[func(name string) (outward bool, known bool)]

// Sets the tier lookup the hooks' answers read in place of the catalog built into this binary.
func SetHookToolTiers(tierOf func(name string) (outward bool, known bool)) {
	hookToolTiers.Store(&tierOf)
}

// Whether a tool of ur's is outward, and whether the catalog names it: the lookup SetHookToolTiers set, else §16.5's
// table built into this binary (catalog.go), which `ur hook` reads with no daemon.
func hookToolTier(name string) (outward bool, known bool) {
	if tierOf := hookToolTiers.Load(); tierOf != nil {
		return (*tierOf)(name)
	}
	row, ok := mcpAgentsDesignRow(name)
	return ok && row.tier == McpTierOutward, ok
}

// The line `ur hook grok` prints for event, with no daemon: for a beforeMCPExecution of ur's, permission ask for a
// tool the catalog names outward or does not name at all, the closed direction; nil, printing nothing, for any other
// event or tool, which leaves Cursor's own rule to decide.
func GrokHookAnswer(event *HookEvent) []byte {
	if event.Harness != grokHookHarness || event.HarnessEvent != "beforeMCPExecution" || event.ToolServer != urMcpServerName {
		return nil
	}
	if outward, known := hookToolTier(event.ToolName); known && !outward {
		return nil
	}
	return []byte(`{"permission":"ask"}`)
}
