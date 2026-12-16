//go:build !js && !ios && !android && !sdk_mobile_bind

// Gemini CLI's hook payloads, version 1, written from the design alone (§16.7's table, QD-1592, and the lane's reading
// of its names, QD-1784): ~/.gemini/settings.json's hooks run `ur hook gemini` at SessionStart, BeforeAgent,
// BeforeModel, BeforeTool, AfterTool, AfterModel, AfterAgent and SessionEnd, each with one JSON object on stdin, whose
// transcript_path §16.7 names. The rest is the reading: the input is the Claude Code family's, session_id, cwd,
// hook_event_name and transcript_path in every event, SessionStart's source, SessionEnd's reason, BeforeAgent's prompt
// (DESIGN-COMPUTE §7.12 pairs it with UserPromptSubmit, and AfterAgent with Stop), and BeforeTool's and AfterTool's
// tool_name and tool_input, with AfterTool's tool_response. No payload of a Gemini CLI build has been read:
// testdata/harness/gemini/docs-2026-12-01 says `recorded: design`, so `ur install` does not offer gemini until a live
// conformance run at a pinned release passes (QD-1589), and this version moves with what that run reads.
//
// The reading is closed wherever it is unsure. A field outside an event's list below is drift, a hook_failure gap that
// taints the run, and an event this version does not name reads other, Unknown, a missed event. Keys are matched
// exactly, case and all, and a payload naming one twice does not read. An MCP tool is mcp__<server>__<tool>, and any
// other tool name reads as a web tool, which taints, since no table of Gemini CLI's own tools is pinned (T31's rule):
// so no Gemini call names paths, nothing is held before an edit, and a change one makes is attributed to no edit
// (restore_hold.go). BeforeModel and AfterModel are read for coverage alone: no model_call comes from what §16.7's
// table does not say. None of its events stands as harness evidence until §16.6 names one (QD-1590), so its prompts
// never stand as approval.
//
// BeforeTool answers ask for an outward tool of ur's, from the catalog built into this binary and with no daemon
// (GeminiHookAnswer). Gemini CLI's hooks can deny or ask but never allow (DESIGN-COMPUTE §7.12), so nothing waits on a
// presence prompt: the O call returns pending for `ur approve`.

package mcp

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/urnetwork/sidecar"
)

// `ur hook`'s argument for Gemini CLI.
const geminiHookHarness = "gemini"

// Registers Gemini CLI: its hook parser, its local answer and its install. Ingest.InstallHarnesses does not hold it,
// so `ur install` refuses it as not in this release, while `ur hook gemini` and the daemon read its events.
func init() {
	registerMcpHarness(mcpHarness{
		name:        "Gemini CLI",
		hook:        &geminiHookAdapter{},
		hookAnswer:  GeminiHookAnswer,
		install:     &geminiInstallAdapter{},
		ownModels:   "Google's models",
		installNote: "Gemini CLI connects an MCP server only in a folder you trust: trust the folder you work in for ur's tools to load there\n",
		// no evidence event until §16.6 names one (harness-plan-evidence-events)
		telemetryNone:  "§16.7 names no OpenTelemetry exporter setting of Gemini CLI's, so its model calls are not recorded",
		gatewayRefusal: "a gateway front for Gemini CLI waits for demand (Q-GW-3, Later), so Gemini CLI keeps its own models",
		failClosedNote: "fail-closed only while each hook runs: Gemini CLI documents no fail-closed setting",
	})
}

// Gemini CLI's adapter, version 1 (the design's reading).
type geminiHookAdapter struct{}

func (self *geminiHookAdapter) Harness() string {
	return geminiHookHarness
}

func (self *geminiHookAdapter) Version() int {
	return 1
}

// §16.7 hooks Gemini CLI's SessionStart.
func (self *geminiHookAdapter) ReportsSessionStart() bool {
	return true
}

// The schema this version was written to (§16.7's names and the reading above): the fields every event carries, then
// each event's own, by the event's name.
var geminiHookCommonFields = []string{"session_id", "transcript_path", "cwd", "hook_event_name"}

var geminiHookEventFields = map[string][]string{
	"SessionStart": {"source"},
	"BeforeAgent":  {"prompt"},
	"BeforeModel":  {},
	"BeforeTool":   {"tool_name", "tool_input"},
	"AfterTool":    {"tool_name", "tool_input", "tool_response"},
	"AfterModel":   {},
	"AfterAgent":   {},
	"SessionEnd":   {"reason"},
}

// Gemini CLI's events by its names; BeforeModel and AfterModel read other, for coverage alone.
var geminiHookEventKinds = map[string]HookEventKind{
	"SessionStart": HookEventSessionStart,
	"BeforeAgent":  HookEventUserPrompt,
	"BeforeTool":   HookEventPreToolUse,
	"AfterTool":    HookEventPostToolUse,
	"AfterAgent":   HookEventStop,
	"SessionEnd":   HookEventSessionEnd,
}

// The one event whose hook answers: BeforeTool, which can ask for or deny a tool call before it runs.
const geminiAnsweringEvent = "BeforeTool"

// The text fields this version reads, each a string where present.
var geminiHookTextFields = []string{"session_id", "hook_event_name", "cwd", "transcript_path", "source", "tool_name"}

// payload's members by their exact keys: one JSON object, no key twice, nothing after it.
func geminiHookMembers(payload []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil, hookPayloadError("json")
	}
	members := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, hookPayloadError("json")
		}
		key, ok := token.(string)
		if !ok {
			return nil, hookPayloadError("json")
		}
		if _, seen := members[key]; seen {
			return nil, hookPayloadError("json")
		}
		value := json.RawMessage{}
		if err := decoder.Decode(&value); err != nil {
			return nil, hookPayloadError("json")
		}
		members[key] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return nil, hookPayloadError("json")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, hookPayloadError("json")
	}
	return members, nil
}

func (self *geminiHookAdapter) Parse(payload []byte, ingest *sidecar.SidecarIngestSettings) (*HookEvent, error) {
	members, err := geminiHookMembers(payload)
	if err != nil {
		return nil, err
	}
	read := map[string]string{}
	for _, name := range geminiHookTextFields {
		value, ok := members[name]
		if !ok || string(value) == "null" {
			continue
		}
		text := ""
		if err := json.Unmarshal(value, &text); err != nil {
			// a field of another type does not read, as a struct's decode refuses it
			return nil, hookPayloadError("json")
		}
		read[name] = text
	}
	if read["session_id"] == "" {
		return nil, hookPayloadError("session_id")
	}
	if read["hook_event_name"] == "" {
		return nil, hookPayloadError("hook_event_name")
	}
	event := &HookEvent{
		Harness:        geminiHookHarness,
		AdapterVersion: self.Version(),
		HarnessEvent:   read["hook_event_name"],
		Kind:           HookEventOther,
		SessionId:      read["session_id"],
		Cwd:            read["cwd"],
		TranscriptPath: read["transcript_path"],
	}
	if kind, ok := geminiHookEventKinds[event.HarnessEvent]; ok {
		event.Kind = kind
	}
	fields, known := geminiHookEventFields[event.HarnessEvent]
	event.Unknown = !known
	event.Drifted = known && hookPayloadDrifted(payload, geminiHookCommonFields, fields)
	if event.Kind == HookEventSessionStart {
		switch read["source"] {
		case "startup", "clear":
			event.Start = HookStartFresh
		default:
			event.Start = HookStartResumed
		}
	}
	if (event.Kind == HookEventPreToolUse || event.Kind == HookEventPostToolUse) && read["tool_name"] != "" {
		geminiHookFillTool(event, read["tool_name"], members["tool_input"])
	}
	return event, nil
}

// A tool event's kind, name, server and arguments' hash: an MCP tool by mcp__<server>__<tool>, and any other name a web
// tool, which taints, since no table of Gemini CLI's own tools is pinned. No path is read from a Gemini call.
func geminiHookFillTool(event *HookEvent, toolName string, toolInput json.RawMessage) {
	event.ToolInputSha256 = hookToolInputSha256(toolInput)
	if server, tool, ok := hookMcpToolName(toolName); ok {
		event.ToolKind = HookToolMcp
		event.ToolServer = server
		event.ToolName = tool
		return
	}
	event.ToolName = toolName
	event.ToolKind = HookToolWeb
	event.WebTool = true
}

// Whether a tool of ur's is outward, and whether the catalog names it: the lookup SetHookToolTiers set, else §16.5's
// table built into this binary (catalog.go).
func geminiHookToolTier(name string) (outward bool, known bool) {
	if tierOf := hookToolTiers.Load(); tierOf != nil {
		return (*tierOf)(name)
	}
	row, ok := mcpAgentsDesignRow(name)
	return ok && row.tier == McpTierOutward, ok
}

// The line `ur hook gemini` prints for event, with no daemon: for a BeforeTool of ur's, decision ask for a tool the
// catalog names outward or does not name at all, the closed direction; nil, printing nothing, for any other event or
// tool, which leaves Gemini CLI's own settings to decide.
func GeminiHookAnswer(event *HookEvent) []byte {
	if event == nil || event.Harness != geminiHookHarness || event.HarnessEvent != geminiAnsweringEvent || event.ToolServer != urMcpServerName {
		return nil
	}
	if outward, known := geminiHookToolTier(event.ToolName); known && !outward {
		return nil
	}
	return []byte(`{"decision":"ask"}`)
}

var _ HookAdapter = (*geminiHookAdapter)(nil)
