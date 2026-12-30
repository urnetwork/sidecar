//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Copilot CLI's hook payloads, version 1, written from the design alone (§16.7's table, QD-1592) and the lane's reading
// of its names (QD-1824, as QD-1784 and QD-1789 read Gemini CLI's and Antigravity's): ~/.copilot/hooks/ur.json, a file
// of ur's whole at version 1, runs `ur hook copilot` at sessionStart, userPromptSubmitted, preToolUse, postToolUse,
// permissionRequest, notification, agentStop and sessionEnd, each with one JSON object on stdin. §16.7 documents no
// transcript, so the hooks are all there is, and a Copilot run carries a missed_event gap for its transcript as
// RECORD.md has a harness with none (ingest_transcript.go). The rest is the reading, in the camelCase spelling the
// design's own Copilot names use: every event carries sessionId (the camelCase family's, Grok Build's in §7.12),
// hookEventName, cwd and timestamp; sessionStart its source, sessionEnd its reason, userPromptSubmitted its prompt,
// preToolUse and permissionRequest toolName and toolArgs, and postToolUse toolName, toolArgs and toolResult;
// notification and agentStop nothing of their own. toolArgs is an object or a string holding one JSON value, hashed in
// RFC 8785 form either way. No payload of a Copilot CLI build has been read: testdata/harness/copilot/docs-2026-12-01
// says `recorded: design`, so `ur install` does not offer copilot until a live conformance run at a pinned release
// passes (QD-1589), and this version moves with what that run reads.
//
// The reading is closed wherever it is unsure. A field outside an event's list below is drift, a hook_failure gap that
// taints the run, and an event this version does not name reads other, Unknown, a missed event. Keys are matched
// exactly, case and all, and a payload naming one twice does not read. An MCP tool is mcp__<server>__<tool>, and any
// other tool name reads as a web tool, which taints, since no table of Copilot CLI's own tools is pinned (T31's rule):
// so no Copilot call names paths, nothing is held before an edit, and a change one makes is attributed to no edit
// (restore_hold.go). None of its events stands as harness evidence until §16.6 names one (QD-1590): permissionRequest
// is read and never counts, so its prompts never stand as approval.
//
// preToolUse answers ask for an outward tool of ur's, from the catalog built into this binary and with no daemon
// (CopilotHookAnswer). Nothing waits on a presence prompt, since the reading knows no answer that allows: the O call
// returns pending for `ur approve`.

package mcp

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// `ur hook`'s argument for Copilot CLI.
const copilotHookHarness = "copilot"

// The hooks file's version §16.7 names, and the adapter's own.
const (
	copilotHookConfigVersion  = 1
	copilotHookAdapterVersion = 1
)

// Registers Copilot CLI: its hook parser, its local answer and its install. Ingest.InstallHarnesses does not hold it,
// so `ur install` refuses it as not in this release, while `ur hook copilot` and the daemon read its events.
func init() {
	registerMcpHarness(mcpHarness{
		name:       "Copilot CLI",
		hook:       &copilotHookAdapter{},
		hookAnswer: CopilotHookAnswer,
		install:    &copilotInstallAdapter{},
		ownModels:  "GitHub's models, or another company's model through its Copilot plan,",
		// no evidence event until §16.6 names one (QD-1590)
		toolInputOutput: copilotToolInputOutput,
		telemetryNone:   "§16.7 names no OpenTelemetry exporter setting of Copilot CLI's, so its model calls are not recorded",
		gatewayRefusal:  "DESIGN-COMPUTE §8.8's ur install --gateway renders Claude Code's and Codex's settings alone, so Copilot CLI keeps its own models",
		failClosedNote:  "fail-closed only while each hook runs: Copilot CLI documents no fail-closed setting",
	})
}

// A tool event's input and output: Copilot CLI's toolArgs and toolResult, each as JSON or text.
func copilotToolInputOutput(payload []byte) ([]byte, []byte) {
	raw := json.RawMessage(payload)
	return ingestValueText(hookObjectRaw(raw, "toolArgs")), ingestValueText(hookObjectRaw(raw, "toolResult"))
}

// The one event whose hook answers: preToolUse, which can ask before a tool runs (§16.7).
const copilotAnsweringEvent = "preToolUse"

// The events §16.7 hooks, in the order the hooks file writes them.
var copilotHookEvents = []string{
	"sessionStart",
	"userPromptSubmitted",
	copilotAnsweringEvent,
	"postToolUse",
	"permissionRequest",
	"notification",
	"agentStop",
	"sessionEnd",
}

// The reading's answer to a preToolUse for an outward tool of ur's.
const copilotHookAskAnswer = `{"permissionDecision":"ask"}`

// Copilot CLI's adapter, version 1 (the design's reading).
type copilotHookAdapter struct{}

var _ HookAdapter = (*copilotHookAdapter)(nil)

func (self *copilotHookAdapter) Harness() string {
	return copilotHookHarness
}

func (self *copilotHookAdapter) Version() int {
	return copilotHookAdapterVersion
}

// §16.7 hooks Copilot CLI's sessionStart.
func (self *copilotHookAdapter) ReportsSessionStart() bool {
	return true
}

// The fields every event carries (the reading), then each event's own, by the event's name.
var copilotHookCommonFields = []string{"sessionId", "hookEventName", "cwd", "timestamp"}

var copilotHookEventFields = map[string][]string{
	"sessionStart":        {"source"},
	"userPromptSubmitted": {"prompt"},
	"preToolUse":          {"toolName", "toolArgs"},
	"postToolUse":         {"toolName", "toolArgs", "toolResult"},
	"permissionRequest":   {"toolName", "toolArgs"},
	"notification":        {},
	"agentStop":           {},
	"sessionEnd":          {"reason"},
}

// Copilot CLI's events by its names. permissionRequest reads as one but stands as no evidence: its descriptor names
// no evidence event (QD-1590).
var copilotHookEventKinds = map[string]HookEventKind{
	"sessionStart":        HookEventSessionStart,
	"userPromptSubmitted": HookEventUserPrompt,
	"preToolUse":          HookEventPreToolUse,
	"postToolUse":         HookEventPostToolUse,
	"permissionRequest":   HookEventPermissionRequest,
	"notification":        HookEventNotification,
	"agentStop":           HookEventStop,
	"sessionEnd":          HookEventSessionEnd,
}

// sessionStart's sources that open a new session; any other, or none, reads resumed, the closed direction.
var copilotFreshSources = []string{"startup", "new"}

// The text fields this version reads, each a string where present.
var copilotHookTextFields = []string{"sessionId", "hookEventName", "cwd", "source", "toolName"}

// Reads one payload by the reading above. An error names the field it could not read, never a value. The daemon and
// `ur hook` bound the payload's size before it gets here.
func (self *copilotHookAdapter) Parse(payload []byte, ingest *sidecar.SidecarIngestSettings) (*HookEvent, error) {
	// one JSON object, no key twice, nothing after it, as Gemini CLI's reading takes it
	members, err := geminiHookMembers(payload)
	if err != nil {
		return nil, err
	}
	read := map[string]string{}
	for _, name := range copilotHookTextFields {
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
	if read["sessionId"] == "" {
		return nil, hookPayloadError("sessionId")
	}
	if read["hookEventName"] == "" {
		return nil, hookPayloadError("hookEventName")
	}
	event := &HookEvent{
		Harness:        copilotHookHarness,
		AdapterVersion: self.Version(),
		HarnessEvent:   read["hookEventName"],
		Kind:           HookEventOther,
		SessionId:      read["sessionId"],
		Cwd:            read["cwd"],
	}
	if kind, ok := copilotHookEventKinds[event.HarnessEvent]; ok {
		event.Kind = kind
	}
	fields, known := copilotHookEventFields[event.HarnessEvent]
	event.Unknown = !known
	event.Drifted = known && hookPayloadDrifted(payload, copilotHookCommonFields, fields)
	if event.Kind == HookEventSessionStart {
		event.Start = HookStartResumed
		if slices.Contains(copilotFreshSources, read["source"]) {
			event.Start = HookStartFresh
		}
	}
	switch event.Kind {
	case HookEventPreToolUse, HookEventPostToolUse, HookEventPermissionRequest:
		if read["toolName"] != "" {
			copilotHookFillTool(event, read["toolName"], members["toolArgs"])
		}
	}
	return event, nil
}

// A tool event's kind, name, server and arguments' hash: an MCP tool by mcp__<server>__<tool>, and any other name a web
// tool, which taints, since no table of Copilot CLI's own tools is pinned. No path is read from a Copilot call.
func copilotHookFillTool(event *HookEvent, toolName string, toolArgs json.RawMessage) {
	event.ToolInputSha256 = hookToolInputSha256(copilotToolArgs(toolArgs))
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

// toolArgs as the JSON value it carries: any value but a string as it is, a string as the one JSON value it holds, and
// nil for a string that holds none, so no hash is made of it.
func copilotToolArgs(toolArgs json.RawMessage) json.RawMessage {
	text := ""
	if json.Unmarshal(toolArgs, &text) != nil {
		return toolArgs
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return nil
	}
	return json.RawMessage(trimmed)
}

// The line `ur hook copilot` prints for event, with no daemon: for a preToolUse of ur's, the reading's ask for a tool
// the catalog names outward or does not name at all, the closed direction (hookToolTier's lookup); nil, printing
// nothing, for any other event or tool, which leaves Copilot CLI's own settings to decide. permissionRequest is never
// answered: no hook of ur's answers a person's prompt (DESIGN-COMPUTE D-HARN-25).
func CopilotHookAnswer(event *HookEvent) []byte {
	if event == nil || event.Harness != copilotHookHarness || event.HarnessEvent != copilotAnsweringEvent || event.ToolServer != urMcpServerName {
		return nil
	}
	if outward, known := hookToolTier(event.ToolName); known && !outward {
		return nil
	}
	return []byte(copilotHookAskAnswer)
}
