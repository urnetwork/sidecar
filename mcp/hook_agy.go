//go:build !js && !ios && !android && !sdk_mobile_bind

// Antigravity's hook payloads, version 1, written from the design alone (§16.7's table, DESIGN-COMPUTE §7.12, QD-1592,
// and the lane's reading of their names, QD-1789): ~/.gemini/config/hooks.json, which Antigravity's CLI, App and IDE
// share, runs `ur hook agy` at SessionStart, PreInvocation, PreToolUse, PostToolUse, PostInvocation and Stop, each with
// one JSON object on stdin, whose transcriptPath §16.7 names and whose conversationId, the session's id, and modelName,
// the conversation's model, §7.12 names. The rest is the reading, in the camelCase those three names place the input
// in: conversationId, transcriptPath, hookEventName, cwd and modelName in every event; SessionStart's source;
// PreInvocation's prompt (§7.12's prompt-time hook, paired with Claude Code's UserPromptSubmit); PreToolUse's and
// PostToolUse's toolName and toolInput, with PostToolUse's toolResponse; Stop the end of a turn (§7.12's end-of-turn
// hook); PostInvocation read for coverage alone. Stop's continue and PreInvocation's injectSteps are CO-52's, so this
// version answers neither. No event ends the session, so a run's Coverage comes at its idle end. No payload of an
// Antigravity build has been read: testdata/harness/agy/docs-2026-12-01 says `recorded: design`, so `ur install` does
// not offer agy until a live conformance run at a pinned release passes (QD-1589), and this version moves with what
// that run reads.
//
// The reading is closed wherever it is unsure, as Gemini CLI's is (hook_gemini.go). A field outside an event's list
// below is drift, a hook_failure gap that taints the run, and an event this version does not name reads other,
// Unknown, a missed event. Keys are matched exactly, case and all, and a payload naming one twice does not read. An MCP
// tool is mcp__<server>__<tool>, and any other tool name reads as a web tool, which taints, since no table of
// Antigravity's own tools is pinned (T31's rule): so no Antigravity call names paths, nothing is held before an edit,
// and a change one makes is attributed to no edit (restore_hold.go). None of its events stands as harness evidence
// until §16.6 names one (QD-1590), so its prompts never stand as approval.
//
// PreToolUse answers force_ask for an outward tool of ur's (§16.7's row), from the catalog built into this binary and
// with no daemon (AgyHookAnswer). Nothing waits on a presence prompt: the O call returns pending for `ur approve`.

package mcp

import (
	"encoding/json"

	"github.com/urnetwork/sidecar"
)

// `ur hook`'s argument for Antigravity, its executable's name (owner decision 818).
const agyHookHarness = "agy"

// Registers Antigravity: its hook parser, its local answer and its install. Ingest.InstallHarnesses does not hold it,
// so `ur install` refuses it as not in this release, while `ur hook agy` and the daemon read its events.
func init() {
	registerMcpHarness(mcpHarness{
		name:       "Antigravity",
		hook:       &agyHookAdapter{},
		hookAnswer: AgyHookAnswer,
		install:    &agyInstallAdapter{},
		ownModels:  "the models Google serves it",
		installNote: "Antigravity's CLI, App and IDE share ~/.gemini/config, so this one install covers all three.\n" +
			"The optional App companion would keep a background process running to deliver approved tasks to the current conversation. This install leaves it off.\n",
		// no evidence event until §16.6 names one (harness-plan-evidence-events)
		toolInputOutput: agyToolInputOutput,
		telemetryNone:   "§16.7 names no OpenTelemetry exporter setting of Antigravity's, so its model calls are not recorded",
		gatewayRefusal:  "DESIGN-COMPUTE §8.3 names no API of Antigravity's for the gateway to serve, so Antigravity keeps its own models",
		failClosedNote:  "fail-closed only while each hook runs: Antigravity documents no fail-closed setting",
	})
}

// A tool event's input and output: Antigravity's toolInput and toolResponse, each as it stands.
func agyToolInputOutput(payload []byte) ([]byte, []byte) {
	raw := json.RawMessage(payload)
	return hookObjectRaw(raw, "toolInput"), hookObjectRaw(raw, "toolResponse")
}

// Antigravity's adapter, version 1 (the design's reading).
type agyHookAdapter struct{}

func (self *agyHookAdapter) Harness() string {
	return agyHookHarness
}

func (self *agyHookAdapter) Version() int {
	return 1
}

// §16.7 hooks Antigravity's SessionStart.
func (self *agyHookAdapter) ReportsSessionStart() bool {
	return true
}

// The schema this version was written to (the names above and the reading): the fields every event carries, then each
// event's own, by the event's name.
var agyHookCommonFields = []string{"conversationId", "transcriptPath", "hookEventName", "cwd", "modelName"}

var agyHookEventFields = map[string][]string{
	"SessionStart":    {"source"},
	"PreInvocation":   {"prompt"},
	agyAnsweringEvent: {"toolName", "toolInput"},
	"PostToolUse":     {"toolName", "toolInput", "toolResponse"},
	"PostInvocation":  {},
	"Stop":            {},
}

// Antigravity's events by its names; PostInvocation reads other, for coverage alone.
var agyHookEventKinds = map[string]HookEventKind{
	"SessionStart":    HookEventSessionStart,
	"PreInvocation":   HookEventUserPrompt,
	agyAnsweringEvent: HookEventPreToolUse,
	"PostToolUse":     HookEventPostToolUse,
	"Stop":            HookEventStop,
}

// The one event whose hook answers: PreToolUse, whose force_ask §16.7 names for an O tool.
const agyAnsweringEvent = "PreToolUse"

// The text fields this version reads, each a string where present.
var agyHookTextFields = []string{"conversationId", "hookEventName", "cwd", "transcriptPath", "modelName", "source", "toolName"}

func (self *agyHookAdapter) Parse(payload []byte, ingest *sidecar.SidecarIngestSettings) (*HookEvent, error) {
	// one JSON object read by its exact keys, as Gemini CLI's is
	members, err := geminiHookMembers(payload)
	if err != nil {
		return nil, err
	}
	read := map[string]string{}
	for _, name := range agyHookTextFields {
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
	if read["conversationId"] == "" {
		return nil, hookPayloadError("conversationId")
	}
	if read["hookEventName"] == "" {
		return nil, hookPayloadError("hookEventName")
	}
	event := &HookEvent{
		Harness:        agyHookHarness,
		AdapterVersion: self.Version(),
		HarnessEvent:   read["hookEventName"],
		Kind:           HookEventOther,
		SessionId:      read["conversationId"],
		Cwd:            read["cwd"],
		TranscriptPath: read["transcriptPath"],
		Model:          read["modelName"],
	}
	if kind, ok := agyHookEventKinds[event.HarnessEvent]; ok {
		event.Kind = kind
	}
	fields, known := agyHookEventFields[event.HarnessEvent]
	event.Unknown = !known
	event.Drifted = known && hookPayloadDrifted(payload, agyHookCommonFields, fields)
	if event.Kind == HookEventSessionStart {
		switch read["source"] {
		case "startup", "clear":
			event.Start = HookStartFresh
		default:
			event.Start = HookStartResumed
		}
	}
	if (event.Kind == HookEventPreToolUse || event.Kind == HookEventPostToolUse) && read["toolName"] != "" {
		agyHookFillTool(event, read["toolName"], members["toolInput"])
	}
	return event, nil
}

// A tool event's kind, name, server and arguments' hash: an MCP tool by mcp__<server>__<tool>, and any other name a web
// tool, which taints, since no table of Antigravity's own tools is pinned. No path is read from an Antigravity call.
func agyHookFillTool(event *HookEvent, toolName string, toolInput json.RawMessage) {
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
func agyHookToolTier(name string) (outward bool, known bool) {
	if tierOf := hookToolTiers.Load(); tierOf != nil {
		return (*tierOf)(name)
	}
	row, ok := mcpAgentsDesignRow(name)
	return ok && row.tier == McpTierOutward, ok
}

// The line `ur hook agy` prints for event, with no daemon: for a PreToolUse of ur's, decision force_ask for a tool the
// catalog names outward or does not name at all, the closed direction; nil, printing nothing, for any other event or
// tool, which leaves Antigravity's own settings to decide, its MCP tools asking by default (§16.7).
func AgyHookAnswer(event *HookEvent) []byte {
	if event == nil || event.Harness != agyHookHarness || event.HarnessEvent != agyAnsweringEvent || event.ToolServer != urMcpServerName {
		return nil
	}
	if outward, known := agyHookToolTier(event.ToolName); known && !outward {
		return nil
	}
	return []byte(`{"decision":"force_ask"}`)
}

var _ HookAdapter = (*agyHookAdapter)(nil)
