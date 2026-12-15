//go:build !js && !ios && !android && !sdk_mobile_bind

// Copilot CLI's hook adapter (hook_copilot.go), the design's reading: each of §16.7's eight events parses, a field the
// reading does not name is drift and an event it does not name is missed, a payload that does not read is refused by
// its field's name alone, ur's outward tools are asked about with no daemon, permissionRequest is read and never
// answered or kept as evidence (QD-1590), and a session through FakeHarness into the daemon's hook path binds one run
// that stays untainted while it calls only ur's tools, carries the missed transcript's gap, and is tainted by a tool
// the reading cannot name.

package mcp

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Copilot CLI payload of event with fields beside the common ones.
func testCopilotPayload(event string, fields string) []byte {
	payload := `{"sessionId":"c1","cwd":"/tmp/sidecartest/project","timestamp":1798761600000,"hookEventName":"` + event + `"`
	if fields != "" {
		payload += "," + fields
	}
	return []byte(payload + "}")
}

// The adapter registered for copilot.
func testCopilotAdapter(t *testing.T) HookAdapter {
	t.Helper()
	adapter, ok := HookAdapterFor(copilotHookHarness)
	if !ok || adapter.Harness() != copilotHookHarness || adapter.Version() != 1 || !adapter.ReportsSessionStart() {
		t.Fatalf("the copilot adapter: %v %t", adapter, ok)
	}
	return adapter
}

// Each of §16.7's eight events reads as its kind, with the fields the reading names and no more, and no transcript.
func TestCopilotHookReadsEachEvent(t *testing.T) {
	adapter := testCopilotAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	input := `{"to":["someone@mail.example"],"subject":"a report"}`
	tests := []struct {
		event  string
		fields string
		kind   HookEventKind
	}{
		{event: "sessionStart", fields: `"source":"new"`, kind: HookEventSessionStart},
		{event: "userPromptSubmitted", fields: `"prompt":"mail the report"`, kind: HookEventUserPrompt},
		{event: "preToolUse", fields: `"toolName":"mcp__ur__mail_send","toolArgs":` + input, kind: HookEventPreToolUse},
		{event: "postToolUse", fields: `"toolName":"mcp__ur__mail_send","toolArgs":` + input + `,"toolResult":{"resultType":"success"}`, kind: HookEventPostToolUse},
		{event: "permissionRequest", fields: `"toolName":"mcp__ur__mail_send","toolArgs":` + input, kind: HookEventPermissionRequest},
		{event: "notification", kind: HookEventNotification},
		{event: "agentStop", kind: HookEventStop},
		{event: "sessionEnd", fields: `"reason":"complete"`, kind: HookEventSessionEnd},
	}
	events := []string{}
	for _, test := range tests {
		events = append(events, test.event)
		event, err := adapter.Parse(testCopilotPayload(test.event, test.fields), ingest)
		if err != nil {
			t.Fatalf("%s: %v", test.event, err)
		}
		if event.Kind != test.kind || event.HarnessEvent != test.event || event.SessionId != "c1" || event.Cwd != "/tmp/sidecartest/project" ||
			event.Harness != copilotHookHarness || event.AdapterVersion != 1 || event.Unknown || event.Drifted || event.TranscriptPath != "" {
			t.Errorf("%s read as %+v", test.event, event)
		}
		if test.kind == HookEventPreToolUse || test.kind == HookEventPostToolUse || test.kind == HookEventPermissionRequest {
			sum := sha256.Sum256(mustCanonicalJson(t, input))
			if event.ToolKind != HookToolMcp || event.ToolServer != urMcpServerName || event.ToolName != "mail_send" || string(event.ToolInputSha256) != string(sum[:]) {
				t.Errorf("%s's tool: %+v", test.event, event)
			}
		}
	}
	if !slices.Equal(events, copilotHookEvents) {
		t.Errorf("the test reads %v, the hooks file writes %v", events, copilotHookEvents)
	}
}

// RFC 8785's form of a JSON text the test wrote.
func mustCanonicalJson(t *testing.T, text string) []byte {
	t.Helper()
	canonical, err := sidecar.CanonicalJson([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

// toolArgs as a string holding one JSON value hashes as that value; a string holding none, or none at all, hashes as
// nothing, and the call still reads.
func TestCopilotToolArgsForms(t *testing.T) {
	adapter := testCopilotAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	object := `{"name":"build.example.test","type":"TXT"}`
	sum := sha256.Sum256(mustCanonicalJson(t, object))
	for _, test := range []struct {
		args   string
		hashed bool
	}{
		{args: `,"toolArgs":` + object, hashed: true},
		{args: `,"toolArgs":"{\"type\":\"TXT\",\"name\":\"build.example.test\"}"`, hashed: true},
		{args: `,"toolArgs":"not json"`},
		{args: `,"toolArgs":null`},
		{args: ``},
	} {
		event, err := adapter.Parse(testCopilotPayload("preToolUse", `"toolName":"mcp__ur__dns_set"`+test.args), ingest)
		if err != nil || event.ToolName != "dns_set" || event.Drifted {
			t.Fatalf("%s: %+v %v", test.args, event, err)
		}
		if test.hashed != (string(event.ToolInputSha256) == string(sum[:])) || (!test.hashed && event.ToolInputSha256 != nil) {
			t.Errorf("%s: the arguments' hash %x", test.args, event.ToolInputSha256)
		}
	}
}

// sessionStart's startup and new open a fresh session; anything else, or no source, reads resumed, the closed
// direction.
func TestCopilotSessionStartSources(t *testing.T) {
	adapter := testCopilotAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for source, want := range map[string]HookStart{"startup": HookStartFresh, "new": HookStartFresh, "resume": HookStartResumed, "clear": HookStartResumed, "": HookStartResumed} {
		fields := ""
		if source != "" {
			fields = `"source":"` + source + `"`
		}
		event, err := adapter.Parse(testCopilotPayload("sessionStart", fields), ingest)
		if err != nil || event.Start != want {
			t.Errorf("source %q: %+v %v", source, event, err)
		}
	}
}

// A field the reading does not give an event is drift, one of another event's included; an event it does not name is
// missed. Both still read, and neither answers.
func TestCopilotHookDriftAndUnknownEvents(t *testing.T) {
	adapter := testCopilotAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		payload []byte
		drifted bool
		unknown bool
	}{
		{payload: testCopilotPayload("preToolUse", `"toolName":"mcp__ur__dns_set","toolArgs":{},"approvalScope":"session"`), drifted: true},
		{payload: testCopilotPayload("preToolUse", `"toolName":"mcp__ur__dns_set","toolArgs":{},"toolResult":{}`), drifted: true},
		{payload: testCopilotPayload("sessionEnd", `"reason":"complete","transcriptPath":"/tmp/sidecartest/c1.jsonl"`), drifted: true},
		{payload: testCopilotPayload("notification", `"message":"waiting"`), drifted: true},
		{payload: testCopilotPayload("errorOccurred", `"error":{"message":"fixture"}`), unknown: true},
		{payload: testCopilotPayload("PreToolUse", `"toolName":"mcp__ur__dns_set","toolArgs":{}`), unknown: true},
	} {
		event, err := adapter.Parse(test.payload, ingest)
		if err != nil {
			t.Fatalf("%s: %v", test.payload, err)
		}
		if event.Drifted != test.drifted || event.Unknown != test.unknown || (test.unknown && event.Kind != HookEventOther) {
			t.Errorf("%s: drifted %t, unknown %t, kind %s", test.payload, event.Drifted, event.Unknown, event.Kind)
		}
		if HookAnswerFor(event) != nil && test.unknown {
			t.Errorf("%s: an unknown event answered", test.payload)
		}
	}
}

// A payload that does not read is refused, naming the field and never a value: not one object, a key twice, a field
// of another type, or no session or event.
func TestCopilotHookRefusesUnreadable(t *testing.T) {
	adapter := testCopilotAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		payload string
		field   string
	}{
		{payload: `{"sessionId":"private-fixture"`, field: "json"},
		{payload: `{/*fixture*/}`, field: "json"},
		{payload: `[]`, field: "json"},
		{payload: `null`, field: "json"},
		{payload: `{"sessionId":"private-fixture","hookEventName":"preToolUse"} {}`, field: "json"},
		{payload: `{"sessionId":"private-fixture","sessionId":"foreign-fixture","hookEventName":"preToolUse"}`, field: "json"},
		{payload: `{"sessionId":7,"hookEventName":"preToolUse"}`, field: "json"},
		{payload: `{"sessionId":"private-fixture","hookEventName":"preToolUse","toolName":["private-fixture"]}`, field: "json"},
		{payload: `{"hookEventName":"preToolUse","toolName":"mcp__ur__dns_set"}`, field: "sessionId"},
		{payload: `{"session_id":"private-fixture","hook_event_name":"PreToolUse"}`, field: "sessionId"},
		{payload: `{"sessionId":"private-fixture","toolName":"mcp__ur__dns_set"}`, field: "hookEventName"},
	} {
		event, err := adapter.Parse([]byte(test.payload), ingest)
		if event != nil || !errors.Is(err, ErrHookPayload) || !strings.HasSuffix(err.Error(), ": "+test.field) || strings.Contains(err.Error(), "private-fixture") {
			t.Errorf("%s: expected a refusal naming %s, got %+v, %v", test.payload, test.field, event, err)
		}
	}
}

// A tool named mcp__<server>__<tool> is an MCP tool; any other name, Copilot CLI's own tools among them, reads as a
// web tool, which taints, with no path read.
func TestCopilotHookToolKinds(t *testing.T) {
	adapter := testCopilotAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		toolName string
		kind     HookToolKind
		server   string
		name     string
	}{
		{toolName: "mcp__ur__dns_set", kind: HookToolMcp, server: "ur", name: "dns_set"},
		{toolName: "mcp__github__create_issue", kind: HookToolMcp, server: "github", name: "create_issue"},
		{toolName: "bash", kind: HookToolWeb, name: "bash"},
		{toolName: "edit", kind: HookToolWeb, name: "edit"},
		{toolName: "ur-dns_set", kind: HookToolWeb, name: "ur-dns_set"},
	} {
		event, err := adapter.Parse(testCopilotPayload("preToolUse", `"toolName":"`+test.toolName+`","toolArgs":{"path":"a.go"}`), ingest)
		if err != nil {
			t.Fatal(err)
		}
		if event.ToolKind != test.kind || event.ToolServer != test.server || event.ToolName != test.name || event.WebTool != (test.kind == HookToolWeb) || len(event.Paths) != 0 {
			t.Errorf("%s: %+v", test.toolName, event)
		}
	}
}

// preToolUse asks about ur's outward tools from the binary's own catalog, with no daemon: a tool the catalog names
// outward or does not name, and nothing for one it names in another tier, another server's tool, any other event,
// permissionRequest among them, or another harness's event.
func TestCopilotAsksForOutwardTools(t *testing.T) {
	adapter := testCopilotAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	answer := func(hookEvent string, toolName string) string {
		event, err := adapter.Parse(testCopilotPayload(hookEvent, `"toolName":"`+toolName+`","toolArgs":{}`), ingest)
		if err != nil {
			t.Fatal(err)
		}
		return string(HookAnswerFor(event))
	}
	outward := McpOutwardToolNames()
	if len(outward) == 0 || !slices.Contains(outward, "dns_set") || slices.Contains(outward, "mail_send") {
		t.Fatalf("the catalog's outward tools: %v", outward)
	}
	for _, tool := range outward {
		if got := answer("preToolUse", "mcp__ur__"+tool); got != copilotHookAskAnswer {
			t.Errorf("%s: %q", tool, got)
		}
	}
	for _, test := range []struct {
		hookEvent string
		toolName  string
		want      string
	}{
		{hookEvent: "preToolUse", toolName: "mcp__ur__evs_read"},
		{hookEvent: "preToolUse", toolName: "mcp__ur__mail_send"},
		{hookEvent: "preToolUse", toolName: "mcp__ur__not_in_catalog", want: copilotHookAskAnswer},
		{hookEvent: "preToolUse", toolName: "mcp__other__dns_set"},
		{hookEvent: "preToolUse", toolName: "bash"},
		{hookEvent: "permissionRequest", toolName: "mcp__ur__dns_set"},
		{hookEvent: "postToolUse", toolName: "mcp__ur__dns_set"},
	} {
		if got := answer(test.hookEvent, test.toolName); got != test.want {
			t.Errorf("%s %s: %q, want %q", test.hookEvent, test.toolName, got, test.want)
		}
	}
	recorded, err := os.ReadFile(filepath.Join("..", "testdata", "harness", "copilot", "docs-2026-12-01", "events", "03-preToolUse-dns_set.json"))
	if err != nil {
		t.Fatal(err)
	}
	if event, err := adapter.Parse(recorded, ingest); err != nil || string(HookAnswerFor(event)) != copilotHookAskAnswer {
		t.Errorf("the recording's preToolUse: %+v %v", event, err)
	}
	defer hookToolTiers.Store(nil)
	SetHookToolTiers(func(name string) (bool, bool) { return name == "evs_read", name == "evs_read" || name == "dns_set" })
	if got := answer("preToolUse", "mcp__ur__evs_read"); got != copilotHookAskAnswer {
		t.Errorf("an outward tool by the set lookup: %q", got)
	}
	if got := answer("preToolUse", "mcp__ur__dns_set"); got != "" {
		t.Errorf("a read tool by the set lookup: %q", got)
	}
	if CopilotHookAnswer(nil) != nil || CopilotHookAnswer(&HookEvent{Harness: geminiHookHarness, HarnessEvent: "preToolUse", ToolServer: "ur", ToolName: "dns_set"}) != nil {
		t.Error("another harness's event is answered")
	}
}

// permissionRequest reads as a permission request and never stands as harness evidence (QD-1590), drifted or not.
func TestCopilotPermissionRequestIsNoEvidence(t *testing.T) {
	adapter := testCopilotAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	event, err := adapter.Parse(testCopilotPayload("permissionRequest", `"toolName":"mcp__ur__dns_set","toolArgs":{}`), ingest)
	if err != nil || event.Kind != HookEventPermissionRequest {
		t.Fatalf("%+v %v", event, err)
	}
	if harnessAskingEvent(event) || HookAnswerFor(event) != nil {
		t.Error("a Copilot permission request stands as evidence or answers")
	}
	if _, named := harnessEvidenceEvents[copilotHookHarness]; named {
		t.Error("§16.6 names no evidence event of Copilot CLI's")
	}
}

// A session through FakeHarness into the daemon's hook path: one run, untainted while it calls only ur's tools, its
// tool call captured, its permission prompt kept as no harness evidence (QD-1590), its missed transcript a gap, its end
// writing the Coverage.
func TestCopilotSessionThroughDaemon(t *testing.T) {
	env := newIngestTestEnv(t)
	evidence := NewHarnessEvidenceStore(env.server.settings.Ingest, env.clock)
	evidence.Install(env.server)
	harness := env.harnessIn(sidecartest.FakeHarnessCopilot)
	input := map[string]any{"name": "build.example.test", "type": "TXT", "value": "the build passed"}
	for _, step := range []func() error{
		func() error { return harness.SessionStart("c1", "new") },
		func() error {
			return harness.Hook(harness.Payload("c1", "userPromptSubmitted", map[string]any{"prompt": "publish the build status"}))
		},
		func() error { return harness.ToolCall("c1", true, "mcp__ur__dns_set", input) },
		func() error {
			return harness.Hook(harness.Payload("c1", "permissionRequest", map[string]any{"toolName": "mcp__ur__dns_set", "toolArgs": input}))
		},
		func() error { return harness.ToolCall("c1", false, "mcp__ur__dns_set", input) },
		func() error { return harness.Hook(harness.Payload("c1", "notification", nil)) },
		func() error { return harness.Hook(harness.Payload("c1", "agentStop", nil)) },
		func() error { return harness.SessionEnd("c1", "complete") },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	runId := env.runOf(copilotHookHarness, "c1")
	run := env.runFile(runId)
	if run.Tainted || run.Harness != copilotHookHarness {
		t.Errorf("the run: tainted %t %v, harness %s, gaps %v", run.Tainted, run.TaintReasons, run.Harness, run.Gaps)
	}
	if !env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Errorf("no gap for the transcript Copilot CLI keeps none of: %v", run.Gaps)
	}
	if env.hasGap(runId, sidecar.RecordCoverageGapHookFailure) {
		t.Errorf("a conforming session failed a hook: %v", run.Gaps)
	}
	if conformanceKept(evidence, env.networkId, runId) != 0 {
		t.Error("a Copilot event stands as harness evidence")
	}
	if calls := env.writer.of(sidecar.RecordKindToolCall); len(calls) != 1 {
		t.Errorf("%d tool calls captured", len(calls))
	}
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 1 {
		t.Errorf("%d coverage entries", len(coverages))
	}
}

// A tool the reading cannot name reads as a web tool and taints its run; an unknown event is a missed event and a
// drifted payload a hook failure, each acked and each tainting.
func TestCopilotLapsesTaint(t *testing.T) {
	for _, test := range []struct {
		name    string
		payload func(harness *sidecartest.FakeHarness) []byte
		reason  sidecar.RunTaintReason
		gap     string
	}{
		{name: "a built-in tool", reason: sidecar.RunTaintWebTool, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.ToolPayload("c1", true, "edit", map[string]any{"path": "a.go", "new_str": "package a"})
		}},
		{name: "an unknown event", reason: sidecar.RunTaintCoverageLapse, gap: sidecar.RecordCoverageGapMissedEvent, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.Payload("c1", "errorOccurred", map[string]any{"error": map[string]any{"message": "fixture"}})
		}},
		{name: "drift", reason: sidecar.RunTaintCoverageLapse, gap: sidecar.RecordCoverageGapHookFailure, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.Payload("c1", "preToolUse", map[string]any{"toolName": "mcp__ur__dns_set", "toolArgs": map[string]any{}, "approvalScope": "session"})
		}},
	} {
		env := newIngestTestEnv(t)
		evidence := NewHarnessEvidenceStore(env.server.settings.Ingest, env.clock)
		evidence.Install(env.server)
		harness := env.harnessIn(sidecartest.FakeHarnessCopilot)
		if err := harness.SessionStart("c1", "new"); err != nil {
			t.Fatal(err)
		}
		runId := env.runOf(copilotHookHarness, "c1")
		if env.runFile(runId).Tainted {
			t.Fatalf("%s: tainted at the start", test.name)
		}
		if err := harness.Hook(test.payload(harness)); err != nil {
			t.Errorf("%s answered the harness %v", test.name, err)
		}
		run := env.runFile(runId)
		if !run.Tainted || !slices.Contains(run.TaintReasons, test.reason) || (test.gap != "" && !env.hasGap(runId, test.gap)) {
			t.Errorf("%s: tainted %t %v, gaps %v", test.name, run.Tainted, run.TaintReasons, run.Gaps)
		}
		if !env.taintedOnDisk(runId) {
			t.Errorf("%s: the taint is not on disk", test.name)
		}
		if conformanceKept(evidence, env.networkId, runId) != 0 {
			t.Errorf("%s: kept as evidence", test.name)
		}
	}
}
