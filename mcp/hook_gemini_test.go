//go:build !js && !ios && !android && !sdk_mobile_bind

// Gemini CLI's hook adapter (hook_gemini.go), the design's reading: each of §16.7's eight events parses, a field the
// reading does not name is drift and an event it does not name is missed, a payload that does not read is refused by
// its field's name alone, ur's outward tools are asked about with no daemon, and a session through FakeHarness into the
// daemon's hook path binds one run that stays untainted while it calls only ur's tools, keeps no harness evidence
// (QD-1590) and is tainted by a tool the reading cannot name.

package mcp

import (
	"crypto/sha256"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Gemini CLI payload of event with fields beside the common ones.
func testGeminiPayload(event string, fields string) []byte {
	payload := `{"session_id":"g1","transcript_path":"/tmp/sidecartest/g1.jsonl","cwd":"/tmp/sidecartest/project","hook_event_name":"` + event + `"`
	if fields != "" {
		payload += "," + fields
	}
	return []byte(payload + "}")
}

// The adapter registered for gemini.
func testGeminiAdapter(t *testing.T) HookAdapter {
	t.Helper()
	adapter, ok := HookAdapterFor(geminiHookHarness)
	if !ok || adapter.Harness() != geminiHookHarness || adapter.Version() != 1 || !adapter.ReportsSessionStart() {
		t.Fatalf("the gemini adapter: %v %t", adapter, ok)
	}
	return adapter
}

// Each of §16.7's eight events reads as its kind, with the fields the reading names and no more.
func TestGeminiHookReadsEachEvent(t *testing.T) {
	adapter := testGeminiAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	input := `{"to":["someone@mail.example"],"subject":"a report"}`
	for _, test := range []struct {
		event  string
		fields string
		kind   HookEventKind
	}{
		{event: "SessionStart", fields: `"source":"startup"`, kind: HookEventSessionStart},
		{event: "BeforeAgent", fields: `"prompt":"mail the report"`, kind: HookEventUserPrompt},
		{event: "BeforeModel", kind: HookEventOther},
		{event: "BeforeTool", fields: `"tool_name":"mcp__ur__mail_send","tool_input":` + input, kind: HookEventPreToolUse},
		{event: "AfterTool", fields: `"tool_name":"mcp__ur__mail_send","tool_input":` + input + `,"tool_response":{"content":[]}`, kind: HookEventPostToolUse},
		{event: "AfterModel", kind: HookEventOther},
		{event: "AfterAgent", kind: HookEventStop},
		{event: "SessionEnd", fields: `"reason":"exit"`, kind: HookEventSessionEnd},
	} {
		event, err := adapter.Parse(testGeminiPayload(test.event, test.fields), ingest)
		if err != nil {
			t.Fatalf("%s: %v", test.event, err)
		}
		if event.Harness != geminiHookHarness || event.AdapterVersion != 1 || event.HarnessEvent != test.event || event.Kind != test.kind ||
			event.SessionId != "g1" || event.Cwd != "/tmp/sidecartest/project" || event.TranscriptPath != "/tmp/sidecartest/g1.jsonl" ||
			event.Unknown || event.Drifted || event.Model != "" || event.PermissionMode != "" || event.ToolUseId != "" || len(event.Paths) != 0 {
			t.Errorf("%s read as %+v", test.event, event)
		}
		if test.kind == HookEventPreToolUse || test.kind == HookEventPostToolUse {
			canonical, err := sidecar.CanonicalJson([]byte(input))
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(canonical)
			if event.ToolKind != HookToolMcp || event.ToolServer != urMcpServerName || event.ToolName != "mail_send" || event.WebTool ||
				string(event.ToolInputSha256) != string(sum[:]) {
				t.Errorf("%s's tool read as %+v", test.event, event)
			}
		}
	}
	if !slices.Equal(slices.Sorted(maps.Keys(geminiHookEventFields)), []string{"AfterAgent", "AfterModel", "AfterTool", "BeforeAgent", "BeforeModel", "BeforeTool", "SessionEnd", "SessionStart"}) {
		t.Error("the version reads other events than §16.7's eight")
	}
}

// SessionStart's startup and clear open a fresh session; any other source, or none, carries earlier context.
func TestGeminiSessionStartSources(t *testing.T) {
	adapter := testGeminiAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for source, start := range map[string]HookStart{"startup": HookStartFresh, "clear": HookStartFresh, "resume": HookStartResumed,
		"compact": HookStartResumed, "fork": HookStartResumed, "": HookStartResumed} {
		event, err := adapter.Parse(testGeminiPayload("SessionStart", `"source":"`+source+`"`), ingest)
		if err != nil || event.Start != start {
			t.Errorf("source %q: %+v %v", source, event, err)
		}
	}
	if event, err := adapter.Parse(testGeminiPayload("SessionStart", ""), ingest); err != nil || event.Start != HookStartResumed {
		t.Errorf("no source: %+v %v", event, err)
	}
}

// A field the reading does not name on its event is drift, a key that differs in case among them; an event of a name
// the version does not read is missed, Unknown, and still binds.
func TestGeminiHookDriftAndUnknownEvents(t *testing.T) {
	adapter := testGeminiAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, payload := range [][]byte{
		testGeminiPayload("SessionStart", `"source":"startup","model":"a-model"`),
		testGeminiPayload("BeforeTool", `"tool_name":"mcp__ur__mail_send","tool_input":{},"tool_use_id":"t1"`),
		testGeminiPayload("BeforeTool", `"tool_name":"mcp__ur__mail_send","tool_input":{},"permission_mode":"default"`),
		testGeminiPayload("BeforeModel", `"llm_request":{}`),
		testGeminiPayload("AfterAgent", `"prompt_response":"done"`),
		testGeminiPayload("SessionEnd", `"reason":"exit","Session_Id":"g2"`),
	} {
		event, err := adapter.Parse(payload, ingest)
		if err != nil || !event.Drifted || event.Unknown || event.SessionId != "g1" {
			t.Errorf("%s read as %+v %v", payload, event, err)
		}
	}
	event, err := adapter.Parse(testGeminiPayload("Notification", `"message":"waiting"`), ingest)
	if err != nil || !event.Unknown || event.Drifted || event.Kind != HookEventOther || event.SessionId != "g1" {
		t.Errorf("an unknown event read as %+v %v", event, err)
	}
	// a tool name on an event that names none is drift, and reads no tool
	event, err = adapter.Parse(testGeminiPayload("AfterAgent", `"tool_name":"mcp__ur__mail_send"`), ingest)
	if err != nil || !event.Drifted || event.ToolName != "" || event.ToolKind != HookToolNone {
		t.Errorf("a tool name on AfterAgent read as %+v %v", event, err)
	}
}

// A payload that does not read is refused by its field's name alone, never its text (I-7): no object, a key twice,
// bytes after the object, a read field of another type, no session or event.
func TestGeminiHookRefusesUnreadable(t *testing.T) {
	adapter := testGeminiAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		payload string
		field   string
	}{
		{payload: ``, field: "json"},
		{payload: `null`, field: "json"},
		{payload: `[]`, field: "json"},
		{payload: `{"session_id":"secret-shaped-0000"`, field: "json"},
		{payload: `{"session_id":"g1","hook_event_name":"SessionEnd"} {}`, field: "json"},
		{payload: `{"session_id":"g1","session_id":"g2","hook_event_name":"SessionEnd"}`, field: "json"},
		{payload: `{"session_id":7,"hook_event_name":"SessionEnd"}`, field: "json"},
		{payload: `{"session_id":"g1","hook_event_name":"SessionEnd","cwd":["secret-shaped-0000"]}`, field: "json"},
		{payload: `{"session_id":"g1","hook_event_name":"BeforeTool","tool_name":{"name":"secret-shaped-0000"}}`, field: "json"},
		{payload: `{"hook_event_name":"SessionEnd"}`, field: "session_id"},
		{payload: `{"session_id":"","hook_event_name":"SessionEnd"}`, field: "session_id"},
		{payload: `{"session_id":"g1"}`, field: "hook_event_name"},
		{payload: `{"session_id":"g1","hook_event_name":null}`, field: "hook_event_name"},
	} {
		event, err := adapter.Parse([]byte(test.payload), ingest)
		if event != nil || !errors.Is(err, ErrHookPayload) || err.Error() != ErrHookPayload.Error()+": "+test.field {
			t.Errorf("%s: %+v %v, want the field %s", test.payload, event, err, test.field)
		}
		if err != nil && strings.Contains(err.Error(), "secret-shaped") {
			t.Errorf("%s: the refusal echoes the payload", test.payload)
		}
	}
}

// An MCP tool reads by its mcp__<server>__<tool> name; any other tool reads as a web tool, which taints, and names no
// path, since no table of Gemini CLI's own tools is pinned.
func TestGeminiHookToolKinds(t *testing.T) {
	adapter := testGeminiAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		toolName string
		kind     HookToolKind
		server   string
		name     string
		web      bool
	}{
		{toolName: "mcp__ur__mail_send", kind: HookToolMcp, server: "ur", name: "mail_send"},
		{toolName: "mcp__other__lookup", kind: HookToolMcp, server: "other", name: "lookup"},
		{toolName: "write_file", kind: HookToolWeb, name: "write_file", web: true},
		{toolName: "run_shell_command", kind: HookToolWeb, name: "run_shell_command", web: true},
		{toolName: "Edit", kind: HookToolWeb, name: "Edit", web: true},
		{toolName: "mcp__ur", kind: HookToolWeb, name: "mcp__ur", web: true},
	} {
		for _, hookEvent := range []string{"BeforeTool", "AfterTool"} {
			payload := testGeminiPayload(hookEvent, `"tool_name":"`+test.toolName+`","tool_input":{"file_path":"/tmp/sidecartest/project/a.go","command":"ls"}`)
			event, err := adapter.Parse(payload, ingest)
			if err != nil || event.ToolKind != test.kind || event.ToolServer != test.server || event.ToolName != test.name ||
				event.WebTool != test.web || len(event.Paths) != 0 || event.ToolInputSha256 == nil {
				t.Errorf("%s %s read as %+v %v", hookEvent, test.toolName, event, err)
			}
		}
	}
	event, err := adapter.Parse(testGeminiPayload("BeforeTool", `"tool_name":"mcp__ur__mail_send"`), ingest)
	if err != nil || event.ToolInputSha256 != nil || event.ToolName != "mail_send" {
		t.Errorf("a call with no arguments read as %+v %v", event, err)
	}
}

// BeforeTool asks about ur's outward tools from the binary's own catalog, with no daemon: a tool the catalog names
// outward (§16.5's O tier, which Claude Code's ask rule names too) or does not name, and nothing for one it names in
// another tier, mail_send's W among them, another server's tool or any other event.
func TestGeminiAsksForOutwardTools(t *testing.T) {
	adapter := testGeminiAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	answer := func(hookEvent string, toolName string) string {
		event, err := adapter.Parse(testGeminiPayload(hookEvent, `"tool_name":"`+toolName+`","tool_input":{}`), ingest)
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
		if got := answer("BeforeTool", "mcp__ur__"+tool); got != `{"decision":"ask"}` {
			t.Errorf("%s: %q", tool, got)
		}
	}
	for _, test := range []struct {
		hookEvent string
		toolName  string
		want      string
	}{
		{hookEvent: "BeforeTool", toolName: "mcp__ur__evs_read"},
		{hookEvent: "BeforeTool", toolName: "mcp__ur__mail_send"},
		{hookEvent: "BeforeTool", toolName: "mcp__ur__not_in_catalog", want: `{"decision":"ask"}`},
		{hookEvent: "BeforeTool", toolName: "mcp__other__mail_send"},
		{hookEvent: "BeforeTool", toolName: "write_file"},
		{hookEvent: "AfterTool", toolName: "mcp__ur__dns_set"},
	} {
		if got := answer(test.hookEvent, test.toolName); got != test.want {
			t.Errorf("%s %s: %q, want %q", test.hookEvent, test.toolName, got, test.want)
		}
	}
	// the recording's BeforeTool, an O tool's
	recorded, err := os.ReadFile(filepath.Join("..", "testdata", "harness", "gemini", "docs-2026-12-01", "events", "05-BeforeTool-dns_set.json"))
	if err != nil {
		t.Fatal(err)
	}
	if event, err := adapter.Parse(recorded, ingest); err != nil || string(HookAnswerFor(event)) != `{"decision":"ask"}` {
		t.Errorf("the recording's BeforeTool: %+v %v", event, err)
	}
	// the tier lookup a catalog sets takes the place of the design's table
	defer hookToolTiers.Store(nil)
	SetHookToolTiers(func(name string) (bool, bool) { return name == "evs_read", name == "evs_read" || name == "dns_set" })
	if got := answer("BeforeTool", "mcp__ur__evs_read"); got != `{"decision":"ask"}` {
		t.Errorf("an outward tool by the set lookup: %q", got)
	}
	if got := answer("BeforeTool", "mcp__ur__dns_set"); got != "" {
		t.Errorf("a read tool by the set lookup: %q", got)
	}
	if GeminiHookAnswer(nil) != nil || GeminiHookAnswer(&HookEvent{Harness: grokHookHarness, HarnessEvent: "BeforeTool", ToolServer: "ur", ToolName: "dns_set"}) != nil {
		t.Error("another harness's event is answered")
	}
}

// A session through FakeHarness into the daemon's hook path: one run, untainted while it calls only ur's tools, its
// tool call captured, its asking event kept as no harness evidence (QD-1590), its end writing the Coverage.
func TestGeminiSessionThroughDaemon(t *testing.T) {
	env := newIngestTestEnv(t)
	evidence := NewHarnessEvidenceStore(env.server.settings.Ingest, env.clock)
	evidence.Install(env.server)
	harness := env.harnessIn(sidecartest.FakeHarnessGemini)
	// the transcript FakeHarness's payloads name, which the run tails at AfterAgent and SessionEnd
	transcript := filepath.Join(env.cwd, ".transcripts", "g1.jsonl")
	if err := os.MkdirAll(filepath.Dir(transcript), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcript, []byte(`{"type":"user","message":{"role":"user","content":"mail the report"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"to": []string{"someone@mail.example"}, "subject": "a report"}
	for _, step := range []func() error{
		func() error { return harness.SessionStart("g1", "startup") },
		func() error {
			return harness.Hook(harness.Payload("g1", "BeforeAgent", map[string]any{"prompt": "mail the report"}))
		},
		func() error { return harness.Hook(harness.Payload("g1", "BeforeModel", nil)) },
		func() error { return harness.Hook(harness.Payload("g1", "AfterModel", nil)) },
		func() error { return harness.ToolCall("g1", true, "mcp__ur__mail_send", input) },
		func() error { return harness.ToolCall("g1", false, "mcp__ur__mail_send", input) },
		func() error { return harness.Hook(harness.Payload("g1", "AfterAgent", nil)) },
		func() error { return harness.SessionEnd("g1", "exit") },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	runId := env.runOf(geminiHookHarness, "g1")
	run := env.runFile(runId)
	if run.Tainted || run.Harness != geminiHookHarness {
		t.Errorf("the run: tainted %t %v, harness %s, gaps %v", run.Tainted, run.TaintReasons, run.Harness, run.Gaps)
	}
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) || env.hasGap(runId, sidecar.RecordCoverageGapHookFailure) {
		t.Errorf("a conforming session lapsed: %v", run.Gaps)
	}
	if conformanceKept(evidence, env.networkId, runId) != 0 {
		t.Error("a Gemini event stands as harness evidence")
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
func TestGeminiLapsesTaint(t *testing.T) {
	for _, test := range []struct {
		name    string
		payload func(harness *sidecartest.FakeHarness) []byte
		reason  sidecar.RunTaintReason
		gap     string
	}{
		{name: "a built-in tool", reason: sidecar.RunTaintWebTool, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.ToolPayload("g1", true, "write_file", map[string]any{"file_path": "a.go", "content": "package a"})
		}},
		{name: "an unknown event", reason: sidecar.RunTaintCoverageLapse, gap: sidecar.RecordCoverageGapMissedEvent, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.Payload("g1", "Notification", map[string]any{"message": "waiting"})
		}},
		{name: "drift", reason: sidecar.RunTaintCoverageLapse, gap: sidecar.RecordCoverageGapHookFailure, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.Payload("g1", "BeforeTool", map[string]any{"tool_name": "mcp__ur__mail_send", "tool_input": map[string]any{}, "approval_scope": "session"})
		}},
	} {
		env := newIngestTestEnv(t)
		evidence := NewHarnessEvidenceStore(env.server.settings.Ingest, env.clock)
		evidence.Install(env.server)
		harness := env.harnessIn(sidecartest.FakeHarnessGemini)
		if err := harness.SessionStart("g1", "startup"); err != nil {
			t.Fatal(err)
		}
		runId := env.runOf(geminiHookHarness, "g1")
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
