//go:build !js && !ios && !android && !sdk_mobile_bind

// Antigravity's hook adapter (hook_agy.go), the design's reading: each of §16.7's six events parses, a field the reading
// does not name is drift and an event it does not name is missed, a payload that does not read is refused by its
// field's name alone and taints the run of the harness that ran the hook, ur's outward tools are force-asked with no
// daemon, and a session through FakeHarness into the daemon's hook path binds one run that stays untainted while it
// calls only ur's tools, keeps no harness evidence (QD-1590), writes no Coverage before it idles, since no Antigravity
// event ends a session, and is tainted by a tool the reading cannot name.

package mcp

import (
	"context"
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

// An Antigravity payload of event with fields beside the common ones.
func testAgyPayload(event string, fields string) []byte {
	payload := `{"conversationId":"a1","transcriptPath":"/tmp/sidecartest/a1.jsonl","cwd":"/tmp/sidecartest/project","hookEventName":"` +
		event + `","modelName":"fixture-model"`
	if fields != "" {
		payload += "," + fields
	}
	return []byte(payload + "}")
}

// The adapter registered for agy.
func testAgyAdapter(t *testing.T) HookAdapter {
	t.Helper()
	adapter, ok := HookAdapterFor(agyHookHarness)
	if !ok || adapter.Harness() != agyHookHarness || adapter.Version() != 1 || !adapter.ReportsSessionStart() {
		t.Fatalf("the agy adapter: %v %t", adapter, ok)
	}
	return adapter
}

// Each of §16.7's six events reads as its kind, with the fields the reading names and no more: the conversation's id,
// its transcript, its directory and its model in every one.
func TestAgyHookReadsEachEvent(t *testing.T) {
	adapter := testAgyAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	input := `{"to":["someone@mail.example"],"subject":"a report"}`
	for _, test := range []struct {
		event  string
		fields string
		kind   HookEventKind
	}{
		{event: "SessionStart", fields: `"source":"startup"`, kind: HookEventSessionStart},
		{event: "PreInvocation", fields: `"prompt":"mail the report"`, kind: HookEventUserPrompt},
		{event: "PreToolUse", fields: `"toolName":"mcp__ur__mail_send","toolInput":` + input, kind: HookEventPreToolUse},
		{event: "PostToolUse", fields: `"toolName":"mcp__ur__mail_send","toolInput":` + input + `,"toolResponse":{"content":[]}`, kind: HookEventPostToolUse},
		{event: "PostInvocation", kind: HookEventOther},
		{event: "Stop", kind: HookEventStop},
	} {
		event, err := adapter.Parse(testAgyPayload(test.event, test.fields), ingest)
		if err != nil {
			t.Fatalf("%s: %v", test.event, err)
		}
		if event.Harness != agyHookHarness || event.AdapterVersion != 1 || event.HarnessEvent != test.event || event.Kind != test.kind ||
			event.SessionId != "a1" || event.Cwd != "/tmp/sidecartest/project" || event.TranscriptPath != "/tmp/sidecartest/a1.jsonl" ||
			event.Model != "fixture-model" || event.Unknown || event.Drifted || event.PermissionMode != "" || event.ToolUseId != "" ||
			len(event.Paths) != 0 {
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
	if !slices.Equal(slices.Sorted(maps.Keys(agyHookEventFields)), []string{"PostInvocation", "PostToolUse", "PreInvocation", "PreToolUse", "SessionStart", "Stop"}) {
		t.Error("the version reads other events than §16.7's six")
	}
	hooked := []string{}
	for _, event := range agyHookEvents {
		hooked = append(hooked, event.name)
	}
	if !slices.Equal(slices.Sorted(maps.Keys(agyHookEventFields)), slices.Sorted(slices.Values(hooked))) {
		t.Errorf("the install hooks %v, the adapter reads %v", hooked, slices.Sorted(maps.Keys(agyHookEventFields)))
	}
	// the model is optional: an event without it reads, naming none
	event, err := adapter.Parse([]byte(`{"conversationId":"a1","hookEventName":"Stop"}`), ingest)
	if err != nil || event.Model != "" || event.Drifted || event.Kind != HookEventStop {
		t.Errorf("an event with no model read as %+v %v", event, err)
	}
}

// SessionStart's startup and clear open a fresh session; any other source, or none, carries earlier context.
func TestAgySessionStartSources(t *testing.T) {
	adapter := testAgyAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for source, start := range map[string]HookStart{"startup": HookStartFresh, "clear": HookStartFresh, "resume": HookStartResumed,
		"compact": HookStartResumed, "fork": HookStartResumed, "": HookStartResumed} {
		event, err := adapter.Parse(testAgyPayload("SessionStart", `"source":"`+source+`"`), ingest)
		if err != nil || event.Start != start {
			t.Errorf("source %q: %+v %v", source, event, err)
		}
	}
	if event, err := adapter.Parse(testAgyPayload("SessionStart", ""), ingest); err != nil || event.Start != HookStartResumed {
		t.Errorf("no source: %+v %v", event, err)
	}
}

// A field the reading does not name on its event is drift, the Claude Code family's snake_case spellings and a key that
// differs in case among them; an event of a name the version does not read is missed, Unknown, and still binds.
func TestAgyHookDriftAndUnknownEvents(t *testing.T) {
	adapter := testAgyAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, payload := range [][]byte{
		testAgyPayload("SessionStart", `"source":"startup","model":"a-model"`),
		testAgyPayload("PreToolUse", `"toolName":"mcp__ur__mail_send","toolInput":{},"toolUseId":"t1"`),
		testAgyPayload("PreToolUse", `"tool_name":"mcp__ur__mail_send","tool_input":{}`),
		testAgyPayload("PreToolUse", `"toolName":"mcp__ur__mail_send","toolInput":{},"toolResponse":{}`),
		testAgyPayload("PreInvocation", `"prompt":"mail the report","injectSteps":[]`),
		testAgyPayload("Stop", `"continue":true`),
		testAgyPayload("PostInvocation", `"prompt":"mail the report"`),
		testAgyPayload("Stop", `"ConversationId":"a2"`),
		testAgyPayload("Stop", `"session_id":"a2"`),
	} {
		event, err := adapter.Parse(payload, ingest)
		if err != nil || !event.Drifted || event.Unknown || event.SessionId != "a1" {
			t.Errorf("%s read as %+v %v", payload, event, err)
		}
	}
	for _, name := range []string{"SessionEnd", "Notification", "BeforeTool", "preToolUse"} {
		event, err := adapter.Parse(testAgyPayload(name, `"message":"waiting"`), ingest)
		if err != nil || !event.Unknown || event.Drifted || event.Kind != HookEventOther || event.SessionId != "a1" {
			t.Errorf("an unknown event %s read as %+v %v", name, event, err)
		}
	}
	// a tool name on an event that names none is drift, and reads no tool
	event, err := adapter.Parse(testAgyPayload("Stop", `"toolName":"mcp__ur__mail_send"`), ingest)
	if err != nil || !event.Drifted || event.ToolName != "" || event.ToolKind != HookToolNone {
		t.Errorf("a tool name on Stop read as %+v %v", event, err)
	}
}

// A payload that does not read is refused by its field's name alone, never its text (I-7): no object, a key twice,
// bytes after the object, a read field of another type, no conversation or event, and another harness's spelling.
func TestAgyHookRefusesUnreadable(t *testing.T) {
	adapter := testAgyAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		payload string
		field   string
	}{
		{payload: ``, field: "json"},
		{payload: `null`, field: "json"},
		{payload: `[]`, field: "json"},
		{payload: `{"conversationId":"secret-shaped-0000"`, field: "json"},
		{payload: `{"conversationId":"a1","hookEventName":"Stop"} {}`, field: "json"},
		{payload: `{"conversationId":"a1","conversationId":"a2","hookEventName":"Stop"}`, field: "json"},
		{payload: `{"conversationId":7,"hookEventName":"Stop"}`, field: "json"},
		{payload: `{"conversationId":"a1","hookEventName":"Stop","modelName":["secret-shaped-0000"]}`, field: "json"},
		{payload: `{"conversationId":"a1","hookEventName":"PreToolUse","toolName":{"name":"secret-shaped-0000"}}`, field: "json"},
		{payload: `{"hookEventName":"Stop"}`, field: "conversationId"},
		{payload: `{"conversationId":"","hookEventName":"Stop"}`, field: "conversationId"},
		{payload: `{"conversationId":"a1"}`, field: "hookEventName"},
		{payload: `{"conversationId":"a1","hookEventName":null}`, field: "hookEventName"},
		// Gemini CLI's spelling of the same event, which Antigravity's reading does not take
		{payload: string(testGeminiPayload("BeforeTool", `"tool_name":"mcp__ur__dns_set","tool_input":{}`)), field: "conversationId"},
		// a payload naming the transcript alone, as the first draft read it
		{payload: `{"transcriptPath":"/tmp/sidecartest/a1.jsonl","conversationId":"a1"}`, field: "hookEventName"},
	} {
		event, err := adapter.Parse([]byte(test.payload), ingest)
		if event != nil || !errors.Is(err, ErrHookPayload) || err.Error() != ErrHookPayload.Error()+": "+test.field {
			t.Errorf("%s: %+v %v, want the field %s", test.payload, event, err, test.field)
		}
		if err != nil && strings.Contains(err.Error(), "secret-shaped") {
			t.Errorf("%s: the refusal echoes the payload", test.payload)
		}
	}
	// and Gemini CLI's reading takes no Antigravity payload
	if event, err := testGeminiAdapter(t).Parse(testAgyPayload("PreToolUse", `"toolName":"mcp__ur__dns_set","toolInput":{}`), ingest); event != nil ||
		!errors.Is(err, ErrHookPayload) {
		t.Errorf("gemini read an Antigravity payload: %+v %v", event, err)
	}
}

// An MCP tool reads by its mcp__<server>__<tool> name; any other tool reads as a web tool, which taints, and names no
// path, since no table of Antigravity's own tools is pinned.
func TestAgyHookToolKinds(t *testing.T) {
	adapter := testAgyAdapter(t)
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
		{toolName: "write_to_file", kind: HookToolWeb, name: "write_to_file", web: true},
		{toolName: "run_command", kind: HookToolWeb, name: "run_command", web: true},
		{toolName: "Edit", kind: HookToolWeb, name: "Edit", web: true},
		{toolName: "mcp__ur", kind: HookToolWeb, name: "mcp__ur", web: true},
	} {
		for _, hookEvent := range []string{"PreToolUse", "PostToolUse"} {
			payload := testAgyPayload(hookEvent, `"toolName":"`+test.toolName+`","toolInput":{"file_path":"/tmp/sidecartest/project/a.go","command":"ls"}`)
			event, err := adapter.Parse(payload, ingest)
			if err != nil || event.ToolKind != test.kind || event.ToolServer != test.server || event.ToolName != test.name ||
				event.WebTool != test.web || len(event.Paths) != 0 || event.ToolInputSha256 == nil {
				t.Errorf("%s %s read as %+v %v", hookEvent, test.toolName, event, err)
			}
		}
	}
	event, err := adapter.Parse(testAgyPayload("PreToolUse", `"toolName":"mcp__ur__mail_send"`), ingest)
	if err != nil || event.ToolInputSha256 != nil || event.ToolName != "mail_send" {
		t.Errorf("a call with no arguments read as %+v %v", event, err)
	}
}

// PreToolUse answers force_ask for ur's outward tools from the binary's own catalog, with no daemon: a tool the catalog
// names outward (§16.5's O tier, which Claude Code's ask rule names too) or does not name, and nothing for one it names
// in another tier, mail_send's W among them, another server's tool or any other event.
func TestAgyForceAsksForOutwardTools(t *testing.T) {
	adapter := testAgyAdapter(t)
	ingest := sidecar.DefaultSidecarSettings().Ingest
	answer := func(hookEvent string, toolName string) string {
		event, err := adapter.Parse(testAgyPayload(hookEvent, `"toolName":"`+toolName+`","toolInput":{}`), ingest)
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
		if got := answer("PreToolUse", "mcp__ur__"+tool); got != `{"decision":"force_ask"}` {
			t.Errorf("%s: %q", tool, got)
		}
	}
	for _, test := range []struct {
		hookEvent string
		toolName  string
		want      string
	}{
		{hookEvent: "PreToolUse", toolName: "mcp__ur__evs_read"},
		{hookEvent: "PreToolUse", toolName: "mcp__ur__mail_send"},
		{hookEvent: "PreToolUse", toolName: "mcp__ur__not_in_catalog", want: `{"decision":"force_ask"}`},
		{hookEvent: "PreToolUse", toolName: "mcp__other__dns_set"},
		{hookEvent: "PreToolUse", toolName: "run_command"},
		{hookEvent: "PostToolUse", toolName: "mcp__ur__dns_set"},
	} {
		if got := answer(test.hookEvent, test.toolName); got != test.want {
			t.Errorf("%s %s: %q, want %q", test.hookEvent, test.toolName, got, test.want)
		}
	}
	for _, hookEvent := range []string{"SessionStart", "PreInvocation", "PostInvocation", "Stop"} {
		event, err := adapter.Parse(testAgyPayload(hookEvent, ""), ingest)
		if err != nil || HookAnswerFor(event) != nil {
			t.Errorf("%s answered: %+v %v", hookEvent, event, err)
		}
	}
	// the recording's PreToolUse, an O tool's
	recorded, err := os.ReadFile(filepath.Join("..", "testdata", "harness", "agy", "docs-2026-12-01", "events", "03-PreToolUse-dns_set.json"))
	if err != nil {
		t.Fatal(err)
	}
	if event, err := adapter.Parse(recorded, ingest); err != nil || string(HookAnswerFor(event)) != `{"decision":"force_ask"}` {
		t.Errorf("the recording's PreToolUse: %+v %v", event, err)
	}
	// a drifted PreToolUse still asks: the answer closes, whatever the payload's schema
	if event, err := adapter.Parse(testAgyPayload("PreToolUse", `"toolName":"mcp__ur__dns_set","toolInput":{},"approvalScope":"session"`), ingest); err != nil ||
		!event.Drifted || string(HookAnswerFor(event)) != `{"decision":"force_ask"}` {
		t.Errorf("a drifted PreToolUse: %+v %v", event, err)
	}
	// the tier lookup a catalog sets takes the place of the design's table
	defer hookToolTiers.Store(nil)
	SetHookToolTiers(func(name string) (bool, bool) { return name == "evs_read", name == "evs_read" || name == "dns_set" })
	if got := answer("PreToolUse", "mcp__ur__evs_read"); got != `{"decision":"force_ask"}` {
		t.Errorf("an outward tool by the set lookup: %q", got)
	}
	if got := answer("PreToolUse", "mcp__ur__dns_set"); got != "" {
		t.Errorf("a read tool by the set lookup: %q", got)
	}
	if AgyHookAnswer(nil) != nil || AgyHookAnswer(&HookEvent{Harness: geminiHookHarness, HarnessEvent: "PreToolUse", ToolServer: "ur", ToolName: "dns_set"}) != nil {
		t.Error("another harness's event is answered")
	}
}

// A session through FakeHarness into the daemon's hook path: one run, untainted while it calls only ur's tools, its
// model the conversation's, its tool call captured, its asking event kept as no harness evidence (QD-1590), and no
// Coverage at a turn's end, since no Antigravity event ends the session.
func TestAgySessionThroughDaemon(t *testing.T) {
	env := newIngestTestEnv(t)
	evidence := NewHarnessEvidenceStore(env.server.settings.Ingest, env.clock)
	evidence.Install(env.server)
	harness := env.harnessIn(sidecartest.FakeHarnessAgy)
	// the transcript FakeHarness's payloads name, which the run tails at Stop
	transcript := filepath.Join(env.cwd, ".transcripts", "a1.jsonl")
	if err := os.MkdirAll(filepath.Dir(transcript), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(transcript, []byte(`{"type":"user","message":{"role":"user","content":"mail the report"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"to": []string{"someone@mail.example"}, "subject": "a report"}
	for _, step := range []func() error{
		func() error { return harness.SessionStart("a1", "startup") },
		func() error {
			return harness.Hook(harness.Payload("a1", "PreInvocation", map[string]any{"prompt": "mail the report"}))
		},
		func() error { return harness.ToolCall("a1", true, "mcp__ur__mail_send", input) },
		func() error { return harness.ToolCall("a1", false, "mcp__ur__mail_send", input) },
		func() error { return harness.Hook(harness.Payload("a1", "PostInvocation", nil)) },
		func() error { return harness.Hook(harness.Payload("a1", "Stop", nil)) },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	runId := env.runOf(agyHookHarness, "a1")
	run := env.runFile(runId)
	if run.Tainted || run.Harness != agyHookHarness {
		t.Errorf("the run: tainted %t %v, harness %s, gaps %v", run.Tainted, run.TaintReasons, run.Harness, run.Gaps)
	}
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) || env.hasGap(runId, sidecar.RecordCoverageGapHookFailure) {
		t.Errorf("a conforming session lapsed: %v", run.Gaps)
	}
	if conformanceKept(evidence, env.networkId, runId) != 0 {
		t.Error("an Antigravity event stands as harness evidence")
	}
	if calls := env.writer.of(sidecar.RecordKindToolCall); len(calls) != 1 {
		t.Errorf("%d tool calls captured", len(calls))
	}
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 0 {
		t.Errorf("%d coverage entries before the session idled", len(coverages))
	}
}

// A tool the reading cannot name reads as a web tool and taints its run; an unknown event, a session end among them,
// is a missed event and a drifted payload a hook failure, each acked and each tainting.
func TestAgyLapsesTaint(t *testing.T) {
	for _, test := range []struct {
		name    string
		payload func(harness *sidecartest.FakeHarness) []byte
		reason  sidecar.RunTaintReason
		gap     string
	}{
		{name: "a built-in tool", reason: sidecar.RunTaintWebTool, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.ToolPayload("a1", true, "write_to_file", map[string]any{"file_path": "a.go", "content": "package a"})
		}},
		{name: "an unknown event", reason: sidecar.RunTaintCoverageLapse, gap: sidecar.RecordCoverageGapMissedEvent, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.Payload("a1", "Notification", map[string]any{"message": "waiting"})
		}},
		{name: "a session end", reason: sidecar.RunTaintCoverageLapse, gap: sidecar.RecordCoverageGapMissedEvent, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.Payload("a1", "SessionEnd", map[string]any{"reason": "exit"})
		}},
		{name: "drift", reason: sidecar.RunTaintCoverageLapse, gap: sidecar.RecordCoverageGapHookFailure, payload: func(harness *sidecartest.FakeHarness) []byte {
			return harness.Payload("a1", "PreToolUse", map[string]any{"toolName": "mcp__ur__mail_send", "toolInput": map[string]any{}, "approvalScope": "session"})
		}},
	} {
		env := newIngestTestEnv(t)
		evidence := NewHarnessEvidenceStore(env.server.settings.Ingest, env.clock)
		evidence.Install(env.server)
		harness := env.harnessIn(sidecartest.FakeHarnessAgy)
		if err := harness.SessionStart("a1", "startup"); err != nil {
			t.Fatal(err)
		}
		runId := env.runOf(agyHookHarness, "a1")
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

// A hook payload the reading refuses, run under an Antigravity session's harness process, taints that harness's run
// with a hook_failure gap and no other run, and reaches no capture: the refusal is the daemon's, never the person's.
func TestAgyUnreadableHookTaintsItsRun(t *testing.T) {
	ctx := context.Background()
	env := newHookTestEnv(t)
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		t.Error("an unreadable event reached hook capture")
		return nil
	})
	seedRun := func() *sidecar.RunFile {
		process := env.table.Spawn(env.terminal.Identity.Pid, "agy")
		run := &sidecar.RunFile{
			RunId:              sidecar.NewId(),
			Harness:            agyHookHarness,
			SessionIds:         []string{sidecar.NewId().String()},
			ProcessId:          process.Identity.Pid,
			ProcessStartMillis: process.Identity.StartMillis,
		}
		if err := env.network.runs.Create(ctx, run); err != nil {
			t.Fatal(err)
		}
		return run
	}
	callerRun := seedRun()
	otherRun := seedRun()
	shell := env.table.Spawn(callerRun.ProcessId, "sh")
	hook := env.table.Spawn(shell.Identity.Pid, "ur")
	hello := &sidecar.DaemonHello{
		Mode:    sidecar.DaemonModeHook,
		Harness: agyHookHarness,
		PeerPid: int64(hook.Identity.Pid),
	}
	for _, payload := range []string{
		`{"transcriptPath":"/tmp/sidecartest/a1.jsonl","conversationId":"a1"}`,
		`{"transcriptPath":"/tmp/sidecartest/a1.jsonl","session_id":"a1","hook_event_name":"PermissionRequest","tool_name":"mcp__ur__dns_set"}`,
	} {
		if err := env.sink(hello, []byte(payload)); !errors.Is(err, ErrHookPayload) {
			t.Fatalf("%s was taken: %v", payload, err)
		}
	}
	run, err := env.network.runs.Get(callerRun.RunId)
	failures := slices.ContainsFunc(run.Gaps, func(gap string) bool {
		code, _, _ := sidecar.RecordCoverageGapParse(gap)
		return code == sidecar.RecordCoverageGapHookFailure
	})
	if err != nil || !run.Tainted || !slices.Contains(run.TaintReasons, sidecar.RunTaintCoverageLapse) || !failures {
		t.Fatalf("the caller's run did not record its coverage lapse: %+v, %v", run, err)
	}
	if !env.taintedOnDisk(run.RunId) || env.taintedOnDisk(otherRun.RunId) {
		t.Fatal("the taint did not stay with the caller")
	}
	if runs, err := env.network.runs.List(ctx); err != nil || len(runs) != 2 {
		t.Fatalf("an unreadable event changed the runs: %v, %v", runs, err)
	}
}
