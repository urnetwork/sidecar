//go:build !js && !ios && !android && !sdk_mobile_bind

// The registry over the harnesses: their hook parsers and local answers, their installs and names, and the release's
// list, Ingest.InstallHarnesses, which `ur install` offers while `ur hook` and the daemon read every registered one.

package mcp

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Every stock installer uses the binary name assigned to its adapter in this release, and this release offers those
// alone.
func TestHarnessNamesAreBinaries(t *testing.T) {
	if got := HarnessNames(); !slices.Equal(got, []string{"claude", "codex", "grok"}) {
		t.Fatalf("install harnesses = %v", got)
	}
	if got := sidecar.DefaultSidecarSettings().Ingest.InstallHarnesses; !slices.Equal(got, []string{"claude", "codex", "grok"}) {
		t.Fatalf("the release's list = %v", got)
	}
}

// The hook ids select their actual adapters, and only Grok Build, Gemini CLI, Copilot CLI and Antigravity supply a
// local permission answer.
func TestHookRegistrySelectsCurrentAdapters(t *testing.T) {
	if got := HookHarnesses(); !slices.Equal(got, []string{"agy", "claude", "codex", "copilot", "gemini", "grok"}) {
		t.Fatalf("hook harnesses = %v", got)
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		id      string
		payload string
		kind    HookEventKind
		answer  string
	}{
		{
			id:      "agy",
			payload: `{"conversationId":"s1","hookEventName":"PreToolUse","toolName":"mcp__ur__dns_set","toolInput":{}}`,
			kind:    HookEventPreToolUse,
			answer:  `{"decision":"force_ask"}`,
		},
		{
			id:      "claude",
			payload: `{"session_id":"s1","hook_event_name":"SessionStart","source":"startup"}`,
			kind:    HookEventSessionStart,
		},
		{
			id:      "codex",
			payload: `{"session_id":"s1","hook_event_name":"SessionEnd"}`,
			kind:    HookEventSessionEnd,
		},
		{
			id:      "copilot",
			payload: `{"sessionId":"s1","hookEventName":"preToolUse","toolName":"mcp__ur__dns_set","toolArgs":{}}`,
			kind:    HookEventPreToolUse,
			answer:  `{"permissionDecision":"ask"}`,
		},
		{
			id:      "gemini",
			payload: `{"session_id":"s1","hook_event_name":"BeforeTool","tool_name":"mcp__ur__dns_set","tool_input":{}}`,
			kind:    HookEventPreToolUse,
			answer:  `{"decision":"ask"}`,
		},
		{
			id:      "grok",
			payload: `{"conversation_id":"s1","hook_event_name":"beforeMCPExecution","server":"ur","tool_name":"mail_send"}`,
			kind:    HookEventPreToolUse,
			answer:  `{"permission":"ask"}`,
		},
	} {
		adapter, ok := HookAdapterFor(test.id)
		if !ok || adapter.Harness() != test.id {
			t.Fatalf("missing hook adapter for %s", test.id)
		}
		event, err := adapter.Parse([]byte(test.payload), ingest)
		if err != nil {
			t.Fatalf("%s: %v", test.id, err)
		}
		if event == nil || event.Harness != test.id || event.Kind != test.kind || event.Unknown || event.Drifted {
			t.Fatalf("%s: unexpected hook event %+v", test.id, event)
		}
		answer := HookAnswerFor(event)
		if test.answer == "" && answer != nil {
			t.Errorf("%s: silent hook returned an answer %q", test.id, answer)
		}
		if got := string(answer); got != test.answer {
			t.Errorf("%s: hook answer = %q, want %q", test.id, got, test.answer)
		}
	}
	// The former internal identifier must take the same path as any unknown harness.
	for _, unknown := range []string{"unregistered", "claude-code", "cursor"} {
		if adapter, ok := HookAdapterFor(unknown); ok || adapter != nil {
			t.Fatalf("unknown harness %q has a hook adapter", unknown)
		}
	}
	if answer := HookAnswerFor(&HookEvent{Harness: "unregistered"}); answer != nil {
		t.Errorf("unregistered harness has a hook answer %q", answer)
	}
}

// Every registered harness has each part of its descriptor set or refused: a name, a hook adapter of its own id, an
// install, the models its mail line names, a fail-closed note, exporter settings or the reason for none, gateway
// settings or the refusal, an evidence event that stands by ur hook's ask only where ur hook answers, and paths held
// before an edit or read back after it, not both; the release's list names registered installs alone; and the
// installs are the registry's.
func TestHarnessRegistryIsWhole(t *testing.T) {
	for _, harness := range HookHarnesses() {
		entry := mcpHarnesses[harness]
		if entry.name == "" || entry.hook == nil || entry.hook.Harness() != harness || entry.install == nil || entry.ownModels == "" {
			t.Errorf("%s's descriptor is not whole: %+v", harness, entry)
		}
		if entry.failClosedNote == "" {
			t.Errorf("%s has no fail-closed note", harness)
		}
		if entry.exportsTelemetry == (entry.telemetryNone != "") {
			t.Errorf("%s's exporter: %t, reason %q", harness, entry.exportsTelemetry, entry.telemetryNone)
		}
		if _, renders := entry.install.(harnessGatewayAdapter); entry.gatewayRefusal == "" && !renders {
			t.Errorf("%s neither renders gateway settings nor refuses them", harness)
		}
		if entry.evidenceByAnswer && (entry.evidenceEvent == "" || entry.hookAnswer == nil) {
			t.Errorf("%s's evidence stands by an ask ur hook does not print", harness)
		}
		if entry.holdsPaths && entry.restoreBefore != nil {
			t.Errorf("%s both holds its paths and reads them back", harness)
		}
		if entry.otlpPassedOver && len(entry.otlpNames) == 0 {
			t.Errorf("%s passes over records nothing names it in", harness)
		}
		for _, word := range entry.otlpNames {
			if word == "" || word != strings.ToLower(word) {
				t.Errorf("%s's OTLP word %q", harness, word)
			}
		}
		if harnessInstallAdapters[harness] != entry.install {
			t.Errorf("%s's install is not the registry's", harness)
		}
		if HarnessDisplayName(harness) != entry.name {
			t.Errorf("%s reads as %q", harness, HarnessDisplayName(harness))
		}
	}
	if len(harnessInstallAdapters) != len(mcpHarnesses) {
		t.Errorf("%d installs, %d harnesses", len(harnessInstallAdapters), len(mcpHarnesses))
	}
	for _, harness := range sidecar.DefaultSidecarSettings().Ingest.InstallHarnesses {
		if _, ok := mcpHarnesses[harness]; !ok {
			t.Errorf("the release's list names %q, which no harness registers", harness)
		}
	}
	if HarnessDisplayName("notepad") != "notepad" {
		t.Error("an unregistered harness has a name")
	}
	if name, provider := HarnessOwnModels("notepad"); name != "" || provider != "" {
		t.Error("an unregistered harness names models")
	}
}

// Every registered install the release's list does not hold is refused as not in this release, saying when it comes,
// before anything is read or written; one the list holds plans; and a name no harness registers is unknown.
func TestInstallRefusesUnreleased(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	unreleased := []string{}
	for _, harness := range HookHarnesses() {
		if !slices.Contains(ingest.InstallHarnesses, harness) {
			unreleased = append(unreleased, harness)
		}
	}
	if len(unreleased) == 0 {
		t.Fatal("every registered harness is released")
	}
	for _, harness := range unreleased {
		home, state := t.TempDir(), t.TempDir()
		args := testHarnessArgs(harness, home, state)
		plan, err := PlanHarnessInstall(args)
		if plan != nil || !errors.Is(err, ErrHarnessUnreleased) || !strings.Contains(err.Error(), HarnessDisplayName(harness)) ||
			!strings.Contains(err.Error(), "ur hook "+harness) {
			t.Errorf("%s: %v, %v", harness, plan, err)
		}
		for _, directory := range []string{home, state} {
			if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
				t.Errorf("%s: the refused install left %v %v", harness, entries, err)
			}
		}
		if slices.Contains(HarnessNames(), harness) || slices.Contains(HarnessNamesReleased(ingest), harness) {
			t.Errorf("%s is offered", harness)
		}
		// a list that holds it, as a live conformance run's does, plans its install
		released := sidecar.DefaultSidecarSettings().Ingest
		released.InstallHarnesses = append(released.InstallHarnesses, harness)
		args.Ingest = released
		if plan, err := PlanHarnessInstall(args); err != nil || plan == nil {
			t.Errorf("%s on the list: %v", harness, err)
		} else {
			plan.Close()
		}
		if !slices.Contains(HarnessNamesReleased(released), harness) {
			t.Errorf("%s on the list is not offered", harness)
		}
	}
	if _, err := PlanHarnessInstall(testHarnessArgs("notepad", t.TempDir(), t.TempDir())); !errors.Is(err, ErrHarnessUnknown) {
		t.Errorf("an unknown harness: %v", err)
	}
	empty := sidecar.DefaultSidecarSettings().Ingest
	empty.InstallHarnesses = nil
	if err := HarnessReleased(claudeHookHarness, empty); !errors.Is(err, ErrHarnessUnreleased) {
		t.Errorf("an empty list offers claude: %v", err)
	}
	if err := HarnessReleased(claudeHookHarness, nil); !errors.Is(err, ErrHarnessUnreleased) {
		t.Errorf("no settings offer claude: %v", err)
	}
}

// `ur hook` and the daemon read an unreleased harness, so a live conformance run can drive it: its session binds a run
// through the daemon's hook path.
func TestHookReadsUnreleased(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessGemini)
	if err := harness.SessionStart("u1", "startup"); err != nil {
		t.Fatal(err)
	}
	if err := harness.Hook(harness.Payload("u1", "BeforeAgent", map[string]any{"prompt": "a fixture task"})); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf(geminiHookHarness, "u1")
	if run := env.runFile(runId); run.Tainted || run.Harness != geminiHookHarness {
		t.Errorf("the unreleased harness's run: %+v", run)
	}
}

// The descriptors hold what the tables they replaced held, byte for byte: each harness's evidence event, path holds,
// version field, fail-closed note, exporter settings or reason, gateway refusal, OTLP match and tool readings; and the
// three harnesses §16.6 names no evidence event of keep none, so none of their prompts stands as approval. The one
// change since: Claude Code's gateway refusal ("its settings come with the Messages front, which this release does not
// serve yet") went with GW-M13-02, which serves them as the overlay ur claude passes (DESIGN-COMPUTE §8.8), so only
// its --default form is still refused.
func TestHarnessDescriptorsKeepTheirTables(t *testing.T) {
	const stops = "fail-closed: the harness stops while the daemon cannot take its events"
	type row struct {
		evidenceEvent string
		holdsPaths    bool
		versionField  string
		failClosed    string
		exports       bool
		telemetryNone string
		gateway       string
	}
	rows := map[string]row{
		claudeHookHarness: {evidenceEvent: "PermissionRequest", holdsPaths: true, failClosed: stops, exports: true},
		codexHookHarness: {evidenceEvent: "PermissionRequest", holdsPaths: true,
			failClosed:    "fail-closed only while each hook runs: Codex documents no fail-closed setting",
			telemetryNone: "codex reports its model calls by its PostModelRequest hook, so ur writes no exporter settings into it"},
		grokHookHarness: {evidenceEvent: "beforeMCPExecution", versionField: "cursor_version", failClosed: stops,
			telemetryNone: "Cursor's compatible setup documents no OpenTelemetry exporter setting, so Grok Build's model calls are not recorded",
			gateway:       "gateway settings not written for this harness: Cursor calls custom endpoints from its own cloud, which cannot reach the gateway on this device's loopback; publishing the gateway would show Cursor's servers every prompt (Q-GW-2), so Cursor keeps its own models"},
		geminiHookHarness: {failClosed: "fail-closed only while each hook runs: Gemini CLI documents no fail-closed setting",
			telemetryNone: "§16.7 names no OpenTelemetry exporter setting of Gemini CLI's, so its model calls are not recorded",
			gateway:       "gateway settings not written for this harness: a gateway front for Gemini CLI waits for demand (Q-GW-3, Later), so Gemini CLI keeps its own models"},
		agyHookHarness: {failClosed: "fail-closed only while each hook runs: Antigravity documents no fail-closed setting",
			telemetryNone: "§16.7 names no OpenTelemetry exporter setting of Antigravity's, so its model calls are not recorded",
			gateway:       "gateway settings not written for this harness: DESIGN-COMPUTE §8.3 names no API of Antigravity's for the gateway to serve, so Antigravity keeps its own models"},
		copilotHookHarness: {failClosed: "fail-closed only while each hook runs: Copilot CLI documents no fail-closed setting",
			telemetryNone: "§16.7 names no OpenTelemetry exporter setting of Copilot CLI's, so its model calls are not recorded",
			gateway:       "gateway settings not written for this harness: DESIGN-COMPUTE §8.8's ur install --gateway renders Claude Code's and Codex's settings alone, so Copilot CLI keeps its own models"},
	}
	for _, harness := range HookHarnesses() {
		want, ok := rows[harness]
		if !ok {
			t.Errorf("%s has no row here", harness)
			continue
		}
		entry := mcpHarnesses[harness]
		if harnessEvidenceEventName(harness) != want.evidenceEvent || entry.holdsPaths != want.holdsPaths || entry.versionField != want.versionField {
			t.Errorf("%s: evidence %q, holds %t, version %q", harness, entry.evidenceEvent, entry.holdsPaths, entry.versionField)
		}
		if note := HarnessFailClosedNote(&HarnessSeal{Harness: harness, RecordRequired: true}); note != want.failClosed {
			t.Errorf("%s's fail-closed note %q", harness, note)
		}
		if HarnessFailClosedNote(&HarnessSeal{Harness: harness}) != "" {
			t.Errorf("%s's fail-open install has a fail-closed note", harness)
		}
		if HarnessExportsTelemetry(harness) != want.exports || HarnessTelemetryNone(harness) != want.telemetryNone {
			t.Errorf("%s's exporter: %t %q", harness, HarnessExportsTelemetry(harness), HarnessTelemetryNone(harness))
		}
		err := HarnessGatewayRefusal(harness)
		if want.gateway == "" {
			if err != nil {
				t.Errorf("%s's gateway: %v", harness, err)
			}
		} else if !errors.Is(err, ErrHarnessGatewayRefused) || err.Error() != want.gateway {
			t.Errorf("%s's gateway: %v", harness, err)
		}
	}
	// Claude Code's and Codex's gateway stands beside the person's own settings, or becomes the default where they ask
	// (DESIGN-COMPUTE §8.8): ur install <h> --gateway is checked through with --default and without
	for _, harness := range []string{claudeHookHarness, codexHookHarness} {
		for _, makeDefault := range []bool{false, true} {
			if err := CheckHarnessGatewayInstall(harness, makeDefault); err != nil {
				t.Errorf("%s's gateway install, its default %t: %v", harness, makeDefault, err)
			}
		}
	}
	for _, harness := range []string{geminiHookHarness, agyHookHarness, copilotHookHarness} {
		if entry := mcpHarnesses[harness]; entry.evidenceEvent != "" || entry.evidenceByAnswer {
			t.Errorf("%s names an evidence event", harness)
		}
	}
	if !mcpHarnesses[grokHookHarness].evidenceByAnswer || mcpHarnesses[claudeHookHarness].evidenceByAnswer || mcpHarnesses[codexHookHarness].evidenceByAnswer {
		t.Error("evidence by ur hook's ask is not Grok Build's alone")
	}
	if HarnessFailClosedNote(&HarnessSeal{Harness: "notepad", RecordRequired: true}) != "" || HarnessExportsTelemetry("notepad") ||
		HarnessTelemetryNone("notepad") != "" || !errors.Is(HarnessGatewayRefusal("notepad"), ErrHarnessUnknown) || harnessEvidenceEventName("notepad") != "" {
		t.Error("an unregistered harness has a row")
	}

	// the OTLP match in the order the switch had it: Claude Code, Codex, then Cursor or Grok
	for name, want := range map[string]string{
		"claude-code": claudeHookHarness, "Claude Code": claudeHookHarness, "codex_cli_rs": codexHookHarness,
		"Cursor": grokHookHarness, "grok-build": grokHookHarness, "claude-codex": claudeHookHarness,
		"codex-on-cursor": codexHookHarness, "gemini-cli": "", "copilot": "", "antigravity": "", "": "",
	} {
		if got := harnessOfOtlpName(name); got != want {
			t.Errorf("service.name %q names %q", name, got)
		}
	}
	for _, harness := range HookHarnesses() {
		if mcpHarnesses[harness].otlpPassedOver != (harness == codexHookHarness) {
			t.Errorf("%s's records passed over: %t", harness, mcpHarnesses[harness].otlpPassedOver)
		}
	}

	// the tool readings: Antigravity's camelCase pair as it stands, Copilot CLI's as text, Cursor's input or command and
	// result or output as text, and every other harness's tool_input and tool_response as they stand
	payload := []byte(`{"tool_input":{"a":1},"tool_response":{"b":2},"toolInput":{"c":3},"toolResponse":{"d":4},` +
		`"toolArgs":{"e":5},"toolResult":"f","command":"ls","result":"g","output":"h"}`)
	for harness, want := range map[string][2]string{
		claudeHookHarness:  {`{"a":1}`, `{"b":2}`},
		codexHookHarness:   {`{"a":1}`, `{"b":2}`},
		geminiHookHarness:  {`{"a":1}`, `{"b":2}`},
		agyHookHarness:     {`{"c":3}`, `{"d":4}`},
		copilotHookHarness: {string(ingestValueText([]byte(`{"e":5}`))), string(ingestValueText([]byte(`"f"`)))},
		grokHookHarness:    {string(ingestValueText([]byte(`{"a":1}`))), string(ingestValueText([]byte(`"g"`)))},
		"notepad":          {`{"a":1}`, `{"b":2}`},
	} {
		input, output := ingestToolInputOutput(&HookEvent{Harness: harness}, payload)
		if string(input) != want[0] || string(output) != want[1] {
			t.Errorf("%s's tool reading: %s %s", harness, input, output)
		}
	}
	input, output := ingestToolInputOutput(&HookEvent{Harness: grokHookHarness}, []byte(`{"command":"ls","output":"h"}`))
	if string(input) != string(ingestValueText([]byte(`"ls"`))) || string(output) != string(ingestValueText([]byte(`"h"`))) {
		t.Errorf("Cursor's command and output: %s %s", input, output)
	}
}
