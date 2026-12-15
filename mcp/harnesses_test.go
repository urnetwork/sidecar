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

// Every registered harness has each part of its descriptor: a name, a hook adapter of its own id, an install and the
// models its mail line names; the release's list names registered installs alone; and the installs are the
// registry's.
func TestHarnessRegistryIsWhole(t *testing.T) {
	for _, harness := range HookHarnesses() {
		entry := mcpHarnesses[harness]
		if entry.name == "" || entry.hook == nil || entry.hook.Harness() != harness || entry.install == nil || entry.ownModels == "" {
			t.Errorf("%s's descriptor is not whole: %+v", harness, entry)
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
