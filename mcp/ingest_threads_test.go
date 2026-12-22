//go:build !js && !ios && !android && !sdk_mobile_bind

// The last question from a retained session transcript (§36.8).
package mcp

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Only an assistant's answer may supply a question. In particular, reasoning, tools
// and text from a different harness cannot open threads in this session.
func TestThreadRecordedSessionLastMessage(t *testing.T) {
	for _, row := range []struct {
		harness string
		line    string
		want    string
	}{
		{harness: claudeHookHarness, line: `{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","text":"Should I think?"},{"type":"text","text":"Ready."},{"type":"text","text":"Should I file this?"}]}}`, want: "Ready.\nShould I file this?"},
		{harness: claudeHookHarness, line: `{"type":"assistant","message":{"role":"assistant","content":"Should I file this?"}}`, want: "Should I file this?"},
		{harness: claudeHookHarness, line: `{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","text":"Should I act?"}]}}`, want: ""},
		{harness: claudeHookHarness, line: `{"type":"user","message":{"role":"user","content":"Should I act?"}}`, want: ""},
		{harness: claudeHookHarness, line: `{"type":`, want: ""},
		{harness: codexHookHarness, line: `{"type":"response_item","payload":{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":"Should I file this?"}]}}`, want: "Should I file this?"},
		{harness: codexHookHarness, line: `{"type":"response_item","payload":{"type":"message","role":"assistant","phase":"commentary","content":[{"type":"output_text","text":"Should I file this?"}]}}`, want: ""},
		{harness: codexHookHarness, line: `{"type":"event_msg","payload":{"type":"agent_message","message":"Should I file this?"}}`, want: "Should I file this?"},
		{harness: codexHookHarness, line: `{"type":"event_msg","payload":{"type":"user_message","message":"Should I file this?"}}`, want: ""},
		{harness: codexHookHarness, line: `{"type":"event_msg","payload":{"type":"token_count"}}`, want: "earlier"},
		{harness: "other", line: `{"type":"event_msg","payload":{"type":"agent_message","message":"Should I file this?"}}`, want: ""},
	} {
		if got := ingestThreadLastMessage(row.harness, []byte(row.line+"\n"), "earlier"); got != row.want {
			t.Errorf("%s %s: %q, want %q", row.harness, row.line, got, row.want)
		}
	}
}

// A real hook recording ties the source to the registered session's initial folder,
// even after a tool in a different directory. Only redacted text survives capture.
func TestThreadRecordedSessionIsBoundToTheStartingFolder(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	env.writeTranscript("one", `{"type":"assistant","message":{"role":"assistant","content":"`+ingestTestSecret+`. Should I file this?"}}`+"\n")
	if err := harness.SessionStart("one", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "one")
	other := t.TempDir()
	if err := harness.Hook(harness.Payload("one", "Stop", map[string]any{"cwd": other})); err != nil {
		t.Fatal(err)
	}
	run, err := env.ingest.runFor(t.Context(), env.network, env.networkId, runId)
	if err != nil {
		t.Fatal(err)
	}
	run.runLock.Lock()
	defer run.runLock.Unlock()
	for _, kind := range []HookEventKind{HookEventStop, HookEventSessionEnd} {
		activity, ok := run.threadSessionWithLock(kind, "")
		if !ok || activity.Source.Kind != sidecar.ThreadSourceSession || activity.Source.Session != "one" || activity.Source.Folder != env.cwd ||
			activity.Source.Harness != claudeHookHarness || !activity.Ended || strings.Contains(activity.LastMessage, ingestTestSecret) ||
			!strings.HasSuffix(activity.LastMessage, "Should I file this?") {
			t.Fatalf("%s: %+v", kind, activity)
		}
	}
	prompt, ok := run.threadSessionWithLock(HookEventUserPrompt, "yes")
	if !ok || prompt.Ended || prompt.LastMessage != "" || prompt.Reply != "yes" {
		t.Fatalf("prompt: %+v", prompt)
	}
	run.state.ThreadFolder = ""
	if _, ok := run.threadSessionWithLock(HookEventStop, ""); ok {
		t.Fatal("tool directory admitted without a recorded session folder")
	}
}

// Codex has no SessionStart in its installed hook table. The recorded first event
// opens its session and later tools cannot change the scope of the scan.
func TestThreadRecordedCodexFirstEvent(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessCodex)
	env.writeTranscript("one", `{"type":"event_msg","payload":{"type":"agent_message","message":"Should I file this?"}}`+"\n")
	if err := harness.Hook(harness.Payload("one", "UserPromptSubmit", map[string]any{"prompt": "Update the docs"})); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf(sidecartest.FakeHarnessCodex, "one")
	if err := harness.Hook(harness.Payload("one", "Stop", map[string]any{"cwd": t.TempDir()})); err != nil {
		t.Fatal(err)
	}
	run, err := env.ingest.runFor(t.Context(), env.network, env.networkId, runId)
	if err != nil {
		t.Fatal(err)
	}
	run.runLock.Lock()
	defer run.runLock.Unlock()
	activity, ok := run.threadSessionWithLock(HookEventStop, "")
	if !ok || activity.Source.Folder != env.cwd || activity.Source.Harness != codexHookHarness || activity.LastMessage != "Should I file this?" {
		t.Fatalf("first event: %+v", activity)
	}
}

func TestThreadRecordedSessionToolSource(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	env.writeTranscript("one", "")
	if err := harness.SessionStart("one", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf(sidecartest.FakeHarnessClaudeCode, "one")
	source, ok := env.ingest.threadSource(env.networkId, runId)
	if !ok || source.Session != "one" || source.Folder != env.cwd || source.Harness != claudeHookHarness {
		t.Fatalf("wrong run binding %+v", source)
	}
	if _, ok := env.ingest.threadSource(env.networkId, sidecar.NewId()); ok {
		t.Fatal("unrecorded run accepted")
	}
	if _, ok := env.ingest.threadSource(sidecar.NewId(), runId); ok {
		t.Fatal("other network accepted")
	}
	run, err := env.ingest.runFor(t.Context(), env.network, env.networkId, runId)
	if err != nil {
		t.Fatal(err)
	}
	run.runLock.Lock()
	run.state.EndedMillis = 1
	run.runLock.Unlock()
	if _, ok := env.ingest.threadSource(env.networkId, runId); ok {
		t.Fatal("ended run accepted")
	}
}
