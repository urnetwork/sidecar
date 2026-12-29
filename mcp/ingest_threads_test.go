//go:build !js && !ios && !android && !sdk_mobile_bind

// The last question from a retained session transcript (§36.8).
package mcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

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

// The tools' network with the Harness that thread_file files through.
type testThreadToolNetwork struct {
	*fakeMcpToolNetwork
	harness *sidecar.Harness
}

// See ingestThreadHost.
func (self *testThreadToolNetwork) Harness() (*sidecar.Harness, error) {
	return self.harness, nil
}

// thread_file tells the store when its session began (THR-14): a thread that was open before then stands as it was, and
// one found since takes the session's words.
func TestThreadFileSaysWhenItsSessionBegan(t *testing.T) {
	env := newIngestTestEnv(t)
	recordArgs, _ := env.recordArgs(t)
	record, err := sidecar.OpenSidecarRecord(t.Context(), recordArgs)
	if err != nil {
		t.Fatal(err)
	}
	store, err := sidecar.NewThreadStore(record, nil, env.clock)
	if err != nil {
		t.Fatal(err)
	}
	harness, err := sidecar.NewHarness(&sidecar.HarnessArgs{Router: struct{ sidecar.InferRouter }{}, Threads: store, Clock: env.clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	found := func(branch string) *sidecar.ThreadVersion {
		now := env.clock.Now().UnixMilli()
		filing, err := store.File(t.Context(), &sidecar.ThreadFileArgs{Source: sidecar.RecordSourceObserved, Thread: &sidecar.Thread{
			Id: sidecar.NewId(), Kind: sidecar.ThreadKindWork, What: sidecar.ThreadWhatUnmerged, State: sidecar.ThreadStateOpen,
			Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceFolder, Folder: env.cwd}, WaitsOn: sidecar.ThreadWaitsOnPerson,
			Title: branch + " isn't merged", Where: sidecar.ThreadWhere{Repository: env.cwd, Branch: branch}, Found: true,
			OpenedMillis: now, ActivityMillis: now,
		}})
		if err != nil {
			t.Fatal(err)
		}
		return filing.Version
	}

	before := found("rounding")
	env.clock.Advance(time.Minute)
	claude := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	env.writeTranscript("one", "")
	if err := claude.SessionStart("one", "startup"); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(time.Minute)
	since := found("receipts")

	call := env.call(env.server.newSession(claude.RelayHello("builder")))
	call.Network = &testThreadToolNetwork{fakeMcpToolNetwork: newFakeMcpToolNetwork(env.network), harness: harness}
	arguments, err := json.Marshal(&mcpThreadFile{Threads: []mcpThreadFiling{
		{Kind: "work", Title: "mine now", Why: "I saw it", Next: "merge it", Where: &mcpThreadWhere{Repository: env.cwd, Branch: "rounding"}},
		{Kind: "work", Title: "mine now", Why: "I saw it", Next: "merge it", Where: &mcpThreadWhere{Repository: env.cwd, Branch: "receipts"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := testToolHandle(t, NewDaemonMcpCatalog(env.server, nil), call, sidecar.HarnessToolThreadFile, arguments); err != nil || result.IsError {
		t.Fatalf("thread_file answered %+v: %v", result, err)
	}
	// a filing that can't stand says why, and one from no session of a harness says what is missing (SKL-19)
	for _, c := range []struct {
		filing mcpThreadFiling
		want   string
	}{
		{filing: mcpThreadFiling{Kind: "task", Title: "t", Why: "w", Next: "n"}, want: "nothing was filed: a thread's kind is question or work"},
		{filing: mcpThreadFiling{Kind: "work", Title: " ", Why: "w", Next: "n"}, want: "nothing was filed: a thread needs a title and a why"},
		{filing: mcpThreadFiling{Kind: "work", Title: "t", Why: "w", Next: "n", Where: &mcpThreadWhere{Repository: "/etc"}},
			want: "nothing was filed: where.repository takes a folder of this session's own, or is left out"},
	} {
		arguments, err := json.Marshal(&mcpThreadFile{Threads: []mcpThreadFiling{c.filing}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = testToolHandle(t, NewDaemonMcpCatalog(env.server, nil), call, sidecar.HarnessToolThreadFile, arguments)
		if err == nil || !strings.HasSuffix(err.Error(), c.want) {
			t.Errorf("thread_file of %+v answered %v, not %q", c.filing, err, c.want)
		}
	}
	alone := env.call(env.server.newSession(claude.RelayHello("builder")))
	alone.Network, alone.RunId = call.Network, sidecar.NewId()
	if _, err := testToolHandle(t, NewDaemonMcpCatalog(env.server, nil), alone, sidecar.HarnessToolThreadsList, nil); err == nil || !strings.HasSuffix(err.Error(), errMcpThreadsFolder.Message) {
		t.Errorf("a session whose folder isn't recorded is answered %v", err)
	}
	for _, c := range []struct {
		version *sidecar.ThreadVersion
		kept    bool
	}{
		{version: before, kept: true},
		{version: since, kept: false},
	} {
		held, err := store.Get(t.Context(), c.version.Thread.Id)
		if err != nil || (held.EntryId == c.version.EntryId) != c.kept || (held.Thread.Title == "mine now") == c.kept {
			t.Fatalf("%q reads %+v after the session filed the same thing: %v", c.version.Thread.Title, held, err)
		}
	}
}
