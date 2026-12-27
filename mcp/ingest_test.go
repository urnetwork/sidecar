//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.7's ingest on sidecartest's FakeHarness and a collecting record writer: a scripted run per harness, every cut
// a gap, redaction before the seal, the transcript's tail across a restart, idle coverage, instruction files by
// hash, the run-hour cap and a scan's change and blob entries.

package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A synthetic secret the redactor's ur_sk_ rule matches. Never a real one.
const ingestTestSecret = "ur_sk_0123456789abcdef0123456789abcdef"

// A record writer that keeps each draft, checking its body as the real one does, its caps and its marshaling, which
// refuses a string field that is no UTF-8, and answers a growing seq.
type testRecordWriter struct {
	stateLock sync.Mutex
	drafts    []*sidecar.RecordDraft
	refs      []*sidecar.RecordEntryRef
	nextSeq   uint64
	logId     sidecar.Id
}

func newTestRecordWriter() *testRecordWriter {
	return &testRecordWriter{logId: sidecar.NewId()}
}

func (self *testRecordWriter) Append(draft *sidecar.RecordDraft) ([]*sidecar.RecordEntryRef, error) {
	if err := sidecar.RecordBodyValidate(draft.Kind, draft.Body); err != nil {
		return nil, err
	}
	if _, err := (proto.MarshalOptions{Deterministic: true}).Marshal(draft.Body); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nextSeq += 1
	ref := &sidecar.RecordEntryRef{LogId: self.logId, EntryId: sidecar.NewId(), Seq: self.nextSeq}
	self.drafts = append(self.drafts, draft)
	self.refs = append(self.refs, ref)
	return []*sidecar.RecordEntryRef{ref}, nil
}

// The drafts of kind, in order.
func (self *testRecordWriter) of(kind sidecar.RecordKind) []*sidecar.RecordDraft {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	drafts := []*sidecar.RecordDraft{}
	for _, draft := range self.drafts {
		if draft.Kind == kind {
			drafts = append(drafts, draft)
		}
	}
	return drafts
}

// Every draft's kind, in order.
func (self *testRecordWriter) kinds() []sidecar.RecordKind {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kinds := []sidecar.RecordKind{}
	for _, draft := range self.drafts {
		kinds = append(kinds, draft.Kind)
	}
	return kinds
}

// The hook env with an Ingest over it.
type ingestTestEnv struct {
	*hookTestEnv
	writer   *testRecordWriter
	redactor *sidecar.Redactor
	ingest   *Ingest
	restore  *RestorePoints
	// the project directory the harnesses work in, a real one
	cwd string
}

// The env, ingest installed, over a real temporary project directory.
func newIngestTestEnv(t *testing.T) *ingestTestEnv {
	t.Helper()
	hook := newHookTestEnv(t)
	redactor, err := sidecar.NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(cwd); err == nil {
		cwd = resolved
	}
	env := &ingestTestEnv{hookTestEnv: hook, writer: newTestRecordWriter(), redactor: redactor, cwd: cwd}
	env.install()
	return env
}

// Installs a new Ingest on the current server, as a daemon's start does.
func (self *ingestTestEnv) install() {
	self.ingest = NewIngest(&IngestArgs{
		Server:    self.server,
		Writers:   func(network McpNetwork) (sidecar.RecordWriter, error) { return self.writer, nil },
		Redactors: func(network McpNetwork) (*sidecar.Redactor, error) { return self.redactor, nil },
		Restore:   self.restore,
		Record:    sidecar.DefaultSidecarSettings().Record,
	})
}

// A daemon's restart: a new server and a new Ingest over the same stores.
func (self *ingestTestEnv) restartIngest() {
	self.ingest.detach()
	self.restart()
	self.install()
}

// A harness of kind working in the env's directory.
func (self *ingestTestEnv) harnessIn(kind string) *sidecartest.FakeHarness {
	return sidecartest.NewFakeHarness(self.table, self.terminal.Identity.Pid, kind, self.cwd, self.sink)
}

// The run file as it stands.
func (self *ingestTestEnv) runFile(runId sidecar.Id) *sidecar.RunFile {
	self.t.Helper()
	file, err := self.network.runs.Get(runId)
	if err != nil {
		self.t.Fatalf("run %s: %s", runId, err)
	}
	return file
}

// Whether the run's gaps hold code.
func (self *ingestTestEnv) hasGap(runId sidecar.Id, code string) bool {
	for _, gap := range self.runFile(runId).Gaps {
		if gapCode, _, ok := sidecar.RecordCoverageGapParse(gap); ok && gapCode == code {
			return true
		}
	}
	return false
}

// Writes the transcript file a Claude Code or Codex harness names for sessionId.
func (self *ingestTestEnv) writeTranscript(sessionId string, content string) string {
	self.t.Helper()
	path := filepath.Join(self.cwd, ".transcripts", sessionId+".jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		self.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		self.t.Fatal(err)
	}
	return path
}

// A scripted run on each harness: the entries by kind and source, the title, the coverage and the run file's note
// of it.
func TestScriptedRunPerHarness(t *testing.T) {
	for _, kind := range []string{sidecartest.FakeHarnessClaudeCode, sidecartest.FakeHarnessCodex, sidecartest.FakeHarnessCursor} {
		env := newIngestTestEnv(t)
		env.writeTranscript("s1", "{\"type\":\"user\",\"text\":\"hello\"}\n{\"type\":\"assistant\",\"text\":\"hi\"}\n")
		harness := env.harnessIn(kind)
		if kind == sidecartest.FakeHarnessClaudeCode {
			if err := harness.SessionStart("s1", "startup"); err != nil {
				t.Fatal(err)
			}
		}
		promptEvent := "UserPromptSubmit"
		if kind == sidecartest.FakeHarnessCursor {
			promptEvent = "beforeSubmitPrompt"
		}
		if err := harness.Hook(harness.Payload("s1", promptEvent, map[string]any{"prompt": "Fix the build\nand then more"})); err != nil {
			t.Fatal(err)
		}
		editInput := map[string]any{"file_path": filepath.Join(env.cwd, "main.go"), "old_string": "a", "new_string": "b"}
		if kind != sidecartest.FakeHarnessCursor {
			// Cursor has no pre-edit event
			if err := harness.ToolCall("s1", true, "Edit", editInput); err != nil {
				t.Fatal(err)
			}
		}
		if err := harness.ToolCall("s1", false, "Edit", editInput); err != nil {
			t.Fatal(err)
		}
		if err := harness.ToolCall("s1", false, "mcp__ur__evs_read", map[string]any{"repo": "notes", "path": "plan.md"}); err != nil {
			t.Fatal(err)
		}
		if kind != sidecartest.FakeHarnessCursor {
			if err := harness.Hook(harness.Payload("s1", "PermissionRequest", map[string]any{"tool_name": "mcp__ur__mail_send", "tool_input": map[string]any{"to": "a@mail.example"}})); err != nil {
				t.Fatal(err)
			}
		}
		if err := harness.SessionEnd("s1", "exit"); err != nil {
			t.Fatal(err)
		}
		runId := env.runOf(kind, "s1")
		if kind == sidecartest.FakeHarnessCursor {
			// Cursor's stop is no SessionEnd: the run ends by idling
			env.clock.Advance(sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout + time.Second)
		}
		contexts := env.writer.of(sidecar.RecordKindContext)
		if len(contexts) == 0 || contexts[0].Source != sidecar.RecordSourceHook || contexts[0].Body.(*protocol.ContextBody).Stage != 1 {
			t.Fatalf("%s: context entries %+v", kind, contexts)
		}
		if harnessName := contexts[0].Body.(*protocol.ContextBody).Harness; harnessName != kind {
			t.Errorf("%s: the context names harness %q", kind, harnessName)
		}
		// each harness's prompt event writes the prompt, whole, in a stage 2 entry of its own carrying the title it set
		// (QD-900)
		prompted := []*protocol.ContextBody{}
		for _, draft := range contexts {
			if body := draft.Body.(*protocol.ContextBody); len(body.Prompts) != 0 {
				prompted = append(prompted, body)
			}
		}
		if len(prompted) != 1 || prompted[0].Stage != 2 || !slices.Equal(prompted[0].Prompts, []string{"Fix the build\nand then more"}) ||
			prompted[0].Title != "Fix the build" || prompted[0].Harness != kind {
			t.Errorf("%s: the prompt's context entries %+v", kind, prompted)
		}
		toolCalls := env.writer.of(sidecar.RecordKindToolCall)
		if len(toolCalls) != 2 {
			t.Fatalf("%s: %d tool calls", kind, len(toolCalls))
		}
		for _, call := range toolCalls {
			if call.Source != sidecar.RecordSourceHook || len(call.ActionId) != 32 || *call.RunId != runId {
				t.Errorf("%s: a tool call's header %+v", kind, call)
			}
		}
		edit := toolCalls[0].Body.(*protocol.ToolCallBody)
		if edit.ToolClass != ingestToolClassEdit || !slices.Equal(edit.Paths, []string{"main.go"}) {
			t.Errorf("%s: the edit's body %+v", kind, edit)
		}
		if mcpCall := toolCalls[1].Body.(*protocol.ToolCallBody); mcpCall.ToolClass != ingestToolClassMcp || mcpCall.ToolName != "ur/evs_read" {
			t.Errorf("%s: the MCP call's body %+v", kind, mcpCall)
		}
		if kind != sidecartest.FakeHarnessCursor {
			if edit.ToolUseId == "" {
				t.Errorf("%s: no tool_use_id", kind)
			}
			if env.hasGap(runId, sidecar.RecordCoverageGapNoToolId) {
				t.Errorf("%s: a no_tool_id gap with ids given", kind)
			}
			permissions := env.writer.of(sidecar.RecordKindPermission)
			if len(permissions) != 1 || permissions[0].Body.(*protocol.PermissionBody).ToolName != "mail_send" || permissions[0].Body.(*protocol.PermissionBody).Decision != ingestPermissionAsked {
				t.Errorf("%s: permission entries %+v", kind, permissions)
			}
			transcripts := env.writer.of(sidecar.RecordKindTranscript)
			if len(transcripts) != 1 || transcripts[0].Body.(*protocol.TranscriptBody).LineCount != 2 || transcripts[0].Body.(*protocol.TranscriptBody).FirstLine != 1 {
				t.Errorf("%s: transcript entries %+v", kind, transcripts)
			}
		} else if !env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
			t.Errorf("%s: a null transcript path is no gap", kind)
		}
		hookEvents := env.writer.of(sidecar.RecordKindHookEvent)
		if len(hookEvents) == 0 {
			t.Errorf("%s: no hook_event entries", kind)
		}
		for _, hookEvent := range hookEvents {
			if hookEvent.Body.(*protocol.HookEventBody).Event == "PostToolUse" || hookEvent.Body.(*protocol.HookEventBody).Event == "afterMCPExecution" {
				t.Errorf("%s: a PostToolUse became a hook_event too", kind)
			}
		}
		coverages := env.writer.of(sidecar.RecordKindCoverage)
		if len(coverages) != 1 || coverages[0].Source != sidecar.RecordSourceObserved {
			t.Fatalf("%s: coverage entries %+v", kind, coverages)
		}
		coverage := coverages[0].Body.(*protocol.Coverage)
		if !bytes.Equal(coverage.RunId, runId[:]) || coverage.Harness != kind || !slices.Contains(coverage.Sources, sidecar.RecordCoverageSourceHooks) || coverage.FirstSeq == 0 || coverage.LastSeq < coverage.FirstSeq {
			t.Errorf("%s: the coverage body %+v", kind, coverage)
		}
		if file := env.runFile(runId); file.CoverageMillis == 0 || file.FirstSeq != coverage.FirstSeq || file.LastSeq != coverage.LastSeq {
			t.Errorf("%s: the run file after coverage %+v", kind, file)
		}
		if capture := env.ingest.Capture(env.networkId, runId); capture == nil || capture.Title != "Fix the build" || capture.ToolCounts["Edit"]+capture.ToolCounts["edit"] != 1 || capture.EndedMillis == 0 ||
			capture.Prompts != "Fix the build\nand then more" {
			t.Errorf("%s: the run capture %+v", kind, capture)
		}
	}
}

// Every cut, missed event, redaction, bypass mode, changed config, downtime and oversize payload is a gap on the
// run file where it occurred, and the coverage names it.
func TestEveryCutIsAGap(t *testing.T) {
	cases := []struct {
		name string
		code string
		run  func(env *ingestTestEnv, harness *sidecartest.FakeHarness)
	}{
		{"an oversize payload", sidecar.RecordCoverageGapOversize, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			payload := harness.Payload("s1", "Stop", nil)
			hook := harness.ShellChild("ur")
			env.server.HandleHook(context.Background(), &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Harness: "claude", Cwd: env.cwd, Pid: int64(hook.Identity.Pid), PeerPid: int64(hook.Identity.Pid)},
				env.networkId, env.network, &HookEventParams{Payload: payload, ByteCount: 2 * 1024 * 1024, Oversize: true})
		}},
		{"a tool body past the cap", sidecar.RecordCoverageGapTruncation, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			env.server.settings.Ingest.PayloadByteCount = 64
			session := env.server.newSession(harness.RelayHello(""))
			env.ingest.RecordMcpCall(context.Background(), env.call(session), "evs_read", []byte(`{}`), []byte(strings.Repeat("x", 200)), 1, 2, nil)
			if calls := env.writer.of(sidecar.RecordKindToolCall); len(calls) != 1 || !calls[0].Body.(*protocol.ToolCallBody).Truncated || 64 < len(calls[0].Body.(*protocol.ToolCallBody).Output) {
				env.t.Errorf("the cut body: %+v", calls)
			}
			env.server.settings.Ingest.PayloadByteCount = 1024 * 1024
		}},
		{"a transcript line past the cap", sidecar.RecordCoverageGapTruncation, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			env.writeTranscript("s1", "{\"short\":1}\n{\"long\":\""+strings.Repeat("y", 2000)+"\"}\n{\"after\":3}\n")
			env.server.settings.Ingest.PayloadByteCount = 1024
			harness.Hook(harness.Payload("s1", "Stop", nil))
			transcripts := env.writer.of(sidecar.RecordKindTranscript)
			if len(transcripts) != 3 || !transcripts[1].Body.(*protocol.TranscriptBody).Truncated || transcripts[2].Body.(*protocol.TranscriptBody).FirstLine != 3 {
				env.t.Errorf("the cut line: %d entries %+v", len(transcripts), transcripts)
			}
		}},
		{"a transcript line cut inside a token", sidecar.RecordCoverageGapTruncation, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			line := "{\"long\":\"" + strings.Repeat("y", 990) + " "
			env.writeTranscript("s1", line+"ur_sk_"+strings.Repeat("A7", 40)+"\"}\n")
			env.server.settings.Ingest.PayloadByteCount = 1024
			harness.Hook(harness.Payload("s1", "Stop", nil))
			transcripts := env.writer.of(sidecar.RecordKindTranscript)
			if len(transcripts) != 1 {
				env.t.Fatalf("the cut line: %d entries %+v", len(transcripts), transcripts)
			}
			if body := transcripts[0].Body.(*protocol.TranscriptBody); !body.Truncated || strings.Contains(string(body.Lines), "ur_sk_") || !strings.HasPrefix(string(body.Lines), line) {
				env.t.Errorf("the line cut inside a token is recorded as %q", body.Lines)
			}
		}},
		{"a missed event while Locked", sidecar.RecordCoverageGapMissedEvent, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			env.network.setState(sidecar.SidecarStateLocked)
			harness.Hook(harness.Payload("s1", "Stop", nil))
			env.network.setState(sidecar.SidecarStateOnline)
			harness.Hook(harness.Payload("s1", "Stop", nil))
		}},
		{"a changed config", sidecar.RecordCoverageGapConfigChanged, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			env.server.Binder().SetConfigCheck(func(ctx context.Context, harness string, cwd string) (bool, error) { return true, nil })
			env.clock.Advance(env.server.settings.Ingest.ConfigCheckInterval + time.Second)
			harness.Hook(harness.Payload("s1", "Stop", nil))
		}},
		{"downtime", sidecar.RecordCoverageGapDowntime, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			env.restartIngest()
			harness.Hook(harness.Payload("s1", "Stop", nil))
		}},
		{"a bypass mode", sidecar.RecordCoverageGapBypassMode, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			harness.Hook(harness.Payload("s1", "Stop", map[string]any{"permission_mode": "bypassPermissions"}))
		}},
		{"a redaction", sidecar.RecordCoverageGapRedaction, func(env *ingestTestEnv, harness *sidecartest.FakeHarness) {
			harness.Hook(harness.Payload("s1", "PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "echo"}, "tool_response": "key=" + ingestTestSecret, "tool_use_id": "toolu_1"}))
		}},
	}
	for _, c := range cases {
		env := newIngestTestEnv(t)
		env.writeTranscript("s1", "{}\n")
		harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
		if err := harness.SessionStart("s1", "startup"); err != nil {
			t.Fatal(err)
		}
		runId := env.runOf("claude", "s1")
		c.run(env, harness)
		if !env.hasGap(runId, c.code) {
			t.Errorf("%s: no %s gap: %v", c.name, c.code, env.runFile(runId).Gaps)
			continue
		}
		harness.SessionEnd("s1", "exit")
		coverages := env.writer.of(sidecar.RecordKindCoverage)
		if len(coverages) == 0 {
			t.Errorf("%s: no coverage", c.name)
			continue
		}
		found := false
		for _, gap := range coverages[len(coverages)-1].Body.(*protocol.Coverage).Gaps {
			if code, _, ok := sidecar.RecordCoverageGapParse(gap); ok && code == c.code {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: the coverage does not name %s", c.name, c.code)
		}
	}
}

// A call that Claude Code says failed is a tool call with the error the model read for output, redacted, and exit code 1,
// and one that ended has 0.
func TestFailedToolCallIsRecorded(t *testing.T) {
	env := newIngestTestEnv(t)
	env.writeTranscript("s1", "{}\n")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	input := map[string]any{"command": "make test"}
	for _, payload := range [][]byte{
		harness.Payload("s1", "PreToolUse", map[string]any{"tool_name": "Bash", "tool_input": input, "tool_use_id": "toolu_1"}),
		harness.Payload("s1", "PostToolUseFailure", map[string]any{"tool_name": "Bash", "tool_input": input, "tool_use_id": "toolu_1",
			"error": "Exit code 2\nkey=" + ingestTestSecret, "is_interrupt": false, "duration_ms": 12}),
		harness.Payload("s1", "PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": input, "tool_response": "ok", "tool_use_id": "toolu_2"}),
	} {
		if err := harness.Hook(payload); err != nil {
			t.Fatal(err)
		}
	}
	calls := env.writer.of(sidecar.RecordKindToolCall)
	if len(calls) != 2 {
		t.Fatalf("%d tool calls recorded, want the failed one and the other", len(calls))
	}
	failed, ended := calls[0].Body.(*protocol.ToolCallBody), calls[1].Body.(*protocol.ToolCallBody)
	if failed.ExitCode != 1 || !bytes.Contains(failed.Output, []byte("Exit code 2")) || !bytes.Contains(failed.Output, []byte("[REDACTED:")) ||
		bytes.Contains(failed.Output, []byte(ingestTestSecret)) || !bytes.Contains(failed.Input, []byte("make test")) {
		t.Errorf("the call that failed: exit code %d, input %s, output %s", failed.ExitCode, failed.Input, failed.Output)
	}
	if ended.ExitCode != 0 || !bytes.Contains(ended.Output, []byte("ok")) {
		t.Errorf("the call that ended: exit code %d, output %s", ended.ExitCode, ended.Output)
	}
}

// A secret in a tool response, a hook payload, a prompt or the transcript is redacted before anything is sealed.
func TestSecretRedactedBeforeSeal(t *testing.T) {
	env := newIngestTestEnv(t)
	env.writeTranscript("s1", "{\"text\":\"token "+ingestTestSecret+"\"}\n")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "use " + ingestTestSecret + " please"}))
	harness.Hook(harness.Payload("s1", "PreToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "export K=" + ingestTestSecret}, "tool_use_id": "toolu_1"}))
	harness.Hook(harness.Payload("s1", "PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "export K=" + ingestTestSecret}, "tool_response": "K=" + ingestTestSecret, "tool_use_id": "toolu_1"}))
	harness.SessionEnd("s1", "exit")
	for _, draft := range env.writer.drafts {
		encoded, err := proto.Marshal(draft.Body)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(encoded, []byte(ingestTestSecret)) {
			t.Errorf("a %s entry carries the secret", draft.Kind)
		}
	}
	toolCalls := env.writer.of(sidecar.RecordKindToolCall)
	if len(toolCalls) != 1 || !bytes.Contains(toolCalls[0].Body.(*protocol.ToolCallBody).Output, []byte("[REDACTED:")) {
		t.Errorf("the tool call's output: %+v", toolCalls)
	}
	if capture := env.ingest.Capture(env.networkId, env.runOf("claude", "s1")); strings.Contains(capture.Title, ingestTestSecret) || strings.Contains(capture.Prompts, ingestTestSecret) {
		t.Errorf("the run card carries the secret: %+v", capture)
	}
	runId := env.runOf("claude", "s1")
	if !env.hasGap(runId, sidecar.RecordCoverageGapRedaction) {
		t.Error("no redaction gap")
	}
}

// The transcript's tail takes whole lines only, and resumes after a restart from the byte it reached.
func TestTailResumesAfterRestart(t *testing.T) {
	env := newIngestTestEnv(t)
	path := env.writeTranscript("s1", "{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n{\"part")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	harness.Hook(harness.Payload("s1", "Stop", nil))
	transcripts := env.writer.of(sidecar.RecordKindTranscript)
	if len(transcripts) != 1 {
		t.Fatalf("%d transcript entries", len(transcripts))
	}
	first := transcripts[0].Body.(*protocol.TranscriptBody)
	if first.FirstLine != 1 || first.LineCount != 3 || !bytes.HasSuffix(first.Lines, []byte("{\"n\":3}\n")) || bytes.Contains(first.Lines, []byte("part")) {
		t.Errorf("the first tail: %+v", first)
	}
	env.restartIngest()
	harness = env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := os.WriteFile(path, []byte("{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n{\"partial\":4}\n{\"n\":5}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	harness.Hook(harness.Payload("s1", "Stop", nil))
	transcripts = env.writer.of(sidecar.RecordKindTranscript)
	if len(transcripts) != 2 {
		t.Fatalf("%d transcript entries after the restart", len(transcripts))
	}
	second := transcripts[1].Body.(*protocol.TranscriptBody)
	if second.FirstLine != 4 || second.LineCount != 2 || string(second.Lines) != "{\"partial\":4}\n{\"n\":5}\n" {
		t.Errorf("the tail after a restart: %+v", second)
	}
	// the periodic tail, on the clock
	if err := os.WriteFile(path, []byte("{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n{\"partial\":4}\n{\"n\":5}\n{\"n\":6}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(env.server.settings.Ingest.TranscriptTailInterval + time.Second)
	if transcripts = env.writer.of(sidecar.RecordKindTranscript); len(transcripts) != 3 || transcripts[2].Body.(*protocol.TranscriptBody).FirstLine != 6 {
		t.Errorf("the periodic tail: %d entries", len(transcripts))
	}
}

// A closed ingest waits for no run, whose wait would hold the network's Sidecar until it is due: not for one whose
// network answers no more, as after a sign-out, nor for an event that comes later.
func TestClosedIngestWaitsForNoRun(t *testing.T) {
	env := newIngestTestEnv(t)
	env.writeTranscript("s1", "{}\n")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	waits := func(timeout time.Duration) bool {
		return slices.ContainsFunc(env.clock.PendingTimers(), env.clock.Now().Add(timeout).Equal)
	}
	idle, tail := sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout, env.server.settings.Ingest.TranscriptTailInterval
	if !waits(idle) || !waits(tail) {
		t.Fatalf("a run at work waits at %v, not for its idle coverage and its tail", env.clock.PendingTimers())
	}
	redactors := env.ingest.redactors
	env.ingest.redactors = func(network McpNetwork) (*sidecar.Redactor, error) { return nil, errors.New("signed out") }
	env.ingest.Close(t.Context())
	if waits(idle) || waits(tail) {
		t.Errorf("a closed ingest waits for a run at %v", env.clock.PendingTimers())
	}
	harness.Hook(harness.Payload("s1", "Stop", nil))
	if waits(idle) || waits(tail) {
		t.Errorf("an event after the close armed a wait at %v", env.clock.PendingTimers())
	}
	// nor for a session that starts after it, though its network answers
	env.ingest.redactors = redactors
	env.writeTranscript("s2", "{}\n")
	harness.SessionStart("s2", "startup")
	if waits(idle) || waits(tail) {
		t.Errorf("a session begun after the close armed a wait at %v", env.clock.PendingTimers())
	}
}

// A run with no SessionEnd is covered after CoverageIdleTimeout, and a later event re-opens it: its next coverage
// supersedes, and the run file's note moves to it.
func TestIdleCoverageThenContinues(t *testing.T) {
	env := newIngestTestEnv(t)
	env.writeTranscript("s1", "{}\n")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	idle := sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout
	env.clock.Advance(idle / 2)
	harness.Hook(harness.Payload("s1", "Stop", nil))
	env.clock.Advance(idle / 2)
	if len(env.writer.of(sidecar.RecordKindCoverage)) != 0 {
		t.Fatal("covered before the idle timeout since the last event")
	}
	env.clock.Advance(idle/2 + time.Second)
	coverages := env.writer.of(sidecar.RecordKindCoverage)
	if len(coverages) != 1 {
		t.Fatalf("%d coverages after idling", len(coverages))
	}
	firstMillis := env.runFile(runId).CoverageMillis
	if firstMillis == 0 {
		t.Fatal("the run file does not note the coverage")
	}
	live := func() bool {
		_, ok := env.ingest.threadSource(env.networkId, runId)
		return ok
	}
	if live() || env.ingest.Capture(env.networkId, runId).EndedMillis == 0 {
		t.Error("an idle run has not ended")
	}
	env.clock.Advance(time.Minute)
	harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "again"}))
	if !live() || env.ingest.Capture(env.networkId, runId).EndedMillis != 0 {
		t.Error("a run that went on after an idle end still reads ended")
	}
	harness.SessionEnd("s1", "exit")
	coverages = env.writer.of(sidecar.RecordKindCoverage)
	if len(coverages) != 2 {
		t.Fatalf("%d coverages after the run continued", len(coverages))
	}
	if file := env.runFile(runId); file.CoverageMillis <= firstMillis {
		t.Errorf("the run file's coverage did not move: %d then %d", firstMillis, file.CoverageMillis)
	}
	if first, second := coverages[0].Body.(*protocol.Coverage), coverages[1].Body.(*protocol.Coverage); second.LastSeq <= first.LastSeq {
		t.Errorf("the later coverage's range: %+v then %+v", first, second)
	}
}

// The one coverage entry of the env's writer; fails when there is another count.
func (self *ingestTestEnv) coverage() *protocol.Coverage {
	self.t.Helper()
	coverages := self.writer.of(sidecar.RecordKindCoverage)
	if len(coverages) != 1 {
		self.t.Fatalf("%d coverages", len(coverages))
	}
	return coverages[0].Body.(*protocol.Coverage)
}

// The hook events of a Claude Code session that has read nothing untrusted: its start and one prompt.
func (self *ingestTestEnv) startedSession(sessionId string) (*sidecartest.FakeHarness, sidecar.Id) {
	self.t.Helper()
	self.writeTranscript(sessionId, "{}\n")
	harness := self.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.SessionStart(sessionId, "startup"); err != nil {
		self.t.Fatal(err)
	}
	if err := harness.Hook(harness.Payload(sessionId, "UserPromptSubmit", map[string]any{"prompt": "Fix the build"})); err != nil {
		self.t.Fatal(err)
	}
	return harness, self.runOf("claude", sessionId)
}

// A coverage entry names every gap (M3's exit), so none is sealed while the run's file, which holds them, does not open:
// the run idling while its network is Locked waits, and is covered once the file reads, the events the lock lost named
// though no later event of the session came.
func TestCoverageWaitsWhileTheRunFileIsLocked(t *testing.T) {
	env := newIngestTestEnv(t)
	harness, runId := env.startedSession("s1")
	idle := sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout

	runs := env.network.runs
	env.network.setState(sidecar.SidecarStateLocked)
	env.network.runs = nil
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "and then the tests"})); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(3*idle + time.Second)
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 0 {
		t.Fatalf("a run whose file does not open was covered: %+v", coverages[0].Body)
	}

	env.network.runs = runs
	env.network.setState(sidecar.SidecarStateOnline)
	env.clock.Advance(idle + time.Second)
	coverage := env.coverage()
	if !slices.Contains(coverage.Gaps, sidecar.RecordCoverageGapMissedEvent) {
		t.Errorf("the coverage names no event the lock lost: %v", coverage.Gaps)
	}
	if env.runFile(runId).CoverageMillis == 0 {
		t.Error("the run file does not note the coverage")
	}
}

// A daemon closing while its network is Locked covers no run it cannot read: the run's next event finds it uncovered
// and counts the downtime.
func TestCloseLeavesARunWhoseFileIsLocked(t *testing.T) {
	env := newIngestTestEnv(t)
	_, runId := env.startedSession("s1")
	runs := env.network.runs
	env.network.runs = nil
	env.ingest.Close(context.Background())
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 0 {
		t.Fatalf("a run whose file does not open was covered: %+v", coverages[0].Body)
	}
	env.network.runs = runs
	env.restartIngest()
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "again"})); err != nil {
		t.Fatal(err)
	}
	if !env.hasGap(runId, sidecar.RecordCoverageGapDowntime) {
		t.Errorf("the run's gaps after the restart: %v", env.runFile(runId).Gaps)
	}
}

// A run that lost its file lost the gaps in it, so its coverage names that one.
func TestCoverageNamesALostRunFile(t *testing.T) {
	env := newIngestTestEnv(t)
	_, runId := env.startedSession("s1")
	if err := env.network.store.Root().Remove("runs/" + runId.String()); err != nil {
		t.Fatal(err)
	}
	env.clock.Advance(sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout + time.Second)
	if coverage := env.coverage(); !slices.Equal(coverage.Gaps, []string{sidecar.RecordCoverageGapRunFileMissing}) {
		t.Errorf("the coverage of a run with no file names %v", coverage.Gaps)
	}
}

// An entry the record did not take covers nothing: the run is covered when the record takes one.
func TestCoverageIsTriedAgainUntilItSeals(t *testing.T) {
	env := newIngestTestEnv(t)
	refused := errors.New("the record takes nothing")
	var writerErr error
	env.ingest = NewIngest(&IngestArgs{
		Server:    env.server,
		Writers:   func(network McpNetwork) (sidecar.RecordWriter, error) { return env.writer, writerErr },
		Redactors: func(network McpNetwork) (*sidecar.Redactor, error) { return env.redactor, nil },
		Record:    sidecar.DefaultSidecarSettings().Record,
	})
	harness, runId := env.startedSession("s1")
	writerErr = refused
	if err := harness.SessionEnd("s1", "exit"); err != nil {
		t.Fatal(err)
	}
	if env.runFile(runId).CoverageMillis != 0 {
		t.Error("the run file notes a coverage no record holds")
	}
	if ended := env.ingest.Capture(env.networkId, runId).EndedMillis; ended != 0 {
		t.Errorf("a run whose coverage no record holds ended at %d", ended)
	}
	writerErr = nil
	env.clock.Advance(sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout + time.Second)
	if coverage := env.coverage(); !slices.ContainsFunc(coverage.Gaps, func(gap string) bool {
		code, _, _ := sidecar.RecordCoverageGapParse(gap)
		return code == sidecar.RecordCoverageGapMissedEvent
	}) {
		t.Errorf("the coverage names no entry the record refused: %v", coverage.Gaps)
	}
	if env.runFile(runId).CoverageMillis == 0 {
		t.Error("the run file does not note the coverage")
	}
}

// A run idling while nothing can be redacted is not forgotten: it is covered once the redactor is there.
func TestIdleRunWaitsForItsRedactor(t *testing.T) {
	env := newIngestTestEnv(t)
	var redactorErr error
	env.ingest = NewIngest(&IngestArgs{
		Server:    env.server,
		Writers:   func(network McpNetwork) (sidecar.RecordWriter, error) { return env.writer, nil },
		Redactors: func(network McpNetwork) (*sidecar.Redactor, error) { return env.redactor, redactorErr },
		Record:    sidecar.DefaultSidecarSettings().Record,
	})
	env.startedSession("s1")
	idle := sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout
	redactorErr = ErrIngestNoRedactor
	env.clock.Advance(idle + time.Second)
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 0 {
		t.Fatal("covered with nothing to redact its last lines")
	}
	redactorErr = nil
	env.clock.Advance(idle + time.Second)
	env.coverage()
}

// The events of a session seen while Locked are counted at its run's first event after the unlock, which on a harness
// that reports no start is the event that opens the run.
func TestLockedEventsCountAtARunsFirstEvent(t *testing.T) {
	for _, locked := range []bool{false, true} {
		env := newIngestTestEnv(t)
		codex := env.harnessIn(sidecartest.FakeHarnessCodex)
		prompt := func(text string) {
			t.Helper()
			if err := codex.Hook(codex.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": text})); err != nil {
				t.Fatal(err)
			}
		}
		if locked {
			env.network.setState(sidecar.SidecarStateLocked)
			prompt("Fix the build")
			env.network.setState(sidecar.SidecarStateOnline)
		}
		prompt("and then the tests")
		if counted := env.hasGap(env.runOf("codex", "s1"), sidecar.RecordCoverageGapMissedEvent); counted != locked {
			t.Errorf("with events seen while Locked %t, the run's gaps are %v", locked, env.runFile(env.runOf("codex", "s1")).Gaps)
		}
	}
}

// An ingest state that does not read ends no capture: the run starts over, its transcript from the first line, and the
// gap says so.
func TestUnreadableIngestStateStartsOver(t *testing.T) {
	env := newIngestTestEnv(t)
	_, runId := env.startedSession("s1")
	env.ingest.detach()
	writer, err := env.network.store.Root().Create("ingest/" + runId.String())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("no state")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	env.restartIngest()
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	before := len(env.writer.of(sidecar.RecordKindTranscript))
	if err := harness.Hook(harness.Payload("s1", "Stop", nil)); err != nil {
		t.Fatal(err)
	}
	if transcripts := env.writer.of(sidecar.RecordKindTranscript); len(transcripts) != before+1 {
		t.Errorf("%d transcript entries after the state was lost, %d before", len(transcripts), before)
	}
	if !env.hasGap(runId, sidecar.RecordCoverageGapDowntime) {
		t.Errorf("the run's gaps: %v", env.runFile(runId).Gaps)
	}
}

// The initial context keeps each instruction file's base name, scope and the hash and size of its redacted bytes (QD-1925).
func TestInstructionFilesByHashOnly(t *testing.T) {
	env := newIngestTestEnv(t)
	instructions := "Always run the tests. The deploy key is " + ingestTestSecret + ".\n"
	if err := os.WriteFile(filepath.Join(env.cwd, "CLAUDE.md"), []byte(instructions), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(env.cwd, ".cursor", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.cwd, ".cursor", "rules", "go.mdc"), []byte("rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	contexts := env.writer.of(sidecar.RecordKindContext)
	if len(contexts) != 1 {
		t.Fatalf("%d context entries", len(contexts))
	}
	body := contexts[0].Body.(*protocol.ContextBody)
	names := map[string]*protocol.InstructionFile{}
	for _, file := range body.InstructionFiles {
		names[file.Name] = file
	}
	redacted, _ := env.redactor.Redact([]byte(instructions))
	sealedHash := sha256.Sum256(redacted)
	rawHash := sha256.Sum256([]byte(instructions))
	if file := names["CLAUDE.md"]; file == nil || file.Scope != ingestInstructionScopeProject ||
		!bytes.Equal(file.Sha256, sealedHash[:]) || bytes.Equal(file.Sha256, rawHash[:]) || file.Size != uint64(len(redacted)) {
		t.Errorf("CLAUDE.md: %+v", file)
	}
	if file := names["go.mdc"]; file == nil {
		t.Error("a rules directory's file is not listed")
	}
	encoded, _ := proto.Marshal(body)
	if bytes.Contains(encoded, []byte("Always run")) || bytes.Contains(encoded, []byte(ingestTestSecret)) {
		t.Error("the context entry carries an instruction file's text")
	}
	if body.Project != filepath.Base(env.cwd) {
		t.Errorf("the project: %q", body.Project)
	}
}

// Past RunHourByteCount in an hour the rest of that hour's bodies are dropped, oversize, and the next hour takes
// them again.
func TestRunHourCap(t *testing.T) {
	env := newIngestTestEnv(t)
	env.server.settings.Ingest.RunHourByteCount = 150
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	call := func(id string) {
		harness.Hook(harness.Payload("s1", "PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "tool_response": strings.Repeat("y", 60), "tool_use_id": id}))
	}
	call("toolu_1")
	call("toolu_2")
	if calls := env.writer.of(sidecar.RecordKindToolCall); len(calls) != 1 {
		t.Fatalf("%d tool calls within the hour's cap", len(calls))
	}
	if !env.hasGap(runId, sidecar.RecordCoverageGapOversize) {
		t.Error("the dropped body is no gap")
	}
	env.clock.Advance(time.Hour + time.Second)
	call("toolu_3")
	if calls := env.writer.of(sidecar.RecordKindToolCall); len(calls) != 2 || calls[1].Body.(*protocol.ToolCallBody).ToolUseId != "toolu_3" {
		t.Errorf("the next hour: %d tool calls", len(calls))
	}
}

// The daemon's own MCP call is a tool_call of source observed, and the coverage names mcp among its sources.
func TestMcpCallObserved(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	session := env.server.newSession(harness.RelayHello(""))
	call := env.call(session)
	env.ingest.RecordMcpCall(context.Background(), call, "evs_read", []byte(`{"repo":"notes"}`), []byte(`{"text":"`+ingestTestSecret+`"}`), 1, 2, nil)
	calls := env.writer.of(sidecar.RecordKindToolCall)
	if len(calls) != 1 || calls[0].Source != sidecar.RecordSourceObserved || calls[0].Body.(*protocol.ToolCallBody).ToolName != "ur/evs_read" {
		t.Fatalf("the observed call: %+v", calls)
	}
	if bytes.Contains(calls[0].Body.(*protocol.ToolCallBody).Output, []byte(ingestTestSecret)) {
		t.Error("the result carries the secret")
	}
	harness.SessionEnd("s1", "exit")
	coverages := env.writer.of(sidecar.RecordKindCoverage)
	if len(coverages) != 1 || !slices.Contains(coverages[0].Body.(*protocol.Coverage).Sources, sidecar.RecordCoverageSourceMcp) {
		t.Errorf("the coverage's sources: %+v", coverages)
	}
}

// A call of ur's that the daemon recorded is one tool_call, the daemon's: the hook that reports it writes no other, in
// any harness's words, and a call the daemon did not record is the hook's (RECORD.md section 6.3).
func TestObservedCallIsRecordedOnce(t *testing.T) {
	for _, kind := range []string{sidecartest.FakeHarnessClaudeCode, sidecartest.FakeHarnessCodex, sidecartest.FakeHarnessGrok, sidecartest.FakeHarnessGemini,
		sidecartest.FakeHarnessCopilot, sidecartest.FakeHarnessAgy} {
		env := newIngestTestEnv(t)
		env.server.settings.Ingest.ObservedCallCount = 2
		harness := env.harnessIn(kind)
		if err := harness.SessionStart("s1", "startup"); err != nil {
			t.Fatal(err)
		}
		call := env.call(env.server.newSession(harness.RelayHello("")))
		write := func(path string, reported bool) {
			env.ingest.RecordMcpCall(t.Context(), call, "evs_write", []byte(`{"repo":"notes", "path":"`+path+`"}`), []byte(`{}`), 1, 2, nil)
			if !reported {
				return
			}
			if err := harness.ToolCall("s1", false, "mcp__ur__evs_write", map[string]any{"path": path, "repo": "notes"}); err != nil {
				t.Fatal(err)
			}
		}
		check := func(what string, want ...sidecar.RecordSource) {
			t.Helper()
			sources := []sidecar.RecordSource{}
			for _, draft := range env.writer.of(sidecar.RecordKindToolCall) {
				sources = append(sources, draft.Source)
			}
			if !slices.Equal(sources, want) {
				t.Fatalf("%s: %s is recorded from %v, not %v", kind, what, sources, want)
			}
		}
		const observed, hook = sidecar.RecordSourceObserved, sidecar.RecordSourceHook
		write("a.md", true)
		check("a write", observed)
		write("a.md", true)
		check("the same write again", observed, observed)
		if capture := env.ingest.Capture(env.networkId, env.runOf(kind, "s1")); capture == nil || capture.ToolCounts["ur/evs_write"] != 2 {
			t.Fatalf("%s: the run's card counts %+v", kind, capture)
		}
		if err := harness.ToolCall("s1", false, "mcp__ur__evs_write", map[string]any{"path": "b.md", "repo": "notes"}); err != nil {
			t.Fatal(err)
		}
		check("a write the daemon did not record", observed, observed, hook)
		// the oldest of three unreported calls is past the bound
		write("c.md", false)
		write("d.md", false)
		write("e.md", true)
		if err := harness.ToolCall("s1", false, "mcp__ur__evs_write", map[string]any{"path": "d.md", "repo": "notes"}); err != nil {
			t.Fatal(err)
		}
		check("calls within the bound", observed, observed, hook, observed, observed, observed)
		if err := harness.ToolCall("s1", false, "mcp__ur__evs_write", map[string]any{"path": "c.md", "repo": "notes"}); err != nil {
			t.Fatal(err)
		}
		check("a call past the bound", observed, observed, hook, observed, observed, observed, hook)
	}
}

// A session whose hooks nobody trusted is on the record all the same: its calls' coverage names the harness, with mcp
// its one source, once it idles, and again after a later call. It is what ur doctor finds untrusted hooks by.
func TestMcpCallWithoutHooks(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessCodex)
	session := env.server.newSession(harness.RelayHello(""))
	idle := sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout
	var runId []byte
	for count := 1; count <= 2; count += 1 {
		env.ingest.RecordMcpCall(t.Context(), env.call(session), "evs_write", []byte(`{"repo":"notes"}`), nil, 1, 2, nil)
		env.clock.Advance(idle / 2)
		if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != count-1 {
			t.Fatalf("%d coverages before the session idled, want %d", len(coverages), count-1)
		}
		env.clock.Advance(idle/2 + time.Second)
		coverages := env.writer.of(sidecar.RecordKindCoverage)
		if len(coverages) != count {
			t.Fatalf("%d coverages after the session idled, want %d", len(coverages), count)
		}
		coverage := coverages[count-1].Body.(*protocol.Coverage)
		if coverage.Harness != "codex" || !slices.Equal(coverage.Sources, []string{sidecar.RecordCoverageSourceMcp}) {
			t.Errorf("the coverage names harness %q and sources %q", coverage.Harness, coverage.Sources)
		}
		if count == 1 {
			runId = coverage.RunId
		}
		if !bytes.Equal(coverage.RunId, runId) {
			t.Errorf("a later call of the session is another run's: %x, not %x", coverage.RunId, runId)
		}
	}
}

// A hook's scan of the restore point writes a change entry with hashes and attribution, and a blob of the after
// bytes, once per hash.
func TestScanWritesChangeAndBlob(t *testing.T) {
	restoreEnv := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = restoreEnv.dir
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.install()
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	path := filepath.Join(env.cwd, "committed.txt")
	input := map[string]any{"file_path": path, "old_string": "two", "new_string": "2"}
	harness.ToolCall("s1", true, "Edit", input)
	restoreEnv.write("committed.txt", "one\n2\nthree\n")
	harness.ToolCall("s1", false, "Edit", input)
	changes := env.writer.of(sidecar.RecordKindChange)
	if len(changes) != 1 || changes[0].Source != sidecar.RecordSourceObserved {
		t.Fatalf("change entries: %+v", changes)
	}
	change := changes[0].Body.(*protocol.ChangeBody)
	if change.EditCount != 1 || len(change.Paths) != 1 || change.Paths[0].Path != "committed.txt" || change.Paths[0].Attribution != uint32(RestoreAttributionEdit) ||
		!bytes.Equal(change.Paths[0].AfterSha256, sha256Of([]byte("one\n2\nthree\n"))) || !bytes.Equal(change.Paths[0].BeforeSha256, sha256Of([]byte("one\ntwo\nthree\n"))) || change.BaseCommit == "" {
		t.Errorf("the change body: %+v", change)
	}
	blobs := env.writer.of(sidecar.RecordKindBlob)
	if len(blobs) != 1 || string(blobs[0].Body.(*protocol.BlobBody).Content) != "one\n2\nthree\n" || len(change.Paths[0].BlobEntryId) != 16 {
		t.Fatalf("blob entries: %+v", blobs)
	}
	// the same bytes again store no second blob
	harness.ToolCall("s1", false, "Bash", map[string]any{"command": "true"})
	if len(env.writer.of(sidecar.RecordKindBlob)) != 1 {
		t.Error("an unchanged tree wrote a blob")
	}
	point, _ := env.restore.Point(env.networkId, runId)
	if ok, reason, err := point.Restorable(context.Background(), "committed.txt"); !ok || err != nil {
		t.Errorf("restorable %t %q %v", ok, reason, err)
	}
	harness.SessionEnd("s1", "exit")
	if coverage := env.writer.of(sidecar.RecordKindCoverage); len(coverage) != 1 || !slices.Contains(coverage[0].Body.(*protocol.Coverage).Sources, sidecar.RecordCoverageSourceScan) {
		t.Errorf("the coverage's sources: %+v", coverage)
	}
}

// A change entry names the commit its interval started from and the commits made in it, so whoever holds it can tell the
// fix from what it was made on (RECORD.md's ChangeBody).
func TestChangeNamesTheCommitItStartedFrom(t *testing.T) {
	restoreEnv := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = restoreEnv.dir
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.install()
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	head := func() string { return strings.TrimSpace(restoreEnv.git("rev-parse", "HEAD")) }
	want := []*protocol.ChangeBody{}
	for _, content := range []string{"one\n2\nthree\n", "one\n2\n3\n"} {
		base := head()
		harness.ToolCall("s1", true, "Bash", map[string]any{"command": "git commit"})
		restoreEnv.write("committed.txt", content)
		restoreEnv.git("commit", "-q", "-a", "-m", content)
		harness.ToolCall("s1", false, "Bash", map[string]any{"command": "git commit"})
		want = append(want, &protocol.ChangeBody{BaseCommit: base, Commits: []string{head()}})
	}
	changes := env.writer.of(sidecar.RecordKindChange)
	if len(changes) != len(want) {
		t.Fatalf("%d change entries, want %d", len(changes), len(want))
	}
	for index, entry := range changes {
		change := entry.Body.(*protocol.ChangeBody)
		if change.BaseCommit != want[index].BaseCommit || !slices.Equal(change.Commits, want[index].Commits) {
			t.Errorf("change %d is %v on %s, want %v on %s", index, change.Commits, change.BaseCommit, want[index].Commits, want[index].BaseCommit)
		}
	}
}

// Claude Code's InstructionsLoaded restates the context, stage 2, with the file it names by hash and size, never by
// text; and Cursor's own version reaches the context from its payload.
func TestInstructionsLoadedRestatesContext(t *testing.T) {
	env := newIngestTestEnv(t)
	nested := filepath.Join(env.cwd, "pkg", "CLAUDE.md")
	instructions := "Nested rules. The token is " + ingestTestSecret + ".\n"
	if err := os.MkdirAll(filepath.Dir(nested), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nested, []byte(instructions), 0o644); err != nil {
		t.Fatal(err)
	}
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	if err := harness.Hook(harness.Payload("s1", "InstructionsLoaded", map[string]any{"file_path": nested, "memory_type": "Project", "load_reason": "nested_traversal"})); err != nil {
		t.Fatal(err)
	}
	contexts := env.writer.of(sidecar.RecordKindContext)
	if len(contexts) != 2 {
		t.Fatalf("%d context entries", len(contexts))
	}
	body := contexts[1].Body.(*protocol.ContextBody)
	// the hash and size of the file after redaction (RECORD.md section 5, QD-1925), never of its bytes as they are,
	// which hold a secret
	redacted, _ := env.redactor.Redact([]byte(instructions))
	sum := sha256.Sum256(redacted)
	raw := sha256.Sum256([]byte(instructions))
	if body.Stage != 2 || len(body.InstructionFiles) != 1 || body.InstructionFiles[0].Name != "CLAUDE.md" || !bytes.Equal(body.InstructionFiles[0].Sha256, sum[:]) ||
		bytes.Equal(body.InstructionFiles[0].Sha256, raw[:]) || body.InstructionFiles[0].Size != uint64(len(redacted)) ||
		body.InstructionFiles[0].Scope != ingestInstructionScopeProject {
		t.Errorf("the restated context: %+v", body)
	}
	if encoded, _ := proto.Marshal(body); bytes.Contains(encoded, []byte("Nested rules")) || bytes.Contains(encoded, []byte(ingestTestSecret)) {
		t.Error("the restated context carries the file's text")
	}
	// a file the payload names that is no regular file adds nothing, and the entry is still written
	if err := harness.Hook(harness.Payload("s1", "InstructionsLoaded", map[string]any{"file_path": filepath.Join(env.cwd, "pkg"), "memory_type": "User"})); err != nil {
		t.Fatal(err)
	}
	if contexts = env.writer.of(sidecar.RecordKindContext); len(contexts) != 3 || len(contexts[2].Body.(*protocol.ContextBody).InstructionFiles) != 0 {
		t.Errorf("a directory named as a loaded file: %+v", contexts)
	}

	cursorEnv := newIngestTestEnv(t)
	cursor := cursorEnv.harnessIn(sidecartest.FakeHarnessCursor)
	if err := cursor.Hook(cursor.Payload("c1", "beforeSubmitPrompt", map[string]any{"prompt": "hello", "cursor_version": "9.9.9-test"})); err != nil {
		t.Fatal(err)
	}
	// Cursor reports no start: its first event, a prompt, opens the run at stage 1, and the prompt follows at stage 2
	// (QD-900), both naming Cursor's version
	contexts = cursorEnv.writer.of(sidecar.RecordKindContext)
	if len(contexts) != 2 || contexts[0].Body.(*protocol.ContextBody).HarnessVersion != "9.9.9-test" || contexts[1].Body.(*protocol.ContextBody).HarnessVersion != "9.9.9-test" {
		t.Errorf("Cursor's version: %+v", contexts)
	}
	// its run file names it too, for an agent's report of a failure
	if runs, err := cursorEnv.network.Runs(); err != nil {
		t.Fatal(err)
	} else if files, err := runs.List(t.Context()); err != nil || len(files) != 1 || files[0].HarnessVersion != "9.9.9-test" {
		t.Errorf("the run file of Cursor's session: %+v, %v", files, err)
	}
}

// A changed file past Ingest.FileByteCount goes in the change row by its path alone, with no hash, since its bytes are
// never redacted (RECORD.md section 5's file hashes), no blob and an oversize gap.
func TestOverCapFileIsPathOnlyAndGapped(t *testing.T) {
	restoreEnv := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = restoreEnv.dir
	env.server.settings.Ingest.FileByteCount = 16
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.install()
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	large := strings.Repeat("far past the cap\n", 4)
	restoreEnv.write("committed.txt", large)
	harness.ToolCall("s1", false, "Bash", map[string]any{"command": "generate"})
	changes := env.writer.of(sidecar.RecordKindChange)
	if len(changes) != 1 {
		t.Fatalf("change entries: %+v", changes)
	}
	change := changes[0].Body.(*protocol.ChangeBody)
	if len(change.Paths) != 1 || len(change.Paths[0].AfterSha256) != 0 || len(change.Paths[0].BlobEntryId) != 0 || change.ShellCount != 1 {
		t.Errorf("the change body: %+v", change)
	}
	if blobs := env.writer.of(sidecar.RecordKindBlob); len(blobs) != 0 {
		t.Errorf("a file past the cap was stored: %d blobs", len(blobs))
	}
	if !env.hasGap(runId, sidecar.RecordCoverageGapOversize) {
		t.Errorf("no oversize gap: %v", env.runFile(runId).Gaps)
	}
}

// The network's runs as RECORD's writer reads their taint.
type ingestTestRunView struct {
	network *fakeMcpNetwork
}

func (self *ingestTestRunView) RunTainted(runId sidecar.Id) bool {
	return self.network.runs.Tainted(runId)
}

// What RECORD's own writer runs on in a test, over sidecartest.FakeRecordStreams, its journal in store, and the
// member's vault it writes. A nil spool is a device's that stays unlocked, so no draft spools.
func newIngestTestRecordArgs(t *testing.T, clock sidecar.Clock, store sidecar.SidecarStore, spool sidecar.RecordSpool, runs sidecar.RecordRunView) (*sidecar.SidecarRecordArgs, sidecar.Id) {
	t.Helper()
	streams := sidecartest.NewFakeRecordStreams(clock, nil, nil)
	vaultId, err := streams.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// the writer's identity key, the double key of key's seed (owner decision 821)
	publicKey := sidecartest.IdentityPublicKeyOf(key)
	sidecarId := sidecar.NewId()
	memberId := sidecar.NewId()
	if err := streams.Grant(vaultId, sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true}); err != nil {
		t.Fatal(err)
	}
	auth := sidecartest.NewFakeRecordAuth()
	auth.Append(&sidecartest.FakeRecordAuthFixture{
		TimeMillis:   clock.Now().UnixMilli(),
		IdentityKeys: map[sidecar.Id][]byte{sidecarId: publicKey},
		Members:      map[sidecar.Id]sidecar.Id{sidecarId: memberId},
		Sponsors:     map[sidecar.Id]sidecar.Id{},
		Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{vaultId: {
			Readers:   []sidecar.Id{sidecarId},
			Writers:   []sidecar.Id{sidecarId},
			Consented: []sidecar.Id{sidecarId},
		}},
		Vaults: map[sidecar.Id]sidecar.Id{memberId: vaultId},
	})
	return &sidecar.SidecarRecordArgs{
		SidecarId:         sidecarId,
		IdentityPublicKey: publicKey,
		Store:             store,
		Sign: func(purpose string, signedType bridge.SignedType, body []byte, agentId *sidecar.Id) (*bridge.Signed, error) {
			return &bridge.Signed{
				Body:      bytes.Clone(body),
				SignerId:  sidecarId.Bytes(),
				Signature: sidecartest.SigningKeyOf(key).Sign(purpose, signedType, body),
				Type:      uint32(signedType),
			}, nil
		},
		Spool:    spool,
		Runs:     runs,
		Streams:  streams.For(sidecarId),
		Auth:     func() sidecar.RecordAuthView { return auth.Tip() },
		Clock:    clock,
		Settings: sidecar.DefaultSidecarSettings().Record,
	}, vaultId
}

// RECORD's own writer on newIngestTestRecordArgs.
func newIngestTestRecord(t *testing.T, clock sidecar.Clock, store sidecar.SidecarStore, spool sidecar.RecordSpool, runs sidecar.RecordRunView) (*sidecar.SidecarRecord, sidecar.Id) {
	t.Helper()
	args, vaultId := newIngestTestRecordArgs(t, clock, store, spool, runs)
	record, err := sidecar.OpenSidecarRecord(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	return record, vaultId
}

// newIngestTestRecordArgs of env's network, with no spool: a record opened ready for direct writes on an unlocked device
// spools nothing.
func (self *ingestTestEnv) recordArgs(t *testing.T) (*sidecar.SidecarRecordArgs, sidecar.Id) {
	t.Helper()
	store, err := self.network.LocalStore().Directory("record", "record")
	if err != nil {
		t.Fatal(err)
	}
	return newIngestTestRecordArgs(t, self.clock, store, nil, &ingestTestRunView{network: self.network})
}

// A scripted run through RECORD's own writer onto sidecartest.FakeRecordStreams: every draft Ingest makes passes
// the writer's header and body rules, is sealed into the member's vault, and reads back by kind and source with the
// run's id, the tool call under RECORD.md's action_id, and the coverage's range inside the writer's chain.
func TestIngestOnRecordStreams(t *testing.T) {
	env := newIngestTestEnv(t)
	ctx := context.Background()
	recordArgs, vaultId := env.recordArgs(t)
	record, err := sidecar.OpenSidecarRecord(ctx, recordArgs)
	if err != nil {
		t.Fatal(err)
	}
	env.ingest = NewIngest(&IngestArgs{
		Server:    env.server,
		Writers:   func(network McpNetwork) (sidecar.RecordWriter, error) { return record.Writer(), nil },
		Redactors: func(network McpNetwork) (*sidecar.Redactor, error) { return env.redactor, nil },
		Record:    sidecar.DefaultSidecarSettings().Record,
	})
	env.writeTranscript("s1", "{\"type\":\"user\",\"text\":\"hello\"}\n")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", "s1")
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "Fix the build"})); err != nil {
		t.Fatal(err)
	}
	if err := harness.ToolCall("s1", false, "Bash", map[string]any{"command": "echo " + ingestTestSecret}); err != nil {
		t.Fatal(err)
	}
	if err := harness.Hook(harness.Payload("s1", "PermissionRequest", map[string]any{"tool_name": "mcp__ur__mail_send", "tool_input": map[string]any{"to": "a@mail.example"}})); err != nil {
		t.Fatal(err)
	}
	session := env.server.newSession(harness.RelayHello(""))
	env.ingest.RecordMcpCall(ctx, env.call(session), "evs_read", []byte(`{"repo":"notes"}`), []byte(`{"text":"ok"}`), 1, 2, nil)
	if err := harness.SessionEnd("s1", "exit"); err != nil {
		t.Fatal(err)
	}
	if gaps := env.runFile(runId).Gaps; slices.ContainsFunc(gaps, func(gap string) bool { return strings.HasPrefix(gap, sidecar.RecordCoverageGapMissedEvent) }) {
		t.Fatalf("the writer refused a draft: %v", gaps)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.Reader().Sync(ctx, vaultId); err != nil {
		t.Fatal(err)
	}
	entries := record.Reader().Entries(vaultId)
	sources := map[sidecar.RecordKind][]sidecar.RecordSource{}
	wantActionId, err := sidecar.RecordToolActionId(runId, "toolu_s1")
	if err != nil {
		t.Fatal(err)
	}
	firstSeq, lastSeq := uint64(0), uint64(0)
	var coverage *protocol.Coverage
	for _, entry := range entries {
		header := entry.Header.Header
		kind := entry.Header.Kind()
		sources[kind] = append(sources[kind], sidecar.RecordSource(header.GetSource()))
		if entry.BodyInvalid || entry.Body == nil {
			t.Errorf("a %v entry's body did not open", kind)
		}
		if !bytes.Equal(header.GetRunId(), runId[:]) {
			t.Errorf("a %v entry outside the run", kind)
		}
		if bytes.Contains(entry.Body, []byte(ingestTestSecret)) {
			t.Errorf("a %v entry was sealed with the secret", kind)
		}
		if kind == sidecar.RecordKindToolCall && sidecar.RecordSource(header.GetSource()) == sidecar.RecordSourceHook && !bytes.Equal(header.GetActionId(), wantActionId[:]) {
			t.Error("the hook's tool call is not under RECORD.md's action_id")
		}
		if kind == sidecar.RecordKindCoverage {
			coverage = &protocol.Coverage{}
			if err := proto.Unmarshal(entry.Body, coverage); err != nil || coverage.GetRulesVersion() != sidecar.ScrubRulesVersion {
				t.Fatalf("the coverage names version %d of the rules: %v", coverage.GetRulesVersion(), err)
			}
			continue
		}
		if firstSeq == 0 || header.GetSeq() < firstSeq {
			firstSeq = header.GetSeq()
		}
		if lastSeq < header.GetSeq() {
			lastSeq = header.GetSeq()
		}
	}
	for kind, want := range map[sidecar.RecordKind][]sidecar.RecordSource{
		// SessionStart's, and the prompt's stage 2 entry (QD-900)
		sidecar.RecordKindContext:    {sidecar.RecordSourceHook, sidecar.RecordSourceHook},
		sidecar.RecordKindTranscript: {sidecar.RecordSourceHook},
		sidecar.RecordKindToolCall:   {sidecar.RecordSourceHook, sidecar.RecordSourceObserved},
		sidecar.RecordKindPermission: {sidecar.RecordSourceHook},
		sidecar.RecordKindCoverage:   {sidecar.RecordSourceObserved},
	} {
		if !slices.Equal(sources[kind], want) {
			t.Errorf("%v entries by source: %v, want %v", kind, sources[kind], want)
		}
	}
	if len(sources[sidecar.RecordKindHookEvent]) == 0 {
		t.Error("no hook_event entries")
	}
	// the prompt, sealed and read back from the vault, in its stage 2 context entry with the title it set
	prompted := []*protocol.ContextBody{}
	for _, entry := range entries {
		body := &protocol.ContextBody{}
		if entry.Header.Kind() == sidecar.RecordKindContext && proto.Unmarshal(entry.Body, body) == nil && len(body.GetPrompts()) != 0 {
			prompted = append(prompted, body)
		}
	}
	if len(prompted) != 1 || prompted[0].GetStage() != 2 || !slices.Equal(prompted[0].GetPrompts(), []string{"Fix the build"}) || prompted[0].GetTitle() != "Fix the build" {
		t.Errorf("the prompt's context entries as read: %v", prompted)
	}
	if coverage == nil {
		t.Fatal("no coverage entry")
	}
	if !bytes.Equal(coverage.RunId, runId[:]) || coverage.FirstSeq != firstSeq || coverage.LastSeq != lastSeq ||
		!slices.Contains(coverage.Sources, sidecar.RecordCoverageSourceTranscript) || !slices.Contains(coverage.Sources, sidecar.RecordCoverageSourceMcp) {
		t.Errorf("the coverage %+v over seqs %d to %d", coverage, firstSeq, lastSeq)
	}
	if !slices.ContainsFunc(coverage.Gaps, func(gap string) bool { return strings.HasPrefix(gap, sidecar.RecordCoverageGapRedaction) }) {
		t.Errorf("the coverage does not name the redaction: %v", coverage.Gaps)
	}
}

// An attached harness's hook and transcript share the native list and one
// question for the session. The original transcript belongs to the harness.
func TestScrubAttachedSessionUsesList(t *testing.T) {
	env := newIngestTestEnv(t)
	settings := sidecar.DefaultScrubSettings()
	value := "fixture-prompt-phrase"
	envValue := "fixture-env-phrase"
	settings.Environment = func() []string { return []string{"SAMPLE_PASSWORD=" + envValue} }
	list, err := sidecar.NewRedactionList(&sidecar.RedactionListArgs{Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	env.redactor.SetList(list, func() bool { return true })
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	path := env.writeTranscript("s1", `{"text":"`+value+" "+envValue+`"}`+"\n")
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	harness.SessionStart("s1", "startup")
	harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "use " + value + " " + envValue}))
	harness.SessionEnd("s1", "exit")
	if len(env.writer.of(sidecar.RecordKindTranscript)) == 0 {
		t.Fatal("missing transcript")
	}
	kinds := func(drafts []*sidecar.RecordDraft, value string) map[sidecar.RecordKind]bool {
		held := map[sidecar.RecordKind]bool{}
		for _, draft := range drafts {
			body, err := proto.Marshal(draft.Body)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(body, []byte(value)) {
				held[draft.Kind] = true
			}
		}
		return held
	}
	if held := kinds(env.writer.drafts, value); len(held) != 0 {
		t.Fatalf("a redacted value is sealed as written in %v", held)
	}
	if held := kinds(env.writer.drafts, envValue); !held[sidecar.RecordKindTranscript] || !held[sidecar.RecordKindContext] {
		t.Fatalf("a value nobody answered for is sealed as written in %v alone", held)
	}
	view, err := list.List()
	if err != nil || len(view.Asks) != 1 || view.Asks[0].RunId == nil || *view.Asks[0].RunId != env.runOf("claude", "s1") {
		t.Fatal("the question did not belong to the attached run")
	}

	// once the person redacts it, no session's entries hold it
	decisions := []*sidecar.RedactionDecision{}
	for _, entry := range view.Entries {
		if entry.State == sidecar.RedactionStateAsked {
			decisions = append(decisions, &sidecar.RedactionDecision{EntryId: entry.Id, Answer: sidecar.RedactionAnswerRedact})
		}
	}
	if _, err := list.Decide(decisions); err != nil || len(decisions) != 1 {
		t.Fatalf("%d values were asked about: %v", len(decisions), err)
	}
	before := len(env.writer.drafts)
	env.writeTranscript("s2", `{"text":"`+value+" "+envValue+`"}`+"\n")
	harness.SessionStart("s2", "startup")
	harness.Hook(harness.Payload("s2", "UserPromptSubmit", map[string]any{"prompt": "use " + value + " " + envValue}))
	harness.SessionEnd("s2", "exit")
	after := env.writer.drafts[before:]
	if !slices.ContainsFunc(after, func(draft *sidecar.RecordDraft) bool { return draft.Kind == sidecar.RecordKindTranscript }) {
		t.Fatal("missing the second session's transcript")
	}
	if held := kinds(after, envValue); len(held) != 0 {
		t.Fatalf("a value the person redacted is sealed as written in %v", held)
	}
	if view, err := list.List(); err != nil || len(view.Asks) != 1 || view.Asks[0].Open() {
		t.Fatalf("an answered value was asked about again: %+v, %v", view, err)
	}
	if raw, err := os.ReadFile(path); err != nil || !bytes.Contains(raw, []byte(value)) {
		t.Fatal("changed a harness-owned transcript without consent")
	}
}
