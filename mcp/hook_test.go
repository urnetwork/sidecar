//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.7's hooks and §16.6's run rules on sidecartest's FakeHarness and FakeProcessTable: each adapter's reading, runs
// bound by session and by harness process, taint that no forged event launders and no restart loses (FS-27's core), a
// web tool's taint fsynced before the ack, a Locked taint applied before the next call, coverage lapses on the fake
// clock, and a reused pid that binds nothing.

package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The project directory every fake harness works in.
const hookTestCwd = "/tmp/sidecartest/project"

// A daemon's MCP server with one Online network, a fake process tree under a terminal, and harnesses whose hooks reach
// the server's hook.event in process.
type hookTestEnv struct {
	t         *testing.T
	clock     *sidecartest.FakeClock
	table     *sidecartest.FakeProcessTable
	daemon    *fakeMcpDaemon
	networkId sidecar.Id
	network   *fakeMcpNetwork
	server    *McpServer
	terminal  *sidecar.ProcessInfo
}

// The env, every harness config reading unchanged unless a test says otherwise.
func newHookTestEnv(t *testing.T) *hookTestEnv {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	table := sidecartest.NewFakeProcessTable(clock)
	daemon := newFakeMcpDaemon()
	networkId, network := daemon.host(t, sidecar.SidecarStateOnline, clock)
	env := &hookTestEnv{t: t, clock: clock, table: table, daemon: daemon, networkId: networkId, network: network}
	env.server = env.newServer()
	env.terminal = table.Spawn(1, "zsh")
	return env
}

// A server over the env's daemon, as a restarted daemon makes one.
func (self *hookTestEnv) newServer() *McpServer {
	settings := NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
	settings.Clock = self.clock
	settings.Processes = self.table
	// a test reads the entry as soon as the hook answers, unless it is of what follows the answer (hook_follow_test.go)
	settings.Ingest.HookAnswersFirst = false
	server := NewMcpServer(self.daemon, settings)
	server.Binder().SetConfigCheck(func(ctx context.Context, harness string, cwd string) (bool, error) {
		return false, nil
	})
	return server
}

// A daemon's restart: a new server, and a run store with nothing in memory over the same files.
func (self *hookTestEnv) restart() {
	self.t.Helper()
	self.network.reopenRuns(self.t, self.clock)
	self.server = self.newServer()
}

// A harness of kind under the terminal, its hooks handed to the current server.
func (self *hookTestEnv) harness(kind string) *sidecartest.FakeHarness {
	return sidecartest.NewFakeHarness(self.table, self.terminal.Identity.Pid, kind, hookTestCwd, self.sink)
}

// hook.event in process.
func (self *hookTestEnv) sink(hello *sidecar.DaemonHello, payload []byte) error {
	return self.server.HandleHook(context.Background(), hello, self.networkId, self.network,
		&HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
}

// The run (harness, sessionId) is bound to; fails when there is none.
func (self *hookTestEnv) runOf(harness string, sessionId string) sidecar.Id {
	self.t.Helper()
	index, err := self.server.binder.indexFor(context.Background(), self.network.runs)
	if err != nil {
		self.t.Fatal(err)
	}
	self.server.binder.stateLock.Lock()
	defer self.server.binder.stateLock.Unlock()
	runId, ok := index.sessionRunIds[runSessionKey{harness: harness, sessionId: sessionId}]
	if !ok {
		self.t.Fatalf("no run for %s %s", harness, sessionId)
	}
	return runId
}

// Whether a run's file, read by a store with nothing in memory, says tainted: what a restart would read.
func (self *hookTestEnv) taintedOnDisk(runId sidecar.Id) bool {
	self.t.Helper()
	runs, err := sidecar.NewRunStore(self.network.store.Root(), sidecar.DefaultSidecarSettings().Mcp, self.clock)
	if err != nil {
		self.t.Fatal(err)
	}
	run, err := runs.Get(runId)
	if err != nil {
		self.t.Fatalf("run %s's file: %s", runId, err)
	}
	return run.Tainted
}

// One call of an MCP session of hello, readied as the server readies a tools/call: its session made once per hello.
func (self *hookTestEnv) call(session *McpSession) *McpCall {
	self.t.Helper()
	call := &McpCall{Session: session, NetworkId: self.networkId, Network: self.network}
	if err := self.server.binder.readyCall(context.Background(), call); err != nil {
		self.t.Fatalf("readyCall: %s", err)
	}
	return call
}

// The version a harness gave of itself at its MCP handshake reaches its run's file at the session's first call there, for
// an agent's report of a failure to name; a session that gave none leaves the file's as it was.
func TestRunNamesTheVersionOfItsSessionsHarness(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness("claude")
	if err := claude.Hook(claude.Payload("s1", "SessionStart", map[string]any{"source": "startup"})); err != nil {
		t.Fatal(err)
	}
	versionOf := func(sessionId string) string {
		t.Helper()
		run, err := env.network.runs.Get(env.runOf("claude", sessionId))
		if err != nil {
			t.Fatal(err)
		}
		return run.HarnessVersion
	}
	version := func() string {
		t.Helper()
		return versionOf("s1")
	}
	session := env.server.newSession(claude.RelayHello("builder"))
	session.setHarnessVersion("2.1.334", env.server.settings.Ingest.ContextHarnessVersionByteCount)
	if version() != "" {
		t.Fatalf("a run took the version of a session that made no call: %q", version())
	}
	env.call(session)
	env.call(env.server.newSession(claude.RelayHello("builder")))
	if version() != "2.1.334" {
		t.Fatalf("the run's harness says version %q", version())
	}
	// the harness's next session has a run of its own on the connection it opened before
	if err := claude.SessionStart("s2", "clear"); err != nil {
		t.Fatal(err)
	}
	env.call(session)
	if versionOf("s2") != "2.1.334" {
		t.Errorf("the harness of the next session's run says version %q", versionOf("s2"))
	}
}

// A seed payload of testdata/harness.
func harnessSeed(t *testing.T, name string) []byte {
	t.Helper()
	payload, err := os.ReadFile(filepath.Join("..", "testdata", "harness", name))
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// A tool input's hash, as the adapters compute it.
func canonicalSha256(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := sidecar.CanonicalJson(encoded)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	return sum[:]
}

func TestClaudeAdapterReadsEvents(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	adapter, _ := HookAdapterFor("claude")
	parse := func(name string) *HookEvent {
		t.Helper()
		event, err := adapter.Parse(harnessSeed(t, name), ingest)
		if err != nil {
			t.Fatalf("%s: %s", name, err)
		}
		return event
	}
	start := parse("claude-session-start.json")
	if start.Kind != HookEventSessionStart || start.Start != HookStartFresh || start.Model != "test-model" || start.Cwd != hookTestCwd {
		t.Errorf("SessionStart: %+v", start)
	}
	if resume := parse("claude-session-resume.json"); resume.Start != HookStartResumed || resume.PermissionMode != "acceptEdits" {
		t.Errorf("a resume: %+v", resume)
	}
	webfetch := parse("claude-pre-tool-use-webfetch.json")
	if webfetch.Kind != HookEventPreToolUse || !webfetch.WebTool || webfetch.ToolKind != HookToolWeb || webfetch.ToolUseId != "toolu_01webfetch" {
		t.Errorf("WebFetch: %+v", webfetch)
	}
	mcp := parse("claude-pre-tool-use-mcp.json")
	if mcp.ToolKind != HookToolMcp || mcp.ToolServer != "ur" || mcp.ToolName != "evs_read" || mcp.WebTool ||
		string(mcp.ToolInputSha256) != string(canonicalSha256(t, map[string]any{"path": "plan.md", "repo": "notes"})) {
		t.Errorf("an MCP call: %+v", mcp)
	}
	if edit := parse("claude-pre-tool-use-edit.json"); !slices.Equal(edit.Paths, []string{hookTestCwd + "/main.go"}) || edit.ToolKind != HookToolEdit {
		t.Errorf("Edit: %+v", edit)
	}
	if bash := parse("claude-post-tool-use-bash.json"); !bash.WebTool || bash.ToolKind != HookToolShell {
		t.Errorf("a Bash call reaching curl past an assignment: %+v", bash)
	}
	if bash := parse("claude-post-tool-use-bash.json"); bash.Failed {
		t.Errorf("a call that ended reads as failed: %+v", bash)
	}
	// a call that failed raises this and no PostToolUse; its fields, and those a newer release gives every event, are no drift
	failed, err := adapter.Parse([]byte(`{"session_id":"s1","prompt_id":"p1","transcript_path":"/work/t.jsonl","cwd":"`+hookTestCwd+`",`+
		`"hook_event_name":"PostToolUseFailure","permission_mode":"default","effort":{"level":"high"},"tool_name":"Edit",`+
		`"tool_input":{"file_path":"`+hookTestCwd+`/main.go"},"tool_use_id":"toolu_01failed","error":"String to replace not found in file.",`+
		`"is_interrupt":false,"duration_ms":12}`), ingest)
	if err != nil || failed.Kind != HookEventPostToolUse || !failed.Failed || failed.Unknown || failed.Drifted || failed.ToolKind != HookToolEdit ||
		failed.ToolUseId != "toolu_01failed" {
		t.Errorf("a call that failed: %+v, %v", failed, err)
	}
	if permission := parse("claude-permission-request.json"); permission.Kind != HookEventPermissionRequest || permission.ToolUseId != "" || permission.ToolName != "mail_send" {
		t.Errorf("PermissionRequest: %+v", permission)
	}
	if end := parse("claude-session-end.json"); end.Kind != HookEventSessionEnd {
		t.Errorf("SessionEnd: %+v", end)
	}
	for _, payload := range []string{`{}`, `{"session_id":"x"}`, `{"hook_event_name":"Stop"}`, `[1,2]`, `not json`} {
		if _, err := adapter.Parse([]byte(payload), ingest); err == nil {
			t.Errorf("%s read", payload)
		}
	}
}

func TestCodexAdapterReadsEvents(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	adapter, _ := HookAdapterFor("codex")
	if adapter.ReportsSessionStart() {
		t.Error("Codex reports a session's start")
	}
	shell, err := adapter.Parse(harnessSeed(t, "codex-pre-tool-use-shell.json"), ingest)
	if err != nil || !shell.WebTool || shell.ToolKind != HookToolShell {
		t.Errorf("a shell call of words reaching wget: %+v %v", shell, err)
	}
	patch, err := adapter.Parse(harnessSeed(t, "codex-pre-tool-use-apply-patch.json"), ingest)
	if err != nil || !slices.Equal(patch.Paths, []string{"main.go", "notes/new.md"}) || patch.ToolKind != HookToolEdit {
		t.Errorf("apply_patch: %+v %v", patch, err)
	}
	mcp, err := adapter.Parse(harnessSeed(t, "codex-post-tool-use-mcp.json"), ingest)
	if err != nil || mcp.ToolServer != "ur" || mcp.ToolName != "team_members" || mcp.Kind != HookEventPostToolUse {
		t.Errorf("an MCP call: %+v %v", mcp, err)
	}
}

func TestCursorAdapterReadsEvents(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	adapter, _ := HookAdapterFor("grok")
	before, err := adapter.Parse(harnessSeed(t, "grok-before-mcp-execution.json"), ingest)
	if err != nil || before.Kind != HookEventPreToolUse || before.ToolServer != "ur" || before.ToolName != "mail_send" ||
		before.SessionId != "c0ffee-conversation" || before.Cwd != hookTestCwd || before.TranscriptPath != "" {
		t.Fatalf("beforeMCPExecution: %+v %v", before, err)
	}
	// the arguments hash alike whether a harness sends them as an object or as a string of one (MCP.md's reading 2)
	if string(before.ToolInputSha256) != string(canonicalSha256(t, map[string]any{"subject": "hi", "to": []string{"someone@mail.example"}})) {
		t.Error("a string of arguments hashed apart from its object")
	}
	if shell, err := adapter.Parse(harnessSeed(t, "grok-after-shell-execution.json"), ingest); err != nil || !shell.WebTool {
		t.Errorf("afterShellExecution reaching curl: %+v %v", shell, err)
	}
	if edit, err := adapter.Parse(harnessSeed(t, "grok-after-file-edit.json"), ingest); err != nil || !slices.Equal(edit.Paths, []string{hookTestCwd + "/main.go"}) {
		t.Errorf("afterFileEdit: %+v %v", edit, err)
	}
	if after, err := adapter.Parse(harnessSeed(t, "grok-after-mcp-execution.json"), ingest); err != nil || after.TranscriptPath == "" {
		t.Errorf("afterMCPExecution: %+v %v", after, err)
	}
}

// beforeMCPExecution asks for ur's outward tools from the binary's own catalog, with no daemon and nothing set, and for
// one the catalog does not name; it asks for no read of ur's and for none of another server's tools.
func TestCursorAsksForOutwardTools(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	adapter, _ := HookAdapterFor("grok")
	event, err := adapter.Parse(harnessSeed(t, "grok-before-mcp-execution.json"), ingest)
	if err != nil {
		t.Fatal(err)
	}
	named := event.ToolName
	asks := map[string]bool{"not_in_catalog": true, "evs_repos": false, "skill_read": false, "mail_send": false}
	for _, tool := range McpOutwardToolNames() {
		asks[tool] = true
	}
	for tool, asked := range asks {
		want := ""
		if asked {
			want = `{"permission":"ask"}`
		}
		event.ToolName = tool
		if answer := string(GrokHookAnswer(event)); answer != want {
			t.Errorf("by the catalog built into this binary, %s: %q", tool, answer)
		}
	}
	event.ToolName = named
	defer hookToolTiers.Store(nil)
	SetHookToolTiers(func(name string) (bool, bool) { return name == "mail_send", name == "mail_send" || name == "evs_read" })
	if answer := string(GrokHookAnswer(event)); answer != `{"permission":"ask"}` {
		t.Errorf("an outward tool: %q", answer)
	}
	event.ToolName = "evs_read"
	if answer := GrokHookAnswer(event); answer != nil {
		t.Errorf("a read tool: %q", answer)
	}
	event.ToolName = "not_in_catalog"
	if answer := string(GrokHookAnswer(event)); answer != `{"permission":"ask"}` {
		t.Errorf("a tool the catalog does not name: %q", answer)
	}
	event.ToolName = "mail_send"
	event.ToolServer = "another"
	if answer := GrokHookAnswer(event); answer != nil {
		t.Errorf("another server's tool: %q", answer)
	}
}

// A generated Claude hook binds a run with real installed configuration and keeps old session keys distinct.
func TestInstalledClaudeHookBindsRun(t *testing.T) {
	home, state, worktree := t.TempDir(), t.TempDir(), t.TempDir()
	plan := testInstallHarness(t, testHarnessArgs("claude", home, state))
	defer plan.Close()
	settings, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var installed struct {
		Hooks map[string][]*harnessHookGroup `json:"hooks"`
	}
	if err := json.Unmarshal(settings, &installed); err != nil {
		t.Fatal(err)
	}
	starts := installed.Hooks["SessionStart"]
	if len(starts) != 1 || len(starts[0].Hooks) != 1 {
		t.Fatalf("the installed SessionStart hooks: %+v", starts)
	}
	command := harnessShellWords(starts[0].Hooks[0].Command)
	if !slices.Equal(command, []string{testHarnessUrPath, "hook", "claude"}) {
		t.Fatalf("the installed SessionStart command = %q", command)
	}

	env := newHookTestEnv(t)
	check := testHarnessCheck(state)
	configReads := 0
	env.server.Binder().SetConfigCheck(func(ctx context.Context, harness string, cwd string) (bool, error) {
		if harness != "claude" || cwd != worktree {
			t.Errorf("the config check was for harness %q and worktree %q", harness, cwd)
		}
		configReads += 1
		return check.Check(ctx, harness, cwd)
	})
	const sessionId = "shared-session"
	historicalProcess := env.table.Spawn(env.terminal.Identity.Pid, "claude")
	// A development build's run under ur's own former id for Claude Code, which no hook may take again.
	historical := &sidecar.RunFile{
		RunId:              sidecar.NewId(),
		Harness:            "claude-code",
		SessionIds:         []string{sessionId},
		Worktree:           worktree,
		ProcessId:          historicalProcess.Identity.Pid,
		ProcessStartMillis: historicalProcess.Identity.StartMillis,
	}
	if err := env.network.runs.Create(t.Context(), historical); err != nil {
		t.Fatal(err)
	}

	claude := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, command[2], worktree, env.sink)
	payload := claude.Payload(sessionId, "SessionStart", map[string]any{"source": "startup"})
	peer := claude.ShellChild("ur")
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Harness: historical.Harness, Cwd: worktree, PeerPid: int64(peer.Identity.Pid)}
	if err := env.sink(hello, payload); !errors.Is(err, ErrHookPayload) || err.Error() != "hook payload unreadable: harness" {
		t.Fatalf("former Hook hello returned %v", err)
	}
	if configReads != 0 {
		t.Fatal("the former Hook hello reached the config check")
	}
	if err := claude.Hook(payload); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", sessionId)
	if runId == historical.RunId || configReads != 1 {
		t.Fatalf("the reported session/binding reads were %s / %d", runId, configReads)
	}
	call := env.call(env.server.newSession(claude.RelayHello("builder")))
	if call.RunId != runId || call.Tainted() {
		t.Fatalf("the child MCP session bound to %s, tainted %t", call.RunId, call.Tainted())
	}

	reopened, err := sidecar.NewRunStore(env.network.store.Root(), sidecar.DefaultSidecarSettings().Mcp, env.clock)
	if err != nil {
		t.Fatal(err)
	}
	run, err := reopened.Get(runId)
	if err != nil {
		t.Fatal(err)
	}
	identity := claude.Process().Identity
	if run.Harness != "claude" || !slices.Equal(run.SessionIds, []string{sessionId}) || run.Worktree != worktree ||
		run.ProcessId != identity.Pid || run.ProcessStartMillis != identity.StartMillis || run.Tainted {
		t.Fatalf("the persisted Claude run: %+v", run)
	}
	prior, err := reopened.Get(historical.RunId)
	if err != nil {
		t.Fatal(err)
	}
	if prior.Harness != historical.Harness || prior.ProcessId != historical.ProcessId || prior.ProcessStartMillis != historical.ProcessStartMillis ||
		!slices.Equal(prior.SessionIds, historical.SessionIds) || prior.Tainted {
		t.Fatalf("the obsolete run was modified: %+v", prior)
	}
}

// The installed prompt hook binds a Grok run from the legacy wire payload and leaves the older session key distinct.
func TestInstalledGrokHookBindsRun(t *testing.T) {
	home, state, worktree := t.TempDir(), t.TempDir(), t.TempDir()
	plan := testInstallHarness(t, testHarnessArgs("grok", home, state))
	plan.Close()
	version, hooks := readTestGrokHooks(t, filepath.Join(home, ".cursor", "hooks.json"))
	entries := hooks["beforeSubmitPrompt"]
	if version != 1 || len(entries) != 1 || entries[0] == nil {
		t.Fatalf("the installed prompt hooks: version %d, %+v", version, entries)
	}
	command := harnessShellWords(entries[0].Command)
	if !slices.Equal(command, []string{testHarnessUrPath, "hook", "grok"}) {
		t.Fatalf("the installed prompt hook = %q", command)
	}

	env := newHookTestEnv(t)
	check := testHarnessCheck(state)
	configReads := 0
	env.server.Binder().SetConfigCheck(func(ctx context.Context, harness string, cwd string) (bool, error) {
		if harness != "grok" || cwd != worktree {
			t.Errorf("the config check was for harness %q and worktree %q", harness, cwd)
		}
		configReads += 1
		return check.Check(ctx, harness, cwd)
	})
	var observed *HookCaptured
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		observed = captured
		return nil
	})
	const sessionId = "shared-grok-session"
	historicalProcess := env.table.Spawn(env.terminal.Identity.Pid, "Cursor Helper")
	oldRun := &sidecar.RunFile{
		RunId:              sidecar.NewId(),
		Harness:            "cursor",
		SessionIds:         []string{sessionId},
		Worktree:           worktree,
		ProcessId:          historicalProcess.Identity.Pid,
		ProcessStartMillis: historicalProcess.Identity.StartMillis,
	}
	if err := env.network.runs.Create(t.Context(), oldRun); err != nil {
		t.Fatal(err)
	}
	grok := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, command[2], worktree, env.sink)
	transcript := filepath.Join(worktree, "fixture-transcript.jsonl")
	payload := grok.Payload(sessionId, "beforeSubmitPrompt", map[string]any{
		"prompt": "fixture prompt", "cursor_version": "fixture-cursor-version", "transcript_path": transcript,
	})
	peer := grok.ShellChild("ur")
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Harness: oldRun.Harness, Cwd: worktree, PeerPid: int64(peer.Identity.Pid)}
	if err := env.sink(hello, payload); !errors.Is(err, ErrHookPayload) || err.Error() != "hook payload unreadable: harness" || observed != nil || configReads != 0 {
		t.Fatalf("former Hook hello: %v, capture %+v, config reads %d", err, observed, configReads)
	}
	if err := grok.Hook(payload); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("grok", sessionId)
	if runId == oldRun.RunId || configReads != 1 {
		t.Fatalf("the current binding = %s, config reads %d", runId, configReads)
	}
	if observed == nil || observed.RunId != runId || observed.Event.Harness != "grok" || observed.Event.HarnessEvent != "beforeSubmitPrompt" ||
		observed.Event.Kind != HookEventUserPrompt || observed.Event.Unknown || observed.Event.Drifted ||
		observed.Event.TranscriptPath != transcript || !slices.Equal(observed.Payload, payload) {
		t.Fatalf("the bound legacy-format event: %+v", observed)
	}
	call := env.call(env.server.newSession(grok.RelayHello("builder")))
	if call.RunId != runId || call.Tainted() {
		t.Fatalf("the child MCP session bound to %s, tainted %t", call.RunId, call.Tainted())
	}
	reopened, err := sidecar.NewRunStore(env.network.store.Root(), sidecar.DefaultSidecarSettings().Mcp, env.clock)
	if err != nil {
		t.Fatal(err)
	}
	run, err := reopened.Get(runId)
	if err != nil {
		t.Fatal(err)
	}
	identity := grok.Process().Identity
	if run.Harness != "grok" || !slices.Equal(run.SessionIds, []string{sessionId}) || run.Worktree != worktree ||
		run.ProcessId != identity.Pid || run.ProcessStartMillis != identity.StartMillis || run.Tainted {
		t.Fatalf("the persisted Grok run: %+v", run)
	}
	prior, err := reopened.Get(oldRun.RunId)
	if err != nil {
		t.Fatal(err)
	}
	if prior.Harness != oldRun.Harness || prior.ProcessId != oldRun.ProcessId || prior.ProcessStartMillis != oldRun.ProcessStartMillis ||
		prior.Worktree != oldRun.Worktree || !slices.Equal(prior.SessionIds, oldRun.SessionIds) || prior.Tainted {
		t.Fatalf("the historical Cursor run changed: %+v", prior)
	}
}

// A SessionStart reporting a fresh start opens an untainted run under its harness process; an MCP session the harness
// spawned joins it.
func TestFreshSessionStartOpensUntaintedRun(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", "s1")
	if env.network.runs.Tainted(runId) {
		t.Fatal("a fresh session's run is tainted")
	}
	run, _ := env.network.runs.Get(runId)
	if run.ProcessId != claude.Process().Identity.Pid || run.ProcessStartMillis != claude.Process().Identity.StartMillis || run.Worktree != hookTestCwd {
		t.Errorf("the run's file: %+v", run)
	}
	session := env.server.newSession(claude.RelayHello("builder"))
	call := env.call(session)
	if call.RunId != runId || call.Tainted() {
		t.Errorf("the MCP session acts in %s, tainted %t", call.RunId, call.Tainted())
	}
}

// TS1 against a forged SessionStart (plan-MCP-taint-new-session): once a run of a harness process is tainted, a
// SessionStart for a new session from any process under it opens a run that starts tainted, and the MCP session stays
// tainted.
func TestForgedSessionStartCannotLaunderTaint(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	session := env.server.newSession(claude.RelayHello(""))
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/x"}); err != nil {
		t.Fatal(err)
	}
	if !env.call(session).Tainted() {
		t.Fatal("a web tool left the run untainted")
	}
	forger := claude.ShellChild("python3")
	if err := claude.HookFrom(forger, claude.Payload("s2", "SessionStart", map[string]any{"source": "startup"})); err != nil {
		t.Fatal(err)
	}
	forgedRunId := env.runOf("claude", "s2")
	if !env.taintedOnDisk(forgedRunId) {
		t.Error("a forged SessionStart opened an untainted run under a tainted harness")
	}
	call := env.call(session)
	if !call.Tainted() {
		t.Errorf("the MCP session acts in %s untainted", call.RunId)
	}
	fresh := env.server.newSession(claude.RelayHello(""))
	if !env.call(fresh).Tainted() {
		t.Error("a new MCP session under the harness is untainted")
	}
}

// A forger that slips a process of its own between the harness and its `ur hook` or `ur mcp` stays under the
// harness's taint: its runs start with it, and catch up to taint the harness takes later.
func TestForgerBetweenHarnessAndHookInherits(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	forger := claude.ShellChild("python3")
	forgedHook := env.table.Spawn(forger.Identity.Pid, "ur")
	if err := claude.HookFrom(forgedHook, claude.Payload("s2", "SessionStart", map[string]any{"source": "startup"})); err != nil {
		t.Fatal(err)
	}
	forgedRunId := env.runOf("claude", "s2")
	forgedRelay := env.table.Spawn(forger.Identity.Pid, "ur")
	forgedSession := env.server.newSession(&sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, Harness: "claude", PeerPid: int64(forgedRelay.Identity.Pid)})
	if call := env.call(forgedSession); call.RunId != forgedRunId || call.Tainted() {
		t.Fatalf("the forger's session acts in %s, tainted %t, before any taint", call.RunId, call.Tainted())
	}
	// the harness reads untrusted data after the forger's run opened
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/later"}); err != nil {
		t.Fatal(err)
	}
	if call := env.call(forgedSession); !call.Tainted() || !env.taintedOnDisk(forgedRunId) {
		t.Error("the forger's run did not catch up to its harness's taint")
	}
	// and a run the forger opens now starts tainted
	again := env.table.Spawn(forger.Identity.Pid, "ur")
	claude.HookFrom(again, claude.Payload("s3", "SessionStart", map[string]any{"source": "startup"}))
	if !env.taintedOnDisk(env.runOf("claude", "s3")) {
		t.Error("a forger's new run under a tainted harness started untainted")
	}
	// taint the forger's session takes reaches the harness's run too
	other := env.harness(sidecartest.FakeHarnessClaudeCode)
	other.SessionStart("o1", "startup")
	child := other.ShellChild("node")
	childRelay := env.table.Spawn(child.Identity.Pid, "ur")
	childHook := env.table.Spawn(child.Identity.Pid, "ur")
	other.HookFrom(childHook, other.Payload("o2", "SessionStart", map[string]any{"source": "startup"}))
	childCall := env.call(env.server.newSession(&sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, Harness: "claude", PeerPid: int64(childRelay.Identity.Pid)}))
	if err := childCall.Taint(context.Background(), sidecar.RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if !env.taintedOnDisk(env.runOf("claude", "o1")) {
		t.Error("a child's untrusted read left its harness's run untainted")
	}
}

// SessionEnd clears nothing: the run stays tainted, and a later session of the same harness process starts tainted.
func TestForgedSessionEndKeepsTaint(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	claude.ToolCall("s1", false, "Bash", map[string]any{"command": "curl https://api.example/data"})
	runId := env.runOf("claude", "s1")
	if err := claude.SessionEnd("s1", "other"); err != nil {
		t.Fatal(err)
	}
	if !env.taintedOnDisk(runId) {
		t.Fatal("SessionEnd cleared the taint")
	}
	claude.SessionStart("s3", "clear")
	if !env.taintedOnDisk(env.runOf("claude", "s3")) {
		t.Error("a new session after SessionEnd started untainted under the same process")
	}
}

// FS-27's core: an untrusted read, the daemon and its relay gone, a restart with nothing in memory, a benign hook:
// the session rejoins its run by (harness, session_id), still tainted, and the MCP session reads tainted.
func TestRestartRejoinKeepsTaint(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	session := env.server.newSession(claude.RelayHello(""))
	call := env.call(session)
	if err := call.Taint(context.Background(), sidecar.RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}

	env.restart()
	if err := claude.ToolCall("s1", false, "Edit", map[string]any{"file_path": hookTestCwd + "/a.go"}); err != nil {
		t.Fatal(err)
	}
	if rejoined := env.runOf("claude", "s1"); rejoined != runId {
		t.Fatalf("the session rejoined %s, not %s", rejoined, runId)
	}
	relayed := env.server.newSession(claude.RelayHello(""))
	call = env.call(relayed)
	if call.RunId != runId || !call.Tainted() {
		t.Errorf("after the restart the session acts in %s, tainted %t", call.RunId, call.Tainted())
	}
}

// FS-27's corrupt case: a run file that does not read is tainted, and a rejoin writes the taint on.
func TestCorruptRunFileIsTainted(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	env.network.corruptRun(t, runId)
	env.restart()
	if !env.network.runs.Tainted(runId) {
		t.Fatal("a corrupt run file reads untainted")
	}
	claude.ToolCall("s1", false, "Edit", map[string]any{"file_path": hookTestCwd + "/a.go"})
	if !env.network.runs.Tainted(runId) {
		t.Error("the rejoined run reads untainted")
	}
}

// RECORD.md's binding row: a session whose run lost its file keeps its run, and the file written anew says what the loss
// reads as: tainted, every mark, its automatic approvals back to the person, and the gap. So it is where the session's
// own event writes it, and where a taint wrote it before any event could, which names no session.
func TestLostRunFileRejoinsClosed(t *testing.T) {
	for _, taintedFirst := range []bool{false, true} {
		env := newHookTestEnv(t)
		claude := env.harness(sidecartest.FakeHarnessClaudeCode)
		if err := claude.SessionStart("s1", "startup"); err != nil {
			t.Fatal(err)
		}
		runId := env.runOf("claude", "s1")
		if env.network.runs.Tainted(runId) {
			t.Fatal("a fresh run reads tainted")
		}
		if err := env.network.store.Root().Remove("runs/" + runId.String()); err != nil {
			t.Fatal(err)
		}
		if taintedFirst {
			call := &McpCall{Session: env.server.newSession(claude.RelayHello("")), NetworkId: env.networkId, Network: env.network, RunId: runId}
			if err := call.Taint(context.Background(), sidecar.RunTaintUntrustedData); err != nil {
				t.Fatal(err)
			}
		}
		if err := claude.ToolCall("s1", false, "Edit", map[string]any{"file_path": hookTestCwd + "/a.go"}); err != nil {
			t.Fatal(err)
		}
		file, err := env.network.runs.Get(runId)
		if err != nil {
			t.Fatalf("tainted first %t: %s", taintedFirst, err)
		}
		if !file.Tainted || !slices.Contains(file.TaintReasons, sidecar.RunTaintFileMissing) || !file.AutoFlagged ||
			!slices.Contains(file.Gaps, sidecar.RecordCoverageGapRunFileMissing) {
			t.Errorf("tainted first %t: the file written anew: %+v", taintedFirst, file)
		}
		if marks := sidecar.HarnessMarkOf(file.Marks); marks != sidecar.HarnessMarkLimitedUse|sidecar.HarnessMarkPrivate {
			t.Errorf("tainted first %t: the file written anew holds the marks %v", taintedFirst, file.Marks)
		}
		if file.Harness != "claude" || !slices.Equal(file.SessionIds, []string{"s1"}) {
			t.Errorf("tainted first %t: the file written anew names %q %v", taintedFirst, file.Harness, file.SessionIds)
		}
		env.restart()
		if rejoined := env.runOf("claude", "s1"); rejoined != runId {
			t.Errorf("tainted first %t: after a restart the session is run %s, not %s", taintedFirst, rejoined, runId)
		}
	}
}

// A lost run stays its harness process's: a file that a taint wrote anew gets its process back with its session, and an
// event from outside every harness, as a hook that outlives its own, takes it from no process. So an agent's command finds
// the run before and after a restart, and the harness's newest run stays the newest.
func TestLostRunStaysWithItsHarnessProcess(t *testing.T) {
	for _, test := range []struct {
		name         string
		taintedFirst bool
		outside      bool
	}{
		{name: "lost"},
		{name: "tainted first", taintedFirst: true},
		{name: "an event from outside", outside: true},
		{name: "tainted first, an event from outside", taintedFirst: true, outside: true},
	} {
		env := newHookTestEnv(t)
		claude := env.harness(sidecartest.FakeHarnessClaudeCode)
		if err := claude.SessionStart("s1", "startup"); err != nil {
			t.Fatal(err)
		}
		if err := claude.SessionStart("s2", "clear"); err != nil {
			t.Fatal(err)
		}
		older, newest := env.runOf("claude", "s1"), env.runOf("claude", "s2")
		for _, runId := range []sidecar.Id{older, newest} {
			if err := env.network.store.Root().Remove("runs/" + runId.String()); err != nil {
				t.Fatal(err)
			}
		}
		if test.taintedFirst {
			for _, runId := range []sidecar.Id{older, newest} {
				call := &McpCall{Session: env.server.newSession(claude.RelayHello("")), NetworkId: env.networkId, Network: env.network, RunId: runId}
				if err := call.Taint(context.Background(), sidecar.RunTaintUntrustedData); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, sessionId := range []string{"s2", "s1"} {
			payload := claude.ToolPayload(sessionId, false, "Edit", map[string]any{"file_path": hookTestCwd + "/a.go"})
			if test.outside {
				if err := claude.HookFrom(env.table.Spawn(1, "ur"), payload); err != nil {
					t.Fatal(err)
				}
			} else if err := claude.Hook(payload); err != nil {
				t.Fatal(err)
			}
		}
		command := claude.ShellChild("ur")
		if runId, err := env.server.Binder().RunForPid(context.Background(), env.network, command.Identity.Pid); err != nil || runId == nil || *runId != newest {
			t.Errorf("%s: an agent's command acts in %v, not %s: %v", test.name, runId, newest, err)
		}
		for _, runId := range []sidecar.Id{older, newest} {
			file, err := env.network.runs.Get(runId)
			if err != nil || file.ProcessId != claude.Process().Identity.Pid || file.ProcessStartMillis != claude.Process().Identity.StartMillis {
				t.Errorf("%s: the file written anew names the process %+v: %v", test.name, file, err)
			}
		}
		env.restart()
		if runId, err := env.server.Binder().RunForPid(context.Background(), env.network, command.Identity.Pid); err != nil || runId == nil {
			t.Errorf("%s: after a restart an agent's command acts in %v: %v", test.name, runId, err)
		}
	}
}

// A session resumed in another harness process leaves the first with no run. A call of the first's open connection then
// acts in no run of any session, as before a hook bound it, and in the next session's once that harness starts one.
func TestBoundSessionWhoseRunMovedAwayIsUnbound(t *testing.T) {
	env := newHookTestEnv(t)
	first := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := first.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	session := env.server.newSession(first.RelayHello(""))
	runId := env.runOf("claude", "s1")
	if call := env.call(session); call.RunId != runId {
		t.Fatalf("the session acts in %s, not %s", call.RunId, runId)
	}
	second := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := second.SessionStart("s1", "resume"); err != nil {
		t.Fatal(err)
	}
	left := env.call(session)
	if left.RunId == runId || !left.Tainted() {
		t.Errorf("a harness whose session went on elsewhere acts in %s, tainted %t", left.RunId, left.Tainted())
	}
	if err := first.SessionStart("s2", "clear"); err != nil {
		t.Fatal(err)
	}
	if call := env.call(session); call.RunId != env.runOf("claude", "s2") || !call.Tainted() {
		t.Errorf("the harness's next session acts in %s, tainted %t", call.RunId, call.Tainted())
	}
}

// Until a hook binds it a session is unbound, under a placeholder that reads tainted, and its call is a coverage
// lapse written to the placeholder; when a hook then binds its harness process, the taint comes with it.
func TestUnboundIsTainted(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	session := env.server.newSession(claude.RelayHello(""))
	call := env.call(session)
	if !call.Tainted() {
		t.Fatal("an unbound session's call is untainted")
	}
	if !env.network.runs.TaintRecorded(call.RunId) {
		t.Error("the lapse was not written to the placeholder")
	}
	run, err := env.network.runs.Get(call.RunId)
	if err != nil || !slices.Contains(run.Gaps, "missed_event") {
		t.Errorf("the placeholder's gaps: %+v %v", run, err)
	}
	claude.SessionStart("s1", "startup")
	bound := env.call(session)
	if bound.RunId != env.runOf("claude", "s1") || !bound.Tainted() {
		t.Errorf("binding moved the session to a less tainted state: %s tainted %t", bound.RunId, bound.Tainted())
	}
	// a session of another harness's tree stays unbound
	other := env.harness(sidecartest.FakeHarnessClaudeCode)
	if call := env.call(env.server.newSession(other.RelayHello(""))); call.RunId == bound.RunId || !call.Tainted() {
		t.Error("an unrelated harness's session bound to another's run")
	}
}

// A hook reporting a web tool is acked only once the taint is fsynced: a store with nothing in memory reads it.
func TestWebToolTaintedBeforeAck(t *testing.T) {
	for _, kind := range []string{sidecartest.FakeHarnessClaudeCode, sidecartest.FakeHarnessCodex, sidecartest.FakeHarnessGrok} {
		env := newHookTestEnv(t)
		harness := env.harness(kind)
		if kind == sidecartest.FakeHarnessClaudeCode {
			harness.SessionStart("s1", "startup")
		} else {
			harness.ToolCall("s1", false, "Edit", map[string]any{"file_path": hookTestCwd + "/a.go"})
		}
		runId := env.runOf(kind, "s1")
		if env.taintedOnDisk(runId) {
			t.Fatalf("%s: tainted before the web tool", kind)
		}
		if err := harness.ToolCall("s1", true, "Bash", map[string]any{"command": "cd x && curl -fsS https://api.example/a | jq ."}); err != nil {
			t.Fatalf("%s: %s", kind, err)
		}
		if !env.taintedOnDisk(runId) {
			t.Errorf("%s: the ack came before the taint was on disk", kind)
		}
	}
}

// A taint whose fsync fails fails the ack, and the run reads tainted in this process all the same.
func TestFailedFsyncFailsAck(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	env.network.store.FailWritesAfter(0)
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/y"}); err == nil {
		t.Fatal("the hook was acked with its taint unwritten")
	}
	if !env.network.runs.Tainted(runId) {
		t.Error("the run reads untainted after a failed taint")
	}
}

// The harness passes over the hook that failed, so its web tool ran: the taint whose fsync failed is written at the
// session's next event, and a daemon that starts after it reads the run tainted.
func TestFailedTaintIsWrittenAtTheNextEvent(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	env.network.store.FailWritesAfter(0)
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/y"}); err == nil {
		t.Fatal("the hook was acked with its taint unwritten")
	}
	// the medium still refuses: the next event is acked, the run tainted here
	if err := claude.ToolCall("s1", true, "Read", map[string]any{"file_path": hookTestCwd + "/a.go"}); err != nil {
		t.Fatalf("an event after a taint that could not be written: %s", err)
	}
	env.network.store.FailWritesAfter(-1)
	if env.taintedOnDisk(runId) {
		t.Fatal("the failed write left the taint on disk")
	}
	if err := claude.ToolCall("s1", true, "Read", map[string]any{"file_path": hookTestCwd + "/a.go"}); err != nil {
		t.Fatal(err)
	}
	if !env.taintedOnDisk(runId) {
		t.Fatal("the taint whose write failed was never written")
	}
	env.restart()
	if !env.call(env.server.newSession(claude.RelayHello(""))).Tainted() {
		t.Error("a restarted daemon's session is untainted")
	}
}

// A SessionStart reported by a process with no live harness ancestor, one that left the harness's tree, opens no clean
// run (owner decision 448): a harness that then resumes the session, whose history this daemon never saw, acts tainted.
func TestStartWithNoHarnessAncestorIsTainted(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	detached := env.table.Spawn(1, "ur")
	if err := claude.HookFrom(detached, claude.Payload("s1", "SessionStart", map[string]any{"source": "startup"})); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", "s1")
	if !env.taintedOnDisk(runId) {
		t.Fatal("a start no harness process reported opened an untainted run")
	}
	if err := claude.SessionStart("s1", "resume"); err != nil {
		t.Fatal(err)
	}
	if call := env.call(env.server.newSession(claude.RelayHello(""))); call.RunId != runId || !call.Tainted() {
		t.Errorf("the resumed session acts in %s, tainted %t", call.RunId, call.Tainted())
	}
}

// §16.6's coverage rule on the fake clock: a call with a hook event within 60 s keeps its run clean, and one with
// none in 60 s either side taints the union and counts missed_event.
func TestLapseSixtySeconds(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	session := env.server.newSession(claude.RelayHello(""))
	runId := env.runOf("claude", "s1")
	if timeout := env.server.settings.Ingest.HookLapseTimeout; timeout != 60*time.Second {
		t.Fatalf("HookLapseTimeout is %s, want §16.6's 60 s", timeout)
	}
	claude.ToolCall("s1", true, "mcp__ur__evs_read", map[string]any{"repo": "notes"})
	env.call(session)
	env.clock.Advance(60 * time.Second)
	if env.taintedOnDisk(runId) {
		t.Fatal("a call with its hook tainted the run")
	}
	// the last hook is now 60 s old; a call with none after it
	env.clock.Advance(time.Second)
	env.call(session)
	env.clock.Advance(60*time.Second - time.Nanosecond)
	if env.taintedOnDisk(runId) {
		t.Fatal("tainted before the lapse's 60 s")
	}
	env.clock.Advance(time.Nanosecond)
	if !env.taintedOnDisk(runId) {
		t.Fatal("no taint 60 s after a call with no hook")
	}
	run, _ := env.network.runs.Get(runId)
	if !slices.Contains(run.TaintReasons, sidecar.RunTaintCoverageLapse) || !slices.ContainsFunc(run.Gaps, func(gap string) bool { return gap == "missed_event" || gap == "missed_event:2" }) {
		t.Errorf("the run's file: %+v", run)
	}
}

// A harness config hash that changed taints the run at SessionStart, and with no check installed every config reads
// changed, the closed direction until MCP-M3-16 seals hashes.
func TestConfigChangeTaints(t *testing.T) {
	env := newHookTestEnv(t)
	env.server.Binder().SetConfigCheck(func(ctx context.Context, harness string, cwd string) (bool, error) {
		return true, nil
	})
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	run, _ := env.network.runs.Get(env.runOf("claude", "s1"))
	if !run.Tainted || !slices.Contains(run.TaintReasons, sidecar.RunTaintConfigChanged) || !slices.Contains(run.Gaps, "config_changed") {
		t.Errorf("a changed config: %+v", run)
	}
	env.server.Binder().SetConfigCheck(nil)
	other := env.harness(sidecartest.FakeHarnessClaudeCode)
	other.SessionStart("s2", "startup")
	if !env.taintedOnDisk(env.runOf("claude", "s2")) {
		t.Error("with no check a run started untainted")
	}
}

// A pid the system handed out again is another process: a session under it binds none of the old process's runs,
// and a new run there inherits none of their taint.
func TestPidReuseDoesNotBind(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/z"})
	oldRunId := env.runOf("claude", "s1")
	oldPid := claude.Process().Identity.Pid
	claude.Exit()
	env.clock.Advance(time.Minute)
	reused := env.table.SpawnPid(oldPid, env.terminal.Identity.Pid, "claude")
	relay := env.table.Spawn(reused.Identity.Pid, "ur")
	session := env.server.newSession(&sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, Harness: "claude", PeerPid: int64(relay.Identity.Pid)})
	call := env.call(session)
	if call.RunId == oldRunId {
		t.Fatal("a session under a reused pid bound the old process's run")
	}
	hook := env.table.Spawn(reused.Identity.Pid, "ur")
	hookHello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Harness: "claude", PeerPid: int64(hook.Identity.Pid)}
	start := []byte(`{"session_id":"s9","cwd":"` + hookTestCwd + `","hook_event_name":"SessionStart","source":"startup"}`)
	if err := env.server.HandleHook(context.Background(), hookHello, env.networkId, env.network, &HookEventParams{Payload: start}); err != nil {
		t.Fatal(err)
	}
	if env.taintedOnDisk(env.runOf("claude", "s9")) {
		t.Error("a run under a reused pid inherited the old process's taint")
	}
}

// A resume in a new harness process joins that process's union: the resumed run keeps its taint, and the process's
// next session starts with it.
func TestResumeInNewProcessJoinsUnion(t *testing.T) {
	env := newHookTestEnv(t)
	first := env.harness(sidecartest.FakeHarnessClaudeCode)
	first.SessionStart("s1", "startup")
	first.ToolCall("s1", true, "WebSearch", map[string]any{"query": "x"})
	runId := env.runOf("claude", "s1")
	first.Exit()
	second := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := second.SessionStart("s1", "resume"); err != nil {
		t.Fatal(err)
	}
	if env.runOf("claude", "s1") != runId {
		t.Fatal("a resume opened another run")
	}
	run, _ := env.network.runs.Get(runId)
	if run.ProcessId != second.Process().Identity.Pid || !run.Tainted {
		t.Fatalf("the resumed run: %+v", run)
	}
	second.SessionStart("s2", "clear")
	if !env.taintedOnDisk(env.runOf("claude", "s2")) {
		t.Error("the new process's next session started untainted")
	}
}

// A resume report of a session this daemon never saw, and a Claude Code session first seen mid-way, both start
// tainted: none of their history is here.
func TestUnseenHistoryStartsTainted(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("resumed", "resume")
	if !env.taintedOnDisk(env.runOf("claude", "resumed")) {
		t.Error("an unseen resume started untainted")
	}
	other := env.harness(sidecartest.FakeHarnessClaudeCode)
	other.ToolCall("midway", true, "Read", map[string]any{"file_path": hookTestCwd + "/a.go"})
	if !env.taintedOnDisk(env.runOf("claude", "midway")) {
		t.Error("a session first seen mid-way started untainted")
	}
	// Codex and Cursor report no start, so a first event opens a clean run
	codex := env.harness(sidecartest.FakeHarnessCodex)
	codex.ToolCall("c1", true, "apply_patch", map[string]any{"command": "*** Update File: a.go\n"})
	if env.taintedOnDisk(env.runOf("codex", "c1")) {
		t.Error("a Codex session's first event opened a tainted run")
	}
}

// A payload past the cap, or one no adapter reads, is a missed event: a gap on its harness process's runs, which
// taints them (I-9), and never an error to the harness.
func TestUnreadablePayloadIsGap(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	runId := env.runOf("claude", "s1")
	hook := claude.ShellChild("ur")
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Harness: "claude", PeerPid: int64(hook.Identity.Pid)}
	if err := env.server.HandleHook(context.Background(), hello, env.networkId, env.network, &HookEventParams{ByteCount: 2 * 1024 * 1024, Oversize: true}); err != nil {
		t.Fatal(err)
	}
	env.server.HandleHook(context.Background(), hello, env.networkId, env.network, &HookEventParams{Payload: json.RawMessage(`{"cwd":"x"}`)})
	run, _ := env.network.runs.Get(runId)
	if !run.Tainted || !slices.Contains(run.TaintReasons, sidecar.RunTaintCoverageLapse) || !slices.Contains(run.Gaps, "oversize") || !slices.Contains(run.Gaps, "hook_failure") {
		t.Errorf("the run's file: %+v", run)
	}
}

// A control-mode caller's run is its harness ancestor's newest; one outside every harness has none.
func TestRunForPidFindsHarnessRun(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	claude.SessionStart("s2", "clear")
	command := claude.ShellChild("ur")
	runId, err := env.server.Binder().RunForPid(context.Background(), env.network, command.Identity.Pid)
	if err != nil || runId == nil || *runId != env.runOf("claude", "s2") {
		t.Errorf("an agent's command acts in %v: %v", runId, err)
	}
	typed := env.table.Spawn(env.terminal.Identity.Pid, "ur")
	if runId, err := env.server.Binder().RunForPid(context.Background(), env.network, typed.Identity.Pid); err != nil || runId != nil {
		t.Errorf("a typed command acts in %v: %v", runId, err)
	}
	if runId, err := env.server.Binder().RunForPid(context.Background(), env.network, 999999); !errors.Is(err, sidecar.ErrProcessUnknown) || runId != nil {
		t.Errorf("a command whose process has ended acts in %v: %v", runId, err)
	}
}

// A hook or a session whose process has ended has no place in the tree, whoever has its pid by then: it joins neither
// that process's runs nor its own harness's.
func TestCallerWhosePidWasHandedOnHasNoPlace(t *testing.T) {
	env := newHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	claude.SessionStart("s1", "startup")
	command := claude.ShellChild("ur")
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, Harness: "claude", PeerPid: int64(command.Identity.Pid), PeerStartMillis: command.Identity.StartMillis}
	if caller := env.server.binder.callerProcessOf(hello); caller.harness != claude.Process().Identity {
		t.Fatalf("the harness's own command is under %v", caller.harness)
	}
	hello.PeerStartMillis -= 10
	if caller := env.server.binder.callerProcessOf(hello); caller.harness.Known() || len(caller.ancestors) != 0 {
		t.Errorf("a caller whose pid was handed on is under %v", caller.harness)
	}
}

// A control-mode caller's agent is the one its own harness's open relays name, never another harness's, and none where
// they name two.
func TestAgentForPidIsItsHarnessRelays(t *testing.T) {
	env := newHookTestEnv(t)
	claude, codex := env.harness(sidecartest.FakeHarnessClaudeCode), env.harness(sidecartest.FakeHarnessCodex)
	open := func(harness *sidecartest.FakeHarness, label string) *gomcp.ServerSession {
		relay := env.table.Spawn(harness.Process().Identity.Pid, "ur")
		key := &gomcp.ServerSession{}
		session := env.server.newSession(&sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, Agent: label, PeerPid: int64(relay.Identity.Pid)})
		env.server.stateLock.Lock()
		defer env.server.stateLock.Unlock()
		env.server.serverSessions[key] = session
		return key
	}
	command, typed := claude.ShellChild("ur"), env.table.Spawn(env.terminal.Identity.Pid, "ur")
	check := func(when string, want string, under bool) {
		t.Helper()
		if label, open := env.server.Binder().AgentForPid(command.Identity.Pid); label != want || open != under {
			t.Errorf("%s: %q, %t, want %q, %t", when, label, open, want, under)
		}
		if label, open := env.server.Binder().AgentForPid(typed.Identity.Pid); label != "" || open {
			t.Errorf("%s: a typed command is %q's, %t", when, label, open)
		}
	}
	check("no relay", "", false)
	open(codex, "codex-laptop")
	check("another harness's relay", "", false)
	open(claude, "")
	check("a relay with no agent", "", true)
	open(claude, "claude-laptop")
	open(claude, "claude-laptop")
	check("its relays", "claude-laptop", true)
	open(claude, "reviewer")
	check("relays of two agents", "", true)
}

// A harness started inside another's shell: its session's lapse before its hooks bind stays its own, and its
// untrusted read reaches the outer harness's run, whose agent sees what it prints.
func TestNestedHarnessTaintFlowsUp(t *testing.T) {
	env := newHookTestEnv(t)
	outer := env.harness(sidecartest.FakeHarnessClaudeCode)
	outer.SessionStart("outer", "startup")
	outerRunId := env.runOf("claude", "outer")
	shell := env.table.Spawn(outer.Process().Identity.Pid, "bash")
	inner := sidecartest.NewFakeHarness(env.table, shell.Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd, env.sink)
	session := env.server.newSession(inner.RelayHello(""))
	if call := env.call(session); !call.Tainted() || call.RunId == outerRunId {
		t.Fatalf("an unbound nested session acts in %s, tainted %t", call.RunId, call.Tainted())
	}
	if env.taintedOnDisk(outerRunId) {
		t.Fatal("a nested session's lapse tainted the outer harness's run")
	}
	inner.SessionStart("inner", "startup")
	innerRunId := env.runOf("claude", "inner")
	call := env.call(session)
	if call.RunId != innerRunId {
		t.Fatalf("the nested session acts in %s, not its harness's run", call.RunId)
	}
	if err := call.Taint(context.Background(), sidecar.RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if !env.taintedOnDisk(innerRunId) || !env.taintedOnDisk(outerRunId) {
		t.Error("a nested session's untrusted read did not reach both harnesses' runs")
	}
}

// A status writer that records what a hook notes.
type hookTestStatusWriter struct {
	settings *sidecar.SkillSettings
	notes    []*sidecar.AgentStatusNote
}

func (self *hookTestStatusWriter) Note(note *sidecar.AgentStatusNote) {
	self.notes = append(self.notes, note)
}

func (self *hookTestStatusWriter) Settings() *sidecar.SkillSettings {
	return self.settings
}

// ur hook writes the session agent's status line (DESIGN-COMPUTE §20.6): waiting at SessionStart, working at a
// PreToolUse naming its tool, waiting at Stop and offline at SessionEnd, each noted with the bound run and its taint
// and with the registration that makes the agent's card where it has none; a PostToolUse notes nothing, and a session
// with no agent label notes nothing.
func TestHookWritesStatusAtSessionStartPreToolUseStop(t *testing.T) {
	env := newHookTestEnv(t)
	writer := &hookTestStatusWriter{settings: sidecar.DefaultSkillSettings()}
	env.server.hooks.statusWriterOf = func(network McpNetwork) (HookStatusWriter, bool) {
		return writer, true
	}
	labeled := func(hello *sidecar.DaemonHello, payload []byte) error {
		hello.Agent = "fix"
		return env.sink(hello, payload)
	}
	claude := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd, labeled)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	if err := claude.ToolCall("s1", true, "Bash", map[string]any{"command": "go test ./..."}); err != nil {
		t.Fatal(err)
	}
	if err := claude.ToolCall("s1", false, "Bash", map[string]any{"command": "go test ./..."}); err != nil {
		t.Fatal(err)
	}
	if err := claude.Hook(claude.Payload("s1", "Stop", map[string]any{"stop_hook_active": false})); err != nil {
		t.Fatal(err)
	}
	if err := claude.SessionEnd("s1", "exit"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", "s1")
	want := []struct {
		state    sidecar.AgentState
		activity string
	}{
		{state: sidecar.AgentStateWaiting, activity: "session started"},
		{state: sidecar.AgentStateWorking, activity: "running Bash"},
		{state: sidecar.AgentStateWaiting, activity: "waiting for the person"},
		{state: sidecar.AgentStateOffline, activity: "session ended"},
	}
	if len(writer.notes) != len(want) {
		t.Fatalf("%d notes, want %d", len(writer.notes), len(want))
	}
	for i, note := range writer.notes {
		if note.Name != "fix" || note.Status.State != want[i].state || note.Status.Activity != want[i].activity || note.Status.RunId != runId {
			t.Errorf("note %d: %+v, %+v", i, note, note.Status)
		}
		if note.Tainted || note.Register == nil || note.Register.Name != "fix" || note.Register.Harness != "claude" {
			t.Errorf("note %d's run and registration: tainted %t, %+v", i, note.Tainted, note.Register)
		}
	}
	// a session whose hello names no agent, in a project with no .ur, notes nothing
	writer.notes = nil
	unlabeled := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := unlabeled.SessionStart("s2", "startup"); err != nil {
		t.Fatal(err)
	}
	if len(writer.notes) != 0 {
		t.Fatalf("%d notes for a session with no agent", len(writer.notes))
	}
}
