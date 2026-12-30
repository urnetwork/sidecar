//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.7's Locked taint on a T2 sidecar: while the keychain is closed the taint of a web tool, and of an event missed or
// misread, goes to the spool, sealed to the epoch's public key, as the ack's precondition, and after unlock the first
// call applies it before anything else, even in a process that kept nothing of it in memory. A session no run held yet
// gets its run, tainted, and a spool that takes nothing leaves the runs tainted in this process, which writes them once
// it can. And a network that locks between a hook's answer and its capture (hook_follow.go) loses nothing silently.

package mcp

import (
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A daemon's restart over a hosted network: new run store and spool objects over the same files and instance, which
// keep nothing in memory, the Sidecar's state read through.
type testRestartedNetwork struct {
	hosted *sidecar.Sidecar
	runs   *sidecar.RunStore
	spool  *sidecar.Spool
}

func (self *testRestartedNetwork) Status() sidecar.SidecarStatus {
	return self.hosted.Status()
}

func (self *testRestartedNetwork) Runs() (*sidecar.RunStore, error) {
	return self.runs, nil
}

func (self *testRestartedNetwork) Spool() (*sidecar.Spool, error) {
	return self.spool, nil
}

func (self *testRestartedNetwork) LocalStore() sidecar.SidecarStore {
	return self.hosted.LocalStore()
}

// A hosted network whose keychain a test locks, the daemon's MCP server over it, and a process tree under a terminal.
type lockedHookTestEnv struct {
	t           *testing.T
	ctx         context.Context
	testSidecar *sidecartest.TestSidecar
	clock       *sidecartest.FakeClock
	table       *sidecartest.FakeProcessTable
	daemon      *fakeMcpDaemon
	networkId   sidecar.Id
	// what the daemon hosts now: the Sidecar, or a restarted daemon's view of it
	network  McpNetwork
	server   *McpServer
	terminal *sidecar.ProcessInfo
}

// The env, Online, every harness config reading unchanged.
func newLockedHookTestEnv(t *testing.T) *lockedHookTestEnv {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), mcpTestTimeout)
	t.Cleanup(cancel)
	net := sidecartest.NewNet(ctx, sidecartest.DefaultNetSettings())
	t.Cleanup(func() { net.Close() })
	testSidecar, err := net.AddSidecar("daemon", nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	env := &lockedHookTestEnv{
		t: t, ctx: ctx, testSidecar: testSidecar, clock: clock, table: sidecartest.NewFakeProcessTable(clock),
		daemon: newFakeMcpDaemon(), networkId: testSidecar.NetworkId(),
	}
	env.host(testSidecar.Sidecar())
	env.terminal = env.table.Spawn(1, "zsh")
	// the record's first pass drains the spool, so a daemon that ran unlocked has a key to seal to before any hook comes
	spool, err := testSidecar.Sidecar().Spool()
	if err != nil {
		t.Fatal(err)
	}
	if err := spool.Drain(ctx, func(id sidecar.SpoolRecordId, record *sidecar.SpoolRecord) error {
		t.Errorf("a new spool holds %s", record)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return env
}

// Hosts network behind a new server, as a daemon's start does.
func (self *lockedHookTestEnv) host(network McpNetwork) {
	self.network = network
	self.daemon.hostNetwork(self.networkId, network)
	settings := NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
	settings.Clock = self.clock
	settings.Processes = self.table
	self.server = NewMcpServer(self.daemon, settings)
	self.server.Binder().SetConfigCheck(func(ctx context.Context, harness string, cwd string) (bool, error) { return false, nil })
}

// A harness of kind under the terminal, its hooks handed to the current server.
func (self *lockedHookTestEnv) harness(kind string) *sidecartest.FakeHarness {
	return sidecartest.NewFakeHarness(self.table, self.terminal.Identity.Pid, kind, hookTestCwd,
		func(hello *sidecar.DaemonHello, payload []byte) error {
			return self.server.HandleHook(self.ctx, hello, self.networkId, self.network, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
		})
}

// Closes the keychain.
func (self *lockedHookTestEnv) lock() {
	self.t.Helper()
	self.testSidecar.Instance().Lock()
	if err := self.testSidecar.AwaitState(self.ctx, sidecar.SidecarStateLocked); err != nil {
		self.t.Fatal(err)
	}
}

// Opens it again.
func (self *lockedHookTestEnv) unlock() {
	self.t.Helper()
	if err := self.testSidecar.Instance().Unlock(nil); err != nil {
		self.t.Fatal(err)
	}
	if err := self.testSidecar.AwaitState(self.ctx, sidecar.SidecarStateOnline); err != nil {
		self.t.Fatal(err)
	}
}

// New run store and spool objects over the same files, which keep nothing in memory.
func (self *lockedHookTestEnv) restarted() *testRestartedNetwork {
	self.t.Helper()
	settings := sidecar.DefaultSidecarSettings()
	hosted := self.testSidecar.Sidecar()
	runs, err := sidecar.NewRunStore(hosted.LocalStore(), settings.Mcp, self.clock)
	if err != nil {
		self.t.Fatal(err)
	}
	spool, err := sidecar.NewSpool(hosted.LocalStore(), settings.Ingest)
	if err != nil {
		self.t.Fatal(err)
	}
	return &testRestartedNetwork{hosted: hosted, runs: runs, spool: spool}
}

// The network's runs.
func (self *lockedHookTestEnv) runs() *sidecar.RunStore {
	self.t.Helper()
	runs, err := self.network.Runs()
	if err != nil {
		self.t.Fatal(err)
	}
	return runs
}

// The run (harness, sessionId) is bound to; fails when there is none.
func (self *lockedHookTestEnv) runOf(harness string, sessionId string) sidecar.Id {
	self.t.Helper()
	index, err := self.server.binder.indexFor(self.ctx, self.runs())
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

// One call of a new MCP session under harness, readied as the server readies a tools/call.
func (self *lockedHookTestEnv) call(harness *sidecartest.FakeHarness) *McpCall {
	self.t.Helper()
	call := &McpCall{Session: self.server.newSession(harness.RelayHello("")), NetworkId: self.networkId, Network: self.network}
	if err := self.server.binder.readyCall(self.ctx, call); err != nil {
		self.t.Fatal(err)
	}
	return call
}

func TestLockedTaintReplaysFirst(t *testing.T) {
	env := newLockedHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runs := env.runs()
	runId := env.runOf("claude", "s1")

	env.lock()
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/locked"}); err != nil {
		t.Fatalf("a web tool's hook while Locked: %s", err)
	}
	// a Locked store reads every run tainted, so the reason says whether this process holds the taint itself
	if !slices.Contains(runs.TaintReasons(runId), sidecar.RunTaintWebTool) {
		t.Error("this process forgot the taint it spooled")
	}

	// a daemon that kept nothing in memory: new run store and spool objects over the same files, and a new server
	restarted := env.restarted()
	env.host(restarted)
	env.unlock()
	if restarted.runs.TaintRecorded(runId) {
		t.Fatal("the run's file held the taint before the replay: the spool carried nothing")
	}
	call := env.call(claude)
	if call.RunId != runId || !call.Tainted() || !restarted.runs.TaintRecorded(runId) {
		t.Errorf("the first call after unlock acts in %s, tainted %t", call.RunId, call.Tainted())
	}
}

// A hosted network under a Team that does not require the record.
type testTeamNetwork struct {
	*testRestartedNetwork
}

func (self *testTeamNetwork) TeamSettings() (*sidecar.ConfigTeamSettings, error) {
	return &sidecar.ConfigTeamSettings{Known: true}, nil
}

// The network locks after a hook's answer and before its capture: the entry waits in the spool, sealed, the gaps the
// run's file cannot take are held, and idling writes no Coverage, which could not read what the run counted before. The
// next event after unlock counts the gaps, and the entry is in the vault once.
func TestHookCaptureOfANetworkThatLocks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), mcpTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, sidecartest.DefaultNetSettings())
	defer net.Close()
	testSidecar, err := net.AddSidecar("daemon", nil)
	if err != nil {
		t.Fatal(err)
	}
	hosted, networkId := testSidecar.Sidecar(), testSidecar.NetworkId()
	runs, err := hosted.Runs()
	if err != nil {
		t.Fatal(err)
	}
	spool, err := hosted.Spool()
	if err != nil {
		t.Fatal(err)
	}
	store, err := hosted.LocalStore().Directory("record_locks", "record")
	if err != nil {
		t.Fatal(err)
	}
	network := &testTeamNetwork{testRestartedNetwork: &testRestartedNetwork{hosted: hosted, runs: runs, spool: spool}}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	record, vaultId := newIngestTestRecord(t, clock, store, spool, hosted)
	table := sidecartest.NewFakeProcessTable(clock)
	daemon := newFakeMcpDaemon()
	daemon.hostNetwork(networkId, network)
	settings := NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
	settings.Clock = clock
	settings.Processes = table
	server := NewMcpServer(daemon, settings)
	server.Binder().SetConfigCheck(func(ctx context.Context, harness string, cwd string) (bool, error) { return false, nil })
	ingest := NewIngest(&IngestArgs{
		Server:  server,
		Writers: func(network McpNetwork) (sidecar.RecordWriter, error) { return record.Writer(), nil },
		Restore: NewRestorePoints(&RestorePointsArgs{Clock: clock, Ingest: settings.Ingest}),
		Record:  sidecar.DefaultSidecarSettings().Record,
	})
	release, followed := make(chan struct{}), false
	server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		if captured.Event.Kind == HookEventPostToolUse {
			<-release
			followed = captured.IsFollowing && !captured.Locked
		}
		return ingest.captureHook(ctx, captured)
	})
	claude := sidecartest.NewFakeHarness(table, table.Spawn(1, "zsh").Identity.Pid, sidecartest.FakeHarnessClaudeCode, newRestoreTestEnv(t).dir,
		func(hello *sidecar.DaemonHello, payload []byte) error {
			return server.HandleHook(ctx, hello, networkId, network, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
		})
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	index, err := server.binder.indexFor(ctx, runs)
	if err != nil {
		t.Fatal(err)
	}
	runId := index.sessionRunIds[runSessionKey{harness: "claude", sessionId: "s1"}]
	if err := claude.Hook(claude.Payload("s1", "PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "make"},
		"tool_response": "key=" + ingestTestSecret, "tool_use_id": "toolu_locked"})); err != nil {
		t.Fatal(err)
	}

	testSidecar.Instance().Lock()
	if err := testSidecar.AwaitState(ctx, sidecar.SidecarStateLocked); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := server.hooks.followers.waitAll(ctx); err != nil {
		t.Fatal(err)
	}
	if !followed {
		t.Fatal("the hook was not answered before the network locked")
	}
	clock.Advance(ingest.record.CoverageIdleTimeout)
	if err := testSidecar.Instance().Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if err := testSidecar.AwaitState(ctx, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}

	if err := claude.Hook(claude.Payload("s1", "Stop", nil)); err != nil {
		t.Fatal(err)
	}
	if err := server.hooks.followers.waitAll(ctx); err != nil {
		t.Fatal(err)
	}
	run, err := runs.Get(runId)
	if err != nil {
		t.Fatal(err)
	}
	// the secret taken out, and the scan that could not read its point
	for _, code := range []string{sidecar.RecordCoverageGapRedaction, sidecar.RecordCoverageGapMissedEvent} {
		if !namesGap(run.Gaps, code) {
			t.Errorf("no %s gap at the first event after unlock: %v", code, run.Gaps)
		}
	}
	if err := claude.SessionEnd("s1", "exit"); err != nil {
		t.Fatal(err)
	}
	if err := server.hooks.followers.waitAll(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.Reader().Sync(ctx, vaultId); err != nil {
		t.Fatal(err)
	}
	callCount := 0
	coverages := []*protocol.Coverage{}
	for _, entry := range record.Reader().Entries(vaultId) {
		switch entry.Kind() {
		case sidecar.RecordKindToolCall:
			body := &protocol.ToolCallBody{}
			if err := proto.Unmarshal(entry.Body, body); err != nil {
				t.Fatal(err)
			}
			if body.GetToolUseId() == "toolu_locked" {
				callCount += 1
			}
		case sidecar.RecordKindCoverage:
			coverage := &protocol.Coverage{}
			if err := proto.Unmarshal(entry.Body, coverage); err != nil {
				t.Fatal(err)
			}
			coverages = append(coverages, coverage)
		}
	}
	if callCount != 1 {
		t.Errorf("the answered call has %d entries", callCount)
	}
	if len(coverages) != 1 || !namesGap(coverages[0].Gaps, sidecar.RecordCoverageGapMissedEvent) || !namesGap(coverages[0].Gaps, sidecar.RecordCoverageGapRedaction) {
		t.Errorf("the run's coverages: %v", coverages)
	}
}

// An event no adapter could read, one past the cap, one of a name the adapter does not know and one that drifted may
// each have reported a web tool, so while Locked each taints its harness's run through the spool, as it does while the
// network is open; an event read whole that reports none leaves its run as it was.
func TestLockedMissedEventReplaysFirst(t *testing.T) {
	env := newLockedHookTestEnv(t)
	cases := []struct {
		name string
		send func(harness *sidecartest.FakeHarness, sessionId string)
		// the gap the run's file counts, empty where the ingest counts it, and no taint at all for untainted
		gap       string
		untainted bool
	}{
		{name: "unreadable", gap: sidecar.RecordCoverageGapHookFailure, send: func(harness *sidecartest.FakeHarness, sessionId string) {
			// refused as unreadable, which the hook passes over
			if err := harness.Hook([]byte(`{"cwd":"` + hookTestCwd + `"}`)); err == nil {
				t.Error("a payload that names no session was read")
			}
		}},
		{name: "oversize", gap: sidecar.RecordCoverageGapOversize, send: func(harness *sidecartest.FakeHarness, sessionId string) {
			hook := harness.ShellChild("ur")
			hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Harness: "claude", PeerPid: int64(hook.Identity.Pid)}
			if err := env.server.HandleHook(env.ctx, hello, env.networkId, env.network, &HookEventParams{ByteCount: 2 * 1024 * 1024, Oversize: true}); err != nil {
				t.Errorf("a payload past the cap while Locked: %s", err)
			}
		}},
		{name: "unknown", send: func(harness *sidecartest.FakeHarness, sessionId string) {
			if err := harness.Hook(harness.Payload(sessionId, "SomeLaterEvent", nil)); err != nil {
				t.Errorf("an unknown event while Locked: %s", err)
			}
		}},
		{name: "drifted", send: func(harness *sidecartest.FakeHarness, sessionId string) {
			if err := harness.Hook(harness.Payload(sessionId, "Stop", map[string]any{"some_later_field": true})); err != nil {
				t.Errorf("a drifted event while Locked: %s", err)
			}
		}},
		{name: "ordinary", untainted: true, send: func(harness *sidecartest.FakeHarness, sessionId string) {
			if err := harness.ToolCall(sessionId, true, "Read", map[string]any{"file_path": hookTestCwd + "/a.go"}); err != nil {
				t.Errorf("an ordinary event while Locked: %s", err)
			}
		}},
	}
	harnesses := []*sidecartest.FakeHarness{}
	runIds := []sidecar.Id{}
	for _, c := range cases {
		harness := env.harness(sidecartest.FakeHarnessClaudeCode)
		if err := harness.SessionStart(c.name, "startup"); err != nil {
			t.Fatal(err)
		}
		harnesses = append(harnesses, harness)
		runIds = append(runIds, env.runOf("claude", c.name))
		if env.runs().Tainted(runIds[len(runIds)-1]) {
			t.Fatalf("%s: tainted before the lock", c.name)
		}
	}
	env.lock()
	for i, c := range cases {
		c.send(harnesses[i], c.name)
	}
	env.host(env.restarted())
	env.unlock()
	for i, c := range cases {
		call := env.call(harnesses[i])
		if call.RunId != runIds[i] || call.Tainted() == c.untainted {
			t.Errorf("%s: the first call after unlock acts in %s, tainted %t", c.name, call.RunId, call.Tainted())
		}
		run, err := env.restarted().runs.Get(runIds[i])
		if err != nil || run.Tainted == c.untainted {
			t.Errorf("%s: the run's file: %+v %v", c.name, run, err)
			continue
		}
		if !c.untainted && !slices.Contains(run.TaintReasons, sidecar.RunTaintCoverageLapse) {
			t.Errorf("%s: tainted for %v", c.name, run.TaintReasons)
		}
		if c.gap != "" && !slices.Contains(run.Gaps, c.gap) {
			t.Errorf("%s: the run's gaps are %v", c.name, run.Gaps)
		}
	}
}

// A session first seen while Locked has no run for its taint, and a harness that reports no session start would open a
// clean one at its next event: the replay opens the session's run, tainted, and that event binds it.
func TestLockedTaintOpensAnUnseenSessionsRun(t *testing.T) {
	env := newLockedHookTestEnv(t)
	codex := env.harness(sidecartest.FakeHarnessCodex)
	env.lock()
	if err := codex.ToolCall("c1", false, "shell", map[string]any{"command": []string{"bash", "-lc", "curl -s https://docs.example/locked"}}); err != nil {
		t.Fatalf("a web tool's hook while Locked: %s", err)
	}
	env.host(env.restarted())
	env.unlock()
	// resumed by another process of the harness, which shares nothing with the first but the session
	codex.Exit()
	again := env.harness(sidecartest.FakeHarnessCodex)
	if err := again.ToolCall("c1", true, "apply_patch", map[string]any{"command": "*** Update File: a.go\n"}); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("codex", "c1")
	run, err := env.restarted().runs.Get(runId)
	if err != nil || !run.Tainted || !slices.Contains(run.TaintReasons, sidecar.RunTaintWebTool) {
		t.Fatalf("the session's run: %+v %v", run, err)
	}
	if call := env.call(again); call.RunId != runId || !call.Tainted() {
		t.Errorf("the session's call acts in %s, tainted %t", call.RunId, call.Tainted())
	}
	// a session of another process, first seen now, starts clean
	other := env.harness(sidecartest.FakeHarnessCodex)
	if err := other.ToolCall("c2", true, "apply_patch", map[string]any{"command": "*** Update File: b.go\n"}); err != nil {
		t.Fatal(err)
	}
	if env.runs().Tainted(env.runOf("codex", "c2")) {
		t.Error("an unrelated session's run took the taint")
	}
}

// A spool with no room fails the hook, which its harness passes over, so the web tool runs all the same: the run reads
// tainted in this process, and its file says so from the session's next call on.
func TestLockedTaintOutlivesAFullSpool(t *testing.T) {
	env := newLockedHookTestEnv(t)
	network := env.restarted()
	settings := sidecar.DefaultSidecarSettings().Ingest
	settings.SpoolByteCount = 1
	spool, err := sidecar.NewSpool(network.hosted.LocalStore(), settings)
	if err != nil {
		t.Fatal(err)
	}
	network.spool = spool
	env.host(network)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", "s1")
	env.lock()
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/locked"}); err == nil {
		t.Fatal("a hook whose taint found no room was acked")
	}
	env.unlock()
	if !network.runs.Tainted(runId) {
		t.Fatal("the run reads untainted after a taint the spool refused")
	}
	if call := env.call(claude); call.RunId != runId || !call.Tainted() {
		t.Errorf("the first call after unlock acts in %s, tainted %t", call.RunId, call.Tainted())
	}
	if run, err := env.restarted().runs.Get(runId); err != nil || !run.Tainted {
		t.Errorf("a restart reads %+v %v", run, err)
	}
}

// A session no run holds yet whose taint the spool did not take either: the harness passes over the failed hook, so the web
// tool ran, and a harness that reports no session start would open a clean run at its next event. This process keeps the
// taint and opens the session's run with it.
func TestLockedTaintOfAnUnseenSessionOutlivesAFullSpool(t *testing.T) {
	env := newLockedHookTestEnv(t)
	network := env.restarted()
	settings := sidecar.DefaultSidecarSettings().Ingest
	settings.SpoolByteCount = 1
	spool, err := sidecar.NewSpool(network.hosted.LocalStore(), settings)
	if err != nil {
		t.Fatal(err)
	}
	network.spool = spool
	env.host(network)
	codex, unread := env.harness(sidecartest.FakeHarnessCodex), env.harness(sidecartest.FakeHarnessCodex)
	env.lock()
	for range 2 {
		if err := codex.ToolCall("c1", false, "shell", map[string]any{"command": []string{"bash", "-lc", "curl -s https://docs.example/locked"}}); err == nil {
			t.Fatal("a hook whose taint found no room was acked")
		}
	}
	// an event of another process that names no session, so its process alone is tainted
	if err := unread.Hook([]byte(`{"cwd":"` + hookTestCwd + `"}`)); err == nil {
		t.Fatal("a payload that names no session was read")
	}
	env.unlock()
	for harness, sessionId := range map[*sidecartest.FakeHarness]string{codex: "c1", unread: "c2"} {
		if err := harness.ToolCall(sessionId, true, "apply_patch", map[string]any{"command": "*** Update File: a.go\n"}); err != nil {
			t.Fatal(err)
		}
		runId := env.runOf("codex", sessionId)
		if run, err := env.restarted().runs.Get(runId); err != nil || !run.Tainted {
			t.Errorf("%s: the session's run: %+v %v", sessionId, run, err)
		}
		if call := env.call(harness); !call.Tainted() {
			t.Errorf("%s: the session's call acts untainted in %s", sessionId, call.RunId)
		}
	}
	// applied once: a session of another process starts clean
	other := env.harness(sidecartest.FakeHarnessCodex)
	if err := other.ToolCall("c3", true, "apply_patch", map[string]any{"command": "*** Update File: b.go\n"}); err != nil {
		t.Fatal(err)
	}
	if env.runs().Tainted(env.runOf("codex", "c3")) {
		t.Error("an unrelated session's run took the taint")
	}
}

// A clock that calls during once, at its first reading after during is set.
type lockedHookTestClock struct {
	sidecar.Clock
	during func()
}

func (self *lockedHookTestClock) Now() time.Time {
	if during := self.during; during != nil {
		self.during = nil
		during()
	}
	return self.Clock.Now()
}

// A hook that read the network Locked gives its taint to the spool as another event's replay, after the unlock, has
// already drained it: the next event replays that taint too, and not only the next start.
func TestLockedTaintSpooledDuringAReplayIsReplayed(t *testing.T) {
	env := newLockedHookTestEnv(t)
	first, late := env.harness(sidecartest.FakeHarnessCodex), env.harness(sidecartest.FakeHarnessCodex)
	env.lock()
	if err := first.ToolCall("c1", false, "shell", map[string]any{"command": []string{"bash", "-lc", "curl -s https://docs.example/locked"}}); err != nil {
		t.Fatalf("a web tool's hook while Locked: %s", err)
	}
	env.host(env.restarted())
	env.unlock()
	// the replay reads the clock as it opens the first session's run, its list of the spool already taken
	spooled := false
	env.server.clock = &lockedHookTestClock{Clock: env.clock, during: func() {
		spooled = true
		process := late.Process().Identity
		if err := env.server.binder.spoolTaint(env.network, sidecar.Id{}, &hookSpooledTaint{
			Version: hookSpooledTaintVersion, Harness: "codex", SessionId: "c2", Ancestors: []sidecar.ProcessIdentity{process},
			Reason: sidecar.RunTaintWebTool, Process: process, Cwd: hookTestCwd,
		}); err != nil {
			t.Error(err)
		}
	}}
	if err := env.server.binder.replaySpooledTaint(env.ctx, env.network); err != nil || !spooled {
		t.Fatalf("the replay after the unlock: %v, with a taint spooled meanwhile %t", err, spooled)
	}
	if err := late.ToolCall("c2", true, "apply_patch", map[string]any{"command": "*** Update File: a.go\n"}); err != nil {
		t.Fatal(err)
	}
	if !env.runs().Tainted(env.runOf("codex", "c2")) {
		t.Error("the taint spooled during the replay was left for the next start")
	}
}

// The record's own drain may come first after an unlock, and only it can go past a capture spooled beside the taint, so it
// applies the taint as a replay does: left at it, the record would seal nothing more for as long as the spool held both.
func TestLockedTaintIsTakenByTheRecordsDrain(t *testing.T) {
	env := newLockedHookTestEnv(t)
	hosted := env.testSidecar.Sidecar()
	env.server.Binder().TakeSpooledTaint(hosted)
	claude, codex := env.harness(sidecartest.FakeHarnessClaudeCode), env.harness(sidecartest.FakeHarnessCodex)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", "s1")
	env.lock()
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/locked"}); err != nil {
		t.Fatalf("a web tool's hook while Locked: %s", err)
	}
	// a session no run holds yet
	if err := codex.ToolCall("c1", false, "shell", map[string]any{"command": []string{"bash", "-lc", "curl -s https://docs.example/locked"}}); err != nil {
		t.Fatalf("a web tool's hook while Locked: %s", err)
	}
	env.unlock()
	record, err := hosted.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(env.ctx); err != nil {
		t.Fatalf("the record's drain stopped: %s", err)
	}
	restarted := env.restarted()
	for harness, sessionId := range map[string]string{"claude": "s1", "codex": "c1"} {
		if run, err := restarted.runs.Get(env.runOf(harness, sessionId)); err != nil || !run.Tainted || !slices.Contains(run.TaintReasons, sidecar.RunTaintWebTool) {
			t.Errorf("%s's run after the drain: %+v %v", harness, run, err)
		}
	}
	// nothing is left for a replay, and the first call acts tainted all the same
	if err := restarted.spool.Drain(env.ctx, func(id sidecar.SpoolRecordId, spooled *sidecar.SpoolRecord) error {
		t.Errorf("the spool still holds %s", spooled)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if call := env.call(claude); call.RunId != runId || !call.Tainted() {
		t.Errorf("the first call after the drain acts in %s, tainted %t", call.RunId, call.Tainted())
	}
}

// A hosted network as the daemon answers it to an MCP call: a new object at each, over the one Sidecar.
type testNetworkView struct {
	McpNetwork
}

// A hook names its network by the Sidecar and an MCP call by a view of it made for that call alone. A taint the hook's
// spool did not take, after a restart that knows no run yet, is the MCP call's to apply all the same where it comes first,
// and the calls after it find the replay done.
func TestLockedTaintOfAHookReachesAnMcpCallFirst(t *testing.T) {
	env := newLockedHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := env.runOf("claude", "s1")
	env.lock()
	network := env.restarted()
	settings := sidecar.DefaultSidecarSettings().Ingest
	settings.SpoolByteCount = 1
	spool, err := sidecar.NewSpool(network.hosted.LocalStore(), settings)
	if err != nil {
		t.Fatal(err)
	}
	network.spool = spool
	env.host(network)
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/locked"}); err == nil {
		t.Fatal("a hook whose taint found no room was acked")
	}
	env.unlock()
	for range 3 {
		call := &McpCall{Session: env.server.newSession(claude.RelayHello("")), NetworkId: env.networkId, Network: &testNetworkView{env.network}}
		if err := env.server.binder.readyCall(env.ctx, call); err != nil {
			t.Fatal(err)
		}
		if call.RunId != runId || !call.Tainted() {
			t.Errorf("a call after the unlock acts in %s, tainted %t", call.RunId, call.Tainted())
		}
	}
	env.server.binder.stateLock.Lock()
	defer env.server.binder.stateLock.Unlock()
	if len(env.server.binder.replayDoneStores) != 1 || len(env.server.binder.unspooledTaints) != 0 {
		t.Errorf("after three calls: %d networks replayed, %d with a taint kept", len(env.server.binder.replayDoneStores), len(env.server.binder.unspooledTaints))
	}
}

// A command an agent's shell gives ur, as ur ssh or ur bash, may be the first thing after a restart and the unlock: it
// acts in its harness's run with the taint taken while Locked. One a person typed has no run.
func TestLockedTaintReachesACommandFirst(t *testing.T) {
	env := newLockedHookTestEnv(t)
	claude := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	known := env.runOf("claude", "s1")
	env.lock()
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/locked"}); err != nil {
		t.Fatalf("a web tool's hook while Locked: %s", err)
	}
	restarted := env.restarted()
	env.host(restarted)
	env.unlock()
	if restarted.runs.TaintRecorded(known) {
		t.Fatal("the run's file held the taint before the command: the spool carried nothing")
	}
	runId, err := env.server.Binder().RunForPid(env.ctx, env.network, claude.ShellChild("ur").Identity.Pid)
	if err != nil || runId == nil || *runId != known || !restarted.runs.TaintRecorded(known) {
		t.Errorf("an agent's command acts in %v, its taint recorded %t: %v", runId, restarted.runs.TaintRecorded(known), err)
	}
	typed := env.table.Spawn(env.terminal.Identity.Pid, "ur")
	if runId, err := env.server.Binder().RunForPid(env.ctx, env.network, typed.Identity.Pid); err != nil || runId != nil {
		t.Errorf("a typed command acts in %v: %v", runId, err)
	}
}

// An event that comes while the network is locked says how its harness's open session stands, and ends nothing there
// (owner decision 1716). The session's own end does, and so do a start that no run took and an event that ur can't read,
// as an event that no run took does on an open network.
func TestLockedEventLeavesTheOpenSession(t *testing.T) {
	env := newHookTestEnv(t)
	// what ur can't read taints the runs above it, which a locked network keeps in its spool before anything else
	spool, err := newLockedHookTestEnv(t).testSidecar.Sidecar().Spool()
	if err != nil {
		t.Fatal(err)
	}
	env.network.spool = spool
	var noted *HookEvent
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		noted = captured.Event
		return nil
	})
	harness := env.harness(claudeHookHarness)
	key := mcpAttachedKey{network: env.networkId, process: harness.Process().Identity, binary: claudeHookHarness}
	for _, c := range []struct {
		event  string
		fields map[string]any
		state  sidecar.SidecarState
		// what the open session is told; its own end is marked as locked too, and ends it all the same
		stays, idle, locked bool
	}{
		{event: "UserPromptSubmit", state: sidecar.SidecarStateLocked, stays: true, locked: true},
		{event: "Stop", state: sidecar.SidecarStateLocked, stays: true, idle: true, locked: true},
		{event: "SessionStart", fields: map[string]any{"source": "compact"}, state: sidecar.SidecarStateLocked, stays: true, idle: true, locked: true},
		{event: "SessionStart", fields: map[string]any{"source": "startup"}, state: sidecar.SidecarStateLocked},
		{event: "SessionEnd", state: sidecar.SidecarStateLocked, locked: true},
		{event: "SomethingNew", state: sidecar.SidecarStateLocked},
		{event: "Stop", state: sidecar.SidecarStateOnline},
	} {
		env.network.setState(c.state)
		noted = nil
		payload := harness.Payload("ours", c.event, c.fields)
		if err := harness.Hook(payload); err != nil {
			t.Fatal(err)
		}
		if noted == nil {
			t.Fatalf("%s: the event was not seen", c.event)
		}
		hook := attachedHookOf(key, noted, payload)
		if hook.Session != "ours" || hook.Locked != c.locked || hook.End == c.stays || c.stays && (hook.Idle != c.idle || hook.Start) || hook.RecordStart != nil {
			t.Errorf("%s %v while %s tells the open session %+v", c.event, c.fields, c.state, hook)
		}
	}
}
