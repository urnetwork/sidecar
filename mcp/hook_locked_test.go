//go:build !js && !ios && !android && !sdk_mobile_bind

// §16.7's Locked taint on a T2 sidecar: while the keychain is closed a web tool's taint goes to the spool, sealed to
// the epoch's public key, as the ack's precondition, and after unlock the first call applies it before anything else,
// even in a process that kept nothing of it in memory. And a network that locks between a hook's answer and its capture
// (hook_follow.go) loses nothing silently.

package mcp

import (
	"context"
	"testing"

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

func TestLockedTaintReplaysFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), mcpTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, sidecartest.DefaultNetSettings())
	defer net.Close()
	testSidecar, err := net.AddSidecar("daemon", nil)
	if err != nil {
		t.Fatal(err)
	}
	hosted := testSidecar.Sidecar()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	table := sidecartest.NewFakeProcessTable(clock)
	daemon := newFakeMcpDaemon()
	networkId := testSidecar.NetworkId()
	daemon.hostNetwork(networkId, hosted)
	newServer := func() *McpServer {
		settings := NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
		settings.Clock = clock
		settings.Processes = table
		server := NewMcpServer(daemon, settings)
		server.Binder().SetConfigCheck(func(ctx context.Context, harness string, cwd string) (bool, error) { return false, nil })
		return server
	}
	server := newServer()
	terminal := table.Spawn(1, "zsh")
	claude := sidecartest.NewFakeHarness(table, terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd,
		func(hello *sidecar.DaemonHello, payload []byte) error {
			network, _ := daemon.Network(networkId)
			return server.HandleHook(ctx, hello, networkId, network, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
		})
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runs, err := hosted.Runs()
	if err != nil {
		t.Fatal(err)
	}
	index, err := server.binder.indexFor(ctx, runs)
	if err != nil {
		t.Fatal(err)
	}
	runId := index.sessionRunIds[runSessionKey{harness: "claude", sessionId: "s1"}]

	testSidecar.Instance().Lock()
	if err := testSidecar.AwaitState(ctx, sidecar.SidecarStateLocked); err != nil {
		t.Fatal(err)
	}
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/locked"}); err != nil {
		t.Fatalf("a web tool's hook while Locked: %s", err)
	}
	if !runs.Tainted(runId) {
		t.Error("this process forgot the taint it spooled")
	}

	// a daemon that kept nothing in memory: new run store and spool objects over the same files, and a new server
	settings := sidecar.DefaultSidecarSettings()
	restartedRuns, err := sidecar.NewRunStore(hosted.LocalStore(), settings.Mcp, clock)
	if err != nil {
		t.Fatal(err)
	}
	restartedSpool, err := sidecar.NewSpool(hosted.LocalStore(), settings.Ingest)
	if err != nil {
		t.Fatal(err)
	}
	restarted := &testRestartedNetwork{hosted: hosted, runs: restartedRuns, spool: restartedSpool}
	daemon.hostNetwork(networkId, restarted)
	server = newServer()
	if err := testSidecar.Instance().Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if err := testSidecar.AwaitState(ctx, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	if restartedRuns.TaintRecorded(runId) {
		t.Fatal("the run's file held the taint before the replay: the spool carried nothing")
	}
	call := &McpCall{Session: server.newSession(claude.RelayHello("")), NetworkId: networkId, Network: restarted}
	if err := server.binder.readyCall(ctx, call); err != nil {
		t.Fatal(err)
	}
	if call.RunId != runId || !call.Tainted() || !restartedRuns.TaintRecorded(runId) {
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
