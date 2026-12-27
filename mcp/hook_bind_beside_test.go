//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The runs above a caller that another of the daemon's networks holds (hook_bind_beside.go): what a session or a hook in
// one network taints and marks reaches them, and their taint and marks reach what runs in this one.

// A fake network that knows the other's runs, as a hosted Sidecar does, or fails to while failure is set.
type testBesideNetwork struct {
	*fakeMcpNetwork
	other   *fakeMcpNetwork
	failure error
}

func (self *testBesideNetwork) RunsBeside(ctx context.Context, processes []sidecar.ProcessIdentity) ([]*sidecar.CallerRun, error) {
	if self.failure != nil {
		return nil, self.failure
	}
	files, err := self.other.runs.List(ctx)
	if err != nil {
		return nil, err
	}
	beside := []*sidecar.CallerRun{}
	for _, file := range files {
		if slices.Contains(processes, sidecar.ProcessIdentity{Pid: file.ProcessId, StartMillis: file.ProcessStartMillis}) {
			beside = append(beside, &sidecar.CallerRun{Runs: self.other.runs, RunId: file.RunId})
		}
	}
	return beside, nil
}

// The hooks' world with a second network. The harness of a test has its run in the env's own; second is the other.
type testBesideWorld struct {
	*hookTestEnv
	secondId sidecar.Id
	second   *testBesideNetwork
}

func newTestBesideWorld(t *testing.T) *testBesideWorld {
	t.Helper()
	env := newHookTestEnv(t)
	secondId, second := env.daemon.host(t, sidecar.SidecarStateOnline, env.clock)
	world := &testBesideWorld{hookTestEnv: env, secondId: secondId, second: &testBesideNetwork{fakeMcpNetwork: second, other: env.network}}
	env.daemon.hostNetwork(secondId, world.second)
	return world
}

// A harness's hooks in the second network, as in a folder that names it.
func (self *testBesideWorld) secondSink(hello *sidecar.DaemonHello, payload []byte) error {
	return self.server.HandleHook(context.Background(), hello, self.secondId, self.second, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
}

// A readied call that names the second network.
func (self *testBesideWorld) secondCall(session *McpSession) *McpCall {
	self.t.Helper()
	call := &McpCall{Session: session, NetworkId: self.secondId, Network: self.second}
	if err := self.server.binder.readyCall(context.Background(), call); err != nil {
		self.t.Fatal(err)
	}
	return call
}

func (self *testBesideWorld) secondRun(harness string, sessionId string) *sidecar.RunFile {
	self.t.Helper()
	files, err := self.second.runs.List(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	for _, file := range files {
		if file.Harness == harness && slices.Contains(file.SessionIds, sessionId) {
			return file
		}
	}
	self.t.Fatalf("no run for %s %s", harness, sessionId)
	return nil
}

// An agent whose run is in one network and whose tool call names another: the call alone, which no hook bound there, says
// nothing of its run, and what the tool reads taints and marks it.
func TestMcpCallTaintsAnotherNetworksRun(t *testing.T) {
	world := newTestBesideWorld(t)
	claude := world.harness(sidecartest.FakeHarnessClaudeCode)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := world.runOf("claude", "s1")
	call := world.secondCall(world.server.newSession(claude.RelayHello("")))
	if !call.Tainted() || world.taintedOnDisk(runId) {
		t.Fatalf("the call is tainted: %t, and its lapse reached the other network's run: %t", call.Tainted(), world.taintedOnDisk(runId))
	}
	if err := errors.Join(call.Taint(t.Context(), sidecar.RunTaintUntrustedData), call.Mark(t.Context(), sidecar.RunMarkLimitedUse)); err != nil {
		t.Fatal(err)
	}
	marks, err := world.network.runs.Marks(runId)
	if err != nil || !world.taintedOnDisk(runId) || !slices.Contains(marks, sidecar.RunMarkLimitedUse) {
		t.Errorf("the other network's run is tainted: %t, its marks %v, %v", world.taintedOnDisk(runId), marks, err)
	}
	// another terminal's harness has nothing to do with it
	other := world.harness(sidecartest.FakeHarnessClaudeCode)
	if err := other.SessionStart("s2", "startup"); err != nil {
		t.Fatal(err)
	}
	if world.taintedOnDisk(world.runOf("claude", "s2")) {
		t.Error("an unrelated harness's run is tainted")
	}
}

// A tainted agent that starts another in a folder of the other network hands its taint on, to a new run and to one that
// started before it.
func TestHookRunInheritsAnotherNetworksTaint(t *testing.T) {
	world := newTestBesideWorld(t)
	outer := world.harness(sidecartest.FakeHarnessClaudeCode)
	if err := outer.SessionStart("outer", "startup"); err != nil {
		t.Fatal(err)
	}
	innerOf := func(sessionId string) *sidecartest.FakeHarness {
		inner := sidecartest.NewFakeHarness(world.table, outer.ShellChild("bash").Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd, world.secondSink)
		if err := inner.SessionStart(sessionId, "startup"); err != nil {
			t.Fatal(err)
		}
		return inner
	}
	before, called, commanded := innerOf("before"), innerOf("called"), innerOf("commanded")
	for _, sessionId := range []string{"before", "called", "commanded"} {
		if world.secondRun("claude", sessionId).Tainted {
			t.Fatalf("%s is tainted before anything was read", sessionId)
		}
	}
	if err := world.network.runs.Taint(t.Context(), world.runOf("claude", "outer"), sidecar.RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	innerOf("after")
	if err := before.ToolCall("before", false, "Edit", map[string]any{"file_path": hookTestCwd + "/a.go"}); err != nil {
		t.Fatal(err)
	}
	if call := world.secondCall(world.server.newSession(called.RelayHello(""))); call.RunId != world.secondRun("claude", "called").RunId || !call.Tainted() {
		t.Errorf("a call acts in %s, tainted: %t", call.RunId, call.Tainted())
	}
	if runId, err := world.server.Binder().RunForPid(t.Context(), world.second, commanded.ShellChild("ur").Identity.Pid); err != nil || runId == nil {
		t.Errorf("a command acts in %v, %v", runId, err)
	}
	for _, sessionId := range []string{"after", "before", "called", "commanded"} {
		if run := world.secondRun("claude", sessionId); !run.Tainted || !slices.Contains(run.TaintReasons, sidecar.RunTaintInherited) {
			t.Errorf("%s: %+v", sessionId, run)
		}
	}
}

// A web tool's hook that a folder of the second network reports reaches the run that the same harness has in the first.
func TestWebToolHookTaintsAnotherNetworksRun(t *testing.T) {
	world := newTestBesideWorld(t)
	inSecond := false
	claude := sidecartest.NewFakeHarness(world.table, world.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd,
		func(hello *sidecar.DaemonHello, payload []byte) error {
			if inSecond {
				return world.secondSink(hello, payload)
			}
			return world.sink(hello, payload)
		})
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := world.runOf("claude", "s1")
	inSecond = true
	if err := claude.ToolCall("s1", true, "Edit", map[string]any{"file_path": hookTestCwd + "/a.go"}); err != nil {
		t.Fatal(err)
	}
	if world.taintedOnDisk(runId) {
		t.Fatal("a session that the second network never saw start tainted the first's run")
	}
	if err := claude.ToolCall("s1", true, "WebFetch", map[string]any{"url": "https://docs.example/a"}); err != nil {
		t.Fatal(err)
	}
	if !world.taintedOnDisk(runId) {
		t.Error("the web tool didn't taint the first network's run")
	}
}

// The gateway's binding counts the runs of both networks, and a run it makes starts with their taint.
func TestGatewayUnionCountsAnotherNetworksRuns(t *testing.T) {
	world := newTestBesideWorld(t)
	codex := world.harness(sidecartest.FakeHarnessCodex)
	if err := codex.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	handle, binder := testGatewayHandleOf(t, world.hookTestEnv, codex.Process()), world.server.Binder().GatewayRunBinder()
	union, err := binder.Union(t.Context(), world.second, []*sidecar.GatewayRunHandle{handle})
	if err != nil || union.Tainted || len(union.Marks) != 0 {
		t.Fatalf("before anything was read: %+v, %v", union, err)
	}
	runId := world.runOf("codex", "s1")
	if err := errors.Join(world.network.runs.Taint(t.Context(), runId, sidecar.RunTaintUntrustedData), world.network.runs.Mark(t.Context(), runId, "private")); err != nil {
		t.Fatal(err)
	}
	union, err = binder.Union(t.Context(), world.second, []*sidecar.GatewayRunHandle{handle, handle})
	if err != nil || !union.Tainted || !slices.Equal(union.Marks, []string{"private"}) {
		t.Errorf("the union: %+v, %v", union, err)
	}
	made, err := binder.BindRun(t.Context(), world.second, sidecartest.FakeHarnessCodex, handle, "")
	if err != nil || !world.second.runs.Tainted(made) {
		t.Errorf("a run the gateway made in the second network: %s, %v", made, err)
	}
}

// Where the other network's runs don't read, as while its keys are lost, the runs here read tainted and go on, and what
// would have to taint or mark one there fails.
func TestMcpCallWhileAnotherNetworksRunsDontRead(t *testing.T) {
	world := newTestBesideWorld(t)
	claude := sidecartest.NewFakeHarness(world.table, world.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd, world.secondSink)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	session := world.server.newSession(claude.RelayHello(""))
	if call := world.secondCall(session); call.Tainted() || call.LimitedUse() {
		t.Fatal("the run is tainted before anything was read")
	}
	world.second.failure = &sidecar.NetworkKeysLostError{NetworkId: world.networkId, Err: sidecar.ErrSidecarKeystoreLost}
	call := world.secondCall(session)
	if !call.Tainted() || !call.LimitedUse() {
		t.Error("the run reads clean while the other network's can't be read")
	}
	if err := call.Taint(t.Context(), sidecar.RunTaintUntrustedData); !errors.Is(err, sidecar.ErrSidecarKeystoreLost) {
		t.Errorf("an untrusted read: %v", err)
	}
	if err := call.Mark(t.Context(), "private"); !errors.Is(err, sidecar.ErrSidecarKeystoreLost) {
		t.Errorf("a private read: %v", err)
	}
	handle := testGatewayHandleOf(t, world.hookTestEnv, claude.Process())
	if union, err := world.server.Binder().GatewayRunBinder().Union(t.Context(), world.second, []*sidecar.GatewayRunHandle{handle}); err == nil {
		t.Errorf("the gateway's union: %+v", union)
	}
}

// A web tool's taint that was taken while the second network was locked reaches the first's run when it's replayed.
func TestLockedTaintReachesAnotherNetworksRun(t *testing.T) {
	world := newTestBesideWorld(t)
	claude := world.harness(sidecartest.FakeHarnessClaudeCode)
	if err := claude.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	runId := world.runOf("claude", "s1")
	index, err := world.server.binder.indexFor(t.Context(), world.second.runs)
	if err != nil {
		t.Fatal(err)
	}
	handler := world.server.binder.spoolTaintHandler(t.Context(), world.second, world.second.runs, index)
	spooled, err := json.Marshal(&hookSpooledTaint{Version: hookSpooledTaintVersion, Harness: "claude", SessionId: "s1",
		Ancestors: []sidecar.ProcessIdentity{claude.Process().Identity}, Reason: sidecar.RunTaintWebTool})
	if err != nil {
		t.Fatal(err)
	}
	record := &sidecar.SpoolRecord{Kind: sidecar.SpoolRecordTaint, Bytes: spooled}
	if err := handler(sidecar.SpoolRecordId{}, record); err != nil {
		t.Fatal(err)
	}
	if !world.taintedOnDisk(runId) {
		t.Error("the replayed taint didn't reach the first network's run")
	}
	// one that can't be written there doesn't hold up this network's calls
	world.second.failure = &sidecar.NetworkKeysLostError{NetworkId: world.networkId, Err: sidecar.ErrSidecarKeystoreLost}
	if err := handler(sidecar.SpoolRecordId{}, record); err != nil {
		t.Errorf("a replay while the other network's keys are lost: %v", err)
	}
	// any other failure keeps the record for the next replay
	world.second.failure = errors.New("a full disk")
	if err := handler(sidecar.SpoolRecordId{}, record); !errors.Is(err, world.second.failure) {
		t.Errorf("a replay that another failure stopped: %v", err)
	}
}
