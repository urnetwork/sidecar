//go:build !js && !ios && !android && !sdk_mobile_bind

// §25.10's limited_use mark over MCP (DESIGN-COMPUTE §25.10's Over MCP, §8.9; CONN-M13-07): an evs_read of a version
// whose push carries the mark is served only to a session whose harness process holds a run handle at the gateway, its
// run, and every run its taint reaches, marked on disk before the bytes return; any other session, one whose grants do
// not read and one no hook has bound, gets nothing; the mark is shared by the harness process's runs, so the gateway's
// union holds it; and a marked run's writes seal the bit in their push, its agent-config effects too, while a git-mode
// ref, whose commit does not carry it yet, takes none.

package mcp

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The evs tools' network, answering which harness processes hold a run handle at the gateway.
type testMarkEvsNetwork struct {
	*fakeMcpEvsNetwork

	stateLock sync.Mutex
	held      []sidecar.ProcessIdentity
	heldErr   error
}

// See McpGatewayHandleNetwork.
func (self *testMarkEvsNetwork) GatewayRunHandleHeld(process sidecar.ProcessIdentity) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Contains(self.held, process), self.heldErr
}

// Gives process a run handle at the gateway, as a token its credential command minted would.
func (self *testMarkEvsNetwork) hold(process sidecar.ProcessIdentity) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.held = append(self.held, process)
}

// The evs tool env, its network answering the gateway's run handles, none held.
func newTestMarkEnv(t *testing.T) (*testEvsToolEnv, *testMarkEvsNetwork) {
	t.Helper()
	env := newTestEvsToolEnv(t)
	network := &testMarkEvsNetwork{fakeMcpEvsNetwork: env.evs}
	env.daemon.hostNetwork(env.networkId, network)
	return env, network
}

// A marked run's push's provenance: tainted, since its run read a service, and limited_use.
func testMarkedProvenance() *sidecar.EvsPushProvenance {
	return &sidecar.EvsPushProvenance{State: sidecar.EvsProvenanceUnattributed, Tainted: true, LimitedUse: true}
}

// Whether a run's file, read by a store with nothing in memory, carries limited_use: what a restart would read.
func testMarkedOnDisk(t *testing.T, env *testEvsToolEnv, runId sidecar.Id) bool {
	t.Helper()
	runs, err := sidecar.NewRunStore(env.network.store.Root(), sidecar.DefaultSidecarSettings().Mcp, env.clock)
	if err != nil {
		t.Fatal(err)
	}
	marks, err := runs.Marks(runId)
	return err == nil && slices.Contains(marks, sidecar.RunMarkLimitedUse)
}

// A session whose harness process holds no run handle at the gateway gets service_model for a marked version, its run
// unmarked and nothing returned, as does one whose gateway grants do not read and one no hook has bound, whose
// placeholder no union over its harness process's handle reads; a version with no bit reads as before.
func TestLimitedUseMcpUnboundSessionRefused(t *testing.T) {
	env, network := newTestMarkEnv(t)
	conn := env.conn("2025-11-25")
	env.putWith(env.general, "calendar.md", "the person's week, summarized", sidecar.NewId(), testMarkedProvenance())
	read := map[string]any{"repo": env.general.String(), "path": "calendar.md"}
	wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_read", read), McpCodeRefused, "service_model")
	if testMarkedOnDisk(t, env, env.runId) {
		t.Error("a refused read marked the run")
	}
	network.hold(env.claude.Process().Identity)
	func() {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		network.heldErr = errors.New("the grants do not read")
	}()
	wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_read", read), McpCodeRefused, "service_model")
	func() {
		network.stateLock.Lock()
		defer network.stateLock.Unlock()
		network.heldErr = nil
	}()

	// a harness no hook has bound holds a handle, and its session acts in a placeholder, which no union over the
	// harness process's handle reads: a mark there would never reach the router, so nothing returns
	unbound := env.harness(sidecartest.FakeHarnessClaudeCode)
	network.hold(unbound.Process().Identity)
	unboundConn := startTestMcpConn(t, env.server, unbound.RelayHello("builder"))
	unboundConn.initialize("2025-11-25")
	wantMcpError(t, env.callTool(unboundConn, "2025-11-25", "evs_read", read), McpCodeRefused, "service_model")

	env.putWith(env.general, "plain.md", "a colleague's notes", sidecar.NewId(), testEvsCleanProvenance())
	plain := &mcpEvsReadOut{}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"repo": env.general.String(), "path": "plain.md"}), plain)
	if plain.Content != "a colleague's notes" {
		t.Errorf("an unmarked version read %q", plain.Content)
	}
}

// A session whose harness process holds a run handle at the gateway reads a marked version: its run is marked on disk
// before the bytes return, as the router will check, and tainted, the bytes fenced.
func TestLimitedUseMcpBoundSessionServed(t *testing.T) {
	env, network := newTestMarkEnv(t)
	network.hold(env.claude.Process().Identity)
	conn := env.conn("2025-11-25")
	env.putWith(env.general, "calendar.md", "the person's week, summarized", sidecar.NewId(), testMarkedProvenance())
	read := &mcpEvsReadOut{}
	envelope := testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"repo": env.general.String(), "path": "calendar.md"}), read)
	if envelope.Trust != McpTrustUntrusted || read.Content != McpUntrustedBegin+"\nthe person's week, summarized\n"+McpUntrustedEnd {
		t.Errorf("the marked read: %s %+v", envelope.Trust, read)
	}
	if !testMarkedOnDisk(t, env, env.runId) || !env.taintedOnDisk(env.runId) {
		t.Error("the run is not marked and tainted on disk")
	}
}

// The mark is shared by the harness process's runs as taint is: a read in one session marks every run of its harness
// process, and none of another harness's, so the gateway's union over the process's handle holds it and the router
// checks its calls against it.
func TestLimitedUseMarkSharedByHarnessProcess(t *testing.T) {
	env, network := newTestMarkEnv(t)
	ctx := context.Background()
	if err := env.claude.SessionStart("second session", "startup"); err != nil {
		t.Fatal(err)
	}
	second := env.runOf("claude-code", "second session")
	other := env.harness(sidecartest.FakeHarnessClaudeCode)
	if err := other.SessionStart("other session", "startup"); err != nil {
		t.Fatal(err)
	}
	otherRun := env.runOf("claude-code", "other session")
	network.hold(env.claude.Process().Identity)
	conn := env.conn("2025-11-25")
	env.putWith(env.general, "calendar.md", "the person's week, summarized", sidecar.NewId(), testMarkedProvenance())
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"repo": env.general.String(), "path": "calendar.md"}), &mcpEvsReadOut{})
	for _, runId := range []sidecar.Id{env.runId, second} {
		if !testMarkedOnDisk(t, env, runId) {
			t.Errorf("run %s of the harness process is not marked", runId)
		}
	}
	if testMarkedOnDisk(t, env, otherRun) {
		t.Error("another harness's run was marked")
	}
	binder := env.server.Binder().GatewayRunBinder()
	union, err := binder.Union(ctx, env.network, []*sidecar.GatewayRunHandle{testGatewayHandleOf(t, env.hookTestEnv, env.claude.Process())})
	if err != nil || !slices.Contains(union.Marks, sidecar.RunMarkLimitedUse) {
		t.Fatalf("the gateway's union over the harness process: %+v %v", union, err)
	}
	otherUnion, err := binder.Union(ctx, env.network, []*sidecar.GatewayRunHandle{testGatewayHandleOf(t, env.hookTestEnv, other.Process())})
	if err != nil || slices.Contains(otherUnion.Marks, sidecar.RunMarkLimitedUse) {
		t.Fatalf("the gateway's union over another harness: %+v %v", otherUnion, err)
	}
}

// A marked run's write seals the bit in its push and an unmarked one's does not; its agent-config effect seals it too;
// and a git-mode ref, whose commit through the local tier does not carry the bit yet, takes no marked write.
func TestLimitedUseEvsWriteSealsTheBit(t *testing.T) {
	env, _ := newTestMarkEnv(t)
	ctx := context.Background()
	conn := env.conn("2025-11-25")
	repo := env.evs.repos[env.general]
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", map[string]any{"repo": env.general.String(), "path": "notes.md", "content": "notes", "base_version": 0}), &mcpEvsWriteOut{})
	if repo.writeArgs[0].LimitedUse {
		t.Error("an unmarked run's write seals the bit")
	}
	if err := env.network.runs.Mark(ctx, env.runId, sidecar.RunMarkLimitedUse); err != nil {
		t.Fatal(err)
	}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", map[string]any{"repo": env.general.String(), "path": "summary.md", "content": "a summary", "base_version": 0}), &mcpEvsWriteOut{})
	if !repo.writeArgs[1].LimitedUse {
		t.Error("a marked run's write does not seal the bit")
	}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", map[string]any{"repo": env.general.String(), "path": "docs/CLAUDE.md", "content": "rules", "base_version": 0}), &mcpEvsWriteOut{})
	if effect := env.evs.effects[len(env.evs.effects)-1]; !effect.LimitedUse || effect.Path != "docs/CLAUDE.md" {
		t.Errorf("a marked run's agent-config effect: %+v", effect)
	}
	func() {
		repo.stateLock.Lock()
		defer repo.stateLock.Unlock()
		repo.writeErr = sidecar.ErrEvsGitRef
	}()
	wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_write", map[string]any{"repo": env.general.String(), "path": "more.md", "content": "more", "base_version": 0}),
		McpCodeFailedPrecondition, "limited_use")
	if len(repo.atTips) != 0 {
		t.Error("a marked run's write reached the local tier")
	}
}
