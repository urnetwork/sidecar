//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

// What the copy of another maker's session is told of its hooks and its MCP session, and how much of its record is read.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The record of a session is what its hooks named: its newest whole lines, with no result of a web search.
func TestSharedSessionReadsItsRecord(t *testing.T) {
	env := newHookTestEnv(t)
	store, err := env.network.LocalStore().Directory(ingestDirectoryName, ingestClass)
	if err != nil {
		t.Fatal(err)
	}
	runId := sidecar.NewId()
	read := func(byteCount int64) string {
		t.Helper()
		content, err := readSharedSessionOf(t.Context(), store, env.network.SessionServedHashes, runId, byteCount)
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	if content := read(1024); content != "" {
		t.Errorf("a session with no hooks says %q", content)
	}
	record := filepath.Join(t.TempDir(), "s1.jsonl")
	if err := writeRestoreJson(store, runId.String(), &ingestRunState{TranscriptPath: record}); err != nil {
		t.Fatal(err)
	}
	if content := read(1024); content != "" {
		t.Errorf("a record that is gone says %q", content)
	}
	first := `{"type":"user","message":{"role":"user","content":"search"}}` + "\n"
	call := `{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_s","name":"mcp__ur__web_search","input":{"objective":"synthetic"}}]}}` + "\n"
	result := `{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_s","content":[{"type":"text","text":"` + testIngestSearchMarkers[0] + `"}]}]}}` + "\n"
	last := `{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"done"}]}}` + "\n"
	if err := os.WriteFile(record, []byte(first+call+result+last), 0o600); err != nil {
		t.Fatal(err)
	}
	content := read(1 << 20)
	if testIngestHoldsMarker([]byte(content)) || !strings.HasPrefix(content, first+call) || !strings.HasSuffix(content, last) || strings.Count(content, "\n") != 4 {
		t.Errorf("the record reads %q", content)
	}
	if content := read(int64(len(last)) + 3); content != last {
		t.Errorf("the newest whole lines are %q", content)
	}
	if err := writeRestoreJson(store, runId.String(), &ingestRunState{TranscriptPath: filepath.Dir(record)}); err != nil {
		t.Fatal(err)
	}
	if content := read(1024); content != "" {
		t.Errorf("a folder says %q", content)
	}
}

// Which session calls: the run that its hooks opened, or one of which only its calls are known. One in the agents'
// container says so, by what the daemon knows of its caller.
func TestSharedSessionOfACall(t *testing.T) {
	env := newHookTestEnv(t)
	session := &McpSession{hello: sidecar.DaemonHello{Harness: "claude", Cwd: hookTestCwd}, networkIdBindings: map[sidecar.Id]*mcpSessionBinding{}}
	call := &McpCall{Session: session, NetworkId: env.networkId, Network: env.network}
	if shared := call.sharedSession(); shared != nil {
		t.Errorf("a call with no run is of %+v", shared)
	}
	call.RunId = sidecar.NewId()
	if shared := call.sharedSession(); shared == nil || shared.RunId != call.RunId || !shared.Unbound || shared.Folder != hookTestCwd || shared.Contained {
		t.Errorf("a session with no hooks: %+v", shared)
	}
	session.bindingFor(env.networkId).bound = true
	if shared := call.sharedSession(); shared.Unbound {
		t.Error("a session with hooks counts as one without")
	}
}

// Each of a session's hooks but the one before a tool says which run it has.
func TestHookNotesItsSession(t *testing.T) {
	env := newHookTestEnv(t)
	network := &fakeMcpAgentsNetwork{fakeMcpNetwork: env.network}
	env.server.hooks.statusWriterOf = func(McpNetwork) (HookStatusWriter, bool) {
		return &hookTestStatusWriter{settings: sidecar.DefaultSkillSettings()}, true
	}
	claude := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd, func(hello *sidecar.DaemonHello, payload []byte) error {
		hello.Agent = "fix"
		return env.server.HandleHook(context.Background(), hello, env.networkId, network, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))})
	})
	for _, step := range []struct {
		name  string
		asked int
		does  func() error
	}{
		{"its start", 1, func() error { return claude.SessionStart("s1", "startup") }},
		{"a tool's call", 1, func() error { return claude.ToolCall("s1", true, "Bash", map[string]any{"command": "ls"}) }},
		{"its rest", 2, func() error {
			return claude.Hook(claude.Payload("s1", "Stop", map[string]any{"stop_hook_active": false}))
		}},
	} {
		if err := step.does(); err != nil {
			t.Fatal(err)
		}
		if network.asked != step.asked {
			t.Errorf("after %s the session was noted %d times, not %d", step.name, network.asked, step.asked)
		}
	}
	// a network with no agents, and a session with no run, note nothing and fail nothing
	noteHookSession(env.network, nil, "fix", sidecar.NewId())
	if noteHookSession(network, nil, "fix", sidecar.Id{}); network.asked != 2 {
		t.Error("a session with no run was noted")
	}
}

// People read one name for a harness, in what its install says of it (DESIGN-COMPUTE.md 2.8's names) and at a session
// that is shared. The registry's name may say more, as Grok Build's does of its earlier name.
func TestSharedSessionHarnessNames(t *testing.T) {
	for harness, entry := range mcpHarnesses {
		installed := HarnessDisplayName(harness)
		if entry.install != nil {
			installed = entry.install.words().harness
		}
		if name := sidecar.SharedSessionHarnessName(harness); name != installed {
			t.Errorf("%s reads %q at a shared session, and %q at its install", harness, name, installed)
		}
	}
}
