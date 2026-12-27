//go:build !js && !ios && !android && !sdk_mobile_bind

// A real run binding, restore manifest and recorded tool link stand
// between a prompt and a mounted file's save summary.
package mcp

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A watched file and the newest save, never a read of the host disk.
type testFilePromptNetwork struct {
	*fakeMcpToolNetwork
	folder string
	saved  sidecar.FilePromptSave
}

// Bind the restore manifest and daemon watch to a single id.
func (self *testFilePromptNetwork) FileFolderIds(folder string) map[string]sidecar.Id {
	if folder != self.folder {
		return nil
	}
	return map[string]sidecar.Id{self.saved.Path: self.saved.FileId}
}

// An access supersedes earlier saves.
func (self *testFilePromptNetwork) FilePromptSequence() uint64 { return self.saved.Sequence }

// Deliberately offer duplicate and stale notices to the receiver.
func (self *testFilePromptNetwork) FilePromptSaves(folder string, seen map[sidecar.Id]uint64) []sidecar.FilePromptSave {
	if folder != self.folder {
		return nil
	}
	return []sidecar.FilePromptSave{self.saved, self.saved}
}

// A missing peer, a drifted prompt, an old save or a second prompt
// cannot spend or repeat the notice of a live bound session.
func TestFileEditorHookPrompt(t *testing.T) {
	restore := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = restore.dir
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.install()
	network := &testFilePromptNetwork{fakeMcpToolNetwork: newFakeMcpToolNetwork(env.network), folder: env.cwd, saved: sidecar.FilePromptSave{FileId: sidecar.NewId(), Path: "committed.txt", Sequence: 1, Added: 2, Removed: 1, Hour: 14, Minute: 5}}
	network.identity.NetworkId = env.networkId
	env.daemon.hostNetwork(env.networkId, network)
	var reply *HookFileReply
	harness := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, env.cwd, func(hello *sidecar.DaemonHello, payload []byte) error {
		reply = &HookFileReply{}
		return env.server.handleHook(t.Context(), hello, env.networkId, network, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))}, reply)
	})
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	// a read that failed read nothing, so it links to no file
	if err := harness.Hook(harness.Payload("s1", "PostToolUseFailure", map[string]any{"tool_name": "Read", "tool_input": map[string]any{"file_path": filepath.Join(env.cwd, "committed.txt")},
		"tool_use_id": "toolu_failed", "error": "The read was interrupted."})); err != nil {
		t.Fatal(err)
	}
	if entries := env.writer.of(sidecar.RecordKindToolCall); len(entries) != 1 || len(entries[0].Body.(*protocol.ToolCallBody).Links) != 0 {
		t.Fatalf("a read that failed: %d entries", len(entries))
	}
	if err := harness.ToolCall("s1", false, "Read", map[string]any{"file_path": filepath.Join(env.cwd, "committed.txt")}); err != nil {
		t.Fatal(err)
	}
	entries := env.writer.of(sidecar.RecordKindToolCall)
	if len(entries) != 2 || len(entries[1].Body.(*protocol.ToolCallBody).Links) != 1 || len(reply.Saves) != 0 {
		t.Fatalf("the sealed read did not establish exactly one link, entries %d, notices %d", len(entries), len(reply.Saves))
	}
	prompt := harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "next"})
	if err := harness.Hook(prompt); err != nil || reply.Lines() != "" {
		t.Fatalf("old save %v", err)
	}
	network.saved.Sequence++
	if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "next", "unknown_field": 1})); err != nil || reply.Lines() != "" {
		t.Fatalf("drift %v", err)
	}
	if err := harness.Hook(prompt); err != nil || len(reply.Saves) != 1 || !strings.Contains(reply.Lines(), "committed.txt at 14:05: +2 −1 lines") {
		t.Fatalf("bound prompt got %q, %v", reply.Lines(), err)
	}
	if err := harness.Hook(prompt); err != nil || reply.Lines() != "" {
		t.Fatalf("repeated save %v", err)
	}
	// a hook that left before its answer read nothing, so the next prompt tells the save again, and only once
	network.saved.Sequence++
	gone := make(chan struct{})
	if err := harness.Hook(prompt); err != nil || len(reply.Saves) != 1 {
		t.Fatalf("the save after the first got %q, %v", reply.Lines(), err)
	}
	close(gone)
	reply.settle(t.Context(), gone)
	if err := harness.Hook(prompt); err != nil || len(reply.Saves) != 1 {
		t.Fatalf("a save no hook read got %q at the next prompt, %v", reply.Lines(), err)
	}
	reply.settle(t.Context(), nil)
	if err := harness.Hook(prompt); err != nil || reply.Lines() != "" {
		t.Fatalf("a save the hook read was told again: %v", err)
	}
	network.saved.Sequence++
	network.saved.FileId = sidecar.NewId()
	if err := harness.Hook(prompt); err != nil || reply.Lines() != "" {
		t.Fatalf("replaced file %v", err)
	}
}

// The person's save reaches the hook before it leaves, though the session's registration takes as long as the network
// does: the hook leaves after the same bound the registration is waited for.
func TestFileEditorHookPromptIsNotHeld(t *testing.T) {
	restore := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = restore.dir
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.install()
	network := &testFilePromptNetwork{fakeMcpToolNetwork: newFakeMcpToolNetwork(env.network), folder: env.cwd, saved: sidecar.FilePromptSave{FileId: sidecar.NewId(), Path: "committed.txt", Sequence: 1, Added: 2, Removed: 1, Hour: 14, Minute: 5}}
	network.identity.NetworkId = env.networkId
	env.daemon.hostNetwork(env.networkId, network)
	reply := &HookFileReply{}
	harness := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, env.cwd, func(hello *sidecar.DaemonHello, payload []byte) error {
		return env.server.handleHook(t.Context(), hello, env.networkId, network, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))}, reply)
	})
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	if err := harness.ToolCall("s1", false, "Read", map[string]any{"file_path": filepath.Join(env.cwd, "committed.txt")}); err != nil {
		t.Fatal(err)
	}
	network.saved.Sequence++
	ingest := env.server.settings.Ingest
	ingest.HookExitTimeout, ingest.AttachedObserveTimeout = time.Hour, time.Hour
	release := make(chan struct{})
	testAttachedHookRelay(env.hookTestEnv, harness, func() bool { <-release; return false })
	finished := make(chan error, 1)
	go func() {
		finished <- harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "next"}))
	}()
	select {
	case err := <-finished:
		if err != nil || len(reply.Saves) != 1 {
			t.Errorf("the prompt was told %q, %v", reply.Lines(), err)
		}
	case <-time.After(mcpTestTimeout):
		t.Error("the person's save waited for the registration")
	}
	close(release)
}

// The executable and birth time must match the live process. The
// caller's own label alone cannot prove that it is an accepted adapter.
func TestFileEditorHookCaller(t *testing.T) {
	env := newHookTestEnv(t)
	event := &HookEvent{SessionId: "s1", Harness: codexHookHarness, Kind: HookEventUserPrompt, HarnessEvent: "UserPromptSubmit"}
	caller := env.table.Spawn(env.terminal.Identity.Pid, "codex").Identity
	other := env.table.Spawn(env.terminal.Identity.Pid, "other").Identity
	if !hookFileCaller(env.table, event, caller, caller) || hookFileCaller(env.table, event, other, other) || hookFileCaller(env.table, event, sidecar.ProcessIdentity{}, caller) {
		t.Fatal("process identity check")
	}
	caller.StartMillis++
	if hookFileCaller(env.table, event, caller, caller) {
		t.Fatal("reused pid")
	}
	for _, name := range []string{"../other", "/absolute", "one\nnext", "C:\\host", strings.Repeat("x", sidecar.DefaultFileEditorSettings().NoticeByteCount)} {
		reply := &HookFileReply{Saves: []sidecar.FilePromptSave{{Path: name}}}
		if reply.Lines() != "" {
			t.Fatal("invalid path entered the prompt")
		}
	}
}

// Under TEE only or a Team's floor a hook brings work in and hands nothing out (DESIGN-COMPUTE §47.6), so a session
// without the gateway's handle hears nothing of the person's save, its file's name included. The save is told once, at
// the first prompt after the rule lets the session read.
func TestMcpFloorHoldsAPersonsSave(t *testing.T) {
	restore := newRestoreTestEnv(t)
	env := newIngestTestEnv(t)
	env.cwd = restore.dir
	env.restore = NewRestorePoints(&RestorePointsArgs{Clock: env.clock, Ingest: env.server.settings.Ingest})
	env.install()
	network := &testFilePromptNetwork{fakeMcpToolNetwork: newFakeMcpToolNetwork(env.network), folder: env.cwd, saved: sidecar.FilePromptSave{FileId: sidecar.NewId(), Path: "committed.txt", Sequence: 1, Added: 2, Removed: 1, Hour: 14, Minute: 5}}
	network.identity.NetworkId = env.networkId
	env.daemon.hostNetwork(env.networkId, network)
	reply := &HookFileReply{}
	harness := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, env.cwd, func(hello *sidecar.DaemonHello, payload []byte) error {
		reply = &HookFileReply{}
		return env.server.handleHook(t.Context(), hello, env.networkId, network, &HookEventParams{Payload: payload, ByteCount: int64(len(payload))}, reply)
	})
	if err := harness.SessionStart("s1", "startup"); err != nil {
		t.Fatal(err)
	}
	if err := harness.ToolCall("s1", false, "Read", map[string]any{"file_path": filepath.Join(env.cwd, "committed.txt")}); err != nil {
		t.Fatal(err)
	}
	prompt := func(when string, told bool) {
		t.Helper()
		if err := harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "next"})); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if lines := reply.Lines(); told != (len(reply.Saves) == 1) || told != strings.Contains(lines, "committed.txt at 14:05") || !told && lines != "" {
			t.Fatalf("%s: the session is told %q", when, lines)
		}
	}
	process, none := harness.Process().Identity, sidecar.Id{}
	network.saved.Sequence++
	network.setReadFloor(sidecar.ComputeModelRuleTeeOnly, process, none, nil)
	prompt("TEE only", false)
	network.setReadFloor(sidecar.ComputeModelRuleFloor, process, none, nil)
	prompt("a Team's floor", false)
	network.setReadFloor("", process, sidecar.NewId(), errors.New("unreadable"))
	prompt("a rule not known", false)
	network.setReadFloor(sidecar.ComputeModelRuleTeeOnly, process, sidecar.NewId(), nil)
	prompt("TEE only through the gateway", true)
	prompt("a save already told", false)
	network.saved.Sequence++
	network.setReadFloor(sidecar.ComputeModelRuleTeeOnly, process, none, nil)
	prompt("TEE only with the handle gone", false)
	network.setReadFloor("", process, none, nil)
	prompt("TEE only off", true)
	prompt("that save already told", false)
}
