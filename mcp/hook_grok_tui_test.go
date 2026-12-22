//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Grok Build's TUI also runs the hooks it loads from Claude Code's and Cursor's files. With its own entries installed
// its session is taken from them alone, once and as grok's; without them, and from any other program, every event is
// taken as it comes.
func TestGrokTuiSessionIsTakenOnce(t *testing.T) {
	const sessionId = "tui-session"
	for name, test := range map[string]struct {
		program   string
		installed bool
		// the sessions taken, by the harness each event came as
		taken []string
	}{
		"the TUI with its entries":           {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"grok"}},
		"the TUI without its entries":        {program: sidecartest.FakeHarnessGrok, taken: []string{"claude", "grok", "grok"}},
		"Claude Code beside the TUI":         {program: sidecartest.FakeHarnessClaudeCode, installed: true, taken: []string{"claude", "grok", "grok"}},
		"the legacy CLI beside the TUI":      {program: "cursor-agent", installed: true, taken: []string{"claude", "grok", "grok"}},
		"a Windows TUI with its own entries": {program: `C:\Users\dana\.grok\bin\Grok.EXE`, installed: true, taken: []string{"grok"}},
	} {
		home, state := t.TempDir(), t.TempDir()
		args := testHarnessArgs(grokHookHarness, home, state)
		if test.installed {
			args.Locations.GrokDirectory = filepath.Join(home, ".grok")
		}
		testInstallHarness(t, args).Close()

		env := newHookTestEnv(t)
		env.server.SetGrokTuiInstalled(func() bool { return GrokTuiInstalled(state, args.Ingest) })
		taken := []string{}
		env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
			taken = append(taken, captured.Event.Harness)
			return nil
		})
		program := env.table.Spawn(env.terminal.Identity.Pid, test.program)
		claude := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessClaudeCode, hookTestCwd, env.sink)
		grok := sidecartest.NewFakeHarness(env.table, env.terminal.Identity.Pid, sidecartest.FakeHarnessGrok, hookTestCwd, env.sink)
		prompt := map[string]any{"prompt": "Split the parser"}
		for _, event := range []struct {
			harness string
			payload []byte
			tui     bool
		}{
			{harness: "claude", payload: claude.Payload(sessionId, "UserPromptSubmit", prompt)},
			{harness: "grok", payload: grok.Payload(sessionId, "beforeSubmitPrompt", prompt)},
			{harness: "grok", payload: grok.Payload(sessionId, "beforeSubmitPrompt", prompt), tui: true},
		} {
			shell := env.table.Spawn(program.Identity.Pid, "sh")
			hook := env.table.Spawn(shell.Identity.Pid, "ur")
			hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Harness: event.harness, Cwd: hookTestCwd, PeerPid: int64(hook.Identity.Pid)}
			if err := env.server.HandleHook(t.Context(), hello, env.networkId, env.network,
				&HookEventParams{Payload: event.payload, ByteCount: int64(len(event.payload)), Tui: event.tui}); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if len(taken) != len(test.taken) {
			t.Errorf("%s: the events taken came as %v, not %v", name, taken, test.taken)
			continue
		}
		for i, harness := range test.taken {
			if taken[i] != harness {
				t.Errorf("%s: the events taken came as %v, not %v", name, taken, test.taken)
			}
		}
	}
}
