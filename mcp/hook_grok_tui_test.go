//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Grok Build's TUI also runs the hooks it loads from Claude Code's and Cursor's files. With its own entries installed
// its session is taken from them alone, once and as grok's; without them, with their file gone or edited since, and from
// any other program, every event is taken as it comes.
func TestGrokTuiSessionIsTakenOnce(t *testing.T) {
	const sessionId = "tui-session"
	for name, test := range map[string]struct {
		program   string
		installed bool
		// changes the TUI's own file after the install, nil for none; nil bytes remove it
		edit func(content []byte) []byte
		// the folder the TUI runs with as its GROK_HOME, under the home; "" for the install's
		grokHome string
		// the sessions taken, by the harness each event came as
		taken []string
	}{
		"the TUI with its entries":    {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"grok"}},
		"the TUI without its entries": {program: sidecartest.FakeHarnessGrok, taken: []string{"claude", "grok", "grok"}},
		"the TUI with its file gone": {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"claude", "grok", "grok"},
			edit: func(content []byte) []byte { return nil }},
		"the TUI with its file cut": {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"claude", "grok", "grok"},
			edit: func(content []byte) []byte { return content[:len(content)/2] }},
		"the TUI with its flag taken out": {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"claude", "grok", "grok"},
			edit: func(content []byte) []byte { return bytes.ReplaceAll(content, []byte(" "+GrokHookTuiFlag), nil) }},
		"the TUI with an event's hook taken out": {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"claude", "grok", "grok"},
			edit: func(content []byte) []byte { return bytes.Replace(content, []byte(`"stop"`), []byte(`"stopped"`), 1) }},
		"the TUI with a hook of the person's beside": {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"grok"},
			edit: func(content []byte) []byte {
				return bytes.Replace(content, []byte(`"stop": [`), []byte(`"stop": [{"command": "/usr/bin/true"},`), 1)
			}},
		"the TUI with another GROK_HOME": {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"claude", "grok", "grok"},
			grokHome: "other-grok"},
		"the TUI with a GROK_HOME that links to the install's": {program: sidecartest.FakeHarnessGrok, installed: true, taken: []string{"grok"},
			grokHome: "linked-grok"},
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
		if test.edit != nil {
			path := args.Locations.grokTuiHooksPath()
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			edited := test.edit(content)
			if bytes.Equal(edited, content) {
				t.Fatalf("%s: the edit changed nothing", name)
			}
			err = os.Remove(path)
			if err == nil && edited != nil {
				err = os.WriteFile(path, edited, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		}

		grokHome := ""
		if test.grokHome != "" {
			grokHome = filepath.Join(home, test.grokHome)
			if err := os.Mkdir(filepath.Join(home, "other-grok"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(args.Locations.GrokDirectory, filepath.Join(home, "linked-grok")); err != nil {
				t.Fatal(err)
			}
		}

		env := newHookTestEnv(t)
		env.server.SetGrokTuiInstalled(func(grokHome string) bool {
			if grokHome == "" {
				grokHome = filepath.Join(home, ".grok")
			}
			return GrokTuiInstalled(state, grokHome, args.Ingest)
		})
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
				&HookEventParams{Payload: event.payload, ByteCount: int64(len(event.payload)), Tui: event.tui, GrokHome: grokHome}); err != nil {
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
