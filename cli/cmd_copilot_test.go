package main

// Copilot CLI through ur's own commands (mcp's hook_copilot.go and harness_install_copilot.go, the design's reading,
// dark in this release): `ur install copilot` is refused as not in this release, naming why, before a daemon or the
// terminal is asked and with nothing written, and on a list that holds copilot, as a live conformance run's build does,
// shows the diff of ~/.copilot/mcp-config.json and ~/.copilot/hooks/ur.json, then GitHub's who-reads line above its
// question (FL-7), writes them on a yes, and refuses --project naming the user form (QD-1594); `ur hook copilot` answers preToolUse with
// ask for ur's outward tools with no daemon, and prints nothing for any other event.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Copilot CLI is registered but not in this release (QD-1589): every form of its install is refused, naming why, with
// nothing written or asked.
func TestCopilotUnreleased(t *testing.T) {
	for _, args := range [][]string{{"install", "copilot"}, {"install", "copilot", "--agent=example-agent"}, {"install", "copilot", "--project"}} {
		home, state := t.TempDir(), t.TempDir()
		cli, tty := newTestCodexInstallCli(t, home, state)
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		cli.cwd = func() (string, error) { return home, nil }
		cli.openTty = func() (urTty, error) {
			t.Errorf("%v asked the terminal", args)
			return nil, errors.New("unexpected confirmation")
		}
		if exit := cli.main(t.Context(), append([]string{"ur", "--instance=test"}, args...)); exit != urExitFailed {
			t.Errorf("%v exited %d: %s%s", args, exit, tty.written.String(), stderr)
		}
		if !strings.Contains(stderr.String(), "not in this release") || !strings.Contains(stderr.String(), "Copilot CLI") ||
			!strings.Contains(stderr.String(), "ur hook copilot") {
			t.Errorf("%v said %q", args, stderr.String())
		}
		for _, directory := range []string{home, state} {
			if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
				t.Errorf("%v left %v %v", args, entries, err)
			}
		}
	}
}

// On a list that holds copilot, `ur install copilot` shows both files' diffs and the mail line; a no writes nothing, a
// yes writes ur's entry, ur's hooks file and the skill, and --project is refused, naming the user form.
func TestCopilotInstallOnTheList(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestCodexInstallCli(t, home, state, "n")
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "copilot")
	if exit := cli.main(t.Context(), []string{"ur", "--instance=test", "install", "copilot"}); exit != urExitOk {
		t.Fatalf("on the list, the install exited %d: %s", exit, tty.written.String())
	}
	log := tty.written.String()
	for _, want := range []string{
		"+++ b" + filepath.ToSlash(filepath.Join(home, ".copilot", "mcp-config.json")),
		"+++ b" + filepath.ToSlash(filepath.Join(home, ".copilot", "hooks", "ur.json")),
		`"preToolUse"`, `"tools"`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("on the list, the install's log lacks %q:\n%s", want, log)
		}
	}
	// GitHub's line, naming another company for another company's model, after the diff and above the question (FL-7)
	testInstallWhoReadsOrder(t, "copilot", log)
	if _, err := os.Stat(filepath.Join(home, ".copilot")); !os.IsNotExist(err) {
		t.Errorf("a no wrote the files: %v", err)
	}

	cli, tty = newTestCodexInstallCli(t, home, state, "y")
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "copilot")
	if exit := cli.main(t.Context(), []string{"ur", "--instance=test", "install", "copilot"}); exit != urExitOk {
		t.Fatalf("on the list, a yes exited %d: %s", exit, tty.written.String())
	}
	content, err := os.ReadFile(filepath.Join(home, ".copilot", "mcp-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		McpServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
			Tools   []string `json:"tools"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(content, &config); err != nil {
		t.Fatal(err)
	}
	entry := config.McpServers["ur"]
	if !filepath.IsAbs(entry.Command) || !slices.Equal(entry.Args[:3], []string{"mcp", "--harness", "copilot"}) || !slices.Equal(entry.Tools, []string{"*"}) {
		t.Errorf("the entry: %+v", entry)
	}
	hooks, err := os.ReadFile(filepath.Join(home, ".copilot", "hooks", "ur.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(hooks) || strings.Count(string(hooks), " hook copilot") != 8 || !strings.Contains(string(hooks), `"version": 1`) {
		t.Errorf("the hooks file:\n%s", hooks)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents", "skills", "sidecar", "SKILL.md")); err != nil {
		t.Errorf("the skill: %v", err)
	}

	project := t.TempDir()
	cli, _ = newTestCodexInstallCli(t, home, state)
	stderr := &bytes.Buffer{}
	cli.stderr = stderr
	cli.cwd = func() (string, error) { return project, nil }
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "copilot")
	if exit := cli.main(t.Context(), []string{"ur", "--instance=test", "install", "copilot", "--project"}); exit != urExitFailed ||
		!strings.Contains(stderr.String(), "ur install copilot` without --project") {
		t.Errorf("on the list, --project exited %d: %s", exit, stderr)
	}
	if entries, err := os.ReadDir(project); err != nil || len(entries) != 0 {
		t.Errorf("the refused project install left %v %v", entries, err)
	}
}

// Copilot CLI's preToolUse answers ask for ur's outward tools from the binary's own catalog with no daemon, the
// fail-closed form exiting 2 besides; its permissionRequest and postToolUse print nothing.
func TestHookCopilotAsksWithoutDaemon(t *testing.T) {
	directory := shortTestDirectory(t)
	const common = `"sessionId":"c1","cwd":"/tmp/sidecartest/project","timestamp":1798761600000`
	const before = `{` + common + `,"hookEventName":"preToolUse","toolName":"mcp__ur__dns_set","toolArgs":{}}`
	const permission = `{` + common + `,"hookEventName":"permissionRequest","toolName":"mcp__ur__dns_set","toolArgs":{}}`
	const after = `{` + common + `,"hookEventName":"postToolUse","toolName":"mcp__ur__dns_set","toolArgs":{},"toolResult":{}}`
	for _, fixture := range []struct {
		payload string
		args    []string
		exit    int
		stdout  string
	}{
		{payload: before, args: []string{"copilot"}, exit: urExitOk, stdout: "{\"permissionDecision\":\"ask\"}\n"},
		{payload: before, args: []string{"copilot", "--required"}, exit: urExitHookRequired, stdout: "{\"permissionDecision\":\"ask\"}\n"},
		{payload: permission, args: []string{"copilot"}, exit: urExitOk},
		{payload: after, args: []string{"copilot"}, exit: urExitOk},
	} {
		cli, stdout, _ := newTestHookCli(t, filepath.Join(directory, "s"))
		if code := awaitTestHook(t, runTestHook(t.Context(), cli, fixture.payload, fixture.args...)); code != fixture.exit {
			t.Fatalf("%v exited %d, want %d", fixture.args, code, fixture.exit)
		}
		if stdout.String() != fixture.stdout {
			t.Errorf("%v wrote stdout %q, want %q", fixture.args, stdout.String(), fixture.stdout)
		}
	}
}

// A Copilot CLI hook reaches a daemon over its socket: the payload whole, in hook mode with copilot named, and the
// preToolUse's ask printed once, from the binary's catalog.
func TestHookCopilotPassesPayloadWhole(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	cli, stdout, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
	payload := `{"sessionId":"c1","cwd":"/tmp/sidecartest/project","timestamp":1798761600000,"hookEventName":"preToolUse","toolName":"mcp__ur__dns_set","toolArgs":{"name":"build.example.test"}}`
	finished := runTestHook(t.Context(), cli, payload, "copilot")
	call := hookDaemon.next(t, finished)
	close(call.release)
	if code := awaitTestHook(t, finished); code != urExitOk {
		t.Fatalf("exit %d; stderr %q", code, stderr.String())
	}
	if stdout.String() != "{\"permissionDecision\":\"ask\"}\n" {
		t.Errorf("stdout %q", stdout.String())
	}
	if call.hello.Mode != sidecar.DaemonModeHook || call.hello.Harness != "copilot" || string(call.params.Payload) != payload ||
		call.params.ByteCount != int64(len(payload)) || call.params.Oversize {
		t.Errorf("the daemon took %+v %+v", call.hello, call.params)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr %q", stderr.String())
	}
}
