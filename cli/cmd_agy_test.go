// Antigravity through the command parser: `ur install agy` refused while the release does not hold it, naming why, and
// on a list that holds it the diff of its two files under ~/.gemini/config; `ur hook agy` force-asking for ur's outward
// tools with no daemon, and saying nothing of a payload it cannot read.

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Antigravity is registered but not in this release (QD-1589): `ur install agy`, `ur install-harness agy` and
// `ur install agy --project` are refused, naming why, before a daemon or the terminal is asked and with nothing
// written. On a list that holds agy, as a live conformance run's build does, `ur install agy` shows the diffs of
// ~/.gemini/config/mcp_config.json and hooks.json with the one-install line and the mail line naming the models Google
// serves it, a no writes nothing, and --project is refused, naming the user form (QD-1594).
func TestAgyUnreleased(t *testing.T) {
	for _, args := range [][]string{{"install", "agy"}, {"install-harness", "agy"}, {"install", "agy", "--project"}} {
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
		if !strings.Contains(stderr.String(), "not in this release") || !strings.Contains(stderr.String(), "Antigravity") ||
			!strings.Contains(stderr.String(), "ur hook agy") {
			t.Errorf("%v said %q", args, stderr.String())
		}
		for _, directory := range []string{home, state} {
			if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
				t.Errorf("%v left %v %v", args, entries, err)
			}
		}
	}

	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestCodexInstallCli(t, home, state, "n")
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "agy")
	if exit := cli.main(t.Context(), []string{"ur", "--instance=test", "install", "agy"}); exit != urExitOk {
		t.Fatalf("on the list, the install exited %d: %s", exit, tty.written.String())
	}
	log := tty.written.String()
	config := filepath.ToSlash(filepath.Join(home, ".gemini", "config"))
	if !strings.Contains(log, "+++ b"+config+"/mcp_config.json") || !strings.Contains(log, "+++ b"+config+"/hooks.json") ||
		!strings.Contains(log, "+++ b"+config+"/skills/sidecar/SKILL.md") || !strings.Contains(log, "CLI, App and IDE") ||
		!strings.Contains(log, "Antigravity reads the mail") || !strings.Contains(log, "the models Google serves it") ||
		!strings.Contains(log, `"PreToolUse"`) || strings.Contains(log, ".gemini/settings.json") {
		t.Errorf("on the list, the install's log:\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini")); !os.IsNotExist(err) {
		t.Errorf("a no wrote the config: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".agents")); !os.IsNotExist(err) {
		t.Errorf("a no wrote the skills: %v", err)
	}

	project := t.TempDir()
	cli, _ = newTestCodexInstallCli(t, home, state)
	stderr := &bytes.Buffer{}
	cli.stderr = stderr
	cli.cwd = func() (string, error) { return project, nil }
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "agy")
	if exit := cli.main(t.Context(), []string{"ur", "--instance=test", "install", "agy", "--project"}); exit != urExitFailed ||
		!strings.Contains(stderr.String(), "ur install agy` without --project") {
		t.Errorf("on the list, --project exited %d: %s", exit, stderr)
	}
	if entries, err := os.ReadDir(project); err != nil || len(entries) != 0 {
		t.Errorf("the refused project install left %v %v", entries, err)
	}
}

// Antigravity's PreToolUse answers force_ask for ur's outward tools from the binary's own catalog with no daemon, the
// fail-closed form exiting 2 besides, and prints nothing for any other event or tool.
func TestHookAgyForceAsksWithoutDaemon(t *testing.T) {
	directory := shortTestDirectory(t)
	const common = `"conversationId":"a1","transcriptPath":"/tmp/sidecartest/a1.jsonl","cwd":"/tmp/sidecartest/project","modelName":"fixture-model"`
	const before = `{` + common + `,"hookEventName":"PreToolUse","toolName":"mcp__ur__dns_set","toolInput":{}}`
	const after = `{` + common + `,"hookEventName":"PostToolUse","toolName":"mcp__ur__dns_set","toolInput":{},"toolResponse":{}}`
	const written = `{` + common + `,"hookEventName":"PreToolUse","toolName":"mcp__ur__mail_send","toolInput":{}}`
	for _, fixture := range []struct {
		payload string
		args    []string
		exit    int
		stdout  string
	}{
		{payload: before, args: []string{"agy"}, exit: urExitOk, stdout: "{\"decision\":\"force_ask\"}\n"},
		{payload: before, args: []string{"agy", "--required"}, exit: urExitHookRequired, stdout: "{\"decision\":\"force_ask\"}\n"},
		{payload: after, args: []string{"agy"}, exit: urExitOk},
		{payload: written, args: []string{"agy"}, exit: urExitOk},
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

// A payload the reading cannot name an event of still goes to the daemon as Antigravity's, which refuses it here; the
// hook prints nothing, exits 0 or, required, 2, and never echoes the payload's text on stderr (I-7).
func TestAgyHookCommandIsSilentOnDaemonRefusal(t *testing.T) {
	const path = "/fixture/agy/transcript.jsonl"
	const payload = `{"transcriptPath":"` + path + `","conversationId":"fixture-conversation"}`
	for _, required := range []bool{false, true} {
		cli, stdout, stderr := newTestUrCli("fixture-unused")
		cli.stdin = strings.NewReader(payload)
		cli.cwd = func() (string, error) { return "/fixture/agy", nil }
		dialed := false
		cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			dialed = true
			if socketPath != "fixture-unused" || hello.Mode != sidecar.DaemonModeHook || hello.Harness != "agy" {
				t.Errorf("unexpected hook route: %q, %+v", socketPath, hello)
			}
			return nil, &sidecar.DaemonHelloRefusal{Code: "mode"}
		}
		args := []string{"ur", "hook", "agy"}
		want := urExitOk
		if required {
			args = append(args, "--required")
			want = urExitHookRequired
		}
		code := cli.main(t.Context(), args)
		if code != want || !dialed || stdout.Len() != 0 || strings.Contains(stderr.String(), path) {
			t.Errorf("required=%t exit=%d dialed=%t stdout=%q stderr=%q", required, code, dialed, stdout, stderr)
		}
	}
}
