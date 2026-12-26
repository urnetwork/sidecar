// Antigravity through the command parser: `ur install agy` refused while the release does not hold it, naming why, and
// on a list that holds it the diff of its two files under ~/.gemini/config, then, confirmed, exactly its planned files
// and their seal; `ur status` describing each of its two skills copies on its own line; `ur hook agy` passing each
// recorded event to the daemon whole, force-asking for ur's outward tools with no daemon, and saying nothing of a
// payload it cannot read.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Antigravity is registered but not in this release (QD-1589): `ur install agy`, with --agent and with --project, is
// refused, naming why, before a daemon or the terminal is asked and with nothing written. On a list that holds agy, as
// a live conformance run's build does, `ur install agy` shows the diffs of ~/.gemini/config/mcp_config.json and
// hooks.json with the one-install line, then Google's who-reads line above its question (FL-7), a no writes nothing, and
// --project is refused, naming the user form (QD-1594).
func TestAgyUnreleased(t *testing.T) {
	for _, args := range [][]string{{"install", "agy"}, {"install", "agy", "--agent=example-agent"}, {"install", "agy", "--project"}} {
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
		!strings.Contains(log, `"PreToolUse"`) || strings.Contains(log, ".gemini/settings.json") {
		t.Errorf("on the list, the install's log:\n%s", log)
	}
	// Google's line, naming another company for another company's model, after the diff and above the question (FL-7)
	testInstallWhoReadsOrder(t, "agy", log)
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
		stateDirectory := t.TempDir()
		cli.stateDirectory = func(instance string) (string, error) { return stateDirectory, nil }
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

// A copy of the Antigravity install fixture's home, in a fresh directory.
func newTestAgyHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	source := filepath.Join("..", "testdata", "harness", "install", "agy", "home")
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.MkdirAll(filepath.Join(home, relative), 0o700)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(home, relative), content, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return home
}

// Every regular file under root by its path, with its bytes.
func readTestAgyTree(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		tree[path] = string(content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// Check both directories in file name order and keep release order for the status lines.
func testAgyInstalledSkillNames(t *testing.T, home string) []string {
	t.Helper()
	names := testUrSkillNames(sidecar.SkillSet(urHarnessSkillSettings()))
	if len(names) == 0 || names[0] != sidecar.SkillName {
		t.Fatalf("expected the core skill first in the release set, got %v", names)
	}
	sortedNames := slices.Sorted(slices.Values(names))
	for _, directory := range []string{filepath.Join(home, ".agents", "skills"), filepath.Join(home, ".gemini", "config", "skills")} {
		entries, err := os.ReadDir(directory)
		if err != nil {
			t.Fatal(err)
		}
		installedNames := []string{}
		for _, entry := range entries {
			if !entry.IsDir() {
				t.Fatalf("%s is not a skill directory", filepath.Join(directory, entry.Name()))
			}
			installedNames = append(installedNames, entry.Name())
		}
		if !slices.Equal(installedNames, sortedNames) {
			t.Fatalf("%s holds %v, want %v", directory, installedNames, sortedNames)
		}
	}
	return names
}

// The normal entry on a list that holds agy, as a live conformance run's build has it: a confirmed `ur install agy`
// shows the diff before its one question, then writes exactly its planned files, ur's entries in mcp_config.json and
// hooks.json and the same skills under ~/.agents/skills and ~/.gemini/config/skills, with a seal of the two config
// files; every other file in the home, Gemini CLI's settings.json among them, keeps its bytes; and a second run has
// nothing to change and asks nothing.
func TestAgyInstallWritesExactlyItsFiles(t *testing.T) {
	home, state := newTestAgyHome(t), t.TempDir()
	config := filepath.Join(home, ".gemini", "config")
	mcpConfig, hooksPath := filepath.Join(config, "mcp_config.json"), filepath.Join(config, "hooks.json")
	before := readTestAgyTree(t, home)
	cli, tty := newTestCodexInstallCli(t, home, state, "yes")
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "agy")
	args := []string{"ur", "--instance", "test", "install", "agy"}
	if exit := cli.main(t.Context(), args); exit != urExitOk {
		t.Fatalf("install returned %d: %s", exit, cli.stderr)
	}
	output := tty.written.String()
	diffAt := strings.Index(output, "+++ b"+filepath.ToSlash(hooksPath))
	promptAt := strings.Index(output, "[y/N]")
	if diffAt < 0 || promptAt < diffAt || strings.Count(output, "[y/N]") != 1 {
		t.Errorf("expected the diff before one confirmation: %s", output)
	}
	after := readTestAgyTree(t, home)
	changed := []string{}
	for path, content := range after {
		if previous, ok := before[path]; !ok || previous != content {
			changed = append(changed, path)
		}
	}
	for path := range before {
		if _, ok := after[path]; !ok {
			changed = append(changed, path)
		}
	}
	want := []string{mcpConfig, hooksPath}
	for _, name := range testAgyInstalledSkillNames(t, home) {
		for _, directory := range []string{filepath.Join(home, ".agents", "skills"), filepath.Join(config, "skills")} {
			want = append(want, filepath.Join(directory, name, "SKILL.md"))
			if after[filepath.Join(directory, name, "SKILL.md")] != after[filepath.Join(home, ".agents", "skills", name, "SKILL.md")] {
				t.Errorf("the two copies of %s differ", name)
			}
		}
	}
	slices.Sort(changed)
	slices.Sort(want)
	if !slices.Equal(changed, want) {
		t.Errorf("the install changed %v, want %v", changed, want)
	}
	if got := strings.Count(after[hooksPath], "/opt/ur/bin/ur hook agy --instance test"); got != 6 {
		t.Errorf("%d hook commands of this instance's:\n%s", got, after[hooksPath])
	}
	var seal mcp.HarnessSeal
	if err := json.Unmarshal(readTestCodexInstallFile(t, filepath.Join(state, "harness", "agy.json")), &seal); err != nil {
		t.Fatal(err)
	}
	if seal.Harness != "agy" || seal.Instance != "test" || seal.Home != home || seal.ProjectDirectory != "" || seal.Gateway != nil ||
		seal.ConfigSha256 == "" {
		t.Fatalf("expected a named instance's plain Antigravity user seal: %+v", seal)
	}
	checkTestCodexProtectedSeal(t, &seal, mcpConfig, hooksPath)
	tty.written.Reset()
	cli.openTty = func() (urTty, error) {
		t.Error("an install with nothing to change asked")
		return nil, errors.New("unexpected confirmation")
	}
	if exit := cli.main(t.Context(), args); exit != urExitOk || !strings.Contains(tty.written.String(), "nothing to change") {
		t.Errorf("the second run returned %d: %s", exit, tty.written.String())
	}
}

// After `ur install agy`, `ur status` has a skills line for each of the two copies, naming its directory under ~/, so
// the IDE's copy edited, then removed, reads there alone while ~/.agents/skills still reads installed; no line prints
// the home's own path.
func TestAgyStatusNamesEachSkillCopy(t *testing.T) {
	home, state := newTestAgyHome(t), t.TempDir()
	install, _ := newTestCodexInstallCli(t, home, state, "yes")
	install.ingest.InstallHarnesses = append(slices.Clone(install.ingest.InstallHarnesses), "agy")
	if exit := install.main(t.Context(), []string{"ur", "--instance", "test", "install", "agy"}); exit != urExitOk {
		t.Fatalf("install returned %d: %s", exit, install.stderr)
	}
	names := testAgyInstalledSkillNames(t, home)

	daemon := startTestControlDaemon(t, &testUrDaemonTarget{}, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.stateDirectory = func(string) (string, error) { return state, nil }
	// the line `ur status` prints for a copy with these skills installed, and what follows them
	line := func(copyDirectory string, installed []string, rest string) string {
		text := fmt.Sprintf("skills:     agy in your own files at %s, %d installed", copyDirectory, len(installed))
		if len(installed) != 0 {
			text += " (" + strings.Join(installed, ", ") + ")"
		}
		return text + rest + "\n"
	}
	status := func(stage string, lines ...string) {
		t.Helper()
		stdout.Reset()
		if code := cli.main(t.Context(), []string{"ur", "status"}); code != urExitOk {
			t.Fatalf("%s: status exited %d: %s", stage, code, stderr.String())
		}
		out := stdout.String()
		for _, want := range lines {
			if !strings.Contains(out, want) {
				t.Errorf("%s: status lacks %q:\n%s", stage, want, out)
			}
		}
		if strings.Count(out, "skills:     ") != len(lines) || strings.Contains(out, home) {
			t.Errorf("%s: unexpected status:\n%s", stage, out)
		}
	}
	status("fresh", line("~/.agents/skills", names, ""), line("~/.gemini/config/skills", names, ""))

	ideSkill := filepath.Join(home, ".gemini", "config", "skills", sidecar.SkillName, "SKILL.md")
	if err := os.WriteFile(ideSkill, []byte("a person's note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status("the IDE's copy edited", line("~/.agents/skills", names, ""),
		line("~/.gemini/config/skills", names[1:], ", differs from this release ("+sidecar.SkillName+")"))

	if err := os.Remove(ideSkill); err != nil {
		t.Fatal(err)
	}
	status("the IDE's copy removed", line("~/.agents/skills", names, ""),
		line("~/.gemini/config/skills", names[1:], ", missing ("+sidecar.SkillName+")"))
}

// The normal entry of the hooks: each of the design recording's six payloads, fed to `ur hook agy`, reaches the daemon
// whole in hook mode with agy named and reads as a known event of the adapter's, and only the O tool's PreToolUse
// prints anything, force_ask.
func TestHookAgyAdmitsTheRecordedEvents(t *testing.T) {
	directory := shortTestDirectory(t)
	hookDaemon := startTestHookDaemon(t, directory)
	recording := filepath.Join("..", "testdata", "harness", "agy", "docs-2026-12-01", "events")
	entries, err := os.ReadDir(recording)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 6 {
		t.Fatalf("the recording holds %d events", len(entries))
	}
	adapter, ok := mcp.HookAdapterFor("agy")
	if !ok {
		t.Fatal("no agy adapter")
	}
	for _, entry := range entries {
		payload, err := os.ReadFile(filepath.Join(recording, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		event, err := adapter.Parse(payload, sidecar.DefaultSidecarSettings().Ingest)
		if err != nil || event.Unknown || event.Drifted {
			t.Errorf("%s reads as %+v %v", entry.Name(), event, err)
		}
		cli, stdout, stderr := newTestHookCli(t, filepath.Join(directory, "s"))
		finished := runTestHook(t.Context(), cli, string(payload), "agy")
		if mcp.HookTakesTask(event) {
			// a turn's end first asks whether a task waits
			hookDaemon.answerTask(t, finished, event.SessionId, false)
		}
		call := hookDaemon.next(t, finished)
		close(call.release)
		if code := awaitTestHook(t, finished); code != urExitOk {
			t.Fatalf("%s: exit %d; stderr %q", entry.Name(), code, stderr.String())
		}
		// the payload as the call carries it, JSON's value without the file's last newline
		if call.hello.Mode != sidecar.DaemonModeHook || call.hello.Harness != "agy" || !bytes.Equal(call.params.Payload, bytes.TrimSpace(payload)) ||
			call.params.ByteCount != int64(len(payload)) || call.params.Oversize {
			t.Errorf("%s: the daemon took %+v %+v", entry.Name(), call.hello, call.params)
		}
		want := ""
		if strings.Contains(entry.Name(), "PreToolUse") {
			want = "{\"decision\":\"force_ask\"}\n"
		}
		if stdout.String() != want || stderr.Len() != 0 {
			t.Errorf("%s: stdout %q, stderr %q", entry.Name(), stdout.String(), stderr.String())
		}
	}
}
