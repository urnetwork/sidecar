// ur install-harness (MCP-M3-16): the diff is shown before anything is written, nothing is written unless the person
// confirms on the terminal, and a second run with nothing to change asks nothing.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// A ur whose install-harness writes under home and state, as /opt/ur/bin/ur, its output and the terminal's one log.
func newTestInstallHarnessCli(t *testing.T, home string, state string, answers ...string) (*urCli, *testTty) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the install names POSIX paths")
	}
	executable, homeDirectory := urHarnessExecutable, urHarnessHome
	t.Cleanup(func() {
		urHarnessExecutable, urHarnessHome = executable, homeDirectory
	})
	urHarnessExecutable = func() (string, error) { return "/opt/ur/bin/ur", nil }
	urHarnessHome = func() (string, error) { return home, nil }
	cli, _, _ := newTestUrCli(filepath.Join(shortTestDirectory(t), "none"))
	tty := &testTty{lines: answers}
	cli.openTty = func() (urTty, error) { return tty, nil }
	// the output and the question in one log, so their order shows
	cli.stdout = tty
	cli.stateDirectory = func(instance string) (string, error) { return state, nil }
	return cli, tty
}

// The diff is on the terminal before the question, a no writes nothing, and a yes writes the files and the seal.
func TestDiffShownBeforeWrite(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	cli, tty := newTestInstallHarnessCli(t, home, state, "n")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "grok"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	log := tty.written.String()
	diffAt := strings.Index(log, "+++ b"+filepath.ToSlash(filepath.Join(home, ".cursor", "hooks.json")))
	questionAt := strings.Index(log, "write these changes")
	if diffAt < 0 || questionAt < 0 || questionAt < diffAt {
		t.Fatalf("the diff does not come before the question:\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(home, ".cursor", "hooks.json")); !os.IsNotExist(err) {
		t.Errorf("a declined install wrote: %v", err)
	}
	if entries, _ := os.ReadDir(state); 0 < len(entries) {
		t.Error("a declined install sealed")
	}

	cli, _ = newTestInstallHarnessCli(t, home, state, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "grok"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	hooks, err := os.ReadFile(filepath.Join(home, ".cursor", "hooks.json"))
	if err != nil || !strings.Contains(string(hooks), "/opt/ur/bin/ur hook grok") {
		t.Fatalf("the hooks were not written: %v\n%s", err, hooks)
	}
	if _, err := os.Stat(filepath.Join(state, "harness", "grok.json")); err != nil {
		t.Errorf("no seal: %v", err)
	}

	// nothing left to change: nothing asked
	cli, tty = newTestInstallHarnessCli(t, home, state)
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "grok"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(tty.written.String(), "nothing to change") || strings.Contains(tty.written.String(), "write these changes") {
		t.Errorf("a second install:\n%s", tty.written.String())
	}
}

// The ordinary install writes the current Claude identity, and its generated hook speaks that identity to the daemon.
func TestInstallHarnessClaudeIdentity(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	settingsPath := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	const original = "{\n  \"env\": {\"KEEP_ME\": \"original\"}\n}\n"
	if err := os.WriteFile(settingsPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	newCli := func(answers ...string) (*urCli, *testTty) {
		cli, tty := newTestInstallHarnessCli(t, home, state, answers...)
		cli.ingest.ModelCalls = false
		cli.cwd = func() (string, error) { return home, nil }
		cli.spawnDaemon = func(args []string) error {
			t.Errorf("the install asked to spawn a daemon: %v", args)
			return nil
		}
		return cli, tty
	}
	args := []string{"ur", "install-harness", "claude", "--instance", "test"}
	sealPath := filepath.Join(state, "harness", "claude.json")
	mcpPath := filepath.Join(home, ".claude.json")
	skillPath := filepath.Join(home, ".claude", "skills", sidecar.SkillName, "SKILL.md")
	cli, tty := newCli("n")
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("declined install exited %d", code)
	}
	log := tty.written.String()
	disclosure := strings.Index(log, "reach that provider in plaintext")
	preview := strings.Index(log, "/opt/ur/bin/ur hook claude --instance test")
	question := strings.Index(log, "write these changes to claude's files")
	if disclosure < 0 || !strings.Contains(log, "Anthropic's models") || preview < disclosure || question < preview || !strings.Contains(log, "nothing written") {
		t.Fatalf("the disclosure, preview, or consent did not appear in order:\n%s", log)
	}
	if raw, err := os.ReadFile(settingsPath); err != nil || string(raw) != original {
		t.Fatalf("declining changed the user's settings: %q, %v", raw, err)
	}
	for _, path := range []string{sealPath, mcpPath, skillPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("declining left %s: %v", path, err)
		}
	}

	cli, _ = newCli("y")
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("accepted install exited %d", code)
	}
	var settings struct {
		Env         map[string]string `json:"env"`
		Permissions struct {
			Ask []string `json:"ask"`
		} `json:"permissions"`
		Hooks map[string][]struct {
			Hooks []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	readJson := func(path string, value any) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, value); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return raw
	}
	readJson(settingsPath, &settings)
	if settings.Env["KEEP_ME"] != "original" || !slices.Contains(settings.Permissions.Ask, "mcp__ur__dns_set") {
		t.Fatalf("the install lost settings or its outward ask rule: %+v", settings)
	}
	starts := settings.Hooks["SessionStart"]
	if len(starts) != 1 || len(starts[0].Hooks) != 1 {
		t.Fatalf("unexpected SessionStart hooks: %+v", starts)
	}
	command := strings.Fields(starts[0].Hooks[0].Command)
	if !slices.Equal(command, []string{"/opt/ur/bin/ur", "hook", "claude", "--instance", "test"}) {
		t.Fatalf("SessionStart command = %q", command)
	}
	var entry struct {
		McpServers map[string]struct {
			Type    string   `json:"type"`
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	readJson(mcpPath, &entry)
	if ur := entry.McpServers["ur"]; ur.Type != "stdio" || ur.Command != command[0] || !slices.Equal(ur.Args, []string{"mcp", "--instance", "test"}) {
		t.Fatalf("the installed MCP entry: %+v", ur)
	}
	var seal mcp.HarnessSeal
	sealBytes := readJson(sealPath, &seal)
	if seal.Harness != "claude" || seal.Instance != "test" || seal.ConfigSha256 == "" || len(seal.Files) != 2 ||
		seal.Files[0].Path != mcpPath || seal.Files[1].Path != settingsPath {
		t.Fatalf("unexpected Claude config seal: %+v", seal)
	}
	if skill, err := os.ReadFile(skillPath); err != nil || len(skill) == 0 {
		t.Fatalf("the ordinary install did not write its skill: %v", err)
	}

	cli, tty = newCli()
	if code := cli.main(t.Context(), args); code != urExitOk || !strings.Contains(tty.written.String(), "nothing to change") {
		t.Fatalf("repeat install exited %d: %s", code, tty.written.String())
	}
	diagnostic := &bytes.Buffer{}
	cli, tty = newCli()
	cli.stderr = diagnostic
	cli.socketPath = func(instance string) (string, error) {
		t.Fatal("the former installer id resolved a daemon socket")
		return "", nil
	}
	cli.openTty = func() (urTty, error) {
		t.Fatal("the former installer id reached consent")
		return nil, nil
	}
	if code := cli.main(t.Context(), []string{"ur", "install-harness", "claude-code"}); code != urExitFailed || !strings.Contains(diagnostic.String(), `no such harness: "claude-code"`) {
		t.Fatalf("former install id exited %d: %s", code, diagnostic.String())
	}
	if tty.written.Len() != 0 {
		t.Fatalf("former install produced output: %s", tty.written.String())
	}
	if after, err := os.ReadFile(sealPath); err != nil || !bytes.Equal(after, sealBytes) {
		t.Fatalf("former install changed the current seal: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "harness", "claude-code.json")); !os.IsNotExist(err) {
		t.Fatalf("former install left a seal: %v", err)
	}

	daemon := startTestHookDaemon(t, shortTestDirectory(t))
	hook, stdout, stderr := newTestHookCli(t, daemon.socketPath)
	hook.cwd = func() (string, error) { return home, nil }
	hook.socketPath = func(instance string) (string, error) {
		if instance != "test" {
			t.Errorf("the generated hook selected instance %q", instance)
		}
		return daemon.socketPath, nil
	}
	hook.spawnDaemon = func(args []string) error {
		t.Errorf("the generated hook asked to spawn a daemon: %v", args)
		return nil
	}
	const payload = `{"session_id":"s1","hook_event_name":"SessionStart","source":"startup"}`
	finished := runTestHook(t.Context(), hook, payload, command[2:]...)
	call := daemon.next(t, finished)
	close(call.release)
	if code := awaitTestHook(t, finished); code != urExitOk || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("generated hook exited %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if call.hello.Mode != sidecar.DaemonModeHook || call.hello.Harness != "claude" || call.hello.Cwd != home ||
		call.params.ByteCount != int64(len(payload)) || call.params.Oversize || string(call.params.Payload) != payload {
		t.Fatalf("the generated hook sent hello %+v, event %+v", call.hello, call.params)
	}
}

// The ordinary Grok install previews its legacy-format files and the generated hook sends the current identity.
func TestInstallHarnessGrokIdentity(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	newCli := func(answers ...string) (*urCli, *testTty) {
		cli, tty := newTestInstallHarnessCli(t, home, state, answers...)
		cli.ingest.ModelCalls = false
		cli.cwd = func() (string, error) { return home, nil }
		cli.spawnDaemon = func(args []string) error {
			t.Errorf("the install asked to spawn a daemon: %v", args)
			return nil
		}
		return cli, tty
	}
	args := []string{"ur", "install-harness", "grok", "--instance", "test"}
	mcpPath := filepath.Join(home, ".cursor", "mcp.json")
	hookPath := filepath.Join(home, ".cursor", "hooks.json")
	skillPath := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	sealPath := filepath.Join(state, "harness", "grok.json")
	cli, tty := newCli("n")
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("declined Grok install exited %d", code)
	}
	log := tty.written.String()
	disclosure := strings.Index(log, "Grok Build (formerly Cursor) reads the mail and calendar items")
	preview := strings.Index(log, "/opt/ur/bin/ur hook grok --instance test")
	question := strings.Index(log, "write these changes to grok's files")
	if disclosure < 0 || preview < disclosure || question < preview || !strings.Contains(log, "nothing written") {
		t.Fatalf("the preview and disclosure did not precede consent:\n%s", log)
	}
	for _, path := range []string{mcpPath, hookPath, skillPath, sealPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("declining left %s: %v", path, err)
		}
	}
	cli, tty = newCli("y")
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("accepted Grok install exited %d: %s", code, tty.written.String())
	}
	for _, path := range []string{mcpPath, hookPath, skillPath, sealPath} {
		if stat, err := os.Stat(path); err != nil || !stat.Mode().IsRegular() || stat.Size() == 0 {
			t.Fatalf("the Grok install did not write %s: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, ".cursor", "skills")); !os.IsNotExist(err) {
		t.Fatalf("the Grok install wrote skills under .cursor: %v", err)
	}
	raw, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Version int `json:"version"`
		Hooks   map[string][]struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	prompts := document.Hooks["beforeSubmitPrompt"]
	if document.Version != 1 || len(prompts) != 1 {
		t.Fatalf("the installed prompt hooks: version %d, %+v", document.Version, prompts)
	}
	command := strings.Fields(prompts[0].Command)
	if !slices.Equal(command, []string{"/opt/ur/bin/ur", "hook", "grok", "--instance", "test"}) {
		t.Fatalf("the prompt hook command = %q", command)
	}
	cli, tty = newCli()
	if code := cli.main(t.Context(), args); code != urExitOk || !strings.Contains(tty.written.String(), "nothing to change") {
		t.Fatalf("repeat Grok install exited %d: %s", code, tty.written.String())
	}

	daemon := startTestHookDaemon(t, shortTestDirectory(t))
	hook, stdout, stderr := newTestHookCli(t, daemon.socketPath)
	hook.cwd = func() (string, error) { return home, nil }
	hook.socketPath = func(instance string) (string, error) {
		if instance != "test" {
			t.Errorf("the generated hook chose instance %q", instance)
		}
		return daemon.socketPath, nil
	}
	hook.spawnDaemon = func(args []string) error {
		t.Errorf("the generated hook asked to spawn a daemon: %v", args)
		return nil
	}
	const payload = `{"conversation_id":"grok-fixture","generation_id":"grok-fixture-turn","hook_event_name":"beforeSubmitPrompt","prompt":"fixture prompt"}`
	finished := runTestHook(t.Context(), hook, payload, command[2:]...)
	call := daemon.next(t, finished)
	close(call.release)
	if code := awaitTestHook(t, finished); code != urExitOk || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("generated Grok hook exited %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if call.hello.Mode != sidecar.DaemonModeHook || call.hello.Harness != "grok" || call.hello.Cwd != home ||
		call.params.ByteCount != int64(len(payload)) || call.params.Oversize || string(call.params.Payload) != payload {
		t.Fatalf("the generated Grok hook sent hello %+v, event %+v", call.hello, call.params)
	}
}

// A harness ur does not install into is refused, and nothing is asked or written.
func TestInstallHarnessRefusesUnknown(t *testing.T) {
	for _, harness := range []string{"notepad", "cursor"} {
		home, state := t.TempDir(), t.TempDir()
		cli, tty := newTestInstallHarnessCli(t, home, state)
		cli.openTty = func() (urTty, error) {
			t.Fatalf("%q reached consent", harness)
			return nil, nil
		}
		cli.socketPath = func(instance string) (string, error) {
			t.Fatalf("%q resolved a daemon socket", harness)
			return "", nil
		}
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		if code := cli.main(t.Context(), []string{"ur", "install-harness", harness}); code != urExitFailed ||
			!strings.Contains(stderr.String(), "no such harness: "+strconv.Quote(harness)) {
			t.Fatalf("%q exited %d: %s", harness, code, stderr.String())
		}
		if tty.written.Len() != 0 {
			t.Errorf("%q asked or wrote: %s", harness, tty.written.String())
		}
		for _, directory := range []string{home, state} {
			if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
				t.Errorf("%q touched %s: %v, %v", harness, directory, entries, err)
			}
		}
	}
}

// The cloud profile (MCP-M4-02; QD-041): --project with --cloud-key-file commits a session-start step that takes the
// key file before ur hook runs, shown in the diff before it is written, and the flag without --project is refused
// with nothing asked.
func TestInstallHarnessCloudKeyFile(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	project := t.TempDir()
	cli, tty := newTestInstallHarnessCli(t, home, state, "y")
	cli.cwd = func() (string, error) { return project, nil }
	args := []string{"ur", "install-harness", "claude", "--project", "--cloud-key-file=/run/ur/authkey"}
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	step := "/opt/ur/bin/ur connect --token-file /run/ur/authkey --ephemeral </dev/null >/dev/null 2>&1; /opt/ur/bin/ur hook claude"
	log := tty.written.String()
	if diffAt, questionAt := strings.Index(log, "connect --token-file /run/ur/authkey"), strings.Index(log, "write these changes"); diffAt < 0 || questionAt < diffAt {
		t.Errorf("the connect step is not in the diff before the question:\n%s", log)
	}
	settings, err := os.ReadFile(filepath.Join(project, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	// JSON writes < and > escaped or plain; the command's words either way
	if !strings.Contains(string(settings), "connect --token-file /run/ur/authkey --ephemeral") || !strings.Contains(string(settings), "; /opt/ur/bin/ur hook claude") {
		t.Errorf("the committed settings hold no session-start step %q:\n%s", step, settings)
	}
	if strings.Contains(string(settings), "ur-authkey-") {
		t.Error("a committed file holds an auth key's prefix")
	}

	cli, tty = newTestInstallHarnessCli(t, home, state, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "claude", "--cloud-key-file=/run/ur/authkey"}); code != urExitFailed {
		t.Fatalf("a key file with no project: exit %d", code)
	}
	if strings.Contains(tty.written.String(), "write these changes") {
		t.Errorf("a refused install asked:\n%s", tty.written.String())
	}
}

// A ur on newTestInstallHarnessCli's terms with model calls captured, its daemon at socketPath, each telemetry pair it
// draws on port.
func newTestTelemetryInstallCli(t *testing.T, home string, state string, socketPath string, port int, answers ...string) (*urCli, *testTty) {
	t.Helper()
	cli, tty := newTestInstallHarnessCli(t, home, state, answers...)
	cli.socketPath = func(instance string) (string, error) { return socketPath, nil }
	ingest := *cli.ingest
	ingest.ModelCalls = true
	cli.ingest = &ingest
	telemetryPort := urHarnessTelemetryPort
	t.Cleanup(func() { urHarnessTelemetryPort = telemetryPort })
	urHarnessTelemetryPort = func() (int, error) { return port, nil }
	return cli, tty
}

// While model calls are captured, a user install of Claude Code draws a telemetry pair, seals it under <state>/harness/
// and writes the exporter's settings naming it, the diff never printing the token; Codex's install then writes no
// exporter settings and hooks PostModelRequest instead, saying so (QD-835), and a re-install changes nothing.
func TestInstallHarnessWritesTelemetry(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	none := filepath.Join(shortTestDirectory(t), "none")
	cli, tty := newTestTelemetryInstallCli(t, home, state, none, 41235, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "claude"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	pair, err := mcp.ReadHarnessTelemetry(state, cli.ingest.HarnessConfigByteCount)
	if err != nil {
		t.Fatalf("no pair sealed: %v", err)
	}
	if pair.Port != 41235 || len(pair.Token) != 2*cli.ingest.TelemetryTokenByteCount {
		t.Errorf("the pair: port %d, a token of %d hex digits", pair.Port, len(pair.Token))
	}
	log := tty.written.String()
	if strings.Contains(log, pair.Token) {
		t.Error("the install printed the token")
	}
	if !strings.Contains(log, "OTEL_EXPORTER_OTLP_ENDPOINT") || !strings.Contains(log, "which the daemon serves from its next start") {
		t.Errorf("the diff or the note:\n%s", log)
	}
	settings, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(settings), `"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:41235"`) ||
		!strings.Contains(string(settings), `"OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer `+pair.Token+`"`) {
		t.Errorf("the exporter's settings:\n%s", settings)
	}

	// Codex's model calls come from its PostModelRequest hook: no exporter settings, the pair left as it was
	cli, tty = newTestTelemetryInstallCli(t, home, state, none, 41299, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "codex"}); code != urExitOk {
		t.Fatalf("codex: exit %d:\n%s", code, tty.written.String())
	}
	config, err := os.ReadFile(filepath.Join(home, ".codex", "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(config), "[otel]") || strings.Contains(string(config), pair.Token) {
		t.Errorf("codex's config holds exporter settings:\n%s", config)
	}
	hooks, err := os.ReadFile(filepath.Join(home, ".codex", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(hooks), `"PostModelRequest"`) {
		t.Errorf("codex's hooks name no PostModelRequest:\n%s", hooks)
	}
	if log := tty.written.String(); !strings.Contains(log, "codex reports its model calls by its PostModelRequest hook") || strings.Contains(log, pair.Token) {
		t.Errorf("codex's install does not say where its model calls come from, or prints the token:\n%s", log)
	}
	if again, err := mcp.ReadHarnessTelemetry(state, cli.ingest.HarnessConfigByteCount); err != nil || *again != *pair {
		t.Errorf("codex's install changed the pair: %v", err)
	}

	// a re-install changes nothing and asks nothing
	cli, tty = newTestTelemetryInstallCli(t, home, state, none, 41299)
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "claude"}); code != urExitOk {
		t.Fatalf("the re-install: exit %d", code)
	}
	if !strings.Contains(tty.written.String(), "nothing to change") || strings.Contains(tty.written.String(), "write these changes") {
		t.Errorf("the re-install:\n%s", tty.written.String())
	}
	again, err := mcp.ReadHarnessTelemetry(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || *again != *pair {
		t.Errorf("the re-install changed the pair: %v", err)
	}
}

// Grok Build's Cursor setup documents no exporter, so its install says so and draws no pair; a project install takes no
// token, since its files are committed; and with model calls off no install writes exporter settings.
func TestInstallHarnessTelemetryOnlyWhereItCan(t *testing.T) {
	none := filepath.Join(shortTestDirectory(t), "none")

	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestTelemetryInstallCli(t, home, state, none, 41235, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "grok"}); code != urExitOk {
		t.Fatalf("grok: exit %d", code)
	}
	if !strings.Contains(tty.written.String(), "Cursor's compatible setup documents no OpenTelemetry exporter setting") {
		t.Errorf("grok's install says nothing of it:\n%s", tty.written.String())
	}
	if _, err := os.Stat(mcp.HarnessTelemetryPath(state)); !os.IsNotExist(err) {
		t.Errorf("grok's install drew a pair: %v", err)
	}

	home, state = t.TempDir(), t.TempDir()
	project := t.TempDir()
	cli, tty = newTestTelemetryInstallCli(t, home, state, none, 41235, "y")
	cli.cwd = func() (string, error) { return project, nil }
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "claude", "--project"}); code != urExitOk {
		t.Fatalf("the project install: exit %d:\n%s", code, tty.written.String())
	}
	committed, err := os.ReadFile(filepath.Join(project, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(committed), "Bearer") || strings.Contains(string(committed), "OTEL_") {
		t.Errorf("a committed file holds exporter settings:\n%s", committed)
	}
	if _, err := os.Stat(mcp.HarnessTelemetryPath(state)); !os.IsNotExist(err) {
		t.Errorf("a project install drew a pair: %v", err)
	}

	home, state = t.TempDir(), t.TempDir()
	cli, _ = newTestInstallHarnessCli(t, home, state, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "claude"}); code != urExitOk {
		t.Fatalf("with model calls off: exit %d", code)
	}
	settings, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(settings), "OTEL_") {
		t.Errorf("model calls off, yet exporter settings:\n%s", settings)
	}
	if _, err := os.Stat(mcp.HarnessTelemetryPath(state)); !os.IsNotExist(err) {
		t.Errorf("model calls off, yet a pair: %v", err)
	}
}

// A pair under <state> that does not read is refused, naming the file, and nothing is asked or written.
func TestInstallHarnessRefusesUnreadablePair(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(state, "harness"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mcp.HarnessTelemetryPath(state), []byte("not a pair"), 0o600); err != nil {
		t.Fatal(err)
	}
	cli, tty := newTestTelemetryInstallCli(t, home, state, filepath.Join(shortTestDirectory(t), "none"), 41235, "y")
	stderr := &bytes.Buffer{}
	cli.stderr = stderr
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "claude"}); code != urExitFailed {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(tty.written.String(), "write these changes") || !strings.Contains(stderr.String(), "telemetry.json") {
		t.Errorf("the refusal: %q, asked: %q", stderr.String(), tty.written.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); !os.IsNotExist(err) {
		t.Errorf("a refused install wrote: %v", err)
	}
}

// Once the install seals a pair, a daemon already running is asked to serve it, and serves it at once.
func TestInstallHarnessReloadsRunningDaemon(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	settings := sidecar.DefaultSidecarSettings()
	settings.Ingest.ModelCalls = true
	var listener *mcp.IngestTelemetryListener
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		server := mcp.NewMcpServer(mcp.DaemonOf(daemon), mcp.NewMcpServerSettings(settings, sidecar.Version))
		ingest := mcp.NewIngest(&mcp.IngestArgs{Server: server})
		listener = mcp.NewIngestTelemetryListener(&mcp.IngestTelemetryListenerArgs{Ingest: ingest, StateDirectory: state})
		t.Cleanup(listener.Close)
		for _, method := range urTelemetryMethods(listener) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	if listener.Status().Serving {
		t.Fatal("serving before any install")
	}
	port, err := urHarnessTelemetryPort()
	if err != nil {
		t.Fatal(err)
	}
	cli, tty := newTestTelemetryInstallCli(t, home, state, daemon.socketPath, port, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "claude"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	status := listener.Status()
	if !status.Serving || status.Port != port {
		t.Fatalf("the daemon after the install: %+v", status)
	}
	if !strings.Contains(tty.written.String(), "its telemetry goes to 127.0.0.1:"+strconv.Itoa(port)+", which the daemon serves") {
		t.Errorf("the install's note:\n%s", tty.written.String())
	}
}

// A daemon whose status.settings answers networks, for an install to read a Team's record_required from.
func startTestSettingsDaemon(t *testing.T, networks ...*urNetworkSettings) string {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{
			Name: urMethodStatusSettings,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &urStatusSettingsReply{Networks: networks}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	return daemon.socketPath
}

// Whether the install under home wrote Cursor's fail-closed form, and its seal under state names it.
func testInstallHarnessFailClosed(t *testing.T, home string, state string) bool {
	t.Helper()
	hooks, err := os.ReadFile(filepath.Join(home, ".cursor", "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	seals, _, err := mcp.ReadHarnessSeals(state, sidecar.DefaultSidecarSettings().Ingest.HarnessConfigByteCount)
	if err != nil || len(seals) != 1 {
		t.Fatalf("the seals: %+v %v", seals, err)
	}
	written := strings.Contains(string(hooks), `"failClosed": true`) && strings.Contains(string(hooks), mcp.HarnessHookRequiredFlag)
	if written != seals[0].RecordRequired {
		t.Fatalf("the hooks are fail-closed %v and the seal says %v", written, seals[0].RecordRequired)
	}
	return written
}

// While a network the running daemon hosts sets record_required (owner decision 305), the install writes the
// fail-closed form with no flag, and says which network asks; while none does, it writes the fail-open form; and a
// network whose head the daemon cannot open is named as not known.
func TestInstallHarnessWritesTheFailClosedFormATeamRequires(t *testing.T) {
	team, other := sidecar.NewId(), sidecar.NewId()
	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestInstallHarnessCli(t, home, state, "y")
	socket := startTestSettingsDaemon(t, &urNetworkSettings{NetworkId: team, Team: true, RecordCost: true, RecordRequired: true}, &urNetworkSettings{NetworkId: other, Team: true, RecordCost: true})
	cli.socketPath = func(instance string) (string, error) { return socket, nil }
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "grok"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	if !testInstallHarnessFailClosed(t, home, state) {
		t.Fatal("a Team's record_required wrote the fail-open form")
	}
	log := tty.written.String()
	if !strings.Contains(log, "network "+team.String()+" requires fail-closed hooks (record_required)") || strings.Index(log, "requires fail-closed") > strings.Index(log, "write these changes") {
		t.Errorf("the install's lines:\n%s", log)
	}

	home, state = t.TempDir(), t.TempDir()
	cli, tty = newTestInstallHarnessCli(t, home, state, "y")
	socket = startTestSettingsDaemon(t, &urNetworkSettings{NetworkId: other, Team: true, RecordCost: true}, &urNetworkSettings{NetworkId: team, Team: true, Unknown: true})
	cli.socketPath = func(instance string) (string, error) { return socket, nil }
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "grok"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	if testInstallHarnessFailClosed(t, home, state) {
		t.Fatal("no network requiring wrote the fail-closed form")
	}
	if !strings.Contains(tty.written.String(), "network "+team.String()+": record_required is not known here") {
		t.Errorf("the install's lines:\n%s", tty.written.String())
	}
}

// With no daemon answering, the install reads no Team's record_required: the local flag alone writes the fail-closed
// form, as a personal network keeps it, and the install says what was not read.
func TestInstallHarnessWithNoDaemonKeepsTheLocalFlag(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestInstallHarnessCli(t, home, state, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "grok"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	if testInstallHarnessFailClosed(t, home, state) {
		t.Fatal("no daemon and no flag wrote the fail-closed form")
	}
	if !strings.Contains(tty.written.String(), "so no Team's record_required was read") {
		t.Errorf("the install's lines:\n%s", tty.written.String())
	}
	home, state = t.TempDir(), t.TempDir()
	cli, tty = newTestInstallHarnessCli(t, home, state, "y")
	if code := cli.main(context.Background(), []string{"ur", "install-harness", "grok", "--record-required"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	if !testInstallHarnessFailClosed(t, home, state) {
		t.Fatal("--record-required wrote the fail-open form")
	}
}
