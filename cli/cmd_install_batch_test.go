// File-only discovery, selection and setup through the dispatcher, in private fixture homes.
package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A fixture executable that leaves a witness if anything tries to run it.
func testInstallFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	// The caller's umask can remove bits that the installer must preserve.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// No host search paths, inherited configuration variables or ambient process ancestry.
func testInstallBatch(t *testing.T, answers ...string) (*urCli, *testTty, string, string, map[string]string) {
	t.Helper()
	home, state := syncedTestDirectory(t), syncedTestDirectory(t)
	cli, tty := newTestInstallHarnessCli(t, home, state, answers...)
	env := map[string]string{"TERM": "dumb"}
	cli.getenv = func(name string) string { return env[name] }
	cli.installSettings.programDirs = nil
	cli.installSettings.appDirs = nil
	cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return false, nil }
	return cli, tty, home, state, env
}

// Probe a link, a user prefix, two copies on different paths, two shared-folder markers and a gateway-only program.
func TestInstallChecklistFindsWithoutRunning(t *testing.T) {
	cli, tty, home, state, env := testInstallBatch(t, "1 2", "y")
	witness := filepath.Join(home, "started")
	script := "#!/bin/sh\ntouch '" + witness + "'\n"
	program := filepath.Join(home, ".local/share/claude/versions/2.1.40")
	testInstallFile(t, program, script, 0o700)
	bin := filepath.Join(home, ".local/bin")
	testInstallFile(t, filepath.Join(bin, "grok"), script, 0o700)
	if err := os.Symlink(program, filepath.Join(bin, "claude")); err != nil {
		t.Fatal(err)
	}
	testInstallFile(t, filepath.Join(bin, "opencode"), script, 0o700)
	testInstallFile(t, filepath.Join(home, ".npmrc"), "prefix = ~/npm\n", 0o600)
	testInstallFile(t, filepath.Join(home, "npm/bin/codex"), script, 0o700)
	env["PATH"] = filepath.Join(home, "path")
	env["CODEX_HOME"] = filepath.Join(home, "custom")
	testInstallFile(t, filepath.Join(home, "path/codex"), script, 0o700)
	testInstallFile(t, filepath.Join(home, ".gemini/settings.json"), "{}", 0o600)
	if err := os.MkdirAll(filepath.Join(home, ".gemini/antigravity-cli"), 0o700); err != nil {
		t.Fatal(err)
	}
	cli.ingest.InstallHarnesses = append(cli.ingest.InstallHarnesses, "agy", "gemini")
	if exit := cli.main(t.Context(), []string{"ur", "install"}); exit != 0 {
		t.Fatalf("exit %d: %s", exit, cli.stderr)
	}
	text := tty.written.String()
	for _, want := range []string{"1 [x] claude", "2.1.40", "2 [x] codex", "~/path/codex, also at ~/npm/bin/codex", "3 [x] grok", "4 [ ] agy", "5 [ ] gemini", "ur gateway config opencode", "SKILL.md ·", "bytes · new", "Write these changes to 2 harnesses' files and seal them?", "trust ur's hooks in /hooks"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q: %.1000s", want, text)
		}
	}
	if strings.Count(text, "[y/N]") != 1 || strings.Index(text, "+++ b") > strings.Index(text, "[y/N]") {
		t.Fatal("preview did not precede exactly one question")
	}
	for _, p := range []string{witness, filepath.Join(home, ".codex"), filepath.Join(home, ".cursor")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("unexpected write to %s: %v", p, err)
		}
	}
	seals, bad, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || bad != 0 || len(seals) != 2 || seals[1].Files[0].Path != filepath.Join(home, "custom/config.toml") {
		t.Fatalf("wrong seals %v %d %v", seals, bad, err)
	}
	hashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{StateDirectory: state, Ingest: cli.ingest})
	if changed, err := hashes.Check(t.Context(), "codex", ""); err != nil || changed {
		t.Fatalf("custom config rejected: %v %v", changed, err)
	}
}

// Failure of a single plan leaves the others available, with no approval read for a dry run.
func TestInstallChecklistNoTerminalAndPartialFailure(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t)
	for _, name := range []string{"claude", "codex", "grok"} {
		testInstallFile(t, filepath.Join(home, ".local/bin", name), "", 0o700)
	}
	cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	run := func(args ...string) int { return cli.main(t.Context(), append([]string{"ur", "install"}, args...)) }
	if run() != 1 || !strings.Contains(tty.written.String(), "claude: ur install claude") || !strings.Contains(cli.stderr.(*bytes.Buffer).String(), "No terminal for the checklist: name the harnesses, or use --all --yes.\n") {
		t.Fatalf("missing checklist refusal: %s", cli.stderr)
	}
	if run("--all") != 1 || run("--all", "--dry-run") != 0 || run("codex", "--dry-run") != 0 {
		t.Fatalf("script status: %s", cli.stderr)
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Fatalf("unapproved state: %v %v", entries, err)
	}
	testInstallFile(t, filepath.Join(home, ".cursor/hooks.json"), "{", 0o600)
	if run("--all", "--yes") != 1 || !strings.Contains(tty.written.String(), "2 of 3 set up") || !strings.Contains(tty.written.String(), "left out") {
		t.Fatalf("partial result: %s", cli.stderr)
	}
	seals, _, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || len(seals) != 2 {
		t.Fatalf("successful seals: %v %v", seals, err)
	}
}

// Previously the first writer's changes in ~/.agents would invalidate the second approved skill preview.
func TestInstallChecklistSharedSkills(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t, "y")
	config := filepath.Join(home, ".codex/config.toml")
	testInstallFile(t, config, "# keep me\n", 0o600)
	if code := cli.main(t.Context(), []string{"ur", "install", "grok", "codex", "--diff"}); code != 0 {
		t.Fatalf("exit %d: %s", code, cli.stderr)
	}
	if !strings.Contains(tty.written.String(), "+++ b"+filepath.ToSlash(filepath.Join(home, ".agents/skills"))) || strings.Count(tty.written.String(), "[y/N]") != 1 {
		t.Fatal("expected one question and whole-file skill diffs")
	}
	if !strings.HasPrefix(string(readTestCodexInstallFile(t, config)), "# keep me\n") {
		t.Fatal("lost user comment")
	}
	seals, _, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || len(seals) != 2 {
		t.Fatalf("shared seals: %v %v", seals, err)
	}
	if code := cli.main(t.Context(), []string{"ur", "install", "codex", "grok"}); code != 0 || strings.Count(tty.written.String(), "[y/N]") != 1 {
		t.Fatalf("unchanged batch asked again: %s", cli.stderr)
	}
}

// Each recorded harness process blocks --yes. A dry run never acquires that approval.
func TestInstallChecklistAgentRefusal(t *testing.T) {
	cli, _, home, state, _ := testInstallBatch(t)
	table := sidecartest.NewFakeProcessTable(sidecartest.NewFakeClock(time.Unix(1, 0)))
	for _, name := range []string{"claude", "codex", "grok", "agy", "gemini", "copilot"} {
		harness := sidecartest.NewFakeHarness(table, 1, name, home, nil)
		process := table.Spawn(harness.Process().Identity.Pid, "ur")
		cli.updateHost.underHarness = func(_ context.Context, _ *urCli, settings *urUpdateSettings) (bool, error) {
			ancestors, err := sidecar.ProcessAncestors(table, process.Identity.Pid, settings.CallerAncestorDepthCount)
			return urUpdateHarnessNamed(ancestors, settings.HarnessProcessNames), err
		}
		if cli.main(t.Context(), []string{"ur", "install", "codex", "--yes"}) != 1 || cli.main(t.Context(), []string{"ur", "install", "codex", "--dry-run"}) != 0 {
			t.Fatalf("wrong caller admission for %s: %s", name, cli.stderr)
		}
	}
	if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
		t.Fatalf("an agent wrote state: %v %v", entries, err)
	}
}

// The conformance gate controls native files independently of the existing Cursor surface.
func TestInstallChecklistGrokNativeAndLinkedConfig(t *testing.T) {
	cli, _, home, state, env := testInstallBatch(t)
	env["GROK_HOME"] = filepath.Join(home, "grok-home")
	cli.installSettings.grokTui = true
	target := filepath.Join(home, "dotfiles/grok.toml")
	testInstallFile(t, target, "# keep\n", 0o640)
	if err := os.MkdirAll(env["GROK_HOME"], 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(env["GROK_HOME"], "config.toml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if code := cli.main(t.Context(), []string{"ur", "install", "grok", "--yes"}); code != 0 {
		t.Fatalf("exit %d: %s", code, cli.stderr)
	}
	if got, err := os.Readlink(link); err != nil || got != target {
		t.Fatalf("link replaced: %s %v", got, err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o640 || !strings.Contains(string(readTestCodexInstallFile(t, target)), "[mcp_servers.ur]") {
		t.Fatal("lost mode or server")
	}
	hooks := readTestCodexInstallFile(t, filepath.Join(env["GROK_HOME"], "hooks/ur.json"))
	if commands := strings.Count(string(hooks), "ur hook grok"); commands == 0 || strings.Count(string(hooks), "ur hook grok "+mcp.GrokHookTuiFlag) != commands {
		t.Fatalf("wrong native hook: %s", hooks)
	}
	if shared := string(readTestCodexInstallFile(t, filepath.Join(home, ".cursor/hooks.json"))); !strings.Contains(shared, "ur hook grok") || strings.Contains(shared, mcp.GrokHookTuiFlag) {
		t.Fatalf("the Agents Window's hooks name the TUI: %s", shared)
	}
	seals, _, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || len(seals) != 1 || len(seals[0].Files) != 4 {
		t.Fatalf("wrong files %v %v", seals, err)
	}
	hashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{StateDirectory: state, Ingest: cli.ingest})
	if changed, err := hashes.Check(t.Context(), "grok", ""); err != nil || changed {
		t.Fatalf("native config failed: %v %v", changed, err)
	}
}

// A failed first step preserves the lone command's status, and never enters installation.
func TestInstallChecklistSetupStopsOnLogin(t *testing.T) {
	cli, tty, _, _, _ := testInstallBatch(t)
	link := newTestUrInviteLink(t)
	cli.login = func(_ context.Context, c *urCli, invite *urLoginInvite) (string, func(), error) {
		if invite == nil || invite.link != link || c.instance != "test" {
			t.Fatalf("lost options %v %s", invite != nil, c.instance)
		}
		return "", nil, &urExitError{code: 7, err: errors.New("sign-in refused")}
	}
	code := cli.main(t.Context(), []string{"ur", "setup", "--invite", link, "--instance=test"})
	if code != 7 || strings.Contains(tty.written.String(), "Step 2") || !strings.Contains(cli.stderr.(*bytes.Buffer).String(), "ur doctor") {
		t.Fatalf("setup status %d: %s %s", code, tty.written.String(), cli.stderr)
	}
}

// A stable in-project link is written through its target. Swapping that link after the preview still refuses.
func TestInstallChecklistProjectLink(t *testing.T) {
	cli, _, _, _, _ := testInstallBatch(t, "y")
	project := syncedTestDirectory(t)
	cli.cwd = func() (string, error) { return project, nil }
	target := filepath.Join(project, "settings")
	testInstallFile(t, target, "# retained\n", 0o640)
	dir := filepath.Join(project, ".codex")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "config.toml")
	if err := os.Symlink("../settings", link); err != nil {
		t.Fatal(err)
	}
	if code := cli.main(t.Context(), []string{"ur", "install", "codex", "--project"}); code != 0 {
		t.Fatalf("exit %d: %s", code, cli.stderr)
	}
	if got, err := os.Readlink(link); err != nil || got != "../settings" {
		t.Fatalf("lost project link: %s %v", got, err)
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o640 || !strings.Contains(string(readTestCodexInstallFile(t, target)), "[mcp_servers.ur]") {
		t.Fatal("lost project mode or server")
	}
}

// Login uses its real enrollment and token disposal. No harness is a successful second step.
func TestInstallChecklistSetupThroughLogin(t *testing.T) {
	cli, tty, home, _, _ := testInstallBatch(t)
	testInstallFile(t, filepath.Join(home, ".local/bin/opencode"), "", 0o700)
	target := &testUrDaemonTarget{}
	daemon := startTestControlDaemon(t, target, nil)
	cli.socketPath = func(string) (string, error) { return daemon.socketPath, nil }
	dropped := false
	cli.login = func(context.Context, *urCli, *urLoginInvite) (string, func(), error) {
		return "ur-authkey-synthetic", func() { dropped = true }, nil
	}
	if code := cli.main(t.Context(), []string{"ur", "setup"}); code != 0 || !dropped || len(target.authKeys) != 1 {
		t.Fatalf("setup exit %d: %s", code, cli.stderr)
	}
	for _, want := range []string{"Step 1 of 2: ur login", "Step 2 of 2: ur install", "No harness this release sets up was found.", "ur gateway config opencode"} {
		if !strings.Contains(tty.written.String(), want) {
			t.Fatalf("missing %s in %s", want, tty.written.String())
		}
	}
	if code := cli.main(t.Context(), []string{"ur", "setup", "--yes"}); code != urExitUsage {
		t.Fatalf("setup accepted install options: %d", code)
	}
}

// A single set of disclosures and one approval serve the two compatible gateway installs.
func TestInstallChecklistGateway(t *testing.T) {
	ack := sidecar.HarnessDisclosureAcknowledgment
	world := newTestUrGatewayWorld(t, ack, ack, ack, "y")
	world.daemon.settings.Harness = testClaudeGatewayCatalog().settings.Harness
	world.daemon.settings.Harness["codex"] = map[string]string{"model": "chutes-kimi-k3-tee-high"}
	world.cli.ingest.ModelCalls = false
	if code := world.run("install", "grok", "codex", "claude", "--gateway"); code != 0 {
		t.Fatalf("gateway exit %d: %s", code, world.stderr)
	}
	if !strings.Contains(world.stdout.String(), "grok: no --gateway") || strings.Count(world.ttyText(), "Write these changes") != 1 {
		t.Fatalf("gateway checklist: %s", world.ttyText())
	}
	if code := world.run("install", "codex", "claude", "--gateway", "--dry-run"); code != 0 {
		t.Fatalf("dry run: %s", world.stderr)
	}
	world.daemon.stateLock.Lock()
	defer world.daemon.stateLock.Unlock()
	if len(world.daemon.acks) != 3 || world.daemon.made != 2 || len(world.daemon.revoked) != 0 {
		t.Fatalf("gateway effects %d %v %v", world.daemon.made, world.daemon.acks, world.daemon.revoked)
	}
}

// Neither a refusal nor a blank checklist answer that selects no rows can write a file.
func TestInstallChecklistDecline(t *testing.T) {
	for _, answers := range [][]string{{"0"}, {"1", ""}, {"1", "n"}} {
		cli, _, home, state, _ := testInstallBatch(t, answers...)
		testInstallFile(t, filepath.Join(home, ".local/bin/codex"), "", 0o700)
		if code := cli.main(t.Context(), []string{"ur", "install"}); code != 0 {
			t.Fatalf("exit %d: %s", code, cli.stderr)
		}
		if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
			t.Fatal("a decline wrote a seal")
		}
		if _, err := os.Stat(filepath.Join(home, ".codex")); !os.IsNotExist(err) {
			t.Fatal("a decline wrote a harness file")
		}
	}
}

// Gateway preparation makes grants. Neither a headless preview nor an unapproved change may reach it.
func TestInstallChecklistHeadlessGateway(t *testing.T) {
	world := newTestUrGatewayWorld(t)
	world.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	world.cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	if world.run("install", "codex", "--gateway") != urExitFailed || world.run("install", "codex", "--gateway", "--dry-run") != urExitOk {
		t.Fatalf("headless gateway: %s", world.stderr)
	}
	world.daemon.stateLock.Lock()
	defer world.daemon.stateLock.Unlock()
	if world.daemon.made != 0 || len(world.daemon.sets) != 0 || len(world.daemon.acks) != 0 || len(world.runner.ran()) != 0 || !strings.Contains(world.stdout.String(), "No grant was made") {
		t.Fatal("preview or refused gateway changed the daemon")
	}
}

// The first project writer creates the shared directories. The second joins those exact directories.
func TestInstallChecklistSharedProject(t *testing.T) {
	cli, _, _, state, _ := testInstallBatch(t, "y")
	project := syncedTestDirectory(t)
	cli.cwd = func() (string, error) { return project, nil }
	if code := cli.main(t.Context(), []string{"ur", "install", "claude", "codex", "grok", "--project"}); code != 0 {
		t.Fatalf("shared project %d: %s", code, cli.stderr)
	}
	seals, _, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || len(seals) != 3 {
		t.Fatalf("wrong project seals: %v %v", seals, err)
	}
}
