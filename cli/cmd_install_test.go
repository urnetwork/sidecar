// Tests Codex user and project installs through CLI dispatch, terminal consent and the existing sealed writer.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Shows the supported form and rejects other forms before loading installation state.
func TestInstallCodexUsage(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		exit int
	}{
		{name: "help", args: []string{"--help"}, exit: urExitOk},
		{name: "missing harness", exit: urExitUsage},
		{name: "other harness", args: []string{"claude"}, exit: urExitUsage},
		{name: "gateway", args: []string{"codex", "--gateway"}, exit: urExitUsage},
		{name: "project gateway", args: []string{"codex", "--project", "--gateway"}, exit: urExitUsage},
		{name: "project without harness", args: []string{"--project"}, exit: urExitUsage},
		{name: "agent flag", args: []string{"codex", "--agent=example-agent"}, exit: urExitUsage},
		{name: "extra argument", args: []string{"codex", "another"}, exit: urExitUsage},
	} {
		cli, stdout, stderr := newTestUrCli("")
		cli.stateDirectory = func(string) (string, error) {
			t.Errorf("%s opened installation state", test.name)
			return "", errors.New("unexpected state read")
		}
		cli.socketPath = func(string) (string, error) {
			t.Errorf("%s looked for a daemon", test.name)
			return "", errors.New("unexpected daemon lookup")
		}
		cli.openTty = func() (urTty, error) {
			t.Errorf("%s tried to confirm an install", test.name)
			return nil, errors.New("unexpected confirmation")
		}
		args := append([]string{"ur", "--instance=test", "install"}, test.args...)
		if exit := cli.main(t.Context(), args); exit != test.exit {
			t.Errorf("%s returned %d, want %d: %s", test.name, exit, test.exit, stderr)
		}
		if !strings.Contains(stdout.String()+stderr.String(), "ur install codex [--project]") {
			t.Errorf("%s did not show the supported usage: %s%s", test.name, stdout, stderr)
		}
	}
}

// A terminal refusal or an unavailable terminal leaves the Codex configuration and seal unwritten.
func TestInstallCodexRequiresTerminalConsent(t *testing.T) {
	for _, test := range []struct {
		name     string
		terminal bool
		exit     int
	}{
		{name: "declined", terminal: true, exit: urExitOk},
		{name: "no terminal", exit: urExitFailed},
	} {
		home, state := t.TempDir(), t.TempDir()
		cli, tty := newTestCodexInstallCli(t, home, state, "n")
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		cli.stdin = strings.NewReader("yes\n")
		if !test.terminal {
			cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
		}
		if exit := cli.main(t.Context(), []string{"ur", "install", "codex", "--instance=test"}); exit != test.exit {
			t.Errorf("%s returned %d, want %d: %s", test.name, exit, test.exit, cli.stderr)
		}
		if test.terminal {
			output := tty.written.String()
			if !strings.Contains(output, "nothing written") || strings.Count(output, "[y/N]") != 1 {
				t.Errorf("decline did not stop after one confirmation: %s", output)
			}
		} else if !strings.Contains(stderr.String(), errUrNoTty.Error()) {
			t.Errorf("missing terminal refusal: %s", stderr)
		}
		for _, path := range []string{
			filepath.Join(home, ".codex"),
			filepath.Join(home, ".agents"),
			filepath.Join(state, "harness"),
		} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s left an installation path %s: %v", test.name, path, err)
			}
		}
	}
}

// A confirmed install writes the Codex files and user seal, and an identical rerun leaves the files alone.
func TestInstallCodexWritesUserConfig(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	configPath := filepath.Join(home, ".codex", "config.toml")
	hooksPath := filepath.Join(home, ".codex", "hooks.json")
	skillPath := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	sealPath := filepath.Join(state, "harness", "codex.json")
	userConfig := []byte("model = \"user-model\"\n")
	if err := os.Mkdir(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, userConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	cli, tty := newTestCodexInstallCli(t, home, state, "yes")
	args := []string{"ur", "--instance", "test", "install", "codex"}
	if exit := cli.main(t.Context(), args); exit != urExitOk {
		t.Fatalf("install returned %d: %s", exit, cli.stderr)
	}
	output := tty.written.String()
	diffAt := strings.Index(output, "+++ b"+filepath.ToSlash(configPath))
	promptAt := strings.Index(output, "[y/N]")
	if diffAt < 0 || promptAt < diffAt || strings.Count(output, "[y/N]") != 1 {
		t.Errorf("expected the diff before one confirmation: %s", output)
	}
	config := readTestCodexInstallFile(t, configPath)
	if !bytes.Contains(config, userConfig) || !bytes.Contains(config, []byte("[mcp_servers.ur]")) {
		t.Errorf("install did not keep the user's model and add the MCP entry: %s", config)
	}
	hooks := readTestCodexInstallFile(t, hooksPath)
	if !bytes.Contains(hooks, []byte("/opt/ur/bin/ur hook codex --instance test")) {
		t.Errorf("install did not write the selected instance's Codex hooks: %s", hooks)
	}
	skill := readTestCodexInstallFile(t, skillPath)
	if len(skill) == 0 {
		t.Error("installed skill is empty")
	}
	sealed := readTestCodexInstallFile(t, sealPath)
	var seal mcp.HarnessSeal
	if err := json.Unmarshal(sealed, &seal); err != nil {
		t.Fatal(err)
	}
	if seal.Harness != "codex" || seal.Instance != "test" || seal.Home != home || seal.ProjectDirectory != "" ||
		seal.Gateway != nil || seal.ConfigSha256 == "" {
		t.Fatalf("expected a named instance's plain Codex user seal: %+v", seal)
	}

	tty.written.Reset()
	cli.openTty = func() (urTty, error) {
		t.Error("idempotent install tried to confirm again")
		return nil, errors.New("unexpected confirmation")
	}
	if exit := cli.main(t.Context(), args); exit != urExitOk {
		t.Fatalf("rerun returned %d: %s", exit, cli.stderr)
	}
	if !strings.Contains(tty.written.String(), "nothing to change") {
		t.Errorf("missing idempotent result: %s", tty.written.String())
	}
	for _, file := range []struct {
		path    string
		content []byte
	}{
		{path: configPath, content: config},
		{path: hooksPath, content: hooks},
		{path: skillPath, content: skill},
		{path: sealPath, content: sealed},
	} {
		if !bytes.Equal(readTestCodexInstallFile(t, file.path), file.content) {
			t.Errorf("rerun changed %s", file.path)
		}
	}
}

// A project install requires a confirmation from the controlling terminal before writing any files.
func TestInstallCodexProjectRequiresTerminalConsent(t *testing.T) {
	for _, test := range []struct {
		name     string
		terminal bool
		exit     int
	}{
		{name: "declined", terminal: true, exit: urExitOk},
		{name: "no terminal", exit: urExitFailed},
	} {
		home, project, state := t.TempDir(), t.TempDir(), t.TempDir()
		cli, tty := newTestCodexInstallCli(t, home, state, "n")
		cli.cwd = func() (string, error) { return project, nil }
		cli.stdin = strings.NewReader("yes\n")
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		if !test.terminal {
			cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
		}
		args := []string{"ur", "--instance=test", "install", "codex", "--project"}
		if exit := cli.main(t.Context(), args); exit != test.exit {
			t.Errorf("%s returned %d, want %d: %s", test.name, exit, test.exit, stderr)
		}
		if test.terminal {
			output := tty.written.String()
			if !strings.Contains(output, "nothing written") || strings.Count(output, "[y/N]") != 1 {
				t.Errorf("decline did not stop after one confirmation: %s", output)
			}
		} else if !strings.Contains(stderr.String(), errUrNoTty.Error()) {
			t.Errorf("missing terminal refusal: %s", stderr)
		}
		for _, directory := range []string{home, project, state} {
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 0 {
				t.Errorf("%s wrote to %s: %v, %v", test.name, directory, entries, err)
			}
		}
	}
}

// The working directory receives the Codex files and its own seal, while a person's config and project settings stay.
func TestInstallCodexWritesProjectConfig(t *testing.T) {
	for _, existingProjectFile := range []bool{false, true} {
		home, project, state := t.TempDir(), t.TempDir(), t.TempDir()
		userConfigPath := filepath.Join(home, ".codex", "config.toml")
		userConfig := []byte("model = \"user-model\"\n")
		if err := os.Mkdir(filepath.Dir(userConfigPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(userConfigPath, userConfig, 0o600); err != nil {
			t.Fatal(err)
		}
		projectFilePath := filepath.Join(project, ".ur")
		projectBefore := []byte("agent = \"project-agent\"\n")
		if existingProjectFile {
			if err := os.WriteFile(projectFilePath, projectBefore, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		cli, tty := newTestCodexInstallCli(t, home, state, "yes")
		cli.cwd = func() (string, error) { return project, nil }
		args := []string{"ur", "install", "codex", "--project", "--instance=test"}
		if exit := cli.main(t.Context(), args); exit != urExitOk {
			t.Fatalf("project install returned %d: %s", exit, cli.stderr)
		}
		configPath := filepath.Join(project, ".codex", "config.toml")
		output := tty.written.String()
		diffAt := strings.Index(output, "+++ b"+filepath.ToSlash(configPath))
		promptAt := strings.Index(output, "[y/N]")
		if diffAt < 0 || promptAt < diffAt || strings.Count(output, "[y/N]") != 1 {
			t.Errorf("expected the project's diff before one confirmation: %s", output)
		}
		for _, file := range []struct {
			path string
			text string
		}{
			{path: configPath, text: "[mcp_servers.ur]"},
			{path: filepath.Join(project, ".codex", "hooks.json"), text: "/opt/ur/bin/ur hook codex --instance test"},
			{
				path: filepath.Join(project, ".agents", "skills", sidecar.SkillName, "SKILL.md"),
				text: "name: " + sidecar.SkillName,
			},
		} {
			if !bytes.Contains(readTestCodexInstallFile(t, file.path), []byte(file.text)) {
				t.Errorf("%s did not contain %q", file.path, file.text)
			}
		}
		projectAfter := readTestCodexInstallFile(t, projectFilePath)
		if existingProjectFile {
			if !bytes.Equal(projectAfter, projectBefore) {
				t.Errorf("install changed the existing .ur: %s", projectAfter)
			}
		} else if scope, err := sidecar.ParseSidecarProject(projectAfter); err != nil || scope.Agent != "" {
			t.Errorf("unexpected new project settings: %s (%v)", projectAfter, err)
		}
		if !bytes.Equal(readTestCodexInstallFile(t, userConfigPath), userConfig) {
			t.Error("project install changed the user's config")
		}
		for _, path := range []string{filepath.Join(home, ".codex", "hooks.json"), filepath.Join(home, ".agents")} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("project install wrote a user path %s: %v", path, err)
			}
		}
		seals, unreadable, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
		if err != nil || unreadable != 0 || len(seals) != 1 {
			t.Fatalf("expected one readable project seal: %v, unreadable %d, %v", seals, unreadable, err)
		}
		seal := seals[0]
		if seal.ProjectDirectory != project || seal.Home != "" || seal.Harness != "codex" ||
			seal.Instance != "test" || seal.Gateway != nil || seal.ConfigSha256 == "" {
			t.Errorf("expected a named instance's plain Codex project seal: %+v", seal)
		}
	}
}

// Uses the stock terminal fixture and answers the existing daemon settings lookup locally.
func newTestCodexInstallCli(t *testing.T, home string, state string, answers ...string) (*urCli, *testTty) {
	t.Helper()
	cli, tty := newTestInstallHarnessCli(t, home, state, answers...)
	cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		return nil, os.ErrNotExist
	}
	cli.spawnDaemon = func([]string) error {
		t.Error("install tried to start a daemon")
		return errors.New("unexpected daemon spawn")
	}
	return cli, tty
}

// Reads an installed file in the test home or state directory.
func readTestCodexInstallFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return content
}
