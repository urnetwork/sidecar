// Tests Codex user and project installs through CLI dispatch, terminal consent and the existing sealed writer.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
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
	checkTestCodexProtectedSeal(t, &seal, configPath, hooksPath)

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
		hooksPath := filepath.Join(project, ".codex", "hooks.json")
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
			{path: hooksPath, text: "/opt/ur/bin/ur hook codex --instance test"},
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
		checkTestCodexProtectedSeal(t, seal, configPath, hooksPath)
	}
}

// Checks which Codex files contribute to the seal. The skill and .ur stay ordinary files.
func checkTestCodexProtectedSeal(t *testing.T, seal *mcp.HarnessSeal, configPath, hooksPath string) {
	t.Helper()
	paths := []string{configPath, hooksPath}
	if len(seal.Files) != len(paths) {
		t.Fatalf("seal has %d files, want %d protected config files", len(seal.Files), len(paths))
	}
	for i, path := range paths {
		if file := seal.Files[i]; file == nil || file.Path != path {
			t.Errorf("seal file %d is %+v, want %q", i, file, path)
		}
	}
}

// Refuses a project file or ancestor that resolves outside the project before showing any preview.
func TestInstallCodexProjectRefusesOutsidePaths(t *testing.T) {
	for _, test := range []struct {
		entry   string
		command string
		target  string
	}{
		{entry: ".codex", command: "install", target: "."},
		{entry: ".ur", command: "install-harness", target: "config.toml"},
	} {
		home, project, state, outside := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
		configPath := filepath.Join(outside, "config.toml")
		config := []byte("model = \"outside-fixture\"\n")
		if err := os.WriteFile(configPath, config, 0o600); err != nil {
			t.Fatal(err)
		}
		target, err := filepath.Rel(project, filepath.Join(outside, test.target))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(project, test.entry)); err != nil {
			t.Fatal(err)
		}
		cli, tty := newTestCodexInstallCli(t, home, state, "yes")
		cli.cwd = func() (string, error) { return project, nil }
		cli.openTty = func() (urTty, error) {
			t.Error("an outside path reached confirmation")
			return nil, errors.New("unexpected confirmation")
		}
		args := []string{"ur", "--instance=test", test.command, "codex", "--project"}
		if exit := cli.main(t.Context(), args); exit != urExitFailed || tty.written.Len() != 0 {
			t.Errorf("%s was not refused before preview: exit %d, output %s", test.entry, exit, tty.written.String())
		}
		if !bytes.Equal(readTestCodexInstallFile(t, configPath), config) {
			t.Errorf("%s changed the outside fixture", test.entry)
		}
		entries, err := os.ReadDir(state)
		if err != nil || len(entries) != 0 {
			t.Errorf("%s added installer state: %v %v", test.entry, entries, err)
		}
	}
}

// A project, its skills directory or .ur changed at consent must stop all of the planned writes. A link already in a
// skill's path is refused before consent (TestInstallCodexProjectRefusesLinkedSkillsDirectory), so the skills
// directory is a real one at the preview and becomes a link only after it.
func TestInstallCodexProjectRejectsChangedScope(t *testing.T) {
	for _, which := range []string{"root", "directory", "project file"} {
		home, state, scratch := t.TempDir(), t.TempDir(), t.TempDir()
		project := filepath.Join(scratch, "project")
		parked := filepath.Join(scratch, "parked")
		outside := filepath.Join(scratch, "outside")
		for _, directory := range []string{
			project, outside, filepath.Join(project, ".agents"), filepath.Join(project, "other-skills"),
		} {
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"first-project", "other-project"} {
			if err := os.WriteFile(filepath.Join(project, name), []byte("# fixture\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("first-project", filepath.Join(project, ".ur")); err != nil {
			t.Fatal(err)
		}

		original := project
		command := "install"
		if which == "root" {
			original = parked
			command = "install-harness"
		}
		cli, tty := newTestCodexInstallCli(t, home, state, "yes")
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		cli.cwd = func() (string, error) { return project, nil }
		cli.openTty = func() (urTty, error) {
			switch which {
			case "root":
				if err := os.Rename(project, parked); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, project); err != nil {
					t.Fatal(err)
				}
			case "directory":
				// the empty skills directory the preview saw, replaced by a link
				changeTestCodexProjectLink(t, filepath.Join(project, ".agents"), "other-skills")
			case "project file":
				changeTestCodexProjectLink(t, filepath.Join(project, ".ur"), "other-project")
			}
			return tty, nil
		}
		args := []string{"ur", "--instance=test", command, "codex", "--project"}
		if exit := cli.main(t.Context(), args); exit != urExitFailed ||
			!strings.Contains(stderr.String(), "changed during install") {
			t.Errorf("%s replacement returned exit %d: %s", which, exit, stderr)
		}
		if !strings.Contains(tty.written.String(), "[y/N]") {
			t.Errorf("%s replacement did not exercise the confirmation boundary", which)
		}
		if _, err := os.Stat(filepath.Join(original, ".codex")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s replacement allowed an earlier project write: %v", which, err)
		}
		for _, directory := range []string{
			filepath.Join(original, ".agents"), filepath.Join(original, "other-skills"), outside, home, state,
		} {
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 0 {
				t.Errorf("%s replacement wrote to %s: %v, %v", which, directory, entries, err)
			}
		}
	}
}

// A project whose skills directory is a link, even one inside the project, is refused before consent: an edit through
// it would land outside the directory the preview names (the skill path rule, harness_install_skill.go). Nothing is
// written, the link's target included.
func TestInstallCodexProjectRefusesLinkedSkillsDirectory(t *testing.T) {
	home, state, project := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(project, "skills-elsewhere"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("skills-elsewhere", filepath.Join(project, ".agents")); err != nil {
		t.Fatal(err)
	}
	cli, tty := newTestCodexInstallCli(t, home, state, "yes")
	stderr := &bytes.Buffer{}
	cli.stderr = stderr
	cli.cwd = func() (string, error) { return project, nil }
	if exit := cli.main(t.Context(), []string{"ur", "--instance=test", "install", "codex", "--project"}); exit != urExitFailed ||
		!strings.Contains(stderr.String(), "refusing a link or unexpected file at .agents") {
		t.Fatalf("a linked skills directory returned exit %d: %s", exit, stderr)
	}
	if strings.Contains(tty.written.String(), "[y/N]") {
		t.Error("a linked skills directory reached the confirmation")
	}
	for _, directory := range []string{filepath.Join(project, "skills-elsewhere"), home, state} {
		if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
			t.Errorf("the refused install wrote to %s: %v, %v", directory, entries, err)
		}
	}
	if _, err := os.Stat(filepath.Join(project, ".codex")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused install wrote the project's config: %v", err)
	}
}

// Keeps stable relative links and replans an ordinary edit within the approved project directory.
func TestInstallCodexProjectKeepsStableInTreeAliases(t *testing.T) {
	home, project, state := t.TempDir(), t.TempDir(), t.TempDir()
	codex := filepath.Join(project, "codex-settings")
	if err := os.Mkdir(codex, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("codex-settings", filepath.Join(project, ".codex")); err != nil {
		t.Fatal(err)
	}
	projectConfig := []byte("agent = \"existing-agent\"\n")
	if err := os.WriteFile(filepath.Join(project, "project-settings"), projectConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("project-settings", filepath.Join(project, ".ur")); err != nil {
		t.Fatal(err)
	}
	cli, tty := newTestCodexInstallCli(t, home, state, "yes")
	cli.cwd = func() (string, error) { return project, nil }
	configPath := filepath.Join(codex, "config.toml")
	userEdit := []byte("model = \"edited-at-confirmation\"\n")
	cli.openTty = func() (urTty, error) {
		if err := os.WriteFile(configPath, userEdit, 0o600); err != nil {
			t.Fatal(err)
		}
		return tty, nil
	}
	args := []string{"ur", "--instance=test", "install", "codex", "--project"}
	if exit := cli.main(t.Context(), args); exit != urExitOk {
		t.Fatalf("stable in-project aliases failed: %s", cli.stderr)
	}
	config := readTestCodexInstallFile(t, configPath)
	if !bytes.Contains(config, userEdit) || !bytes.Contains(config, []byte("[mcp_servers.ur]")) {
		t.Errorf("the replan did not preserve the in-project edit: %s", config)
	}
	if target, err := os.Readlink(filepath.Join(project, ".codex")); err != nil || target != "codex-settings" {
		t.Errorf("the project's config directory alias changed: %s (%v)", target, err)
	}
	if target, err := os.Readlink(filepath.Join(project, ".ur")); err != nil || target != "project-settings" {
		t.Errorf("the project's .ur alias changed: %s (%v)", target, err)
	}
	if !bytes.Equal(readTestCodexInstallFile(t, filepath.Join(project, ".ur")), projectConfig) {
		t.Error("the project settings reached by the stable alias changed")
	}
}

// Retargets a link in a test-owned project between preview and write.
func changeTestCodexProjectLink(t *testing.T, path string, target string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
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

// Gemini CLI is registered but not in this release (QD-1589): `ur install gemini`, `ur install-harness gemini` and
// `ur install gemini --project` are refused, naming why, before a daemon or the terminal is asked and with nothing
// written. On a list that holds gemini, as a live conformance run's build does, `ur install gemini` shows the diff of
// ~/.gemini/settings.json with the trust line and the mail line naming Google's models, a no writes nothing, and
// --project is refused, naming the user form (QD-1594).
func TestGeminiUnreleased(t *testing.T) {
	for _, args := range [][]string{{"install", "gemini"}, {"install-harness", "gemini"}, {"install", "gemini", "--project"}} {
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
		if !strings.Contains(stderr.String(), "not in this release") || !strings.Contains(stderr.String(), "Gemini CLI") {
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
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "gemini")
	if exit := cli.main(t.Context(), []string{"ur", "--instance=test", "install", "gemini"}); exit != urExitOk {
		t.Fatalf("on the list, the install exited %d: %s", exit, tty.written.String())
	}
	log := tty.written.String()
	diffAt := strings.Index(log, "+++ b"+filepath.ToSlash(filepath.Join(home, ".gemini", "settings.json")))
	if diffAt < 0 || !strings.Contains(log, "folder you trust") || !strings.Contains(log, "Gemini CLI reads the mail") ||
		!strings.Contains(log, "Google's models") || !strings.Contains(log, `"BeforeTool"`) {
		t.Errorf("on the list, the install's log:\n%s", log)
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini")); !os.IsNotExist(err) {
		t.Errorf("a no wrote the settings: %v", err)
	}

	project := t.TempDir()
	cli, _ = newTestCodexInstallCli(t, home, state)
	stderr := &bytes.Buffer{}
	cli.stderr = stderr
	cli.cwd = func() (string, error) { return project, nil }
	cli.ingest.InstallHarnesses = append(slices.Clone(cli.ingest.InstallHarnesses), "gemini")
	if exit := cli.main(t.Context(), []string{"ur", "--instance=test", "install", "gemini", "--project"}); exit != urExitFailed ||
		!strings.Contains(stderr.String(), "ur install gemini` without --project") {
		t.Errorf("on the list, --project exited %d: %s", exit, stderr)
	}
	if entries, err := os.ReadDir(project); err != nil || len(entries) != 0 {
		t.Errorf("the refused project install left %v %v", entries, err)
	}
}
