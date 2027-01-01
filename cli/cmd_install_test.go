// ur install (MCP-M3-16; owner decision 818 (a)): the diff is shown before anything is written, nothing is written
// unless the person confirms on the terminal, and a second run with nothing to change asks nothing; Codex's user and
// project installs through the command's dispatch, terminal consent and the sealed writer; a harness not in this
// release refused; and the command's earlier names, with ur uninstall's, unknown commands that write nothing.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

// The command's earlier names (owner decision 818 (a)) are unknown commands as any other name is: no alias and no hint,
// the usage exit and the same one line, and nothing read, asked or written.
func TestOldInstallNamesAreUnknown(t *testing.T) {
	other, _, otherStderr := newTestUrCli("")
	if exit := other.main(t.Context(), []string{"ur", "--instance=test", "no-such-command"}); exit != urExitUsage {
		t.Fatalf("an unknown command exited %d: %s", exit, otherStderr)
	}
	for _, args := range [][]string{{"install-harness", "claude"}, {"uninstall-harness", "codex"}, {"install-harness", "codex", "--gateway"}} {
		home, state := t.TempDir(), t.TempDir()
		cli, tty := newTestCodexInstallCli(t, home, state, "yes")
		stderr := &bytes.Buffer{}
		cli.stderr = stderr
		cli.stateDirectory = func(string) (string, error) {
			t.Errorf("%v opened installation state", args)
			return "", errors.New("unexpected state read")
		}
		cli.socketPath = func(string) (string, error) {
			t.Errorf("%v looked for a daemon", args)
			return "", errors.New("unexpected daemon lookup")
		}
		cli.openTty = func() (urTty, error) {
			t.Errorf("%v asked the terminal", args)
			return nil, errors.New("unexpected confirmation")
		}
		if exit := cli.main(t.Context(), append([]string{"ur", "--instance=test"}, args...)); exit != urExitUsage {
			t.Errorf("%v exited %d, as no unknown command does: %s", args, exit, stderr)
		}
		if want := strings.ReplaceAll(otherStderr.String(), "no-such-command", args[0]); stderr.String() != want {
			t.Errorf("%v said %q, where an unknown command says %q", args, stderr, want)
		}
		if tty.written.Len() != 0 {
			t.Errorf("%v wrote to the terminal: %s", args, tty.written.String())
		}
		for _, directory := range []string{home, state} {
			if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
				t.Errorf("%v wrote to %s: %v, %v", args, directory, entries, err)
			}
		}
	}
}

// Shows the command's two forms, the plain install and the gateway's, and refuses any other before loading
// installation state.
func TestInstallCodexUsage(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		exit int
	}{
		{name: "help", args: []string{"--help"}, exit: urExitOk},
		{name: "unknown option", args: []string{"--unknown"}, exit: urExitUsage},
		{name: "project gateway", args: []string{"codex", "--project", "--gateway"}, exit: urExitUsage},
		{name: "default without gateway", args: []string{"codex", "--default"}, exit: urExitUsage},
		{name: "cloud key file with gateway", args: []string{"codex", "--gateway", "--cloud-key-file=/run/ur/authkey"}, exit: urExitUsage},
		{name: "project gateway set", args: []string{"--project", "--gateway"}, exit: urExitUsage},
		{name: "missing agent", args: []string{"codex", "--agent"}, exit: urExitUsage},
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
		usage := strings.Join(strings.Fields(stdout.String()+stderr.String()), " ")
		if !strings.Contains(usage, "ur install [<harness>...] [--all] [--yes] [--dry-run] [--diff] [--agent=<name>] [--project]") ||
			!strings.Contains(usage, "ur install [<harness>...] --gateway [--default]") {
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
		entry  string
		target string
	}{
		{entry: ".codex", target: "."},
		{entry: ".ur", target: "config.toml"},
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
		args := []string{"ur", "--instance=test", "install", "codex", "--project"}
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
		if which == "root" {
			original = parked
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
		args := []string{"ur", "--instance=test", "install", "codex", "--project"}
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

// Gemini CLI is registered but not in this release (QD-1589): `ur install gemini`, with --agent and with --project, is
// refused, naming why, before a daemon or the terminal is asked and with nothing written. On a list that holds gemini,
// as a live conformance run's build does, `ur install gemini` shows the diff of ~/.gemini/settings.json with the trust
// line and the mail line naming Google's models, a no writes nothing, and --project is refused, naming the user form
// (QD-1594).
func TestGeminiUnreleased(t *testing.T) {
	for _, args := range [][]string{{"install", "gemini"}, {"install", "gemini", "--agent=example-agent"}, {"install", "gemini", "--project"}} {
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
	if diffAt < 0 || !strings.Contains(log, "folder you trust") || !strings.Contains(log, `"BeforeTool"`) {
		t.Errorf("on the list, the install's log:\n%s", log)
	}
	// Google's line after the diff and above the question (FL-7)
	testInstallWhoReadsOrder(t, "gemini", log)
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

// A ur whose install writes under home and state, as /opt/ur/bin/ur, its output and the terminal's one log, with model
// calls off: what the exporter adds is newTestTelemetryInstallCli's.
func newTestInstallHarnessCli(t *testing.T, home string, state string, answers ...string) (*urCli, *testTty) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the install names POSIX paths")
	}
	executable, homeDirectory, environment := urHarnessExecutable, urHarnessHome, urExporterEnvironment
	t.Cleanup(func() {
		urHarnessExecutable, urHarnessHome, urExporterEnvironment = executable, homeDirectory, environment
	})
	urExporterEnvironment = func() map[string]string { return nil }
	urHarnessExecutable = func() (string, error) { return "/opt/ur/bin/ur", nil }
	urHarnessHome = func() (string, error) { return home, nil }
	cli, _, _ := newTestUrCli(filepath.Join(shortTestDirectory(t), "none"))
	tty := &testTty{lines: answers}
	cli.openTty = func() (urTty, error) { return tty, nil }
	ingest := *cli.ingest
	ingest.ModelCalls = false
	cli.ingest = &ingest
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
	if code := cli.main(context.Background(), []string{"ur", "install", "grok"}); code != urExitOk {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "grok"}); code != urExitOk {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "grok"}); code != urExitOk {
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
	args := []string{"ur", "install", "claude", "--instance", "test"}
	sealPath := filepath.Join(state, "harness", "claude.json")
	mcpPath := filepath.Join(home, ".claude.json")
	skillPath := filepath.Join(home, ".claude", "skills", sidecar.SkillName, "SKILL.md")
	cli, tty := newCli("n")
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("declined install exited %d", code)
	}
	log := tty.written.String()
	preview := strings.Index(log, "/opt/ur/bin/ur hook claude --instance test")
	disclosure := strings.Index(log, "Anthropic reads what Claude Code reads through ur")
	question := strings.Index(log, "write these changes to claude's files")
	if preview < 0 || disclosure < preview || question < disclosure || !strings.Contains(log, "nothing written") {
		t.Fatalf("the preview, disclosure, or consent did not appear in order:\n%s", log)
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
	if ur := entry.McpServers["ur"]; ur.Type != "stdio" || ur.Command != command[0] || !slices.Equal(ur.Args, []string{"mcp", "--harness", "claude", "--agent", "claude", "--instance", "test"}) {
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
	if code := cli.main(t.Context(), []string{"ur", "install", "claude-code"}); code != urExitFailed || !strings.Contains(diagnostic.String(), `no such harness: "claude-code"`) {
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
	args := []string{"ur", "install", "grok", "--instance", "test"}
	mcpPath := filepath.Join(home, ".cursor", "mcp.json")
	hookPath := filepath.Join(home, ".cursor", "hooks.json")
	skillPath := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	sealPath := filepath.Join(state, "harness", "grok.json")
	cli, tty := newCli("n")
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("declined Grok install exited %d", code)
	}
	log := tty.written.String()
	preview := strings.Index(log, "/opt/ur/bin/ur hook grok --instance test")
	disclosure := strings.Index(log, "SpaceXSI, and for another company's model, that company, reads what Grok Build reads through ur")
	question := strings.Index(log, "write these changes to grok's files")
	if preview < 0 || disclosure < preview || question < disclosure || !strings.Contains(log, "nothing written") {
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
		if code := cli.main(t.Context(), []string{"ur", "install", harness}); code != urExitFailed ||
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
	args := []string{"ur", "install", "claude", "--project", "--cloud-key-file=/run/ur/authkey"}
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
	if code := cli.main(context.Background(), []string{"ur", "install", "claude", "--cloud-key-file=/run/ur/authkey"}); code != urExitFailed {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); code != urExitOk {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "codex"}); code != urExitOk {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); code != urExitOk {
		t.Fatalf("the re-install: exit %d", code)
	}
	if !strings.Contains(tty.written.String(), "nothing to change") || strings.Contains(tty.written.String(), "write these changes") {
		t.Errorf("the re-install:\n%s", tty.written.String())
	}
	again, err := mcp.ReadHarnessTelemetry(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || *again != *pair {
		t.Errorf("the re-install changed the pair: %v", err)
	}

	// the pair stays while a harness uses it, and goes with the last one
	for _, step := range []struct {
		harness string
		kept    bool
	}{{"codex", true}, {"claude", false}} {
		cli, tty = newTestTelemetryInstallCli(t, home, state, none, 41299, "y")
		if code := cli.main(context.Background(), []string{"ur", "uninstall", step.harness}); code != urExitOk {
			t.Fatalf("uninstall %s: exit %d:\n%s", step.harness, code, tty.written.String())
		}
		if _, err := os.Lstat(mcp.HarnessTelemetryPath(state)); (err == nil) != step.kept {
			t.Errorf("after the uninstall of %s the pair is there: %v", step.harness, err)
		}
	}
}

// Grok Build's Cursor setup documents no exporter, so its install says so and draws no pair; a project install takes no
// token, since its files are committed; and with model calls off no install writes exporter settings.
func TestInstallHarnessTelemetryOnlyWhereItCan(t *testing.T) {
	none := filepath.Join(shortTestDirectory(t), "none")

	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestTelemetryInstallCli(t, home, state, none, 41235, "y")
	if code := cli.main(context.Background(), []string{"ur", "install", "grok"}); code != urExitOk {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "claude", "--project"}); code != urExitOk {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); code != urExitOk {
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

// A person's own telemetry stays, whether Claude Code's settings or the terminal's environment name it: the install
// writes everything else, draws no pair and says so. What an earlier install of ur wrote is no one's own.
func TestInstallHarnessKeepsThePersonsOwnTelemetry(t *testing.T) {
	none := filepath.Join(shortTestDirectory(t), "none")
	const theirs = `{"env": {"CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.example.com", "KEPT": "1"}}`
	for name, environment := range map[string]map[string]string{
		"the settings":    nil,
		"the environment": {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://collector.example.com"},
	} {
		home, state := t.TempDir(), t.TempDir()
		path := filepath.Join(home, ".claude", "settings.json")
		if environment == nil {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(theirs), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cli, tty := newTestTelemetryInstallCli(t, home, state, none, 41235, "y")
		urExporterEnvironment = func() map[string]string { return environment }
		if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); code != urExitOk {
			t.Fatalf("%s: exit %d:\n%s", name, code, tty.written.String())
		}
		settings, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(settings), "127.0.0.1") || !strings.Contains(string(settings), "hook claude") ||
			(environment == nil && !strings.Contains(string(settings), "https://collector.example.com")) {
			t.Errorf("%s: the installed settings:\n%s", name, settings)
		}
		if _, err := os.Stat(mcp.HarnessTelemetryPath(state)); !os.IsNotExist(err) {
			t.Errorf("%s: a pair was drawn: %v", name, err)
		}
		if !strings.Contains(tty.written.String(), mcp.HarnessTelemetryOwnNote) {
			t.Errorf("%s: the install doesn't say that model calls aren't recorded:\n%s", name, tty.written.String())
		}
	}
	pair := mcp.NewHarnessTelemetry(41235, bytes.Repeat([]byte{7}, 32))
	if mcp.HarnessExporterOwn(map[string]string{
		"CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_LOGS_EXPORTER": "otlp", "OTEL_EXPORTER_OTLP_ENDPOINT": pair.Endpoint(),
		"OTEL_EXPORTER_OTLP_HEADERS": "Authorization=" + pair.Authorization(),
	}) || mcp.HarnessExporterOwn(map[string]string{"OTEL_SERVICE_NAME": "example"}) {
		t.Error("an install's own settings, or no exporter's, read as the person's")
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
	if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); code != urExitFailed {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); code != urExitOk {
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
	if code := cli.main(context.Background(), []string{"ur", "install", "grok"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	if !testInstallHarnessFailClosed(t, home, state) {
		t.Fatal("a Team's record_required wrote the fail-open form")
	}
	log := tty.written.String()
	if !strings.Contains(log, "network "+team.String()+" requires recording, so a harness stops") || strings.Index(log, "requires recording") > strings.Index(log, "write these changes") {
		t.Errorf("the install's lines:\n%s", log)
	}

	home, state = t.TempDir(), t.TempDir()
	cli, tty = newTestInstallHarnessCli(t, home, state, "y")
	socket = startTestSettingsDaemon(t, &urNetworkSettings{NetworkId: other, Team: true, RecordCost: true}, &urNetworkSettings{NetworkId: team, Team: true, Unknown: true})
	cli.socketPath = func(instance string) (string, error) { return socket, nil }
	if code := cli.main(context.Background(), []string{"ur", "install", "grok"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	if testInstallHarnessFailClosed(t, home, state) {
		t.Fatal("no network requiring wrote the fail-closed form")
	}
	if !strings.Contains(tty.written.String(), "network "+team.String()+": this device can't read yet whether it requires recording") {
		t.Errorf("the install's lines:\n%s", tty.written.String())
	}
}

// With no daemon answering, the install reads no Team's record_required: the local flag alone writes the fail-closed
// form, as a personal network keeps it, and the install says what was not read.
func TestInstallHarnessWithNoDaemonKeepsTheLocalFlag(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestInstallHarnessCli(t, home, state, "y")
	if code := cli.main(context.Background(), []string{"ur", "install", "grok"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	if testInstallHarnessFailClosed(t, home, state) {
		t.Fatal("no daemon and no flag wrote the fail-closed form")
	}
	if !strings.Contains(tty.written.String(), "ur couldn't read whether your Team requires recording") {
		t.Errorf("the install's lines:\n%s", tty.written.String())
	}
	home, state = t.TempDir(), t.TempDir()
	cli, tty = newTestInstallHarnessCli(t, home, state, "y")
	if code := cli.main(context.Background(), []string{"ur", "install", "grok", "--record-required"}); code != urExitOk {
		t.Fatalf("exit %d:\n%s", code, tty.written.String())
	}
	if !testInstallHarnessFailClosed(t, home, state) {
		t.Fatal("--record-required wrote the fail-open form")
	}
}
