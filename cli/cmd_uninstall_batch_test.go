// Real dispatcher, private fixture homes, and the recorded adapters, including the three
// still awaiting live conformance. No installed programs or ambient settings are used.
package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Capture all file names and bytes. Even the appearance of an unexpected private file is a change.
func testUninstallSnapshot(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files[path] = string(content)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// All six scopes are listed even after their executables disappeared. The last peer retires
// the shared skills. Existing settings and the person's edited skill keep their exact bytes.
func TestUninstallChecklistSix(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t, "", "yes")
	names := []string{"claude", "codex", "grok", "agy", "gemini", "copilot"}
	cli.ingest.InstallHarnesses = names
	original := map[string]string{
		".claude.json":                   "{ \"mcpServers\":{\"other\":{\"command\":\"keep\"}} }\n",
		".claude/settings.json":          "{\"personal\":true}\n",
		".codex/config.toml":             "# keep this comment\nmodel = \"personal\"\n",
		".cursor/hooks.json":             "{\"version\":1}\n",
		".gemini/config/mcp_config.json": "{ \"extra\":true }\n",
		".gemini/settings.json":          "{\"theme\": \"mine\"}\n",
		".copilot/mcp-config.json":       "{  \"existing\": 10 }\n",
	}
	for path, value := range original {
		testInstallFile(t, filepath.Join(home, path), value, 0o600)
	}
	if exit := cli.main(t.Context(), append([]string{"ur", "install", "--yes"}, names...)); exit != urExitOk {
		t.Fatalf("install %d: %s", exit, cli.stderr)
	}
	testInstallFile(t, filepath.Join(state, "data"), "keep data", 0o600)
	edited := filepath.Join(home, ".agents", "skills", sidecar.SkillName, "SKILL.md")
	testInstallFile(t, edited, "personal skill", 0o600)
	before := testUninstallSnapshot(t, home, state)
	urHarnessExecutable = func() (string, error) { return filepath.Join(home, "moved", "ur"), nil }
	cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return true, nil }
	if exit := cli.main(t.Context(), []string{"ur", "uninstall", "--all", "--yes"}); exit != 1 || !strings.Contains(cli.stderr.(*bytes.Buffer).String(), "--yes is yours alone") {
		t.Fatalf("agent %d: %s", exit, cli.stderr)
	}
	if exit := cli.main(t.Context(), []string{"ur", "uninstall", "--all", "--dry-run"}); exit != 0 {
		t.Fatalf("dry run %d: %s", exit, cli.stderr)
	}
	if !reflect.DeepEqual(before, testUninstallSnapshot(t, home, state)) {
		t.Fatal("agent or dry run changed files")
	}
	tty.written.Reset()
	if exit := cli.main(t.Context(), []string{"ur", "uninstall"}); exit != 0 {
		t.Fatalf("uninstall %d: %s", exit, cli.stderr)
	}
	output := tty.written.String()
	if strings.Count(output, "[y/N]") != 1 || strings.Count(output, "[x]") != len(names) || !strings.Contains(output, "program gone") || !strings.Contains(output, "kept: changed since ur wrote it") {
		t.Fatalf("unexpected checklist: %.1000s", output)
	}
	for path, value := range original {
		if got := readTestGatewayUninstallFile(t, filepath.Join(home, path)); string(got) != value {
			t.Errorf("%s not restored: %q", path, got)
		}
	}
	if got := readTestGatewayUninstallFile(t, edited); string(got) != "personal skill" {
		t.Fatal("edited skill was replaced")
	}
	if files := testUninstallSnapshot(t, home); len(files) != len(original)+1 {
		for file := range files {
			t.Log(file)
		}
		t.Fatal("unexpected generated files remain")
	}
	if got := readTestGatewayUninstallFile(t, filepath.Join(state, "data")); string(got) != "keep data" {
		t.Fatal("data changed")
	}
	if seals, bad, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount); err != nil || len(seals) != 0 || bad != 0 {
		t.Fatalf("remaining installs: %d, %d, %v", len(seals), bad, err)
	}
}

// A removed project contributes a metadata-only row. The active project keeps its network
// and other projects and the user install keep all their files.
func TestUninstallChecklistProjects(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t, "", "yes")
	current, peer, missing := t.TempDir(), t.TempDir(), t.TempDir()
	if exit := cli.main(t.Context(), []string{"ur", "install", "claude", "--yes"}); exit != 0 {
		t.Fatalf("user install %d: %s", exit, cli.stderr)
	}
	for _, dir := range []string{peer, missing, current} {
		cli.cwd = func() (string, error) { return dir, nil }
		testInstallFile(t, filepath.Join(dir, ".ur"), "keep network\n", 0o644)
		testInstallFile(t, filepath.Join(dir, ".mcp.json"), "{ \"mine\": 42 }\n", 0o644)
		if exit := cli.main(t.Context(), []string{"ur", "install", "claude", "--project", "--yes"}); exit != 0 {
			t.Fatalf("project install %d: %s", exit, cli.stderr)
		}
	}
	if err := os.RemoveAll(missing); err != nil {
		t.Fatal(err)
	}
	kept := testUninstallSnapshot(t, home, peer)
	tty.written.Reset()
	if exit := cli.main(t.Context(), []string{"ur", "uninstall", "--project"}); exit != 0 {
		t.Fatalf("project uninstall %d: %s", exit, cli.stderr)
	}
	for _, want := range []string{"cd " + peer + " && ur uninstall --project", missing, "kept: .ur names this project's network"} {
		if !strings.Contains(tty.written.String(), want) {
			t.Errorf("missing %s", want)
		}
	}
	if !reflect.DeepEqual(kept, testUninstallSnapshot(t, home, peer)) {
		t.Fatal("user or peer project changed")
	}
	expected := map[string]string{filepath.Join(current, ".ur"): "keep network\n", filepath.Join(current, ".mcp.json"): "{ \"mine\": 42 }\n"}
	if !reflect.DeepEqual(expected, testUninstallSnapshot(t, current)) {
		t.Fatal("current project not restored")
	}
	if seals, bad, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount); err != nil || bad != 0 || len(seals) != 2 {
		t.Fatalf("remaining installs: %d, %d, %v", len(seals), bad, err)
	}
}

// Without --project too: nobody can go to a folder that is gone, so its install is a row, and one whose folder is there
// is named and left.
func TestUninstallChecklistRemovedProject(t *testing.T) {
	cli, tty, _, state, _ := testInstallBatch(t, "", "yes")
	peer, missing := t.TempDir(), t.TempDir()
	for _, dir := range []string{peer, missing} {
		cli.cwd = func() (string, error) { return dir, nil }
		if exit := cli.main(t.Context(), []string{"ur", "install", "claude", "--project", "--yes"}); exit != 0 {
			t.Fatalf("project install %d: %s", exit, cli.stderr)
		}
	}
	if err := os.RemoveAll(missing); err != nil {
		t.Fatal(err)
	}
	kept := testUninstallSnapshot(t, peer)
	tty.written.Reset()
	if exit := cli.main(t.Context(), []string{"ur", "uninstall"}); exit != 0 {
		t.Fatalf("uninstall %d: %s", exit, cli.stderr)
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "cd "+peer+" && ur uninstall --project") || !strings.Contains(shown, missing+" · project gone") || strings.Contains(shown, "cd "+missing) {
		t.Errorf("shown %q", shown)
	}
	if !reflect.DeepEqual(kept, testUninstallSnapshot(t, peer)) {
		t.Error("the other project changed")
	}
	seals, bad, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || bad != 0 || len(seals) != 1 || seals[0].ProjectDirectory != peer {
		t.Fatalf("remaining installs: %+v, %d, %v", seals, bad, err)
	}
}

// The whole removal also takes out the gateway, restores the original default and names
// the manual grant remedy when no daemon can answer.
func TestUninstallChecklistGateway(t *testing.T) {
	fixture := newTestGatewayUninstall(t)
	fixture.cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
	fixture.cli.socketPath = func(string) (string, error) { return "", os.ErrNotExist }
	args := []string{"ur", "--instance=test", "uninstall", "codex"}
	if exit := fixture.cli.main(t.Context(), args); exit != 0 {
		t.Fatalf("uninstall %d: %s", exit, fixture.stderr)
	}
	if got := readTestGatewayUninstallFile(t, fixture.configPath); string(got) != "model = \"original-model\"\n" {
		t.Fatalf("restore: %q", got)
	}
	checkTestCodexAbsent(t, fixture.profilePath, fixture.sealPath)
	if !strings.Contains(fixture.stdout.String(), "gateway grants revoke <grant>") {
		t.Fatal("missing manual revocation")
	}
}
