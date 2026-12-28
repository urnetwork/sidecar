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
	current, peer, missing := syncedTestDirectory(t), syncedTestDirectory(t), syncedTestDirectory(t)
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

// QD-1810: one seal without its ownership record refuses the whole uninstall, before a preview or a question, naming
// the seal's file. Every other harness's files and seal stay too.
func TestUninstallChecklistRefusesAnUnownedSealWhole(t *testing.T) {
	for _, row := range []struct {
		unowned string
		args    []string
	}{
		{unowned: "claude", args: []string{"--all", "--yes"}},
		{unowned: "codex", args: []string{"--all", "--yes"}},
		{unowned: "claude", args: []string{"codex", "claude", "--yes"}},
		{unowned: "claude", args: []string{"--all", "--dry-run"}},
	} {
		cli, tty, home, state, _ := testInstallBatch(t)
		if exit := cli.main(t.Context(), []string{"ur", "install", "claude", "codex", "--yes"}); exit != urExitOk {
			t.Fatalf("install %d: %s", exit, cli.stderr)
		}
		removed := 0
		for _, path := range []string{"harness/edits/" + row.unowned + ".json", "harness/" + row.unowned + ".install", "harness/" + row.unowned + ".install.proof"} {
			if err := os.Remove(filepath.Join(state, path)); err == nil {
				removed++
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}
		}
		if removed == 0 {
			t.Fatalf("%s kept no ownership record to lose", row.unowned)
		}
		before := testUninstallSnapshot(t, home, state)
		tty.written.Reset()
		cli.stderr.(*bytes.Buffer).Reset()
		exit := cli.main(t.Context(), append([]string{"ur", "uninstall"}, row.args...))
		said := cli.stderr.(*bytes.Buffer).String()
		if exit != urExitFailed || !strings.Contains(said, filepath.Join(state, "harness", row.unowned+".json")) || !strings.Contains(said, "nothing changed") {
			t.Fatalf("uninstall %v without %s's record: exit %d: %s", row.args, row.unowned, exit, said)
		}
		if strings.Contains(tty.written.String(), "remove install metadata") {
			t.Fatalf("uninstall %v showed a preview it refuses: %s", row.args, tty.written.String())
		}
		if !reflect.DeepEqual(before, testUninstallSnapshot(t, home, state)) {
			t.Fatalf("uninstall %v changed files", row.args)
		}
	}
}

// REC-6, QD-1810: ur replaced an entry the person had typed for it, which no uninstall can undo. The whole uninstall is
// refused, naming that file, with every harness left as it is.
func TestUninstallChecklistRefusesAReplacedEntryWhole(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t)
	typed := filepath.Join(home, ".claude.json")
	if err := os.WriteFile(typed, []byte("{\"mcpServers\": {\"ur\": {\"command\": \"ur\", \"args\": [\"mcp\"]}}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if exit := cli.main(t.Context(), []string{"ur", "install", "claude", "codex", "--yes"}); exit != urExitOk {
		t.Fatalf("install %d: %s", exit, cli.stderr)
	}
	before := testUninstallSnapshot(t, home, state)
	tty.written.Reset()
	cli.stderr.(*bytes.Buffer).Reset()
	exit := cli.main(t.Context(), []string{"ur", "uninstall", "--all", "--yes"})
	if said := cli.stderr.(*bytes.Buffer).String(); exit != urExitFailed || !strings.Contains(said, typed) || !strings.Contains(said, "nothing changed") {
		t.Fatalf("uninstall over a replaced entry: exit %d: %s", exit, said)
	}
	if strings.Contains(tty.written.String(), "remove install metadata") {
		t.Fatalf("the refused uninstall showed a preview: %s", tty.written.String())
	}
	if !reflect.DeepEqual(before, testUninstallSnapshot(t, home, state)) {
		t.Fatal("the refused uninstall changed files")
	}
}

// A folder under the home reads as a person types it, and a folder a shell would misread is quoted whole.
func TestUninstallProjectCommand(t *testing.T) {
	for _, row := range []struct{ path, want string }{
		{path: "/home/dana/src/billing-api", want: "cd ~/src/billing-api && ur uninstall --project"},
		{path: "/srv/site", want: "cd /srv/site && ur uninstall --project"},
		{path: "/home/dana/src/my site", want: "cd '/home/dana/src/my site' && ur uninstall --project"},
		{path: "/home/dana/~old", want: "cd '/home/dana/~old' && ur uninstall --project"},
	} {
		if got := urProjectUninstallCommand("/home/dana", row.path); got != row.want {
			t.Errorf("%s: %s, not %s", row.path, got, row.want)
		}
	}
}
