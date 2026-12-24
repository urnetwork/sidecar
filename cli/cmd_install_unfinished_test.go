// What ur says and does with an install that stopped before its end. mcp's tests stop real ones at every write; these
// write such a record by hand.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// What the person's settings hold, which no output may say.
const testStoppedSecret = "fixture-key-0123456789"

// Claude Code's install stopped after two files: the settings it changed, and a skill it made.
func testStoppedInstall(t *testing.T, home string, state string) {
	t.Helper()
	real, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	before, settings, skill := "{\"SOME_KEY\": \""+testStoppedSecret+"\"}\n", "{\"half\": \"written\"}\n", "a skill of ur's\n"
	testInstallFile(t, filepath.Join(home, ".claude", "settings.json"), settings, 0o640)
	testInstallFile(t, filepath.Join(home, ".claude", "skills", "ur", "SKILL.md"), skill, 0o600)
	digest := func(content string) string {
		sum := sha256.Sum256([]byte(content))
		return hex.EncodeToString(sum[:])
	}
	record, err := json.Marshal(map[string]any{
		"version": 1, "harness": "claude", "state": []any{},
		"directories": []string{filepath.Join(real, ".claude", "skills"), filepath.Join(real, ".claude", "skills", "ur")},
		"files": []any{
			map[string]any{"path": filepath.Join(home, ".claude", "settings.json"), "directory": filepath.Join(real, ".claude"),
				"existed": true, "before": []byte(before), "mode": 0o640, "after": digest(settings)},
			map[string]any{"path": filepath.Join(home, ".claude", "skills", "ur", "SKILL.md"), "directory": filepath.Join(real, ".claude", "skills", "ur"),
				"existed": false, "after": digest(skill)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	testInstallFile(t, filepath.Join(state, "harness", "installs", "claude.json"), string(record), 0o600)
}

// Holds home to the person's own settings and nothing of ur's.
func testStoppedPutBack(t *testing.T, home string) {
	t.Helper()
	files := testUninstallSnapshot(t, home)
	settings := filepath.Join(home, ".claude", "settings.json")
	if len(files) != 1 || files[settings] != "{\"SOME_KEY\": \""+testStoppedSecret+"\"}\n" {
		t.Errorf("put back: %v", slices.Sorted(maps.Keys(files)))
	}
	if info, err := os.Stat(settings); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("the settings' mode: %v %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude", "skills")); !os.IsNotExist(err) {
		t.Errorf("a directory ur made is left: %v", err)
	}
}

// ur uninstall puts a stopped install back after one yes, named or not, and never says that there is nothing to do.
func TestUninstallPutsAStoppedInstallBack(t *testing.T) {
	for _, args := range [][]string{{"ur", "uninstall", "claude"}, {"ur", "uninstall"}, {"ur", "uninstall", "claude", "--yes"}} {
		cli, tty, home, state, _ := testInstallBatch(t, "y")
		testStoppedInstall(t, home, state)
		if code := cli.main(context.Background(), args); code != urExitOk {
			t.Fatalf("%v: exit %d\n%s", args, code, tty.written.String())
		}
		testStoppedPutBack(t, home)
		log := tty.written.String()
		if !strings.Contains(log, "ur's install in Claude Code stopped before its end.") || !strings.Contains(log, "put back    ~/.claude/settings.json") ||
			!strings.Contains(log, "remove      ~/.claude/skills/ur/SKILL.md") || strings.Contains(log, "nothing to uninstall") {
			t.Errorf("%v:\n%s", args, log)
		}
		if strings.Contains(log, testStoppedSecret) {
			t.Errorf("%v: the output says what the settings held", args)
		}
		if _, err := os.Stat(filepath.Join(state, "harness", "installs")); !os.IsNotExist(err) {
			t.Errorf("%v: the record is left: %v", args, err)
		}
	}
}

// Without a terminal neither command puts anything back: each names the one that does. An agent's program never may,
// with a terminal of its own or not. A no changes nothing.
func TestStoppedInstallNeedsThePersonsYes(t *testing.T) {
	const command = "ur uninstall claude"
	for _, one := range []struct {
		name    string
		args    []string
		answers []string
		noTty   bool
		under   bool
		ok      bool
		says    string
	}{
		{name: "uninstall, no terminal", args: []string{"uninstall", "claude"}, noTty: true, says: command + " --yes puts it back"},
		{name: "install, no terminal", args: []string{"install", "claude"}, noTty: true, says: command + " --yes puts it back"},
		{name: "install --yes, no terminal", args: []string{"install", "claude", "--yes"}, noTty: true, says: command + " --yes puts it back"},
		{name: "another harness's install", args: []string{"install", "codex", "--yes"}, noTty: true, says: command + " --yes puts it back"},
		{name: "an agent with a terminal, uninstall", args: []string{"uninstall", "claude"}, answers: []string{"y"}, under: true, says: "run " + command + " yourself"},
		{name: "an agent with a terminal, install", args: []string{"install", "claude"}, answers: []string{"y", "y"}, under: true, says: "run " + command + " yourself"},
		{name: "an agent with --yes", args: []string{"uninstall", "claude", "--yes"}, under: true, says: "--yes is yours alone"},
		{name: "the gateway's uninstall", args: []string{"uninstall", "claude", "--gateway"}, answers: []string{"y"}, says: command + " puts it back"},
		{name: "a no to uninstall", args: []string{"uninstall", "claude"}, answers: []string{"n"}, ok: true, says: "nothing changed"},
		{name: "a no to install", args: []string{"install", "claude"}, answers: []string{"n"}, ok: true, says: "nothing changed"},
		{name: "a dry install", args: []string{"install", "claude", "--dry-run"}, ok: true, says: "once this is put back"},
		{name: "a dry uninstall", args: []string{"uninstall", "claude", "--dry-run"}, ok: true, says: "stopped before its end"},
	} {
		t.Run(one.name, func(t *testing.T) {
			cli, tty, home, state, _ := testInstallBatch(t, one.answers...)
			stderr := &strings.Builder{}
			cli.stderr = stderr
			if one.noTty {
				cli.openTty = func() (urTty, error) { return nil, os.ErrNotExist }
			}
			cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return one.under, nil }
			testStoppedInstall(t, home, state)
			before := testUninstallSnapshot(t, home, filepath.Join(state, "harness", "installs"))
			code := cli.main(context.Background(), append([]string{"ur"}, one.args...))
			if one.ok != (code == urExitOk) {
				t.Errorf("exit %d", code)
			}
			said := tty.written.String() + stderr.String()
			if !strings.Contains(said, one.says) {
				t.Errorf("it says:\n%s", said)
			}
			if strings.Contains(said, testStoppedSecret) {
				t.Error("the output says what the settings held")
			}
			if after := testUninstallSnapshot(t, home, filepath.Join(state, "harness", "installs")); !maps.Equal(before, after) {
				t.Error("something changed")
			}
		})
	}
}

// At a terminal a second ur install puts the first back, then installs over the person's own settings.
func TestInstallAfterAStoppedInstall(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t, "y", "y")
	testStoppedInstall(t, home, state)
	if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); code != urExitOk {
		t.Fatalf("exit %d\n%s", code, tty.written.String())
	}
	settings, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil || !strings.Contains(string(settings), testStoppedSecret) || strings.Contains(string(settings), "half") || !strings.Contains(string(settings), testUrGatewayUrPath) {
		t.Errorf("the settings: %v", err)
	}
	if installs, err := mcp.UnfinishedHarnessInstalls(state, cli.ingest); err != nil || len(installs) != 0 {
		t.Errorf("still unfinished: %+v %v", installs, err)
	}
}

// The doctor names the files and the command, says nothing of what they hold, and offers no repair of half an install.
func TestDoctorNamesAStoppedInstall(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	testStoppedInstall(t, doctor.env.home, doctor.state)
	findings := doctor.harnesses(t.Context())
	found := false
	for _, finding := range findings {
		if finding.apply != nil {
			t.Errorf("a repair is offered: %s", finding.message)
		}
		if strings.Contains(finding.message, testStoppedSecret) || strings.Contains(finding.preview, testStoppedSecret) {
			t.Error("the doctor says what the settings held")
		}
		if strings.Contains(finding.message, "stopped before its end") {
			found = finding.failure && strings.Contains(finding.message, "~/.claude/settings.json") && strings.Contains(finding.message, "ur uninstall claude puts it back")
		}
	}
	if !found {
		t.Errorf("the findings: %+v\n%s", findings, output)
	}
}

// The grant of an install with the gateway is on disk before the daemon makes it. A no revokes it and forgets it, and
// installs no unit. Once the files are written the unit goes in, and nothing is unfinished.
func TestInstallGatewayRecordsItsGrantFirst(t *testing.T) {
	for _, answer := range []string{"n", "y"} {
		world := newTestUrGatewayWorld(t, "2", sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, answer)
		recorded := false
		world.daemon.making = func() {
			installs, err := mcp.UnfinishedHarnessInstalls(world.state, world.cli.ingest)
			recorded = err == nil && len(installs) == 1 && installs[0].Gateway != nil && installs[0].Gateway.Agent == "codex"
		}
		if code := world.run("install", "codex", "--gateway"); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", answer, code, world.stderr.String())
		}
		if !recorded {
			t.Errorf("%s: the daemon made a grant that no record named", answer)
		}
		if installs, err := mcp.UnfinishedHarnessInstalls(world.state, world.cli.ingest); err != nil || len(installs) != 0 {
			t.Errorf("%s: unfinished after its end: %+v %v", answer, installs, err)
		}
		world.daemon.stateLock.Lock()
		revoked := len(world.daemon.revoked)
		world.daemon.stateLock.Unlock()
		if unit := 0 < len(world.runner.ran()); unit != (answer == "y") || (revoked == 1) != (answer == "n") {
			t.Errorf("%s: the unit installed %v, %d grants revoked", answer, unit, revoked)
		}
	}
}

// ur uninstall revokes the grant a stopped install made, and no other. While the daemon can't be reached the grant
// stays named, and ur says so.
func TestUninstallRevokesAStoppedInstallsGrant(t *testing.T) {
	world := newTestUrGatewayWorld(t)
	world.cli.updateHost = newUrUpdateHost()
	world.cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return false, nil }
	grant := func(agent string) *sidecar.GatewayGrant {
		return &sidecar.GatewayGrant{GrantId: sidecar.NewId(), Harness: "codex", AgentLabel: agent, AgentId: sidecar.NewId()}
	}
	expired, made, other := grant("codex"), grant("codex"), grant("builder")
	world.daemon.grants = []*sidecar.GatewayGrant{expired, made, other}
	gateway := &mcp.HarnessUnfinishedGateway{Harness: "codex", Agent: "codex", Standing: []sidecar.Id{expired.GrantId}}
	if err := mcp.RecordHarnessGatewayGrant(world.state, gateway, world.cli.ingest); err != nil {
		t.Fatal(err)
	}

	dial := world.cli.dialDaemon
	world.cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		return nil, os.ErrNotExist
	}
	if code := world.run("uninstall", "codex", "--yes"); code == urExitOk || !strings.Contains(world.stdout.String(), "still stands") {
		t.Errorf("with no daemon: exit %d\n%s", code, world.stdout.String())
	}
	if installs, err := mcp.UnfinishedHarnessInstalls(world.state, world.cli.ingest); err != nil || len(installs) != 1 {
		t.Fatalf("the grant is forgotten: %+v %v", installs, err)
	}

	world.cli.dialDaemon = dial
	if code := world.run("uninstall", "codex", "--yes"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, world.stderr.String())
	}
	world.daemon.stateLock.Lock()
	revoked := slices.Clone(world.daemon.revoked)
	world.daemon.stateLock.Unlock()
	if !slices.Equal(revoked, []sidecar.Id{made.GrantId}) {
		t.Errorf("revoked %v, want only %s", revoked, made.GrantId)
	}
	if installs, err := mcp.UnfinishedHarnessInstalls(world.state, world.cli.ingest); err != nil || len(installs) != 0 {
		t.Errorf("still unfinished: %+v %v", installs, err)
	}
}

// A project's stopped install is put back from its own folder. Once that folder is gone, ur uninstall removes what the
// record holds of it.
func TestStoppedInstallOfAProject(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t, "y")
	project := filepath.Join(t.TempDir(), "site")
	testInstallFile(t, filepath.Join(project, ".mcp.json"), "half\n", 0o644)
	sum := sha256.Sum256([]byte("half\n"))
	real, err := filepath.EvalSymlinks(project)
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(map[string]any{
		"version": 1, "harness": "claude", "project_directory": project, "state": []any{}, "directories": []string{},
		"files": []any{map[string]any{"path": filepath.Join(project, ".mcp.json"), "directory": real,
			"existed": true, "before": []byte(testStoppedSecret), "mode": 0o644, "after": hex.EncodeToString(sum[:])}},
	})
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(state, "harness", "installs")
	testInstallFile(t, filepath.Join(directory, "claude.project.0123.json"), string(record), 0o600)

	if code := cli.main(context.Background(), []string{"ur", "uninstall", "claude"}); code != urExitOk {
		t.Fatalf("exit %d\n%s", code, tty.written.String())
	}
	if log := tty.written.String(); !strings.Contains(log, "&& ur uninstall --project") || strings.Contains(log, "Put this back?") {
		t.Errorf("from elsewhere:\n%s", log)
	}
	if err := os.RemoveAll(project); err != nil {
		t.Fatal(err)
	}
	if code := cli.main(context.Background(), []string{"ur", "uninstall"}); code != urExitOk {
		t.Fatalf("exit %d\n%s", code, tty.written.String())
	}
	if log := tty.written.String(); !strings.Contains(log, "that folder is gone") || strings.Contains(log, testStoppedSecret) {
		t.Errorf("once it is gone:\n%s", log)
	}
	if _, err := os.Stat(directory); !os.IsNotExist(err) {
		t.Errorf("the record is left: %v", err)
	}
	if files := testUninstallSnapshot(t, home); len(files) != 0 {
		t.Errorf("files appeared: %v", slices.Sorted(maps.Keys(files)))
	}
}

// A record that does not read stops ur install and ur uninstall for its own harness, naming the file and what to do, and
// for no other. The doctor names it and goes on.
func TestStoppedInstallThatDoesNotRead(t *testing.T) {
	cli, tty, home, state, _ := testInstallBatch(t)
	stderr := &strings.Builder{}
	cli.stderr = stderr
	cli.openTty = func() (urTty, error) { return nil, os.ErrNotExist }
	path := filepath.Join(state, "harness", "installs", "claude.json")
	testInstallFile(t, path, "{\""+testStoppedSecret+"\": ", 0o600)
	run := func(args ...string) (int, string) {
		t.Helper()
		stderr.Reset()
		tty.written.Reset()
		code := cli.main(context.Background(), append([]string{"ur"}, args...))
		return code, tty.written.String() + stderr.String()
	}
	for _, args := range [][]string{{"install", "claude", "--yes"}, {"uninstall", "claude", "--yes"}, {"uninstall", "--all", "--yes"}, {"uninstall", "claude", "--gateway"}} {
		if code, said := run(args...); code == urExitOk || !strings.Contains(said, "installs/claude.json") || !strings.Contains(said, "then delete it") || strings.Contains(said, testStoppedSecret) {
			t.Errorf("%v: exit %d\n%s", args, code, said)
		}
	}
	if files := testUninstallSnapshot(t, home); len(files) != 0 {
		t.Errorf("it wrote %v", slices.Sorted(maps.Keys(files)))
	}
	if code, said := run("install", "grok", "--yes"); code != urExitOk {
		t.Errorf("another harness's install: exit %d\n%s", code, said)
	}
	if code, said := run("uninstall", "grok", "--yes"); code != urExitOk || !strings.Contains(said, "removed ur's") {
		t.Errorf("another harness's uninstall: exit %d\n%s", code, said)
	}

	doctor, _, _ := testUrDoctor(t)
	testInstallFile(t, filepath.Join(doctor.state, "harness", "installs", "claude.json"), "{\""+testStoppedSecret+"\": ", 0o600)
	doctor.env.home, doctor.cli.stdout = home, tty
	testInstallFile(t, filepath.Join(doctor.state, "harness", "installs", "codex.json"),
		`{"version": 1, "harness": "codex", "files": null, "state": null, "directories": null, "gateway": {"harness": "codex", "agent": "codex"}}`, 0o600)
	said := ""
	for _, finding := range doctor.harnesses(t.Context()) {
		said += finding.message + "\n"
	}
	if !strings.Contains(said, "installs/claude.json") || !strings.Contains(said, "ur uninstall codex puts it back") || strings.Contains(said, testStoppedSecret) {
		t.Errorf("the doctor:\n%s", said)
	}
}
