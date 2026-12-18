package main

// ur install <binary>'s who-reads line (DESIGN-COMPUTE §47.7; D-FL-4, D-FL-7; FL-7, whose end-to-end test is the
// integration developer's): on standard output after the diff and above the question, on a user install, a --project
// one and a --gateway one, again on the next install after a no, and not at all where nothing changes.

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Each binary's line as DESIGN-COMPUTE §47.7 fills it from §2.8's words: FL-7 step 1's for Claude Code.
var testInstallWhoReadsLines = map[string]string{
	"claude": "Anthropic reads what Claude Code reads through ur: the files, mail and history it opens with ur's tools, " +
		"under your Anthropic account's terms. Claude Code also reads this computer's files without ur.",
	"codex": "OpenAI reads what Codex reads through ur: the files, mail and history it opens with ur's tools, under your " +
		"OpenAI account's terms. Codex also reads this computer's files without ur.",
	"grok": "SpaceXSI, and for another company's model, that company, reads what Grok Build reads through ur: the files, " +
		"mail and history it opens with ur's tools, under your SpaceXSI account's terms. Grok Build also reads this " +
		"computer's files without ur.",
	"agy": "Google, and for another company's model, that company, reads what Antigravity reads through ur: the files, " +
		"mail and history it opens with ur's tools, under your Google account's terms. Antigravity also reads this " +
		"computer's files without ur.",
	"gemini": "Google reads what Gemini CLI reads through ur: the files, mail and history it opens with ur's tools, under " +
		"your Google account's terms. Gemini CLI also reads this computer's files without ur.",
	"copilot": "GitHub, and for another company's model, that company, reads what Copilot CLI reads through ur: the files, " +
		"mail and history it opens with ur's tools, under your GitHub account's terms. Copilot CLI also reads this " +
		"computer's files without ur.",
}

// Where in log the diff, harness's line and the question are, failing unless each comes once and in that order.
func testInstallWhoReadsOrder(t *testing.T, harness string, log string) {
	t.Helper()
	line := testInstallWhoReadsLines[harness] + "\n"
	diffAt := strings.Index(log, "+++ b")
	lineAt := strings.Index(log, line)
	questionAt := strings.Index(log, "[y/N]")
	if diffAt < 0 || lineAt < diffAt || questionAt < lineAt || strings.Count(log, line) != 1 || strings.Count(log, "[y/N]") != 1 {
		t.Fatalf("%s: the diff, then the line, then the question, each once:\n%s", harness, log)
	}
}

// With one name, each released harness's install prints its line between the diff and the question, writes nothing on
// a no, and shows the line again on the next install.
func TestInstallWhoReadsLineBetweenDiffAndQuestion(t *testing.T) {
	for _, harness := range mcp.HarnessNames() {
		if testInstallWhoReadsLines[harness] == "" {
			t.Fatalf("%s is released with no line the test holds it to", harness)
		}
		home, state := t.TempDir(), t.TempDir()
		cli, tty := newTestInstallHarnessCli(t, home, state, "n", "n")
		for range 2 {
			tty.written.Reset()
			if code := cli.main(context.Background(), []string{"ur", "install", harness}); code != urExitOk {
				t.Fatalf("%s: exit %d:\n%s", harness, code, tty.written.String())
			}
			testInstallWhoReadsOrder(t, harness, tty.written.String())
			if !strings.Contains(tty.written.String(), "nothing written") {
				t.Fatalf("%s: a no wrote:\n%s", harness, tty.written.String())
			}
			for _, directory := range []string{home, state} {
				if entries, _ := os.ReadDir(directory); 0 < len(entries) {
					t.Fatalf("%s: a declined install wrote into %s", harness, directory)
				}
			}
		}
	}
}

// The line is standard output's, as the diff is, not the terminal's, which takes only the question.
func TestInstallWhoReadsLineOnStandardOutput(t *testing.T) {
	cli, tty := newTestInstallHarnessCli(t, t.TempDir(), t.TempDir(), "n")
	stdout := &bytes.Buffer{}
	cli.stdout = stdout
	if code := cli.main(context.Background(), []string{"ur", "install", "codex"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, cli.stderr)
	}
	output := stdout.String()
	if diffAt, lineAt := strings.Index(output, "+++ b"), strings.Index(output, testInstallWhoReadsLines["codex"]+"\n"); diffAt < 0 || lineAt < diffAt {
		t.Errorf("standard output:\n%s", output)
	}
	if terminal := tty.written.String(); strings.Contains(terminal, " reads through ur") || !strings.Contains(terminal, "[y/N]") {
		t.Errorf("the terminal:\n%s", terminal)
	}
}

// A project install, the files a cloud session loads, says the same between its diff and its question.
func TestInstallWhoReadsLineWithProject(t *testing.T) {
	for _, harness := range mcp.HarnessNames() {
		home, project, state := t.TempDir(), t.TempDir(), t.TempDir()
		cli, tty := newTestCodexInstallCli(t, home, state, "n")
		cli.cwd = func() (string, error) { return project, nil }
		if code := cli.main(context.Background(), []string{"ur", "install", harness, "--project"}); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", harness, code, cli.stderr)
		}
		log := tty.written.String()
		testInstallWhoReadsOrder(t, harness, log)
		if !strings.Contains(log, "+++ b"+filepath.ToSlash(project)) {
			t.Errorf("%s: the diff is not the project's:\n%s", harness, log)
		}
	}
}

// A --gateway install prints the line after its diff too, on standard output, the terminal taking the disclosures and
// the question.
func TestInstallWhoReadsLineWithGateway(t *testing.T) {
	world := newTestUrGatewayWorld(t, sidecar.HarnessDisclosureAcknowledgment, sidecar.HarnessDisclosureAcknowledgment, "n")
	world.daemon.settings.Harness = map[string]map[string]string{"codex": {"model": "chutes-kimi-k3-tee-high"}}
	if code := world.run("install", "codex", "--gateway"); code != urExitOk {
		t.Fatalf("exit %d: %s", code, world.stderr.String())
	}
	output := world.stdout.String()
	diffAt := strings.Index(output, "+++ b"+filepath.ToSlash(filepath.Join(world.home, ".codex", "ur.config.toml")))
	lineAt := strings.Index(output, testInstallWhoReadsLines["codex"]+"\n")
	if diffAt < 0 || lineAt < diffAt || strings.Count(output, testInstallWhoReadsLines["codex"]) != 1 {
		t.Fatalf("standard output:\n%s", output)
	}
	if terminal := world.ttyText(); !strings.Contains(terminal, "[y/N]") || strings.Contains(terminal, " reads through ur") {
		t.Errorf("the terminal:\n%s", terminal)
	}
}

// Nothing is said where nothing changes, since nothing is asked; where only the seal is missing, the install asks again
// and says it again, above that question.
func TestInstallWhoReadsLineOnlyWhereTheInstallAsks(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	cli, tty := newTestInstallHarnessCli(t, home, state, "y", "y")
	run := func() string {
		t.Helper()
		tty.written.Reset()
		if code := cli.main(context.Background(), []string{"ur", "install", "claude"}); code != urExitOk {
			t.Fatalf("exit %d:\n%s", code, tty.written.String())
		}
		return tty.written.String()
	}
	testInstallWhoReadsOrder(t, "claude", run())
	again := run()
	if !strings.Contains(again, "nothing to change") || strings.Contains(again, " reads through ur") ||
		strings.Contains(again, urInstallHarnessMailSwitchLine) || strings.Contains(again, "[y/N]") {
		t.Fatalf("an install with nothing to change:\n%s", again)
	}
	if err := os.Remove(filepath.Join(state, "harness", "claude.json")); err != nil {
		t.Fatal(err)
	}
	resealed := run()
	lineAt := strings.Index(resealed, testInstallWhoReadsLines["claude"]+"\n")
	questionAt := strings.Index(resealed, "update the local install metadata for claude")
	if strings.Contains(resealed, "+++ b") || lineAt < 0 || questionAt < lineAt {
		t.Fatalf("an install that only reseals:\n%s", resealed)
	}
}

// The one-name preview stays visible in a script's log. The dry run leaves the install for --yes.
func TestInstallWhoReadsWithoutTerminal(t *testing.T) {
	cli, _, _, state, _ := testInstallBatch(t)
	cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	for _, option := range []string{"--dry-run", "--yes"} {
		stdout := &bytes.Buffer{}
		cli.stdout = stdout
		if code := cli.main(t.Context(), []string{"ur", "install", "codex", option}); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", option, code, cli.stderr)
		}
		output := stdout.String()
		diffAt := strings.Index(output, "+++ b")
		notice := testInstallWhoReadsLines["codex"] + "\n" + urInstallHarnessMailSwitchLine + "\n"
		if diffAt < 0 || strings.Index(output, notice) < diffAt || strings.Count(output, notice) != 1 || strings.Contains(output, "[y/N]") {
			t.Fatalf("%s: %s", option, output)
		}
		if option == "--dry-run" {
			if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
				t.Fatalf("dry run left state: %v, %v", entries, err)
			}
		} else if !strings.Contains(output, "installed in codex") {
			t.Fatalf("missing install result: %s", output)
		}
	}
}
