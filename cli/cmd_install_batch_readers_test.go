// One file preview on a fixture terminal, with the same attribution for
// unattended previews and the second step after a synthetic local login.
package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/mcp"
)

// Declining the batch leaves every harness untouched.
func TestInstallChecklistNamesReaders(t *testing.T) {
	testInstallChecklistReaders(t, "decline")
}

// The interactive approval applies only to the two selected harnesses.
func TestInstallChecklistNamesReadersOnApproval(t *testing.T) {
	testInstallChecklistReaders(t, "approve")
}

// Local sign-in still leaves the install decision to the user.
func TestInstallChecklistNamesReadersDuringSetup(t *testing.T) {
	testInstallChecklistReaders(t, "setup")
}

// An unattended preview explains access without changing files.
func TestInstallChecklistNamesReadersOnDryRun(t *testing.T) {
	testInstallChecklistReaders(t, "--dry-run")
}

// A scripted approval still shows who can read each file.
func TestInstallChecklistNamesReadersWithYes(t *testing.T) {
	testInstallChecklistReaders(t, "--yes")
}

// FL-8. Only the selected harnesses receive a reader notice. Neither
// selecting a row nor viewing its notice can authorize a configuration write.
func testInstallChecklistReaders(t *testing.T, mode string) {
	t.Helper()
	answer := "n"
	if mode == "approve" {
		answer = "y"
	}
	cli, tty, home, state, _ := testInstallBatch(t, "1 2", answer)
	for _, name := range []string{"claude", "codex", "gemini"} {
		testInstallFile(t, filepath.Join(home, ".local/bin", name), "", 0o700)
	}
	cli.ingest.InstallHarnesses = append(cli.ingest.InstallHarnesses, "gemini")
	args := []string{"ur", "install"}
	scripted := mode == "--dry-run" || mode == "--yes"
	switch mode {
	case "setup":
		daemon := startTestControlDaemon(t, &testUrDaemonTarget{}, nil)
		cli.socketPath = func(string) (string, error) { return daemon.socketPath, nil }
		cli.login = func(context.Context, *urCli, *urLoginInvite) (string, func(), error) {
			return "ur-authkey-synthetic", func() {}, nil
		}
		args = []string{"ur", "setup"}
	case "--dry-run", "--yes":
		cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
		args = append(args, "claude", "codex", mode)
	}
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("fixture exit %d: %s", code, cli.stderr)
	}
	text := tty.written.String()
	if mode == "setup" {
		_, install, found := strings.Cut(text, "Step 2 of 2: ur install")
		if !found {
			t.Fatal("missing install step")
		}
		text = install
	}
	if !scripted && !strings.Contains(text, "gemini") {
		t.Fatal("missing unchecked fixture harness")
	}
	previous := -1
	for _, name := range []string{"claude", "codex"} {
		label, _ := mcp.HarnessOwnModels(name)
		at := strings.Index(text, "\n"+label+" ("+name+")")
		line := testInstallWhoReadsLines[name] + "\n"
		current := strings.Index(text, line)
		if at <= previous || current <= at || strings.Count(text, line) != 1 {
			t.Fatalf("missing unique reader under %s's files", name)
		}
		previous = current
	}
	if strings.Contains(text, testInstallWhoReadsLines["gemini"]) || strings.Count(text, urInstallHarnessMailSwitchLine) != 1 {
		t.Fatal("unchecked harness displayed or mail switch not shown exactly once")
	}
	notice := strings.Index(text, urInstallHarnessMailSwitchLine)
	if notice <= previous {
		t.Fatal("mail switch preceded the readers")
	}
	if !scripted {
		if strings.Count(text, "[y/N]") != 1 || strings.Index(text, "Write these changes to 2 harnesses' files and seal them?") <= notice {
			t.Fatal("readers must precede the single approval")
		}
	} else if strings.Contains(text, "[y/N]") {
		t.Fatal("unexpected approval read")
	}
	written := mode == "approve" || mode == "--yes"
	seals, bad, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
	if err != nil || bad != 0 || (written && len(seals) != 2) || (!written && len(seals) != 0) {
		t.Fatalf("unexpected seals %d, bad %d, error %v", len(seals), bad, err)
	}
	for _, name := range []string{".claude.json", ".codex/config.toml", ".gemini/settings.json"} {
		if written && name != ".gemini/settings.json" {
			continue
		}
		if _, err := os.Stat(filepath.Join(home, name)); !os.IsNotExist(err) {
			t.Errorf("unexpected write to %s", name)
		}
	}
}
