package main

// ur install-harness after the person's mcp_mail switch replaced the per-install mail and calendar question (QD-1658,
// S-REACH-4; CA-156): one line names the harness's own model and how to keep mail from every MCP harness, nothing is
// asked of mail, so the diff's question is the one answer an install takes, Cursor's included, and nothing of mail is
// written or sealed.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/mcp"
)

// Each harness's install takes one answer, the diff's: before the diff it says in one line who reads its mail and how
// to keep mail from every MCP harness, asks nothing of mail, and writes no leave-out of the mail tools.
func TestInstallHarnessAsksNoMailQuestion(t *testing.T) {
	for _, harness := range mcp.HarnessNames() {
		home, state := t.TempDir(), t.TempDir()
		cli, tty := newTestInstallHarnessCli(t, home, state, "y")
		if code := cli.main(context.Background(), []string{"ur", "install-harness", harness}); code != urExitOk {
			t.Fatalf("%s: exit %d:\n%s", harness, code, tty.written.String())
		}
		log := tty.written.String()
		lineAt := strings.Index(log, "ur models set --mcp-mail=off")
		diffAt := strings.Index(log, "+++ b")
		if lineAt < 0 || diffAt < lineAt || strings.Contains(log, "read your mail and calendars through ur?") ||
			!strings.Contains(log, urInstallHarnessOwnModels[harness].provider) || !strings.Contains(log, "installed in "+harness) {
			t.Fatalf("%s: the install's log:\n%s", harness, log)
		}
		seals, unreadable, err := mcp.ReadHarnessSeals(state, cli.ingest.HarnessConfigByteCount)
		if err != nil || unreadable != 0 || len(seals) != 1 || seals[0].RetiredMailAsk != "" {
			t.Fatalf("%s: the seal %+v, %v", harness, seals, err)
		}
		for _, file := range seals[0].Files {
			content, err := os.ReadFile(file.Path)
			if err != nil {
				continue
			}
			if strings.Contains(string(content), "disabled_tools") || strings.Contains(string(content), "mcp__ur__mail_read") {
				t.Errorf("%s: %s leaves the mail tools out:\n%s", harness, filepath.Base(file.Path), content)
			}
		}
	}
}

// Every harness ur installs into names its own model in the line, so a harness added later cannot install silent.
func TestInstallHarnessMailLineForEveryHarness(t *testing.T) {
	for _, harness := range mcp.HarnessNames() {
		line := urInstallHarnessMailLine(harness)
		if line == "" || !strings.Contains(line, "--mcp-mail=off") || !strings.HasSuffix(line, "\n") {
			t.Errorf("%s: %q", harness, line)
		}
	}
	if urInstallHarnessMailLine("notepad") != "" {
		t.Error("a harness ur does not install into is named")
	}
	names := []string{}
	for harness := range urInstallHarnessOwnModels {
		names = append(names, harness)
	}
	slices.Sort(names)
	if want := slices.Sorted(slices.Values(mcp.HarnessNames())); !slices.Equal(names, want) {
		t.Errorf("the line names %v, ur installs into %v", names, want)
	}
}
