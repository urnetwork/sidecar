package main

// ur install after the person's mcp_mail switch replaced the per-install mail and calendar question (QD-1658,
// S-REACH-4; CA-156): nothing is asked of mail, so the diff's question is the one answer an install takes, Cursor's
// included, and nothing of mail is written or sealed; how to keep mail from every MCP harness is said after the
// who-reads line, after the diff and above the question (question fl-install-who-reads-mail-line).

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/mcp"
)

// Each harness's install takes one answer, the diff's: after the diff and the who-reads line it says how to keep mail
// from every MCP harness, asks nothing of mail, and writes no leave-out of the mail tools.
func TestInstallHarnessAsksNoMailQuestion(t *testing.T) {
	for _, harness := range mcp.HarnessNames() {
		home, state := t.TempDir(), t.TempDir()
		cli, tty := newTestInstallHarnessCli(t, home, state, "y")
		if code := cli.main(context.Background(), []string{"ur", "install", harness}); code != urExitOk {
			t.Fatalf("%s: exit %d:\n%s", harness, code, tty.written.String())
		}
		log := tty.written.String()
		diffAt := strings.Index(log, "+++ b")
		whoReadsAt := strings.Index(log, " reads through ur: ")
		lineAt := strings.Index(log, urInstallHarnessMailSwitchLine+"\n")
		questionAt := strings.Index(log, "[y/N]")
		if diffAt < 0 || whoReadsAt < diffAt || lineAt < whoReadsAt || questionAt < lineAt ||
			strings.Count(log, "--mcp-mail=off") != 1 || strings.Count(log, "[y/N]") != 1 ||
			strings.Contains(log, "read your mail and calendars through ur?") || !strings.Contains(log, "installed in "+harness) {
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
			if strings.Contains(string(content), "disabled_tools") || strings.Contains(string(content), "mcp__ur__mail_read") ||
				strings.Contains(string(content), "--mcp-mail") {
				t.Errorf("%s: %s leaves the mail tools out:\n%s", harness, filepath.Base(file.Path), content)
			}
		}
	}
}
