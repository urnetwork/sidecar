// What ur says of the network's mail indexer to a member who didn't set it up.

package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

type testUrMailIndexerNotice struct {
	testUrDaemonTarget
	notice *sidecar.EnclaveIndexerNotice
	asked  bool
}

func (self *testUrMailIndexerNotice) mailIndexerNotice(ctx context.Context, call *sidecar.DaemonCall, params *urMailIndexerNoticeParams) (*sidecar.EnclaveIndexerNotice, error) {
	self.asked = params.Ask
	return self.notice, nil
}

func TestUrMailIndexerSaysWhoCanRead(t *testing.T) {
	const warning = "Cathedral and anyone with URnetwork's account key can read this mail, including password reset messages."
	now := time.Now()
	target := &testUrMailIndexerNotice{}
	daemon := startTestControlDaemon(t, target, nil)
	run := func() string {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		if code := cli.main(t.Context(), []string{"ur", "mail", "indexer"}); code != urExitOk {
			t.Fatal(code, stderr.String())
		}
		return stdout.String()
	}
	if said := run(); !strings.Contains(said, "no cloud computer") || !target.asked {
		t.Fatalf("with none: %q, asked %t", said, target.asked)
	}

	target.notice = &sidecar.EnclaveIndexerNotice{
		EnclaveId: sidecar.NewId(), Provider: sidecar.EnclaveProviderCathedral, MailAccess: warning, SignerName: "ada@example.com\x1b[2J",
		SignerDevice: "desk", Designated: now, ReadAt: now.Add(24 * time.Hour), SavedMail: sidecar.EnclaveSavedMailNotShared,
	}
	said := run()
	for _, part := range []string{warning, "ada@example.com", "set it up on desk", "new mail from", "hasn't answered this device yet", "ur mail indexer grant"} {
		if !strings.Contains(said, part) {
			t.Errorf("the notice lacks %q: %s", part, said)
		}
	}
	if strings.Contains(said, "\x1b") || strings.Contains(said, "new computer") {
		t.Errorf("the notice: %q", said)
	}

	target.notice.Mine, target.notice.Receiving, target.notice.Answered = true, true, now
	target.notice.Restarted, target.notice.StarterDevice, target.notice.SavedMail = true, "shelf", sidecar.EnclaveSavedMailShared
	said = run()
	for _, part := range []string{warning, "you set it up", "new mail now", "last answered this device", "ur mail indexer revoke", "shelf started it on a new computer"} {
		if !strings.Contains(said, part) {
			t.Errorf("the notice lacks %q: %s", part, said)
		}
	}
	for _, word := range []string{"genuine", "checked", "verified", "secure"} {
		if strings.Contains(strings.ToLower(said), word) {
			t.Errorf("the notice says %q of a computer that gives no evidence", word)
		}
	}
}
