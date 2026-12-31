// Exercise the CLI and daemon together with public, synthetic DNS values.
package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A network-bound mail client with two copyable changes and a local key.
type testUrMailRecordsClient struct {
	testUrMailInboxClient
	recordsLock sync.Mutex
	actions     []string
	promptOnly  bool
}

// Record the full sequence presented by the daemon, including reads.
func (self *testUrMailRecordsClient) MailRecords(_ context.Context, request *sidecar.MailRecordsRequest) (*sidecar.MailRecords, error) {
	self.recordsLock.Lock()
	defer self.recordsLock.Unlock()
	self.actions = append(self.actions, request.Action)
	if self.promptOnly {
		return &sidecar.MailRecords{Domains: []*sidecar.MailDomain{
			{Kind: "label", Domain: "acct.example", Prompt: "another_device", Device: "sam-laptop\x1b[2J"},
			{Kind: "alias", Domain: "alias.example", Prompt: "ask_admin"},
		}}, nil
	}
	if request.Action == "apply" && request.Preview != "two" || request.Action == "replace" && request.Preview != "one" {
		return nil, sidecar.ErrMailRecordsApproval
	}
	return &sidecar.MailRecords{Preview: "two", Fixes: []string{"copy MX\x1b[2J", "copy SPF"}, Domains: []*sidecar.MailDomain{{
		Domain: "acct.example", Prompt: "fix", Records: []*sidecar.MailRecord{{Owner: "sel._domainkey.acct.example.", Type: "TXT", State: "wrong", Have: "before", Want: "after", Replacement: "one"}},
	}}}, nil
}

// Return a detached view of the observed sequence.
func (self *testUrMailRecordsClient) calls() []string {
	self.recordsLock.Lock()
	defer self.recordsLock.Unlock()
	return slices.Clone(self.actions)
}

// A synthetic daemon with a distinct originating-process check for writes.
type testUrMailRecordsTarget struct {
	testUrDaemonTarget
	client  *testUrMailRecordsClient
	refused bool
}

// Allow the default account or the named test network for an ordinary read.
func (self *testUrMailRecordsTarget) mailClient(network string) (urMailClient, error) {
	if network != "" && network != "acct" {
		return nil, errors.New("wrong network")
	}
	return self.client, nil
}

// Act on a network only for the confirmed local process.
func (self *testUrMailRecordsTarget) mailFlagsClient(_ context.Context, network string, pid int) (urMailInboxClient, error) {
	if self.refused || pid <= 0 || network != "acct" {
		return nil, errors.New("refused caller")
	}
	return self.client, nil
}

// A plain read shows the returned record and performs no repair.
func TestUrMailRecordsConfirmations(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "read", actions: []string{"read"}})
}

// Checking records performs no repair.
func TestUrMailRecordsConfirmationsCheck(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "check", args: []string{"--check"}, actions: []string{"check"}})
}

// A dry run stops after the repair preview.
func TestUrMailRecordsConfirmationsPreview(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "preview", args: []string{"fix", "--dry-run"}, actions: []string{"preview"}})
}

// An empty answer declines the repair.
func TestUrMailRecordsConfirmationsDefaultNo(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "no", args: []string{"fix"}, answers: []string{""}, actions: []string{"preview"}})
}

// Interactive repair fails closed without a terminal.
func TestUrMailRecordsConfirmationsNoTerminal(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "no terminal", args: []string{"fix"}, fail: true, actions: []string{"preview"}})
}

// Separate approvals permit the repair and key substitution.
func TestUrMailRecordsConfirmationsApproveBoth(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "approved", args: []string{"fix"}, answers: []string{"y", "y"}, actions: []string{"preview", "apply", "replace"}})
}

// Declining key substitution leaves the ordinary repair approved.
func TestUrMailRecordsConfirmationsOrdinaryOnly(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "ordinary only", args: []string{"fix"}, answers: []string{"y", "n"}, actions: []string{"preview", "apply"}})
}

// Scripted approval covers only the ordinary repair.
func TestUrMailRecordsConfirmationsWithYes(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "yes", args: []string{"fix", "--yes"}, actions: []string{"preview", "apply"}})
}

// A harness ancestor cannot authorize even a scripted repair.
func TestUrMailRecordsConfirmationsHarnessAncestor(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "ancestor", args: []string{"fix", "--yes"}, underHarness: true, fail: true})
}

// A daemon refusal stops a scripted repair after its preview.
func TestUrMailRecordsConfirmationsDaemonRefusal(t *testing.T) {
	testUrMailRecordsConfirmation(t, testUrMailRecordsCase{name: "daemon", args: []string{"fix", "--yes"}, denied: true, fail: true, actions: []string{"preview"}})
}

// One mailbox command and its permitted daemon actions.
type testUrMailRecordsCase struct {
	name                       string
	args, answers, actions     []string
	denied, underHarness, fail bool
}

// A dry run, a default No, an absent terminal and a harness ancestor can
// approve nothing. Even --yes cannot apply the separate key substitution.
func testUrMailRecordsConfirmation(t *testing.T, test testUrMailRecordsCase) {
	t.Helper()
	target := &testUrMailRecordsTarget{client: &testUrMailRecordsClient{}, refused: test.denied}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: slices.Clone(test.answers)}
	cli.openTty = func() (urTty, error) {
		if test.answers == nil {
			return nil, errUrNoTty
		}
		return tty, nil
	}
	cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return test.underHarness, nil }
	args := append([]string{"ur", "mail", "records"}, test.args...)
	code := cli.main(t.Context(), append(args, "--network=acct"))
	if (code != urExitOk) != test.fail || !slices.Equal(target.client.calls(), test.actions) {
		t.Fatalf("exit %d: %s, calls %v", code, stderr.String(), target.client.calls())
	}
	if strings.Contains(stdout.String(), "\x1b") {
		t.Fatal("terminal escape in preview")
	}
	if len(test.answers) > 0 && strings.Count(tty.written.String(), "Apply these 2 fixes?") != 1 {
		t.Fatalf("prompt %q", tty.written.String())
	}
	if test.name == "read" && !strings.Contains(stdout.String(), "  sel._domainkey.acct.example. TXT  unexpected value  after\n    found now: before\n") {
		t.Fatalf("missing record %q", stdout.String())
	}
}

// Confirm checks live in the daemon, even when a caller bypasses the CLI.
func TestUrMailRecordsUnconfirmedAndStatus(t *testing.T) {
	client := &testUrMailRecordsClient{}
	client.status = &sidecar.MailClientStatus{Enabled: true}
	target := &testUrMailRecordsTarget{client: client}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	request := &sidecar.MailRecordsRequest{Network: "acct", Action: "apply", Preview: "two"}
	for _, method := range []string{urMethodMailRecords, urMethodMailRecordsFix} {
		if err := cli.callDaemon(t.Context(), method, request, false, &sidecar.MailRecords{}); err == nil || len(client.calls()) != 0 {
			t.Fatal("unconfirmed write")
		}
	}
	printUrStatusMail(t.Context(), cli)
	if !strings.Contains(stdout.String(), "Mail records: 3 fixes · ur mail records fix") {
		t.Fatal(stdout.String())
	}
	doctor := &urDoctor{cli: cli}
	notes := doctor.mailRecords(t.Context())
	if len(notes) != 1 || !notes[0].note || notes[0].apply != nil || notes[0].message != "data, not doctor's: ur mail records fix" || !slices.Equal(client.calls(), []string{"read", "read"}) {
		t.Fatalf("doctor %+v, calls %v", notes, client.calls())
	}
}

// A label helps locate another device. It cannot create an action in
// the terminal, status or doctor, even with noninteractive confirmation.
func TestUrMailRecordsAnotherDevice(t *testing.T) {
	client := &testUrMailRecordsClient{promptOnly: true}
	client.status = &sidecar.MailClientStatus{Enabled: true}
	target := &testUrMailRecordsTarget{client: client}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return false, nil }
	if code := cli.main(t.Context(), []string{"ur", "mail", "records", "--network=acct"}); code != urExitOk {
		t.Fatal("records unavailable", code)
	}
	if !strings.Contains(stdout.String(), "acct.example  open URnetwork on sam-laptop") || !strings.Contains(stdout.String(), " to restore its key\n") ||
		!strings.Contains(stdout.String(), "alias.example  an Owner or Admin can fix this\n") || strings.Contains(stdout.String(), "\x1b") {
		t.Fatal("missing or unsafe prompt")
	}
	if code := cli.main(t.Context(), []string{"ur", "mail", "records", "fix", "--yes", "--network=acct"}); code != urExitOk {
		t.Fatal("empty preview failed", code)
	}
	printUrStatusMail(t.Context(), cli)
	doctor := &urDoctor{cli: cli}
	if len(doctor.mailRecords(t.Context())) != 0 || strings.Contains(stdout.String(), "ur mail records fix") ||
		!slices.Equal(client.calls(), []string{"read", "preview", "read", "read"}) {
		t.Fatal("device or role hint became a fix", client.calls())
	}
}
