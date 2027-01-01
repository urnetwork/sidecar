// The sender part of mail.status against a fake daemon: ur mail status, and ur status's mail lines, print why this
// device's sender does not run where it does not, a test binary's refusal of the public resolvers included, and that it
// sends where it runs; a reply from a daemon that says nothing of a sender prints no sender line.

package cli

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/urhelp"
)

// Sets the status the fake daemon's mail client answers.
func (self *testUrMailClient) setStatus(status *sidecar.MailClientStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.status = status
}

// A sender's problem reaches ur mail status and ur status, and a running sender prints as sending with no problem.
func TestUrMailStatusPrintsTheSender(t *testing.T) {
	refused := &sidecar.MailClientStatus{
		Enabled: true,
		Network: &sidecar.MailNetworkStatus{Enabled: true},
		Sender:  sidecar.MailClientSenderStatus{Problem: sidecar.ErrMailSenderPublicResolver.Error()},
	}
	client := &testUrMailClient{status: refused}
	daemon := startTestControlDaemon(t, &testUrMailTarget{client: client}, nil)
	cli, stdout, _ := newTestUrCli(daemon.socketPath)
	ctx := context.Background()
	if code := cli.main(ctx, []string{"ur", "mail", "status"}); code != urExitOk {
		t.Fatalf("status: exit %d", code)
	}
	want := "sender:     not sending: " + sidecar.ErrMailSenderPublicResolver.Error() + "\n"
	if out := stdout.String(); !strings.Contains(out, want) {
		t.Fatalf("ur mail status printed %q", out)
	}
	stdout.Reset()
	printUrStatusMail(ctx, cli)
	if out := stdout.String(); !strings.Contains(out, want) {
		t.Fatalf("ur status's mail lines %q", out)
	}
	running := *refused
	running.Sender = sidecar.MailClientSenderStatus{Running: true}
	client.setStatus(&running)
	stdout.Reset()
	if code := cli.main(ctx, []string{"ur", "mail", "status"}); code != urExitOk {
		t.Fatalf("status: exit %d", code)
	}
	if out := stdout.String(); !strings.Contains(out, "sender:     sending\n") {
		t.Fatalf("with the sender running, ur mail status printed %q", out)
	}
}

// Where ur has no prover, as with --ephemeral, ur mail status says in plain words that it sends nothing outside the
// network, before the day from which the network may. ur mail's help never says so.
func TestUrMailStatusSaysThatThisUrSendsNothingOutside(t *testing.T) {
	status := &sidecar.MailClientStatus{Enabled: true, Sender: sidecar.MailClientSenderStatus{Problem: "synthetic reason of a developer", NoProver: true},
		Standing: &sidecar.AbuseStatus{Standing: sidecar.AbuseStandingProbation, Verified: true}}
	lines := formatUrMailStatus(nil, urMailStatusReplyOf(status), "")
	sender := slices.Index(lines, "sender:     not sending: "+urMailNoProver)
	internet := slices.IndexFunc(lines, func(line string) bool { return strings.HasPrefix(line, "internet: ") })
	if sender < 0 || internet < sender || strings.Contains(strings.Join(lines, "\n"), "synthetic reason") {
		t.Errorf("the lines %q", lines)
	}
	for _, command := range urHelpCommand("mail").All() {
		if strings.Contains(urhelp.Embedded().Page(urHelpCommand("mail"), command), "--ephemeral") {
			t.Errorf("the help of %s says that ur sends no mail outside the network", command.Name())
		}
	}
}

// The daemon's reply carries the sender's part as Status gave it, and a reply with none, a daemon's from before the
// part, prints no sender line rather than a sender that does not run.
func TestUrMailStatusReplyCarriesTheSender(t *testing.T) {
	reply := urMailStatusReplyOf(&sidecar.MailClientStatus{Sender: sidecar.MailClientSenderStatus{Problem: "this host composes no sender"}})
	if reply.Sender == nil || reply.Sender.Running || reply.Sender.Problem != "this host composes no sender" {
		t.Fatalf("the reply's sender %+v", reply.Sender)
	}
	if lines := formatUrMailStatus(nil, reply, ""); !slices.Contains(lines, "sender:     not sending: this host composes no sender") {
		t.Errorf("the lines %q", lines)
	}
	for _, line := range formatUrMailStatus(nil, &urMailStatusReply{Enabled: true, NetworkKnown: true}, "") {
		if strings.HasPrefix(line, "sender:") {
			t.Errorf("a reply with no sender part printed %q", line)
		}
	}
}

// Where the trash is not emptied, ur mail status says since when, why and what to do, and how many messages could not be
// erased whole; a trash that is emptied has no line.
func TestUrMailStatusTellsATrashThatIsNotEmptied(t *testing.T) {
	since := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	lines := func(trash *sidecar.MailTrashStatus) []string {
		return slices.DeleteFunc(formatUrMailStatus(nil, urMailStatusReplyOf(&sidecar.MailClientStatus{Enabled: true, Trash: trash}), ""), func(line string) bool {
			return !strings.HasPrefix(line, "trash:")
		})
	}
	if told := lines(nil); len(told) != 0 {
		t.Errorf("a trash that is emptied: %q", told)
	}
	start := "trash:      not emptied since " + sidecar.ToolMillisText(since.UnixMilli()) + ": "
	seen := map[string]bool{}
	for _, left := range []string{
		sidecar.MailTrashLeftClock, sidecar.MailTrashLeftOffline, sidecar.MailTrashLeftBusy, sidecar.MailTrashLeftQueued,
		sidecar.MailTrashLeftUnreadable, sidecar.MailTrashLeftFailed,
	} {
		told := lines(&sidecar.MailTrashStatus{Left: left, SinceTime: since})
		if len(told) != 1 || !strings.HasPrefix(told[0], start) || seen[told[0]] {
			t.Errorf("%s: %q", left, told)
			continue
		}
		seen[told[0]] = true
	}
	if told := lines(&sidecar.MailTrashStatus{UnerasedCount: 1}); !slices.Equal(told, []string{"trash:      1 deleted message couldn't be erased completely. It is tried again every day"}) {
		t.Errorf("one message left: %q", told)
	}
	if told := lines(&sidecar.MailTrashStatus{Left: sidecar.MailTrashLeftClock, SinceTime: since, UnerasedCount: 3}); len(told) != 2 || !strings.Contains(told[1], "3 deleted messages") {
		t.Errorf("a clock ahead and three messages left: %q", told)
	}
}

// A receiver that starts says from when mail comes in, where that is known, and says nothing of it once it receives.
func TestUrMailStatusSaysWhenMailComesIn(t *testing.T) {
	serveTime := time.UnixMilli(1798156800000)
	for _, c := range []struct {
		receiver sidecar.MailClientReceiverStatus
		millis   int64
		line     string
	}{
		{receiver: sidecar.MailClientReceiverStatus{Running: true, Listening: true}, line: "receiver:   starting"},
		{
			receiver: sidecar.MailClientReceiverStatus{Running: true, Listening: true, ServeTime: serveTime}, millis: serveTime.UnixMilli(),
			line: "receiver:   starting: mail comes in from 2026-12-25T00:00:00Z, once this device's key is known everywhere; senders try again until then",
		},
		{receiver: sidecar.MailClientReceiverStatus{Running: true, Listening: true, Serving: true}, line: "receiver:   receiving until mail is turned off here (ur mail disable)"},
	} {
		reply := urMailStatusReplyOf(&sidecar.MailClientStatus{Enabled: true, Receiver: c.receiver})
		if lines := formatUrMailStatus(nil, reply, ""); reply.ServeTimeMillis != c.millis || !slices.Contains(lines, c.line) {
			t.Errorf("%+v reads %d and %q", c.receiver, reply.ServeTimeMillis, lines)
		}
	}
}

// The daemon's reply and ur mail status tell the member of an indexer enclave that reads their incoming mail
// (DESIGN-COMPUTE §11.10).
func TestUrMailStatusTellsOfTheIndexerEnclave(t *testing.T) {
	notice := &sidecar.MailIndexerNotice{EnclaveId: sidecar.NewId(), SetUpBy: sidecar.NewId(), SetUpByName: "ana@studio.example", Provider: "cathedral",
		Disclosure: "A synthetic line.", MailAccess: "It reads each member's new mail."}
	reply := urMailStatusReplyOf(&sidecar.MailClientStatus{Enabled: true, IndexerNotice: notice})
	if lines := formatUrMailStatus(nil, reply, ""); reply.IndexerNotice != notice || !slices.ContainsFunc(lines, func(line string) bool {
		return strings.HasPrefix(line, "note:") && strings.Contains(line, notice.MailAccess) && strings.Contains(line, notice.Disclosure) && strings.Contains(line, notice.SetUpByName)
	}) {
		t.Errorf("the lines %q", lines)
	}
}

// ur mail status names each mail app on another computer whose TLS falls short, on a line of its own.
func TestUrMailStatusNamesTheMailAppsWhoseTlsFallsShort(t *testing.T) {
	reply := urMailStatusReplyOf(&sidecar.MailClientStatus{Enabled: true})
	reply.MailApps = []*sidecar.MailAppConnection{
		{Service: "imap", Address: "192.0.2.22", Problem: sidecar.MailAppProblemClassical, LastMillis: 1798104000000},
		{Service: "submission", Address: "192.0.2.23", Problem: sidecar.MailAppProblemOldTls, LastMillis: 1798104000000},
	}
	lines := formatUrMailStatus(nil, reply, "")
	for _, app := range reply.MailApps {
		if !slices.Contains(lines, "mail app:   "+app.Text()) {
			t.Errorf("no line names %s: %q", app.Address, lines)
		}
	}
}
