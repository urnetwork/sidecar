package cli

// ur harness's Mark these read (cmd_harness.go's /read; MAILCAL-M13-10; DESIGN-COMPUTE §23.4's Seen row): after a
// mail_summary card, /read typed on the terminal sends the daemon's mail.flags confirmed with the seen flag on the
// cited messages alone; a view reading stdin, no person's input, offers and marks nothing. Synthetic values only.

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A mail.flags stand-in recording each call; and a summary card citing the first of two messages.
func testUrHarnessMailSummary(t *testing.T, fake *testUrHarnessDaemon) (func(daemon *sidecar.Daemon), string, []string) {
	t.Helper()
	register := func(daemon *sidecar.Daemon) {
		fake.register(daemon)
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urMethodMailFlags, Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				fake.record(urMethodMailFlags, call)
				return &sidecar.MailInboxFlagsResult{}, nil
			}})
		if err != nil {
			panic(err)
		}
	}
	ids := []string{"202612/" + sidecar.NewId().String(), "202612/" + sidecar.NewId().String()}
	messages := []*sidecar.HarnessMailSummaryMessage{
		{Id: ids[0], Sender: "Ada <ada@sender.example>", Subject: "Invoice due", TimeMillis: 1, Labels: []string{}, Trust: "untrusted", Cited: true},
		{Id: ids[1], Sender: "News <news@sender.example>", Subject: "Weekly", TimeMillis: 2, Labels: []string{}, Trust: "untrusted"},
	}
	event := sidecar.NewHarnessEvent(sidecar.HarnessEventMailSummary)
	event.Agent, event.Seq = fake.agent.Agent, 1
	for name, value := range map[string]any{"messages": messages, "cited": []string{ids[0]}, "text": "Pay " + ids[0] + " first."} {
		if err := event.SetField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return register, string(raw), ids
}

// The person's /read after a summary card marks its cited message read through mail.flags, confirmed, and no other.
func TestUrHarnessMailSummaryMarkRead(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	register, raw, ids := testUrHarnessMailSummary(t, fake)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	tty := &testUrHarnessTty{lines: make(chan string)}
	cli.openTty = func() (urTty, error) { return tty, nil }
	finished := make(chan int, 1)
	go func() {
		finished <- cli.main(context.Background(), []string{"ur", "harness"})
	}()
	fake.queue(1, false, raw)
	stdout.awaitContains(t, "/read marks the 1 messages in the summary read")
	if !strings.Contains(stdout.String(), "not in the summary: News") {
		t.Fatalf("the card: %s", stdout.String())
	}
	tty.lines <- "/read"
	call := fake.await(t, urMethodMailFlags)
	params := &urMailFlagsParams{}
	if err := json.Unmarshal(call.params, params); err != nil || !call.confirmed || !slices.Equal(params.Ids, []string{ids[0]}) ||
		params.Seen == nil || !*params.Seen || params.Flagged != nil || params.Trash != nil {
		t.Fatalf("mail.flags %+v: %s", call, call.params)
	}
	stdout.awaitContains(t, "marked 1 messages read")
	tty.lines <- "/quit"
	select {
	case code := <-finished:
		if code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
	case <-time.After(urTestTimeout):
		t.Fatal("the view did not end at /quit")
	}
	if n := len(fake.callsOf(urMethodMailFlags)); n != 1 {
		t.Fatalf("%d flag calls", n)
	}
}

// A view whose lines come from stdin, no person's terminal, neither offers /read nor marks anything.
func TestUrHarnessMailSummaryStdinMarksNothing(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	register, raw, _ := testUrHarnessMailSummary(t, fake)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	stdout := newSyncBuffer()
	cli.stdout = stdout
	fake.queue(1, false, raw)
	fake.queue(1, true)
	cli.stdin = strings.NewReader("/read\n")
	if code := cli.main(context.Background(), []string{"ur", "harness", "--plain"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "/read marks") || len(fake.callsOf(urMethodMailFlags)) != 0 {
		t.Fatalf("a stdin view offered or marked: %s", stdout.String())
	}
}
