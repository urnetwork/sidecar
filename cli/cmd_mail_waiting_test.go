// ur mail disable, waiting and cancel (§15.5, §14.5; owner decisions 1148, 1152): what each says before it asks, that a
// no changes nothing, and what it says when the daemon can't do it.

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon's outbox and its mail's switch, as the four methods show them.
type testUrMailOutbox struct {
	stateLock sync.Mutex
	others    sidecar.MailOtherReceivers
	sends     []*sidecar.DaemonMailWaitingSend
	domains   []*sidecar.DaemonMailDomainOutcome
	cancelErr error
	stands    bool
	// what was changed, in order
	changes []string
}

func (self *testUrMailOutbox) took() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.changes)
}

func (self *testUrMailOutbox) methods() []*sidecar.DaemonMethod {
	// a handler that takes its params strictly and holds the lock
	method := func(name string, confirm bool, params func() any, answer func(params any) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			value := params()
			if err := decodeUrParams(call, value); err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return answer(value)
		}}
	}
	network := func() any { return &sidecar.DaemonMailNetworkParams{} }
	return []*sidecar.DaemonMethod{
		method(sidecar.DaemonMethodMailOtherReceivers, false, network, func(any) (any, error) {
			return &sidecar.DaemonMailOtherReceiversReply{Others: string(self.others)}, nil
		}),
		method(sidecar.DaemonMethodMailWaitingSends, false, network, func(any) (any, error) {
			return &sidecar.DaemonMailWaitingSendsReply{Sends: self.sends}, nil
		}),
		method(sidecar.DaemonMethodMailDisable, true, network, func(any) (any, error) {
			self.changes = append(self.changes, "disable")
			return &sidecar.DaemonMailDisableReply{PermissionStands: self.stands}, nil
		}),
		method(sidecar.DaemonMethodMailCancelSend, true, func() any { return &sidecar.DaemonMailSendResultParams{} }, func(params any) (any, error) {
			if self.cancelErr != nil {
				return nil, self.cancelErr
			}
			self.changes = append(self.changes, "cancel "+params.(*sidecar.DaemonMailSendResultParams).SendId.String())
			return &sidecar.DaemonMailSendResultReply{Domains: self.domains}, nil
		}),
	}
}

// The question says who receives once this computer doesn't. A no leaves mail on, a yes turns it off once, and what still
// waits to go out is told.
func TestUrMailDisableSaysWhoReceivesThen(t *testing.T) {
	for others, want := range map[sidecar.MailOtherReceivers]string{
		sidecar.MailOtherReceiversSome:    "Another of the network's devices goes on receiving.",
		sidecar.MailOtherReceiversNone:    "No other device receives the network's mail, so its senders try again",
		sidecar.MailOtherReceiversUnknown: "If no other device receives the network's mail",
	} {
		outbox := &testUrMailOutbox{others: others, sends: []*sidecar.DaemonMailWaitingSend{{SendId: sidecar.Id{0x51}}}, stands: others == sidecar.MailOtherReceiversUnknown}
		cli, terminal := startTestUrMailTerminal(t, newTestUrMailTerminalClient(), outbox.methods(), "n", "y")
		if code := testUrRun(cli, "mail", "disable"); code != urExitOk || len(outbox.took()) != 0 {
			t.Fatalf("%q, a no: exit %d, %v", others, code, outbox.took())
		}
		if question := terminal.tty.written.String(); !strings.Contains(question, want) {
			t.Errorf("%q asks %q", others, question)
		}
		terminal.output()
		if code := testUrRun(cli, "mail", "disable"); code != urExitOk || !slices.Equal(outbox.took(), []string{"disable"}) {
			t.Fatalf("%q, a yes: exit %d, %v", others, code, outbox.took())
		}
		stdout, stderr := terminal.output()
		if !strings.Contains(stdout, "ur mail enable turns it on again") || !strings.Contains(stdout, "still waits to go out (1)") || outbox.stands != strings.Contains(stderr, "can't see that yet") {
			t.Errorf("%q: %q, %q", others, stdout, stderr)
		}
	}
}

// Mail that is off here already asks nothing.
func TestUrMailDisableTwice(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.status = &sidecar.MailClientStatus{DisabledHere: true}
	outbox := &testUrMailOutbox{}
	cli, terminal := startTestUrMailTerminal(t, client, outbox.methods())
	code := testUrRun(cli, "mail", "disable")
	stdout, _ := terminal.output()
	if code != urExitOk || !strings.Contains(stdout, "off on this computer already") || terminal.tty.written.String() != "" || len(outbox.took()) != 0 {
		t.Errorf("exit %d, %q, asked %q, %v", code, stdout, terminal.tty.written.String(), outbox.took())
	}
}

// What waits is listed with its id, its recipients and its subject, and no text of a mail acts on the terminal. A paired
// device names the receiver that holds the list.
func TestUrMailWaitingLists(t *testing.T) {
	client := newTestUrMailTerminalClient()
	sendId := sidecar.Id{0x51}
	outbox := &testUrMailOutbox{sends: []*sidecar.DaemonMailWaitingSend{
		{SendId: sendId, From: "bo@acme.root.example", Recipients: []string{"ada@sender.example", "cy@other.example"}, Subject: testUrMailHostile, CreateTimeMillis: 1794312000000},
		{SendId: sidecar.Id{0x52}, Recipients: []string{"dee@other.example"}},
	}}
	cli, terminal := startTestUrMailTerminal(t, client, outbox.methods())
	if code := testUrRun(cli, "mail", "waiting"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	stdout, _ := terminal.output()
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], sendId.String()+"  ") || !strings.HasSuffix(lines[0], "to ada@sender.example, cy@other.example: "+testUrMailHostileShown) ||
		!strings.HasSuffix(lines[1], "to dee@other.example: (no subject)") || !strings.Contains(lines[2], "ur mail cancel") || strings.ContainsRune(stdout, '\x1b') {
		t.Errorf("listed %q", lines)
	}
	if code := testUrRun(cli, "mail", "waiting", "--json"); code != urExitOk {
		t.Fatalf("--json: exit %d", code)
	}
	stdout, _ = terminal.output()
	reply := &sidecar.DaemonMailWaitingSendsReply{}
	if err := json.Unmarshal([]byte(stdout), reply); err != nil || len(reply.Sends) != 2 || reply.Sends[0].Subject != testUrMailHostile || strings.ContainsRune(stdout, '\x1b') {
		t.Errorf("--json: %v, %q", err, stdout)
	}
	outbox.sends = nil
	for _, each := range []struct {
		place *sidecar.MailPlace
		want  string
	}{
		{want: "no mail waits to go out"},
		{place: &sidecar.MailPlace{Kind: sidecar.MailPlaceRemote, Receiver: &sidecar.MailPlaceReceiver{SidecarId: sidecar.Id{0x61}, Name: "study"}, Online: true}, want: "from study: ur mail waiting there"},
	} {
		client.place = each.place
		code := testUrRun(cli, "mail", "waiting")
		if stdout, _ := terminal.output(); code != urExitOk || !strings.Contains(stdout, each.want) {
			t.Errorf("nothing waits: exit %d, %q lacks %q", code, stdout, each.want)
		}
	}
}

// The question names the mail. A yes takes it back once, and says which part of it had gone already. A mail that went
// meanwhile, and an id that is none, are told in words.
func TestUrMailCancelTakesOneBack(t *testing.T) {
	sendId := sidecar.Id{0x51}
	outbox := &testUrMailOutbox{
		sends: []*sidecar.DaemonMailWaitingSend{{SendId: sendId, Recipients: []string{"ada@sender.example"}, Subject: "Hi"}},
		domains: []*sidecar.DaemonMailDomainOutcome{
			{Domain: "other.example", Outcome: uint32(sidecar.SmtpOutcomeSent)}, {Domain: "sender.example", Outcome: uint32(sidecar.SmtpOutcomeCancelled)},
		},
	}
	cli, terminal := startTestUrMailTerminal(t, newTestUrMailTerminalClient(), outbox.methods(), "n", "y", "y")
	if code := testUrRun(cli, "mail", "cancel", sendId.String()); code != urExitOk || len(outbox.took()) != 0 {
		t.Fatalf("a no: exit %d, %v", code, outbox.took())
	}
	if question := terminal.tty.written.String(); !strings.Contains(question, "to ada@sender.example: Hi?") {
		t.Errorf("asked %q", question)
	}
	terminal.output()
	if code := testUrRun(cli, "mail", "cancel", sendId.String()); code != urExitOk || !slices.Equal(outbox.took(), []string{"cancel " + sendId.String()}) {
		t.Fatalf("a yes: exit %d, %v", code, outbox.took())
	}
	if stdout, _ := terminal.output(); !strings.Contains(stdout, "nothing goes to sender.example") || !strings.Contains(stdout, "sent already, before you took it back: other.example") {
		t.Errorf("said %q", stdout)
	}
	outbox.cancelErr = fmt.Errorf("%w: a host has it", sidecar.ErrMailSendNotWaiting)
	code := testUrRun(cli, "mail", "cancel", sendId.String())
	if _, stderr := terminal.output(); code != urExitFailed || !strings.Contains(stderr, "doesn't wait any more") {
		t.Errorf("a mail that went: exit %d, %q", code, stderr)
	}
	code = testUrRun(cli, "mail", "cancel", "otter")
	if _, stderr := terminal.output(); code != urExitFailed || !strings.Contains(stderr, "the id that ur mail waiting shows") {
		t.Errorf("no id: exit %d, %q", code, stderr)
	}
}
