// The approval that a command of ur waits for, asked for by the command itself where this computer can ask its person
// (approve_here.go; owner decision 1151), against a fake daemon.

package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A mailbox's daemon that has requests too.
type testUrApproveHereTarget struct {
	testUrMailTerminalTarget
	requests []*sidecar.SidecarRequestItem
	// how many lists more don't have them yet
	unlisted int
	// what a yes on the terminal decided, for a request that a presence key signs
	decided []string
}

func (self *testUrApproveHereTarget) pendingRequests(ctx context.Context, network string) ([]*sidecar.SidecarRequestItem, error) {
	if 0 < self.unlisted {
		self.unlisted -= 1
		return nil, nil
	}
	return self.requests, nil
}

func (self *testUrApproveHereTarget) decideRequest(ctx context.Context, network string, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error {
	self.decided = append(self.decided, approvalId.String()+" "+decision.Decision)
	return nil
}

func (self *testUrApproveHereTarget) cancelApproval(ctx context.Context, network string, approvalId sidecar.Id) error {
	return errors.New("nothing is cancelled here")
}

func (self *testUrApproveHereTarget) requestFile(ctx context.Context, network string, approvalId sidecar.Id, index int) (*sidecar.SupportFileShown, error) {
	return nil, errors.New("no request here names a file")
}

func (self *testUrApproveHereTarget) requestUnderHarness(ctx context.Context, call *sidecar.DaemonCall) bool {
	return false
}

// The request approvalId of this computer, which channel approves.
func testUrOwnRequestItem(t *testing.T, approvalId sidecar.Id, channel protocol.ApprovalChannel) *sidecar.SidecarRequestItem {
	t.Helper()
	item := testUrDnsRequestItem(t, "")
	item.ApprovalId, item.Channel, item.Review, item.Code = approvalId, channel, "a synthetic review", "7F3KQM"
	return item
}

// A reason that no daemon answers: the call itself fails.
const testUrUnlockFails = sidecar.PersonUnlockReason("test_fails")

// approvals.unlock, which answers with refused, or approves and runs approved. unlocks counts what it was asked.
func testUrUnlockMethod(refused sidecar.PersonUnlockReason, unlocks *int, approved func()) *sidecar.DaemonMethod {
	return &sidecar.DaemonMethod{
		Name: sidecar.DaemonMethodApprovalsUnlock, Confirm: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			*unlocks += 1
			if refused == testUrUnlockFails {
				return nil, errors.New("a synthetic failure")
			}
			if refused != "" {
				return &sidecar.DaemonApprovalsUnlockReply{Refused: refused}, nil
			}
			approved()
			return &sidecar.DaemonApprovalsUnlockReply{Approved: true}, nil
		},
	}
}

// ur mail address add asks for the unlock itself and prints the address alone, or prints none and says why. Where the
// computer tried and couldn't ask, the approval is another device's. A computer that can't ask, a command with no
// terminal and a program that reads JSON ask nobody.
func TestUrMailAddressAddAsksForItsApprovalHere(t *testing.T) {
	approvalId := sidecar.Id{0x5a, 9}
	command := "ur approve " + approvalId.String()
	for _, test := range []struct {
		name       string
		channel    protocol.ApprovalChannel
		other      bool
		refused    sidecar.PersonUnlockReason
		noTerminal bool
		json       bool
		unlocks    int
		stdout     string
		stderr     string
	}{
		{name: "unlocked", channel: sidecar.ApprovalChannelUnlock, unlocks: 1, stdout: "bo@acme.root.example\n"},
		{name: "declined", channel: sidecar.ApprovalChannelUnlock, refused: sidecar.PersonUnlockDeclined, unlocks: 1, stderr: "nothing was approved"},
		{name: "no display", channel: sidecar.ApprovalChannelUnlock, refused: sidecar.PersonUnlockNoDisplay, unlocks: 1, stdout: command + " on another approval-capable device", stderr: "nothing was approved"},
		{name: "a failed unlock", channel: sidecar.ApprovalChannelUnlock, refused: testUrUnlockFails, unlocks: 1, stdout: command + " on another approval-capable device", stderr: "a synthetic failure"},
		{name: "no terminal", channel: sidecar.ApprovalChannelUnlock, noTerminal: true, stdout: command + " on this computer"},
		{name: "json", channel: sidecar.ApprovalChannelUnlock, json: true, stdout: approvalId.String()},
		{name: "another device approves", stdout: command + " on another approval-capable device"},
		{name: "no presence key", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, stdout: command + " on another approval-capable device"},
		{name: "not among the requests", channel: sidecar.ApprovalChannelUnlock, other: true, stdout: command + " on this computer or another device that can approve it"},
	} {
		client := newTestUrMailTerminalClient()
		client.pending = &approvalId
		client.setStatus(&sidecar.MailClientStatus{Enabled: true})
		listed := approvalId
		if test.other {
			listed = sidecar.Id{0x5a, 10}
		}
		target := &testUrApproveHereTarget{
			testUrMailTerminalTarget: testUrMailTerminalTarget{client: client},
			requests:                 []*sidecar.SidecarRequestItem{testUrOwnRequestItem(t, listed, test.channel)},
		}
		// the terminal would show a question and wait for its answer
		target.requests[0].KeyMissing = test.channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
		unlocks := 0
		cli, terminal := startTestUrMailTerminalOn(t, target, []*sidecar.DaemonMethod{testUrUnlockMethod(test.refused, &unlocks, func() {
			client.stateLock.Lock()
			defer client.stateLock.Unlock()
			client.pending = nil
		})})
		if test.noTerminal {
			cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
		}
		args := []string{"ur", "mail", "address", "add", "bo"}
		if test.json {
			args = append(args, "--json")
		}
		code := cli.main(t.Context(), args)
		stdout, stderr := terminal.output()
		made := test.name == "unlocked"
		if made != (code == urExitOk) || made != slices.Equal(client.created, []string{"bo"}) || unlocks != test.unlocks {
			t.Errorf("%s: exit %d, made %v, %d unlocks: %q %q", test.name, code, client.created, unlocks, stdout, stderr)
		}
		if (made || test.stdout == "") && stdout != test.stdout || !strings.Contains(stdout, test.stdout) || !strings.Contains(stderr, test.stderr) || !made && strings.Contains(stdout, "@") {
			t.Errorf("%s: printed %q and %q", test.name, stdout, stderr)
		}
		if shown := terminal.tty.written.String(); (0 < test.unlocks) != strings.Contains(shown, "code 7F3KQM") || test.unlocks == 0 && shown != "" {
			t.Errorf("%s: the terminal showed %q", test.name, shown)
		}
	}
}

// One command is enough where the network's storage shows a moment later what this computer wrote: the request it filed,
// and the approval its person gave.
func TestUrMailAddressAddWaitsUntilItsOwnWritesAreRead(t *testing.T) {
	approvalId := sidecar.Id{0x5a, 11}
	for name, seen := range map[string]bool{"seen in time": true, "never seen": false} {
		client := newTestUrMailTerminalClient()
		client.pending = &approvalId
		client.setStatus(&sidecar.MailClientStatus{Enabled: true})
		target := &testUrApproveHereTarget{
			testUrMailTerminalTarget: testUrMailTerminalTarget{client: client}, unlisted: 3,
			requests: []*sidecar.SidecarRequestItem{testUrOwnRequestItem(t, approvalId, sidecar.ApprovalChannelUnlock)},
		}
		unlocks := 0
		cli, terminal := startTestUrMailTerminalOn(t, target, []*sidecar.DaemonMethod{testUrUnlockMethod("", &unlocks, func() {
			if seen {
				client.stateLock.Lock()
				defer client.stateLock.Unlock()
				client.unseen = 3
			}
		})})
		cli.settings.ApprovalSeenWait = time.Minute
		if !seen {
			cli.settings.ApprovalSeenWait = 100 * time.Millisecond
			target.unlisted = 0
		}
		code := cli.main(t.Context(), []string{"ur", "mail", "address", "add", "bo"})
		stdout, stderr := terminal.output()
		if unlocks != 1 || seen != (code == urExitOk) || seen != (stdout == "bo@acme.root.example\n") || seen == strings.Contains(stderr, "Run the same command again") {
			t.Errorf("%s: exit %d, %d unlocks: %q %q", name, code, unlocks, stdout, stderr)
		}
	}
}

// ur says to approve a request and to run the command again. Run at once after the yes, the command still answers the same
// request for a moment, and the request is on no list any more: the command goes on as soon as the daemon has read the yes,
// makes the address once, and names no approval to give.
func TestUrMailAddressAddGoesOnAfterAnApprovalAMomentAgo(t *testing.T) {
	approvalId := sidecar.Id{0x5a, 13}
	client := newTestUrMailTerminalClient()
	client.pending, client.unseen = &approvalId, 3
	client.setStatus(&sidecar.MailClientStatus{Enabled: true})
	cli, terminal := startTestUrMailTerminalOn(t, &testUrApproveHereTarget{testUrMailTerminalTarget: testUrMailTerminalTarget{client: client}}, nil)
	// a script repeats the command as well as a person does
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	// far longer than three calls take
	cli.settings.ApprovalSeenWait = 5 * time.Second
	code := cli.main(t.Context(), []string{"ur", "mail", "address", "add", "bo"})
	stdout, stderr := terminal.output()
	if code != urExitOk || stdout != "bo@acme.root.example\n" || strings.Contains(stderr, "ur approve") || !slices.Equal(client.created, []string{"bo"}) {
		t.Fatalf("exit %d, made %v: %q %q", code, client.created, stdout, stderr)
	}
}

// On a network whose mail add turned on, this computer asks to receive the mail a moment later, and add asks its person
// for that too, once. Whatever they answer, the address stands: it is all that stdout has, and stderr says what mail from
// outside waits for. A computer whose mail was on before is asked nothing it isn't asking already.
func TestUrMailAddressAddAsksToReceiveHere(t *testing.T) {
	approvalId := sidecar.Id{0x5a, 12}
	command := "ur approve " + approvalId.String()
	receives := &sidecar.MailClientStatus{Enabled: true, Receiver: sidecar.MailClientReceiverStatus{Running: true, Serving: true}}
	asks := &sidecar.MailClientStatus{Enabled: true, Receiver: sidecar.MailClientReceiverStatus{Running: true, ApprovalId: &approvalId}}
	// what the daemon still says right after mail was turned on
	stale := &sidecar.MailClientStatus{Enabled: true, Receiver: sidecar.MailClientReceiverStatus{NotReceiver: true, Problem: "mail is off"}}
	for _, test := range []struct {
		name       string
		statuses   []*sidecar.MailClientStatus
		on         bool
		refused    sidecar.PersonUnlockReason
		noTerminal bool
		noWait     bool
		unlocks    int
		stderr     string
		not        string
	}{
		{name: "allowed", statuses: []*sidecar.MailClientStatus{stale, stale, asks}, unlocks: 1, stderr: "getting ready to receive", not: command},
		{name: "declined", statuses: []*sidecar.MailClientStatus{stale, asks}, refused: sidecar.PersonUnlockDeclined, unlocks: 1, stderr: command + " on this computer"},
		{name: "no display", statuses: []*sidecar.MailClientStatus{asks}, refused: sidecar.PersonUnlockNoDisplay, unlocks: 1, stderr: command + " on another approval-capable device"},
		{name: "no terminal", statuses: []*sidecar.MailClientStatus{stale, asks}, noTerminal: true, stderr: command + " on this computer"},
		{name: "never asks in time", statuses: []*sidecar.MailClientStatus{stale, asks}, noWait: true, stderr: "can't arrive yet", not: command},
		{name: "receives already", statuses: []*sidecar.MailClientStatus{stale, receives}, stderr: urMailAwayWords, not: "can't arrive"},
		{name: "on before, and asking", on: true, statuses: []*sidecar.MailClientStatus{asks}, unlocks: 1, stderr: "getting ready to receive", not: command},
		{name: "on before, and not to receive", on: true, statuses: []*sidecar.MailClientStatus{stale}, stderr: "can't arrive yet: mail is off"},
	} {
		client := newTestUrMailTerminalClient()
		if test.on {
			client.setStatus(test.statuses[0])
		} else {
			client.setStatus(nil)
			client.enabledStatuses = test.statuses
		}
		target := &testUrApproveHereTarget{
			testUrMailTerminalTarget: testUrMailTerminalTarget{client: client},
			requests:                 []*sidecar.SidecarRequestItem{testUrOwnRequestItem(t, approvalId, sidecar.ApprovalChannelUnlock)},
		}
		unlocks := 0
		cli, terminal := startTestUrMailTerminalOn(t, target, []*sidecar.DaemonMethod{testUrUnlockMethod(test.refused, &unlocks, func() {})})
		if !test.noWait && !test.on {
			// ends at the answer it waits for, long before this
			cli.settings.MailReceivingWait = time.Minute
		}
		if test.noTerminal {
			cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
		}
		code := cli.main(t.Context(), []string{"ur", "mail", "address", "add", "bo"})
		stdout, stderr := terminal.output()
		if code != urExitOk || stdout != "bo@acme.root.example\n" || unlocks != test.unlocks || !slices.Equal(client.created, []string{"bo"}) {
			t.Errorf("%s: exit %d, made %v, %d unlocks: %q %q", test.name, code, client.created, unlocks, stdout, stderr)
		}
		if !strings.Contains(stderr, test.stderr) || test.not != "" && strings.Contains(stderr, test.not) {
			t.Errorf("%s: said %q", test.name, stderr)
		}
	}
}

// Removing an address takes the yes that names it and then the unlock, and a declined unlock leaves the address.
func TestUrMailAddressRemoveAsksForItsApprovalHere(t *testing.T) {
	for _, refused := range []sidecar.PersonUnlockReason{"", sidecar.PersonUnlockDeclined} {
		approvalId := sidecar.Id{0x5a, 11}
		client := newTestUrMailTerminalClient()
		client.pending = &approvalId
		client.addresses = []*sidecar.MailAddressLookup{{Known: true, Kind: protocol.MailAddressKind_MAIL_ADDRESS_ID, Address: "bo@acme.root.example"}}
		target := &testUrApproveHereTarget{
			testUrMailTerminalTarget: testUrMailTerminalTarget{client: client},
			requests:                 []*sidecar.SidecarRequestItem{testUrOwnRequestItem(t, approvalId, sidecar.ApprovalChannelUnlock)},
		}
		unlocks := 0
		cli, terminal := startTestUrMailTerminalOn(t, target, []*sidecar.DaemonMethod{testUrUnlockMethod(refused, &unlocks, func() {
			client.stateLock.Lock()
			defer client.stateLock.Unlock()
			client.pending = nil
		})}, "y")
		code := cli.main(t.Context(), []string{"ur", "mail", "address", "rm", "bo"})
		stdout, stderr := terminal.output()
		if removed := refused == ""; unlocks != 1 || removed != (code == urExitOk) || removed != slices.Equal(client.removed, []string{"bo"}) ||
			removed != strings.Contains(stdout, "bo@acme.root.example is removed") {
			t.Errorf("refused %q: exit %d, removed %v, %d unlocks: %q %q", refused, code, client.removed, unlocks, stdout, stderr)
		}
	}
}

// A message that waits goes out once the person approved it here, and is taken back where they said no: to the unlock,
// and to the question that comes before a presence key. Where this computer couldn't ask, it waits on, and goes out once
// another device approved it.
func TestUrMailSendAsksForItsApprovalHere(t *testing.T) {
	approvalId := sidecar.Id{0x73}
	for _, test := range []struct {
		name    string
		channel protocol.ApprovalChannel
		refused sidecar.PersonUnlockReason
		lines   []string
		unlocks int
		// another device approves it while it waits
		elsewhere bool
		sent      bool
	}{
		{name: "unlocked", channel: sidecar.ApprovalChannelUnlock, lines: []string{"y"}, unlocks: 1, sent: true},
		{name: "declined", channel: sidecar.ApprovalChannelUnlock, refused: sidecar.PersonUnlockDeclined, lines: []string{"y"}, unlocks: 1},
		{name: "a no before the presence key", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, lines: []string{"y", "n"}},
		{name: "no display", channel: sidecar.ApprovalChannelUnlock, refused: sidecar.PersonUnlockNoDisplay, lines: []string{"y"}, unlocks: 1, elsewhere: true, sent: true},
		{name: "no helper", channel: sidecar.ApprovalChannelUnlock, refused: sidecar.PersonUnlockNotInstalled, lines: []string{"y"}, unlocks: 1, elsewhere: true, sent: true},
		{name: "a failed unlock", channel: sidecar.ApprovalChannelUnlock, refused: testUrUnlockFails, lines: []string{"y"}, unlocks: 1, elsewhere: true, sent: true},
	} {
		sends := &testUrMailSends{holds: true, waiting: make(chan struct{}, 1), approved: make(chan struct{}), outcomes: []string{"delivered"}}
		unlocks := 0
		target := &testUrApproveHereTarget{
			testUrMailTerminalTarget: testUrMailTerminalTarget{client: newTestUrMailTerminalClient()},
			requests:                 []*sidecar.SidecarRequestItem{testUrOwnRequestItem(t, approvalId, test.channel)},
		}
		methods := append(sends.methods(), testUrUnlockMethod(test.refused, &unlocks, func() { close(sends.approved) }))
		cli, terminal := startTestUrMailTerminalOn(t, target, methods, test.lines...)
		cli.stdin = strings.NewReader("Hello")
		if test.elsewhere {
			go func() {
				<-sends.waiting
				close(sends.approved)
			}()
		}
		code := cli.main(t.Context(), []string{"ur", "mail", "send", "--to=ada@sender.example"})
		stdout, stderr := terminal.output()
		sends.stateLock.Lock()
		withdrawn := slices.Clone(sends.withdrawn)
		sends.stateLock.Unlock()
		ended, takenBack := "taken back: nothing was sent\n", []sidecar.Id{{0x72}}
		if test.sent {
			ended, takenBack = "delivered@sender.example: delivered\n", nil
		}
		if test.elsewhere {
			ended = "waiting for approval: run ur approve " + approvalId.String() + " on another approval-capable device, and it goes out. Ctrl-C takes it back.\n" + ended
		}
		if test.sent != (code == urExitOk) || !slices.Equal(withdrawn, takenBack) || unlocks != test.unlocks || stdout != ended || len(target.decided) != 0 {
			t.Errorf("%s: exit %d, taken back %v, %d unlocks, decided %v: %q %q", test.name, code, withdrawn, unlocks, target.decided, stdout, stderr)
		}
	}
}
