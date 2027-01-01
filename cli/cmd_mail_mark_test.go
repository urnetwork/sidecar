// ur mail mark, codes and unsubscribe against a fake mailbox (cmd_mail_mark.go).

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/timezone"
)

// Each option changes its one flag of exactly the messages named, and nothing without a terminal or with two options.
func TestUrMailMarkSetsOneFlag(t *testing.T) {
	client := newTestUrMailTerminalClient()
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	first, second := testUrMailInboxMessage(1, "").Id, testUrMailInboxMessage(2, "").Id
	for option, expected := range map[string]string{
		"--read": `{"seen":true}`, "--unread": `{"seen":false}`, "--flag": `{"flagged":true}`, "--unflag": `{"flagged":false}`,
		"--archive": `{"archive":true}`, "--inbox": `{"archive":false}`, "--spam": `{"verdict":"spam"}`, "--not-spam": `{"verdict":"not_spam"}`,
	} {
		client.inbox.flags, client.inbox.flagRefs = nil, nil
		if code := testUrRun(cli, "mail", "mark", first, second, option); code != urExitOk || len(client.inbox.flags) != 1 {
			_, stderr := terminal.output()
			t.Fatalf("%s: exit %d, %d changes: %s", option, code, len(client.inbox.flags), stderr)
		}
		refs := client.inbox.flagRefs[0]
		if changed, err := json.Marshal(client.inbox.flags[0]); err != nil || string(changed) != expected || len(refs) != 2 || refs[0].String() != first || refs[1].String() != second {
			t.Errorf("%s changed %s of %v: %v", option, changed, refs, err)
		}
	}
	client.inbox.flags = nil
	if code := testUrRun(cli, "mail", "mark", first, "--read", "--spam"); code == urExitOk {
		t.Error("two marks at once were taken")
	}
	if code := testUrRun(cli, "mail", "mark", first); code == urExitOk {
		t.Error("no mark was taken")
	}
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal in this test") }
	if code := testUrRun(cli, "mail", "mark", first, "--read"); code != urExitFailed || len(client.inbox.flags) != 0 {
		t.Errorf("with no terminal: exit %d, %d changes", code, len(client.inbox.flags))
	}
}

// Codes that came by mail show with the address they came to. A login's own, which takes an unlock, does not.
func TestUrMailCodes(t *testing.T) {
	client := newTestUrMailTerminalClient()
	client.codes = append(newTestUrMailAppClient().codes, &sidecar.MailOneTimeCode{Code: "1\x1b[2J", Source: sidecar.MailOneTimeCodeMail, Address: "bo@acme.root.example"})
	cli, terminal := startTestUrMailTerminal(t, client, nil)
	if code := testUrRun(cli, "mail", "codes"); code != urExitOk {
		_, stderr := terminal.output()
		t.Fatalf("exit %d: %s", code, stderr)
	}
	stdout, _ := terminal.output()
	if !strings.HasPrefix(stdout, "902144  ") || !strings.Contains(stdout, "  shop@otter-4821.acme.root.example\n") || strings.Contains(stdout, "418207") || strings.ContainsRune(stdout, '\x1b') {
		t.Errorf("printed %q", stdout)
	}
	if code := testUrRun(cli, "mail", "codes", "--json"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	reply := &urMailCodesReply{}
	if stdout, _ := terminal.output(); json.Unmarshal([]byte(stdout), reply) != nil || len(reply.Codes) != 2 {
		t.Errorf("printed %q", stdout)
	}
	client.codes = nil
	if code := testUrRun(cli, "mail", "codes"); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if stdout, _ := terminal.output(); stdout != "no codes came by mail in the last hour\n" {
		t.Errorf("printed %q", stdout)
	}
}

// A mailbox whose lists answer as a test sets them, one answer a call and the last one from then on.
type testUrMailListsClient struct {
	*testUrMailInboxClient
	answers []error
	result  *sidecar.MailUnsubscribeResult
	asked   []string
}

func (self *testUrMailListsClient) Unsubscribe(ctx context.Context, ref sidecar.MailMessageRef, args *sidecar.MailUnsubscribeArgs) (*sidecar.MailUnsubscribeResult, error) {
	self.asked = append(self.asked, ref.String())
	if 0 < len(self.answers) {
		err := self.answers[0]
		self.answers = self.answers[1:]
		return nil, err
	}
	return self.result, nil
}

type testUrMailListsTarget struct {
	testUrMailTerminalTarget
	lists *testUrMailListsClient
}

func (self *testUrMailListsTarget) mailFlagsClient(ctx context.Context, network string, pid int) (urMailInboxClient, error) {
	return self.lists, nil
}

// A list is asked only after a yes, for a message that is a list's, and each answer has its words.
func TestUrMailUnsubscribeAsksFirst(t *testing.T) {
	client := newTestUrMailTerminalClient()
	lists := &testUrMailListsClient{testUrMailInboxClient: &client.inbox}
	target := &testUrMailListsTarget{testUrMailTerminalTarget: testUrMailTerminalTarget{client: client}, lists: lists}
	cli, terminal := startTestUrMailTerminalOn(t, target, nil)
	id := client.inbox.read.Id
	if code := testUrRun(cli, "mail", "unsubscribe", id); code != urExitFailed || terminal.tty.written.Len() != 0 || len(lists.asked) != 0 {
		t.Fatalf("no list: exit %d, asked %v", code, lists.asked)
	}
	terminal.output()
	client.inbox.read.ListMail = true
	at := time.Date(2026, 12, 26, 15, 4, 0, 0, timezone.DeviceLocation())
	device := &sidecar.TimeZone{Name: timezone.Device(), Location: timezone.DeviceLocation()}
	local := at.Format(time.RFC3339) + " (" + device.Text() + ")"
	for _, testCase := range []struct {
		line    string
		answers []error
		state   string
		words   string
		failed  bool
		asked   int
		before  int64
	}{
		{line: "n", words: "nothing changed"},
		{line: "y", state: sidecar.MailUnsubscribeStateSent, words: "unsubscribed", asked: 1},
		{line: "y", state: sidecar.MailUnsubscribeStateSent, words: "the list isn't asked again: it was asked on " + local + "\nunsubscribed\n", asked: 1,
			before: at.UnixMilli()},
		{line: "y", state: sidecar.MailUnsubscribeStateQueued, words: "asks it again", asked: 1},
		{line: "y", state: sidecar.MailUnsubscribeStateRefused, words: "refused to unsubscribe you", failed: true, asked: 1},
		{line: "y", answers: []error{sidecar.ErrMailUnsubscribeSignature}, words: "nothing proves", failed: true, asked: 1},
		{line: "y", answers: []error{&sidecar.ApprovalPendingError{ApprovalId: sidecar.Id{0x73}}}, words: "ur approve " + (sidecar.Id{0x73}).String(), failed: true, asked: 1},
	} {
		terminal.tty.lines, lists.asked = []string{testCase.line}, nil
		lists.answers, lists.result = testCase.answers, &sidecar.MailUnsubscribeResult{State: testCase.state, AskedBeforeMillis: testCase.before}
		code := testUrRun(cli, "mail", "unsubscribe", id)
		stdout, stderr := terminal.output()
		if (code != urExitOk) != testCase.failed || !strings.Contains(stdout+stderr, testCase.words) || !slices.Equal(lists.asked, slices.Repeat([]string{id}, testCase.asked)) {
			t.Errorf("%q: exit %d, %q, %q, asked %v", testCase.words, code, stdout, stderr, lists.asked)
		}
	}
	if strings.ContainsRune(terminal.tty.written.String(), '\x1b') {
		t.Errorf("the question %q", terminal.tty.written.String())
	}
}
