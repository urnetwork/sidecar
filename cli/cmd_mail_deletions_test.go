// ur mail deletions against a fake daemon: what is listed, that nothing is sent without a yes on the terminal, and that the
// answer names what the question named. The daemon's own checks are the core's tests (mail_unchecked_daemon_test.go).

package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

type testUrMailDeletions struct {
	reviews []*sidecar.MailUncheckedReview
	// what the next answer comes to, unread where it is no reply, and the answers that came
	reply    any
	answered []*sidecar.DaemonMailUncheckedAnswerParams
	// the listing's own params
	listed []*sidecar.DaemonMailUncheckedParams
}

func (self *testUrMailDeletions) methods() []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{Name: sidecar.DaemonMethodMailUnchecked, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonMailUncheckedParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.listed = append(self.listed, params)
			return &sidecar.DaemonMailUncheckedReply{Reviews: self.reviews}, nil
		}},
		{Name: sidecar.DaemonMethodMailUncheckedAnswer, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonMailUncheckedAnswerParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			self.answered = append(self.answered, params)
			return self.reply, nil
		}},
	}
}

func newTestUrMailDeletions() *testUrMailDeletions {
	return &testUrMailDeletions{
		reviews: []*sidecar.MailUncheckedReview{
			{SidecarId: sidecar.Id{0x51}, Device: "old-phone", LoginCount: 4, LoginNames: []string{"Bank", testUrMailHostile}, LoginMoreCount: 2, MessageCount: 1, Review: "the phone's"},
			{SidecarId: sidecar.Id{0x52}, MessageCount: 7, Review: "the nameless one's"},
			{SidecarId: sidecar.Id{0x53}, Device: "tablet", LoginCount: 1, Review: "the first tablet's"},
			{SidecarId: sidecar.Id{0x54}, Device: "Tablet", LoginCount: 2, Review: "the second tablet's"},
		},
		reply: &sidecar.DaemonMailUncheckedReply{Answered: &sidecar.MailUncheckedAnswered{LoginCount: 4, MessageCount: 1}},
	}
}

// Each removed device has a line: its name, or its id where it has none or shares it. No name acts on the
// terminal.
func TestUrMailDeletionsLists(t *testing.T) {
	deletions := newTestUrMailDeletions()
	cli, terminal := startTestUrMailTerminal(t, newTestUrMailTerminalClient(), deletions.methods())
	if code := testUrRun(cli, "mail", "deletions"); code != urExitOk {
		_, stderr := terminal.output()
		t.Fatalf("exit %d, %q", code, stderr)
	}
	stdout, _ := terminal.output()
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	want := []string{
		"old-phone: 4 logins (Bank, " + testUrMailHostileShown + " and 2 more) and 1 message",
		sidecar.Id{0x52}.String() + ": 7 messages",
		"tablet (" + sidecar.Id{0x53}.String() + "): 1 login",
		"Tablet (" + sidecar.Id{0x54}.String() + "): 2 logins",
	}
	if len(lines) != 6 || !strings.Contains(lines[0], "nothing is gone yet") || !slices.Equal(lines[1:5], want) || !strings.Contains(lines[5], "ur mail deletions keep") ||
		strings.ContainsRune(stdout, '\x1b') {
		t.Errorf("listed %q", lines)
	}
	scope := sidecar.MemberReviewScope{Network: sidecar.Id{0x11}.String(), SidecarId: sidecar.Id{0x12}, Generation: 7, MemberId: sidecar.Id{0x41}}
	if len(deletions.listed) != 1 || deletions.listed[0].MemberReviewScope != scope {
		t.Errorf("asked for %+v", deletions.listed)
	}
	if code := testUrRun(cli, "mail", "deletions", "--json"); code != urExitOk {
		t.Fatalf("--json: exit %d", code)
	}
	stdout, _ = terminal.output()
	reply := &sidecar.DaemonMailUncheckedReply{}
	if err := json.Unmarshal([]byte(stdout), reply); err != nil || len(reply.Reviews) != 4 || strings.ContainsRune(stdout, '\x1b') {
		t.Errorf("--json: %v, %q", err, stdout)
	}
	deletions.reviews = nil
	if code := testUrRun(cli, "mail", "deletions"); code != urExitOk {
		t.Fatalf("with none: exit %d", code)
	}
	if stdout, _ := terminal.output(); !strings.Contains(stdout, "no removed device") {
		t.Errorf("with none it says %q", stdout)
	}
}

// Nothing is sent without a terminal, on a no, or for a name that is no device's or two's. A yes sends the answer for what
// the question named.
func TestUrMailDeletionsAnswerWhatWasShown(t *testing.T) {
	deletions := newTestUrMailDeletions()
	cli, terminal := startTestUrMailTerminal(t, newTestUrMailTerminalClient(), deletions.methods(), "n", "y", "y", "y")
	openTty := cli.openTty
	cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	if code := testUrRun(cli, "mail", "deletions", "delete", "old-phone"); code != urExitFailed || len(deletions.answered) != 0 {
		t.Fatalf("with no terminal: exit %d, sent %+v", code, deletions.answered)
	}
	cli.openTty = openTty
	terminal.output()
	// the start of an id names none: the answer deletes for good
	for _, name := range []string{"new-phone", "tablet", sidecar.Id{0x52}.String()[:8]} {
		if code := testUrRun(cli, "mail", "deletions", "delete", name); code != urExitFailed || len(deletions.answered) != 0 || terminal.tty.written.Len() != 0 {
			t.Errorf("%s: exit %d, sent %+v, asked %q", name, code, deletions.answered, terminal.tty.written.String())
		}
	}
	if _, stderr := terminal.output(); !strings.Contains(stderr, sidecar.Id{0x53}.String()+" or "+sidecar.Id{0x54}.String()) {
		t.Errorf("two of one name: %q", stderr)
	}
	if code := testUrRun(cli, "mail", "deletions", "delete", "old-phone"); code != urExitOk || len(deletions.answered) != 0 {
		t.Fatalf("a no: exit %d, sent %+v", code, deletions.answered)
	}
	question := terminal.tty.written.String()
	if !strings.Contains(question, "4 logins (Bank, ") || !strings.Contains(question, "1 message that old-phone had deleted") || !strings.Contains(question, "can't be undone") {
		t.Errorf("the question: %q", question)
	}
	for _, answer := range []struct {
		command string
		name    string
		id      sidecar.Id
		review  string
		sent    sidecar.MailUncheckedAnswer
		says    string
	}{
		{"delete", "OLD-phone", sidecar.Id{0x51}, "the phone's", sidecar.MailUncheckedDelete, "deleted for good: 4 logins and 1 message"},
		{"keep", sidecar.ToolIdDigits(sidecar.Id{0x52}.String()), sidecar.Id{0x52}, "the nameless one's", sidecar.MailUncheckedKeep, "won't ask about them again"},
		{"keep", sidecar.Id{0x54}.String(), sidecar.Id{0x54}, "the second tablet's", sidecar.MailUncheckedKeep, "won't ask about them again"},
	} {
		terminal.output()
		code := testUrRun(cli, "mail", "deletions", answer.command, answer.name)
		stdout, stderr := terminal.output()
		if code != urExitOk || len(deletions.answered) == 0 || !strings.Contains(stdout, answer.says) {
			t.Fatalf("%s %s: exit %d, %q, %q", answer.command, answer.name, code, stdout, stderr)
		}
		if sent := deletions.answered[len(deletions.answered)-1]; sent.SidecarId != answer.id || sent.Review != answer.review || sent.Answer != answer.sent {
			t.Errorf("%s %s sent %+v", answer.command, answer.name, sent)
		}
	}
	if len(deletions.answered) != 3 {
		t.Errorf("sent %d answers", len(deletions.answered))
	}
}

// A refusal, a list that changed, a part that stays, a deletion that was cut off and an answer that can't be read are each
// told. None passes for done, and the last two don't pass for nothing done either.
func TestUrMailDeletionsSaysWhatWasNotDone(t *testing.T) {
	for want, reply := range map[string]any{
		"nothing was deleted: you did not unlock":         &sidecar.DaemonMailUncheckedReply{Refused: sidecar.PersonUnlockDeclined},
		"this list changed, and nothing was deleted":      &sidecar.DaemonMailUncheckedReply{Refused: sidecar.PersonUnlockChanged},
		"1 login and 3 messages could not be deleted yet": &sidecar.DaemonMailUncheckedReply{Answered: &sidecar.MailUncheckedAnswered{LoginCount: 3, LoginLeftCount: 1, MessageLeftCount: 3}},
		"it isn't known what was done":                    &sidecar.DaemonMailUncheckedReply{},
		"It may have been done all the same":              "no reply",
	} {
		deletions := newTestUrMailDeletions()
		deletions.reply = reply
		cli, terminal := startTestUrMailTerminal(t, newTestUrMailTerminalClient(), deletions.methods(), "y")
		code := testUrRun(cli, "mail", "deletions", "delete", "old-phone")
		if _, stderr := terminal.output(); code != urExitFailed || !strings.Contains(stderr, want) || len(deletions.answered) != 1 {
			t.Errorf("%s: exit %d, %q", want, code, stderr)
		}
	}
}
