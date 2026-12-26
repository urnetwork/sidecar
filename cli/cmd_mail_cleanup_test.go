package cli

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A mailbox with several senders to decide on, which keeps the choices and refuses a yes to any others, as the core does.
type testUrMailCleanupClient struct {
	*testUrMailTerminalClient
	cards   []*sidecar.MailBlockCard
	resumed bool
	blocked []string
	did     []string
	// another device's change, just before the yes arrives
	between func(cards []*sidecar.MailBlockCard)
}

func (self *testUrMailCleanupClient) review() string {
	decisions := []string{}
	for _, card := range self.cards {
		decisions = append(decisions, card.Key+"="+card.Decision)
	}
	return strings.Join(decisions, " ")
}

func (self *testUrMailCleanupClient) BlockRequest(ctx context.Context, request *sidecar.MailBlockRequest) (*sidecar.MailBlockResult, error) {
	self.blockLock.Lock()
	defer self.blockLock.Unlock()
	self.did = append(self.did, request.Action)
	batch := func(done bool) *sidecar.MailBlockResult {
		reply := &sidecar.MailBlockBatch{Review: self.review(), Resumed: self.resumed, Done: done}
		for _, card := range self.cards {
			shown := *card
			reply.Cards = append(reply.Cards, &shown)
		}
		return &sidecar.MailBlockResult{Batch: reply}
	}
	switch request.Action {
	case "batch", "spam":
		return batch(false), nil
	case "decide":
		for _, card := range self.cards {
			if card.Key == request.Key {
				card.Decision = request.Choice
				return &sidecar.MailBlockResult{}, nil
			}
		}
	case "finish_reviewed":
		if self.between != nil {
			self.between(self.cards)
		}
		if request.Review != self.review() {
			return nil, sidecar.ErrMailBlockChoice
		}
		for _, card := range self.cards {
			if card.Decision == "block" || card.Decision == "unsubscribe_block" {
				self.blocked = append(self.blocked, card.Key+" "+card.Decision)
			}
		}
		done := batch(true)
		self.cards, self.resumed = nil, false
		return done, nil
	}
	return nil, fmt.Errorf("unexpected %s %s", request.Action, request.Key)
}

type testUrMailCleanupTarget struct {
	testUrMailTerminalTarget
	cleanup *testUrMailCleanupClient
}

func (self *testUrMailCleanupTarget) mailClient(network string) (urMailClient, error) {
	return self.cleanup, nil
}

func (self *testUrMailCleanupTarget) mailFlagsClient(ctx context.Context, network string, pid int) (urMailInboxClient, error) {
	return self.cleanup, nil
}

func startTestUrMailCleanup(t *testing.T, lines ...string) (*testUrMailCleanupClient, *urCli, *testUrMailTerminal) {
	t.Helper()
	client := &testUrMailCleanupClient{testUrMailTerminalClient: newTestUrMailTerminalClient(), cards: []*sidecar.MailBlockCard{
		{Key: "list:news.example", Name: "News " + testUrMailHostile, Kind: "list", Verified: true, Messages: 38, Opened: 2, Subjects: []string{testUrMailHostile},
			Reasons: []string{"mailing_list", "opened_count"}, Unsubscribe: "post"},
		{Key: "domain:shop.example", Name: "Shop", Kind: "other", Messages: 9, Reasons: []string{"bulk_mail", "never_opened"}, Unsubscribe: "none"},
		{Key: "address:cy@friend.example", Name: "Cy", Kind: "person", Messages: 3, Opened: 3, Unsubscribe: "none"},
	}}
	target := &testUrMailCleanupTarget{testUrMailTerminalTarget: testUrMailTerminalTarget{client: client.testUrMailTerminalClient}, cleanup: client}
	cli, terminal := startTestUrMailTerminalOn(t, target, nil, lines...)
	return client, cli, terminal
}

// B23 and B24 in the terminal: a card at a time with the way back, every choice once more, one of them changed, and
// nobody is blocked before the yes under them.
func TestUrMailCleanupGoesThroughTheSenders(t *testing.T) {
	client, cli, terminal := startTestUrMailCleanup(t, "u", "u", "<", "b", "l", "k", "2", "b", "y")
	if code := testUrRun(cli, "mail", "cleanup"); code != urExitOk {
		_, stderr := terminal.output()
		t.Fatalf("exit %d: %s", code, stderr)
	}
	// the second u is no answer for a sender that offers no way to unsubscribe
	if got := strings.Join(client.blocked, ", "); got != "list:news.example block, domain:shop.example block" {
		t.Errorf("blocked %q", got)
	}
	screen := terminal.tty.written.String()
	for _, want := range []string{"1 of 3  News", "Verified", "Mailing list. 38 emails in 60 days, 2 opened", "You've opened some of this mail", "2 of 3  Shop",
		"Bulk mail. 9 emails in 60 days, 0 opened", "You haven't opened any", "Personal address. 3 emails", "Blocked mail will be refused. The sender will know it wasn't delivered."} {
		if !strings.Contains(screen, want) {
			t.Errorf("the terminal never said %q:\n%s", want, screen)
		}
	}
	if strings.ContainsAny(screen, "\x1b\x07\u009b\u202e") {
		t.Errorf("a sender's text reached the terminal as it came: %q", screen)
	}
	cards := strings.Split(screen, " of 3  ")
	if len(cards) < 4 || !strings.Contains(cards[1], "u unsubscribe and block") || strings.Contains(cards[2], "u unsubscribe") {
		t.Errorf("where unsubscribing is offered:\n%s", screen)
	}
}

// Stopping keeps the choices and blocks nobody, and the next time goes on at the first sender without one.
func TestUrMailCleanupStopsAndGoesOn(t *testing.T) {
	client, cli, terminal := startTestUrMailCleanup(t, "u", "q")
	if code := testUrRun(cli, "mail", "cleanup", "--spam"); code != urExitOk || len(client.blocked) != 0 || client.did[0] != "spam" {
		t.Fatalf("stopped: exit %d, blocked %v, %v", code, client.blocked, client.did)
	}
	if out, _ := terminal.output(); !strings.Contains(out, "nobody was blocked") {
		t.Errorf("stopped: %q", out)
	}
	client.resumed = true
	terminal.tty.lines = []string{"k", "l", ""}
	terminal.tty.written.Reset()
	if code := testUrRun(cli, "mail", "cleanup"); code != urExitOk || len(client.blocked) != 0 {
		t.Fatalf("no yes: exit %d, blocked %v", code, client.blocked)
	}
	screen := terminal.tty.written.String()
	if !strings.Contains(screen, "Finish your last cleanup") || strings.Contains(screen, "1 of 3") || !strings.Contains(screen, "1 blocked, 1 kept, 1 later") ||
		!strings.Contains(screen, "Unsubscribing from 1 in the background.") {
		t.Errorf("went on:\n%s", screen)
	}
	terminal.tty.lines = []string{"y"}
	if code := testUrRun(cli, "mail", "cleanup"); code != urExitOk || strings.Join(client.blocked, ", ") != "list:news.example unsubscribe_block" {
		t.Fatalf("the yes: exit %d, blocked %v", code, client.blocked)
	}
	terminal.output()
	if code := testUrRun(cli, "mail", "cleanup"); code != urExitOk {
		t.Fatalf("none left: exit %d", code)
	}
	if out, _ := terminal.output(); out != "Nothing to clean up\n" {
		t.Errorf("none left: %q", out)
	}
}

// A choice that another device changed after the summary makes the yes one to something else, so it blocks nobody.
func TestUrMailCleanupHoldsToWhatWasShown(t *testing.T) {
	client, cli, _ := startTestUrMailCleanup(t, "k", "k", "k", "y")
	client.between = func(cards []*sidecar.MailBlockCard) { cards[2].Decision = "block" }
	if code := testUrRun(cli, "mail", "cleanup"); code != urExitFailed || len(client.blocked) != 0 {
		t.Fatalf("exit %d, blocked %v", code, client.blocked)
	}
	client, cli, _ = startTestUrMailCleanup(t)
	cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	if code := testUrRun(cli, "mail", "cleanup"); code != urExitFailed || len(client.did) != 0 {
		t.Fatalf("without a terminal: exit %d, %v", code, client.did)
	}
}
