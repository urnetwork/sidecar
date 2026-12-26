// The way through every sender that is worth a look, in a terminal (DESIGN-UI.md B23, B24; §15.9.2; owner decision 1430):
//
//	ur mail cleanup [--spam] [--network=<net>]
//	    one sender after another: keep it, block it, unsubscribe too where the list offers a safe way, or later. --spam
//	    takes the senders of Spam alone
//
// A choice is saved in the mailbox as it is made, so any device of the person goes on where this one stopped, and it
// blocks nobody. Only the yes under the summary does, and it names the review of the very choices that stood there: the
// core refuses it for any other. The whole way is on the person's terminal, and the daemon takes it from the person alone.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	urMailCleanupKeep        = "keep"
	urMailCleanupBlock       = "block"
	urMailCleanupUnsubscribe = "unsubscribe_block"
	urMailCleanupLater       = "later"
)

var (
	errUrMailCleanupChanged = errors.New("the senders or a choice changed on another device meanwhile: nobody was blocked. Run ur mail cleanup again")
	// The person stopped. What they chose stays.
	errUrMailCleanupStopped = errors.New("stopped")
)

var urMailCleanupKindWords = map[string]string{"list": "Mailing list", "spam": "Spam", "person": "Personal address"}

var urMailCleanupReasonWords = map[string]string{
	"in_spam": "In Spam", "sender_checks": "Sender check failed", "never_opened": "You haven't opened any", "opened_count": "You've opened some of this mail",
}

// Whether the sender's list can be asked safely to stop.
func urMailCleanupAsks(card *sidecar.MailBlockCard) bool {
	return card.Unsubscribe == "post" || card.Unsubscribe == "mailto"
}

var urMailCleanupChoiceWords = map[string]string{
	urMailCleanupKeep: "keep", urMailCleanupBlock: "block", urMailCleanupUnsubscribe: "unsubscribe and block", urMailCleanupLater: "later", "": "not decided",
}

func urMailCleanupSender(card *sidecar.MailBlockCard) string {
	name := urMailBlockName(card)
	if key := sidecar.HarnessSanitizeLine(card.Key); key != name {
		name += " (" + key + ")"
	}
	return name
}

// One sender as the person decides on it.
func writeUrMailCleanupCard(tty urTty, card *sidecar.MailBlockCard, at int, count int) {
	fmt.Fprintf(tty, "\n%d of %d  %s", at, count, urMailCleanupSender(card))
	if card.Verified {
		fmt.Fprint(tty, "  Verified")
	}
	kind := urMailCleanupKindWords[card.Kind]
	if kind == "" {
		kind = "Bulk mail"
	}
	fmt.Fprintf(tty, "\n  %s. %d emails in 60 days, %d opened\n", kind, card.Messages, card.Opened)
	for _, subject := range card.Subjects {
		fmt.Fprintf(tty, "  - %s\n", sidecar.HarnessSanitizeLine(subject))
	}
	for _, reason := range card.Reasons {
		// the kind says the others already
		if words := urMailCleanupReasonWords[reason]; words != "" {
			fmt.Fprintf(tty, "  %s\n", words)
		}
	}
	if card.Decision != "" {
		fmt.Fprintf(tty, "  chosen: %s\n", urMailCleanupChoiceWords[card.Decision])
	}
}

// Asks for the choice of card. back goes to the card before.
func askUrMailCleanupCard(tty urTty, card *sidecar.MailBlockCard) (choice string, back bool, err error) {
	unsubscribe := ""
	if urMailCleanupAsks(card) {
		unsubscribe = "u unsubscribe and block, "
	}
	for {
		fmt.Fprintf(tty, "k keep, %sb block, l later, < back, q stop: ", unsubscribe)
		line, err := tty.readLine()
		if err != nil {
			return "", false, err
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "k", "keep":
			return urMailCleanupKeep, false, nil
		case "b", "block":
			return urMailCleanupBlock, false, nil
		case "u", "unsubscribe":
			if unsubscribe != "" {
				return urMailCleanupUnsubscribe, false, nil
			}
		case "l", "later":
			return urMailCleanupLater, false, nil
		case "<", "back":
			return "", true, nil
		case "q", "quit", "stop":
			return "", false, errUrMailCleanupStopped
		}
	}
}

type urMailCleanup struct {
	cli     *urCli
	tty     urTty
	network string
	batch   *sidecar.MailBlockBatch
}

func (self *urMailCleanup) read(ctx context.Context, action string) error {
	result, err := callUrMailBlock(ctx, self.cli, &sidecar.MailBlockRequest{Network: self.network, Action: action})
	if err != nil {
		return err
	}
	if result.Batch == nil {
		return errors.New("the daemon answered no senders")
	}
	for _, card := range result.Batch.Cards {
		if card == nil {
			return errors.New("the daemon answered no senders")
		}
	}
	self.batch = result.Batch
	return nil
}

func (self *urMailCleanup) decide(ctx context.Context, card *sidecar.MailBlockCard) error {
	choice, back, err := askUrMailCleanupCard(self.tty, card)
	if err != nil {
		return err
	}
	if back {
		return errUrMailCleanupBack
	}
	if _, err := callUrMailBlock(ctx, self.cli, &sidecar.MailBlockRequest{Network: self.network, Action: "decide", Key: card.Key, Choice: choice}); err != nil {
		return err
	}
	card.Decision = choice
	return nil
}

var errUrMailCleanupBack = errors.New("back")

// Each card that has no choice yet, with the way back to those that have.
func (self *urMailCleanup) cards(ctx context.Context) error {
	cards := self.batch.Cards
	at := 0
	for at < len(cards) && cards[at].Decision != "" {
		at += 1
	}
	for at < len(cards) {
		writeUrMailCleanupCard(self.tty, cards[at], at+1, len(cards))
		switch err := self.decide(ctx, cards[at]); {
		case errors.Is(err, errUrMailCleanupBack):
			at = max(0, at-1)
		case err != nil:
			return err
		default:
			at += 1
		}
	}
	return nil
}

// Whether the mailbox holds the cards that were shown, with the choices that were made.
func sameUrMailCleanup(shown []*sidecar.MailBlockCard, held []*sidecar.MailBlockCard) bool {
	if len(shown) != len(held) {
		return false
	}
	for i, card := range held {
		if !sameUrMailBlockCard(card, shown[i]) || card.Decision != shown[i].Decision || card.Decision == "" {
			return false
		}
	}
	return true
}

// Every choice, to look at and change, and the one yes that does them. False for a person who stopped there.
func (self *urMailCleanup) summary(ctx context.Context) (blocked int, done bool, err error) {
	for {
		shown := self.batch.Cards
		if err := self.read(ctx, "batch"); err != nil {
			return 0, false, err
		}
		if !sameUrMailCleanup(shown, self.batch.Cards) || self.batch.Review == "" {
			return 0, false, errUrMailCleanupChanged
		}
		counts := map[string]int{}
		fmt.Fprintln(self.tty)
		for i, card := range self.batch.Cards {
			counts[card.Decision] += 1
			fmt.Fprintf(self.tty, "%3d  %-22s %s\n", i+1, urMailCleanupChoiceWords[card.Decision], urMailCleanupSender(card))
		}
		blocked = counts[urMailCleanupBlock] + counts[urMailCleanupUnsubscribe]
		fmt.Fprintf(self.tty, "%d blocked, %d kept, %d later\n", blocked, counts[urMailCleanupKeep], counts[urMailCleanupLater])
		if asked := counts[urMailCleanupUnsubscribe]; 0 < asked {
			fmt.Fprintf(self.tty, "Unsubscribing from %d in the background.\n", asked)
		}
		if 0 < blocked {
			fmt.Fprint(self.tty, "Blocked mail will be refused. The sender will know it wasn't delivered.\nLists often stop mailing an address that bounced. You may need to subscribe again.\n")
		}
		fmt.Fprint(self.tty, "y does it, a number changes one, Enter stops here: ")
		line, err := self.tty.readLine()
		if err != nil {
			return 0, false, err
		}
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "y" || line == "yes" {
			break
		}
		if line == "" || line == "q" {
			return 0, false, nil
		}
		if number, err := strconv.Atoi(line); err == nil && 1 <= number && number <= len(self.batch.Cards) {
			writeUrMailCleanupCard(self.tty, self.batch.Cards[number-1], number, len(self.batch.Cards))
			if err := self.decide(ctx, self.batch.Cards[number-1]); err != nil && !errors.Is(err, errUrMailCleanupBack) {
				return 0, false, err
			}
		}
	}
	finished, err := callUrMailBlock(ctx, self.cli, &sidecar.MailBlockRequest{Network: self.network, Action: "finish_reviewed", Review: self.batch.Review})
	if err != nil {
		return 0, false, fmt.Errorf("whether the senders are blocked is not known: ur mail blocked shows it. %w", err)
	}
	if finished.Batch == nil || !finished.Batch.Done {
		return 0, false, errors.New("the daemon did not say whether the senders are blocked: ur mail blocked shows it")
	}
	return blocked, true, nil
}

func runUrMailCleanup(ctx context.Context, cli *urCli, options docopt.Opts) error {
	first := "batch"
	if urOptionBool(options, "--spam") {
		first = "spam"
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	cleanup := &urMailCleanup{cli: cli, tty: tty, network: urOptionString(options, "--network")}
	for {
		if err := cleanup.read(ctx, first); err != nil {
			return err
		}
		if cleanup.batch.Done || len(cleanup.batch.Cards) == 0 {
			cli.printf("Nothing to clean up\n")
			return nil
		}
		if cleanup.batch.Resumed {
			fmt.Fprint(tty, "Finish your last cleanup\n")
		}
		left := cleanup.batch.Left
		blocked, done := 0, false
		if err = cleanup.cards(ctx); err == nil {
			blocked, done, err = cleanup.summary(ctx)
		}
		if errors.Is(err, errUrMailCleanupStopped) || err == nil && !done {
			cli.printf("nobody was blocked. Your choices are kept, and ur mail cleanup goes on with them\n")
			return nil
		}
		if err != nil {
			return err
		}
		cli.printf("Cleaned up %d senders, %d of them blocked. ur mail unblock takes one's mail again\n", len(cleanup.batch.Cards), blocked)
		if left <= 0 {
			return nil
		}
		fmt.Fprintf(tty, "More to review: %d. Go on? [y/N] ", left)
		line, err := tty.readLine()
		if err != nil {
			return err
		}
		if line = strings.ToLower(strings.TrimSpace(line)); line != "y" && line != "yes" {
			return nil
		}
	}
}
