// Deleting messages and refusing a sender's mail in a terminal (§15.9, §15.9.2):
//
//	ur mail delete <message>... [--undo] [--network=<net>]
//	    puts messages in Trash, or takes them out again. Trash keeps them until it is erased, as in the apps
//	ur mail block <message> [--unsubscribe] [--network=<net>]
//	    refuses mail from the sender of one message, asked on /dev/tty. --unsubscribe also asks a list to stop, where the
//	    message offers a way to
//	ur mail blocked [--json] [--network=<net>]
//	    each decision about a sender and what became of it
//	ur mail unblock <sender> [--network=<net>]
//	    takes a sender's mail again, by the name, the address or the whole key that blocked shows
//
// The steps of a block are the apps' (mail_block_control.go): the card of the sender is read, the person confirms it,
// and it is decided and finished only while the mailbox still holds that very card.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var (
	// The mailbox's card is not the one the person saw.
	errUrMailBlockChanged = errors.New("the sender's card changed while you looked at it: nobody was blocked, so run this again")
	errUrMailNoList       = errors.New("this message offers no way to unsubscribe: run it without --unsubscribe")
)

func runUrMailDelete(ctx context.Context, cli *urCli, options docopt.Opts) error {
	ids := urOptionStrings(options, "<message>")
	trash := !urOptionBool(options, "--undo")
	if err := changeUrMail(ctx, cli, urOptionString(options, "--network"), ids, sidecar.MailInboxFlags{Trash: &trash}); err != nil {
		return err
	}
	if trash {
		cli.printf("in Trash: %d. ur mail delete --undo takes a message out again\n", len(ids))
	} else {
		cli.printf("out of Trash: %d\n", len(ids))
	}
	return nil
}

// One request about blocked senders, which the daemon takes from the person alone.
func callUrMailBlock(ctx context.Context, cli *urCli, request *sidecar.MailBlockRequest) (*sidecar.MailBlockResult, error) {
	result := &sidecar.MailBlockResult{}
	if err := cli.callDaemon(ctx, urMethodMailBlock, request, true, result); err != nil {
		return nil, err
	}
	return result, nil
}

// The only card of a batch, errUrMailBlockChanged where it holds another number of them.
func urMailBlockCard(result *sidecar.MailBlockResult) (*sidecar.MailBlockCard, error) {
	if result.Batch == nil || result.Batch.Done || len(result.Batch.Cards) != 1 || result.Batch.Cards[0] == nil {
		return nil, errUrMailBlockChanged
	}
	return result.Batch.Cards[0], nil
}

// A card's sender as a person reads it: its name, else its key.
func urMailBlockName(card *sidecar.MailBlockCard) string {
	name := card.Name
	if name == "" {
		name = card.Key
	}
	return sidecar.HarnessSanitizeLine(name)
}

func runUrMailBlock(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	ref, err := sidecar.ParseMailMessageRef(urMailMessageId(options))
	if err != nil {
		return err
	}
	preview, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "preview_sender", MessageId: &ref.Id})
	if err != nil {
		return fmt.Errorf("this message's sender can't be blocked: it is decided already (ur mail blocked), the message came to a category or a group, or a review of senders is open, which ur mail cleanup goes on with: %w", err)
	}
	card, err := urMailBlockCard(preview)
	if err != nil {
		return err
	}
	choice := "block"
	offers := card.Unsubscribe == "post" || card.Unsubscribe == "mailto"
	if urOptionBool(options, "--unsubscribe") {
		if !offers {
			return errUrMailNoList
		}
		choice = "unsubscribe_block"
	}
	question := fmt.Sprintf("Block %s (%s)? Their mail will be refused, and they'll be told it wasn't delivered.",
		urMailBlockName(card), sidecar.HarnessSanitizeLine(card.Key))
	if choice != "block" {
		question = fmt.Sprintf("Unsubscribe from %s (%s) and block it? Its mail will be refused, and it'll be told it wasn't delivered.",
			urMailBlockName(card), sidecar.HarnessSanitizeLine(card.Key))
	} else if offers {
		cli.printf("this one offers to unsubscribe: --unsubscribe does both\n")
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := blockUrMailSender(ctx, cli, network, ref.Id, card, choice); err != nil {
		return err
	}
	cli.printf("blocked %s: ur mail unblock takes their mail again\n", urMailBlockName(card))
	return nil
}

// Whether card is still the one the person confirmed, whatever its decision.
func sameUrMailBlockCard(card *sidecar.MailBlockCard, shown *sidecar.MailBlockCard) bool {
	return card.Key == shown.Key && card.Name == shown.Name && card.Kind == shown.Kind && card.Unsubscribe == shown.Unsubscribe
}

// Decides choice for the sender of messageId and finishes it. A start that can't be finished is ended with nothing
// decided, since an open review keeps every later one from starting.
func blockUrMailSender(ctx context.Context, cli *urCli, network string, messageId sidecar.Id, shown *sidecar.MailBlockCard, choice string) error {
	begun, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "sender", MessageId: &messageId})
	if err != nil {
		return err
	}
	finish := func() error {
		card, err := urMailBlockCard(begun)
		if err != nil {
			return err
		}
		if !sameUrMailBlockCard(card, shown) {
			return errUrMailBlockChanged
		}
		if _, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "decide", Key: card.Key, Choice: choice}); err != nil {
			return err
		}
		// the review names the cards as the mailbox holds them now, so what another device changed since finishes nothing
		decided, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "batch"})
		if err != nil {
			return err
		}
		card, err = urMailBlockCard(decided)
		if err != nil {
			return err
		}
		if !sameUrMailBlockCard(card, shown) || card.Decision != choice || decided.Batch.Review == "" {
			return errUrMailBlockChanged
		}
		finished, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "finish_reviewed", Review: decided.Batch.Review})
		if err != nil {
			return err
		}
		if finished.Batch == nil || !finished.Batch.Done {
			return errors.New("the daemon did not say whether the sender is blocked: ur mail blocked shows it")
		}
		return nil
	}
	err = finish()
	if err == nil || urMailBlocked(ctx, cli, network, shown.Key) {
		// a block is saved before the receiver hears of it, so an error may come of one that stands
		return nil
	}
	if card, cardErr := urMailBlockCard(begun); cardErr == nil {
		if _, laterErr := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "decide", Key: card.Key, Choice: "later"}); laterErr == nil {
			callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "finish"})
		}
	}
	return err
}

// Whether the sender key names is blocked, false too where the mailbox can't say.
func urMailBlocked(ctx context.Context, cli *urCli, network string, key string) bool {
	result, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "history"})
	if err != nil || result.History == nil {
		return false
	}
	for _, entry := range result.History.Entries {
		if entry.Card != nil && entry.Card.Key == key {
			return urMailBlockStands(entry)
		}
	}
	return false
}

// Whether entry's sender is refused now. A list the person's rule left is not.
func urMailBlockStands(entry *sidecar.MailBlockEntry) bool {
	return entry.RuleId == "" && entry.State != "kept" && entry.State != "unblocked"
}

// What became of a decision, in words (sidecar.MailBlockEntry.State).
var urMailBlockStateWords = map[string]string{
	"kept":               "kept",
	"blocked":            "blocked",
	"unblocked":          "unblocked",
	"unsubscribed":       "blocked and unsubscribed",
	"unsubscribe_sent":   "blocked, asked to unsubscribe",
	"unsubscribe_failed": "blocked, unsubscribing failed",
	"pending":            "blocked, unsubscribing",
	"queued":             "blocked, unsubscribing",
	"approval":           "blocked, unsubscribing waits for approval",
}

// What became of a list the person's rule decided on (cmd_mail_rule.go), which blocks nobody.
var urMailRuleStateWords = map[string]string{
	"kept":               "kept",
	"unsubscribed":       "unsubscribed",
	"unsubscribe_sent":   "asked to unsubscribe",
	"unsubscribe_failed": "unsubscribing failed",
	"pending":            "unsubscribing",
	"queued":             "unsubscribing",
}

func runUrMailBlocked(ctx context.Context, cli *urCli, options docopt.Opts) error {
	result, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: urOptionString(options, "--network"), Action: "history"})
	if err != nil {
		return err
	}
	if result.History == nil {
		return errors.New("the daemon answered no list")
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, result.History)
	}
	if len(result.History.Entries) == 0 {
		cli.printf("no sender is blocked\n")
	}
	clock := cli.mailClock(ctx, urOptionString(options, "--network"))
	for _, entry := range result.History.Entries {
		if entry.Card == nil {
			continue
		}
		words := urMailBlockStateWords[entry.State]
		if entry.RuleId != "" {
			words = urMailRuleStateWords[entry.State]
		}
		if words == "" {
			words = entry.State
		}
		if entry.RuleId != "" {
			words += ", by your rule"
			if entry.Kept && entry.State != "kept" {
				words += ". You keep this list"
			}
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  %s  (%s): %s",
			clock.message(uint64(max(entry.Time, 0))), urMailBlockName(entry.Card), entry.Card.Key, words)))
	}
	return nil
}

func runUrMailUnblock(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	sender := urOptionString(options, "<sender>")
	result, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "history"})
	if err != nil {
		return err
	}
	matches := []*sidecar.MailBlockCard{}
	if result.History != nil {
		for _, entry := range result.History.Entries {
			if entry.Card == nil || !urMailBlockStands(entry) {
				continue
			}
			// a key is a kind and the address, list or domain it holds
			_, value, _ := strings.Cut(entry.Card.Key, ":")
			if entry.Card.Key == sender || strings.EqualFold(value, sender) || strings.EqualFold(entry.Card.Name, sender) {
				matches = append(matches, entry.Card)
			}
		}
	}
	switch len(matches) {
	case 0:
		return errors.New("no blocked sender has this name: ur mail blocked lists them")
	case 1:
	default:
		for _, card := range matches {
			cli.printf("%s\n", sidecar.HarnessSanitizeLine(card.Key))
		}
		return errors.New("more than one blocked sender has this name: name one by its key")
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Take mail from %s (%s) again?", urMailBlockName(matches[0]), sidecar.HarnessSanitizeLine(matches[0].Key)))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if _, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "unblock", Key: matches[0].Key}); err != nil {
		return err
	}
	cli.printf("unblocked %s\n", urMailBlockName(matches[0]))
	return nil
}
