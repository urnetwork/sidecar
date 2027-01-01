// The person's rule in Burner from a terminal (§15.9.2), over mail.rule, which the daemon takes from the person alone:
//
//	ur mail rule [--json] [--network=<net>]
//	    the rule that unsubscribes from lists they never open: whether it is on, what it did, and why it doesn't run here
//	ur mail rule on [--keep=<sender>]... [--network=<net>]
//	    shows the lists it would leave today, as this device's own model finds them, and turns it on once that is
//	    confirmed on /dev/tty. --keep takes a list out, by the name, the address or the key that is shown
//	ur mail rule off [--network=<net>]
//	    turns it off on every device
//	ur mail keep <sender> [--undo] [--network=<net>]
//	    keeps a list that the rule decided on, as ur mail blocked shows it, or lets the rule decide on it anew

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var (
	errUrMailRuleAnswer = errors.New("the daemon did not answer the rule: ur mail rule shows it")
	errUrMailRuleHere   = errors.New("the rule asks a model on this device, and none is ready here: ur models shows them")
)

// What the rule is called and what it does, in words.
const (
	urMailRuleName  = "Unsubscribe from lists I never open"
	urMailRuleWords = "a model on your own device decides, and nothing of your mail leaves the device for it. Mail from people, receipts, sign-in codes, categories and groups is never touched"
)

// Why the rule doesn't run on this device (sidecar.MailListRule.NotHere).
var urMailRuleNotHereWords = map[string]string{
	sidecar.MailListRuleNoModel:       "this device can't run a model, so the rule runs on your devices that can",
	sidecar.MailListRuleModelNotReady: "this device's model isn't downloaded, so the rule doesn't run here: ur models pull gets it",
	sidecar.MailListRuleModelUnread:   "the models of this device could not be read, so the rule doesn't run here now",
}

// One request about the rule.
func callUrMailRule(ctx context.Context, cli *urCli, request *sidecar.MailListRuleRequest) (*sidecar.MailListRuleResult, error) {
	timeout := cli.settings.CallTimeout
	if request.Action == "preview_next" {
		// this device's model answers for one list, and may have to wait for its turn first
		timeout += 2 * sidecar.DefaultMailListRuleSettings().AskTimeout
	}
	result := &sidecar.MailListRuleResult{}
	if err := cli.callDaemonWithin(ctx, timeout, urMethodMailRule, request, true, result); err != nil {
		return nil, err
	}
	return result, nil
}

// The rule in result.
func urMailRuleOf(result *sidecar.MailListRuleResult) (*sidecar.MailListRule, error) {
	for _, rule := range result.Rules {
		if rule != nil && rule.Id == sidecar.MailListRuleUnopened {
			return rule, nil
		}
	}
	return nil, errUrMailRuleAnswer
}

func runUrMailRule(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	switch {
	case urOptionBool(options, "on"):
		return turnOnUrMailRule(ctx, cli, network, urOptionStrings(options, "--keep"))
	case urOptionBool(options, "off"):
		result, err := callUrMailRule(ctx, cli, &sidecar.MailListRuleRequest{Network: network, Action: "turn_off", RuleId: sidecar.MailListRuleUnopened})
		if err != nil {
			return err
		}
		rule, err := urMailRuleOf(result)
		if err != nil {
			return err
		}
		if rule.On {
			return errUrMailRuleAnswer
		}
		cli.printf("%s: off, on all of your devices\n", urMailRuleName)
		return nil
	}
	result, err := callUrMailRule(ctx, cli, &sidecar.MailListRuleRequest{Network: network, Action: "list"})
	if err != nil {
		return err
	}
	rule, err := urMailRuleOf(result)
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, rule)
	}
	state := "off"
	if rule.On {
		state = "on"
	}
	cli.printf("%s: %s\n", urMailRuleName, state)
	cli.printf("  leaves lists with at least %d messages in %d days and none opened, at most %d a day\n", rule.MessageMinCount, rule.WindowDays, rule.DayMaxCount)
	cli.printf("  %s\n", urMailRuleWords)
	if 0 < rule.DoneCount || rule.On {
		cli.printf("  unsubscribed: %d, %d of them today\n", rule.DoneCount, rule.TodayCount)
	}
	clock := cli.mailClock(ctx, network)
	if 0 < rule.LastRun {
		cli.printf("  last looked: %s\n", clock.message(uint64(rule.LastRun)))
	}
	if rule.NotHere != "" {
		words := urMailRuleNotHereWords[rule.NotHere]
		if words == "" {
			words = rule.NotHere
		}
		cli.printf("  %s\n", words)
	}
	return nil
}

// The lists of the preview, once the model answered for each.
func previewUrMailRule(ctx context.Context, cli *urCli, network string) (*sidecar.MailListRulePreview, error) {
	result, err := callUrMailRule(ctx, cli, &sidecar.MailListRuleRequest{Network: network, Action: "preview", RuleId: sidecar.MailListRuleUnopened})
	if err != nil {
		return nil, err
	}
	for {
		preview := result.Preview
		if preview == nil || preview.Review == "" {
			return nil, errUrMailRuleAnswer
		}
		if preview.Done {
			return preview, nil
		}
		checked := preview.CheckedCount
		result, err = callUrMailRule(ctx, cli, &sidecar.MailListRuleRequest{Network: network, Action: "preview_next", Review: preview.Review})
		if err != nil {
			return nil, err
		}
		if result.Preview == nil || !result.Preview.Done && result.Preview.CheckedCount <= checked {
			return nil, errUrMailRuleAnswer
		}
	}
}

// Shows what the rule would leave today, and turns it on over exactly that once the person says so.
func turnOnUrMailRule(ctx context.Context, cli *urCli, network string, keeps []string) error {
	result, err := callUrMailRule(ctx, cli, &sidecar.MailListRuleRequest{Network: network, Action: "list"})
	if err != nil {
		return err
	}
	rule, err := urMailRuleOf(result)
	if err != nil {
		return err
	}
	if rule.On {
		cli.printf("%s: on already\n", urMailRuleName)
		return nil
	}
	if rule.NotHere != "" {
		if words := urMailRuleNotHereWords[rule.NotHere]; words != "" {
			return errors.New(words)
		}
		return errUrMailRuleHere
	}
	fmt.Fprintf(cli.stderr, "looking through your mail with this device's model\n")
	preview, err := previewUrMailRule(ctx, cli, network)
	if err != nil {
		return err
	}
	keepKeys := []string{}
	for _, keep := range keeps {
		matches := []string{}
		for _, list := range preview.Lists {
			_, value, _ := strings.Cut(list.Key, ":")
			if list.Key == keep || strings.EqualFold(value, keep) || strings.EqualFold(list.Name, keep) || strings.EqualFold(list.Address, keep) {
				matches = append(matches, list.Key)
			}
		}
		if len(matches) != 1 {
			return fmt.Errorf("--keep=%s names %d of the lists it would leave today: ur mail rule on without it shows them", sidecar.HarnessSanitizeLine(keep), len(matches))
		}
		if !slices.Contains(keepKeys, matches[0]) {
			keepKeys = append(keepKeys, matches[0])
		}
	}
	leaveCount := len(preview.Lists) - len(keepKeys)
	if len(preview.Lists) == 0 {
		cli.printf("there is no list it would leave today\n")
	}
	clock := cli.mailClock(ctx, network)
	for _, list := range preview.Lists {
		words := "leaves"
		if slices.Contains(keepKeys, list.Key) {
			words = "keeps"
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(fmt.Sprintf("%s  %s  <%s>  %d messages, none opened, the last %s  (%s)",
			words, list.Name, list.Address, list.MessageCount, clock.message(uint64(max(list.LastMillis, 0))), list.Key)))
	}
	question := fmt.Sprintf("Turn on \"%s\"? It unsubscribes from %d now, and from lists like these later, at most %d a day, without asking again.", urMailRuleName, leaveCount, rule.DayMaxCount)
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	result, err = callUrMailRule(ctx, cli, &sidecar.MailListRuleRequest{Network: network, Action: "turn_on", Review: preview.Review, Keep: keepKeys})
	if err != nil {
		return err
	}
	rule, err = urMailRuleOf(result)
	if err != nil {
		return err
	}
	if !rule.On {
		return errUrMailRuleAnswer
	}
	cli.printf("%s: on. ur mail blocked shows what it did, and ur mail rule off stops it\n", urMailRuleName)
	return nil
}

func runUrMailKeep(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	sender := urOptionString(options, "<sender>")
	kept := !urOptionBool(options, "--undo")
	result, err := callUrMailBlock(ctx, cli, &sidecar.MailBlockRequest{Network: network, Action: "history"})
	if err != nil {
		return err
	}
	matches := []*sidecar.MailBlockCard{}
	if result.History != nil {
		for _, entry := range result.History.Entries {
			if entry.Card == nil || entry.RuleId == "" {
				continue
			}
			// the rule's key holds the list's own after its first colon
			_, key, _ := strings.Cut(entry.Card.Key, ":")
			_, value, _ := strings.Cut(key, ":")
			if entry.Card.Key == sender || key == sender || strings.EqualFold(value, sender) || strings.EqualFold(entry.Card.Name, sender) {
				matches = append(matches, entry.Card)
			}
		}
	}
	switch len(matches) {
	case 0:
		return errors.New("the rule decided on no list of this name: ur mail blocked lists them")
	case 1:
	default:
		for _, card := range matches {
			cli.printf("%s\n", sidecar.HarnessSanitizeLine(card.Key))
		}
		return errors.New("more than one list has this name: name one by its key")
	}
	if _, err := callUrMailRule(ctx, cli, &sidecar.MailListRuleRequest{Network: network, Action: "keep", Key: matches[0].Key, Kept: &kept}); err != nil {
		return err
	}
	if kept {
		cli.printf("kept %s: the rule leaves it alone\n", urMailBlockName(matches[0]))
	} else {
		cli.printf("the rule may decide on %s again\n", urMailBlockName(matches[0]))
	}
	return nil
}
