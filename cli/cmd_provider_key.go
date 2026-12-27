// ur provider-key: the person's own API keys at model providers, for their agents to use (DESIGN-THIRD-PASS §56.4 to
// §56.6, §56.11).
//
//	ur provider-key                          every key: its state, its limit, what it cost this month
//	ur provider-key usage [<key>]            what they were used for, by model: this month and all time
//	ur provider-key add <provider>           reads a key from the terminal with the echo off, checks it and saves it, or
//	                                         replaces the one that stands; custom is an address of the person's own
//	ur provider-key models <key>             the models its provider lists, those chosen marked
//	ur provider-key choose <key> <model>...  the key's models from now on; none given is none
//	ur provider-key limit <key> <usd>        the most it may cost in a calendar month (UTC)
//	ur provider-key price <key> <model> ...  a price nobody else says, in dollars for a million tokens
//	ur provider-key answer <key> ...         keeps or drops what a device the person removed wrote
//	ur provider-key keep <key>               goes on with a key that a device the person removed had
//	ur provider-key gateway <key> ...        whether Claude Code or Codex on this computer may spend from the key
//	ur provider-key enclave <enclave-id> ... whether that cloud computer's agents may use the keys
//	ur provider-key rm <key>                 from every device
//
// The key itself is read from the controlling terminal alone: never an argument, an environment variable or stdin. The
// daemon refuses a caller under an agent program, whatever the terminal is (provider_key_daemon.go).
package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// No form takes a key.
const urProviderKeyUsage = "  ur provider-key [ls] [--json] [--network=<net>]\n" +
	"  ur provider-key usage [<key>] [--json] [--network=<net>]\n" +
	"  ur provider-key add <provider> [--name=<name> --address=<url>] [--workspace=<id>] [--limit=<usd> | --no-limit] [--json] [--network=<net>]\n" +
	"  ur provider-key models <key> [--json] [--network=<net>]\n" +
	"  ur provider-key choose <key> [<model>...] [--json] [--network=<net>]\n" +
	"  ur provider-key limit <key> (<usd> | --no-limit) [--json] [--network=<net>]\n" +
	"  ur provider-key price <key> <model> <in> <out> [--cache-read=<usd>] [--cache-write=<usd>] [--window=<tokens>] [--json] [--network=<net>]\n" +
	"  ur provider-key answer <key> (keep | drop) [--json] [--network=<net>]\n" +
	"  ur provider-key keep <key> [--json] [--network=<net>]\n" +
	"  ur provider-key gateway <key> --harness=<h> (on | off) [--json] [--network=<net>]\n" +
	"  ur provider-key enclave <enclave-id> [on | off] [--json] [--network=<net>]\n" +
	"  ur provider-key rm <key> [--network=<net>]"

func init() {
	registerUrCommand(&urCommand{
		name:    "provider-key",
		usage:   urProviderKeyUsage,
		summary: "your own API keys at model providers, for your agents",
		run:     runUrProviderKey,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urProviderKeyMethods)
}

// The methods, where the daemon hosts the person's networks; ancestry is read across all of them.
func urProviderKeyMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	person, ok := target.(urRedactionsTarget)
	if !ok {
		return nil
	}
	return (&sidecar.ProviderKeyDaemonArgs{UnderHarness: person.redactionsUnderHarness}).Methods()
}

// Nothing was changed, by the person's answer.
var errUrProviderKeyUnchanged = errors.New("nothing was changed")

// One command's network and whether it prints JSON.
type urProviderKeys struct {
	cli     *urCli
	network string
	json    bool
}

func runUrProviderKey(ctx context.Context, cli *urCli, options docopt.Opts) error {
	keys := &urProviderKeys{cli: cli, network: urOptionString(options, "--network"), json: urOptionBool(options, "--json")}
	slug := urOptionString(options, "<key>")
	switch {
	case urOptionBool(options, "add"):
		return keys.add(ctx, options)
	case urOptionBool(options, "models"):
		return keys.models(ctx, slug)
	case urOptionBool(options, "usage"):
		return keys.usage(ctx, slug)
	case urOptionBool(options, "choose"):
		choice := &sidecar.ProviderKeyChoice{Models: []*sidecar.ProviderKeyModelChoice{}}
		names := []string{}
		for _, id := range urOptionStrings(options, "<model>") {
			choice.Models = append(choice.Models, &sidecar.ProviderKeyModelChoice{Id: id})
			names = append(names, sidecar.HarnessSanitizeLine(id))
		}
		question := fmt.Sprintf("Give your agents %s of %s, and no other?", strings.Join(names, ", "), sidecar.HarnessSanitizeLine(slug))
		if len(names) == 0 {
			question = fmt.Sprintf("Give your agents no model of %s?", sidecar.HarnessSanitizeLine(slug))
		}
		return keys.choose(ctx, slug, choice, question)
	case urOptionBool(options, "limit"):
		choice, words, err := urProviderKeyLimit(urOptionString(options, "<usd>"), urOptionBool(options, "--no-limit"))
		if err != nil {
			return err
		}
		return keys.choose(ctx, slug, choice, fmt.Sprintf("Let %s cost %s?", sidecar.HarnessSanitizeLine(slug), words))
	case urOptionBool(options, "price"):
		return keys.price(ctx, slug, options)
	case urOptionBool(options, "answer"):
		return keys.answer(ctx, slug, urOptionBool(options, "keep"))
	case urOptionBool(options, "gateway"):
		return keys.gateway(ctx, slug, urOptionString(options, "--harness"), urOptionBool(options, "on"))
	case urOptionBool(options, "enclave"):
		return keys.enclave(ctx, urOptionString(options, "<enclave-id>"), urOptionBool(options, "on"), urOptionBool(options, "off"))
	case urOptionBool(options, "keep"):
		return keys.keep(ctx, slug)
	case urOptionBool(options, "rm"):
		return keys.remove(ctx, slug)
	}
	views, err := keys.list(ctx)
	if err != nil {
		return err
	}
	if keys.json {
		return printUrComputeJson(cli, views)
	}
	if len(views) == 0 {
		cli.printf("No provider keys. ur provider-key add <provider> connects one.\n")
	}
	for _, view := range views {
		keys.print(view)
	}
	return nil
}

// The person's keys.
func (self *urProviderKeys) list(ctx context.Context) ([]*sidecar.ProviderKeyView, error) {
	views := []*sidecar.ProviderKeyView{}
	err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyList, &sidecar.DaemonProviderKeyListParams{Network: self.network}, false, &views)
	return views, err
}

// What the keys were used for, or only slug's.
func (self *urProviderKeys) usage(ctx context.Context, slug string) error {
	usages := &sidecar.ProviderKeyUsages{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyUsage, &sidecar.DaemonProviderKeyListParams{Network: self.network}, false, usages); err != nil {
		return err
	}
	if slug != "" {
		usages.Rows = slices.DeleteFunc(usages.Rows, func(usage *sidecar.ProviderKeyUsage) bool { return usage.Slug != slug })
	}
	if self.json {
		return printUrComputeJson(self.cli, usages)
	}
	if len(usages.Rows) == 0 {
		self.cli.printf("No calls on a provider key.\n")
	}
	for _, usage := range usages.Rows {
		self.cli.printf("%s\n  %s: %s\n  all time: %s\n", sidecar.HarnessSanitizeLine(usage.Model), usages.Month, urProviderKeyUsageWords(&usage.Month), urProviderKeyUsageWords(&usage.AllTime))
	}
	return nil
}

// One span's use in words. Tokens without a cost are a model whose price nobody said, or one that costs nothing.
func urProviderKeyUsageWords(count *sidecar.ProviderKeyUsageCount) string {
	calls := "1 call"
	if count.Calls != 1 {
		calls = strconv.FormatUint(count.Calls, 10) + " calls"
	}
	words := fmt.Sprintf("%s, %d tokens in, %d out", calls, count.InputTokens, count.OutputTokens)
	if 0 < count.CostNanoUsd {
		words += ", about " + urProgramUsd(int64(min(count.CostNanoUsd, math.MaxInt64)))
	}
	if 0 < count.NotReported {
		words += fmt.Sprintf(", %d not reported", count.NotReported)
	}
	return words
}

// The key a command names.
func (self *urProviderKeys) find(ctx context.Context, slug string) (*sidecar.ProviderKeyView, error) {
	views, err := self.list(ctx)
	if err != nil {
		return nil, err
	}
	for _, view := range views {
		if view.Slug == slug {
			return view, nil
		}
	}
	return nil, fmt.Errorf("you have no key called %s; ur provider-key lists them", sidecar.HarnessSanitizeLine(slug))
}

// A yes on the controlling terminal, or an error.
func (self *urProviderKeys) confirm(question string) error {
	yes, err := confirmOnTty(self.cli, question)
	if err != nil {
		return err
	}
	if !yes {
		return errUrProviderKeyUnchanged
	}
	return nil
}

// Who reads what is sent: the company, or an address by its name.
func urProviderKeyReader(view *sidecar.ProviderKeyView) string {
	if view.Address != "" {
		return fmt.Sprintf("%q at %s", view.Label, sidecar.HarnessSanitizeLine(view.Address))
	}
	return sidecar.HarnessSanitizeLine(view.Company)
}

// A month's limit in words.
func urProviderKeyLimitWords(limit sidecar.ProviderKeyLimitView) string {
	if limit.NoLimit {
		return "without a limit"
	}
	return "up to " + urProgramUsd(limit.LimitNanoUsd) + " a month"
}

// A key for a person to read: a line, and one more for each thing that waits for them.
func (self *urProviderKeys) print(view *sidecar.ProviderKeyView) {
	used := "use unknown"
	if view.SpentNanoUsd != nil {
		used = "about " + urProgramUsd(*view.SpentNanoUsd) + " used"
		if 0 < view.UnsettledNanoUsd {
			used += ", " + urProgramUsd(view.UnsettledNanoUsd) + " of it not confirmed yet"
		}
	}
	models := "1 model"
	if len(view.Models) != 1 {
		models = strconv.Itoa(len(view.Models)) + " models"
	}
	self.cli.printf("%s  %s  %s in %s, %s  %s\n", sidecar.HarnessSanitizeLine(view.Slug), urProviderKeyReader(view), used, view.Month, urProviderKeyLimitWords(view.ProviderKeyLimitView), models)
	again := "ur provider-key add " + view.Provider
	if view.Label != "" {
		// a removed device's address isn't repeated: the person says where the key goes
		again += " --name=" + view.Label + " --address=" + cmp.Or(view.Address, "ADDRESS")
	}
	again = sidecar.HarnessSanitizeLine(again)
	switch view.State {
	case sidecar.ProviderKeyViewRefused:
		self.cli.printf("  its provider refused it. Replace it: %s\n", again)
	case sidecar.ProviderKeyViewTypeAgain:
		self.cli.printf("  a device you removed typed it, so it isn't used. Type it again: %s\n", again)
	case sidecar.ProviderKeyViewWaiting:
		self.cli.printf("  waiting for another of your devices to share it\n")
	}
	self.checked(view)
	for _, app := range view.Apps {
		if !app.Allowed {
			continue
		}
		where := "on another of your computers"
		if app.Here {
			where = "on this computer"
		}
		self.cli.printf("  %s %s can spend from it\n", sidecar.HarnessSanitizeLine(app.Harness), where)
	}
	if !view.DisclosureAcknowledged && view.State == sidecar.ProviderKeyViewActive {
		self.cli.printf("  not used until you accept what its provider reads: %s\n", again)
	}
	if waits := view.Unconfirmed; waits != nil {
		self.cli.printf("  a device you removed set it to run %s with %d models. Until you answer, the stricter of both counts: ur provider-key answer %s (keep | drop)\n",
			urProviderKeyLimitWords(waits.ProviderKeyLimitView), len(waits.Models), sidecar.HarnessSanitizeLine(view.Slug))
	}
	if had := len(view.FormerSidecarIds); 0 < had && view.State != sidecar.ProviderKeyViewTypeAgain {
		where := urProviderKeyReader(view)
		if view.KeyPageUrl != "" {
			where += ", " + sidecar.HarnessSanitizeLine(view.KeyPageUrl)
		}
		self.cli.printf("  %s you removed had this key. Make a new one at %s, and replace it: %s. Or go on with this one: ur provider-key keep %s\n",
			urProviderKeyDevices(had), where, again, sidecar.HarnessSanitizeLine(view.Slug))
	}
}

// Turns harness on this computer on or off for slug's key, once the person read what it can do then.
func (self *urProviderKeys) gateway(ctx context.Context, slug string, harness string, on bool) error {
	params := &sidecar.DaemonProviderKeyGatewayParams{Network: self.network, Slug: slug, Harness: harness, On: on}
	question := fmt.Sprintf("Stop %s on this computer from spending from %s?", sidecar.HarnessSanitizeLine(harness), sidecar.HarnessSanitizeLine(slug))
	if on {
		key, err := self.find(ctx, slug)
		if err != nil {
			return err
		}
		if key.NoLimit {
			return fmt.Errorf("%s has no limit, and another program needs one: ur provider-key limit %s <usd>", sidecar.HarnessSanitizeLine(slug), sidecar.HarnessSanitizeLine(slug))
		}
		if params.Warning, err = sidecar.ProviderKeyGatewayWarning(key.KeyName(), harness); err != nil {
			return err
		}
		question = sidecar.HarnessSanitizeLine(params.Warning) + " Turn it on?"
	}
	if err := self.confirm(question); err != nil {
		return err
	}
	var view *sidecar.ProviderKeyView
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyGateway, params, true, &view); err != nil {
		return err
	}
	if self.json {
		return printUrComputeJson(self.cli, view)
	}
	state := "off"
	if on {
		state = "on"
	}
	self.cli.printf("%s on this computer is %s for %s.\n", sidecar.HarnessSanitizeLine(harness), state, sidecar.HarnessSanitizeLine(slug))
	return nil
}

// count devices in words.
func urProviderKeyDevices(count int) string {
	if count == 1 {
		return "1 device"
	}
	return strconv.Itoa(count) + " devices"
}

// What the last check could not say.
func (self *urProviderKeys) checked(view *sidecar.ProviderKeyView) {
	switch view.Check {
	case sidecar.ProviderKeyCheckUnchecked:
		self.cli.printf("  not checked yet: no answer said whether the key is right\n")
	case sidecar.ProviderKeyCheckOpen:
		self.cli.printf("  this address answers without a key, so yours couldn't be checked\n")
	}
}

// The view an act ended with, as JSON or in words.
func (self *urProviderKeys) done(view *sidecar.ProviderKeyView) error {
	if self.json {
		return printUrComputeJson(self.cli, view)
	}
	self.print(view)
	return nil
}

// The limit an amount or --no-limit names, and in words.
func urProviderKeyLimit(amount string, noLimit bool) (*sidecar.ProviderKeyChoice, string, error) {
	choice := &sidecar.ProviderKeyChoice{NoLimit: noLimit}
	if !noLimit {
		limit, err := sidecar.ParseProviderKeyUsd(amount)
		if err != nil || limit <= 0 {
			return nil, "", errors.New("a limit is an amount in dollars above 0, or --no-limit")
		}
		choice.LimitNanoUsd = limit
	}
	return choice, urProviderKeyLimitWords(sidecar.ProviderKeyLimitView{NoLimit: choice.NoLimit, LimitNanoUsd: choice.LimitNanoUsd}), nil
}

// The disclosure first, then the key, then the limit; the daemon checks the key before it keeps it.
func (self *urProviderKeys) add(ctx context.Context, options docopt.Opts) error {
	definition := sidecar.ProviderKeyDefinitionOf(urOptionString(options, "<provider>"))
	if definition == nil {
		return errors.New("a provider is anthropic, openai, gemini, xai, openrouter or custom, an address of your own")
	}
	draft := &sidecar.ProviderKeyDraft{
		Provider: definition.Id, Label: urOptionString(options, "--name"), Address: urOptionString(options, "--address"), Workspace: urOptionString(options, "--workspace"),
	}
	reader := definition.Name
	if definition.Id == sidecar.ProviderKeyCustom {
		if draft.Label == "" || draft.Address == "" {
			return errors.New("an address of your own needs --name=<name> and --address=<url>")
		}
		reader = fmt.Sprintf("%q", draft.Label)
	}
	limited := urOptionString(options, "--limit") != "" || urOptionBool(options, "--no-limit")
	words := ""
	if limited {
		choice, limit, err := urProviderKeyLimit(urOptionString(options, "--limit"), urOptionBool(options, "--no-limit"))
		if err != nil {
			return err
		}
		draft.Choice, words = choice, limit
	}
	views, err := self.list(ctx)
	if err != nil {
		return err
	}
	standing := slices.IndexFunc(views, func(view *sidecar.ProviderKeyView) bool {
		return view.Provider == draft.Provider && view.Label == draft.Label
	})
	if err := self.accept(ctx, definition.Id); err != nil {
		return err
	}
	if draft.Key, err = self.readKey(reader); err != nil {
		return err
	}
	defer clear(draft.Key)
	question := fmt.Sprintf("Save your %s key on all your devices", reader)
	if 0 <= standing {
		question = fmt.Sprintf("Replace your %s key on all your devices", reader)
	} else if !limited {
		if draft.Choice, words, err = self.askLimit(reader); err != nil {
			return err
		}
	}
	if words != "" {
		question += ", to run " + words
	}
	if err := self.confirm(question + "?"); err != nil {
		return err
	}
	connected, err := self.connect(ctx, draft)
	if err != nil {
		return err
	}
	if connected.Key == nil {
		self.said(&connected.ProviderKeyAnswer)
		if connected.Refused != "" {
			return fmt.Errorf("the key wasn't saved: %s", sidecar.HarnessSanitizeLine(connected.Refused))
		}
		why := sidecar.HarnessSanitizeLine(connected.Unanswered)
		if err := self.confirm(fmt.Sprintf("The key wasn't checked: %s. Save it unchecked?", why)); err != nil {
			return err
		}
		draft.Unchecked = true
		if connected, err = self.connect(ctx, draft); err != nil {
			return err
		}
		if connected.Key == nil {
			self.said(&connected.ProviderKeyAnswer)
			return errors.New("the key wasn't saved")
		}
	}
	if err := self.done(connected.Key); err != nil || self.json {
		return err
	}
	if len(connected.Key.Models) == 0 {
		self.cli.printf("Choose its models: ur provider-key models %s lists them, and ur provider-key choose %s <model>... picks them.\n", connected.Key.Slug, connected.Key.Slug)
	}
	self.cli.printf("Set a limit at %s too. That one is exact.\n", reader)
	return nil
}

// The provider's own words beside answer's, on the person's terminal alone: they may quote what was sent, so they are in
// no error.
func (self *urProviderKeys) said(answer *sidecar.ProviderKeyAnswer) {
	if words := sidecar.HarnessSanitizeLine(answer.ProviderText.Shown()); words != "" {
		fmt.Fprintf(self.cli.stderr, "The provider says: %s\n", words)
	}
}

// One try at connecting draft.
func (self *urProviderKeys) connect(ctx context.Context, draft *sidecar.ProviderKeyDraft) (*sidecar.ProviderKeyConnected, error) {
	connected := &sidecar.ProviderKeyConnected{}
	params := &sidecar.DaemonProviderKeyDraftParams{Network: self.network, ProviderKeyDraft: *draft}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyConnect, params, true, connected); err != nil {
		return nil, err
	}
	return connected, nil
}

// The provider's whole text on the terminal and "I understand" typed there, unless the person already said so to the
// version that stands.
func (self *urProviderKeys) accept(ctx context.Context, provider string) error {
	view := &sidecar.ComputeDisclosureView{}
	asked := &sidecar.DaemonProviderKeyTextParams{Network: self.network, Provider: provider, Locale: urDisclosureLocale(self.cli)}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyText, asked, false, view); err != nil {
		return err
	}
	if view.Covered {
		return nil
	}
	tty, err := self.cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	for _, line := range strings.Split(strings.TrimRight(view.TerminalText(), "\n"), "\n") {
		fmt.Fprintln(tty, sidecar.HarnessSanitizeLine(line))
	}
	fmt.Fprintf(tty, "\ntype %q to go on, or anything else for Not now: ", sidecar.HarnessDisclosureAcknowledgment)
	answer, err := tty.readLine()
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(answer), sidecar.HarnessDisclosureAcknowledgment) {
		return errUrDisclosuresNotNow
	}
	reply := &sidecar.DaemonComputeDisclosureActReply{}
	shown := &sidecar.DaemonComputeDisclosureShownParams{Network: self.network, Id: view.Id, Version: view.Version, Locale: view.Locale, Revision: &view.Revision}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodComputeDisclosureAckShown, shown, true, reply); err != nil {
		return err
	}
	return urDisclosureActRefusal(view.Id, reply, "")
}

// The key, typed or pasted with the echo off. The caller clears it.
func (self *urProviderKeys) readKey(reader string) ([]byte, error) {
	tty, err := self.cli.openTty()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Your %s key (not shown): ", reader)
	key, err := tty.readSecretLine()
	fmt.Fprint(tty, "\n")
	if err != nil {
		return nil, err
	}
	if len(key) == 0 {
		return nil, errors.New("no key was typed")
	}
	return key, nil
}

// A new key's limit: what the person types, or the amount a key starts with where they only press return.
func (self *urProviderKeys) askLimit(reader string) (*sidecar.ProviderKeyChoice, string, error) {
	tty, err := self.cli.openTty()
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	start := strings.TrimPrefix(urProgramUsd(sidecar.DefaultProviderKeySettings().LimitDefaultNanoUsd), "$")
	fmt.Fprintf(tty, "The most your %s key may cost in a month, in dollars, or none [%s]: ", reader, start)
	answer, err := tty.readLine()
	if err != nil {
		return nil, "", err
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	if answer == "" {
		answer = start
	}
	return urProviderKeyLimit(answer, answer == "none")
}

// The provider's models, the chosen ones marked.
func (self *urProviderKeys) models(ctx context.Context, slug string) error {
	key, err := self.find(ctx, slug)
	if err != nil {
		return err
	}
	checked := &sidecar.ProviderKeyCheckView{}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyRecheck, &sidecar.DaemonProviderKeySlugParams{Network: self.network, Slug: slug}, false, checked); err != nil {
		return err
	}
	if self.json {
		return printUrComputeJson(self.cli, struct {
			Key *sidecar.ProviderKeyView `json:"key"`
			*sidecar.ProviderKeyCheckView
		}{key, checked})
	}
	if why := cmp.Or(checked.Unanswered, checked.Refused); why != "" {
		self.said(&checked.ProviderKeyAnswer)
		self.cli.printf("no list: %s\n", sidecar.HarnessSanitizeLine(why))
	}
	for _, model := range key.Models {
		self.model("*", model.Id, model.Window, model.Price)
	}
	for _, model := range checked.Models {
		if model.Fit != sidecar.ProviderKeyFitNo && !slices.ContainsFunc(key.Models, func(chosen *sidecar.ProviderKeyModelView) bool { return chosen.Id == model.Id }) {
			self.model(" ", model.Id, model.Window, model.Price)
		}
	}
	return nil
}

// One model's line.
func (self *urProviderKeys) model(mark string, id string, window int64, price *sidecar.ProviderKeyPrice) {
	words := "price unknown"
	if price != nil {
		words = fmt.Sprintf("%s in / %s out per M", urProgramUsd(price.InputNanoUsdPerMillion), urProgramUsd(price.OutputNanoUsdPerMillion))
	}
	size := "window unknown"
	if 0 < window {
		size = strconv.FormatInt(window, 10) + " tokens"
	}
	self.cli.printf("%s %s  %s  %s\n", mark, sidecar.HarnessSanitizeLine(id), size, words)
}

// Changes what the person chose for slug's key, once they say yes to question.
func (self *urProviderKeys) choose(ctx context.Context, slug string, choice *sidecar.ProviderKeyChoice, question string) error {
	if _, err := self.find(ctx, slug); err != nil {
		return err
	}
	if err := self.confirm(question); err != nil {
		return err
	}
	view := &sidecar.ProviderKeyView{}
	params := &sidecar.DaemonProviderKeyChooseParams{Network: self.network, Slug: slug, Choice: choice}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyChoose, params, true, view); err != nil {
		return err
	}
	return self.done(view)
}

// Enters the price of one chosen model, the others as they stand.
func (self *urProviderKeys) price(ctx context.Context, slug string, options docopt.Opts) error {
	models := urOptionStrings(options, "<model>")
	if len(models) != 1 {
		return errors.New("name one model")
	}
	entered := &sidecar.ProviderKeyPriceEntered{}
	for _, amount := range []struct {
		option string
		set    func(nanoUsd int64)
	}{
		{"<in>", func(nanoUsd int64) { entered.InputNanoUsdPerMillion = nanoUsd }},
		{"<out>", func(nanoUsd int64) { entered.OutputNanoUsdPerMillion = nanoUsd }},
		{"--cache-read", func(nanoUsd int64) { entered.CacheReadNanoUsdPerMillion = &nanoUsd }},
		{"--cache-write", func(nanoUsd int64) { entered.CacheWriteNanoUsdPerMillion = &nanoUsd }},
	} {
		text := urOptionString(options, amount.option)
		if text == "" && strings.HasPrefix(amount.option, "--") {
			continue
		}
		nanoUsd, err := sidecar.ParseProviderKeyUsd(text)
		if err != nil {
			return errors.New("a price is an amount in dollars for a million tokens, 0 for nothing")
		}
		amount.set(nanoUsd)
	}
	window := int64(0)
	if text := urOptionString(options, "--window"); text != "" {
		tokens, err := strconv.ParseInt(text, 10, 64)
		if err != nil || tokens <= 0 {
			return errors.New("a window is a number of tokens")
		}
		window = tokens
	}
	key, err := self.find(ctx, slug)
	if err != nil {
		return err
	}
	choice := &sidecar.ProviderKeyChoice{Models: []*sidecar.ProviderKeyModelChoice{}}
	found := false
	for _, model := range key.Models {
		chosen := &sidecar.ProviderKeyModelChoice{Id: model.Id}
		if model.Id == models[0] || model.Name == models[0] {
			chosen.Price, chosen.Window, found = entered, window, true
		}
		choice.Models = append(choice.Models, chosen)
	}
	if !found {
		return fmt.Errorf("%s isn't one of the models you chose for %s", sidecar.HarnessSanitizeLine(models[0]), sidecar.HarnessSanitizeLine(slug))
	}
	return self.choose(ctx, slug, choice, fmt.Sprintf("Count %s at %s in and %s out for a million tokens?", sidecar.HarnessSanitizeLine(models[0]),
		urProgramUsd(entered.InputNanoUsdPerMillion), urProgramUsd(entered.OutputNanoUsdPerMillion)))
}

// The answer to what a removed device wrote, for exactly the choices shown.
func (self *urProviderKeys) answer(ctx context.Context, slug string, keep bool) error {
	key, err := self.find(ctx, slug)
	if err != nil {
		return err
	}
	waits := key.Unconfirmed
	if waits == nil {
		return fmt.Errorf("nothing about %s waits for your answer", sidecar.HarnessSanitizeLine(slug))
	}
	written := fmt.Sprintf("what a device you removed wrote on %s: %s, with %d models", time.UnixMilli(waits.SavedMs).UTC().Format(time.DateOnly), urProviderKeyLimitWords(waits.ProviderKeyLimitView), len(waits.Models))
	question := "Drop " + written + "?"
	if keep {
		question = "Keep " + written + "?"
	}
	if err := self.confirm(question); err != nil {
		return err
	}
	view := &sidecar.ProviderKeyView{}
	params := &sidecar.DaemonProviderKeyAnswerParams{Network: self.network, Slug: slug, SavedMs: waits.SavedMs, Keep: keep}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyAnswer, params, true, view); err != nil {
		return err
	}
	return self.done(view)
}

// The person's word that the key needn't be replaced, for exactly the devices shown.
func (self *urProviderKeys) keep(ctx context.Context, slug string) error {
	key, err := self.find(ctx, slug)
	if err != nil {
		return err
	}
	if len(key.FormerSidecarIds) == 0 {
		return fmt.Errorf("no device you removed had %s", sidecar.HarnessSanitizeLine(slug))
	}
	if err := self.confirm(fmt.Sprintf("Go on with this key, though %s you removed had it and may still use it?", urProviderKeyDevices(len(key.FormerSidecarIds)))); err != nil {
		return err
	}
	view := &sidecar.ProviderKeyView{}
	params := &sidecar.DaemonProviderKeyKeepParams{Network: self.network, Slug: slug, SidecarIds: key.FormerSidecarIds}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyKeep, params, true, view); err != nil {
		return err
	}
	return self.done(view)
}

// Removes the key everywhere, and says what that can't do.
func (self *urProviderKeys) remove(ctx context.Context, slug string) error {
	key, err := self.find(ctx, slug)
	if err != nil {
		return err
	}
	reader := urProviderKeyReader(key)
	if err := self.confirm(fmt.Sprintf("Remove your key for %s from all your devices?", reader)); err != nil {
		return err
	}
	if err := self.cli.callDaemon(ctx, sidecar.DaemonMethodProviderKeyRemove, &sidecar.DaemonProviderKeySlugParams{Network: self.network, Slug: slug}, true, &struct{}{}); err != nil {
		return err
	}
	if key.KeyPageUrl == "" {
		self.cli.printf("Removed from your devices. It still works until whoever gave it to you ends it.\n")
		return nil
	}
	self.cli.printf("Removed from your devices. It still works until you delete it at %s: %s\n", reader, sidecar.HarnessSanitizeLine(key.KeyPageUrl))
	return nil
}
