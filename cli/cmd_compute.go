// ur compute (DESIGN-COMPUTE §9, §15.1; BAL-M12-18): the compute balance from the terminal, over the daemon's compute
// methods (BAL-M12-17's DaemonComputeMethods, which cmd_compute_methods.go registers), each on the call's network:
//
//  ur compute status   balance, reservations, expiry and purchase rights
//  ur compute buy <usd> [--crypto <coin>] Stripe checkout or payment instructions
//  ur compute plan [mini|pro|ultra] [--prices] the six plans and one price list
//  ur compute plan <tier> --at-renewal, --keep another plan from the next renewal, and taking that back
//  ur compute paygo   this month's meter, with its setup page
//  ur compute paygo (on | off), ur compute billing   what a card pays by itself (cmd_compute_billing.go)
//	ur compute redeem <code>                  a promotion code: confirmed on /dev/tty, a Confirm method, refused to a
//	                                          caller with a harness process among its ancestors (§9.11); <code> -
//	                                          takes the code from /dev/tty unechoed, out of argv
//	ur compute providers                      direct providers and the choices to keep, stop or resume one
//	ur compute charges                        a page of charges, each named on the device
//	ur compute statement --month=<YYYY-MM>    a UTC month's statement and its lots
//	ur compute refund <lot>                   a Stripe lot's unspent part (§9.12), confirmed on /dev/tty; an Owner's or a
//	                                          Billing admin's, which the server holds the caller to
//	ur compute budget [ls]                    the device's budgets and its agents', and what is left of each here
//	ur compute budget raise …                 kind 21 for an agent's or a gateway grant's budget (§16.3), filed and
//	                                          waited on until a person decides on an approval-capable device
//	ur compute spend [--by=<dim>]             §9.13's spend view: each service's total since the first charge and its
//	                                          recent UTC days, by provider, model, enclave or member, or by agent for
//	                                          the recent days alone
//
// Where the network keeps its own storage, buy, plan, charges, statement, spend and refund ask the person to sign in for
// the one command (cmd_compute_person.go).
//
// One command, compute, whose usage is its subcommands', each registered through registerUrComputeSubcommand from its
// own file at init, so BAL-M13-03 adds terms in a file of its own. A refusal the server answers with a code prints the
// code and its fix, never a message the server wrote. Amounts print to the cent, "< $0.01" below one; the days are
// UTC days, with their bounds in local time beside. A name from a source no signature vouches for prints between
// §9.13's untrusted-data markers, so a process a run binds reads it as untrusted. No card, token, store receipt or code
// reaches stdout; the only secret this command takes is a promotion code, whose plain form in argv is the residual
// `ur share get <link>` names (owner decision 336), and `ur compute redeem -` keeps it out of argv, ps and the
// shell's history.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// One credit, a US dollar, in nano-USD (D-BAL-2): a unit, not a limit.
const urComputeNanoUsdPerUsd int64 = 1_000_000_000

// Tunables of ur compute.
type urComputeSettings struct {
	// The signed-in setup page opens the Stripe mandate.
	PaygoUrl string
	// How long a budget raise waiting on its approval lets pass before it asks again: 2 s, as ur bridge's.
	ApprovalPollInterval time.Duration
	// How long it waits in all before it gives up, leaving the approval for a later run: 10 min, as ur bridge's.
	ApprovalWaitTimeout time.Duration
	// The longest promotion code taken: 32 characters, ComputeLedgerSettings' PromoCodeMaxCharacterCount.
	PromoCodeMaxCharacterCount int
	// The most decimal places an amount in dollars takes: 2, to the cent.
	UsdDecimalPlaceCount int
}

// The values above.
func defaultUrComputeSettings() *urComputeSettings {
	return &urComputeSettings{PaygoUrl: "https://ur.io/app/account/compute",
		ApprovalPollInterval:       2 * time.Second,
		ApprovalWaitTimeout:        10 * time.Minute,
		PromoCodeMaxCharacterCount: 32,
		UsdDecimalPlaceCount:       2,
	}
}

// ur compute's settings, and how it lets an interval pass and opens a url, each of which a test
// replaces.
var (
	urComputeCommandSettings = defaultUrComputeSettings()
	// Compare the storage deadline with the clock at display time.
	urComputeNow  = time.Now
	urComputeWait = func(ctx context.Context, timeout time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(timeout):
			return nil
		}
	}
	urComputeOpenBrowser = openUrcliBrowser
)

// One `ur compute` subcommand.
type urComputeSubcommand struct {
	// The words after compute that select it, which docopt reads as commands: budget raise.
	words []string
	// Its docopt usage lines, each starting "ur compute <words>", without the "Usage:" heading.
	usage string
	run   func(ctx context.Context, cli *urCli, options docopt.Opts) error
}

// The subcommands, the longest words first, so budget raise is tried before budget. Written only at init.
var urComputeSubcommands = []*urComputeSubcommand{}

// ur compute itself: its usage is its subcommands', rebuilt as each registers.
var urComputeCommand = &urCommand{
	name:    "compute",
	summary: "the compute balance: status, plan, buy, paygo, billing, redeem, providers, charges, statement, refund, budgets and spend",
	run:     runUrCompute,
}

// Adds a subcommand at init. One whose words another holds, or with no words, usage or run, is a programming error,
// found at start.
func registerUrComputeSubcommand(subcommand *urComputeSubcommand) {
	if subcommand == nil || len(subcommand.words) == 0 || subcommand.usage == "" || subcommand.run == nil {
		panic("a ur compute subcommand registered without its words, usage or run")
	}
	for _, other := range urComputeSubcommands {
		if slices.Equal(other.words, subcommand.words) {
			panic(fmt.Sprintf("ur compute %s registered twice", strings.Join(subcommand.words, " ")))
		}
	}
	urComputeSubcommands = append(urComputeSubcommands, subcommand)
	slices.SortStableFunc(urComputeSubcommands, func(a *urComputeSubcommand, b *urComputeSubcommand) int {
		return len(b.words) - len(a.words)
	})
	usages := []string{}
	for _, registered := range urComputeSubcommands {
		usages = append(usages, registered.usage)
	}
	urComputeCommand.usage = strings.Join(usages, "\n")
}

// Registers ur compute and its subcommands.
func init() {
	registerUrCommand(urComputeCommand)
	for _, subcommand := range []*urComputeSubcommand{
		{words: []string{"status"}, usage: "  ur compute status [--json] [--network=<net>]", run: runUrComputeStatus},
		{words: []string{"buy"}, usage: "  ur compute buy <usd> [--crypto=<coin>] [--network=<net>]\n" +
			"  ur compute buy --tier=<tier> [--network=<net>]", run: runUrComputeBuy},
		{words: []string{"plan"}, usage: "  ur compute plan [<tier>] [--prices] [--json] [--network=<net>]\n" +
			"  ur compute plan <tier> --at-renewal [--network=<net>]\n" +
			"  ur compute plan --keep [--network=<net>]", run: runUrComputePlan},
		{words: []string{"paygo"}, usage: "  ur compute paygo [--json] [--network=<net>]", run: runUrComputePaygo},
		{words: []string{"redeem"}, usage: "  ur compute redeem <code> [--network=<net>]", run: runUrComputeRedeem},
		{words: []string{"charges"}, usage: "  ur compute charges [--cursor=<cursor>] [--json] [--network=<net>]", run: runUrComputeCharges},
		{words: []string{"statement"}, usage: "  ur compute statement --month=<month> [--json] [--network=<net>]", run: runUrComputeStatement},
		{words: []string{"refund"}, usage: "  ur compute refund <lot> [--network=<net>]", run: runUrComputeRefund},
		{words: []string{"budget"}, usage: "  ur compute budget [ls] [--json] [--network=<net>]", run: runUrComputeBudget},
		{
			words: []string{"budget", "raise"},
			usage: "  ur compute budget raise <agent> (--day=<usd> | --month=<usd> | --run=<usd>) [--network=<net>]\n" +
				"  ur compute budget raise --grant=<grant> (--day=<usd> | --month=<usd> | --run=<usd>) [--network=<net>]",
			run: runUrComputeBudgetRaise,
		},
		{words: []string{"spend"}, usage: "  ur compute spend [--by=<dim>] [--json] [--network=<net>]", run: runUrComputeSpend},
	} {
		registerUrComputeSubcommand(subcommand)
	}
}

// Runs the subcommand whose words docopt matched.
func runUrCompute(ctx context.Context, cli *urCli, options docopt.Opts) error {
	for _, subcommand := range urComputeSubcommands {
		matched := true
		for _, word := range subcommand.words {
			if on, _ := options[word].(bool); !on {
				matched = false
				break
			}
		}
		if matched {
			return subcommand.run(ctx, cli, options)
		}
	}
	return errors.New("no compute subcommand matched")
}

// A refusal the server answered with a code, as a compute method replies it.
type urComputeRefusalError struct {
	code         string
	retryAfterMs uint32
}

// The code and its fix, never a message the server wrote.
func (self *urComputeRefusalError) Error() string {
	text := "refused: " + self.code
	if fix := urComputeRefusalFix(self.code); fix != "" {
		text += ": " + fix
	}
	if 0 < self.retryAfterMs {
		text += fmt.Sprintf(" (ask again in %d ms)", self.retryAfterMs)
	}
	return text
}

// What a person does about each refusal code the compute routes answer (§14.3, §9.11), as the device's client reads
// them; a code this table does not have prints alone.
func urComputeRefusalFix(code string) string {
	switch code {
	case "may_not_buy":
		return "Only an Owner or a Billing admin can add credit."
	case "guest_sign_in_required":
		return "add a way to sign in to this account first, in the app or on ur.io, so you can get back to what you buy"
	case "may_not_see":
		return "your role can't see the network's charges and spending. An Owner, an admin or an Auditor can, and a Member sees their own"
	case "consented_device_required":
		return "the spending shows only on a device of your own, not on a server or a device that a service added"
	case "role_required":
		return "only an Owner or a Billing admin can refund credit"
	case "credential_refused":
		return "only a person can ask this: run ur at your own terminal"
	case "not_built":
		return "This isn't available yet."
	case "bad_request":
		return "the server didn't understand the request: look at what you typed"
	case "internal":
		return "the server failed: try again later"
	case "sales_closed":
		return "Credit isn't on sale right now."
	case "plans_closed":
		return "Not available yet."
	case "agent_sales_closed":
		return "Agents and other programs can't buy credit yet: for now it pays only for web search, whose terms a person has to accept. A person can buy it with ur compute buy"
	case sidecar.ComputeRefusalPlanMoved:
		return "the plan changed since it was shown, and nothing changed now. See it as it is: ur compute plan"
	case sidecar.ComputeRefusalPlanInStore:
		return "a store bills this plan: change it there"
	case sidecar.ComputeRefusalPlanPayer:
		return "another member's card pays for this plan, and only they can change it"
	case "own_storage":
		return "this network's settings and files are kept on your own devices, and a plan needs them with URnetwork. Whether they can move there: ur storage migrate"
	case "code_unknown":
		return "That code isn't known."
	case "code_ended":
		return "That code's offer has ended."
	case "code_redeemed":
		return "That code was already redeemed."
	case "redeemed_recently":
		return "This network redeemed a code in the last 30 days. Try again later."
	case "paid_lot_required":
		return "This code needs a purchase on this network first."
	case "daily_limit":
		return "This network can't add more credit today. Try again tomorrow."
	case "balance_cap":
		return "The balance is at its limit, so no more credit can be added."
	case "rate_limited":
		return "Too many tries. Try again tomorrow."
	}
	return ""
}

// Calls a compute method and decodes its reply into result, a refusal with a code becoming a *urComputeRefusalError.
func callUrCompute(ctx context.Context, cli *urCli, method string, params any, confirmed bool, result any) error {
	raw := json.RawMessage{}
	if err := cli.callDaemon(ctx, method, params, confirmed, &raw); err != nil {
		return err
	}
	refusal := &sidecar.DaemonComputeRefusalReply{}
	if json.Unmarshal(raw, refusal) == nil && refusal.Refusal != nil && refusal.Refusal.Code != "" {
		return &urComputeRefusalError{code: refusal.Refusal.Code, retryAfterMs: refusal.Refusal.RetryAfterMs}
	}
	if err := json.Unmarshal(raw, result); err != nil {
		return fmt.Errorf("%s answered out of shape: %w", method, err)
	}
	return nil
}

// Prints value as indented JSON, for --json.
func printUrComputeJson(cli *urCli, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	cli.printf("%s\n", data)
	return nil
}

// An amount in dollars, "12.50" or "$12.50", to the cent at most, as nano-USD, in exact integer arithmetic.
func parseUrComputeUsd(text string) (int64, error) {
	places := urComputeCommandSettings.UsdDecimalPlaceCount
	value := strings.TrimPrefix(strings.TrimSpace(text), "$")
	whole, fraction, hasFraction := strings.Cut(value, ".")
	if whole == "" || (hasFraction && (fraction == "" || places < len(fraction))) {
		return 0, fmt.Errorf("%q is no amount in dollars to the cent", text)
	}
	for _, part := range []string{whole, fraction} {
		for _, c := range part {
			if c < '0' || '9' < c {
				return 0, fmt.Errorf("%q is no amount in dollars to the cent", text)
			}
		}
	}
	dollars, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || (1<<62)/urComputeNanoUsdPerUsd < dollars {
		return 0, fmt.Errorf("%q is out of range", text)
	}
	nanoUsd := dollars * urComputeNanoUsdPerUsd
	if fraction != "" {
		fractionNanoUsd, _ := strconv.ParseInt(fraction+strings.Repeat("0", 9-len(fraction)), 10, 64)
		nanoUsd += fractionNanoUsd
	}
	return nanoUsd, nil
}

// A count of credits, a positive whole number.
func parseUrComputeCredits(text string) (int64, error) {
	credits, err := strconv.ParseInt(text, 10, 64)
	if err != nil || credits <= 0 {
		return 0, fmt.Errorf("%q is no count of credits", text)
	}
	return credits, nil
}

// A name as ur prints it: plain where a signed source vouches for it, else between the untrusted-data markers with its
// writer, or unknown.
func urComputeName(name *sidecar.ComputeDisplayName) string {
	if name == nil {
		return "unknown"
	}
	return name.ModelText()
}

// The balance, expiry and the open reserves.
func runUrComputeStatus(ctx context.Context, cli *urCli, options docopt.Opts) error {
	balance := &sidecar.ComputeBalance{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeBalance, &sidecar.DaemonComputeParams{Network: urOptionString(options, "--network")}, false, balance); err != nil {
		return err
	}
	if deadline := balance.StorageDeleteTime; deadline != nil &&
		(balance.State != sidecar.ComputeAccountStateSuspended || !balance.MayBuy || !urComputeNow().Before(*deadline)) {
		balance.StorageDeleteTime = nil
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, balance)
	}
	if storage := balance.Storage; storage != nil {
		// the plan's own, used before any of the balance is
		cli.printf("storage    %s of %s included, used before the balance\n", urStorageGbText(storage.HeldByteCount), urStorageGbText(storage.IncludedByteCount))
	}
	cli.printf("balance    %s, holds left out (%s held, %s available)\n", sidecar.ComputeMoneyText(balance.BalanceNanoUsd),
		sidecar.ComputeMoneyText(balance.HeldNanoUsd), sidecar.ComputeMoneyText(balance.AvailableNanoUsd))
	if period := balance.Period; period != nil {
		since := "in the last 30 days, since"
		if period.Plan {
			since = "since the plan renewed on"
		}
		cli.printf("used       %s %s %s, with %s set aside now\n", sidecar.ComputeMoneyText(period.UsedNanoUsd), since,
			period.StartTime.UTC().Format("Jan 2"), sidecar.ComputeMoneyText(period.SetAsideNanoUsd))
	}
	if 0 < balance.PromoNanoUsd {
		cli.printf("promotion  %s of it, which pays no web search\n", sidecar.ComputeMoneyText(balance.PromoNanoUsd))
	}
	cli.printf("state      %s\n", balance.State)
	if balance.CreditExpireTime != nil {
		cli.printf("Credits expire %s\n", balance.CreditExpireTime.UTC().Format("Jan 2, 2006"))
	}
	if row := balance.StorageReserve; row != nil {
		cli.printf("Storage reserve  %s of %s credits for %d bytes\n", urComputeCredits(row.AmountNanoUsd), urComputeCredits(row.TargetNanoUsd), row.HeldBytes)
	}
	for _, row := range balance.Reserves {
		if row != nil && row.Open {
			cli.printf("Enclave %s  %s credits reserved through %s\n", row.EnclaveId, urComputeCredits(row.LeftNanoUsd), time.UnixMilli(row.PeriodEndMs).UTC().Format("Jan 2, 2006"))
		}
	}
	switch {
	case balance.BuysSignedIn && balance.SalesOpen:
		cli.printf("buy        open, and asks you to sign in: ur compute buy <usd>\n")
	case !balance.MayBuy && !balance.BuysSignedIn:
		cli.printf("buy        not this person: %s\n", urComputeRefusalFix("may_not_buy"))
	case !balance.SalesOpen:
		cli.printf("buy        closed: %s\n", urComputeRefusalFix("sales_closed"))
	default:
		cli.printf("buy        open to this person: ur compute buy <usd>\n")
	}
	if 0 < len(balance.AtRiskEnclaveIds) {
		cli.printf("at risk    %d enclaves a suspension would stop\n", len(balance.AtRiskEnclaveIds))
	}
	if balance.IndexerDaysLeft != nil {
		cli.printf("indexer    %d days of reserve and grace left\n", *balance.IndexerDaysLeft)
	}
	if deadline := balance.StorageDeleteTime; deadline != nil {
		cli.printf("storage    Hosted files are read-only and due for deletion on %s.\n", deadline.UTC().Format(time.RFC3339))
		if balance.SalesOpen {
			cli.printf("           Add credits or move your files to local islands with ur storage migrate.\n")
		} else {
			cli.printf("           Move your files to local islands with ur storage migrate.\n")
		}
	}
	if !balance.UpdateTime.IsZero() {
		cli.printf("as of      %s, the last settlement\n", balance.UpdateTime.UTC().Format(time.RFC3339))
	}
	return nil
}

// Credits in §48.7's $5 steps, or a compute tier, through Checkout: the url printed and opened. Credits off the steps
// are refused before anything is sent (TIER-5's $12, $0 and $505).
func runUrComputeBuy(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	args := &sidecar.ComputeCheckoutArgs{}
	if word := urOptionString(options, "--tier"); word != "" {
		// Older scripts use buy --tier. Keep the same store and role
		// checks as the plan command on every subscription.
		return runUrComputePlan(ctx, cli, docopt.Opts{"<tier>": word, "--network": network})
	}
	credits, err := parseUrComputeCredits(urOptionString(options, "<usd>"))
	if err != nil {
		return err
	}
	if settings := sidecar.DefaultComputeClientSettings(); !sidecar.ComputeCreditsSold(settings, credits) {
		step := settings.CreditStepNanoUsd / urComputeNanoUsdPerUsd
		return fmt.Errorf("$%d: credits are bought in $%d steps, from $%d to $%d", credits, step,
			settings.CreditMinNanoUsd/urComputeNanoUsdPerUsd, settings.CreditMaxNanoUsd/urComputeNanoUsdPerUsd)
	}
	args.Credits = credits
	if asset := urOptionString(options, "--crypto"); asset != "" {
		settings := sidecar.DefaultComputeClientSettings()
		if !slices.Contains(sidecar.ComputeInvoiceAssets(), asset) || settings.CryptoStepMaxCount < credits*urComputeNanoUsdPerUsd/settings.CreditStepNanoUsd {
			return errors.New("choose a supported coin and $5 to $100 in $5 steps")
		}
	}
	balance := &sidecar.ComputeBalance{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeBalance, &sidecar.DaemonComputeParams{Network: network}, false, balance); err != nil {
		return err
	}
	if !balance.MayBuy && !balance.BuysSignedIn {
		return &urComputeRefusalError{code: "may_not_buy"}
	}
	if !balance.SalesOpen {
		return &urComputeRefusalError{code: "sales_closed"}
	}
	// a payment for a plan may be waiting too, and is seen there
	plans := &sidecar.ComputeTiers{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTiers, &sidecar.DaemonComputeParams{Network: network}, false, plans); err != nil {
		return err
	}
	sale := &urComputeSale{network: network, plans: plans, balance: balance, args: args, asset: urOptionString(options, "--crypto")}
	if may, err := sale.mayOpen(ctx, cli); !may {
		return err
	}
	if !balance.MayBuy {
		return runUrComputeSaleAsPerson(ctx, cli, sale, func(person *urComputePerson) error {
			if err := person.plans.CreditsRefusal(); err != nil {
				return urComputePersonRefusal(err)
			}
			if sale.asset != "" {
				return urComputeBuyInvoice(ctx, cli, sale, person.invoice)
			}
			return urComputeCheckout(ctx, cli, sale, nil, person.checkout)
		})
	}
	if sale.asset != "" {
		return urComputeBuyInvoice(ctx, cli, sale, sale.deviceInvoice)
	}
	return urComputeCheckout(ctx, cli, sale, nil, sale.deviceCheckout)
}

// Asks for a checkout: the network's device, or the person signed in as themselves (urComputePerson).
type urComputeCheckoutAsk func(ctx context.Context, cli *urCli, review *sidecar.ComputeTierReview) (*sidecar.ComputeCheckout, error)

func (self *urComputeSale) deviceCheckout(ctx context.Context, cli *urCli, review *sidecar.ComputeTierReview) (*sidecar.ComputeCheckout, error) {
	checkout := &sidecar.ComputeCheckout{}
	params := &sidecar.DaemonComputeCheckoutParams{Network: self.network, ComputeCheckoutArgs: *self.args, Review: review}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeCheckout, params, review != nil, checkout); err != nil {
		return nil, err
	}
	return checkout, nil
}

// Open one card checkout, kept until it is paid or expires, or report an in-place tier change.
func urComputeCheckout(ctx context.Context, cli *urCli, sale *urComputeSale, review *sidecar.ComputeTierReview, ask urComputeCheckoutAsk) error {
	checkout, err := ask(ctx, cli, review)
	if err != nil {
		return err
	}
	if checkout.Changed {
		cli.printf("changed    %s on Stripe, prorated; its grant lands once the invoice is paid\n", sale.args.Tier.Name())
		return nil
	}
	// kept before it opens: ur may be ended while the browser starts
	page := &urComputePage{Url: checkout.Url, Expires: checkout.ExpireTime}
	kept := sale.opened(cli, page)
	showUrComputePage(cli, page)
	if kept != nil {
		cli.printf("ur couldn't keep a note of this page. Before you buy again, make sure you haven't paid on it: %s\n", kept)
	}
	return nil
}

// A promotion code, confirmed on /dev/tty: see the file header.
func runUrComputeRedeem(ctx context.Context, cli *urCli, options docopt.Opts) error {
	code := urOptionString(options, "<code>")
	if code == "-" {
		line, err := readPassFromTty(cli, "Promotion code: ")
		if err != nil {
			return err
		}
		code = string(line)
		clear(line)
	}
	code = strings.TrimSpace(code)
	if code == "" || urComputeCommandSettings.PromoCodeMaxCharacterCount < len(code) {
		return fmt.Errorf("a promotion code is 1 to %d letters and digits", urComputeCommandSettings.PromoCodeMaxCharacterCount)
	}
	for _, c := range code {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9') {
			return errors.New("a promotion code is letters and digits alone")
		}
	}
	shown := code
	if 4 < len(code) {
		shown = "…" + code[len(code)-4:]
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Redeem the promotion code %s for this network?", shown))
	if err != nil {
		return err
	}
	if !confirmed {
		return errors.New("not confirmed: nothing was redeemed")
	}
	redemption := &sidecar.ComputeRedemption{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeRedeem, &sidecar.DaemonComputeRedeemParams{Network: urOptionString(options, "--network"), Code: code}, true, redemption); err != nil {
		return err
	}
	cli.printf("redeemed   %s of promotional credit, lot %s\n", sidecar.ComputeMoneyText(redemption.CreditNanoUsd), redemption.LotId)
	cli.printf("lapses     %s; it pays for inference and enclaves, never web search\n", redemption.ExpireTime.UTC().Format(time.RFC3339))
	return nil
}

// A page of charges, each named on the device.
func runUrComputeCharges(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonComputeChargesParams{Network: urOptionString(options, "--network"), Cursor: urOptionString(options, "--cursor")}
	view, err := readUrComputeMoney(ctx, cli, sidecar.DaemonMethodComputeCharges, params, params.Network, func(client *sidecar.ComputePersonClient) (*sidecar.ComputeChargesView, error) {
		return client.Charges(ctx, params.Cursor)
	})
	if err != nil {
		return err
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, view)
	}
	for _, row := range view.Charges {
		charge := row.Charge
		cli.printf("%s  %s  %s\n", charge.StartTime.UTC().Format(time.RFC3339), charge.Kind, sidecar.ComputeMoneyText(charge.AmountNanoUsd))
		cli.printf("  model %s, provider %s, member %s, agent %s, sidecar %s\n", urComputeName(row.Names.Model), urComputeName(row.Names.Provider),
			urComputeName(row.Names.Member), urComputeName(row.Names.Agent), urComputeName(row.Names.Sidecar))
		// a direct call's amount is the provider's whole charge, URnetwork covering nothing (Q-BAL-16 by the owner,
		// QD-1678): the part of it past the call's budget reservation is said under it (QD-1713)
		if 0 < charge.OverrunNanoUsd {
			cli.printf("  includes %s charged past the budget's room\n", sidecar.ComputeMoneyText(charge.OverrunNanoUsd))
			printUrComputeBindingBudget(cli, charge.BindingBudget, row.Names.Agent, charge.OverrunNanoUsd)
			declared := charge.DeclaredId
			if declared == "" {
				declared = charge.CatalogId
			}
			cli.printf("  %s reserved for %s, served %s, declared %s\n", sidecar.ComputeMoneyText(charge.AmountNanoUsd-charge.OverrunNanoUsd), urComputeName(row.Names.Agent), charge.CatalogId, declared)
		}
	}
	if view.NextCursor != "" {
		cli.printf("more: ur compute charges --cursor=%s\n", view.NextCursor)
	}
	return nil
}

// A UTC month's statement and its lots.
func runUrComputeStatement(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonComputeStatementParams{Network: urOptionString(options, "--network"), Month: urOptionString(options, "--month")}
	view, err := readUrComputeMoney(ctx, cli, sidecar.DaemonMethodComputeStatement, params, params.Network, func(client *sidecar.ComputePersonClient) (*sidecar.ComputeStatementView, error) {
		return client.Statement(ctx, params.Month)
	})
	if err != nil {
		return err
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, view)
	}
	cli.printf("statement %s, UTC days; Stripe's and the stores' receipts are the tax documents\n", view.Month)
	for _, row := range view.Rows {
		line := fmt.Sprintf("%s  %s  %s, %d charges", row.Row.Day, row.Row.Kind, sidecar.ComputeMoneyText(row.Row.AmountNanoUsd), row.Row.Count)
		if 0 < row.Row.RefundedNanoUsd {
			line += fmt.Sprintf(", after %s refunded", sidecar.ComputeMoneyText(row.Row.RefundedNanoUsd))
		}
		cli.printf("%s\n", line)
		cli.printf("  model %s, member %s, agent %s, enclave %s\n", urComputeName(row.Names.Model), urComputeName(row.Names.Member),
			urComputeName(row.Names.Agent), urComputeName(row.Names.Enclave))
	}
	for _, lot := range view.Lots {
		line := fmt.Sprintf("lot %s  %s through %s, %s, %s left", lot.LotId, urComputeLotKindText(lot.Kind), lot.Market, sidecar.ComputeMoneyText(lot.AmountNanoUsd), sidecar.ComputeMoneyText(lot.RemainingNanoUsd))
		if lot.LapsedNanoUsd != nil && 0 < *lot.LapsedNanoUsd {
			line += fmt.Sprintf(", %s lapsed", sidecar.ComputeMoneyText(*lot.LapsedNanoUsd))
		}
		if 0 < lot.RefundedNanoUsd {
			line += fmt.Sprintf(", %s refunded", sidecar.ComputeMoneyText(lot.RefundedNanoUsd))
		}
		if 0 < lot.RefundableNanoUsd && lot.RefundUntil != nil {
			line += fmt.Sprintf(", %s refundable until %s", sidecar.ComputeMoneyText(lot.RefundableNanoUsd), lot.RefundUntil.UTC().Format("2006-01-02 15:04 UTC"))
		}
		cli.printf("%s\n", line)
	}
	for _, extension := range view.Extensions {
		cli.printf("%s\n", urComputeExtensionText(extension))
	}
	return nil
}

// A statement's line for a time in which nothing could spend the credit.
func urComputeExtensionText(extension *sidecar.ComputeCreditExtension) string {
	days := "1 day"
	if extension.DayCount != 1 {
		days = fmt.Sprintf("%d days", extension.DayCount)
	}
	return fmt.Sprintf("%s  Extended by %s while compute was unavailable", extension.EndTime.UTC().Format(time.DateOnly), days)
}

// A lot's kind, as §9.4 names it.
func urComputeLotKindText(kind sidecar.ComputeLotKind) string {
	switch kind {
	case sidecar.ComputeLotKindPurchase:
		return "purchase"
	case sidecar.ComputeLotKindSubscription:
		return "subscription grant"
	case sidecar.ComputeLotKindPromotion:
		return "promotion"
	case sidecar.ComputeLotKindPaygoBlock:
		return "pay as you go"
	case sidecar.ComputeLotKindAdjustment:
		return "adjustment"
	}
	return fmt.Sprintf("lot kind %d", kind)
}

// A Stripe lot's unspent part, after a yes on /dev/tty.
func runUrComputeRefund(ctx context.Context, cli *urCli, options docopt.Opts) error {
	lotId, err := sidecar.ParseId(urOptionString(options, "<lot>"))
	if err != nil {
		return fmt.Errorf("<lot> is a lot's id, as ur compute statement lists it")
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Refund what is unspent of lot %s to its card? What it paid for stays charged.", lotId))
	if err != nil {
		return err
	}
	if !confirmed {
		return errors.New("not confirmed: nothing was refunded")
	}
	refund := &sidecar.ComputeRefund{}
	params := &sidecar.DaemonComputeRefundParams{Network: urOptionString(options, "--network"), LotId: &lotId}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeRefund, params, true, refund); err != nil {
		err = runUrComputeRefusedAsPerson(ctx, cli, err, []string{"role_required"}, params.Network, urComputeRefundSignInWhy, func(client *sidecar.ComputePersonClient) error {
			var refundErr error
			refund, refundErr = client.Refund(ctx, lotId)
			return refundErr
		})
		if err != nil {
			return err
		}
	}
	cli.printf("refunded   %s of lot %s to its card\n", sidecar.ComputeMoneyText(refund.RefundedNanoUsd), refund.LotId)
	return nil
}

// The device's budgets now, or one agent's, named by its id or its label here.
func urComputeBudgets(ctx context.Context, cli *urCli, network string, agent string) ([]*sidecar.ComputeBudgetView, error) {
	reply := &sidecar.DaemonComputeBudgetsReply{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeBudgets, &sidecar.DaemonComputeBudgetsParams{Network: network, Agent: agent}, false, reply); err != nil {
		return nil, err
	}
	return reply.Budgets, nil
}

// What a budget counts, in a person's words.
func urComputeBudgetSubject(budget *sidecar.ComputeBudgetView) string {
	switch budget.Subject {
	case sidecar.ComputeBudgetNameAgent:
		return "agent " + budget.SubjectId.String()
	case sidecar.ComputeBudgetNameDevice:
		return "this device, outside its agents"
	case sidecar.ComputeBudgetNameCeiling:
		return "this device and all its agents"
	case sidecar.ComputeBudgetNameTagged, sidecar.ComputeBudgetNameSubject:
		return "this device"
	case sidecar.ComputeBudgetNameMember:
		return "you, on all your devices"
	case sidecar.ComputeBudgetNameNetwork:
		return "the whole network"
	}
	return sidecar.HarnessSanitizeLine(budget.Subject)
}

// The device's budgets and its agents', and what is left of each: one agent's alone where one is named.
func runUrComputeBudget(ctx context.Context, cli *urCli, options docopt.Opts) error {
	budgets, err := urComputeBudgets(ctx, cli, urOptionString(options, "--network"), "")
	if err != nil {
		return err
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, budgets)
	}
	for _, budget := range budgets {
		line := fmt.Sprintf("%s: %s a %s", urComputeBudgetSubject(budget), sidecar.ComputeMoneyText(budget.CapNanoUsd), budget.Period)
		if budget.LeftNanoUsd != nil {
			line += ", " + sidecar.ComputeMoneyText(*budget.LeftNanoUsd) + " left"
		}
		if budget.RaisedUntilMillis != 0 {
			line += ", raised until " + time.UnixMilli(budget.RaisedUntilMillis).UTC().Format(time.RFC3339)
		}
		cli.printf("%s\n", line)
	}
	return nil
}

// Files kind 21 for a raise and waits for its approval: see the file header.
func runUrComputeBudgetRaise(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	args := &sidecar.ComputeBudgetRaiseArgs{}
	if urOptionString(options, "--grant") != "" {
		// no grant holds a budget of its own on this device, so there is none to raise from
		return errors.New("a program's grant spends its agent's budget: raise that with ur compute budget raise <agent>. Nothing was asked")
	}
	for _, period := range []string{"day", "month", "run"} {
		if amount := urOptionString(options, "--"+period); amount != "" {
			nanoUsd, err := parseUrComputeUsd(amount)
			if err != nil {
				return err
			}
			args.Period = period
			args.AmountNanoUsd = nanoUsd
		}
	}
	// the current amount, which the approver sees beside the new one, from the device's budgets
	budgets, err := urComputeBudgets(ctx, cli, network, urOptionString(options, "<agent>"))
	if err != nil {
		return fmt.Errorf("%w. Nothing was asked", err)
	}
	for _, budget := range budgets {
		if budget.Subject == sidecar.ComputeBudgetNameAgent && budget.Period == args.Period && (args.AgentId == nil || budget.CapNanoUsd < args.CurrentNanoUsd) {
			// the tightest, where the network's own rules set several: the one that holds the agent now
			agentId := budget.SubjectId
			args.AgentId, args.CurrentNanoUsd = &agentId, budget.CapNanoUsd
		}
	}
	if args.AgentId == nil {
		return fmt.Errorf("this device holds no budget of that agent for a %s. Nothing was asked", args.Period)
	}
	if args.AmountNanoUsd <= args.CurrentNanoUsd {
		return fmt.Errorf("the agent's budget for a %s is %s already: ask for more than that. Nothing was asked", args.Period, sidecar.ComputeMoneyText(args.CurrentNanoUsd))
	}
	params := &sidecar.DaemonComputeBudgetRaiseParams{Network: network, ComputeBudgetRaiseArgs: *args}
	settings := urComputeCommandSettings
	waited := time.Duration(0)
	prompted := false
	for {
		result := &sidecar.ComputeBudgetRaiseResult{}
		if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeBudgetRaise, params, false, result); err != nil {
			return err
		}
		if result.Outcome == sidecar.ComputeBudgetRaiseDone {
			cli.printf("raised     the agent's %s budget from %s to %s\n", args.Period, sidecar.ComputeMoneyText(args.CurrentNanoUsd), sidecar.ComputeMoneyText(args.AmountNanoUsd))
			return nil
		}
		if result.Outcome == sidecar.ComputeBudgetRaiseUncertain {
			return &urExitError{code: urExitFailed, err: errors.New("it isn't known yet whether the limit was raised: run the same command again, which never raises it twice")}
		}
		if result.Outcome != sidecar.ComputeBudgetRaisePending || result.ApprovalId == nil {
			return fmt.Errorf("the raise answered %q", result.Outcome)
		}
		if !prompted {
			if err := askUrApproval(ctx, cli, *result.ApprovalId); err != nil {
				return err
			}
			prompted = true
		}
		if settings.ApprovalWaitTimeout <= waited {
			return &urExitError{code: urExitFailed, err: fmt.Errorf("approval %s is still pending: run this again once it is decided", result.ApprovalId)}
		}
		if err := urComputeWait(ctx, settings.ApprovalPollInterval); err != nil {
			return err
		}
		waited += max(settings.ApprovalPollInterval, time.Millisecond)
	}
}

// §9.13's spend view: see the file header.
func runUrComputeSpend(ctx context.Context, cli *urCli, options docopt.Opts) error {
	by, err := sidecar.ParseComputeSpendBy(urOptionString(options, "--by"))
	if err != nil {
		return fmt.Errorf("--by is provider, model, enclave, member or agent")
	}
	params := &sidecar.DaemonComputeSpendParams{Network: urOptionString(options, "--network"), By: string(by)}
	view, err := readUrComputeMoney(ctx, cli, sidecar.DaemonMethodComputeSpend, params, params.Network, func(client *sidecar.ComputePersonClient) (*sidecar.ComputeSpendView, error) {
		return client.Spend(ctx, by)
	})
	if err != nil {
		return err
	}
	if on, _ := options["--json"].(bool); on {
		return printUrComputeJson(cli, view)
	}
	printUrComputeSpend(cli, view)
	return nil
}

// The figures' sum of days.
func urComputeDaysSum(days []*sidecar.ComputeSpendFigures) int64 {
	sum := int64(0)
	for _, day := range days {
		if day != nil {
			sum += day.AmountNanoUsd
		}
	}
	return sum
}

// A personal subscription has counts only. Show the singular for one.
func urPlanUsageText(count sidecar.PlanUsageCount) string {
	calls, tokens := "calls", "tokens"
	if count.Calls == 1 {
		calls = "call"
	}
	if count.Tokens == 1 {
		tokens = "token"
	}
	return fmt.Sprintf("%d %s, %d %s", count.Calls, calls, count.Tokens, tokens)
}

// A figure with its refunds beside, as §9.13 shows them.
func urComputeFigureText(figures *sidecar.ComputeSpendFigures) string {
	if figures == nil {
		return sidecar.ComputeMoneyText(0)
	}
	text := sidecar.ComputeMoneyText(figures.AmountNanoUsd)
	if 0 < figures.RefundedNanoUsd {
		text += " after " + sidecar.ComputeMoneyText(figures.RefundedNanoUsd) + " refunded"
	}
	return text
}

// Prints view with every service together, followed by each line and its rows. Each includes the total since the first
// charge and the recent days' spend. Agent rows have only the recent days' spend (Q-BAL-10).
func printUrComputeSpend(cli *urCli, view *sidecar.ComputeSpendView) {
	dayCount := len(view.Days)
	since := view.FirstChargeDay
	if since == "" {
		since = "no charge yet"
	}
	if window := sidecar.ComputeSpendWindowText(view, time.Local); window != "" {
		cli.printf("%-11s%s\n", fmt.Sprintf("%d days", dayCount), window)
	}
	cli.printf("since      %s; exact as of %s\n", since, view.UpdateTime.UTC().Format(time.RFC3339))
	cli.printf("all        %s in all, %s in the %d days, %s held apart\n", urComputeFigureText(view.AllTotal),
		sidecar.ComputeMoneyText(urComputeDaysSum(view.AllDays)), dayCount, sidecar.ComputeMoneyText(view.HeldNanoUsd))
	for _, line := range view.Lines {
		cli.printf("%s (%s)  %s in all, %s in the %d days\n", line.Service, line.Kind, urComputeFigureText(line.Total),
			sidecar.ComputeMoneyText(urComputeDaysSum(line.Days)), dayCount)
		for _, row := range line.Rows {
			if view.By == sidecar.ComputeSpendByAgent {
				cli.printf("  %s  %s in the %d days\n", urComputeName(row.Name), sidecar.ComputeMoneyText(urComputeDaysSum(row.Row.Days)), dayCount)
				continue
			}
			cli.printf("  %s  %s in all, %s in the %d days\n", urComputeName(row.Name), urComputeFigureText(row.Row.Total),
				sidecar.ComputeMoneyText(urComputeDaysSum(row.Row.Days)), dayCount)
			if view.By == sidecar.ComputeSpendByModel && row.Row.Total != nil && line.Kind == sidecar.ComputeChargeKindInference {
				units := row.Row.Total.Units
				if share := units.CacheUseBasisPoints(); share != nil {
					cli.printf("    Cached %d.%02d%% (%d of %d input tokens)\n", *share/100, *share%100, units.CachedTokens, units.InputTokens)
				}
				cli.printf("    Cache writes  %d tokens\n", units.CacheWriteTokens)
			}
		}
	}
	if len(view.Plans) > 0 {
		cli.printf("Personal plans, included in your subscription\n")
		for _, usage := range view.Plans {
			if usage == nil {
				continue
			}
			cli.printf("  %s  %s  last %d days %s  all time %s\n", sidecar.HarnessSanitizeLine(usage.Plan), sidecar.HarnessSanitizeLine(usage.Model),
				usage.DayCount, urPlanUsageText(usage.Recent), urPlanUsageText(usage.AllTime))
		}
	}
	for _, service := range view.WithoutCharge {
		cli.printf("%s  no charge: its bytes count toward the transfer balance\n", service)
	}
}
