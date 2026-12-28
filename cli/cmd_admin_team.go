// ur admin team (DESIGN.md §20.4): a Team's plan and its seats, each server command run by a one-command admin token as
// cmd_admin.go's Team parts are, so each asks for its own agreement in the browser:
//
//	ur admin team                                GET /network/team-billing: the plan, its seats and who waits for one, or
//	                                             what a plan costs
//	ur admin team create [--year] [--seats=<n>]  the whole way: the network's owner signs in on the terminal, since the
//	                                             server makes a team for nobody else, reads what it costs and what stays,
//	                                             says yes, pays on the payment page, and ur goes on once it is paid
//	                                             (cmd_admin_team_create.go)
//	ur admin team buy [--year] [--seats=<n>]     POST /network/team-checkout: what the plan costs, what becomes of a Pro
//	                                             that runs, then the payment page's link. Nothing is charged here
//	ur admin team seats <n>                      POST /network/team-seats-quote, what it costs on the terminal, and after
//	                                             a yes POST /network/team-seats with the quote's own words unchanged, so
//	                                             the server charges what the person read or refuses. Two agreements
//
// The sentences are the apps' own (localizations' team_ keys). A price is the server's: with none, nothing is for sale.
// An answer that was lost is never asked for again by itself, since the seats may have changed: ur admin team reads them.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Where a person makes a Team, updates its payment method and sees its plan, signed in.
const urAdminTeamPageUrl = "https://ur.io/app/account/team"

// Why the server sells no plan: the network's log and files are on its own devices.
const urAdminTeamOwnStorage = "own_storage"

const (
	urAdminTeamMonth = "month"
	urAdminTeamYear  = "year"
)

var _ = registerUrAdminPart(&urAdminPart{
	word: "team",
	usage: []string{
		"  ur admin team [--device]",
		"  ur admin team create [--year] [--seats=<seats>]",
		"  ur admin team buy [--year] [--seats=<seats>] [--device]",
		"  ur admin team seats <seats> [--device]",
	},
	run: runUrAdminTeam,
})

// What the Team plan costs on ur.io. No term is one that isn't for sale.
type urAdminTeamOffer struct {
	// the seats the first price buys together
	FirstSeats int64 `json:"first_seats"`
	Web        []*struct {
		Term          string  `json:"term"`
		FirstSeatsUsd float64 `json:"first_seats_usd"`
		SeatUsd       float64 `json:"seat_usd"`
		// what a TiB past the month's data costs, nil where transfer stops there
		TransferOverageUsdPerTib *float64 `json:"transfer_overage_usd_per_tib"`
	} `json:"web"`
}

// A Pro that runs, and what becomes of it when the Team plan is bought on ur.io.
type urAdminTeamPro struct {
	Market string `json:"market"`
	// what its unused time is worth, nil where the payment provider counts it
	CreditUsd *float64 `json:"credit_usd"`
	// it goes on until the person ends it in the store
	PersonEnds bool `json:"person_ends"`
}

// GET /network/team-billing's answer.
type urAdminTeamBilling struct {
	Team          bool `json:"team"`
	Subscriptions []*struct {
		Market    string    `json:"market"`
		Term      string    `json:"term"`
		Seats     int64     `json:"seats"`
		NextSeats int64     `json:"next_seats"`
		Renews    bool      `json:"renews"`
		EndTime   time.Time `json:"period_end_time"`
	} `json:"subscriptions"`
	Seats *struct {
		Paid    int64 `json:"paid"`
		Used    int64 `json:"used"`
		Waiting int64 `json:"waiting"`
		// the plan is from before seats were sold
		Fixed bool `json:"fixed"`
		// what the paid seats include with URnetwork, 0 for nothing
		StorageByteCount int64 `json:"storage_byte_count"`
	} `json:"seats"`
	// what each paid seat includes
	SeatStorageByteCount int64             `json:"seat_storage_byte_count"`
	PaymentDue           bool              `json:"payment_due"`
	Offer                *urAdminTeamOffer `json:"offer"`
	Pro                  []*urAdminTeamPro `json:"pro"`
	// why nothing is for sale to this network, "" for no reason of its own
	NotForSale string `json:"not_for_sale"`
	// its storage can move to URnetwork, which takes that reason away
	Move bool `json:"move"`
}

// What a change of the seats costs, as POST /network/team-seats takes it back.
type urAdminTeamSeatsQuote struct {
	FromSeats     int64 `json:"from_seats"`
	FromNextSeats int64 `json:"from_next_seats"`
	Seats         int64 `json:"seats"`
	// in the currency's minor unit
	AmountNow     int64  `json:"amount_now"`
	Currency      string `json:"currency"`
	ProrationTime int64  `json:"proration_time,omitempty"`
}

// ur admin team.
func runUrAdminTeam(ctx context.Context, cli *urCli, options docopt.Opts) error {
	switch {
	case urOptionBool(options, "create"):
		return runUrAdminTeamCreate(ctx, cli, options)
	case urOptionBool(options, "buy"):
		return runUrAdminTeamBuy(ctx, cli, options)
	case urOptionBool(options, "seats"):
		return runUrAdminTeamSeats(ctx, cli, options)
	}
	command, err := urAdminCommand("GET", "/network/team-billing", nil)
	if err != nil {
		return err
	}
	billing := &urAdminTeamBilling{}
	if err := urAdminRun(ctx, cli, options, command, billing); err != nil {
		return urAdminTeamError(err)
	}
	printUrAdminTeamBilling(cli.stdout, billing)
	return nil
}

func printUrAdminTeamBilling(out io.Writer, billing *urAdminTeamBilling) {
	if len(billing.Subscriptions) == 0 {
		if billing.Team {
			fmt.Fprintln(out, "This team has no plan. It has the limits of Community.")
		} else {
			fmt.Fprintln(out, "This network is no team.")
		}
		ownStorage := billing.NotForSale == urAdminTeamOwnStorage
		if ownStorage && !billing.Move {
			fmt.Fprintln(out, "This network's settings and files are kept on your own devices. A plan needs them with URnetwork, which takes none at the moment. Try again later.")
			return
		}
		offered := printUrAdminTeamOffer(out, billing.Offer, "")
		if offered {
			if 0 < billing.SeatStorageByteCount {
				fmt.Fprintf(out, "Each seat includes %s of storage with URnetwork. More than that is paid from your credit.\n", urStorageGbText(billing.SeatStorageByteCount))
			}
			printUrAdminTeamPros(out, billing.Pro)
		}
		if ownStorage {
			fmt.Fprintln(out, "Your storage moves to URnetwork first: ur storage migrate. You pay nothing before your settings have arrived.")
			return
		}
		if !offered {
			fmt.Fprintln(out, "The Team plan: coming soon.")
			return
		}
		if billing.Team {
			fmt.Fprintln(out, "To buy it: ur admin team buy")
		} else {
			fmt.Fprintln(out, "To make this network a team first: ur admin team create")
		}
		return
	}
	for _, subscription := range billing.Subscriptions {
		ends := "ends on"
		if subscription.Renews {
			ends = "renews on"
		}
		fmt.Fprintf(out, "Team plan by the %s, %s, %s, %s %s\n", urAdminTeamTermText(subscription.Term), urAdminTeamSeatsText(subscription.Seats),
			urAdminTeamMarketText(subscription.Market), ends, urAdminTeamDay(subscription.EndTime))
		if subscription.Renews && subscription.NextSeats != subscription.Seats {
			fmt.Fprintf(out, "Seats from %s: %d\n", urAdminTeamDay(subscription.EndTime), subscription.NextSeats)
		}
	}
	fixed := false
	if seats := billing.Seats; seats != nil {
		fixed = seats.Fixed
		fmt.Fprintf(out, "%d of %d seats used\n", seats.Used, seats.Paid)
		if 0 < seats.Waiting {
			fmt.Fprintf(out, "Waiting for a seat: %d\n", seats.Waiting)
		}
		if 0 < seats.StorageByteCount && 0 < billing.SeatStorageByteCount {
			fmt.Fprintf(out, "Storage with URnetwork: %s included, %s for each seat\n", urStorageGbText(seats.StorageByteCount), urStorageGbText(billing.SeatStorageByteCount))
		}
	}
	switch {
	case billing.PaymentDue:
		fmt.Fprintf(out, "The last payment failed. Update the payment method to change the seats: %s\n", urAdminTeamPageUrl)
	case fixed:
		fmt.Fprintln(out, "This plan is from before seats were sold. Its price follows the people in the team.")
	default:
		fmt.Fprintln(out, "To change the seats: ur admin team seats <seats>")
	}
}

// What the plan costs in term, or in each term for none given, and what happens past the month's data. False where the
// server names no price.
func printUrAdminTeamOffer(out io.Writer, offer *urAdminTeamOffer, term string) bool {
	if offer == nil {
		return false
	}
	monthUsdPerTib := float64(0)
	for _, web := range offer.Web {
		if web != nil && web.Term == urAdminTeamMonth && web.TransferOverageUsdPerTib != nil {
			monthUsdPerTib = *web.TransferOverageUsdPerTib
		}
	}
	shown := false
	for _, web := range offer.Web {
		if web == nil || web.Term != urAdminTeamMonth && web.Term != urAdminTeamYear || term != "" && web.Term != term ||
			web.FirstSeatsUsd <= 0 || web.SeatUsd <= 0 || offer.FirstSeats <= 0 {
			continue
		}
		shown = true
		fmt.Fprintf(out, "Team plan by the %s: the first %s together %s a %s, each further seat %s a %s\n", web.Term,
			urAdminTeamSeatsText(offer.FirstSeats), urAdminTeamUsdText(web.FirstSeatsUsd), web.Term, urAdminTeamUsdText(web.SeatUsd), web.Term)
		switch {
		case web.TransferOverageUsdPerTib != nil && 0 < *web.TransferOverageUsdPerTib:
			fmt.Fprintf(out, "  When the team's data for the month is used up, transfer goes on at %s a TiB.\n", urAdminTeamUsdText(*web.TransferOverageUsdPerTib))
		case 0 < monthUsdPerTib:
			fmt.Fprintf(out, "  When the team's data for the month is used up, transfer stops until the next month. With the monthly plan it goes on, at %s a TiB.\n",
				urAdminTeamUsdText(monthUsdPerTib))
		default:
			fmt.Fprintln(out, "  When the team's data for the month is used up, transfer stops until the next month.")
		}
	}
	return shown
}

// What becomes of each Pro that runs, as the apps say it before a purchase on ur.io.
func printUrAdminTeamPros(out io.Writer, pros []*urAdminTeamPro) {
	for _, pro := range pros {
		if pro == nil {
			continue
		}
		credit := pro.CreditUsd != nil && 0 < *pro.CreditUsd
		switch {
		case pro.PersonEnds && !credit:
			fmt.Fprintln(out, "Your UR Pro goes on and isn't credited. End it once the Team plan is on, or you pay for both.")
		case pro.PersonEnds:
			fmt.Fprintf(out, "The unused time of your UR Pro, %s, comes off your next Team bill. %s keeps billing it until you end it there.\n",
				urAdminTeamUsdText(*pro.CreditUsd), urAdminTeamStoreText(pro.Market))
		case credit:
			fmt.Fprintf(out, "Your UR Pro ends. Its unused time, %s, comes off your next Team bill.\n", urAdminTeamUsdText(*pro.CreditUsd))
		default:
			fmt.Fprintln(out, "Your UR Pro ends. Its unused time comes off your next Team bill.")
		}
	}
}

// ur admin team buy.
func runUrAdminTeamBuy(ctx context.Context, cli *urCli, options docopt.Opts) error {
	purchase, err := urAdminTeamPurchaseOf(options)
	if err != nil {
		return err
	}
	command, err := urAdminCommand("POST", "/network/team-checkout", purchase)
	if err != nil {
		return err
	}
	checkout := &urAdminTeamCheckout{}
	if err := urAdminRun(ctx, cli, options, command, checkout); err != nil {
		return urAdminTeamError(err)
	}
	return showUrAdminTeamCheckout(cli, checkout, purchase.Term)
}

// What a person buys: POST /network/team-checkout's body.
type urAdminTeamPurchase struct {
	Term string `json:"term"`
	// 0 for the seats of the first price
	Seats int64 `json:"seats,omitempty"`
}

func urAdminTeamPurchaseOf(options docopt.Opts) (*urAdminTeamPurchase, error) {
	purchase := &urAdminTeamPurchase{Term: urAdminTeamMonth}
	if urOptionBool(options, "--year") {
		purchase.Term = urAdminTeamYear
	}
	if text := urOptionString(options, "--seats"); text != "" {
		seats, err := parseUrAdminTeamSeats(text)
		if err != nil {
			return nil, err
		}
		purchase.Seats = seats
	}
	return purchase, nil
}

// POST /network/team-checkout's answer.
type urAdminTeamCheckout struct {
	CheckoutUrl string            `json:"checkout_url"`
	Offer       *urAdminTeamOffer `json:"offer"`
	Pro         []*urAdminTeamPro `json:"pro"`
}

// Says what the plan costs, then shows and opens the page where it is paid.
func showUrAdminTeamCheckout(cli *urCli, checkout *urAdminTeamCheckout, term string) error {
	// the person reads what they buy before they get the page, so an answer without it gives no link
	prices := &strings.Builder{}
	if !printUrAdminTeamOffer(prices, checkout.Offer, term) || !strings.HasPrefix(checkout.CheckoutUrl, "https://") {
		return fmt.Errorf("the server didn't say what the plan costs. Nothing was charged. Buy it signed in: %s", urAdminTeamPageUrl)
	}
	printUrAdminTeamPros(prices, checkout.Pro)
	cli.printf("%sNothing is charged until you pay on this page: %s\n", prices, sidecar.HarnessSanitizeLine(checkout.CheckoutUrl))
	// a terminal with no browser has the link
	_ = urComputeOpenBrowser(checkout.CheckoutUrl)
	return nil
}

// ur admin team seats.
func runUrAdminTeamSeats(ctx context.Context, cli *urCli, options docopt.Opts) error {
	seats, err := parseUrAdminTeamSeats(urOptionString(options, "<seats>"))
	if err != nil {
		return err
	}
	// nothing is asked of the server by a command that can't ask the person
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	command, err := urAdminCommand("POST", "/network/team-seats-quote", map[string]any{"seats": seats})
	if err != nil {
		return err
	}
	quoted := &struct {
		Quote *struct {
			urAdminTeamSeatsQuote
			RenewTime time.Time `json:"renew_time"`
		} `json:"quote"`
	}{}
	if err := urAdminRun(ctx, cli, options, command, quoted); err != nil {
		return urAdminTeamError(err)
	}
	quote := quoted.Quote
	// a charge is shown in dollars alone, so one in another currency is not made from here
	if quote == nil || quote.Seats != seats || quote.FromSeats < 0 || quote.FromNextSeats < 0 || quote.AmountNow < 0 || math.MaxInt64/urAdminTeamNanoUsdPerCent < quote.AmountNow ||
		0 < quote.AmountNow && !strings.EqualFold(quote.Currency, "usd") {
		return fmt.Errorf("ur can't read what the server says this costs. Nothing was charged and the seats stay as they are. Change them signed in: %s", urAdminTeamPageUrl)
	}
	if seats == quote.FromSeats && seats == quote.FromNextSeats {
		cli.printf("Seats now: %d. Nothing changes.\n", seats)
		return nil
	}
	renews := urAdminTeamDay(quote.RenewTime)
	fmt.Fprintf(tty, "Seats now: %d\n", quote.FromSeats)
	if quote.FromNextSeats != quote.FromSeats {
		fmt.Fprintf(tty, "Seats from %s: %d\n", renews, quote.FromNextSeats)
	}
	fmt.Fprintf(tty, "Seats after this: %d\n", seats)
	question := fmt.Sprintf("Change the seats to %d?", seats)
	if 0 < quote.AmountNow {
		amount := sidecar.ComputeMoneyText(quote.AmountNow * urAdminTeamNanoUsdPerCent)
		fmt.Fprintf(tty, "Charged now: %s\n", amount)
		question = fmt.Sprintf("Pay %s and change the seats to %d?", amount, seats)
	} else {
		fmt.Fprintln(tty, "Nothing is charged now.")
	}
	if seats < quote.FromSeats {
		fmt.Fprintf(tty, "Removed seats stay until %s. Nothing is refunded.\n%s", renews, urAdminTeamStorageAfter(ctx, cli, quote.FromSeats, seats, renews))
	}
	if quote.FromNextSeats < seats {
		fmt.Fprintf(tty, "From %s on, they're billed with the plan.\n", renews)
	}
	fmt.Fprintln(tty, "After a yes, the browser asks for your agreement once more.")
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	command, err = urAdminCommand("POST", "/network/team-seats", &quote.urAdminTeamSeatsQuote)
	if err != nil {
		return err
	}
	changed := &struct {
		Seats         int64 `json:"seats"`
		NextSeats     int64 `json:"next_seats"`
		AdmittedCount int   `json:"admitted_count"`
	}{}
	if err := urAdminRun(ctx, cli, options, command, changed); err != nil {
		return urAdminTeamError(err)
	}
	cli.printf("Seats now: %d\n", changed.Seats)
	if changed.NextSeats != changed.Seats {
		cli.printf("Seats from %s: %d\n", renews, changed.NextSeats)
	}
	if 0 < changed.AdmittedCount {
		cli.printf("%d who waited have a seat now\n", changed.AdmittedCount)
	}
	return nil
}

// What fewer seats take of the storage that the plan includes, from the plans the daemon reads: one more question to the
// server would ask for the person's agreement once more. "" where a seat includes none.
func urAdminTeamStorageAfter(ctx context.Context, cli *urCli, seats int64, after int64, renews string) string {
	plans := &sidecar.ComputeTiers{}
	if err := callUrCompute(ctx, cli, sidecar.DaemonMethodComputeTiers, &sidecar.DaemonComputeParams{}, false, plans); err != nil {
		return fmt.Sprintf("From %s on, your plan includes less storage with URnetwork. More than that is paid from your credit.\n", renews)
	}
	for _, plan := range plans.Plans {
		if seat := plan.StorageByteCount; plan.Plan == "team" && 0 < seat && seats <= math.MaxInt64/seat {
			return fmt.Sprintf("Your plan includes %s of storage with URnetwork now, and %s from %s on. More than that is paid from your credit.\n",
				urStorageGbText(seats*seat), urStorageGbText(after*seat), renews)
		}
	}
	return ""
}

// A refusal in the apps' words, the server's own for a code they have none for. Where the server may have acted and its
// answer didn't come, the person reads the seats before they try again.
func urAdminTeamError(err error) error {
	refusal := (*urAdminRefusal)(nil)
	if errors.As(err, &refusal) {
		text := ""
		switch refusal.code {
		case urAdminTeamOwnStorage:
			text = "this network's settings and files are kept on your own devices, and a plan needs them with URnetwork. Nothing was charged. Whether they can move there: ur storage migrate"
		case "not_team":
			text = "this network is no team. Make it one first: ur admin team create"
		case "checkout_required":
			text = "this team has no plan on ur.io to change the seats of: ur admin team buy"
		case "seats_too_few":
			text = fmt.Sprintf("fewest seats you need: %d", refusal.minSeats)
		case "seats_too_many":
			text = "that's more seats than a plan can have"
		case "seats_in_use":
			text = fmt.Sprintf("seats in use: %d. Remove a person first", refusal.minSeats)
		case "seats_fixed":
			text = "this plan is from before seats were sold. Its price follows the people in the team"
		case "seats_busy":
			text = "another change of the seats is still running. Try again in a moment"
		case "seats_changed", "quote_expired":
			text = "the seats or their price changed. Nothing was charged. Run the command again to see them"
		case "payment_due":
			text = "the last payment failed. Update the payment method to change the seats: " + urAdminTeamPageUrl
		case "payment_failed":
			text = "the card was refused. Nothing was charged, and the seats stay as they are"
		default:
			return err
		}
		return errors.New(text)
	}
	httpErr := (*urcliHttpError)(nil)
	if errors.Is(err, errUrcliAnswerLost) || errors.As(err, &httpErr) && httpErr.Status == http.StatusConflict {
		return fmt.Errorf("%w. It may have been done all the same: read ur admin team before you run this again", err)
	}
	return err
}

func parseUrAdminTeamSeats(text string) (int64, error) {
	seats, err := strconv.ParseInt(text, 10, 64)
	if err != nil || seats <= 0 {
		return 0, fmt.Errorf("the seats are a number above 0, all that the team is to have: %q", text)
	}
	return seats, nil
}

const urAdminTeamNanoUsdPerCent = 10_000_000

func urAdminTeamUsdText(usd float64) string {
	return sidecar.ComputeMoneyText(int64(math.Round(usd*100)) * urAdminTeamNanoUsdPerCent)
}

func urAdminTeamSeatsText(seats int64) string {
	if seats == 1 {
		return "1 seat"
	}
	return fmt.Sprintf("%d seats", seats)
}

func urAdminTeamDay(at time.Time) string {
	return at.UTC().Format(time.DateOnly)
}

// The term's word, month for one this ur doesn't know, as the server reads an absent one.
func urAdminTeamTermText(term string) string {
	if term == urAdminTeamYear {
		return urAdminTeamYear
	}
	return urAdminTeamMonth
}

// Who bills a subscription.
func urAdminTeamMarketText(market string) string {
	switch market {
	case "stripe", "x402":
		return "billed by ur.io"
	case "apple", "google":
		return "billed by " + urAdminTeamStoreText(market)
	}
	return "billed by a store"
}

func urAdminTeamStoreText(market string) string {
	switch market {
	case "apple":
		return "Apple"
	case "google":
		return "Google Play"
	}
	return "The store"
}
