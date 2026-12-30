// ur pro: the Pro plan by card, from the terminal.
//
//	ur pro                          the plan now, where it is billed and until when, or what Pro costs
//	ur pro buy (monthly | yearly)   the price from the server, a yes on the terminal, then the card company's own page
//	                                (POST /stripe/create-checkout-session), and the server's word on what became of it
//	ur pro end                      POST /subscription/cancel: Pro runs out at the end of what is paid
//	ur pro resume                   POST /subscription/resume: takes that back while it still runs
//
// A card is typed on the card company's page alone, never here. The page is opened as `ur compute buy` opens its own
// (showUrComputePage), and nothing is bought before the person pays there: the yes on the terminal only opens it. What ur
// then says comes from our server (POST /subscription/verify-stripe-checkout), never from the page or from ur itself.
// ur stops waiting after a while or with Ctrl-C, and the page can still be paid: the server hears of it without ur, and
// credits a page paid earlier before it sells a second plan.
//
// The server takes these acts from a person's own sign-in, which ur asks for on the terminal and keeps for the one
// command alone (person_sign_in.go), so no script and no agent's program buys or ends a plan. A plan from an app store is
// ended in that store, which ur names.
//
// A Team has a plan of its own (ur admin team): in a Team ur sells no Pro and renews none, and says so. One that still
// runs beside it from before can be ended. Whoever the Team lets see no bills hears that, and no price and no page.

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// How ur waits for a payment. The server takes 30 reports of an account in an hour.
type urProSettings struct {
	// Between two reports, for the first ReportQuickCount of them, while the person types their card: 30 s, 16 times.
	ReportQuickInterval time.Duration
	ReportQuickCount    int
	// Between two reports after those: 2 min.
	ReportSlowInterval time.Duration
	// When ur stops waiting: 30 min.
	ReportWaitTimeout time.Duration
}

func defaultUrProSettings() *urProSettings {
	return &urProSettings{
		ReportQuickInterval: 30 * time.Second,
		ReportQuickCount:    16,
		ReportSlowInterval:  2 * time.Minute,
		ReportWaitTimeout:   30 * time.Minute,
	}
}

// Where the server bills a plan (SubscriptionDetail.Store).
const (
	urProStoreCard        = "stripe"
	urProStoreApple       = "apple"
	urProStoreAppleFamily = "apple_family"
	urProStoreGoogle      = "google"
	urProStoreGift        = "manual"
)

// One plan of GET /subscription/details.
type urProPlan struct {
	Store   string    `json:"store"`
	EndTime time.Time `json:"end_time"`
	// nil where the store didn't say
	AutoRenew         *bool  `json:"auto_renew"`
	CancelAtPeriodEnd bool   `json:"cancel_at_period_end"`
	CanCancel         bool   `json:"can_cancel"`
	ManageUrl         string `json:"manage_url"`
	PastDue           bool   `json:"past_due"`
	PaymentUrl        string `json:"payment_url"`
	Trial             *struct {
		EndTime time.Time `json:"end_time"`
	} `json:"trial"`
}

// Whether it charges again by itself, as far as the store says: one it says nothing of may.
func (self *urProPlan) renews() bool {
	return self.PastDue || !self.CancelAtPeriodEnd && (self.AutoRenew == nil || *self.AutoRenew)
}

func (self *urProPlan) until() string {
	return urProDate(self.EndTime)
}

func (self *urProPlan) billed() string {
	switch self.Store {
	case urProStoreCard:
		return "paid by card"
	case urProStoreApple, urProStoreAppleFamily:
		return "paid in the App Store"
	case urProStoreGoogle:
		return "paid in Google Play"
	case urProStoreGift:
		return "a gift"
	}
	return "paid ahead"
}

// The plan in a line, and below it what needs the person.
func (self *urProPlan) print(cli *urCli) {
	line := "Pro, " + self.billed()
	switch {
	case self.PastDue:
		line += ". Your payment didn't go through"
	case self.CancelAtPeriodEnd || !self.renews():
		line += ". It ends on " + self.until() + " and doesn't renew"
	case self.Trial != nil:
		line += ". It's free until " + urProDate(self.Trial.EndTime) + " and is charged from then on"
	case self.AutoRenew == nil:
		line += ", until " + self.until()
	default:
		line += ". It renews on " + self.until()
	}
	cli.printf("%s.\n", line)
	if self.PastDue && self.PaymentUrl != "" {
		cli.printf("Pay it here to keep Pro: %s\n", sidecar.HarnessSanitizeLine(self.PaymentUrl))
	}
}

// A plan that is charged again while the network has no Pro, as after the last payment came back.
func (self *urProPlan) printWithoutPro(cli *urCli) {
	cli.printf("This network doesn't have Pro now, but its plan goes on, %s: it renews on %s and is charged then.\n", self.billed(), self.until())
	if self.Store == urProStoreCard {
		cli.printf("To stop that, run ur pro end.\n")
	}
}

func urProDate(at time.Time) string {
	return at.UTC().Format("2006-01-02")
}

// What the server says of a network's plans.
type urProPlans struct {
	// Those that are running or still charge.
	Subscriptions []*urProPlan `json:"subscriptions"`
	// Whether the network has Pro now. The plans' own payments don't tell: one that came back takes Pro away, and the plan
	// is charged again a month later. Nil from a server that doesn't say.
	Pro *bool `json:"pro"`
}

func readUrProPlans(ctx context.Context, person *urPersonSignIn) (*urProPlans, error) {
	answer := &urProPlans{}
	if err := person.send(ctx, http.MethodGet, "/subscription/details", nil, answer); err != nil {
		return nil, urProRoleRefusal(err)
	}
	answer.Subscriptions = slices.DeleteFunc(answer.Subscriptions, func(plan *urProPlan) bool { return plan == nil })
	return answer, nil
}

// Prints plans, those of the answer that are to be shown, and says whether the network has Pro.
func (self *urProPlans) print(cli *urCli, plans ...*urProPlan) (bool, error) {
	if self.Pro == nil {
		return false, errors.New("the server didn't say whether this network has Pro. Try again later")
	}
	for _, plan := range plans {
		if !*self.Pro && !plan.PastDue && plan.renews() {
			plan.printWithoutPro(cli)
		} else {
			plan.print(cli)
		}
	}
	return *self.Pro, nil
}

func urProCardPlan(plans []*urProPlan) *urProPlan {
	for _, plan := range plans {
		if plan.Store == urProStoreCard {
			return plan
		}
	}
	return nil
}

// What Pro costs this network, from the server: the amounts that the checkout charges.
type urProPrices struct {
	Currency        string           `json:"currency"`
	YearlyUsd       float64          `json:"yearly_usd"`
	MonthlyUsd      float64          `json:"monthly_usd"`
	YearlyTrialDays int              `json:"yearly_trial_days"`
	OfferEligible   bool             `json:"offer_eligible"`
	Error           *urPersonRefusal `json:"error"`
}

func readUrProPrices(ctx context.Context, person *urPersonSignIn) (*urProPrices, error) {
	prices := &urProPrices{}
	if err := person.send(ctx, http.MethodGet, "/subscription/stripe/prices", nil, prices); err != nil {
		return nil, err
	}
	// with no price, or in a currency that ur can't name, nothing is offered
	if prices.Error != nil || prices.MonthlyUsd <= 0 || prices.YearlyUsd <= 0 || !strings.EqualFold(prices.Currency, "usd") {
		return nil, errors.New("Pro isn't for sale right now. Try again later")
	}
	return prices, nil
}

// The lines a person reads before they say yes to one period.
func (self *urProPrices) lines(yearly bool) []string {
	if !yearly {
		return []string{fmt.Sprintf("Pro costs $%.2f a month. It renews every month until you end it with ur pro end.", self.MonthlyUsd)}
	}
	lines := []string{fmt.Sprintf("Pro costs $%.2f a year. It renews every year until you end it with ur pro end.", self.YearlyUsd)}
	if 0 < self.YearlyTrialDays {
		lines = append(lines, fmt.Sprintf("The first %d days are free. End it before they are over and you pay nothing.", self.YearlyTrialDays))
	}
	if self.OfferEligible {
		lines = append(lines, "Your welcome offer is taken off the first year. The payment page shows what you pay.")
	}
	return lines
}

func init() {
	registerUrCommand(&urCommand{
		name: "pro",
		usage: `  ur pro [--network=<net>]
  ur pro buy (monthly | yearly) [--network=<net>]
  ur pro (end | resume) [--network=<net>]`,
		summary: "your Pro plan: what it costs, buying it by card on the card company's page, and ending it",
		run:     runUrPro,
	})
}

var urProCommandSettings = defaultUrProSettings()

func runUrPro(ctx context.Context, cli *urCli, options docopt.Opts) error {
	why, run := "Sign in to see your plan.", func(person *urPersonSignIn) error { return runUrProShow(ctx, cli, person) }
	switch {
	case urOptionBool(options, "buy"):
		why, run = "Sign in to buy Pro.", func(person *urPersonSignIn) error {
			return runUrProBuy(ctx, cli, person, urOptionBool(options, "yearly"))
		}
	case urOptionBool(options, "end"):
		why, run = "Sign in to end your Pro plan.", func(person *urPersonSignIn) error { return runUrProEnd(ctx, cli, person) }
	case urOptionBool(options, "resume"):
		why, run = "Sign in to renew your Pro plan again.", func(person *urPersonSignIn) error { return runUrProResume(ctx, cli, person) }
	}
	return runUrAsPerson(ctx, cli, why, urOptionString(options, "--network"), run)
}

// The server's no to a role that sees no bills, as a member of a Team may have.
func urProRoleRefusal(err error) error {
	var refused *urPersonApiError
	if errors.As(err, &refused) && refused.status == http.StatusForbidden {
		return errors.New("only an Owner or a Billing admin of this network can see and change what it pays. Nothing changed")
	}
	return err
}

// Whether the network is a Team, whose plan is another than Pro.
func readUrProTeam(ctx context.Context, person *urPersonSignIn) (bool, error) {
	billing := &urAdminTeamBilling{}
	if err := person.send(ctx, http.MethodGet, urAdminTeamBillingPath, nil, billing); err != nil {
		return false, urProRoleRefusal(err)
	}
	return billing.Team, nil
}

// The plans that run, or what Pro costs where none does.
func runUrProShow(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	read, err := readUrProPlans(ctx, person)
	if err != nil {
		return err
	}
	plans := read.Subscriptions
	if len(plans) != 0 {
		if _, err := read.print(cli, plans...); err != nil {
			return err
		}
		if urProCardPlan(plans) != nil {
			cli.printf("Its invoices and its card: ur compute billing\n")
		}
	}
	team, err := readUrProTeam(ctx, person)
	if err != nil {
		return err
	}
	if team {
		cli.printf("%s is a Team, with a plan of its own: ur admin team shows it.\n", person.name())
		return nil
	}
	if len(plans) != 0 {
		return nil
	}
	cli.printf("No Pro plan is billed to %s.\n", person.name())
	prices, err := readUrProPrices(ctx, person)
	if err != nil {
		return err
	}
	for _, yearly := range []bool{false, true} {
		for _, line := range prices.lines(yearly) {
			cli.printf("%s\n", line)
		}
	}
	cli.printf("Buy it with ur pro buy monthly or ur pro buy yearly.\n")
	return nil
}

// The server's no to a purchase, by its code, in the words of the apps (localizations' site_payment_error_ keys).
func urProRefusal(code string, message string) error {
	switch code {
	case "already_subscribed":
		return errors.New("You already have Pro, so nothing was charged. ur pro shows your plan")
	case "team_plan":
		return errors.New("This network is a Team, and its plan takes the place of Pro. ur admin team shows it. Nothing was charged")
	case "plan_unavailable":
		return errors.New("This plan is not available right now. Try again later")
	case "checkout_unavailable":
		return errors.New("Checkout is not available right now. Try again later")
	case "rate_limited", "too_many_attempts":
		return errors.New("Too many attempts. Wait a while, then try again")
	case "start_failed":
		return errors.New("The payment could not be started right now. Nothing was charged. Try again in a moment")
	case "incorrect_cvc":
		return errors.New("Your card's security code (CVC) didn't match. Run this again to try once more")
	case "card_declined":
		return errors.New("Your card was declined. Run this again to try another card, or contact your bank")
	}
	if message = sidecar.HarnessSanitizeLine(message); message != "" {
		return errors.New(message)
	}
	return errors.New("The server took no order. Nothing was charged")
}

// Shows the price, asks, opens the card company's page and waits for the server's word: see the file header.
func runUrProBuy(ctx context.Context, cli *urCli, person *urPersonSignIn, yearly bool) error {
	switch team, err := readUrProTeam(ctx, person); {
	case err != nil:
		return err
	case team:
		return fmt.Errorf("%s is a Team, and its plan takes the place of Pro. ur admin team shows it, and ur admin team buy gets it. Nothing was charged", person.name())
	}
	read, err := readUrProPlans(ctx, person)
	if err != nil {
		return err
	}
	plans := read.Subscriptions
	for _, plan := range plans {
		switch {
		case plan.Store == urProStoreCard && !plan.PastDue && plan.CancelAtPeriodEnd:
			return fmt.Errorf("You have Pro until %s already, and it doesn't renew. To keep it after that, run ur pro resume. Nothing was charged", plan.until())
		case plan.renews():
			has, err := read.print(cli, plan)
			if err != nil {
				return err
			}
			if !has && !plan.PastDue {
				return errors.New("A second plan isn't sold beside it. Nothing was charged")
			}
			return errors.New("You already have Pro, so nothing was charged")
		}
	}
	prices, err := readUrProPrices(ctx, person)
	if err != nil {
		return err
	}
	item, lines := "pro_monthly", prices.lines(yearly)
	if yearly {
		item = "pro_yearly"
	}
	for _, plan := range plans {
		lines = append(lines, fmt.Sprintf("%s has Pro until %s already.", person.name(), plan.until()))
	}
	lines = append(lines, fmt.Sprintf("It's for %s. You pay on the card company's page. Until you pay there, nothing is bought.", person.name()))
	if confirmed, err := person.confirm(cli, "Open the payment page?", lines...); err != nil || !confirmed {
		return err
	}
	opened := &struct {
		CheckoutUrl string `json:"checkout_url"`
		SessionId   string `json:"session_id"`
		Error       *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{}
	if err := person.send(ctx, http.MethodPost, "/stripe/create-checkout-session", map[string]any{"item_id": item, "ui_mode": "hosted"}, opened); err != nil {
		return fmt.Errorf("no payment page opened, and nothing was charged: %w", err)
	}
	if opened.Error != nil {
		return urProRefusal(opened.Error.Code, opened.Error.Message)
	}
	if !isUrBillingPage(opened.CheckoutUrl) || opened.SessionId == "" {
		return errors.New("the server gave no payment page, and nothing was charged. Try again later")
	}
	showUrComputePage(cli, &urComputePage{Url: opened.CheckoutUrl})
	cli.printf("Waiting for the payment. You can stop with Ctrl-C: a payment on that page still counts.\n")
	return awaitUrProPayment(ctx, cli, person, opened.SessionId)
}

// Asks the server what became of the page until it says so, the wait is over or the person stops.
func awaitUrProPayment(ctx context.Context, cli *urCli, person *urPersonSignIn, sessionId string) error {
	settings := urProCommandSettings
	open := errors.New("no payment has come in yet. You can still pay on that page: it counts without ur, so don't buy again before ur pro shows your plan")
	for waited, count := time.Duration(0), 0; waited < settings.ReportWaitTimeout; count += 1 {
		interval := settings.ReportQuickInterval
		if settings.ReportQuickCount <= count {
			interval = settings.ReportSlowInterval
		}
		if urComputeWait(ctx, interval) != nil {
			return open
		}
		waited += max(interval, time.Millisecond)
		report := &struct {
			Status string `json:"status"`
			Error  *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}{}
		err := person.send(ctx, http.MethodPost, "/subscription/verify-stripe-checkout", map[string]any{"session_id": sessionId}, report)
		if ctx.Err() != nil {
			return open
		}
		if err != nil {
			// the server heard too many reports or can't ask the card company now: the plan itself says it too
			if read, err := readUrProPlans(ctx, person); err == nil && urProCardPlan(read.Subscriptions) != nil {
				return urProPaid(cli, read.Subscriptions)
			}
			continue
		}
		switch report.Status {
		case "credited", "already_credited":
			plans := []*urProPlan(nil)
			if read, err := readUrProPlans(ctx, person); err == nil {
				plans = read.Subscriptions
			}
			return urProPaid(cli, plans)
		case "invalid":
			if report.Error != nil && report.Error.Code != "" {
				return urProRefusal(report.Error.Code, report.Error.Message)
			}
			return errors.New("no Pro plan came of that page: it closed, or its payment was taken back. ur pro shows your plan")
		case "wrong_network":
			return errors.New("that payment is for another of your networks. ur pro --network=<net> shows its plan")
		}
	}
	return open
}

// Says that the server has the payment, with the plan where it could be read.
func urProPaid(cli *urCli, plans []*urProPlan) error {
	cli.printf("Paid. You have Pro now.\n")
	if plan := urProCardPlan(plans); plan != nil {
		plan.print(cli)
	}
	return nil
}

// What POST /subscription/cancel and resume answer.
type urProChange struct {
	EndTime   *time.Time `json:"end_time"`
	AutoRenew *bool      `json:"auto_renew"`
	Error     *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// Sends the change of the card plan and takes only an answer that says it is made.
func (self *urPersonSignIn) changeProPlan(ctx context.Context, path string, renews bool) (*urProChange, error) {
	change := &urProChange{}
	if err := self.send(ctx, http.MethodPost, path, map[string]any{"store": urProStoreCard}, change); err != nil {
		var refused *urPersonApiError
		if errors.As(err, &refused) {
			return nil, err
		}
		return nil, fmt.Errorf("ur can't tell whether that was done. ur pro shows it in a minute: %w", err)
	}
	if change.Error != nil {
		switch change.Error.Code {
		case "no_subscription":
			return nil, errors.New("no Pro plan is paid by card here: nothing changed")
		case "store_unavailable":
			return nil, errors.New("the card company didn't answer, and nothing changed. Try again")
		}
		return nil, errors.New("nothing changed: " + sidecar.HarnessSanitizeLine(change.Error.Message))
	}
	if change.AutoRenew == nil || *change.AutoRenew != renews {
		return nil, errors.New("the server didn't say that it is done. ur pro shows it in a minute")
	}
	return change, nil
}

// Ends the card plan after a yes, or says where another one is ended.
func runUrProEnd(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	read, err := readUrProPlans(ctx, person)
	if err != nil {
		return err
	}
	plans := read.Subscriptions
	if len(plans) == 0 {
		return errors.New("no Pro plan is billed here: there is nothing to end")
	}
	elsewhere := 0
	for _, plan := range plans {
		switch {
		case plan.Store == urProStoreCard:
		case !plan.renews():
			cli.printf("Pro, %s, doesn't renew. It ends by itself on %s.\n", plan.billed(), plan.until())
		case plan.Store == urProStoreApple || plan.Store == urProStoreAppleFamily:
			elsewhere += 1
			cli.printf("This plan is paid in the App Store. End it there: %s\n", sidecar.HarnessSanitizeLine(plan.ManageUrl))
		case plan.Store == urProStoreGoogle:
			elsewhere += 1
			cli.printf("This plan is paid in Google Play. End it there: %s\n", sidecar.HarnessSanitizeLine(plan.ManageUrl))
		}
	}
	card := urProCardPlan(plans)
	switch {
	case card == nil && elsewhere == 0:
		return nil
	case card == nil:
		return errors.New("ur can't end a plan of an app store: nothing changed")
	case card.CancelAtPeriodEnd && !card.PastDue:
		cli.printf("Pro ends on %s already. Your card isn't charged again.\n", card.until())
		return nil
	}
	question := fmt.Sprintf("Cancel at the end of the period? You keep Pro until %s.", card.until())
	if card.PastDue {
		question = "Cancel now? We'll stop retrying your payment, and Pro ends."
	}
	if confirmed, err := person.confirm(cli, question); err != nil || !confirmed {
		return err
	}
	change, err := person.changeProPlan(ctx, "/subscription/cancel", false)
	if err != nil {
		return err
	}
	if change.EndTime != nil {
		card.EndTime = *change.EndTime
	}
	if card.PastDue && card.EndTime.Before(urComputeNow().Add(24*time.Hour)) {
		// the server ends a plan at once whose payment failed, since its period was never paid. Its clock and this one may
		// differ
		cli.printf("Canceled. Your card isn't charged again, and Pro ends.\n")
		return nil
	}
	cli.printf("Canceled. You keep Pro until %s, and your card isn't charged again. ur pro resume takes this back until then.\n", card.until())
	return nil
}

// Renews a card plan again that was to end.
func runUrProResume(ctx context.Context, cli *urCli, person *urPersonSignIn) error {
	read, err := readUrProPlans(ctx, person)
	if err != nil {
		return err
	}
	plans := read.Subscriptions
	card := urProCardPlan(plans)
	switch {
	case card == nil:
		return errors.New("no Pro plan is paid by card here. ur pro buy gets one")
	case !card.CancelAtPeriodEnd:
		card.print(cli)
		return nil
	}
	switch team, err := readUrProTeam(ctx, person); {
	case err != nil:
		return err
	case team:
		return fmt.Errorf("%s is a Team, and its plan takes the place of Pro, so Pro isn't renewed beside it. Nothing changed", person.name())
	}
	if confirmed, err := person.confirm(cli, fmt.Sprintf("Renew Pro again? Your card is charged on %s and then every period.", card.until())); err != nil || !confirmed {
		return err
	}
	if _, err := person.changeProPlan(ctx, "/subscription/resume", true); err != nil {
		return err
	}
	cli.printf("Pro renews on %s.\n", card.until())
	return nil
}
