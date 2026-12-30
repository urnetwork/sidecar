// ur pro against a fake api: no plan, page or payment is real, and no browser opens.

package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testUrProDetails = "GET /subscription/details"
	testUrProPrices  = "GET /subscription/stripe/prices"
	testUrProOpen    = "POST /stripe/create-checkout-session"
	testUrProReport  = "POST /subscription/verify-stripe-checkout"
	testUrProCancel  = "POST /subscription/cancel"
	testUrProResume  = "POST /subscription/resume"

	testUrProTeam    = `{"team":true,"subscriptions":[{"market":"stripe","term":"month","seats":5,"renews":true,"period_end_time":"2027-01-26T00:00:00Z"}]}`
	testUrProNone    = `{"pro":false,"subscriptions":[]}`
	testUrProRunning = `{"pro":true,"subscriptions":[{"store":"stripe","end_time":"2027-01-26T00:00:00Z","auto_renew":true,"can_cancel":true}]}`
	testUrProEnding  = `{"pro":true,"subscriptions":[{"store":"stripe","end_time":"2027-01-26T00:00:00Z","auto_renew":false,"cancel_at_period_end":true}]}`
	testUrProPastDue = `{"pro":true,"subscriptions":[{"store":"stripe","end_time":"2026-12-20T00:00:00Z","past_due":true,"payment_url":"https://pay.example/invoice","can_cancel":true}]}`
	testUrProInStore = `{"pro":true,"subscriptions":[{"store":"apple","end_time":"2027-01-26T00:00:00Z","auto_renew":true,"manage_url":"https://store.example/subscriptions"}]}`
	testUrProAhead   = `{"pro":true,"subscriptions":[{"store":"bitcoin","end_time":"2027-05-01T00:00:00Z","auto_renew":false}]}`
)

// The browser and the waits of a test: what was opened, and how long ur would have waited.
type testUrProStand struct {
	opened []string
	waited []time.Duration
	// ends the wait with this number, as Ctrl-C does; 0 for never
	stopAt int
}

func newTestUrProStand(t *testing.T) *testUrProStand {
	stand := &testUrProStand{}
	open, wait, now := urComputeOpenBrowser, urComputeWait, urComputeNow
	t.Cleanup(func() { urComputeOpenBrowser, urComputeWait, urComputeNow = open, wait, now })
	urComputeNow = func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }
	urComputeOpenBrowser = func(url string) error {
		stand.opened = append(stand.opened, url)
		return nil
	}
	urComputeWait = func(ctx context.Context, timeout time.Duration) error {
		stand.waited = append(stand.waited, timeout)
		if len(stand.waited) == stand.stopAt {
			return context.Canceled
		}
		return nil
	}
	return stand
}

// The same plans of a network that has no Pro now, as after a payment that came back.
func testUrProWithoutPro(plans string) string {
	return strings.Replace(plans, `"pro":true`, `"pro":false`, 1)
}

func testUrProAnswers() map[string]string {
	return map[string]string{
		testUrProDetails:  testUrProNone,
		testUrTeamBilling: `{"team":false}`,
		testUrProPrices:   `{"currency":"usd","monthly_usd":4.99,"yearly_usd":39.99,"yearly_trial_days":14}`,
		testUrProOpen:     `{"ui_mode":"hosted","checkout_url":"https://checkout.example/c/synthetic","session_id":"cs_synthetic"}`,
		testUrProReport:   `{"status":"pending"}` + "\n" + `{"status":"credited"}`,
	}
}

// The price comes from the server and is read before the yes; the yes opens the card company's page and no more; and what
// ur says of the payment is the server's word.
func TestUrProBuys(t *testing.T) {
	stand := newTestUrProStand(t)
	paid := map[string]string{testUrProDetails: testUrProNone + "\n" + testUrProRunning}
	runTestUrAccess(t, []string{testUrProOpen, testUrProCancel}, testUrProAnswers(), nil, []*testUrAccessCase{
		{name: "a month", args: []string{"pro", "buy", "monthly"}, yes: "y", answers: paid, route: testUrProOpen, body: `{"item_id":"pro_monthly","ui_mode":"hosted"}`,
			says: []string{"Pro costs $4.99 a month. It renews every month until you end it", "It's for dana-net.", "Open the payment page?", "https://checkout.example/c/synthetic",
				"Paid. You have Pro now.\nPro, paid by card. It renews on 2027-01-26.\n"}, never: []string{"free", "cs_synthetic"}},
		{name: "a year with days to try", args: []string{"pro", "buy", "yearly"}, yes: "y", answers: paid, route: testUrProOpen, body: `{"item_id":"pro_yearly","ui_mode":"hosted"}`,
			says: []string{"Pro costs $39.99 a year.", "The first 14 days are free. End it before they are over and you pay nothing.", "Paid."}},
	})
	if want := []string{"https://checkout.example/c/synthetic", "https://checkout.example/c/synthetic"}; !slices.Equal(stand.opened, want) {
		t.Errorf("opened %q", stand.opened)
	}
	stand.opened = nil
	year := map[string]string{testUrProPrices: `{"currency":"usd","monthly_usd":4.99,"yearly_usd":39.99,"yearly_trial_days":0,"offer_eligible":true}`}
	runTestUrAccess(t, []string{testUrProOpen}, testUrProAnswers(), nil, []*testUrAccessCase{
		{name: "no", args: []string{"pro", "buy", "monthly"}, says: []string{"$4.99 a month", "nothing changed"}},
		{name: "no, a year without days to try", args: []string{"pro", "buy", "yearly"}, answers: year, says: []string{"$39.99 a year", "Your welcome offer is taken off the first year."}, never: []string{"free"}},
		{name: "no price", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProPrices: `{"error":{"message":"Prices are not configured."}}`}, says: []string{"isn't for sale right now"}},
		{name: "a price in another money", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProPrices: `{"currency":"eur","monthly_usd":4.99,"yearly_usd":39.99}`}, says: []string{"isn't for sale right now"}},
		{name: "Pro already", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProRunning}, says: []string{"You already have Pro, so nothing was charged", "It renews on 2027-01-26"}},
		{name: "a plan whose payment came back", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProWithoutPro(testUrProRunning)},
			says: []string{"doesn't have Pro now", "ur pro end", "A second plan isn't sold beside it. Nothing was charged"}, never: []string{"already have Pro"}},
		{name: "Pro in a store", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProInStore}, says: []string{"paid in the App Store", "nothing was charged"}},
		{name: "a plan that ends", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProEnding}, says: []string{"until 2027-01-26 already", "ur pro resume"}},
		{name: "a payment that failed", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProPastDue}, says: []string{"didn't go through", "https://pay.example/invoice"}},
		{name: "a plan that can't be read", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: `503 {"error":"Synthetic no."}`}},
		{name: "a network that can't be read", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrTeamBilling: `503 {"error":"Synthetic no."}`}},
	})
	if len(stand.opened) != 0 {
		t.Errorf("a page opened with nothing to pay on it: %q", stand.opened)
	}
}

// Every end of a purchase but the server's yes is an error, with what it means for the person's money.
func TestUrProSaysWhatBecameOfThePayment(t *testing.T) {
	stand := newTestUrProStand(t)
	for _, test := range []*testUrAccessCase{
		{name: "the server sells no second plan", answers: map[string]string{testUrProOpen: `{"error":{"code":"already_subscribed","message":"Synthetic."}}`}, says: []string{"You already have Pro, so nothing was charged"}},
		{name: "a network that became a Team meanwhile", answers: map[string]string{testUrProOpen: `{"error":{"code":"team_plan","message":"Synthetic."}}`}, says: []string{"This network is a Team", "Nothing was charged"}},
		{name: "a refusal without words of ours", answers: map[string]string{testUrProOpen: `{"error":{"code":"synthetic_code","message":"Synthetic refusal."}}`}, says: []string{"Synthetic refusal."}},
		{name: "a page that isn't one", answers: map[string]string{testUrProOpen: `{"checkout_url":"http://checkout.example/c","session_id":"cs_synthetic"}`}, says: []string{"no payment page, and nothing was charged"}},
		{name: "a page without its number", answers: map[string]string{testUrProOpen: `{"checkout_url":"https://checkout.example/c"}`}, says: []string{"no payment page, and nothing was charged"}},
		{name: "a declined card", answers: map[string]string{testUrProReport: `{"status":"invalid","error":{"code":"card_declined"}}`}, says: []string{"Your card was declined."}},
		{name: "a page that closed", answers: map[string]string{testUrProReport: `{"status":"invalid"}`}, says: []string{"it closed, or its payment was taken back"}},
		{name: "another network's", answers: map[string]string{testUrProReport: `{"status":"wrong_network"}`}, says: []string{"another of your networks"}},
		{name: "no payment", answers: map[string]string{testUrProReport: `{"status":"pending"}`}, says: []string{"no payment has come in yet", "it counts without ur", "don't buy again"}},
		{name: "a word nobody knows", answers: map[string]string{testUrProReport: `{"status":"synthetic"}`}, says: []string{"no payment has come in yet"}},
		{name: "a server that can't say", answers: map[string]string{testUrProReport: `429 {"error":"Synthetic limit."}`}, says: []string{"no payment has come in yet"}},
	} {
		test.args, test.yes, test.route, test.exit = []string{"pro", "buy", "monthly"}, "y", testUrProOpen, urExitFailed
		test.never = []string{"Paid.", "You have Pro now"}
		stand.waited = nil
		runTestUrAccess(t, []string{testUrProOpen}, testUrProAnswers(), nil, []*testUrAccessCase{test})
		total := time.Duration(0)
		for _, wait := range stand.waited {
			total += wait
		}
		// the server takes 30 reports of an account in an hour
		if settings := defaultUrProSettings(); 29 < len(stand.waited) || settings.ReportWaitTimeout+settings.ReportSlowInterval < total {
			t.Errorf("%s: %d reports in %s", test.name, len(stand.waited), total)
		}
	}
	// the server can't answer the report and has the plan already, from the card company itself
	runTestUrAccess(t, []string{testUrProOpen}, testUrProAnswers(), nil, []*testUrAccessCase{
		{name: "paid, and told another way", args: []string{"pro", "buy", "monthly"}, yes: "y", route: testUrProOpen,
			answers: map[string]string{testUrProReport: `503 {"error":"Synthetic."}`, testUrProDetails: testUrProNone + "\n" + testUrProNone + "\n" + testUrProRunning}, says: []string{"Paid. You have Pro now."}},
	})
	stand.waited, stand.stopAt = nil, 2
	runTestUrAccess(t, []string{testUrProOpen}, testUrProAnswers(), nil, []*testUrAccessCase{
		{name: "the person stops", args: []string{"pro", "buy", "monthly"}, yes: "y", route: testUrProOpen, exit: urExitFailed,
			answers: map[string]string{testUrProReport: `{"status":"pending"}`}, says: []string{"it counts without ur"}, never: []string{"Paid."}},
	})
	if len(stand.waited) != 2 {
		t.Errorf("ur went on for %d waits after the person stopped it", len(stand.waited))
	}
}

// The plan as the server has it, or the prices where there is none.
func TestUrProShows(t *testing.T) {
	newTestUrProStand(t)
	runTestUrAccess(t, []string{testUrProOpen, testUrProCancel, testUrProResume}, testUrProAnswers(), nil, []*testUrAccessCase{
		{name: "none", args: []string{"pro"}, says: []string{"No Pro plan is billed to dana-net.", "$4.99 a month", "$39.99 a year", "ur pro buy monthly"}},
		{name: "renewing", args: []string{"pro"}, answers: map[string]string{testUrProDetails: testUrProRunning}, says: []string{"Pro, paid by card. It renews on 2027-01-26.\nIts invoices and its card: ur compute billing\n"}, never: []string{"$"}},
		{name: "renewing after its payment came back", args: []string{"pro"}, answers: map[string]string{testUrProDetails: testUrProWithoutPro(testUrProRunning)},
			says: []string{"This network doesn't have Pro now, but its plan goes on, paid by card: it renews on 2027-01-26 and is charged then.\nTo stop that, run ur pro end.\n"}, never: []string{"Pro, paid by card. It"}},
		{name: "not paid, and without Pro", args: []string{"pro"}, answers: map[string]string{testUrProDetails: testUrProWithoutPro(testUrProPastDue)}, says: []string{"Pay it here to keep Pro"}, never: []string{"doesn't have Pro now"}},
		{name: "a server that doesn't say whether the network has Pro", args: []string{"pro"}, exit: urExitFailed, answers: map[string]string{testUrProDetails: strings.Replace(testUrProRunning, `"pro":true,`, ``, 1)}, never: []string{"Pro, paid by card"}},
		{name: "ending", args: []string{"pro"}, answers: map[string]string{testUrProDetails: testUrProEnding}, says: []string{"It ends on 2027-01-26 and doesn't renew."}},
		{name: "paid ahead", args: []string{"pro"}, answers: map[string]string{testUrProDetails: testUrProAhead}, says: []string{"Pro, paid ahead. It ends on 2027-05-01 and doesn't renew."}},
		{name: "not paid", args: []string{"pro"}, answers: map[string]string{testUrProDetails: testUrProPastDue}, says: []string{"Your payment didn't go through.\nPay it here to keep Pro: https://pay.example/invoice\n"}},
		{name: "a trial", args: []string{"pro"}, answers: map[string]string{testUrProDetails: `{"pro":true,"subscriptions":[{"store":"stripe","end_time":"2027-01-09T00:00:00Z","auto_renew":true,"trial":{"end_time":"2027-01-09T00:00:00Z"}}]}`},
			says: []string{"It's free until 2027-01-09 and is charged from then on."}},
		{name: "a store that didn't say", args: []string{"pro"}, answers: map[string]string{testUrProDetails: `{"pro":true,"subscriptions":[{"store":"google","end_time":"2027-01-26T00:00:00Z"}]}`}, says: []string{"Pro, paid in Google Play, until 2027-01-26.\n"}, never: []string{"ur compute billing"}},
	})
}

// A card plan ends or goes on after a yes and with the server's word; a store's plan is ended in the store, and ur never
// says that it did.
func TestUrProEndsAndResumes(t *testing.T) {
	newTestUrProStand(t)
	ends := `{"store":"stripe","end_time":"2027-01-26T00:00:00Z","auto_renew":false}`
	answers := testUrProAnswers()
	answers[testUrProDetails], answers[testUrProCancel], answers[testUrProResume] = testUrProRunning, ends, `{"store":"stripe","end_time":"2027-01-26T00:00:00Z","auto_renew":true}`
	changes := []string{testUrProOpen, testUrProCancel, testUrProResume}
	runTestUrAccess(t, changes, answers, nil, []*testUrAccessCase{
		{name: "ended", args: []string{"pro", "end"}, yes: "y", route: testUrProCancel, body: `{"store":"stripe"}`,
			says: []string{"Cancel at the end of the period? You keep Pro until 2027-01-26.", "Canceled. You keep Pro until 2027-01-26, and your card isn't charged again."}},
		{name: "no", args: []string{"pro", "end"}, says: []string{"nothing changed"}, never: []string{"Canceled"}},
		{name: "a failed payment", args: []string{"pro", "end"}, yes: "y", route: testUrProCancel,
			answers: map[string]string{testUrProDetails: testUrProPastDue, testUrProCancel: `{"store":"stripe","end_time":"2026-12-26T00:00:00Z","auto_renew":false}`}, says: []string{"We'll stop retrying your payment, and Pro ends.", "Canceled."}, never: []string{"You keep Pro"}},
		{name: "a failed payment that came in meanwhile", args: []string{"pro", "end"}, yes: "y", route: testUrProCancel, answers: map[string]string{testUrProDetails: testUrProPastDue}, says: []string{"Canceled. You keep Pro until 2027-01-26"}},
		{name: "ending already", args: []string{"pro", "end"}, yes: "y", answers: map[string]string{testUrProDetails: testUrProEnding}, says: []string{"Pro ends on 2027-01-26 already."}},
		{name: "nothing to end", args: []string{"pro", "end"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProNone}, says: []string{"nothing to end"}},
		{name: "a store's", args: []string{"pro", "end"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProInStore}, says: []string{"End it there: https://store.example/subscriptions", "nothing changed"}, never: []string{"Canceled"}},
		{name: "one that ends by itself", args: []string{"pro", "end"}, yes: "y", answers: map[string]string{testUrProDetails: testUrProAhead}, says: []string{"It ends by itself on 2027-05-01."}},
		{name: "refused", args: []string{"pro", "end"}, yes: "y", route: testUrProCancel, exit: urExitFailed, answers: map[string]string{testUrProCancel: `{"error":{"code":"store_unavailable","message":"Synthetic."}}`},
			says: []string{"nothing changed. Try again"}, never: []string{"Canceled"}},
		{name: "an answer that doesn't say so", args: []string{"pro", "end"}, yes: "y", route: testUrProCancel, exit: urExitFailed, answers: map[string]string{testUrProCancel: `{"store":"stripe","auto_renew":true}`},
			says: []string{"didn't say that it is done"}, never: []string{"Canceled"}},
		{name: "resumed", args: []string{"pro", "resume"}, yes: "y", route: testUrProResume, body: `{"store":"stripe"}`, answers: map[string]string{testUrProDetails: testUrProEnding},
			says: []string{"Your card is charged on 2027-01-26", "Pro renews on 2027-01-26."}},
		{name: "not resumed", args: []string{"pro", "resume"}, answers: map[string]string{testUrProDetails: testUrProEnding}, says: []string{"nothing changed"}, never: []string{"Pro renews on"}},
		{name: "nothing to resume", args: []string{"pro", "resume"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProNone}, says: []string{"ur pro buy gets one"}},
	})
}

// A lost answer to an end is no success and no failure: the person hears that ur can't tell.
func TestUrProEndWithALostAnswer(t *testing.T) {
	newTestUrProStand(t)
	api := newTestUrPersonApi(map[string]string{testUrProDetails: testUrProRunning, testUrProCancel: `{}`})
	api.drop = testUrProCancel
	cli, stdout, stderr := newTestUrCli("")
	startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "y")
	if exit := testUrRun(cli, "pro", "end"); exit != urExitFailed || !strings.Contains(stderr.String(), "ur can't tell whether that was done") || strings.Contains(stdout.String(), "Canceled") {
		t.Errorf("exit %d: %q %q", exit, stdout, stderr)
	}
}

// No agent's program and no script without a terminal sees a plan, buys one or ends one.
func TestUrProIsThePersonsAlone(t *testing.T) {
	stand := newTestUrProStand(t)
	for _, args := range [][]string{{"pro"}, {"pro", "buy", "monthly"}, {"pro", "end"}, {"pro", "resume"}} {
		for _, way := range []string{"an agent", "no terminal"} {
			api := newTestUrPersonApi(testUrProAnswers())
			cli, stdout, stderr := newTestUrCli("")
			startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "y")
			if way == "an agent" {
				cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return true, nil }
			} else {
				cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
			}
			if exit := testUrRun(cli, args...); exit == urExitOk || len(api.calls) != 0 || len(stand.opened) != 0 || stdout.Len() != 0 {
				t.Errorf("%v for %s: exit %d, %d calls: %q %q", args, way, exit, len(api.calls), stdout, stderr)
			}
		}
	}
}

// In a Team ur sells no Pro and renews none, whatever else runs there, and one from before can still be ended. Who may
// not see the bills reads that, and neither a price nor a page.
func TestUrProInATeam(t *testing.T) {
	stand := newTestUrProStand(t)
	answers := testUrProAnswers()
	answers[testUrTeamBilling] = testUrProTeam
	answers[testUrProCancel] = `{"store":"stripe","end_time":"2027-01-26T00:00:00Z","auto_renew":false}`
	answers[testUrProResume] = `{"store":"stripe","end_time":"2027-01-26T00:00:00Z","auto_renew":true}`
	changes := []string{testUrProOpen, testUrProCancel, testUrProResume}
	runTestUrAccess(t, changes, answers, nil, []*testUrAccessCase{
		{name: "no Pro is sold", args: []string{"pro", "buy", "monthly"}, yes: "y", exit: urExitFailed, says: []string{"dana-net is a Team, and its plan takes the place of Pro.", "ur admin team buy", "Nothing was charged"}, never: []string{"$", "Open the payment page"}},
		{name: "the plan is the Team's", args: []string{"pro"}, says: []string{"dana-net is a Team, with a plan of its own: ur admin team shows it."}, never: []string{"$", "ur pro buy"}},
		{name: "a Pro from before is shown", args: []string{"pro"}, answers: map[string]string{testUrProDetails: testUrProRunning}, says: []string{"It renews on 2027-01-26", "is a Team"}},
		{name: "a Pro from before ends", args: []string{"pro", "end"}, yes: "y", route: testUrProCancel, answers: map[string]string{testUrProDetails: testUrProRunning}, says: []string{"Canceled."}},
		{name: "and isn't renewed", args: []string{"pro", "resume"}, yes: "y", exit: urExitFailed, answers: map[string]string{testUrProDetails: testUrProEnding}, says: []string{"isn't renewed beside it"}},
	})
	no := `403 {"error":"Your role in this network does not permit this route."}`
	answers[testUrTeamBilling], answers[testUrProDetails] = no, no
	for _, args := range [][]string{{"pro"}, {"pro", "buy", "monthly"}, {"pro", "end"}, {"pro", "resume"}} {
		runTestUrAccess(t, changes, answers, nil, []*testUrAccessCase{
			{name: strings.Join(args, " ") + " without the role", args: args, yes: "y", exit: urExitFailed, says: []string{"only an Owner or a Billing admin of this network"}, never: []string{"$", "Open the payment page"}},
		})
	}
	if len(stand.opened) != 0 {
		t.Errorf("opened %q", stand.opened)
	}
}
