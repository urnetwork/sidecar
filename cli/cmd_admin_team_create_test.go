// ur admin team create against a fake api and a fake payment page: nothing is bought and no team is real.

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	testUrTeamBilling  = "GET /network/team-billing"
	testUrTeamCreate   = "POST /network/team-create"
	testUrTeamCheckout = "POST /network/team-checkout"

	testUrTeamForSale = `{"team":false,"subscriptions":[],"offer":` + testAdminTeamOffer + `,"pro":[{"market":"stripe","credit_usd":3.5}],"seat_storage_byte_count":10000000000}`
	testUrTeamNoPlan  = `{"team":true,"subscriptions":[],"offer":` + testAdminTeamOffer + `}`
	testUrTeamPaid    = `{"team":true,"subscriptions":[{"market":"stripe","term":"month","seats":4,"next_seats":4,"renews":true,"period_end_time":"2027-03-04T05:06:07Z"}],"seats":{"paid":4,"used":1}}`
	testUrTeamPage    = "https://checkout.example/c/synthetic"
)

// The whole way in ur: the person signs in, reads the price and that it is for good, says yes, gets the page, and ur goes
// on once it is paid. A no, a network that can't buy and a refusal make no team; a team without a plan goes on to the
// page; what was lost is not sent again. Before owner decision 1430 ur named the page of ur.io instead.
func TestAdminTeamCreate(t *testing.T) {
	owner := testUrPersonByJwt("owner", nil)
	made := `{"network_name":"dana-net","role":"owner","by_jwt":"` + owner + `"}`
	checkout := `{"checkout_url":"` + testUrTeamPage + `","offer":` + testAdminTeamOffer + `}`
	for _, test := range []struct {
		name    string
		args    []string
		yes     string
		answers map[string]string
		drop    string
		// how often each act was asked for
		creates, checkouts int
		opened             int
		exit               int
		says               []string
		never              []string
	}{
		{name: "paid", args: []string{"--seats=4"}, yes: "y", creates: 1, checkouts: 1, opened: 1,
			answers: map[string]string{testUrTeamBilling: testUrTeamForSale + "\n" + testUrTeamNoPlan + "\n" + testUrTeamNoPlan + "\n" + testUrTeamPaid},
			says: []string{"the first 3 seats together $30.00 a month", "Its unused time, $3.50, comes off your next Team bill", "The network stays a team for good",
				"dana-net is a team now.\n", "Nothing is charged until you pay on this page: " + testUrTeamPage, "Paid. The Team plan is on.\n", "4 seats", "ur admin members invite"},
			never: []string{"a year,"}},
		{name: "no", yes: "", answers: map[string]string{testUrTeamBilling: testUrTeamForSale}, says: []string{"nothing changed"}, never: []string{testUrTeamPage}},
		{name: "a team that wasn't paid for", checkouts: 1, opened: 1, answers: map[string]string{testUrTeamBilling: testUrTeamNoPlan + "\n" + testUrTeamPaid},
			says: []string{testUrTeamPage, "Paid."}, never: []string{"dana-net is a team now"}},
		{name: "a team with its plan", answers: map[string]string{testUrTeamBilling: testUrTeamPaid}, says: []string{"dana-net is a team already.", "4 seats"}, never: []string{testUrTeamPage}},
		{name: "storage on the person's own devices", exit: urExitFailed, answers: map[string]string{testUrTeamBilling: `{"team":false,"subscriptions":[],"not_for_sale":"own_storage","move":true}`},
			says: []string{"ur storage migrate", "nothing was charged"}, never: []string{testUrTeamPage}},
		{name: "nothing for sale", exit: urExitFailed, answers: map[string]string{testUrTeamBilling: `{"team":false,"subscriptions":[]}`}, says: []string{"coming soon"}},
		{name: "already made another", yes: "y", creates: 1, exit: urExitFailed, answers: map[string]string{testUrTeamBilling: testUrTeamForSale, testUrTeamCreate: `{"error":{"code":"already_team","message":"m"}}`},
			says: []string{"A person can do this once"}, never: []string{testUrTeamPage, "dana-net is a team now"}},
		{name: "an answer that was lost", yes: "y", creates: 1, exit: urExitFailed, drop: testUrTeamCreate, answers: map[string]string{testUrTeamBilling: testUrTeamForSale},
			says: []string{"is not known", "Nothing was charged"}, never: []string{testUrTeamPage, "dana-net is a team now"}},
		{name: "no page", yes: "y", creates: 1, checkouts: 1, exit: urExitFailed, answers: map[string]string{testUrTeamBilling: testUrTeamForSale, testUrTeamCheckout: `503 {"error":"synthetic"}`},
			says: []string{"dana-net is a team now.", "Nothing was charged. To buy the plan, run ur admin team create again"}},
		{name: "a page with no price", yes: "y", creates: 1, checkouts: 1, exit: urExitFailed, answers: map[string]string{testUrTeamBilling: testUrTeamForSale, testUrTeamCheckout: `{"checkout_url":"` + testUrTeamPage + `"}`},
			says: []string{"didn't say what the plan costs"}, never: []string{testUrTeamPage}},
		{name: "never paid", yes: "y", creates: 1, checkouts: 1, opened: 1, exit: urExitFailed, answers: map[string]string{testUrTeamBilling: testUrTeamForSale + "\n" + testUrTeamNoPlan},
			says: []string{"no payment was seen yet"}, never: []string{"Paid."}},
	} {
		pages := installTestUrAdminTeamBrowser(t)
		answers := map[string]string{testUrTeamCreate: made, testUrTeamCheckout: checkout}
		for route, answer := range test.answers {
			answers[route] = answer
		}
		api := newTestUrPersonApi(answers)
		api.drop = test.drop
		cli, stdout, stderr := newTestUrCli("")
		cli.settings.TeamPaidWait, cli.settings.TeamPaidInterval = 200*time.Millisecond, time.Millisecond
		if test.exit == urExitOk {
			cli.settings.TeamPaidWait = urTestTimeout
		}
		lines := []string{testUrPersonAddress, testUrPersonPassword, test.yes}
		tty := startTestUrPerson(t, cli, api, lines...)
		exit := testUrRun(cli, append([]string{"admin", "team", "create"}, test.args...)...)
		if creates, checkouts := api.sent(testUrTeamCreate), api.sent(testUrTeamCheckout); exit != test.exit || len(creates) != test.creates || len(checkouts) != test.checkouts || len(*pages) != test.opened {
			t.Errorf("%s: exit %d, %d creates, %d checkouts, %d pages: %q %q", test.name, exit, len(creates), len(checkouts), len(*pages), stdout, stderr)
		}
		checkTestUrAdminTeamText(t, test.name, stdout.String()+stderr.String(), test.says, append(test.never, "unsigned"))
		if test.name == "paid" {
			sent := api.sent(testUrTeamCheckout)
			if sent[0].body != `{"term":"month","seats":4}` || sent[0].bearer != owner {
				t.Errorf("bought %q as the sign-in before the team", sent[0].body)
			}
			if !strings.Contains(tty.written.String(), "Make dana-net a team?") {
				t.Errorf("asked %q", tty.written.String())
			}
		}
	}
}

// Ctrl-C ends the wait and not the purchase, and the session still ends.
func TestAdminTeamCreateStopsWaiting(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	opened := urComputeOpenBrowser
	urComputeOpenBrowser = func(url string) error {
		cancel(errors.New("the person pressed Ctrl-C"))
		return nil
	}
	t.Cleanup(func() { urComputeOpenBrowser = opened })
	api := newTestUrPersonApi(map[string]string{testUrTeamBilling: testUrTeamNoPlan, testUrTeamCheckout: `{"checkout_url":"` + testUrTeamPage + `","offer":` + testAdminTeamOffer + `}`})
	cli, _, stderr := newTestUrCli("")
	startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword)
	if exit := cli.main(ctx, []string{"ur", "admin", "team", "create"}); exit != urExitFailed || !strings.Contains(stderr.String(), "ur admin team shows the plan once it is paid") || len(api.sent("POST /network/revoke-session")) != 1 {
		t.Errorf("exit %d: %q", exit, stderr)
	}
}
