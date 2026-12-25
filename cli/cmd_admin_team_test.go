// ur admin team against a scripted server: what each command sends, what the person reads before they pay or change
// anything, and that nothing is asked for twice.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const testAdminTeamOffer = `{"first_seats":3,"web":[{"term":"month","first_seats_usd":30,"seat_usd":10.5,"transfer_overage_usd_per_tib":2},{"term":"year","first_seats_usd":300,"seat_usd":105}]}`

// Runs ur with args. A nil tty is no terminal.
func runTestUrAdminTeam(t *testing.T, tty *testTty, args ...string) (code int, stdout string, stderr string) {
	t.Helper()
	cli, out, failed := newTestUrCli("")
	if tty != nil {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	code = cli.main(context.Background(), append([]string{"ur", "admin", "team"}, args...))
	return code, out.String(), failed.String()
}

// Replaces the browser for a test, and answers the pages it was given.
func installTestUrAdminTeamBrowser(t *testing.T) *[]string {
	t.Helper()
	pages := &[]string{}
	opened := urComputeOpenBrowser
	urComputeOpenBrowser = func(url string) error {
		*pages = append(*pages, url)
		return errors.New("a synthetic terminal has no browser")
	}
	t.Cleanup(func() { urComputeOpenBrowser = opened })
	return pages
}

func checkTestUrAdminTeamText(t *testing.T, name string, text string, says []string, never []string) {
	t.Helper()
	for _, want := range says {
		if !strings.Contains(text, want) {
			t.Errorf("%s lacks %q: %q", name, want, text)
		}
	}
	for _, unwanted := range never {
		if strings.Contains(text, unwanted) {
			t.Errorf("%s says %q: %q", name, unwanted, text)
		}
	}
}

// ur admin team reads once and says the plan with its seats, or what a plan costs. With no price nothing is for sale.
func TestAdminTeamShowsThePlan(t *testing.T) {
	for name, test := range map[string]struct {
		billing string
		says    []string
		never   []string
	}{
		"a team with a plan": {
			billing: `{"team":true,"subscriptions":[{"market":"stripe","term":"year","seats":5,"next_seats":4,"renews":true,"period_end_time":"2027-03-04T05:06:07Z"}],"seats":{"paid":5,"used":5,"waiting":2,"storage_byte_count":50000000000},"seat_storage_byte_count":10000000000}`,
			says:    []string{"Storage with URnetwork: 50 GB included, 10 GB for each seat\n", "Team plan by the year, 5 seats, billed by ur.io, renews on 2027-03-04", "Seats from 2027-03-04: 4", "5 of 5 seats used", "Waiting for a seat: 2", "ur admin team seats"},
			never:   []string{"$", "ur admin team buy"},
		},
		"a plan that ends, with a payment due": {
			billing: `{"team":true,"subscriptions":[{"market":"google","term":"month","seats":3,"renews":false,"period_end_time":"2027-03-04T05:06:07Z"}],"seats":{"paid":3,"used":1},"payment_due":true}`,
			says:    []string{"billed by Google Play, ends on 2027-03-04", "1 of 3 seats used", "The last payment failed", urAdminTeamPageUrl},
			never:   []string{"Seats from", "Waiting", "ur admin team seats", "torage"},
		},
		"a plan from before seats": {
			billing: `{"team":true,"subscriptions":[{"market":"stripe","term":"month","seats":3,"next_seats":3,"renews":true,"period_end_time":"2027-03-04T05:06:07Z"}],"seats":{"paid":3,"used":3,"fixed":true}}`,
			says:    []string{"from before seats were sold"},
			never:   []string{"ur admin team seats"},
		},
		"a team without a plan": {
			billing: `{"team":true,"subscriptions":[],"offer":` + testAdminTeamOffer + `,"pro":[{"market":"stripe","credit_usd":3.5}],"seat_storage_byte_count":10000000000}`,
			says: []string{"Each seat includes 10 GB of storage with URnetwork.",
				"This team has no plan. It has the limits of Community.",
				"by the month: the first 3 seats together $30.00 a month, each further seat $10.50 a month", "transfer goes on at $2.00 a TiB",
				"by the year: the first 3 seats together $300.00 a year, each further seat $105.00 a year", "With the monthly plan it goes on, at $2.00 a TiB",
				"Its unused time, $3.50, comes off your next Team bill", "ur admin team buy"},
		},
		"no team, and nothing for sale": {
			billing: `{"team":false,"subscriptions":[],"offer":{"first_seats":3,"store_products":[{"product_id":"p","term":"month","seats":3}]}}`,
			says:    []string{"This network is no team.", "coming soon"},
			never:   []string{"$", "ur admin team buy"},
		},
		"storage on the person's own devices": {
			billing: `{"team":false,"subscriptions":[],"not_for_sale":"own_storage"}`,
			says:    []string{"kept on your own devices", "isn't possible yet"},
			never:   []string{"coming soon", "$", "ur admin team", "ur storage migrate"},
		},
		"the same, and it can move": {
			billing: `{"team":false,"subscriptions":[],"not_for_sale":"own_storage","move":true,"offer":` + testAdminTeamOffer + `,"pro":[{"market":"stripe"}]}`,
			says:    []string{"$30.00 a month", "Your UR Pro ends.", "ur storage migrate. You pay nothing before your settings have arrived."},
			never:   []string{"coming soon", "ur admin team", "isn't possible yet"},
		},
		"the same with no price": {
			billing: `{"team":true,"subscriptions":[],"not_for_sale":"own_storage","move":true}`,
			says:    []string{"ur storage migrate. You pay nothing before your settings have arrived."},
			never:   []string{"coming soon", "ur admin team"},
		},
	} {
		runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return test.billing })
		code, stdout, stderr := runTestUrAdminTeam(t, nil)
		if code != urExitOk || len(*runs) != 1 || (*runs)[0].command.Method != "GET" || (*runs)[0].command.Path != "/network/team-billing" || len((*runs)[0].command.Body) != 0 {
			t.Errorf("%s: exit %d after %d commands: %s", name, code, len(*runs), stderr)
		}
		checkTestUrAdminTeamText(t, name, stdout, test.says, test.never)
	}
}

// ur admin team create asks the server nothing, since it takes that act from no token.
func TestAdminTeamCreateSaysWhere(t *testing.T) {
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{}` })
	code, stdout, _ := runTestUrAdminTeam(t, nil, "create")
	if code != urExitOk || len(*runs) != 0 {
		t.Fatalf("exit %d after %d commands", code, len(*runs))
	}
	checkTestUrAdminTeamText(t, "create", stdout, []string{urAdminTeamPageUrl, "stays a team for good"}, nil)
}

// ur admin team buy opens one checkout, and the person reads the price of the term they chose, what happens past the
// month's data and what becomes of their Pro before the link. An answer without a price gives no link.
func TestAdminTeamBuy(t *testing.T) {
	const page = "https://checkout.example/c/synthetic#part"
	for name, test := range map[string]struct {
		args   []string
		answer string
		body   string
		code   int
		says   []string
		never  []string
	}{
		"by the month": {
			answer: `{"checkout_url":"` + page + `","offer":` + testAdminTeamOffer + `}`,
			body:   `{"term":"month"}`,
			says:   []string{"$30.00 a month", "goes on at $2.00 a TiB", "Nothing is charged until you pay on this page: " + page},
			never:  []string{"$300.00", "UR Pro"},
		},
		"by the year, with a Pro Apple bills": {
			args:   []string{"--year", "--seats=7"},
			answer: `{"checkout_url":"` + page + `","offer":` + testAdminTeamOffer + `,"pro":[{"market":"apple","credit_usd":12,"person_ends":true},{"market":"google","person_ends":true},{"market":"stripe"}]}`,
			body:   `{"term":"year","seats":7}`,
			says: []string{"$300.00 a year", "transfer stops until the next month", "The unused time of your UR Pro, $12.00, comes off your next Team bill. Apple keeps billing it until you end it there.",
				"isn't credited", "Your UR Pro ends. Its unused time comes off your next Team bill."},
			never: []string{"$30.00"},
		},
		"no price": {
			answer: `{"checkout_url":"` + page + `"}`, body: `{"term":"month"}`, code: urExitFailed,
			says: []string{"didn't say what the plan costs", urAdminTeamPageUrl}, never: []string{page},
		},
		"no price for the term": {
			args: []string{"--year"}, answer: `{"checkout_url":"` + page + `","offer":{"first_seats":3,"web":[{"term":"month","first_seats_usd":30,"seat_usd":10}]}}`,
			body: `{"term":"year"}`, code: urExitFailed, says: []string{"didn't say what the plan costs"}, never: []string{page},
		},
		"a page that is no page": {
			answer: `{"checkout_url":"file:///etc/hosts","offer":` + testAdminTeamOffer + `}`, body: `{"term":"month"}`, code: urExitFailed, never: []string{"file:"},
		},
		"too few seats": {
			args: []string{"--seats=2"}, answer: `{"error":{"code":"seats_too_few","message":"synthetic","min_seats":4}}`, body: `{"term":"month","seats":2}`, code: urExitFailed,
			says: []string{"fewest seats you need: 4"},
		},
		"storage on the person's own devices": {
			answer: `{"error":{"code":"own_storage","message":"synthetic"}}`, body: `{"term":"month"}`, code: urExitFailed,
			says: []string{"kept on your own devices", "Nothing was charged.", "ur storage migrate"}, never: []string{"synthetic", page},
		},
		"a refusal without words of ours": {
			answer: `{"error":{"code":"already_subscribed","message":"The team has a plan already."}}`, body: `{"term":"month"}`, code: urExitFailed,
			says: []string{"refused: The team has a plan already."},
		},
	} {
		pages := installTestUrAdminTeamBrowser(t)
		runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return test.answer })
		code, stdout, stderr := runTestUrAdminTeam(t, nil, append([]string{"buy"}, test.args...)...)
		if code != test.code || len(*runs) != 1 || (*runs)[0].command.Method != "POST" || (*runs)[0].command.Path != "/network/team-checkout" {
			t.Errorf("%s: exit %d after %d commands: %s", name, code, len(*runs), stderr)
			continue
		}
		checkTestUrAdminTeamBody(t, name, (*runs)[0].command.Body, test.body)
		checkTestUrAdminTeamText(t, name, stdout+stderr, test.says, test.never)
		if want := test.code == urExitOk; want != (len(*pages) == 1) || want && (*pages)[0] != page {
			t.Errorf("%s: the browser got %q", name, *pages)
		}
	}
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{}` })
	for _, seats := range []string{"0", "-3", "many"} {
		if code, _, _ := runTestUrAdminTeam(t, nil, "buy", "--seats="+seats); code == urExitOk || len(*runs) != 0 {
			t.Errorf("--seats=%s: exit %d after %d commands", seats, code, len(*runs))
		}
	}
}

func checkTestUrAdminTeamBody(t *testing.T, name string, body []byte, want string) {
	t.Helper()
	sent, wanted := map[string]any{}, map[string]any{}
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Errorf("%s: the body %q: %v", name, body, err)
		return
	}
	if err := json.Unmarshal([]byte(want), &wanted); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sent, wanted) {
		t.Errorf("%s: the body %s, want %s", name, body, want)
	}
}

// ur admin team seats asks what a change costs, shows it, and only after a yes on the terminal sends it back in the
// quote's own words. A no, a missing terminal and a quote it can't show change nothing.
func TestAdminTeamSeatsAsksFirst(t *testing.T) {
	const added = `{"quote":{"from_seats":5,"from_next_seats":5,"seats":7,"amount_now":1234,"currency":"usd","proration_time":1800000000,"renew_time":"2027-03-04T05:06:07Z","term":"month"}}`
	const removed = `{"quote":{"from_seats":5,"from_next_seats":5,"seats":3,"amount_now":0,"currency":"","renew_time":"2027-03-04T05:06:07Z","term":"month"}}`
	for name, test := range map[string]struct {
		seats    string
		quote    string
		answer   string
		noTty    bool
		lines    []string
		commands int
		body     string
		code     int
		asks     []string
		never    []string
		says     []string
	}{
		"added": {
			seats: "7", quote: added, answer: `{"seats":7,"next_seats":7,"admitted_count":2}`, lines: []string{"y"}, commands: 2,
			body:  `{"from_seats":5,"from_next_seats":5,"seats":7,"amount_now":1234,"currency":"usd","proration_time":1800000000}`,
			asks:  []string{"Seats now: 5", "Seats after this: 7", "Charged now: $12.34", "From 2027-03-04 on, they're billed with the plan.", "Pay $12.34 and change the seats to 7? [y/N] "},
			never: []string{"Removed seats", "Nothing is charged"},
			says:  []string{"Seats now: 7", "2 who waited have a seat now"},
		},
		"removed": {
			seats: "3", quote: removed, answer: `{"seats":5,"next_seats":3}`, lines: []string{"yes"}, commands: 2,
			body:  `{"from_seats":5,"from_next_seats":5,"seats":3,"amount_now":0,"currency":""}`,
			asks:  []string{"Nothing is charged now.", "Removed seats stay until 2027-03-04. Nothing is refunded.\nFrom 2027-03-04 on, your plan includes less storage with URnetwork. More than that is paid from your credit.\n", "Change the seats to 3? [y/N] "},
			never: []string{"Pay ", "billed with the plan"},
			says:  []string{"Seats now: 5", "Seats from 2027-03-04: 3"},
		},
		"a no":             {seats: "7", quote: added, lines: []string{"n"}, commands: 1, says: []string{"nothing changed"}},
		"no terminal":      {seats: "7", quote: added, noTty: true, code: urExitFailed, says: []string{"terminal"}},
		"no number":        {seats: "some", quote: added, code: urExitFailed, says: []string{"a number above 0"}},
		"the same":         {seats: "5", quote: `{"quote":{"from_seats":5,"from_next_seats":5,"seats":5,"renew_time":"2027-03-04T05:06:07Z"}}`, commands: 1, says: []string{"Nothing changes."}},
		"other seats":      {seats: "8", quote: added, commands: 1, code: urExitFailed, says: []string{"can't read what the server says this costs"}},
		"another currency": {seats: "7", quote: strings.Replace(added, `"usd"`, `"jpy"`, 1), commands: 1, code: urExitFailed, says: []string{"can't read what the server says this costs", urAdminTeamPageUrl}, never: []string{"12"}},
		"no quote":         {seats: "7", quote: `{}`, commands: 1, code: urExitFailed, says: []string{"can't read what the server says this costs"}},
		"seats in use":     {seats: "3", quote: `{"error":{"code":"seats_in_use","message":"synthetic","min_seats":4}}`, commands: 1, code: urExitFailed, says: []string{"seats in use: 4. Remove a person first"}},
		"a payment due":    {seats: "7", quote: `{"error":{"code":"payment_due","message":"synthetic"}}`, commands: 1, code: urExitFailed, says: []string{"the last payment failed", urAdminTeamPageUrl}},
		"the card refused": {seats: "7", quote: added, answer: `{"error":{"code":"payment_failed","message":"synthetic"}}`, lines: []string{"y"}, commands: 2, code: urExitFailed, says: []string{"the card was refused. Nothing was charged"}},
		"a quote too old":  {seats: "7", quote: added, answer: `{"error":{"code":"quote_expired","message":"synthetic"}}`, lines: []string{"y"}, commands: 2, code: urExitFailed, says: []string{"the seats or their price changed. Nothing was charged"}},
	} {
		runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string {
			if command.Path == "/network/team-seats-quote" {
				return test.quote
			}
			return test.answer
		})
		tty := &testTty{lines: test.lines}
		given := tty
		if test.noTty {
			given = nil
		}
		code, stdout, stderr := runTestUrAdminTeam(t, given, "seats", test.seats)
		if code != test.code || len(*runs) != test.commands {
			t.Errorf("%s: exit %d after %d commands, want %d after %d: %s", name, code, len(*runs), test.code, test.commands, stderr)
			continue
		}
		checkTestUrAdminTeamText(t, name+" on the terminal", tty.written.String(), test.asks, test.never)
		checkTestUrAdminTeamText(t, name, stdout+stderr, test.says, nil)
		if 0 < test.commands {
			checkTestUrAdminTeamBody(t, name, (*runs)[0].command.Body, `{"seats":`+test.seats+`}`)
		}
		if test.body != "" {
			if change := (*runs)[1].command; change.Method != "POST" || change.Path != "/network/team-seats" {
				t.Errorf("%s: %s %s", name, change.Method, change.Path)
			}
			checkTestUrAdminTeamBody(t, name, (*runs)[1].command.Body, test.body)
		}
	}
}

// Fewer seats say what they take of the storage that the plan includes, in the daemon's numbers. Where a seat includes none
// nothing is said of it.
func TestAdminTeamFewerSeatsIncludeLessStorage(t *testing.T) {
	for _, test := range []struct {
		seat int64
		says string
	}{
		{seat: 10_000_000_000, says: "Your plan includes 50 GB of storage with URnetwork now, and 30 GB from 2027-03-04 on. More than that is paid from your credit.\n"},
		{},
	} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeTiers][0] = &sidecar.ComputeTiers{Plans: []*sidecar.ComputePlan{
			{Plan: "network_pro", StorageByteCount: 10_000_000_000}, {Plan: "team", StorageByteCount: test.seat}}}
		cli, _ := testUrComputeCli(t, stand)
		if says := urAdminTeamStorageAfter(t.Context(), cli, 5, 3, "2027-03-04"); says != test.says {
			t.Errorf("%d for each seat: %q", test.seat, says)
		}
	}
}

// A change whose answer was lost, or that the server still holds, may have been made: it isn't sent again, and the
// person is told to read the seats. A refusal before anything ran says nothing of the kind.
func TestAdminTeamLostAnswerSaysToRead(t *testing.T) {
	previous := urAdminRunCommand
	t.Cleanup(func() { urAdminRunCommand = previous })
	for name, test := range map[string]struct {
		err   error
		reads bool
	}{
		"lost":               {err: fmt.Errorf("%w 3 times: %w", errUrcliAnswerLost, errors.New("a synthetic failure")), reads: true},
		"held by the server": {err: &urcliHttpError{Status: http.StatusConflict}, reads: true},
		"no agreement":       {err: errors.New("the authorization was denied")},
		"a role that can't":  {err: &urcliHttpError{Status: http.StatusForbidden}},
	} {
		commands := 0
		urAdminRunCommand = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, device bool) ([]byte, error) {
			commands += 1
			return nil, test.err
		}
		code, stdout, stderr := runTestUrAdminTeam(t, nil, "buy")
		if code == urExitOk || commands != 1 || strings.Contains(stdout+stderr, "read ur admin team before") != test.reads {
			t.Errorf("%s: exit %d after %d commands: %q %q", name, code, commands, stdout, stderr)
		}
	}
}
