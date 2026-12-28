package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	testUrComputePersonTiers    = "GET /compute/tiers"
	testUrComputePersonCheckout = "POST /compute/checkout"
	testUrComputePersonInvoice  = "POST /compute/credits/crypto"
	testUrComputePersonPlans    = `{"plans":[{"plan":"community"},{"plan":"network_pro"},{"plan":"mini","tier":"mini","month_nano_usd":10000000000},` +
		`{"plan":"pro","tier":"pro","month_nano_usd":20000000000},{"plan":"ultra","tier":"ultra","month_nano_usd":100000000000},{"plan":"team"}],` +
		`"network_plan":"community","paygo":{"state":"off"},"price_list":{},"sales_open":true,"credit_open":true,`
)

func testUrComputePersonAnswers() map[string]string {
	return map[string]string{
		testUrComputePersonTiers:    testUrComputePersonPlans + `"may_buy":true}`,
		testUrComputePersonCheckout: `{"url":"https://checkout.stripe.com/c/pay/synthetic","expire_time_ms":1798999999000}`,
		testUrComputePersonInvoice: `{"intent_id":"synthetic","asset":"btc","quantity":5,"network":"Bitcoin","network_warning":"Bitcoin only",` +
			`"amount":"0.01","address":"synthetic address","expires_at":"2027-01-02T00:00:00Z"}`,
	}
}

// A device of dana-net, which keeps its own storage: api knows nobody by its token.
func newTestUrComputeOwnStorageStand() *testUrComputeStand {
	stand := newTestUrComputeStand()
	networkId := testUrPersonNetworkId
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	tiers.NetworkId, tiers.NetworkPlan, tiers.MayBuy, tiers.BuysSignedIn = &networkId, "community", false, true
	balance := stand.replies[sidecar.DaemonMethodComputeBalance][0].(*sidecar.ComputeBalance)
	balance.MayBuy, balance.BuysSignedIn = false, true
	return stand
}

// Where the network keeps its own storage ur asks the person to sign in for the purchase, says why, sends it with that
// sign-in alone and ends the session. The daemon is asked for no purchase.
func TestUrComputeBuysAsThePerson(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		// the terminal's answers after the sign-in
		answers []string
		route   string
		body    string
		says    []string
	}{
		{name: "credit by card", args: []string{"compute", "buy", "25"}, route: testUrComputePersonCheckout, body: `{"credits":25}`, says: []string{"https://checkout.stripe.com/c/pay/synthetic"}},
		{name: "credit in a coin", args: []string{"compute", "buy", "25", "--crypto=btc"}, route: testUrComputePersonInvoice, body: `{"asset":"btc","quantity":5}`, says: []string{"synthetic address", "Bitcoin only"}},
		{name: "a plan", args: []string{"compute", "plan", "pro"}, answers: []string{"yes"}, route: testUrComputePersonCheckout, body: `{"tier":2}`,
			says: []string{testUrPersonNetworkId.String() + " to Compute Pro at $20", "https://checkout.stripe.com/c/pay/synthetic"}},
		{name: "a plan, the old way", args: []string{"compute", "buy", "--tier=pro"}, answers: []string{"yes"}, route: testUrComputePersonCheckout, body: `{"tier":2}`},
	} {
		stand := newTestUrComputeOwnStorageStand()
		cli, out := testUrComputeCli(t, stand)
		api := newTestUrPersonApi(testUrComputePersonAnswers())
		tty := startTestUrPerson(t, cli, api, append([]string{testUrPersonAddress, testUrPersonPassword}, test.answers...)...)
		if code := cli.main(t.Context(), append([]string{"ur"}, test.args...)); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", test.name, code, out.stderr)
		}
		sent := append(api.sent(testUrComputePersonCheckout), api.sent(testUrComputePersonInvoice)...)
		if len(sent) != 1 || sent[0].route != test.route || sent[0].body != test.body || sent[0].bearer != testUrPersonByJwt("password", nil) {
			t.Errorf("%s: sent %+v", test.name, sent)
		}
		calls, _, _ := stand.recorded()
		if slices.Contains(calls, sidecar.DaemonMethodComputeCheckout) || slices.Contains(calls, sidecar.DaemonMethodComputeInvoice) {
			t.Errorf("%s: the device bought: %v", test.name, calls)
		}
		said := tty.written.String() + out.stdout.String()
		for _, text := range append([]string{"the server can't tell whose device this is"}, test.says...) {
			if !strings.Contains(said, text) {
				t.Errorf("%s: missing %q in %s", test.name, text, said)
			}
		}
		if ends := api.sent("POST /network/revoke-session"); len(ends) != 1 || !strings.Contains(ends[0].body, testUrPersonSessionId.String()) {
			t.Errorf("%s: the sign-in's session didn't end: %+v", test.name, ends)
		}
		if test.route == testUrComputePersonCheckout && !slices.Equal(out.opened, []string{"https://checkout.stripe.com/c/pay/synthetic"}) {
			t.Errorf("%s: opened %v", test.name, out.opened)
		}
	}
}

// Nothing is bought for a person who may not, after a no, at a price that moved, or with a sign-in to another network;
// and nobody is asked to sign in for what no one can buy there.
func TestUrComputeBuysNothingAsThePerson(t *testing.T) {
	credits, plan := []string{"compute", "buy", "25"}, []string{"compute", "plan", "pro"}
	mayNot := testUrComputePersonPlans + `"may_buy":false}`
	for _, test := range []struct {
		name    string
		args    []string
		answers map[string]string
		typed   string
		stand   func(tiers *sidecar.ComputeTiers, balance *sidecar.ComputeBalance)
		// no sign-in is asked for
		silent bool
		says   string
	}{
		{name: "credit for a member", args: credits, answers: map[string]string{testUrComputePersonTiers: mayNot}, says: (&urComputeRefusalError{code: "may_not_buy"}).Error()},
		{name: "a plan for a member", args: plan, answers: map[string]string{testUrComputePersonTiers: mayNot}, typed: "yes", says: (&urComputeRefusalError{code: "may_not_buy"}).Error()},
		{name: "a guest", args: credits, answers: map[string]string{testUrComputePersonCheckout: `403 {"code":"guest_sign_in_required"}`}, says: "add a way to sign in to this account first"},
		{name: "an old sign-in", args: credits, answers: map[string]string{testUrComputePersonTiers: `403 {"code":"sign_in_again"}`}, says: "make a new code there"},
		{name: "a no", args: plan, typed: "no", says: "subscription change declined"},
		{name: "another price", args: plan, typed: "yes", answers: map[string]string{testUrComputePersonTiers: testUrComputePersonPlans + `"may_buy":true}` + "\n" +
			strings.Replace(testUrComputePersonPlans, "20000000000", "21000000000", 1) + `"may_buy":true}`}, says: "changed since it was shown"},
		{name: "another network", args: credits, stand: func(tiers *sidecar.ComputeTiers, balance *sidecar.ComputeBalance) {
			other := sidecar.Id{0x4e, 9}
			tiers.NetworkId = &other
		}, answers: map[string]string{"GET /account/networks": `{"networks":[]}`}, says: "your account has no network called"},
		{name: "closed sales", args: credits, silent: true, stand: func(tiers *sidecar.ComputeTiers, balance *sidecar.ComputeBalance) { balance.SalesOpen = false }, says: (&urComputeRefusalError{code: "sales_closed"}).Error()},
		{name: "no plan before enclaves run", args: plan, silent: true, stand: func(tiers *sidecar.ComputeTiers, balance *sidecar.ComputeBalance) { tiers.SalesOpen = false }, says: "Compute plans aren't on sale right now."},
		{name: "a plan that closed since", args: plan, typed: "yes", answers: map[string]string{testUrComputePersonTiers: strings.Replace(testUrComputePersonPlans, `"sales_open":true`, `"sales_open":false`, 1) + `"may_buy":true}`}, says: "Compute plans aren't on sale right now."},
		{name: "no plan for this storage", args: plan, silent: true, stand: func(tiers *sidecar.ComputeTiers, balance *sidecar.ComputeBalance) {
			tiers.SalesOpen, tiers.NotForSale = false, sidecar.ComputeRefusalOwnStorage
		}, says: (&urComputeRefusalError{code: sidecar.ComputeRefusalOwnStorage}).Error()},
		{name: "a tagged device", args: credits, silent: true, stand: func(tiers *sidecar.ComputeTiers, balance *sidecar.ComputeBalance) { balance.BuysSignedIn = false }, says: (&urComputeRefusalError{code: "may_not_buy"}).Error()},
	} {
		stand := newTestUrComputeOwnStorageStand()
		if test.stand != nil {
			test.stand(stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers), stand.replies[sidecar.DaemonMethodComputeBalance][0].(*sidecar.ComputeBalance))
		}
		cli, out := testUrComputeCli(t, stand)
		answers := testUrComputePersonAnswers()
		for route, answer := range test.answers {
			answers[route] = answer
		}
		api := newTestUrPersonApi(answers)
		tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.typed)
		code := cli.main(t.Context(), append([]string{"ur"}, test.args...))
		bought := slices.DeleteFunc(append(api.sent(testUrComputePersonCheckout), api.sent(testUrComputePersonInvoice)...), func(call testUrPersonCall) bool { return test.name == "a guest" })
		if code == urExitOk || len(bought) != 0 || len(out.opened) != 0 || test.silent != (len(api.calls) == 0) || test.silent && tty.written.Len() != 0 {
			t.Errorf("%s: exit %d, bought %+v, opened %v after %d calls", test.name, code, bought, out.opened, len(api.calls))
		}
		if said := out.stdout.String() + out.stderr.String(); test.says == "" || !strings.Contains(said, test.says) {
			t.Errorf("%s: missing %q in %s", test.name, test.says, said)
		}
	}
}

// A plan whose answer was lost may have been changed and charged, which ur says; credit is paid on a page that never
// opened, so nothing is said of a charge.
func TestUrComputeSaysWhenAPlansAnswerIsLost(t *testing.T) {
	const lost = "the card may have been charged"
	for _, test := range []struct {
		name    string
		args    []string
		typed   string
		charged bool
	}{
		{name: "a plan", args: []string{"compute", "plan", "pro"}, typed: "yes", charged: true},
		{name: "credit", args: []string{"compute", "buy", "25"}},
	} {
		cli, out := testUrComputeCli(t, newTestUrComputeOwnStorageStand())
		api := newTestUrPersonApi(testUrComputePersonAnswers())
		api.drop = testUrComputePersonCheckout
		startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, test.typed)
		if code := cli.main(t.Context(), append([]string{"ur"}, test.args...)); code == urExitOk || len(api.sent(testUrComputePersonCheckout)) != 1 {
			t.Errorf("%s: exit %d after %d purchases", test.name, code, len(api.sent(testUrComputePersonCheckout)))
		}
		if said := out.stdout.String() + out.stderr.String(); strings.Contains(said, lost) != test.charged {
			t.Errorf("%s: %s", test.name, said)
		}
	}
}

// An agent's program never makes ur ask for the sign-in, nor send anything: it is refused before a word is written.
func TestUrComputeAgentNeverAsksForTheSignIn(t *testing.T) {
	for _, args := range [][]string{{"compute", "buy", "25"}, {"compute", "buy", "25", "--crypto=btc"}, {"compute", "plan", "pro"}, {"compute", "buy", "--tier=pro"}} {
		for name, underHarness := range map[string]func(context.Context, *urCli, *urUpdateSettings) (bool, error){
			"an agent": func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return true, nil },
			"a caller that isn't known": func(context.Context, *urCli, *urUpdateSettings) (bool, error) {
				return false, errors.New("no process table")
			},
		} {
			stand := newTestUrComputeOwnStorageStand()
			cli, out := testUrComputeCli(t, stand)
			api := newTestUrPersonApi(testUrComputePersonAnswers())
			tty := startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "yes")
			cli.updateHost.underHarness = underHarness
			if code := cli.main(t.Context(), append([]string{"ur"}, args...)); code == urExitOk || len(api.calls) != 0 || tty.written.Len() != 0 || len(out.opened) != 0 {
				t.Errorf("%v for %s: exit %d, %d calls, asked %q", args, name, code, len(api.calls), tty.written.String())
			}
			if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeCheckout) || slices.Contains(calls, sidecar.DaemonMethodComputeInvoice) {
				t.Errorf("%v for %s: %v", args, name, calls)
			}
		}
	}
}

// The balance says that buying is open, and that it asks for a sign-in.
func TestUrComputeStatusSaysTheSignInIsAsked(t *testing.T) {
	cli, out := testUrComputeCli(t, newTestUrComputeOwnStorageStand())
	if code := cli.main(t.Context(), []string{"ur", "compute", "status"}); code != urExitOk || !strings.Contains(out.stdout.String(), "asks you to sign in") {
		t.Errorf("exit %d: %s", code, out.stdout)
	}
}
