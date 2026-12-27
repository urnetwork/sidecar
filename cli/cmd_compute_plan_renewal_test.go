package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

const testUrComputeRenewalEnd = int64(1798934400000) // Jan 3, 2027

// A stand whose network pays for Pro by market until Jan 3, with a change to next waiting, "" for none.
func newTestUrComputeRenewalStand(market string, next string) (*testUrComputeStand, *sidecar.ComputeTiers) {
	stand := newTestUrComputeStand()
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	tiers.NetworkPlan = "network_pro"
	tiers.Period = &sidecar.ComputePeriod{Tier: "pro", State: "active", Market: market, StartMs: 1796256000000, EndMs: testUrComputeRenewalEnd, NextTier: next}
	if next != "" {
		tiers.Period.NextStartMs = testUrComputeRenewalEnd
	}
	stand.replies[sidecar.DaemonMethodComputeCheckout] = []any{&sidecar.ComputeCheckout{Changed: true, StartMs: testUrComputeRenewalEnd}}
	return stand, tiers
}

// ur asks about the old plan, the new one, its price and the date, sends what was agreed to once, and says from when it
// holds.
func TestUrComputePlanChangesFromTheRenewal(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		next string
		sent sidecar.ComputeCheckoutArgs
		asks string
		says string
	}{
		{name: "a smaller plan", args: []string{"compute", "plan", "mini", "--at-renewal"},
			sent: sidecar.ComputeCheckoutArgs{Tier: sidecar.ComputeTierMini, AtRenewal: true, RenewsTier: sidecar.ComputeTierPro},
			asks: "Compute Pro stays until Jan 3, 2027. From then on it is Compute Mini at $14.99 a month. Nothing is charged now.",
			says: "Compute Mini starts on Jan 3, 2027. Nothing was charged."},
		{name: "a larger plan", args: []string{"compute", "plan", "ultra", "--at-renewal"},
			sent: sidecar.ComputeCheckoutArgs{Tier: sidecar.ComputeTierUltra, AtRenewal: true, RenewsTier: sidecar.ComputeTierPro},
			asks: "From then on it is Compute Ultra at $99.99 a month. Nothing is charged now.",
			says: "Compute Ultra starts on Jan 3, 2027. Nothing was charged."},
		{name: "taken back", args: []string{"compute", "plan", "--keep"}, next: "mini",
			sent: sidecar.ComputeCheckoutArgs{Tier: sidecar.ComputeTierPro, AtRenewal: true, RenewsTier: sidecar.ComputeTierMini},
			asks: "The change to Compute Mini is taken back. Nothing is charged now.",
			says: "Compute Pro stays and renews on Jan 3, 2027. Nothing was charged."},
	} {
		stand, tiers := newTestUrComputeRenewalStand("stripe", test.next)
		cli, out := testUrComputeCli(t, stand)
		no := &testTty{lines: []string{"no"}}
		cli.openTty = func() (urTty, error) { return no, nil }
		if code := cli.main(t.Context(), append([]string{"ur"}, test.args...)); code == urExitOk {
			t.Fatalf("%s: changed after a no", test.name)
		}
		if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeCheckout) {
			t.Fatalf("%s: sent after a no", test.name)
		}
		if asked := no.written.String(); !strings.Contains(asked, test.asks) || !strings.Contains(asked, tiers.NetworkId.String()) || strings.Contains(asked, "charged immediately") {
			t.Errorf("%s: asked %q", test.name, asked)
		}
		stand.reset()
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(t.Context(), append([]string{"ur"}, test.args...)); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", test.name, code, out.stderr)
		}
		calls, confirmed, params := stand.recorded()
		sale := sidecar.DaemonComputeCheckoutParams{}
		if len(calls) != 2 || !confirmed[1] || json.Unmarshal(params[1], &sale) != nil || sale.ComputeCheckoutArgs != test.sent || sale.Review == nil || !sale.Review.AtRenewal {
			t.Fatalf("%s: calls %v, sent %+v", test.name, calls, sale)
		}
		if said := out.stdout.String(); !strings.Contains(said, test.says) || len(out.opened) != 0 {
			t.Errorf("%s: said %q, opened %v", test.name, said, out.opened)
		}
	}
	// a larger plan without the flag is today's, and says that it charges
	stand, _ := newTestUrComputeRenewalStand("stripe", "")
	cli, _ := testUrComputeCli(t, stand)
	tty := &testTty{lines: []string{"no"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), []string{"ur", "compute", "plan", "ultra"}); code == urExitOk || !strings.Contains(tty.written.String(), "charged immediately") {
		t.Errorf("a larger plan today asked %q", tty.written.String())
	}
}

// Where a store bills the plan ur says where to change it, and where there is nothing to change it says so; neither
// asks nor sends.
func TestUrComputePlanChangesNothingFromTheRenewal(t *testing.T) {
	for _, test := range []struct {
		name   string
		args   []string
		market string
		next   string
		edit   func(tiers *sidecar.ComputeTiers)
		fails  bool
		says   string
	}{
		{name: "the App Store", args: []string{"--at-renewal", "ultra"}, market: "app_store", says: "Change Compute Pro in the App Store"},
		{name: "the App Store, smaller", args: []string{"mini"}, market: "app_store", says: "Change Compute Pro in the App Store"},
		{name: "Google Play", args: []string{"--keep"}, market: "google_play", next: "mini", says: "Change Compute Pro in Google Play"},
		{name: "nothing waits", args: []string{"--keep"}, market: "stripe", says: "Compute Pro renews on Jan 3, 2027 already"},
		{name: "chosen already", args: []string{"mini", "--at-renewal"}, market: "stripe", next: "mini", says: "Compute Mini renews on Jan 3, 2027 already"},
		{name: "no plan", args: []string{"mini", "--at-renewal"}, market: "stripe", edit: func(tiers *sidecar.ComputeTiers) { tiers.Period = nil }, fails: true, says: "no compute plan to change"},
		{name: "a member", args: []string{"mini", "--at-renewal"}, market: "stripe", edit: func(tiers *sidecar.ComputeTiers) { tiers.MayBuy = false }, fails: true, says: (&urComputeRefusalError{code: "may_not_buy"}).Error()},
		{name: "a larger one while none is sold", args: []string{"ultra", "--at-renewal"}, market: "stripe", edit: func(tiers *sidecar.ComputeTiers) { tiers.SalesOpen = false }, fails: true, says: urComputeRefusalFix(sidecar.ComputeRefusalPlansClosed)},
	} {
		stand, tiers := newTestUrComputeRenewalStand(test.market, test.next)
		if test.edit != nil {
			test.edit(tiers)
		}
		cli, out := testUrComputeCli(t, stand)
		code := cli.main(t.Context(), append([]string{"ur", "compute", "plan"}, test.args...))
		if said := out.stdout.String() + out.stderr.String(); (code != urExitOk) != test.fails || !strings.Contains(said, test.says) {
			t.Errorf("%s: exit %d: %q", test.name, code, said)
		}
		if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeCheckout) {
			t.Errorf("%s: sent a change", test.name)
		}
	}
}

// ur compute plan shows the change that waits, and how to take it back.
func TestUrComputePlanShowsTheChangeThatWaits(t *testing.T) {
	for _, test := range []struct {
		market string
		next   string
		says   []string
		not    string
	}{
		{market: "stripe", next: "mini", says: []string{"Compute Mini starts on Jan 3, 2027", "ur compute plan --keep"}},
		{market: "google_play", next: "mini", says: []string{"Compute Mini starts on Jan 3, 2027"}, not: "--keep"},
		{market: "stripe", says: []string{"Current period ends Jan 3, 2027"}, not: "starts on"},
	} {
		stand, _ := newTestUrComputeRenewalStand(test.market, test.next)
		cli, out := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), []string{"ur", "compute", "plan"}); code != urExitOk {
			t.Fatalf("%s: %s", test.market, out.stderr)
		}
		said := out.stdout.String()
		for _, text := range test.says {
			if !strings.Contains(said, text) {
				t.Errorf("%s: missing %q in %s", test.market, text, said)
			}
		}
		if test.not != "" && strings.Contains(said, test.not) {
			t.Errorf("%s: %q in %s", test.market, test.not, said)
		}
	}
}

// Where the network keeps its own storage the person signs in for the change. A refusal says why, and a lost answer that
// this charges nothing, never that the card may have been charged.
func TestUrComputePlanChangesFromTheRenewalAsThePerson(t *testing.T) {
	const period = `"period":{"tier":"pro","state":"active","market":"stripe","start_ms":1796256000000,"end_ms":1798934400000},`
	for _, test := range []struct {
		name   string
		answer string
		drop   bool
		says   string
	}{
		{name: "made", answer: `{"changed":true,"start_ms":1798934400000}`, says: "Compute Mini starts on Jan 3, 2027. Nothing was charged."},
		{name: "moved", answer: `409 {"code":"plan_moved"}`, says: "the plan changed since it was shown, and nothing changed now"},
		{name: "another's card", answer: `409 {"code":"plan_payer"}`, says: "only they can change it"},
		{name: "lost", drop: true, says: "This change charges nothing"},
	} {
		stand := newTestUrComputeOwnStorageStand()
		tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
		tiers.Period = &sidecar.ComputePeriod{Tier: "pro", State: "active", Market: "stripe", StartMs: 1796256000000, EndMs: testUrComputeRenewalEnd}
		cli, out := testUrComputeCli(t, stand)
		answers := testUrComputePersonAnswers()
		answers[testUrComputePersonTiers] = testUrComputePersonPlans + period + `"may_buy":true}`
		if test.answer != "" {
			answers[testUrComputePersonCheckout] = test.answer
		}
		api := newTestUrPersonApi(answers)
		if test.drop {
			api.drop = testUrComputePersonCheckout
		}
		startTestUrPerson(t, cli, api, testUrPersonAddress, testUrPersonPassword, "yes")
		code := cli.main(t.Context(), []string{"ur", "compute", "plan", "mini", "--at-renewal"})
		if sent := api.sent(testUrComputePersonCheckout); len(sent) != 1 || sent[0].body != `{"tier":1,"at_renewal":true,"renews_tier":2}` {
			t.Fatalf("%s: sent %+v", test.name, sent)
		}
		said := out.stdout.String() + out.stderr.String()
		if (code == urExitOk) != (test.name == "made") || !strings.Contains(said, test.says) || strings.Contains(said, "may have been charged") {
			t.Errorf("%s: exit %d: %s", test.name, code, said)
		}
	}
}
