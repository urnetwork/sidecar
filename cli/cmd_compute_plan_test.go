package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// TIER-18. The daemon's catalog travels intact, including fields added
// by future brokers. A JSON read never begins checkout.
func TestUrComputePlanJson(t *testing.T) {
	stand := newTestUrComputeStand()
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	tiers.PriceList = json.RawMessage(`{"catalog_version":954,"ready":true}`)
	cli, out := testUrComputeCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "compute", "plan", "--json"}); code != urExitOk {
		t.Fatalf("plan: %d %s", code, out.stderr.String())
	}
	var result struct {
		NetworkPlan string `json:"network_plan"`
		PriceList   struct {
			CatalogVersion int64 `json:"catalog_version"`
			Ready          bool  `json:"ready"`
		} `json:"price_list"`
	}
	if err := json.Unmarshal([]byte(out.stdout.String()), &result); err != nil || result.PriceList.CatalogVersion != 954 || !result.PriceList.Ready || result.NetworkPlan != "team" {
		t.Fatalf("plan %v: %q", err, out.stdout.String())
	}
	if calls, _, _ := stand.recorded(); !slices.Equal(calls, []string{sidecar.DaemonMethodComputeTiers}) || len(out.opened) != 0 {
		t.Fatalf("read called %v", calls)
	}
}

// The first row is local. The context and output come from different
// fields, in binary units. The date is in UTC even west of UTC.
func TestUrComputePlanPricesAndExpiry(t *testing.T) {
	stand := newTestUrComputeStand()
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	tiers.PriceList = json.RawMessage(`{"catalog_version":99,"models":[{"provider":"fixture","model":"remote","context_window":1048576,"max_output":393216}],"local_model":{"label":"Release family","devices":[{"device_class":"phone","variants":["S"],"context_window":32768},{"device_class":"desktop","variants":["L"],"context_window":98304}]}}`)
	balance := stand.replies[sidecar.DaemonMethodComputeBalance][0].(*sidecar.ComputeBalance)
	date := time.Date(2027, 12, 16, 0, 0, 0, 0, time.UTC)
	balance.CreditExpireTime = &date
	enclave := sidecar.NewId()
	balance.Reserves = []*sidecar.ComputeReserve{{EnclaveId: enclave, LeftNanoUsd: 3_000_000_000, PeriodEndMs: date.UnixMilli(), Open: true}}
	cli, out := testUrComputeCli(t, stand)
	for _, args := range [][]string{{"ur", "compute", "plan", "--prices"}, {"ur", "compute", "status"}} {
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("%v: %d %s", args, code, out.stderr.String())
		}
	}
	text := out.stdout.String()
	for _, phrase := range []string{"Credits expire Dec 16, 2027", "Enclave " + enclave.String() + "  3 credits", "Storage reserve  7 of 7 credits", "Catalog 99", "Release family", "Local · free", "32K–96K", "Max output", "fixture/remote", "1M", "384K"} {
		if !strings.Contains(text, phrase) {
			t.Fatalf("missing %q in %s", phrase, text)
		}
	}
	if strings.Index(text, "fixture/remote") < strings.Index(text, "Release family") {
		t.Fatal("remote model before local")
	}
}

// A plan is free only where it is Community. One the server gave no price for says so, and
// Team's seats are the answer's.
func TestUrComputePlanPriceAndSeatsAreTheAnswers(t *testing.T) {
	stand := newTestUrComputeStand()
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	tiers.Plans = []*sidecar.ComputePlan{
		{Plan: "community", Name: "Community"},
		{Plan: "network_pro", Name: "Pro"},
		{Plan: "team", Name: "Team", MonthNanoUsd: 11_000_000_000, IncludedSeats: 4, SeatMonthNanoUsd: 7_000_000_000},
	}
	lines := func() []string {
		cli, out := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), []string{"ur", "compute", "plan"}); code != urExitOk {
			t.Fatalf("plan: %d %s", code, out.stderr.String())
		}
		return strings.Split(strings.TrimRight(out.stdout.String(), "\n"), "\n")
	}
	has := func(line string, phrases ...string) {
		t.Helper()
		for _, phrase := range phrases {
			if !strings.Contains(line, phrase) {
				t.Errorf("missing %q in %q", phrase, line)
			}
		}
	}
	rows := lines()
	has(rows[0], "Community", "Free")
	has(rows[1], "Pro", "Price not available")
	has(rows[2], "Team", "$11.00 a month", "4 seats, roles and a shared balance, $7.00 a month for each further seat")
	tiers.Plans[2].YearNanoUsd, tiers.Plans[2].SeatYearNanoUsd = 88_000_000_000, 56_000_000_000
	has(lines()[2], "Team", "$11.00 a month or $88.00 a year", "$7.00 a month or $56.00 a year for each further seat")
	tiers.Plans[2].SeatMonthNanoUsd = 0
	has(lines()[2], "4 seats, roles and a shared balance, $56.00 a year for each further seat")
	if text := strings.Join(lines(), "\n"); strings.Contains(text, "torage") {
		t.Errorf("storage the answer lacks: %q", text)
	}
	tiers.Plans[1].StorageByteCount, tiers.Plans[2].StorageByteCount = 10_000_000_000, 12_500_000_000
	has(lines()[1], "local islands, 10 GB of storage with URnetwork")
	has(lines()[2], ", 12.5 GB of storage with URnetwork for each seat")
	tiers.Plans[2].IncludedSeats, tiers.Plans[2].SeatYearNanoUsd, tiers.Plans[2].StorageByteCount = 0, 0, 0
	if row := lines()[2]; strings.Contains(strings.ToLower(row), "seat") {
		t.Errorf("seats the answer lacks: %q", row)
	}
}

// Even the old buy spelling honors a subscription's current store.
func TestUrComputePlanPreservesMarket(t *testing.T) {
	stand := newTestUrComputeStand()
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	tiers.Period = &sidecar.ComputePeriod{Tier: "mini", Market: "google_play", StoreDevice: "Dana's phone"}
	cli, out := testUrComputeCli(t, stand)
	for _, args := range [][]string{{"ur", "compute", "plan", "pro"}, {"ur", "compute", "buy", "--tier=ultra"}} {
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("%v: %d %s", args, code, out.stderr.String())
		}
	}
	if calls, _, _ := stand.recorded(); !slices.Equal(calls, []string{sidecar.DaemonMethodComputeTiers, sidecar.DaemonMethodComputeTiers}) || len(out.opened) != 0 || strings.Count(out.stdout.String(), "Change Compute Mini in Google Play on Dana's phone.\n") != 2 {
		t.Fatalf("calls %v: %q", calls, out.stdout.String())
	}
}

// Q-TIER-34. No reads for 10 GB. Show both prices, in dollars, before a 40 GB
// copy and ask for compute once if the balance cannot reserve it.
func TestUrComputeStorageEstimate(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeBalance] = []any{&sidecar.ComputeBalance{AvailableNanoUsd: 1_972_602_739}}
	cli, out := testUrComputeCli(t, stand)
	if err := urComputeStorageCheck(t.Context(), cli, "net", 10_000_000_000); err != nil || out.stdout.String() != "" {
		t.Fatalf("small: %v, %s", err, out.stdout.String())
	}
	err := urComputeStorageCheck(t.Context(), cli, "net", 40_000_000_000)
	if err == nil || !strings.Contains(err.Error(), "insufficient_quota") {
		t.Fatalf("large: %v", err)
	}
	if got := out.stdout.String(); got != "This adds about 40 GB: $1.97 set aside for retention, and $2.00 a month to store\n" {
		t.Fatalf("estimate %q", got)
	}
	calls, _, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodComputeBalance, sidecar.DaemonMethodComputeNeeded}) || !strings.Contains(string(params[1]), "storage") {
		t.Fatalf("calls: %v", calls)
	}
}

// An eligible subscription may change and charge immediately. Both
// spellings require the person's terminal, even with a signed-in daemon.
func TestUrComputePlanConfirmsExactNetworkAndRate(t *testing.T) {
	for _, args := range [][]string{{"ur", "compute", "plan", "pro"}, {"ur", "compute", "buy", "--tier=pro"}} {
		stand := newTestUrComputeStand()
		tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
		price := tiers.Review(sidecar.ComputeTierPro)
		cli, out := testUrComputeCli(t, stand)
		cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
		if code := cli.main(t.Context(), args); code == urExitOk {
			t.Fatal("changed a tier unattended")
		}
		tty := &testTty{lines: []string{"no"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), args); code == urExitOk {
			t.Fatal("changed a tier after a no")
		}
		if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeCheckout) || len(out.opened) != 0 {
			t.Fatal("attempted checkout before confirmation")
		}
		for _, expected := range []string{price.NetworkId.String(), "Compute Pro", "$" + urComputeCredits(price.MonthNanoUsd), "charged immediately"} {
			if !strings.Contains(tty.written.String(), expected) {
				t.Fatalf("missing %q in %s", expected, tty.written.String())
			}
		}
		stand.reset()
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("confirmed subscription %v", out.stderr)
		}
		calls, confirmed, params := stand.recorded()
		var sale sidecar.DaemonComputeCheckoutParams
		if len(calls) != 2 || !confirmed[1] || json.Unmarshal(params[1], &sale) != nil || sale.Review == nil || *sale.Review != *price || sale.Tier != price.Tier {
			t.Fatalf("wrong confirmed tier %+v", sale)
		}
	}
}

// TIER-18. The six plans keep their order, and a compute plan says it includes
// Pro, never "Pro" alone.
func TestUrComputePlanSaysComputePlansIncludePro(t *testing.T) {
	stand := newTestUrComputeStand()
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	tiers.Plans = []*sidecar.ComputePlan{
		{Plan: "community", Name: "Community"}, {Plan: "network_pro", Name: "Pro", MonthNanoUsd: 5 * urComputeNanoUsdPerUsd},
		{Plan: "mini", Name: "Compute Mini", Tier: "mini", MonthNanoUsd: 14_990_000_000, ComputeCredits: 5},
		{Plan: "pro", Name: "Compute Pro", Tier: "pro", MonthNanoUsd: 29_990_000_000, ComputeCredits: 15},
	}
	cli, out := testUrComputeCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "compute", "plan"}); code != urExitOk {
		t.Fatalf("plan: %d %s", code, out.stderr.String())
	}
	rows := strings.Split(strings.TrimRight(out.stdout.String(), "\n"), "\n")
	if len(rows) != len(tiers.Plans) {
		t.Fatalf("%d rows for %d plans: %q", len(rows), len(tiers.Plans), rows)
	}
	for i, plan := range tiers.Plans {
		if includes := strings.Contains(rows[i], "Includes Pro,"); !strings.HasPrefix(rows[i], "  "+plan.Name+" ") || includes != (plan.Tier != "") {
			t.Errorf("%s reads %q", plan.Name, rows[i])
		}
	}
}

// A smaller plan starts at the renewal, and one cancelled renews again, so neither the question nor the answer speaks of
// a charge today. A larger plan than a cancelled one is charged today, and both say that it renews.
func TestUrComputePlanNamesTheRenewalOfASmallerPlan(t *testing.T) {
	end := time.Date(2027, 1, 14, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		current, state, tier, asked, answered string
	}{
		{"ultra", "active", "pro", "Compute Pro starts when Compute Ultra renews on Jan 14, 2027; nothing is charged today.", "changed    Compute Pro starts when Compute Ultra renews on Jan 14, 2027\n"},
		{"ultra", "active", "ultra", "Compute Ultra renews on Jan 14, 2027; nothing is charged today.", "changed    Compute Ultra renews on Jan 14, 2027\n"},
		{"ultra", "ending", "ultra", "Compute Ultra was cancelled and renews again on Jan 14, 2027; nothing is charged today.", "changed    Compute Ultra was cancelled and renews again on Jan 14, 2027\n"},
		{"ultra", "ending", "pro", "Compute Ultra was cancelled and ends on Jan 14, 2027, and Compute Pro starts then; nothing is charged today.",
			"changed    Compute Ultra was cancelled and ends on Jan 14, 2027, and Compute Pro starts then\n"},
		{"mini", "active", "pro", "A prorated invoice may be charged immediately.", "changed    Compute Pro on Stripe, prorated; its grant lands once the invoice is paid\n"},
		{"mini", "ending", "pro", "A prorated invoice may be charged immediately. Compute Mini was cancelled, and Compute Pro renews on Jan 14, 2027.",
			"changed    Compute Pro on Stripe, prorated; its grant lands once the invoice is paid\n" +
				"renews     Compute Mini was cancelled, and Compute Pro renews on Jan 14, 2027\n"},
	} {
		stand := newTestUrComputeStand()
		tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
		tiers.Period = &sidecar.ComputePeriod{Tier: c.current, State: c.state, Market: "stripe", EndMs: end.UnixMilli()}
		stand.replies[sidecar.DaemonMethodComputeCheckout] = []any{&sidecar.ComputeCheckout{Changed: true}}
		cli, out := testUrComputeCli(t, stand)
		tty := &testTty{lines: []string{"yes"}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), []string{"ur", "compute", "plan", c.tier}); code != urExitOk {
			t.Fatalf("%s to %s: %d %s", c.current, c.tier, code, out.stderr.String())
		}
		if asked := tty.written.String(); !strings.Contains(asked, c.asked) || out.stdout.String() != c.answered {
			t.Fatalf("%s to %s asked %q and answered %q", c.current, c.tier, asked, out.stdout.String())
		}
	}
}

// A change of plan the server refuses after the person confirmed it says why and that nothing was charged, opens no
// page, and fails: the plan is on already or another member pays for it, one was just paid for on another
// page, and a card that does not pay.
func TestUrComputePlanSaysWhyAChangeIsRefused(t *testing.T) {
	for code, want := range map[string]string{
		"monthly_on":    "refused: monthly_on: the network is on this plan already, or another member pays for its plan and changes it: nothing was charged\n",
		"plan_paid":     "refused: plan_paid: a plan was just paid for on another page, so nothing more was charged; look at it with ur compute plan\n",
		"card_declined": "refused: card_declined: the card your plan renews with was declined: nothing was charged and the plan stays as it was; check the card, then run it again\n",
	} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeCheckout] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: code}}}
		cli, out := testUrComputeCli(t, stand)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if exit := cli.main(t.Context(), []string{"ur", "compute", "plan", "pro"}); exit == urExitOk {
			t.Errorf("%s: exit ok", code)
		}
		if printed := out.stderr.String(); !strings.HasSuffix(printed, want) || out.stdout.String() != "" || len(out.opened) != 0 {
			t.Errorf("%s printed %q and %q, opened %v", code, printed, out.stdout.String(), out.opened)
		}
	}
}
