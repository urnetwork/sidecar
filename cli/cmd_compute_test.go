package cli

// ur compute (cmd_compute.go, cmd_compute_methods.go; BAL-M12-18): each row of §15.1 parsed into its method and
// params, the acts on money and codes confirmed on /dev/tty and sent as Confirm calls, redemption refused under a
// harness at the daemon, the spend view by agent for the recent days alone, a budget raise filed and waited on, and each
// refusal code printed with its fix; on a stand-in daemon's compute methods, no goldens on disk.

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A stand-in daemon's compute methods: what each was sent, confirmed or not, and what each answers.
type testUrComputeStand struct {
	stateLock sync.Mutex
	calls     []string
	confirmed []bool
	params    []json.RawMessage
	// by method, the reply to each call in turn, the last again once they run out
	replies map[string][]any
	// whether the daemon reads the caller as under a harness
	underHarness bool
}

// The methods ur compute calls, Confirm where the root's are.
var testUrComputeConfirmMethods = []string{sidecar.DaemonMethodComputeRedeem, sidecar.DaemonMethodComputeReserve, sidecar.DaemonMethodComputeRequest, sidecar.DaemonMethodComputeRefund, sidecar.DaemonMethodComputeAnswerOverrun}

func (self *testUrComputeStand) methods() []*sidecar.DaemonMethod {
	methods := []*sidecar.DaemonMethod{}
	for _, name := range []string{
		"compute.auto_renew.set", urEnclaveReserveResolve, urEnclaveSummaryMethod, sidecar.DaemonMethodComputeBalance, sidecar.DaemonMethodComputeTiers, sidecar.DaemonMethodComputeInvoice, sidecar.DaemonMethodComputeCheckout,
		sidecar.DaemonMethodComputeRedeem, sidecar.DaemonMethodComputePaygo, sidecar.DaemonMethodComputeReserve, sidecar.DaemonMethodComputeRequest, sidecar.DaemonMethodComputeNotNow, sidecar.DaemonMethodComputeNeeded,
		sidecar.DaemonMethodComputeCharges, sidecar.DaemonMethodComputeStatement, sidecar.DaemonMethodComputeSpend,
		sidecar.DaemonMethodComputeOverruns, sidecar.DaemonMethodComputeAnswerOverrun,
		sidecar.DaemonMethodComputeRefund, sidecar.DaemonMethodComputeBudgets, sidecar.DaemonMethodComputeBudgetRaise,
	} {
		methods = append(methods, &sidecar.DaemonMethod{
			Name:    name,
			Confirm: name == "compute.auto_renew.set" || slices.Contains(testUrComputeConfirmMethods, name),
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.calls = append(self.calls, name)
				self.confirmed = append(self.confirmed, call.Confirmed)
				self.params = append(self.params, append(json.RawMessage{}, call.Params...))
				replies := self.replies[name]
				if len(replies) == 0 {
					return map[string]any{}, nil
				}
				reply := replies[0]
				if 1 < len(replies) {
					self.replies[name] = replies[1:]
				}
				if err, refused := reply.(error); refused {
					return nil, err
				}
				return reply, nil
			},
		})
	}
	return urComputeGuardMethods(methods)
}

func (self *testUrComputeStand) recorded() ([]string, []bool, []json.RawMessage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls), slices.Clone(self.confirmed), slices.Clone(self.params)
}

func (self *testUrComputeStand) reset() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls, self.confirmed, self.params = nil, nil, nil
}

// A stand-in whose balance lets this person buy, with open sales, and whose other methods answer typical replies.
func newTestUrComputeStand() *testUrComputeStand {
	lotId := sidecar.NewId()
	network := sidecar.NewId()
	plans := []*sidecar.ComputePlan{}
	for _, product := range sidecar.ComputeStoreProducts(nil) {
		plans = append(plans, &sidecar.ComputePlan{Plan: product.Tier.String(), Tier: product.Tier.String(), Name: product.Tier.Name(), MonthNanoUsd: product.PriceNanoUsd})
	}
	return &testUrComputeStand{replies: map[string][]any{
		sidecar.DaemonMethodComputeBalance: {&sidecar.ComputeBalance{
			AvailableNanoUsd: 10 * urComputeNanoUsdPerUsd, HeldNanoUsd: 2_345_000_000, BalanceNanoUsd: 12_345_000_000,
			State: sidecar.ComputeAccountStateActive, MayBuy: true, SalesOpen: true,
			StorageReserve: &sidecar.ComputeStorageReserve{AmountNanoUsd: 7_000_000_000, TargetNanoUsd: 7_000_000_000, Funded: true},
		}},
		sidecar.DaemonMethodComputeTiers:    {&sidecar.ComputeTiers{NetworkId: &network, Plans: plans, MayBuy: true, SalesOpen: true, CreditOpen: true, NetworkPlan: "team", PriceList: json.RawMessage(`{"catalog_version":42,"models":[{"model":"test","context_window":262144,"max_output":131072}]}`)}},
		sidecar.DaemonMethodComputePaygo:    {&sidecar.ComputePaygo{State: "on", BlockNanoUsd: 5_000_000_000, PeriodBlocksNanoUsd: 15_000_000_000}},
		sidecar.DaemonMethodComputeInvoice:  {&sidecar.ComputeInvoice{Asset: "btc", Quantity: 2, IntentId: "synthetic", Network: "Bitcoin", NetworkWarning: "Bitcoin only", Address: "example", Amount: "0.01", ExpiresAt: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)}},
		sidecar.DaemonMethodComputeCheckout: {&sidecar.ComputeCheckout{Url: "https://checkout.example/c/test", ExpireTime: time.Date(2026, 11, 25, 13, 0, 0, 0, time.UTC)}},
		sidecar.DaemonMethodComputeRedeem:   {&sidecar.ComputeRedemption{LotId: lotId, CreditNanoUsd: 5 * urComputeNanoUsdPerUsd, ExpireTime: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}},
		sidecar.DaemonMethodComputeRefund:   {&sidecar.ComputeRefund{LotId: lotId, RefundedNanoUsd: 7 * urComputeNanoUsdPerUsd}},
	}}
}

// A ur over a stand-in daemon serving stand's methods, a terminal answering yes, and the browser opened recorded.
func testUrComputeCli(t *testing.T, stand *testUrComputeStand) (*urCli, *testUrComputeOutput) {
	t.Helper()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range stand.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	output := &testUrComputeOutput{stdout: stdout, stderr: stderr}
	// the pages it opens are kept there, and never in the state of whoever runs the tests
	state := t.TempDir()
	cli.stateDirectory = func(string) (string, error) { return state, nil }
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes", "yes"}}, nil }
	opened := urComputeOpenBrowser
	urComputeOpenBrowser = func(url string) error {
		output.opened = append(output.opened, url)
		return nil
	}
	// the stand-in daemon hosts no Sidecar whose runs could be the caller's ancestors: the stand says
	underHarness := urComputeUnderHarness
	urComputeUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool { return stand.underHarness }
	t.Cleanup(func() {
		urComputeOpenBrowser = opened
		urComputeUnderHarness = underHarness
	})
	return cli, output
}

type testUrComputeOutput struct {
	stdout interface{ String() string }
	stderr interface{ String() string }
	opened []string
}

// Each row of §15.1's compute commands goes to its method with its params, the acts on money and codes confirmed.
func TestUrComputeParsesEachRow(t *testing.T) {
	stand := newTestUrComputeStand()
	cli, output := testUrComputeCli(t, stand)
	lotId := sidecar.NewId()
	type row struct {
		args      []string
		methods   []string
		confirmed bool
		// the last call's params, as JSON object fields
		params map[string]any
	}
	rows := []row{
		{args: []string{"status"}, methods: []string{sidecar.DaemonMethodComputeBalance}, params: map[string]any{}},
		{args: []string{"status", "--network=net-a"}, methods: []string{sidecar.DaemonMethodComputeBalance}, params: map[string]any{"network": "net-a"}},
		{
			args:    []string{"buy", "25"},
			methods: []string{sidecar.DaemonMethodComputeBalance, sidecar.DaemonMethodComputeTiers, sidecar.DaemonMethodComputeCheckout},
			params:  map[string]any{"credits": float64(25)},
		},
		{
			args: []string{"buy", "10", "--crypto", "btc"}, methods: []string{sidecar.DaemonMethodComputeBalance, sidecar.DaemonMethodComputeTiers, sidecar.DaemonMethodComputeInvoice}, params: map[string]any{"usd": float64(10), "asset": "btc"},
		},
		{
			// the page that buy 10 opened may be paid by now, which the balance says
			args: []string{"buy", "--tier=pro"}, confirmed: true,
			methods: []string{sidecar.DaemonMethodComputeTiers, sidecar.DaemonMethodComputeBalance, sidecar.DaemonMethodComputeCheckout},
			params:  map[string]any{"tier": float64(sidecar.ComputeTierPro)},
		},
		{args: []string{"redeem", "Spring2026Code"}, methods: []string{sidecar.DaemonMethodComputeRedeem}, confirmed: true, params: map[string]any{"code": "Spring2026Code"}},
		{args: []string{"plan", "--prices"}, methods: []string{sidecar.DaemonMethodComputeTiers}},
		{args: []string{"plan", "ultra"}, confirmed: true, methods: []string{sidecar.DaemonMethodComputeTiers, sidecar.DaemonMethodComputeBalance, sidecar.DaemonMethodComputeCheckout}, params: map[string]any{"tier": float64(sidecar.ComputeTierUltra)}},
		{args: []string{"paygo"}, methods: []string{sidecar.DaemonMethodComputePaygo}},
		{args: []string{"charges", "--cursor=page-2"}, methods: []string{sidecar.DaemonMethodComputeCharges}, params: map[string]any{"cursor": "page-2"}},
		{args: []string{"statement", "--month=2026-11"}, methods: []string{sidecar.DaemonMethodComputeStatement}, params: map[string]any{"month": "2026-11"}},
		{args: []string{"refund", lotId.String()}, methods: []string{sidecar.DaemonMethodComputeRefund}, confirmed: true, params: map[string]any{"lot_id": lotId.String()}},
		{args: []string{"spend", "--by=model"}, methods: []string{sidecar.DaemonMethodComputeSpend}, params: map[string]any{"by": "model"}},
	}
	for _, r := range rows {
		stand.reset()
		args := append([]string{"ur", "compute"}, r.args...)
		if code := cli.main(context.Background(), args); code != urExitOk {
			t.Errorf("%v: exit %d, %s", r.args, code, output.stderr.String())
			continue
		}
		calls, confirmed, params := stand.recorded()
		if !slices.Equal(calls, r.methods) {
			t.Errorf("%v called %v, want %v", r.args, calls, r.methods)
			continue
		}
		if confirmed[len(confirmed)-1] != r.confirmed {
			t.Errorf("%v confirmed %v", r.args, confirmed)
		}
		sent := map[string]any{}
		if err := json.Unmarshal(params[len(params)-1], &sent); err != nil {
			t.Fatal(err)
		}
		for key, value := range r.params {
			if sent[key] != value {
				t.Errorf("%v sent %s %v, want %v (all %v)", r.args, key, sent[key], value, sent)
			}
		}
	}
	if !strings.Contains(output.stdout.String(), "10 compute credits") || !strings.Contains(output.stdout.String(), "Bitcoin only") {
		t.Error("missing the reviewed credit amount or transfer warning")
	}
	// buy printed and opened Checkout's url
	if !slices.Contains(output.opened, "https://checkout.example/c/test") || !strings.Contains(output.stdout.String(), "checkout   https://checkout.example/c/test") {
		t.Errorf("opened %v, printed:\n%s", output.opened, output.stdout.String())
	}
	if !strings.Contains(output.stdout.String(), "Manage on the web  "+urPresenceOrigin+"/app/account/compute") {
		t.Errorf("missing signed-in setup link, printed %s", output.stdout.String())
	}
	// Status and the list carry their own live amounts and limits.
	if !strings.Contains(output.stdout.String(), "Storage reserve  7") || !strings.Contains(output.stdout.String(), "256K") || !strings.Contains(output.stdout.String(), "128K") || !strings.Contains(output.stdout.String(), "balance    $12.35") {
		t.Errorf("status printed:\n%s", output.stdout.String())
	}
}

// Status says what was used since when: the plan's renewal or the last 30 days, and nothing where the server or the
// person's role gives no period.
func TestUrComputeStatusSaysWhatWasUsed(t *testing.T) {
	stand := newTestUrComputeStand()
	cli, output := testUrComputeCli(t, stand)
	start := time.Date(2026, time.December, 14, 0, 0, 0, 0, time.UTC)
	for _, r := range []struct {
		period *sidecar.ComputeSpendPeriod
		want   string
	}{
		{period: &sidecar.ComputeSpendPeriod{StartTime: start, Plan: true, UsedNanoUsd: 3_100_000_000, SetAsideNanoUsd: 4_320_000_000},
			want: "used       $3.10 since the plan renewed on Dec 14, with $4.32 set aside now\n"},
		{period: &sidecar.ComputeSpendPeriod{StartTime: start}, want: "used       $0.00 in the last 30 days, since Dec 14, with $0.00 set aside now\n"},
		{},
	} {
		stand.reset()
		before := len(output.stdout.String())
		stand.replies[sidecar.DaemonMethodComputeBalance] = []any{&sidecar.ComputeBalance{State: sidecar.ComputeAccountStateActive, Period: r.period}}
		if code := cli.main(context.Background(), []string{"ur", "compute", "status"}); code != urExitOk {
			t.Fatalf("status ended with %d: %s", code, output.stderr.String())
		}
		printed := output.stdout.String()[before:]
		if r.want == "" && strings.Contains(printed, "used  ") || !strings.Contains(printed, r.want) {
			t.Errorf("want %q, printed:\n%s", r.want, printed)
		}
	}
}

// The storage the plan includes is the first line, before the balance, and there is none without it.
func TestUrComputeStatusBeginsWithTheIncludedStorage(t *testing.T) {
	stand := newTestUrComputeStand()
	cli, output := testUrComputeCli(t, stand)
	for _, r := range []struct {
		storage *sidecar.ComputeIncludedStorage
		want    string
	}{
		{storage: &sidecar.ComputeIncludedStorage{IncludedByteCount: 10_000_000_000, HeldByteCount: 3_200_000_000, MonthNanoUsd: 500_000_000},
			want: "storage    3.2 GB of 10 GB included, used before the balance\nbalance    "},
		{storage: &sidecar.ComputeIncludedStorage{IncludedByteCount: 30_000_000_000, MonthNanoUsd: 1_500_000_000},
			want: "storage    0 GB of 30 GB included, used before the balance\nbalance    "},
		{storage: &sidecar.ComputeIncludedStorage{IncludedByteCount: 10_000_000_000, HeldByteCount: 12_000_000_000, MonthNanoUsd: 500_000_000},
			want: "storage    12 GB of 10 GB included, used before the balance\nbalance    "},
		{want: "balance    "},
	} {
		stand.reset()
		before := len(output.stdout.String())
		stand.replies[sidecar.DaemonMethodComputeBalance] = []any{&sidecar.ComputeBalance{State: sidecar.ComputeAccountStateActive, Storage: r.storage}}
		if code := cli.main(context.Background(), []string{"ur", "compute", "status"}); code != urExitOk {
			t.Fatalf("status ended with %d: %s", code, output.stderr.String())
		}
		if printed := output.stdout.String()[before:]; !strings.HasPrefix(printed, r.want) {
			t.Errorf("want %q first, printed:\n%s", r.want, printed)
		}
	}
}

// Where the network has no Sidecar, and api lets none in outside the preview (TestConnectSaysThatANetworkIsNotInThePreviewYet),
// status prints nothing of a balance or a storage.
func TestUrComputeStatusSaysNothingWithoutASidecar(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeBalance] = []any{sidecar.ErrSidecarNoIdentity}
	cli, output := testUrComputeCli(t, stand)
	for _, args := range [][]string{{"ur", "compute", "status"}, {"ur", "compute", "status", "--json"}} {
		if code := cli.main(context.Background(), args); code == urExitOk || output.stdout.String() != "" {
			t.Errorf("%v ended with %d and printed %q", args, code, output.stdout.String())
		}
	}
}

// Older daemons still accept confirmed changes and renewal at checkout.
// Every old change spelling must fail before the CLI sends any request.
func TestUrComputeRefusesLegacyRenewalBeforeDispatch(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.replies["compute.auto_renew.set"] = []any{&sidecar.ComputeAutoRenew{}}
	cli, output := testUrComputeCli(t, stand)
	for _, args := range [][]string{
		{"buy", "10", "--auto-renew=threshold"},
		{"buy", "25", "--auto-renew=monthly"},
		{"auto-renew", "threshold", "--below=5", "--pack=20", "--month-limit=200.50"},
		{"auto-renew", "monthly", "25"},
		{"auto-renew", "off", "threshold"},
		{"auto-renew", "off", "monthly"},
	} {
		stand.reset()
		if code := cli.main(context.Background(), append([]string{"ur", "compute"}, args...)); code == urExitOk {
			t.Errorf("accepted %v", args)
		}
		if calls, _, _ := stand.recorded(); len(calls) != 0 || len(output.opened) != 0 {
			t.Errorf("%v sent %v or opened checkout", args, calls)
		}
	}
}

// Words outside a row's form refuse as they parse, before anything is sent: credits that are no count or off §48.7's $5
// steps (TIER-5's $12, $0 and $505), an amount past
// the cent, a period missing from a raise, an unknown dimension.
func TestUrComputeRefusesBadArgumentsBeforeSending(t *testing.T) {
	stand := newTestUrComputeStand()
	cli, _ := testUrComputeCli(t, stand)
	for _, args := range [][]string{
		{"buy", "ten"},
		{"buy", "12"},
		{"buy", "0"},
		{"buy", "505"},
		{"buy", "--monthly=50"},
		{"buy", "--tier=unknown"},
		{"buy", "25", "--auto-renew=monthly"},
		{"auto-renew", "threshold", "--below=5.001"},
		{"auto-renew", "monthly", "0"},
		{"budget", "raise", sidecar.NewId().String()},
		{"spend", "--by=day"},
		{"refund", "not-a-lot"},
		{"redeem", "has spaces"},
	} {
		stand.reset()
		if code := cli.main(context.Background(), append([]string{"ur", "compute"}, args...)); code == urExitOk {
			t.Errorf("%v: exit ok", args)
		}
		if calls, _, _ := stand.recorded(); slices.ContainsFunc(calls, func(call string) bool { return call != sidecar.DaemonMethodComputeBalance }) {
			t.Errorf("%v sent %v", args, calls)
		}
	}
}

// A code is never redeemed by a caller with a harness process among its ancestors: the daemon refuses it before the
// redeem method runs, however the call was confirmed.
func TestUrComputeRedeemRefusedUnderAHarness(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.underHarness = true
	guard := urComputeUnderHarness
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "redeem", "Spring2026Code"}); code == urExitOk {
		t.Fatal("redeemed under a harness")
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Errorf("the redeem method ran: %v", calls)
	}
	if !strings.Contains(output.stderr.String(), "only a person redeems") {
		t.Errorf("stderr: %s", output.stderr.String())
	}
	// the guard is the daemon's: a caller it cannot name is refused too
	if !guard(context.Background(), &sidecar.DaemonCall{}) {
		t.Error("a caller with no pid passed the harness check")
	}
}

// Nor does one refund a purchase, though it confirms the call: the daemon refuses it before the refund runs.
func TestUrComputeRefundRefusedUnderAHarness(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.underHarness = true
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "refund", sidecar.NewId().String()}); code == urExitOk {
		t.Fatal("refunded under a harness")
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Errorf("the refund method ran: %v", calls)
	}
	if !strings.Contains(output.stderr.String(), errUrComputeRefundUnderHarness.Error()) {
		t.Errorf("stderr: %s", output.stderr.String())
	}
}

// Nor does one read or answer a provider's question: the refusal says it is a person's to decide (OVR-9).
func TestUrComputeProvidersRefusedUnderAHarness(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.underHarness = true
	cli, output := testUrComputeCli(t, stand)
	for _, args := range [][]string{{}, {"keep", "saygm"}, {"stop", "saygm"}, {"resume", "saygm"}} {
		if code := cli.main(context.Background(), append([]string{"ur", "compute", "providers"}, args...)); code == urExitOk {
			t.Errorf("ur compute providers %v ran under a harness", args)
		}
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Errorf("the provider methods ran: %v", calls)
	}
	if count := strings.Count(output.stderr.String(), "never under a harness process"); count != 4 {
		t.Errorf("%d of 4 refusals name the rule: %s", count, output.stderr.String())
	}
}

// Redemption asks on /dev/tty: with no terminal or on a no nothing is sent; on a yes one confirmed call. The code taken
// from the terminal with - never stands in argv, and the question shows only its last characters.
func TestUrComputeRedeemNeedsTheTerminal(t *testing.T) {
	stand := newTestUrComputeStand()
	cli, _ := testUrComputeCli(t, stand)
	args := []string{"ur", "compute", "redeem", "Spring2026Code"}
	cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	if code := cli.main(context.Background(), args); code == urExitOk {
		t.Fatal("redeemed with no terminal")
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"no"}}, nil }
	if code := cli.main(context.Background(), args); code == urExitOk {
		t.Fatal("redeemed on a no")
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Fatalf("unconfirmed, it sent %v", calls)
	}
	tty := &testTty{lines: []string{"Spring2026Code", "yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "compute", "redeem", "-"}); code != urExitOk {
		t.Fatal("not redeemed on a yes")
	}
	calls, confirmed, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodComputeRedeem}) || !confirmed[0] || !strings.Contains(string(params[0]), "Spring2026Code") {
		t.Errorf("sent %v %v %s", calls, confirmed, params)
	}
	if question := tty.written.String(); strings.Contains(question, "Spring2026Code") || !strings.Contains(question, "…Code") {
		t.Errorf("the terminal showed %q", question)
	}
}

// By agent the view gives each agent's recent days alone, since no lifetime total keeps an agent (Q-BAL-10); by model each
// row's total since the first charge beside its recent days, and its cached share of the recent days' input. A name no
// signed source vouches for prints between the untrusted-data markers.
func TestUrComputeSpendByAgentOnlyForRecentDays(t *testing.T) {
	stand := newTestUrComputeStand()
	agentId := sidecar.NewId()
	days := func(amounts ...int64) []*sidecar.ComputeSpendFigures {
		figures := []*sidecar.ComputeSpendFigures{}
		for _, amount := range amounts {
			figures = append(figures, &sidecar.ComputeSpendFigures{AmountNanoUsd: amount})
		}
		return figures
	}
	window := []string{}
	for day := time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC); len(window) < 30; day = day.AddDate(0, 0, 1) {
		window = append(window, day.Format("2006-01-02"))
	}
	view := func(by sidecar.ComputeSpendBy, name *sidecar.ComputeDisplayName, rowTotal *sidecar.ComputeSpendFigures) *sidecar.ComputeSpendView {
		return &sidecar.ComputeSpendView{
			By: by, Days: window,
			WindowStart: time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC), WindowEnd: time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC),
			FirstChargeDay: "2026-10-02", UpdateTime: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC),
			AllTotal: &sidecar.ComputeSpendFigures{AmountNanoUsd: 40 * urComputeNanoUsdPerUsd}, AllDays: days(urComputeNanoUsdPerUsd, 2*urComputeNanoUsdPerUsd),
			Lines: []*sidecar.ComputeSpendViewLine{{
				Service: sidecar.ComputeServiceInference, Kind: sidecar.ComputeChargeKindInference,
				Total: &sidecar.ComputeSpendFigures{AmountNanoUsd: 40 * urComputeNanoUsdPerUsd, RefundedNanoUsd: urComputeNanoUsdPerUsd},
				Days:  days(urComputeNanoUsdPerUsd, 2*urComputeNanoUsdPerUsd),
				Rows:  []*sidecar.ComputeSpendViewRow{{Name: name, Row: &sidecar.ComputeSpendRow{AgentId: &agentId, Total: rowTotal, Days: days(3*urComputeNanoUsdPerUsd/2, 0)}}},
			}},
		}
	}
	marked := &sidecar.ComputeDisplayName{Text: "nightly-builder", Trust: sidecar.ComputeNameMarked, Writer: "a member's laptop"}
	byModelView := view(sidecar.ComputeSpendByModel, &sidecar.ComputeDisplayName{Text: "chutes-qwen3.8-27b-tee-high", Trust: sidecar.ComputeNamePlain}, &sidecar.ComputeSpendFigures{AmountNanoUsd: 39 * urComputeNanoUsdPerUsd, Units: sidecar.ComputeUnits{InputTokens: 9000, CachedTokens: 900, CacheWriteTokens: 110}})
	byModelDays := byModelView.Lines[0].Rows[0].Row.Days
	byModelDays[0].Units = sidecar.ComputeUnits{InputTokens: 400, CachedTokens: 210}
	byModelDays[1].Units = sidecar.ComputeUnits{InputTokens: 600, CachedTokens: 600}
	stand.replies[sidecar.DaemonMethodComputeSpend] = []any{view(sidecar.ComputeSpendByAgent, marked, nil), byModelView}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "spend", "--by=agent"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	byAgent := output.stdout.String()
	agentLines := []string{}
	for _, line := range strings.Split(byAgent, "\n") {
		if strings.Contains(line, "in the 30 days") && strings.HasPrefix(line, "  ") {
			agentLines = append(agentLines, line)
		}
	}
	if !strings.Contains(byAgent, "\n  nightly-builder  $1.50 in the 30 days\n") || strings.Contains(byAgent, sidecar.ComputeUntrustedBegin) {
		t.Errorf("by agent printed:\n%s", byAgent)
	}
	for _, line := range agentLines {
		if strings.Contains(line, "in all") {
			t.Errorf("an agent's row carries a total: %q", line)
		}
	}
	// the service's own line keeps its total and its refunds, and the window says UTC
	if !strings.Contains(byAgent, "$40.00 after $1.00 refunded in all, $3.00 in the 30 days") || !strings.Contains(byAgent, "2026-10-27 to 2026-11-25 UTC") {
		t.Errorf("by agent printed:\n%s", byAgent)
	}
	before := len(byAgent)
	if code := cli.main(context.Background(), []string{"ur", "compute", "spend", "--by=model"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	if byModel := output.stdout.String()[before:]; !strings.Contains(byModel, "Cached 81.00% (810 of 1000 input tokens) in the 30 days") || !strings.Contains(byModel, "Cache writes  110 tokens") || !strings.Contains(byModel, "  chutes-qwen3.8-27b-tee-high  $39.00 in all, $1.50 in the 30 days") {
		t.Errorf("by model printed:\n%s", byModel)
	}
}

// A statement shows an inference row's cache writes on a line of their own, as the spend does, and no other kind's
// (DESIGN-COMPUTE §50.11).
func TestUrComputeStatementShowsCacheWritesOnTheirOwnLine(t *testing.T) {
	stand := newTestUrComputeStand()
	row := func(kind sidecar.ComputeChargeKind, model string, units sidecar.ComputeUnits) *sidecar.ComputeStatementViewRow {
		none := &sidecar.ComputeDisplayName{}
		return &sidecar.ComputeStatementViewRow{
			Names: &sidecar.ComputeRowNames{Sidecar: none, Member: none, Agent: none, Enclave: none, Provider: none,
				Model: &sidecar.ComputeDisplayName{Text: model, Trust: sidecar.ComputeNamePlain}},
			Row: &sidecar.ComputeStatementRow{Day: "2026-11-24", Kind: kind, AmountNanoUsd: 2 * urComputeNanoUsdPerUsd, Count: 10, Units: units},
		}
	}
	stand.replies[sidecar.DaemonMethodComputeStatement] = []any{&sidecar.ComputeStatementView{Month: "2026-11", Rows: []*sidecar.ComputeStatementViewRow{
		row(sidecar.ComputeChargeKindInference, "engy-fixture-off", sidecar.ComputeUnits{InputTokens: 1000, CachedTokens: 810, CacheWriteTokens: 110}),
		row(sidecar.ComputeChargeKindEnclaveRun, "", sidecar.ComputeUnits{}),
	}}}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "statement", "--month=2026-11"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	writes := []string{}
	for _, line := range strings.Split(output.stdout.String(), "\n") {
		if strings.Contains(line, "Cache writes") {
			writes = append(writes, line)
		}
	}
	if !slices.Equal(writes, []string{"    Cache writes  110 tokens"}) {
		t.Errorf("the statement printed:\n%s", output.stdout.String())
	}
}

func TestUrComputeSpendShowsTheThirtyDayResult(t *testing.T) {
	stand := newTestUrComputeStand()
	start := time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)
	days := make([]string, 30)
	figures := make([]*sidecar.ComputeSpendFigures, len(days))
	for i := range days {
		days[i] = start.AddDate(0, 0, i).Format(time.DateOnly)
		figures[i] = &sidecar.ComputeSpendFigures{}
	}
	figures[0].AmountNanoUsd = 5 * urComputeNanoUsdPerUsd
	figures[29].AmountNanoUsd = 2 * urComputeNanoUsdPerUsd
	total := &sidecar.ComputeSpendFigures{AmountNanoUsd: 40 * urComputeNanoUsdPerUsd}
	stand.replies[sidecar.DaemonMethodComputeSpend] = []any{&sidecar.ComputeSpendView{
		By: sidecar.ComputeSpendByMember, Days: days, WindowStart: start, WindowEnd: start.AddDate(0, 0, len(days)),
		FirstChargeDay: "2026-10-02", UpdateTime: start.AddDate(0, 0, 29), HeldNanoUsd: urComputeNanoUsdPerUsd,
		AllTotal: total, AllDays: figures,
	}}
	cli, output := testUrComputeCli(t, stand)
	network := sidecar.NewId().String()
	args := []string{"ur", "compute", "spend", "--by=member", "--network=" + network}
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	text := output.stdout.String()
	if !strings.Contains(text, "30 days    2026-10-26 to 2026-11-24 UTC") ||
		!strings.Contains(text, "$40.00 in all, $7.00 in the 30 days, $1.00 held apart") {
		t.Fatalf("the CLI lost the earlier day or lifetime total:\n%s", text)
	}
	if code := cli.main(t.Context(), append(args, "--json")); code != urExitOk {
		t.Fatalf("JSON exit %d: %s", code, output.stderr.String())
	}
	var view sidecar.ComputeSpendView
	if err := json.Unmarshal([]byte(output.stdout.String()[len(text):]), &view); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(view.Days, days) || view.By != sidecar.ComputeSpendByMember || !view.WindowEnd.Equal(start.AddDate(0, 0, 30)) ||
		view.AllTotal == nil || view.AllTotal.AmountNanoUsd != total.AmountNanoUsd {
		t.Fatal("the JSON command lost the returned window, grouping or lifetime total")
	}
	calls, confirmed, params := stand.recorded()
	if len(calls) != 2 {
		t.Fatalf("got %d daemon calls, want two", len(calls))
	}
	for i, method := range calls {
		var wire map[string]string
		if err := json.Unmarshal(params[i], &wire); err != nil {
			t.Fatal(err)
		}
		if method != sidecar.DaemonMethodComputeSpend || confirmed[i] || len(wire) != 2 || wire["by"] != "member" || wire["network"] != network {
			t.Fatal("the CLI changed the daemon contract")
		}
	}
}

// A direct call's charge prints whole, with the budget it ran past, by how much, and the models served and declared
// (QD-1678, §44.8), and no charge says URnetwork covered any of it. One within its reservation names only another model
// that served, and an ordinary one says nothing more.
func TestUrComputeChargesSayWhatRanPastTheBudget(t *testing.T) {
	stand := newTestUrComputeStand()
	start := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	name := &sidecar.ComputeDisplayName{Text: "engy-glm-5.2", Trust: sidecar.ComputeNamePlain}
	names := &sidecar.ComputeRowNames{Model: name, Provider: name}
	agentId := sidecar.NewId()
	helped := &sidecar.ComputeRowNames{Model: name, Provider: name, Agent: &sidecar.ComputeDisplayName{Text: "build-helper", Trust: sidecar.ComputeNamePlain}}
	stand.replies[sidecar.DaemonMethodComputeCharges] = []any{&sidecar.ComputeChargesView{Charges: []*sidecar.ComputeChargeViewRow{
		{Names: helped, Charge: &sidecar.ComputeChargeRow{ChargeId: sidecar.NewId(), Kind: sidecar.ComputeChargeKindInference, SidecarId: sidecar.NewId(),
			AgentId: &agentId, CatalogId: "saygm-deepseek-r2", DeclaredId: "saygm-deepseek-v4.1-flash", BindingBudget: "agent_day",
			Provider: 3, AmountNanoUsd: 2_000_000_000, OverrunNanoUsd: 1_950_000_000, StartTime: start}},
		{Names: names, Charge: &sidecar.ComputeChargeRow{ChargeId: sidecar.NewId(), Kind: sidecar.ComputeChargeKindInference, SidecarId: sidecar.NewId(),
			CatalogId: "engy-glm-5.2", Provider: 2, AmountNanoUsd: 2_400_000_000, OverrunNanoUsd: 2_150_000_000, StartTime: start}},
		{Names: names, Charge: &sidecar.ComputeChargeRow{ChargeId: sidecar.NewId(), Kind: sidecar.ComputeChargeKindInference, SidecarId: sidecar.NewId(),
			CatalogId: "other", DeclaredId: "engy-glm-5.2", Provider: 2, AmountNanoUsd: 30_000_000, StartTime: start}},
		{Names: names, Charge: &sidecar.ComputeChargeRow{ChargeId: sidecar.NewId(), Kind: sidecar.ComputeChargeKindInference, SidecarId: sidecar.NewId(),
			CatalogId: "engy-glm-5.2", Provider: 2, AmountNanoUsd: 20_000_000, StartTime: start.Add(-time.Minute)}},
	}}}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "charges"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	printed := output.stdout.String()
	for _, line := range []string{
		"  SayGM charged $2.00: $1.95 past build-helper's daily budget. It served deepseek-r2, not deepseek-v4.1-flash.\n",
		"  Engy charged $2.40: $2.15 past its budget.\n",
		"  Engy charged $0.03. It served another model, not glm-5.2.\n",
	} {
		if strings.Count(printed, line) != 1 {
			t.Errorf("the charges lack %q", line)
		}
	}
	if strings.Count(printed, " charged $") != 3 || strings.Contains(printed, "URnetwork covered") {
		t.Errorf("charges printed:\n%s", printed)
	}
}

// The CLI names the exact limit, without guessing for an older charge.
func TestUrComputeBindingBudget(t *testing.T) {
	cli, output := testUrComputeCli(t, newTestUrComputeStand())
	agent := &sidecar.ComputeDisplayName{Text: "builder", Trust: sidecar.ComputeNamePlain}
	printUrComputeBindingBudget(cli, "agent_day", agent, 1_950_000_000)
	printUrComputeBindingBudget(cli, "ceiling_day", nil, 150_000_000)
	printUrComputeBindingBudget(cli, "", agent, 1)
	if got := output.stdout.String(); got != "  $1.95 past builder's budget (daily)\n  $0.15 past device ceiling (daily)\n" {
		t.Fatalf("binding budget %q", got)
	}
}

// A raise files kind 21, prints the approval to decide, asks again each interval while it is pending, and ends once the
// approved raise reached the broker; the current amount comes from the device's budgets, and with none to raise from
// nothing is filed.
func TestUrComputeBudgetRaiseFilesKind21AndWaits(t *testing.T) {
	stand := newTestUrComputeStand()
	approvalId := sidecar.NewId()
	stand.replies[sidecar.DaemonMethodComputeBudgetRaise] = []any{
		&sidecar.ComputeBudgetRaiseResult{Outcome: sidecar.ComputeBudgetRaisePending, ApprovalId: &approvalId},
		&sidecar.ComputeBudgetRaiseResult{Outcome: sidecar.ComputeBudgetRaisePending, ApprovalId: &approvalId},
		&sidecar.ComputeBudgetRaiseResult{Outcome: sidecar.ComputeBudgetRaiseDone},
	}
	cli, output := testUrComputeCli(t, stand)
	agentId := sidecar.NewId()
	args := []string{"ur", "compute", "budget", "raise", agentId.String(), "--day=12.50"}
	left := int64(urComputeNanoUsdPerUsd)
	stand.replies[sidecar.DaemonMethodComputeBudgets] = []any{
		// no budget of that agent, one at the amount asked already: nothing is filed for either
		[]*sidecar.ComputeBudgetRow{},
		[]*sidecar.ComputeBudgetRow{{Subject: "agent", SubjectId: agentId, Period: "day", CapNanoUsd: 12_500_000_000, LeftNanoUsd: &left}},
		// nor for a grant this device doesn't list
		[]*sidecar.ComputeBudgetRow{{Subject: "grant", SubjectId: sidecar.NewId(), Period: "day", CapNanoUsd: 5 * urComputeNanoUsdPerUsd, LeftNanoUsd: &left}},
		[]*sidecar.ComputeBudgetRow{
			{Subject: "ceiling", SubjectId: sidecar.NewId(), Period: "day", CapNanoUsd: 50 * urComputeNanoUsdPerUsd, LeftNanoUsd: &left},
			{Subject: "agent", SubjectId: sidecar.NewId(), Period: "day", CapNanoUsd: 2 * urComputeNanoUsdPerUsd, LeftNanoUsd: &left},
			{Subject: "agent", SubjectId: agentId, Period: "day", CapNanoUsd: 5 * urComputeNanoUsdPerUsd, LeftNanoUsd: &left},
			{Subject: "agent", SubjectId: agentId, Period: "month", CapNanoUsd: 50 * urComputeNanoUsdPerUsd, LeftNanoUsd: &left},
		},
	}
	for range 2 {
		if code := cli.main(context.Background(), args); code == urExitOk {
			t.Fatal("raised with no budget to raise from")
		}
	}
	if code := cli.main(context.Background(), []string{"ur", "compute", "budget", "raise", "--grant=" + sidecar.NewId().String(), "--day=12.50"}); code == urExitOk {
		t.Fatal("raised the budget of a grant the device does not list")
	}
	if text := output.stderr.String(); strings.Count(text, "Nothing was asked") != 3 {
		t.Errorf("refused with %q", text)
	}
	if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeBudgetRaise) {
		t.Fatalf("filed: %v", calls)
	}
	stand.reset()
	waits := 0
	wait := urComputeWait
	urComputeWait = func(ctx context.Context, timeout time.Duration) error {
		waits += 1
		return nil
	}
	defer func() { urComputeWait = wait }()
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, params := stand.recorded()
	if len(calls) != 4 || calls[0] != sidecar.DaemonMethodComputeBudgets || calls[1] != sidecar.DaemonMethodComputeBudgetRaise || confirmed[1] || waits != 2 {
		t.Fatalf("called %v, confirmed %v, waited %d", calls, confirmed, waits)
	}
	asked := &sidecar.DaemonComputeBudgetsParams{}
	if err := json.Unmarshal(params[0], asked); err != nil || asked.Agent != agentId.String() {
		t.Fatalf("asked for %+v: %v", asked, err)
	}
	sent := &sidecar.DaemonComputeBudgetRaiseParams{}
	if err := json.Unmarshal(params[1], sent); err != nil {
		t.Fatal(err)
	}
	if sent.AgentId == nil || *sent.AgentId != agentId || sent.Period != "day" || sent.AmountNanoUsd != 12_500_000_000 || sent.CurrentNanoUsd != 5*urComputeNanoUsdPerUsd {
		t.Errorf("filed %+v", sent)
	}
	// the polls ask about the approval the first answer named, whose denial then ends the command
	if sent.ApprovalId != nil {
		t.Errorf("the first ask names approval %s", sent.ApprovalId)
	}
	for _, body := range params[2:] {
		poll := &sidecar.DaemonComputeBudgetRaiseParams{}
		if err := json.Unmarshal(body, poll); err != nil || poll.ApprovalId == nil || *poll.ApprovalId != approvalId {
			t.Errorf("polled %s: %v", body, err)
		}
	}
	text := output.stdout.String()
	if strings.Count(text, "approval pending: run ur approve "+approvalId.String()) != 1 || !strings.Contains(text, "raised     the agent's day budget from $5.00 to $12.50") {
		t.Errorf("printed:\n%s", text)
	}
}

// A raise whose end isn't known yet says so, neither raised nor refused, and asks nothing further by itself.
func TestUrComputeBudgetRaiseSaysWhatIsNotKnown(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeBudgetRaise] = []any{&sidecar.ComputeBudgetRaiseResult{Outcome: sidecar.ComputeBudgetRaiseUncertain}}
	cli, output := testUrComputeCli(t, stand)
	agentId := sidecar.NewId()
	left := int64(urComputeNanoUsdPerUsd)
	stand.replies[sidecar.DaemonMethodComputeBudgets] = []any{
		[]*sidecar.ComputeBudgetRow{{Subject: "agent", SubjectId: agentId, Period: "day", CapNanoUsd: 5 * urComputeNanoUsdPerUsd, LeftNanoUsd: &left}},
	}
	code := cli.main(context.Background(), []string{"ur", "compute", "budget", "raise", agentId.String(), "--day=12.50"})
	calls, _, _ := stand.recorded()
	if text := output.stderr.String(); code == urExitOk || !slices.Equal(calls, []string{sidecar.DaemonMethodComputeBudgets, sidecar.DaemonMethodComputeBudgetRaise}) || !strings.Contains(text, "it isn't known yet whether the limit was raised") || output.stdout.String() != "" {
		t.Fatalf("exit %d after %d calls: %q, %q", code, len(calls), text, output.stdout.String())
	}
}

// A gateway grant's budget is raised by the id the listing gives it, from the amount listed. No listing named a grant
// once, so every such raise ended with nothing filed.
func TestUrComputeBudgetRaiseOfAGrant(t *testing.T) {
	stand := newTestUrComputeStand()
	grantId := sidecar.NewId()
	stand.replies[sidecar.DaemonMethodComputeBudgets] = []any{[]*sidecar.ComputeBudgetRow{
		{Subject: "agent", SubjectId: sidecar.NewId(), Period: "day", CapNanoUsd: 7 * urComputeNanoUsdPerUsd},
		{Subject: "grant", SubjectId: grantId, Period: "day", CapNanoUsd: 5 * urComputeNanoUsdPerUsd},
	}}
	stand.replies[sidecar.DaemonMethodComputeBudgetRaise] = []any{&sidecar.ComputeBudgetRaiseResult{Outcome: sidecar.ComputeBudgetRaiseDone}}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "budget", "raise", "--grant=" + grantId.String(), "--day=8"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	_, _, params := stand.recorded()
	sent := &sidecar.DaemonComputeBudgetRaiseParams{}
	if len(params) != 2 || json.Unmarshal(params[1], sent) != nil || sent.GrantId == nil || *sent.GrantId != grantId || sent.AgentId != nil ||
		sent.AmountNanoUsd != 8*urComputeNanoUsdPerUsd || sent.CurrentNanoUsd != 5*urComputeNanoUsdPerUsd {
		t.Fatalf("filed %+v in %d calls", sent, len(params))
	}
	if text := output.stdout.String(); !strings.Contains(text, "raised     the grant's day budget from $5.00 to $8.00") {
		t.Errorf("printed:\n%s", text)
	}
}

// ur compute budget prints each budget the device holds with its name, cap and room, or the rows as JSON.
func TestUrComputeBudgetPrintsTheDevicesBudgets(t *testing.T) {
	stand := newTestUrComputeStand()
	device, agent, grant := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	ceilingLeft, agentLeft, grantLeft := 45*urComputeNanoUsdPerUsd, int64(0), 12*urComputeNanoUsdPerUsd
	stand.replies[sidecar.DaemonMethodComputeBudgets] = []any{[]*sidecar.ComputeBudgetRow{
		{Subject: "ceiling", SubjectId: device, Period: "day", CapNanoUsd: 50 * urComputeNanoUsdPerUsd, LeftNanoUsd: &ceilingLeft},
		{Subject: "agent", SubjectId: agent, Name: "inbox", Period: "day", CapNanoUsd: 5 * urComputeNanoUsdPerUsd, LeftNanoUsd: &agentLeft},
		{Subject: "grant", SubjectId: grant, Name: "codex, agent builder", Period: "month", CapNanoUsd: 50 * urComputeNanoUsdPerUsd, LeftNanoUsd: &grantLeft},
	}}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "budget"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	want := fmt.Sprintf("this device and all its agents: $50.00 a day, $45.00 left\nagent %s (inbox): $5.00 a day, $0.00 left\n"+
		"grant %s (codex, agent builder): $50.00 a month, $12.00 left\n", agent, grant)
	if got := output.stdout.String(); got != want {
		t.Fatalf("printed:\n%s\nwant:\n%s", got, want)
	}
	cli, output = testUrComputeCli(t, stand)
	rows := []*sidecar.ComputeBudgetRow{}
	if code := cli.main(context.Background(), []string{"ur", "compute", "budget", "--json"}); code != urExitOk ||
		json.Unmarshal([]byte(output.stdout.String()), &rows) != nil || len(rows) != 3 || rows[1].SubjectId != agent || rows[1].LeftNanoUsd == nil || *rows[1].LeftNanoUsd != 0 {
		t.Fatalf("exit %d, rows %+v: %s", code, rows, output.stdout.String())
	}
}

// Each refusal of the server prints as what to do about it, never with a message or its code; a code that has no words
// prints alone; and buy refuses before Checkout where this person may not buy or sales are closed.
func TestUrComputePrintsRefusalCodes(t *testing.T) {
	for _, c := range []struct {
		code string
		fix  string
	}{
		{code: "may_not_see", fix: "your role can't see the network's charges and spending"},
		{code: "consented_device_required", fix: "only on a device of your own"},
		{code: "not_built", fix: "URnetwork's servers don't take this request."},
		{code: "something_new", fix: "something_new"},
	} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeSpend] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: c.code}}}
		cli, output := testUrComputeCli(t, stand)
		if code := cli.main(context.Background(), []string{"ur", "compute", "spend"}); code == urExitOk {
			t.Errorf("%s: exit ok", c.code)
		}
		if text := output.stderr.String(); !strings.Contains(text, "refused: ") || !strings.Contains(text, c.fix) || c.code != c.fix && strings.Contains(text, c.code) {
			t.Errorf("%s printed %q", c.code, text)
		}
	}
	for _, c := range []struct {
		balance *sidecar.ComputeBalance
		code    string
		fix     string
	}{
		{balance: &sidecar.ComputeBalance{MayBuy: false, SalesOpen: true}, code: "may_not_buy", fix: "Only an Owner or a Billing admin can add credit."},
		{balance: &sidecar.ComputeBalance{MayBuy: true, SalesOpen: false}, code: "sales_closed", fix: "Credit isn't on sale right now."},
	} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeBalance] = []any{c.balance}
		cli, output := testUrComputeCli(t, stand)
		if code := cli.main(context.Background(), []string{"ur", "compute", "buy", "25"}); code == urExitOk {
			t.Errorf("%s: bought", c.code)
		}
		if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeCheckout) {
			t.Errorf("%s: opened checkout", c.code)
		}
		if !strings.Contains(output.stderr.String(), "refused: "+c.fix) || len(output.opened) != 0 {
			t.Errorf("%s printed %q, opened %v", c.code, output.stderr.String(), output.opened)
		}
	}
}

// An amount credits are not sold in is refused naming the $5 steps and the $500 limit, $0 among them, before the balance
// is read or a checkout opens (TIER-5).
func TestUrComputeBuyRefusesAmountsNotSold(t *testing.T) {
	for _, c := range []struct {
		usd  string
		want string
	}{
		{usd: "12", want: "$12: credits are bought in $5 steps, from $5 to $500"},
		{usd: "0", want: "$0: credits are bought in $5 steps, from $5 to $500"},
		{usd: "505", want: "$505: credits are bought in $5 steps, from $5 to $500"},
		{usd: "five", want: `"five" is no count of credits`},
	} {
		stand := newTestUrComputeStand()
		cli, output := testUrComputeCli(t, stand)
		if code := cli.main(context.Background(), []string{"ur", "compute", "buy", c.usd}); code == urExitOk {
			t.Errorf("bought %s", c.usd)
		}
		if calls, _, _ := stand.recorded(); len(calls) != 0 || len(output.opened) != 0 {
			t.Errorf("%s: called %v, opened %v", c.usd, calls, output.opened)
		}
		if text := output.stderr.String(); !strings.Contains(text, c.want) {
			t.Errorf("%s printed %q, want %q", c.usd, text, c.want)
		}
	}
}

// A device that answers no list of budgets fails ur compute budget and prints none, never an empty list that reads as no
// budget at all.
func TestUrComputeBudgetListRefusesAnAnswerOutOfShape(t *testing.T) {
	stand := newTestUrComputeStand()
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "budget", "ls"}); code == urExitOk {
		t.Fatal("listed budgets the device never answered")
	}
	if text := output.stderr.String(); !strings.Contains(text, sidecar.DaemonMethodComputeBudgets+" answered out of shape") || output.stdout.String() != "" {
		t.Errorf("stderr: %s, stdout: %s", text, output.stdout.String())
	}
}

// ur compute budget says of each budget whose it is, its limit and what is left of it, and only asks for them.
func TestUrComputeBudgetListSaysWhatIsLeft(t *testing.T) {
	stand := newTestUrComputeStand()
	agentId, left, none := sidecar.NewId(), int64(2_250_000_000), int64(0)
	raisedUntil := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	budgets := []*sidecar.ComputeBudgetRow{
		{Subject: sidecar.ComputeBudgetNameAgent, SubjectId: agentId, Period: "day", CapNanoUsd: 10 * urComputeNanoUsdPerUsd, LeftNanoUsd: &left, RaisedUntilMs: raisedUntil.UnixMilli()},
		{Subject: sidecar.ComputeBudgetNameCeiling, Period: "month", CapNanoUsd: 50 * urComputeNanoUsdPerUsd, LeftNanoUsd: &none},
		// only the server counts it, so what is left isn't known here and isn't said as nothing
		{Subject: sidecar.ComputeBudgetNameNetwork, Period: "month", CapNanoUsd: 200 * urComputeNanoUsdPerUsd},
	}
	stand.replies[sidecar.DaemonMethodComputeBudgets] = []any{budgets, budgets}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "compute", "budget", "ls"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	want := "agent " + agentId.String() + ": $10.00 a day, $2.25 left, raised until 2026-12-27T06:00:00Z\n" +
		"this device and all its agents: $50.00 a month, $0.00 left\n" +
		"the whole network: $200.00 a month\n"
	if text := output.stdout.String(); text != want {
		t.Errorf("printed %q, want %q", text, want)
	}
	if code := cli.main(context.Background(), []string{"ur", "compute", "budget", "ls", "--json"}); code != urExitOk {
		t.Fatalf("--json: exit %d: %s", code, output.stderr.String())
	}
	printed := []*sidecar.ComputeBudgetRow{}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(output.stdout.String(), want)), &printed); err != nil || !reflect.DeepEqual(printed, budgets) {
		t.Errorf("--json printed %q: %v", output.stdout.String(), err)
	}
	if calls, _, _ := stand.recorded(); !slices.Equal(calls, []string{sidecar.DaemonMethodComputeBudgets, sidecar.DaemonMethodComputeBudgets}) {
		t.Errorf("called %q", calls)
	}
}

// A provider choice is confirmed on the terminal, refers to the revision
// just displayed and cannot be inspected or changed by a harness caller.
func TestUrComputeProviderChoice(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeOverruns] = []any{&sidecar.ComputeOverrunsView{CanAnswer: true, Providers: []*sidecar.ComputeProviderStatus{{Provider: "saygm", State: "paused", Open: true, Revision: 7}}}}
	cli, output := testUrComputeCli(t, stand)
	args := []string{"ur", "compute", "providers", "keep", "saygm", "--network=net-a"}
	if code := cli.main(context.Background(), args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	calls, confirmed, params := stand.recorded()
	if !slices.Equal(calls, []string{sidecar.DaemonMethodComputeOverruns, sidecar.DaemonMethodComputeAnswerOverrun}) || !slices.Equal(confirmed, []bool{false, true}) {
		t.Fatalf("calls %v confirmed %v", calls, confirmed)
	}
	var choice sidecar.DaemonComputeOverrunParams
	if err := json.Unmarshal(params[1], &choice); err != nil || choice.Provider != "saygm" || choice.Answer != "keep" || choice.Network != "net-a" || choice.Revision != 7 {
		t.Fatalf("choice %s: %v", params[1], err)
	}
	stand.reset()
	stand.underHarness = true
	if code := cli.main(context.Background(), args); code == urExitOk {
		t.Fatal("a harness answered")
	}
	if calls, _, _ := stand.recorded(); len(calls) > 0 {
		t.Fatalf("the harness reached %v", calls)
	}
}

// ur daemon serves each compute method once, on its call's network, redemption, auto-renew's change and refunds as
// Confirm methods; a target that hosts no Sidecar serves none; and ur native-host relays none of them (QD-1253).
func TestUrDaemonServesTheComputeMethodsOnce(t *testing.T) {
	methods := urDaemonMethods("default", &urDaemonNetwork{}, osKeyStoreKeyFile, nil)
	for _, name := range []string{
		sidecar.DaemonMethodComputeBalance, sidecar.DaemonMethodComputeLow, sidecar.DaemonMethodComputeTiers, sidecar.DaemonMethodComputeInvoice,
		sidecar.DaemonMethodComputeCheckout, sidecar.DaemonMethodComputeRedeem, sidecar.DaemonMethodComputePaygo,
		sidecar.DaemonMethodComputeReserve, sidecar.DaemonMethodComputeRequest, sidecar.DaemonMethodComputeNotNow, sidecar.DaemonMethodComputeNeeded, sidecar.DaemonMethodComputeCharges, sidecar.DaemonMethodComputeStatement,
		sidecar.DaemonMethodComputeOverruns, sidecar.DaemonMethodComputeAnswerOverrun,
		sidecar.DaemonMethodComputeSpend, sidecar.DaemonMethodComputeRefund, sidecar.DaemonMethodComputeBudgets, sidecar.DaemonMethodComputeBudgetRaise,
	} {
		served := 0
		for _, method := range methods {
			if method.Name != name {
				continue
			}
			served += 1
			if method.Confirm != slices.Contains(testUrComputeConfirmMethods, name) || !method.Network {
				t.Errorf("%s: Confirm %t, Network %t", name, method.Confirm, method.Network)
			}
		}
		if served != 1 {
			t.Errorf("%s is served %d times", name, served)
		}
		if slices.Contains(nativeHostRelayedMethods, name) {
			t.Errorf("ur native-host relays %s", name)
		}
	}
	if len(urComputeMethods(&testUrDaemonTarget{})) != 0 {
		t.Error("a target with no Sidecars serves the compute methods")
	}
}

// The ordinary charge line keeps its amount. Personal usage is separate.
func TestSpendViewShowsPlanRowsUnpriced(t *testing.T) {
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeSpend] = []any{&sidecar.ComputeSpendView{By: sidecar.ComputeSpendByModel,
		AllTotal: &sidecar.ComputeSpendFigures{AmountNanoUsd: urComputeNanoUsdPerUsd},
		Plans:    []*sidecar.PlanUsage{{Plan: "grok", Model: "grok-x", DayCount: 30, Recent: sidecar.PlanUsageCount{Calls: 1, Tokens: 11}, AllTime: sidecar.PlanUsageCount{Calls: 3, Tokens: 39}}}}}
	cli, out := testUrComputeCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "compute", "spend", "--by=model"}); code != urExitOk {
		t.Fatalf("%d %s", code, out.stderr)
	}
	charges, plans, ok := strings.Cut(out.stdout.String(), "Personal plans")
	if !ok || !strings.Contains(charges, "$1.00") || strings.Contains(plans, "$") || !strings.Contains(plans, "grok-x  last 30 days 1 call, 11 tokens  all time 3 calls, 39 tokens") {
		t.Fatalf("spend %q", out.stdout)
	}
}

// A Stop decision must print each destination and every model that would stop
// on the terminal, and carry exactly the displayed route revision.
func TestUrComputeProviderStopPreview(t *testing.T) {
	stand := newTestUrComputeStand()
	target := "engy"
	preview := &sidecar.ComputeProviderStopPreview{PolicyRevision: strings.Repeat("b", 64),
		Models: []string{"saygm-glm-5.2-high", "saygm-glm-5.2-low"},
		Moves:  []sidecar.ComputeProviderMove{{Model: "saygm-glm-5.2-high", Destination: &target}, {Model: "saygm-glm-5.2-low"}},
	}
	provider := &sidecar.ComputeProviderStatus{Provider: "saygm", State: "paused", Revision: 8, Open: true, StopPreview: preview}
	stand.replies[sidecar.DaemonMethodComputeOverruns] = []any{&sidecar.ComputeOverrunsView{CanAnswer: true, Providers: []*sidecar.ComputeProviderStatus{provider}, VerifiedHardware: []string{"chutes"}}}
	cli, output := testUrComputeCli(t, stand)
	tty := &testTty{lines: []string{"yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	args := []string{"ur", "compute", "providers", "stop", "saygm"}
	if code := cli.main(t.Context(), args); code != urExitOk {
		t.Fatalf("exit %d: %s", code, output.stderr.String())
	}
	prompt := tty.written.String()
	if !strings.Contains(prompt, "saygm-glm-5.2-high moves to engy\nsaygm-glm-5.2-low stops\nStop using SayGM") {
		t.Fatalf("preview %q", prompt)
	}
	calls, confirmed, params := stand.recorded()
	var posted sidecar.DaemonComputeOverrunParams
	if len(calls) != 2 || !confirmed[1] || json.Unmarshal(params[1], &posted) != nil || posted.PolicyRevision != preview.PolicyRevision || posted.Revision != 8 || posted.Answer != "stop" {
		t.Fatalf("posted %+v, calls %v", posted, calls)
	}
	stand.reset()
	provider.StopPreview = nil
	cli.openTty = func() (urTty, error) { t.Fatal("asked for a stop without a complete preview"); return nil, nil }
	if code := cli.main(t.Context(), args); code == urExitOk {
		t.Fatal("stopped without the impact")
	}
	if calls, _, _ := stand.recorded(); len(calls) != 1 {
		t.Fatalf("a missing preview reached %v", calls)
	}
}

// A paired daemon can never change the reviewed quantity or attach
// private payment credentials to a printable invoice.
func TestUrComputeInvoiceRequiresReviewedQuote(t *testing.T) {
	for _, extra := range []string{`"quantity":1`, `"quantity":2,"refund_code":"private"`, `"quantity":2,"status_token":"private"`} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeInvoice] = []any{json.RawMessage(`{"intent_id":"synthetic","asset":"btc","network":"Bitcoin","network_warning":"Bitcoin only","amount":"0.01","address":"example","expires_at":"2027-01-15T00:00:00Z",` + extra + "}")}
		cli, output := testUrComputeCli(t, stand)
		code := cli.main(t.Context(), []string{"ur", "compute", "buy", "10", "--crypto", "btc"})
		if code == urExitOk || strings.Contains(output.stdout.String(), "example") || strings.Contains(output.stdout.String()+output.stderr.String(), "private") || len(output.opened) != 0 {
			t.Fatal("accepted or printed an unreviewed invoice")
		}
	}
}
