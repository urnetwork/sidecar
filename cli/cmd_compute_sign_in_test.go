package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// On Community api refuses the device the spend, the charges and a statement (DESIGN-COMPUTE §14, D-CACL-9). ur then
// reads each with the person's own sign-in, one command that names the network and the query, hands the daemon the
// answer, and prints what the daemon names. --json prints the view alone, --device takes the device grant.
func TestUrComputeViewsReadWithTheCommunityOwnersSignIn(t *testing.T) {
	networkId := sidecar.NewId()
	installTestUrComputeSignIn(t, false)
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{"read":"` + command.Path + `"}` })
	for i, c := range []struct {
		method string
		code   string
		args   []string
		view   any
		path   string
		body   string
		prints string
	}{
		{
			method: sidecar.DaemonMethodComputeSpend, code: "consented_device_required", args: []string{"spend", "--by=model"},
			view: &sidecar.ComputeSpendView{By: sidecar.ComputeSpendByModel, AllTotal: &sidecar.ComputeSpendFigures{AmountNanoUsd: 3 * urComputeNanoUsdPerUsd}},
			path: "/compute/spend", body: `{"by":"model","days":"30","network":"` + networkId.String() + `"}`, prints: "$3.00",
		},
		{
			method: sidecar.DaemonMethodComputeCharges, code: "may_not_see", args: []string{"charges", "--device"},
			view: &sidecar.ComputeChargesView{NextCursor: "next"},
			path: "/compute/charges", body: `{"limit":"` + testUrComputeChargesLimit(t) + `","network":"` + networkId.String() + `"}`, prints: "--cursor=next",
		},
		{
			method: sidecar.DaemonMethodComputeStatement, code: "may_not_see", args: []string{"statement", "--month=2026-11", "--json"},
			view: &sidecar.ComputeStatementView{Month: "2026-11"},
			path: "/compute/statement", body: `{"month":"2026-11","network":"` + networkId.String() + `"}`, prints: `"2026-11"`,
		},
	} {
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeTiers] = []any{&sidecar.ComputeTiers{NetworkId: &networkId, OwnerSignIn: true}}
		stand.replies[c.method] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: c.code}}, c.view}
		cli, output := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), append([]string{"ur", "compute"}, c.args...)); code != urExitOk {
			t.Fatalf("ur compute %s exits %d: %s", c.args[0], code, output.stderr.String())
		}
		if len(*runs) != i+1 {
			t.Fatalf("ur compute %s asked for %d sign-ins, not one", c.args[0], len(*runs)-i)
		}
		run := (*runs)[i]
		if run.command.Method != "GET" || run.command.Path != c.path || string(run.command.Body) != c.body || run.device != (c.args[0] == "charges") {
			t.Errorf("ur compute %s ran %s %s %s, device %v", c.args[0], run.command.Method, run.command.Path, run.command.Body, run.device)
		}
		if run.network == nil || run.network.networkId != networkId {
			t.Errorf("ur compute %s takes a sign-in to %+v", c.args[0], run.network)
		}
		calls, _, params := stand.recorded()
		handed := &struct {
			Answer json.RawMessage `json:"answer"`
		}{}
		if len(calls) != 3 || calls[0] != c.method || calls[2] != c.method || strings.Contains(string(params[0]), "answer") ||
			json.Unmarshal(params[2], handed) != nil || string(handed.Answer) != `{"read":"`+c.path+`"}` {
			t.Errorf("ur compute %s called %v with %s", c.args[0], calls, params)
		}
		if text := output.stdout.String(); !strings.Contains(text, c.prints) || strings.Contains(text, "sign-in") {
			t.Errorf("ur compute %s printed %q", c.args[0], text)
		}
		if said := output.stderr.String(); !strings.Contains(said, "your own sign-in, for this one read") || !strings.Contains(said, "the server can't tell whose device this is") {
			t.Errorf("ur compute %s says nothing of the sign-in: %q", c.args[0], output.stderr.String())
		}
	}
}

// The refusal stands, and no sign-in is asked for, under a harness process, on a network whose log api holds, and for
// any other refusal.
func TestUrComputeViewsAskNoSignInOffCommunity(t *testing.T) {
	networkId := sidecar.NewId()
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{}` })
	for _, c := range []struct {
		name         string
		code         string
		ownerSignIn  bool
		underHarness bool
	}{
		{name: "a harness", code: "consented_device_required", ownerSignIn: true, underHarness: true},
		{name: "a log api holds", code: "consented_device_required"},
		{name: "a failure", code: "internal", ownerSignIn: true},
	} {
		installTestUrComputeSignIn(t, c.underHarness)
		for method, args := range map[string][]string{
			sidecar.DaemonMethodComputeSpend:     {"spend"},
			sidecar.DaemonMethodComputeCharges:   {"charges"},
			sidecar.DaemonMethodComputeStatement: {"statement", "--month=2026-11"},
		} {
			stand := newTestUrComputeStand()
			stand.replies[sidecar.DaemonMethodComputeTiers] = []any{&sidecar.ComputeTiers{NetworkId: &networkId, NetworkPlan: "community", OwnerSignIn: c.ownerSignIn}}
			stand.replies[method] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: c.code}}}
			cli, output := testUrComputeCli(t, stand)
			if code := cli.main(t.Context(), append([]string{"ur", "compute"}, args...)); code == urExitOk || !strings.Contains(output.stderr.String(), (&urComputeRefusalError{code: c.code}).Error()) {
				t.Errorf("%s, ur compute %s: exit %d, %q", c.name, args[0], code, output.stderr.String())
			}
		}
	}
	// a plan that cannot be read is said beside the refusal
	installTestUrComputeSignIn(t, false)
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeTiers] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: "unavailable"}}}
	stand.replies[sidecar.DaemonMethodComputeSpend] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: "consented_device_required"}}}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "compute", "spend"}); code == urExitOk ||
		!strings.Contains(output.stderr.String(), (&urComputeRefusalError{code: "consented_device_required"}).Error()) || !strings.Contains(output.stderr.String(), "plan cannot be read now") {
		t.Errorf("an unread plan: exit %d, %q", code, output.stderr.String())
	}
	if len(*runs) != 0 {
		t.Errorf("asked for %d sign-ins", len(*runs))
	}
}

// What one act's command ran with.
type testUrComputeActRun struct {
	command *sidecar.AdminCommand
	beside  http.Header
	network *urAdminNetwork
	device  bool
}

// Answers each act with answer, recording its command.
func installTestUrComputeAct(t *testing.T, answer func(command *sidecar.AdminCommand) (string, error)) *[]testUrComputeActRun {
	t.Helper()
	runs := &[]testUrComputeActRun{}
	previous := urComputeRunAct
	urComputeRunAct = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, beside http.Header, network *urAdminNetwork, device bool, sign urAdminSign) ([]byte, error) {
		if sign != nil {
			t.Errorf("%s: a compute act carries a device's statement", command.Path)
		}
		*runs = append(*runs, testUrComputeActRun{command: command, beside: beside, network: network, device: device})
		body, err := answer(command)
		return []byte(body), err
	}
	t.Cleanup(func() { urComputeRunAct = previous })
	return runs
}

// A stand whose network's log is on its own devices: api refuses its device every act, with the route's own code.
func newTestUrComputeOwnerStand(networkId sidecar.Id) *testUrComputeStand {
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeBalance][0].(*sidecar.ComputeBalance).MayBuy = false
	tiers := stand.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers)
	tiers.NetworkId, tiers.MayBuy, tiers.OwnerSignIn = &networkId, false, true
	for method, code := range map[string]string{
		sidecar.DaemonMethodComputeRedeem: "may_not_buy", sidecar.DaemonMethodComputeRefund: "role_required",
	} {
		stand.replies[method] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: code}}}
	}
	return stand
}

// Where api cannot tell the device for its owner's (DESIGN-COMPUTE §14.3, D-CACL-9), ur buys, subscribes, redeems and
// refunds with the person's own sign-in: one command that names the network and the act, once each act's own question is
// answered yes. The daemon's checkout is not asked, and a promotion code is in no command, only beside it.
func TestUrComputeActsRunWithTheOwnersSignIn(t *testing.T) {
	networkId, lotId := sidecar.NewId(), sidecar.NewId()
	id := networkId.String()
	installTestUrComputeSignIn(t, false)
	checkout := `{"url":"https://checkout.stripe.com/c/test","expire_time_ms":1797000000000}`
	asset := sidecar.ComputeInvoiceAssets()[0]
	runs := installTestUrComputeAct(t, func(command *sidecar.AdminCommand) (string, error) {
		switch command.Path {
		case "/compute/refund":
			return `{"lot_id":"` + lotId.String() + `","refunded_nano_usd":7000000000}`, nil
		case "/compute/promo/redeem":
			return `{"lot_id":"` + lotId.String() + `","credit_nano_usd":5000000000,"expire_time_ms":1797000000000}`, nil
		case "/compute/credits/crypto":
			return `{"intent_id":"synthetic","asset":"` + asset + `","quantity":5,"network":"Test","network_warning":"Test only","amount":"1","address":"synthetic-address","expires_at":"2026-12-23T00:00:00Z"}`, nil
		}
		return checkout, nil
	})
	price := newTestUrComputeStand().replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers).Review(sidecar.ComputeTierPro)
	for i, c := range []struct {
		args   []string
		path   string
		body   string
		prints string
	}{
		{args: []string{"buy", "35"}, path: "/compute/checkout", body: `{"credits":"35","network":"` + id + `"}`, prints: "https://checkout.stripe.com/c/test"},
		{args: []string{"buy", "25", "--crypto=" + asset, "--device"}, path: "/compute/credits/crypto",
			body: `{"asset":"` + asset + `","network":"` + id + `","quantity":"5"}`, prints: "synthetic-address"},
		{args: []string{"plan", "pro"}, path: "/compute/checkout", body: `{"month_nano_usd":"` + strconv.FormatInt(price.MonthNanoUsd, 10) +
			`","network":"` + id + `","network_plan":"` + price.NetworkPlan + `","tier":"pro"}`, prints: "https://checkout.stripe.com/c/test"},
		{args: []string{"refund", lotId.String()}, path: "/compute/refund", body: `{"lot_id":"` + lotId.String() + `","network":"` + id + `"}`, prints: "refunded   $7.00"},
		{args: []string{"redeem", "SYNTHETIC2026", "--device"}, path: "/compute/promo/redeem", prints: "redeemed   $5.00"},
	} {
		stand := newTestUrComputeOwnerStand(networkId)
		cli, output := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), append([]string{"ur", "compute"}, c.args...)); code != urExitOk {
			t.Fatalf("ur compute %v exits %d: %s", c.args, code, output.stderr.String())
		}
		if len(*runs) != i+1 {
			t.Fatalf("ur compute %v asked for %d sign-ins, not one", c.args, len(*runs)-i)
		}
		run := (*runs)[i]
		if run.command.Method != "POST" || run.command.Path != c.path || c.body != "" && string(run.command.Body) != c.body || run.device != slices.Contains(c.args, "--device") {
			t.Errorf("ur compute %v ran %s %s %s, device %v", c.args, run.command.Method, run.command.Path, run.command.Body, run.device)
		}
		if run.network == nil || run.network.networkId != networkId {
			t.Errorf("ur compute %v takes a sign-in to %+v", c.args, run.network)
		}
		act, err := sidecar.ParseComputeActCommand(run.command.Path, run.command.Body)
		if err != nil {
			t.Fatalf("no consent shows %s: %v", run.command.Body, err)
		}
		if c.args[0] == "redeem" {
			opened, err := act.OpenRedemption(run.beside.Get(sidecar.ComputePromoOpeningHeader))
			if err != nil || string(opened) != `{"code":"SYNTHETIC2026"}` || strings.Contains(string(run.command.Body), "SYNTHETIC") {
				t.Errorf("the redemption opens as %s from %s: %v", opened, run.command.Body, err)
			}
		} else if len(run.beside) != 0 {
			t.Errorf("ur compute %v sent %v beside its command", c.args, run.beside)
		}
		if calls, _, _ := stand.recorded(); slices.Contains(calls, sidecar.DaemonMethodComputeCheckout) || slices.Contains(calls, sidecar.DaemonMethodComputeInvoice) {
			t.Errorf("ur compute %v also asked the daemon: %v", c.args, calls)
		}
		if text := output.stdout.String(); !strings.Contains(text, c.prints) || strings.Contains(text, "sign-in") || !strings.Contains(output.stderr.String(), "your own sign-in, for this one act") {
			t.Errorf("ur compute %v printed %q and %q", c.args, text, output.stderr.String())
		}
	}
}

// No sign-in is asked for an act a person did not confirm, under a harness process, or on a network whose log api holds,
// where the refusal stands; and a refused or lost act says so and prints no success. A plan whose answer was lost may have
// been changed and charged, which ur says.
func TestUrComputeActsRefuse(t *testing.T) {
	networkId, lotId := sidecar.NewId(), sidecar.NewId()
	var answered error
	runs := installTestUrComputeAct(t, func(command *sidecar.AdminCommand) (string, error) { return "", answered })
	acts := [][]string{{"buy", "35"}, {"plan", "pro"}, {"redeem", "SYNTHETIC2026"}, {"refund", lotId.String()}}
	refuse := func(name string, args []string, stand *testUrComputeStand, tty func() (urTty, error), says string) {
		t.Helper()
		cli, output := testUrComputeCli(t, stand)
		if tty != nil {
			cli.openTty = tty
		}
		code := cli.main(t.Context(), append([]string{"ur", "compute"}, args...))
		if code == urExitOk || !strings.Contains(output.stderr.String(), says) || strings.Contains(output.stdout.String(), "…") || len(output.opened) != 0 {
			t.Errorf("%s, ur compute %v: exit %d, %q", name, args, code, output.stderr.String())
		}
	}
	for _, args := range acts {
		installTestUrComputeSignIn(t, true)
		refuse("a harness", args, newTestUrComputeOwnerStand(networkId), nil, "refused: ")
		installTestUrComputeSignIn(t, false)
		hosted := newTestUrComputeOwnerStand(networkId)
		hosted.replies[sidecar.DaemonMethodComputeTiers][0].(*sidecar.ComputeTiers).OwnerSignIn = false
		refuse("a log api holds", args, hosted, nil, "refused: ")
		if args[0] != "buy" {
			refuse("a no", args, newTestUrComputeOwnerStand(networkId), func() (urTty, error) { return &testTty{lines: []string{"no"}}, nil }, "")
			refuse("no terminal", args, newTestUrComputeOwnerStand(networkId), func() (urTty, error) { return nil, errUrNoTty }, "")
		}
	}
	closed := newTestUrComputeOwnerStand(networkId)
	closed.replies[sidecar.DaemonMethodComputeBalance][0].(*sidecar.ComputeBalance).SalesOpen = false
	refuse("closed sales", acts[0], closed, nil, "refused: Credit isn't on sale right now.")
	if len(*runs) != 0 {
		t.Fatalf("asked for %d sign-ins", len(*runs))
	}
	signedIn := &urAdminNetworkMismatchError{signedIn: lotId, network: &urAdminNetwork{networkId: networkId}}
	for _, c := range []struct {
		answered error
		says     string
	}{
		{answered: signedIn, says: "nothing was done: you signed in to the network " + lotId.String()},
		{answered: &urcliHttpError{Status: 403, Code: "credential_refused"}, says: "signed in as the owner of this device's network; nothing was done"},
		{answered: &urcliHttpError{Status: 403, Code: "access_denied"}, says: "access_denied"},
		{answered: &urcliHttpError{Status: 409, Code: "plan_changed"}, says: "nothing was charged"},
	} {
		answered = c.answered
		for _, args := range acts {
			refuse(c.says, args, newTestUrComputeOwnerStand(networkId), nil, c.says)
		}
	}
	for _, lost := range []error{fmt.Errorf("lost: %w", &urcliHttpError{Status: 503}), fmt.Errorf("%w 3 times: %w", errUrcliAnswerLost, errors.New("reset"))} {
		answered = lost
		for _, args := range acts {
			says := "look at `ur compute status` before you run it again"
			if args[0] == "plan" {
				says = "the card may have been charged: run `ur compute plan` to see it before you try again"
			}
			refuse(lost.Error(), args, newTestUrComputeOwnerStand(networkId), nil, says)
		}
	}
}

func installTestUrComputeSignIn(t *testing.T, underHarness bool) {
	t.Helper()
	previous := urComputeSignInUnderHarness
	urComputeSignInUnderHarness = func(ctx context.Context, cli *urCli) (bool, error) { return underHarness, nil }
	t.Cleanup(func() { urComputeSignInUnderHarness = previous })
}

func testUrComputeChargesLimit(t *testing.T) string {
	t.Helper()
	limit, err := json.Marshal(sidecar.DefaultComputeClientSettings().ChargesPageRowCount)
	if err != nil {
		t.Fatal(err)
	}
	return string(limit)
}
