package main

import (
	"context"
	"encoding/json"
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
		stand.replies[sidecar.DaemonMethodComputeTiers] = []any{&sidecar.ComputeTiers{NetworkId: &networkId, NetworkPlan: urComputePlanCommunity}}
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
		if !strings.Contains(output.stderr.String(), "your own sign-in, for this one read") {
			t.Errorf("ur compute %s says nothing of the sign-in: %q", c.args[0], output.stderr.String())
		}
	}
}

// The refusal stands, and no sign-in is asked for, under a harness process, on a network that keeps a plan, and for any
// other refusal.
func TestUrComputeViewsAskNoSignInOffCommunity(t *testing.T) {
	networkId := sidecar.NewId()
	runs := installTestUrAdminRun(t, func(command *sidecar.AdminCommand) string { return `{}` })
	for _, c := range []struct {
		name         string
		code         string
		plan         string
		underHarness bool
	}{
		{name: "a harness", code: "consented_device_required", plan: urComputePlanCommunity, underHarness: true},
		{name: "a plan", code: "consented_device_required", plan: "network_pro"},
		{name: "a failure", code: "internal", plan: urComputePlanCommunity},
	} {
		installTestUrComputeSignIn(t, c.underHarness)
		stand := newTestUrComputeStand()
		stand.replies[sidecar.DaemonMethodComputeTiers] = []any{&sidecar.ComputeTiers{NetworkId: &networkId, NetworkPlan: c.plan}}
		stand.replies[sidecar.DaemonMethodComputeSpend] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: c.code}}}
		cli, output := testUrComputeCli(t, stand)
		if code := cli.main(t.Context(), []string{"ur", "compute", "spend"}); code == urExitOk || !strings.Contains(output.stderr.String(), "refused: "+c.code) {
			t.Errorf("%s: exit %d, %q", c.name, code, output.stderr.String())
		}
	}
	// a plan that cannot be read is said beside the refusal
	installTestUrComputeSignIn(t, false)
	stand := newTestUrComputeStand()
	stand.replies[sidecar.DaemonMethodComputeTiers] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: "unavailable"}}}
	stand.replies[sidecar.DaemonMethodComputeSpend] = []any{&sidecar.DaemonComputeRefusalReply{Refusal: &sidecar.DaemonComputeRefusal{Code: "consented_device_required"}}}
	cli, output := testUrComputeCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "compute", "spend"}); code == urExitOk ||
		!strings.Contains(output.stderr.String(), "refused: consented_device_required") || !strings.Contains(output.stderr.String(), "plan cannot be read now") {
		t.Errorf("an unread plan: exit %d, %q", code, output.stderr.String())
	}
	if len(*runs) != 0 {
		t.Errorf("asked for %d sign-ins", len(*runs))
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
