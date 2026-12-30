// Test ur plan through its registered command, using a local daemon and
// the same fixture disclosure that the signed policy tests render.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Install a real policy reader and replace the two company-facing methods
// with a recording stand-in. A fake never navigates to a provider.
func testUrPlanCli(t *testing.T, answers ...string) (*urCli, *testTty, *testUrDisclosureStand, func() string) {
	t.Helper()
	stand := newTestUrDisclosureStand(t, &testUrDisclosureSource{policy: testUrDisclosurePolicy(t)})
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := stand.methods()
		methods = append(methods, &sidecar.DaemonMethod{Name: sidecar.DaemonMethodPlanList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			stand.record(sidecar.DaemonMethodPlanList, call)
			if stand.plans != nil {
				return stand.plans, nil
			}
			return []*sidecar.PlanView{{Id: "grok", Account: "Person", Exit: "device", State: sidecar.ConnectionStateLimited, Limit: &sidecar.PlanLimit{Plan: "grok", ResetAtMs: 5000}, Harnesses: []string{"codex"}}}, nil
		}})
		for _, name := range []string{sidecar.DaemonMethodPlanConnect, sidecar.DaemonMethodPlanDisconnect, sidecar.DaemonMethodPlanWait, sidecar.DaemonMethodPlanBackground, sidecar.DaemonMethodPlanRetry} {
			methods = append(methods, &sidecar.DaemonMethod{Name: name, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				stand.record(name, call)
				if stand.planErr != nil {
					return nil, stand.planErr
				}
				return struct{}{}, nil
			}})
		}
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, out, stderr := newTestUrCli(daemon.socketPath)
	tty := &testTty{lines: answers}
	if len(answers) > 0 {
		cli.openTty = func() (urTty, error) { return tty, nil }
	}
	return cli, tty, stand, func() string { return out.String() + stderr.String() }
}

// A Google AI plan and any other are no plans of ur's: no question, no notice and no call.
func TestPlanConnectTakesItsTwoPlansAlone(t *testing.T) {
	cli, tty, stand, output := testUrPlanCli(t, "yes", "I understand", "yes", "yes")
	for _, args := range [][]string{{"connect", "google"}, {"connect", "claude"}, {"disconnect", "google"}, {"background", "claude", "on"}, {"replace", "grok"}} {
		if code := cli.main(t.Context(), append([]string{"ur", "plan"}, args...)); code == urExitOk {
			t.Errorf("%v: exit ok, %s", args, output())
		}
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 || tty.written.String() != "" {
		t.Errorf("asked %q, called %v", tty.written.String(), calls)
	}
}

// Each change of a login is asked on the terminal and sent as the person said, with what it does to runs nobody started
// and to the plan's limit in the question.
func TestPlanChangesAreAsked(t *testing.T) {
	for _, test := range []struct {
		args         []string
		method, says string
		on           bool
	}{
		{args: []string{"background", "chatgpt", "on"}, method: sidecar.DaemonMethodPlanBackground, says: "while you're away? They count toward its limit.", on: true},
		{args: []string{"background", "chatgpt", "off"}, method: sidecar.DaemonMethodPlanBackground, says: "Stop using your chatgpt plan"},
		{args: []string{"wait", "grok", "on"}, method: sidecar.DaemonMethodPlanWait, says: "Always wait", on: true},
		{args: []string{"wait", "grok", "off"}, method: sidecar.DaemonMethodPlanWait, says: "Ask each time"},
		{args: []string{"retry", "chatgpt"}, method: sidecar.DaemonMethodPlanRetry, says: "again now?"},
		{args: []string{"disconnect", "grok"}, method: sidecar.DaemonMethodPlanDisconnect, says: "Disconnect grok on this device?"},
	} {
		for _, answer := range []string{"no", "yes"} {
			cli, tty, stand, output := testUrPlanCli(t, answer)
			code := cli.main(t.Context(), append([]string{"ur", "plan"}, test.args...))
			calls, params, confirmed := stand.recorded()
			if !strings.Contains(tty.written.String(), test.says) || (code == urExitOk) != (answer == "yes") || (len(calls) == 1) != (answer == "yes") {
				t.Fatalf("%v answered %s: exit %d, asked %q, called %v, %s", test.args, answer, code, tty.written.String(), calls, output())
			}
			if answer == "no" {
				continue
			}
			var request sidecar.DaemonPlanParams
			if calls[0] != test.method || !confirmed[0] || json.Unmarshal(params[0], &request) != nil || request.On != test.on || request.Id != test.args[1] {
				t.Fatalf("%v sent %v %+v", test.args, calls, request)
			}
		}
	}
}

// The list says what a plan is waiting for: a limit with no reset time says when it is tried again, a plan nobody signed
// in to says so, and none at all is said too.
func TestPlanLsWords(t *testing.T) {
	cli, _, stand, output := testUrPlanCli(t)
	stand.plans = []*sidecar.PlanView{
		{Id: "chatgpt", Account: "Person", Exit: "device", State: sidecar.ConnectionStateLimited, Limit: &sidecar.PlanLimit{Plan: "chatgpt", RetryAtMs: 5000}, Background: true, Harnesses: []string{}},
		{Id: "grok", State: sidecar.PlanStateNone, Harnesses: []string{}},
	}
	if code := cli.main(t.Context(), []string{"ur", "plan", "ls"}); code != urExitOk {
		t.Fatalf("exit %d", code)
	}
	for _, words := range []string{"no reset time given, tried again at 1970-01-01T00:00:05Z", "used for runs nobody started", "grok  not connected"} {
		if !strings.Contains(output(), words) {
			t.Errorf("%q does not say %q", output(), words)
		}
	}
	stand.plans = []*sidecar.PlanView{}
	if code := cli.main(t.Context(), []string{"ur", "plan", "ls"}); code != urExitOk || !strings.Contains(output(), "No plans can be connected here.") {
		t.Errorf("no plans: %d %q", code, output())
	}
}

// Listing is readable without a terminal and carries no raw account.
func TestPlanLsJson(t *testing.T) {
	cli, _, stand, output := testUrPlanCli(t)
	code := cli.main(t.Context(), []string{"ur", "plan", "ls", "--json"})
	var views []*sidecar.PlanView
	calls, _, confirmed := stand.recorded()
	if code != urExitOk || json.Unmarshal([]byte(output()), &views) != nil || len(views) != 1 || views[0].Account != "Person" || views[0].Limit == nil ||
		views[0].Limit.ResetAtMs != 5000 || !slices.Equal(views[0].Harnesses, []string{"codex"}) || len(calls) != 1 || confirmed[0] {
		t.Fatalf("exit %d %v %s", code, calls, output())
	}
}

// No standard-input answer, pipe or agent may acknowledge a plan.
func TestPlanConnectNeedsTty(t *testing.T) {
	cli, _, stand, output := testUrPlanCli(t)
	for _, args := range [][]string{{"connect", "chatgpt"}, {"connect", "grok"}, {"background", "chatgpt", "on"}, {"wait", "grok", "on"}, {"retry", "grok"}, {"disconnect", "chatgpt"}, {"gateway", "chatgpt", "--harness", "codex", "on"}} {
		if cli.main(t.Context(), append([]string{"ur", "plan"}, args...)) == urExitOk {
			t.Fatalf("accepted %v: %s", args, output())
		}
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Fatalf("contacted daemon %v", calls)
	}
}

// A plan that the signed list doesn't offer, or offers no more, asks the person nothing: no notice, no terms and no yes to
// something that then can't be done. One whose company refused it before may be tried again.
func TestPlanConnectAsksNothingForAPlanNotOffered(t *testing.T) {
	for name, test := range map[string]struct {
		plans []*sidecar.PlanView
		asked bool
	}{
		"none is offered":            {plans: []*sidecar.PlanView{}},
		"another one is":             {plans: []*sidecar.PlanView{{Id: "chatgpt", State: sidecar.PlanStateNone}}},
		"a login of it still stands": {plans: []*sidecar.PlanView{{Id: "grok", Account: "Person", State: sidecar.ConnectionStateOff}}},
		"the company refused it":     {plans: []*sidecar.PlanView{{Id: "grok", Account: "Person", State: sidecar.ConnectionStateOff, Reason: sidecar.PlanReasonNotEligible}}, asked: true},
	} {
		cli, tty, stand, output := testUrPlanCli(t, "no")
		stand.plans = test.plans
		code := cli.main(t.Context(), []string{"ur", "plan", "connect", "grok"})
		calls, _, _ := stand.recorded()
		if code == urExitOk || !slices.Equal(calls, []string{sidecar.DaemonMethodPlanList}) || (tty.written.String() != "") != test.asked ||
			strings.Contains(output(), "a grok plan can't be connected now") == test.asked {
			t.Errorf("%s: exit %d, asked %q, called %v, %s", name, code, tty.written.String(), calls, output())
		}
	}
}

// A forged confirmation cannot bypass the daemon's process check.
func TestPlanConnectRefusedUnderHarness(t *testing.T) {
	old := urConnectionsUnderHarness
	defer func() { urConnectionsUnderHarness = old }()
	urConnectionsUnderHarness = func(context.Context, *sidecar.DaemonCall) bool { return true }
	pending := map[string]bool{
		sidecar.DaemonMethodPlanConnect:    true,
		sidecar.DaemonMethodPlanDisconnect: true,
		sidecar.DaemonMethodPlanWait:       true,
		sidecar.DaemonMethodPlanConfirm:    true,
		sidecar.DaemonMethodPlanGateway:    true,
		sidecar.DaemonMethodPlanBackground: true,
		sidecar.DaemonMethodPlanRetry:      true,
	}
	for _, method := range urPlanGatewayMethods(&urDaemonNetwork{}) {
		if !method.Confirm {
			continue
		}
		if !pending[method.Name] {
			t.Fatalf("unexpected or repeated guarded method %s", method.Name)
		}
		delete(pending, method.Name)
		_, err := method.Handler(t.Context(), &sidecar.DaemonCall{Confirmed: true})
		if !errors.Is(err, errUrConnectionsUnderHarness) {
			t.Fatalf("%s: %v", method.Name, err)
		}
	}
	if len(pending) != 0 {
		t.Fatalf("unguarded methods %v", pending)
	}
}

// A harness of another network ur hosts is refused as one of the call's own: here a caller the daemon cannot name.
func TestPlanConnectRefusedUnderAnyHostedNetworksHarness(t *testing.T) {
	started, stop := startTestUrSupportDaemon(t, shortTestDirectory(t))
	defer stop(sidecar.SupportLogStopReasonClosed)
	old := urConnectionsUnderHarness
	defer func() { urConnectionsUnderHarness = old }()
	urConnectionsUnderHarness = func(context.Context, *sidecar.DaemonCall) bool { return false }
	for _, method := range urPlanGatewayMethods(&urDaemonNetwork{daemon: started.daemon}) {
		call := &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, Confirmed: true}
		if !method.Confirm {
			continue
		}
		if _, err := method.Handler(t.Context(), call); !errors.Is(err, errUrConnectionsUnderHarness) {
			t.Errorf("%s: %v", method.Name, err)
		}
	}
}

// The complete notice, the whole personal disclosure, then a distinct
// confirmation, all before the daemon is asked to sign in.
func TestPlanNoticeThenDisclosureThenSignin(t *testing.T) {
	cli, tty, stand, output := testUrPlanCli(t, "yes", "I understand", "yes")
	if code := cli.main(t.Context(), []string{"ur", "plan", "connect", "grok", "--network=lab"}); code != urExitOk {
		t.Fatalf("exit %d %s", code, output())
	}
	calls, params, confirmed := stand.recorded()
	var request sidecar.DaemonPlanParams
	if !slices.Equal(calls, []string{sidecar.DaemonMethodPlanList, sidecar.DaemonMethodComputeDisclosureList, sidecar.DaemonMethodComputeDisclosureOpen, sidecar.DaemonMethodComputeDisclosureAck, sidecar.DaemonMethodPlanConnect}) ||
		!confirmed[4] || json.Unmarshal(params[4], &request) != nil || !request.NoticeAccepted || request.Id != "grok" || request.Network != "lab" {
		t.Fatalf("calls %v %v %+v", calls, confirmed, request)
	}
	shown := tty.written.String()
	disclosure := strings.Index(shown, "plan:grok")
	if !strings.HasPrefix(shown, sidecar.PlanGrokNotice) || disclosure < len(sidecar.PlanGrokNotice) || strings.Index(shown, "Private") < disclosure ||
		strings.Index(shown, "Connect your grok plan on this device?") < strings.Index(shown, "Private") {
		t.Fatalf("shown %q", shown)
	}
}

// A login that took the place of another account's is connected though the company was not told that the other ended: the
// person reads both, and where to end it. A sign-in that failed says only that.
func TestPlanConnectSaysWhatTheCompanyWasNotToldOf(t *testing.T) {
	for _, c := range []struct {
		err       error
		connected bool
		remove    bool
	}{
		{connected: true},
		{err: sidecar.ErrPlanNotRevoked, connected: true, remove: true},
		{err: sidecar.ErrPlanSigninDenied},
	} {
		cli, _, stand, output := testUrPlanCli(t, "yes", "I understand", "yes")
		stand.planErr = c.err
		code := cli.main(t.Context(), []string{"ur", "plan", "connect", "grok"})
		calls, _, _ := stand.recorded()
		if !slices.Contains(calls, sidecar.DaemonMethodPlanConnect) || (code == urExitOk) != c.connected ||
			strings.Contains(output(), "Connected grok.") != c.connected || strings.Contains(output(), "Remove URnetwork in that account's settings.") != c.remove {
			t.Errorf("%v: exit %d, called %v, %s", c.err, code, calls, output())
		}
	}
}
