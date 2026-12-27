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
	testUrPlanSignInOn(t, true)
	stand := newTestUrDisclosureStand(t, &testUrDisclosureSource{policy: testUrDisclosurePolicy(t)})
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := stand.methods()
		methods = append(methods, &sidecar.DaemonMethod{Name: sidecar.DaemonMethodPlanList, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			stand.record(sidecar.DaemonMethodPlanList, call)
			return []*sidecar.PlanView{{Id: "grok", Account: "Person", Exit: "device", State: sidecar.ConnectionStateLimited, Limit: &sidecar.PlanLimit{Plan: "grok", ResetAtMs: 5000}, Harnesses: []string{"codex"}}}, nil
		}}, &sidecar.DaemonMethod{Name: sidecar.DaemonMethodPlanConnect, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			stand.record(sidecar.DaemonMethodPlanConnect, call)
			return struct{}{}, nil
		}})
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

// Whether plans can be connected, for one test.
func testUrPlanSignInOn(t *testing.T, on bool) {
	t.Helper()
	held := urPlanSignInOn
	t.Cleanup(func() { urPlanSignInOn = held })
	urPlanSignInOn = func() bool { return on }
}

// While no plan can be connected, ur says so before it asks anything: no notice, no disclosure, no question and no
// call, even where the person would answer yes to all of them. An existing plan can still be listed.
func TestPlanConnectSaysAtOnceThatItIsOff(t *testing.T) {
	if urPlanSignInOn() != sidecar.DefaultPlanSettings().SignInOn {
		t.Fatal("ur doesn't read the build's own setting")
	}
	cli, tty, stand, output := testUrPlanCli(t, "yes", "I understand", "yes", "yes")
	testUrPlanSignInOn(t, false)
	for _, args := range [][]string{{"connect", "chatgpt"}, {"connect", "grok"}, {"connect", "google"}, {"connect", "google", "--on=laptop"}, {"replace", "grok"}} {
		if code := cli.main(t.Context(), append([]string{"ur", "plan"}, args...)); code == urExitOk {
			t.Errorf("%v: exit ok", args)
		}
	}
	if text := output(); strings.Count(text, "can't be connected yet") != 5 || urPaperMark.MatchString(text) {
		t.Errorf("printed %q", text)
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 || tty.written.String() != "" {
		t.Errorf("asked %q, called %v", tty.written.String(), calls)
	}
	if code := cli.main(t.Context(), []string{"ur", "plan", "ls"}); code != urExitOk {
		t.Errorf("ls: exit %d", code)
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
	for _, args := range [][]string{{"connect", "chatgpt"}, {"connect", "grok"}, {"replace", "grok"}, {"disconnect", "chatgpt"}, {"gateway", "chatgpt", "--harness", "codex", "on"}} {
		if cli.main(t.Context(), append([]string{"ur", "plan"}, args...)) == urExitOk {
			t.Fatalf("accepted %v: %s", args, output())
		}
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Fatalf("contacted daemon %v", calls)
	}
}

// A forged confirmation cannot bypass the daemon's process check.
func TestPlanConnectRefusedUnderHarness(t *testing.T) {
	old := urConnectionsUnderHarness
	defer func() { urConnectionsUnderHarness = old }()
	urConnectionsUnderHarness = func(context.Context, *sidecar.DaemonCall) bool { return true }
	pending := map[string]bool{
		sidecar.DaemonMethodPlanMachines:   true,
		sidecar.DaemonMethodPlanSetup:      true,
		sidecar.DaemonMethodPlanSandbox:    true,
		sidecar.DaemonMethodPlanConnect:    true,
		sidecar.DaemonMethodPlanReplace:    true,
		sidecar.DaemonMethodPlanDisconnect: true,
		sidecar.DaemonMethodPlanWait:       true,
		sidecar.DaemonMethodPlanConfirm:    true,
		sidecar.DaemonMethodPlanGateway:    true,
		sidecar.DaemonMethodPlanEnclave:    true,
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
	if !slices.Equal(calls, []string{sidecar.DaemonMethodComputeDisclosureList, sidecar.DaemonMethodComputeDisclosureOpen, sidecar.DaemonMethodComputeDisclosureAck, sidecar.DaemonMethodPlanConnect}) ||
		!confirmed[3] || json.Unmarshal(params[3], &request) != nil || !request.NoticeAccepted || request.Id != "grok" || request.Network != "lab" {
		t.Fatalf("calls %v %v %+v", calls, confirmed, request)
	}
	shown := tty.written.String()
	disclosure := strings.Index(shown, "plan:grok")
	if !strings.HasPrefix(shown, sidecar.PlanGrokNotice) || disclosure < len(sidecar.PlanGrokNotice) || strings.Index(shown, "Private") < disclosure ||
		strings.Index(shown, "Connect your grok plan?") < strings.Index(shown, "Private") {
		t.Fatalf("shown %q", shown)
	}
}
