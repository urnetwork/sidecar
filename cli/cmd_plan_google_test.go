// The terminal sends only a confirmed machine selection. A Google plan
// cannot be turned into another program's gateway.
package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The sign-in step follows the whole signed text, including private items.
func TestPlanGoogleMachineChoice(t *testing.T) {
	cli, tty, stand, output := testUrPlanCli(t, "I understand", "yes")
	if code := cli.main(t.Context(), []string{"ur", "plan", "connect", "google", "--on=laptop", "--network=lab"}); code != urExitOk {
		t.Fatalf("connect: %d %s", code, output())
	}
	methods, params, confirmed := stand.recorded()
	last := len(methods) - 1
	var request sidecar.DaemonPlanParams
	if last < 0 || methods[last] != sidecar.DaemonMethodPlanConnect || !confirmed[last] || json.Unmarshal(params[last], &request) != nil ||
		request.Id != sidecar.PlanIdGoogle || request.Host != "laptop" || request.Code != "" {
		t.Fatal("missing machine choice")
	}
	shown := tty.written.String()
	if !strings.Contains(shown, "plan:google") || !strings.Contains(shown, "Private") ||
		strings.Index(shown, "Connect your Google AI plan") < strings.Index(shown, "Private") {
		t.Fatal("missing disclosure")
	}
}

// No control method, not even an unconfirmed one, runs on this path.
func TestPlanGoogleGatewayRefusal(t *testing.T) {
	cli, _, stand, output := testUrPlanCli(t, "yes")
	code := cli.main(t.Context(), []string{"ur", "plan", "gateway", "google", "--harness", "codex", "on"})
	calls, _, _ := stand.recorded()
	if code == urExitOk || len(calls) != 0 || !strings.Contains(output(), sidecar.ErrGooglePlanGateway.Error()) {
		t.Fatal("Google reached the gateway")
	}
}
