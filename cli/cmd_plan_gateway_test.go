// A fixture control socket and the person's own terminal, without a token.
package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A declined warning sends nothing. The successful confirmation carries
// exactly the program, device-local switch and warning just displayed.
func TestUrPlanGatewayWarningRequired(t *testing.T) {
	calls := make(chan sidecar.DaemonPlanGatewayParams, 2)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodPlanGateway, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var args sidecar.DaemonPlanGatewayParams
			if !call.Confirmed || json.Unmarshal(call.Params, &args) != nil {
				return nil, sidecar.ErrPlanSigninRefused
			}
			calls <- args
			return struct{}{}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	tty := &testTty{lines: []string{"no", "yes"}}
	run := func() int {
		cli, _, _ := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return tty, nil }
		return cli.main(t.Context(), []string{"ur", "plan", "gateway", "chatgpt", "--harness", "codex", "on"})
	}
	if run() == urExitOk || len(calls) != 0 {
		t.Fatal("declined switch reached daemon")
	}
	if run() != urExitOk || len(calls) != 1 {
		t.Fatal("confirmed switch missing")
	}
	args := <-calls
	if args.Plan != "chatgpt" || args.Harness != "codex" || !args.On || !strings.Contains(tty.written.String(), args.Warning) || !strings.Contains(args.Warning, "full, encrypted copy") {
		t.Fatalf("missing warning: %+v", args)
	}
}
