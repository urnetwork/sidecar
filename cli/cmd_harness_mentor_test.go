// Confirmed and declined mentor commands through a local fake daemon.
package main

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Only an affirmative answer on the controlling terminal may save the choice.
func TestUrHarnessMentorControl(t *testing.T) {
	calls := make(chan sidecar.HarnessMentorParams, 3)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		method := &sidecar.DaemonMethod{Name: sidecar.HarnessDaemonMethodMentor, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if !call.Confirmed {
				return nil, sidecar.ErrHarnessPersonOnly
			}
			var params sidecar.HarnessMentorParams
			if err := decodeUrParams(call, &params); err != nil {
				return nil, err
			}
			calls <- params
			return nil, nil
		}}
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	for _, line := range []string{"no", "yes"} {
		tty := &testTty{lines: []string{line}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		if code := cli.main(t.Context(), []string{"ur", "harness", "mentor", "large", "--agent=lead", "--acknowledge-label", "--network=personal"}); code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr.String())
		}
		select {
		case params := <-calls:
			if line != "yes" || params.Network != "personal" || params.Model != "large" || params.Agent != "lead" || !params.AcknowledgeLabel {
				t.Fatalf("unexpected change %v", params)
			}
		default:
			if line == "yes" {
				t.Fatal("lost confirmed command")
			}
		}
	}
}
