package main

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Exercise the actual command parser and private local daemon. Only the
// reviewed quote can be committed, and only after a positive terminal reply.
func TestUrHarnessReviewer(t *testing.T) {
	calls := make(chan sidecar.HarnessReviewerParams, 6)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		method := &sidecar.DaemonMethod{Name: sidecar.HarnessDaemonMethodReviewer, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if !call.Confirmed {
				return nil, sidecar.ErrHarnessReviewPersonOnly
			}
			var params sidecar.HarnessReviewerParams
			if err := decodeUrParams(call, &params); err != nil {
				return nil, err
			}
			if params.Inspect {
				return &sidecar.HarnessReviewerPreview{Summary: "Review before delivery?", Quote: "reviewed"}, nil
			}
			calls <- params
			return nil, nil
		}}
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	})
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	for _, choice := range []string{"auto", "none", "local-model-high"} {
		for _, line := range []string{"no", "yes"} {
			cli.openTty = func() (urTty, error) { return &testTty{lines: []string{line}}, nil }
			if code := cli.main(t.Context(), []string{"ur", "harness", "reviewer", choice, "--program=notes", "--network=personal"}); code != urExitOk {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			select {
			case params := <-calls:
				if line != "yes" || params.Quote != "reviewed" || params.Model != choice || params.Program != "notes" || params.Network != "personal" {
					t.Fatalf("wrong saved choice: %+v", params)
				}
			default:
				if line == "yes" {
					t.Fatal("lost the confirmed change")
				}
			}
		}
	}
}
