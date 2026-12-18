package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An owner command always asks on the controlling terminal, including off and JSON output.
// Neither a declined confirmation nor a missing terminal can update the model preference.
func TestUrProgramRefineRequiresTtyAndReviewedCost(t *testing.T) {
	id := sidecar.NewId()
	var updates atomic.Int32
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := sidecar.NewDaemonProgramMethods(&sidecar.DaemonProgramArgs{
			HarnessAncestor: func(context.Context, *sidecar.DaemonCall) bool { return false },
			List: func(context.Context, *sidecar.DaemonCall, string) (*sidecar.ProgramList, error) {
				return nil, errors.New("unexpected program list")
			},
			Refine: func(ctx context.Context, call *sidecar.DaemonCall, network string, args *sidecar.ProgramRefineArgs) (*sidecar.ProgramRefineView, error) {
				if args.Program != id || args.On && args.Model != "synthetic" {
					return nil, sidecar.ErrProgramInvalid
				}
				if call.Confirmed {
					if args.Review != "reviewed" {
						return nil, sidecar.ErrProgramRefineChanged
					}
					updates.Add(1)
					return &sidecar.ProgramRefineView{Program: id, Enabled: args.On}, nil
				}
				return &sidecar.ProgramRefineView{Program: id, Review: "reviewed", Model: "synthetic", Label: sidecar.ComputeLabelA1, Disclosure: "Synthetic disclosure.", Cost: "About 6 to 8 times the tokens.", Approval: "Ask before every outward action."}, nil
			},
		})
		for _, method := range methods {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, stderr := newTestUrCli(started.socketPath)
	args := []string{"ur", "program", "refine", id.String(), "on", "--model=synthetic", "--json"}
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	if code := cli.main(t.Context(), args); code == urExitOk || updates.Load() != 0 {
		t.Fatal("enabled without a terminal")
	}
	tty := &testTty{lines: []string{"n", "yes", "yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(t.Context(), args); code != urExitOk || updates.Load() != 0 {
		t.Fatalf("decline: %d %s", code, stderr.String())
	}
	for _, word := range []string{"synthetic", "Synthetic disclosure", "6 to 8", "every outward action"} {
		if !strings.Contains(tty.written.String(), word) {
			t.Fatalf("missing %q in prompt: %q", word, tty.written.String())
		}
	}
	if code := cli.main(t.Context(), args); code != urExitOk || updates.Load() != 1 {
		t.Fatalf("enable: %d %s", code, stderr.String())
	}
	if code := cli.main(t.Context(), []string{"ur", "program", "refine", id.String(), "off"}); code != urExitOk || updates.Load() != 2 {
		t.Fatalf("disable: %d %s", code, stderr.String())
	}
}
