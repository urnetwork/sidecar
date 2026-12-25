package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A local test daemon and a separate controlling terminal exercise the actual command dispatcher.
func TestUrThreadsNeedsTheReviewedChoiceOnTheTty(t *testing.T) {
	id := strings.Repeat("1", 32)
	attempts := 0
	confirmed := []*sidecar.ThreadChoice{}
	methods := []string{sidecar.ThreadDaemonPreview, sidecar.ThreadDaemonApply, sidecar.ThreadDaemonList, sidecar.DaemonMethodKeptCount, sidecar.DaemonMethodApprovalsAppRequests}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range methods {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				p := &sidecar.ThreadDaemonParams{}
				if err := json.Unmarshal(call.Params, p); err != nil {
					return nil, err
				}
				switch name {
				case sidecar.DaemonMethodKeptCount:
					return &sidecar.DaemonKeptReply{}, nil
				case sidecar.DaemonMethodApprovalsAppRequests:
					return &sidecar.DaemonApprovalsAppReply{}, nil
				case sidecar.ThreadDaemonList:
					return &sidecar.ThreadReview{}, nil
				case sidecar.ThreadDaemonPreview:
					attempts++
					if call.Confirmed || p.Digest != "" || p.Choice == nil {
						return nil, sidecar.ErrThreadInvalid
					}
					return &sidecar.ThreadPreview{Title: "Review this work", Lines: []string{"Reviewed\ncommand", "second line"}, Digest: "approved preview", Untrusted: true}, nil
				case sidecar.ThreadDaemonApply:
					if p.Digest != "approved preview" || !call.Confirmed || p.Choice == nil {
						return nil, sidecar.ErrThreadInvalid
					}
					confirmed = append(confirmed, p.Choice)
					return &struct{}{}, nil
				}
				return nil, sidecar.ErrThreadInvalid
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, out, errs := newTestUrCli(started.socketPath)
	run := func(args ...string) int { return cli.main(t.Context(), append([]string{"ur", "threads"}, args...)) }
	if code := run(); code != urExitOk || !strings.Contains(out.String(), "Nothing left behind") {
		t.Fatalf("list %d %q %q", code, out.String(), errs.String())
	}
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	if run("drop", id) == urExitOk || attempts != 0 {
		t.Fatal("without terminal")
	}
	tty := &testTty{lines: []string{"n"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := run("drop", id); code != urExitOk || attempts != 1 || len(confirmed) != 0 || !strings.Contains(tty.written.String(), "Reviewed command") {
		t.Fatalf("declined %d %q %q", code, tty.written.String(), errs.String())
	}
	for _, args := range [][]string{{"drop", id}, {"restore", id}, {"finish", id}, {"finish", "--all", "--repo", t.TempDir()}} {
		tty.lines = []string{"yes"}
		if code := run(args...); code != urExitOk {
			t.Fatalf("%v %d %q", args, code, errs.String())
		}
	}
	if len(confirmed) != 4 || confirmed[0].Id != id || confirmed[1].Verb != "restore" || confirmed[2].Verb != "finish" || !confirmed[3].All || confirmed[3].Repository == "" {
		t.Fatalf("choices %v", confirmed)
	}
}
