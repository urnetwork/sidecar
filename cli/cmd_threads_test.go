package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A local test daemon and a separate controlling terminal exercise the actual command dispatcher.
func TestUrThreadsNeedsTheReviewedChoiceOnTheTty(t *testing.T) {
	id := strings.Repeat("1", 32)
	attempts := 0
	confirmed := []*sidecar.ThreadChoice{}
	methods := []string{sidecar.ThreadDaemonPreview, sidecar.ThreadDaemonApply, sidecar.ThreadDaemonList}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range methods {
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				p := &sidecar.ThreadDaemonParams{}
				if err := json.Unmarshal(call.Params, p); err != nil {
					return nil, err
				}
				switch name {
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
	for _, args := range [][]string{{"drop", id}, {"restore", id}, {"finish", id}, {"finish", "--all", "--repo", t.TempDir()}, {"drop", id, "--not-a-question"}} {
		tty.lines = []string{"yes"}
		if code := run(args...); code != urExitOk {
			t.Fatalf("%v %d %q", args, code, errs.String())
		}
	}
	if len(confirmed) != 5 || confirmed[0].Id != id || confirmed[0].NotOpen || confirmed[4].Verb != "drop" || !confirmed[4].NotOpen || confirmed[1].Verb != "restore" || confirmed[2].Verb != "finish" || !confirmed[3].All || confirmed[3].Repository == "" {
		t.Fatalf("choices %v", confirmed)
	}
}

// HSTR-10. A reported problem reads as one, with how many runs reported it. Other rows say neither.
func TestUrThreadsLinesNameAProblemAndItsReports(t *testing.T) {
	review := &sidecar.ThreadReview{Problems: 2, Questions: 1, Groups: []sidecar.ThreadReviewGroup{{Kind: "waiting", Name: "Waiting on you", Rows: []*sidecar.ThreadReviewRow{
		{Id: "a", Kind: "problem", Title: "tests can't run", ProblemRunIds: []string{"first", "second"}},
		{Id: "b", Kind: "problem", Title: "the port is closed", Untrusted: true, ProblemRunIds: []string{"first"}},
		{Id: "c", Kind: "question", Title: "Which suite first?"},
	}}}}
	want := []string{"Waiting on you (3)", "  a  Problem: tests can't run", "    2 reports", "  b  [untrusted] Problem: the port is closed", "    1 report",
		"  c  Which suite first?", "    "}
	if lines := urThreadsLines(review); !slices.Equal(lines, want) {
		t.Fatalf("ur threads prints %q, want %q", lines, want)
	}
}

// THR-4. A row says that its worktree can vanish and how old the refs were that judged it, between where and age.
func TestUrThreadsLinesSayWhatIsAtRiskAndHowOldTheRefsAre(t *testing.T) {
	review := &sidecar.ThreadReview{Work: 1, Groups: []sidecar.ThreadReviewGroup{{Kind: "repository", Name: "/src/app", Rows: []*sidecar.ThreadReviewRow{
		{HarnessThreadView: sidecar.HarnessThreadView{Id: "a", Kind: "work", Title: "worktree try: 1 file not committed", Next: "commit or discard the changes",
			Repository: "/src/app", Worktree: "/tmp/try", AtRisk: true}, RefsAgeMillis: (72 * time.Hour).Milliseconds(), AgeMillis: time.Hour.Milliseconds(),
			Source: "Claude Code on dana-laptop"},
	}}}}
	want := []string{"/src/app (1)", "  a  worktree try: 1 file not committed",
		"    commit or discard the changes · /src/app /tmp/try · at risk in a temporary folder · remote refs read 3d ago · 1h0m0s · Claude Code on dana-laptop"}
	if lines := urThreadsLines(review); !slices.Equal(lines, want) {
		t.Fatalf("ur threads prints %q, want %q", lines, want)
	}
}
