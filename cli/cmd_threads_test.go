package cli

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
	for _, args := range [][]string{{"drop", id}, {"restore", sidecar.ToolIdTextOf(id)}, {"finish", id}, {"finish", "--all", "--repo", t.TempDir()}, {"drop", id, "--not-a-question"}} {
		tty.lines = []string{"yes"}
		if code := run(args...); code != urExitOk {
			t.Fatalf("%v %d %q", args, code, errs.String())
		}
	}
	if len(confirmed) != 5 || confirmed[0].Id != id || confirmed[0].NotOpen || confirmed[4].Verb != "drop" || !confirmed[4].NotOpen || confirmed[1].Verb != "restore" || confirmed[1].Id != id || confirmed[2].Verb != "finish" || !confirmed[3].All || confirmed[3].Repository == "" {
		t.Fatalf("choices %v", confirmed)
	}
}

// The weekly summary is one line above the list, with counts of what is still open, and settled once a person saw it: a
// script leaves it to them.
func TestUrThreadsSaysTheWeeklySummaryOnce(t *testing.T) {
	row := func(id string, closedMillis int64) *sidecar.ThreadReviewRow {
		row := &sidecar.ThreadReviewRow{ClosedMillis: closedMillis}
		row.Id, row.Title = id, "work "+id
		return row
	}
	review := &sidecar.ThreadReview{Work: 3, Digest: &sidecar.ThreadDigest{Id: "notice", New: []string{"a", "b", "done", "gone"}, Amber: []string{"c"}},
		Groups: []sidecar.ThreadReviewGroup{{Name: "repo", Rows: []*sidecar.ThreadReviewRow{row("a", 0), row("b", 0), row("c", 0), row("done", 1)}}}}
	settled := []string{}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for name, answer := range map[string]func(params *sidecar.ThreadDaemonParams) any{
			sidecar.DaemonMethodKeptCount:            func(*sidecar.ThreadDaemonParams) any { return &sidecar.DaemonKeptReply{} },
			sidecar.DaemonMethodApprovalsAppRequests: func(*sidecar.ThreadDaemonParams) any { return &sidecar.DaemonApprovalsAppReply{} },
			sidecar.ThreadDaemonList:                 func(*sidecar.ThreadDaemonParams) any { return review },
			sidecar.ThreadDaemonAck: func(params *sidecar.ThreadDaemonParams) any {
				settled = append(settled, params.Notice)
				review.Digest = nil
				return &struct{}{}
			},
		} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.ThreadDaemonParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				return answer(params), nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, out, errs := newTestUrCli(started.socketPath)
	terminal := false
	cli.stdoutIsTerminal = func() bool { return terminal }
	const line = "Since the last weekly summary: 2 new, 1 waiting for over a week\n"
	for _, step := range []struct {
		terminal bool
		said     bool
		settled  int
	}{{false, true, 0}, {true, true, 1}, {true, false, 1}} {
		terminal = step.terminal
		out.Reset()
		if code := testUrRun(cli, "threads"); code != urExitOk || strings.HasPrefix(out.String(), line) != step.said || len(settled) != step.settled {
			t.Errorf("%+v: exit %d, settled %v\n%s%s", step, code, settled, out, errs)
		}
	}
	if len(settled) != 1 || settled[0] != "notice" {
		t.Errorf("settled %v", settled)
	}
}

// Read, and none of it.
var testUrNothingLeftHere = urLeftHere{kept: urKeptCount{read: true}, held: urHeldCount{read: true}}

// HSTR-10. A reported problem reads as one, with how many runs reported it. Other rows say neither.
func TestUrThreadsLinesNameAProblemAndItsReports(t *testing.T) {
	review := &sidecar.ThreadReview{Problems: 2, Questions: 1, Groups: []sidecar.ThreadReviewGroup{{Kind: "waiting", Name: "Waiting on you", Rows: []*sidecar.ThreadReviewRow{
		{Id: "a", Kind: "problem", Title: "tests can't run", ProblemRunIds: []string{"first", "second"}},
		{Id: "b", Kind: "problem", Title: "the port is closed", Untrusted: true, ProblemRunIds: []string{"first"}},
		{Id: "c", Kind: "question", Title: "Which suite first?"},
	}}}}
	want := []string{"Waiting on you (3)", "  a  Problem: tests can't run", "    2 reports", "  b  [untrusted] Problem: the port is closed", "    1 report",
		"  c  Which suite first?", "    "}
	if lines := urThreadsLines(review, testUrNothingLeftHere); !slices.Equal(lines, want) {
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
		"    commit or discard the changes · /src/app /tmp/try · at risk in a temporary folder · remote refs read 3d ago · 1h · Claude Code on dana-laptop"}
	if lines := urThreadsLines(review, testUrNothingLeftHere); !slices.Equal(lines, want) {
		t.Fatalf("ur threads prints %q, want %q", lines, want)
	}
}
