// The terminal's side of a template program's checks (§41.13).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The checks print with what each fixed and left and the fast loop beside its budget. A mark and a resume bind the
// entry and the rule just read, reach the daemon only confirmed and only after a yes on the terminal, and a check that
// cannot be resumed, a finding that cannot be marked and an unknown name are refused before any question.
func TestUrProgramChecks(t *testing.T) {
	program, entry, finding, stale := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	view := &sidecar.ProgramTemplateChecksView{ProgramId: program, EntryId: entry,
		Rows: []sidecar.ProgramTemplateCheckView{
			{Language: "Go", Tool: "gocritic", State: "paused", CanResume: true, Waits: "your Resume",
				Health: sidecar.ProgramTemplateCheckHealth{Rule: "Go/gocritic", Reported: 25, ActedOn: 9, NotUseful: 3, Measured: true, Paused: true}},
			{Language: "Go", Tool: "staticcheck", State: "failing", Fixed: 2, Left: 2, NanoUsdPerFix: 40_000_000,
				Health: sidecar.ProgramTemplateCheckHealth{Rule: "Go/staticcheck", Reported: 4},
				Findings: []sidecar.ProgramTemplateFinding{
					{Id: finding, Rule: "SA4006", Place: "queue.go:12", Message: "never used\u202e", CanMark: true},
					{Id: stale, Rule: "SA4006", Place: "old.go:3", Message: "never used"},
				}},
			{Language: "Go", Tool: "go-test", State: "passing", Health: sidecar.ProgramTemplateCheckHealth{Rule: "Go/go-test"}},
			{Language: "Go", Tool: "go-test", State: "passing", Health: sidecar.ProgramTemplateCheckHealth{Rule: "Go/go-test/changed"}},
		},
		Fast: &sidecar.ProgramTemplateFastLoop{P90Millis: 510_000, BudgetMillis: 600_000, WithinBudget: true,
			Slowest: []sidecar.ProgramTemplateTestTime{{Test: "tests/test_encoder.py::test_large", Millis: 95_000}}},
		Changes: &sidecar.ProgramTemplatePullStatus{Pull: "forge.example/acme/api/pull/7", Ci: "passing"},
	}
	type act struct {
		method string
		change sidecar.ProgramTemplateCheckRequest
	}
	acts := []act{}
	unconfirmed := false
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for method, handler := range map[string]func(ctx context.Context, call *sidecar.DaemonCall) (any, error){
			sidecar.DaemonMethodProgramList: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return &sidecar.ProgramListView{All: []*sidecar.ProgramListRow{
					{Id: program, Name: "Guardrails", Kind: sidecar.ProgramKindTemplate},
					{Id: sidecar.NewId(), Name: "Guardrails", Kind: sidecar.ProgramKindPrompt},
				}, Recent: []*sidecar.ProgramListRow{{Id: program, Name: "Guardrails", Kind: sidecar.ProgramKindTemplate}}}, nil
			},
			sidecar.DaemonMethodProgramTemplateChecks: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.ProgramTemplateReviewParams{}
				if json.Unmarshal(call.Params, params) != nil || params.ProgramId == nil || *params.ProgramId != program {
					return nil, sidecar.ErrProgramNotFound
				}
				return view, nil
			},
			sidecar.DaemonMethodProgramTemplateFinding: nil,
			sidecar.DaemonMethodProgramTemplateResume:  nil,
		} {
			if handler == nil {
				handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					params := &sidecar.ProgramTemplateReviewParams{}
					if json.Unmarshal(call.Params, params) != nil || params.Change == nil {
						return nil, sidecar.ErrProgramInvalid
					}
					unconfirmed = unconfirmed || !call.Confirmed
					acts = append(acts, act{method: method, change: *params.Change})
					return struct{}{}, nil
				}
			}
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Handler: handler}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	run := func(args ...string) int {
		stdout.Reset()
		stderr.Reset()
		return cli.main(t.Context(), append([]string{"ur", "program", "checks"}, args...))
	}

	for _, named := range []string{program.String(), "guardrails"} {
		if code := run(named); code != urExitOk {
			t.Fatalf("%s: %d %s", named, code, stderr.String())
		}
		for _, line := range []string{
			"Go/gocritic  Paused: 3 of 25 not useful  0 fixed, 0 left  acted on 9 of 25  waits for your Resume\n",
			"Go/staticcheck  failing  2 fixed, 2 left  $0.04 a fix\n",
			"  " + finding.String() + "  SA4006  queue.go:12  never used",
			"Fast loop  p90 8m30s, within its budget of 10m0s\n",
			"  1m35s  tests/test_encoder.py::test_large\n",
			"Changes checks  forge.example/acme/api/pull/7  CI passing\n",
		} {
			if !strings.Contains(stdout.String(), line) {
				t.Fatalf("%s lacks %q: %s", named, line, stdout.String())
			}
		}
		if strings.Contains(stdout.String(), "\u202e") {
			t.Fatal("a finding's text reached the terminal as it was written")
		}
	}
	if code := run("guardrails", "--json"); code != urExitOk || !strings.Contains(stdout.String(), `"budget_millis":600000`) {
		t.Fatalf("%d %s %s", code, stdout.String(), stderr.String())
	}

	// without a terminal no act is asked for, let alone made
	if code := run("guardrails", "--resume", "gocritic"); code == urExitOk || len(acts) != 0 {
		t.Fatal("resumed with no terminal")
	}
	tty := &testTty{lines: []string{"n", "y", "yes"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	for _, args := range [][]string{
		{"guardrails", "--resume", "staticcheck"}, {"guardrails", "--resume", "go-test"}, {"guardrails", "--resume", "revive"},
		{"guardrails", "--not-useful", stale.String()}, {"guardrails", "--not-useful", "SA4006"}, {"mutation"},
		{"guardrails", "--resume", "gocritic", "--not-useful", finding.String()},
	} {
		if code := run(args...); code == urExitOk || tty.written.Len() != 0 || len(acts) != 0 {
			t.Fatalf("%v: %d %q %v", args, code, tty.written.String(), acts)
		}
	}
	if code := run("guardrails", "--resume", "gocritic"); code != urExitOk || len(acts) != 0 || !strings.Contains(stdout.String(), "No change.") {
		t.Fatalf("a no: %d %v %s", code, acts, stderr.String())
	}
	if code := run("guardrails", "--resume", "gocritic"); code != urExitOk || !strings.Contains(stdout.String(), "Go/gocritic runs again.") {
		t.Fatalf("%d %s", code, stderr.String())
	}
	if code := run("guardrails", "--not-useful", finding.String()); code != urExitOk || !strings.Contains(tty.written.String(), "queue.go:12") {
		t.Fatalf("%d %s", code, stderr.String())
	}
	if unconfirmed || !slices.EqualFunc(acts, []act{
		{method: sidecar.DaemonMethodProgramTemplateResume, change: sidecar.ProgramTemplateCheckRequest{ProgramId: program, EntryId: entry, Rule: "Go/gocritic"}},
		{method: sidecar.DaemonMethodProgramTemplateFinding, change: sidecar.ProgramTemplateCheckRequest{ProgramId: program, EntryId: entry, Rule: "Go/staticcheck", FindingId: &finding}},
	}, func(a act, b act) bool {
		return a.method == b.method && a.change.ProgramId == b.change.ProgramId && a.change.EntryId == b.change.EntryId && a.change.Rule == b.change.Rule &&
			(a.change.FindingId == nil) == (b.change.FindingId == nil) && (a.change.FindingId == nil || *a.change.FindingId == *b.change.FindingId)
	}) {
		t.Fatalf("acts = %+v", acts)
	}

	// a screen of another entry than the program asked for is no evidence for an act
	view.ProgramId = sidecar.NewId()
	if code := run(program.String()); code == urExitOk {
		t.Fatal("printed another program's checks")
	}
	cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
}
