package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The real parser and a private daemon: a move carries the run and both revisions that were shown, only a yes sends it, and
// what can't move is refused before anything is asked.
func TestUrHarnessPlan(t *testing.T) {
	run := sidecar.NewId()
	moves := make(chan sidecar.HarnessDeadlineParams, 1)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		method := &sidecar.DaemonMethod{Name: sidecar.HarnessDaemonMethodDeadline, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var params sidecar.HarnessDeadlineParams
			if err := decodeUrParams(call, &params); err != nil {
				return nil, err
			}
			if !call.Confirmed || !params.Card || params.Agent != "writer" || params.Network != "personal" {
				return nil, errors.New("not the card of the run")
			}
			if params.Move != nil {
				moves <- params
			}
			return &sidecar.HarnessRunCard{Goal: "Prepare the report", WorkRevision: 7, Clock: sidecar.HarnessDeadline{Run: run, Revision: 3},
				Fit: sidecar.HarnessDeadlineFit{Cuts: []sidecar.HarnessPlanCut{{Step: "login", Why: "40 min behind"}}},
				Steps: []sidecar.HarnessCardStep{
					{Id: "report", Title: "Write the report", State: sidecar.AgentWorkDoing, Skeleton: true},
					{Id: "login", Title: "OAuth login", State: sidecar.AgentWorkTodo, Estimate: 40, Later: true},
					{Id: "index", Title: "An index", State: sidecar.AgentWorkTodo, Later: true},
					{Id: "archive", Title: "Archive", State: sidecar.AgentWorkDone, Later: true},
				}}, nil
		}}
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	})
	for _, test := range []struct {
		words  []string
		answer string
		asks   string
		move   *sidecar.HarnessPlanMove
		fails  error
	}{
		{},
		{words: []string{"move", "3", "--before=2"}, answer: "yes", asks: `Move "An index" before "OAuth login"?`, move: &sidecar.HarnessPlanMove{Step: "index", Before: "login"}},
		{words: []string{"move", "login"}, answer: "yes", asks: `Move "OAuth login" to the end of Later?`, move: &sidecar.HarnessPlanMove{Step: "login"}},
		{words: []string{"back", "2"}, answer: "yes", asks: `Move "OAuth login" back into the first pass?`, move: &sidecar.HarnessPlanMove{Step: "login", MoveBack: true}},
		{words: []string{"back", "2"}, answer: "no", asks: `Move "OAuth login" back into the first pass?`},
		{words: []string{"back", "3"}, fails: errUrHarnessPlanCut},
		{words: []string{"move", "1"}, fails: errUrHarnessPlanLater},
		{words: []string{"move", "4"}, fails: errUrHarnessPlanLater},
		{words: []string{"move", "3", "--before=4"}, fails: errUrHarnessPlanLater},
		{words: []string{"move", "3", "--before=3"}, fails: errUrHarnessPlanLater},
		{words: []string{"move", "9"}, fails: errUrHarnessPlanStep},
	} {
		t.Run(strings.Join(test.words, " "), func(t *testing.T) {
			cli, stdout, stderr := newTestUrCli(daemon.socketPath)
			tty := &testTty{}
			if test.answer != "" {
				tty.lines = []string{test.answer}
			}
			cli.openTty = func() (urTty, error) { return tty, nil }
			code := cli.main(t.Context(), append([]string{"ur", "harness", "plan", "writer", "--network=personal"}, test.words...))
			if (code == urExitOk) != (test.fails == nil) || test.fails != nil && !strings.Contains(stderr.String(), test.fails.Error()) {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			for _, words := range []string{"Prepare the report\nFirst pass\n  1  [Doing] Write the report · skeleton\nLater\n",
				"  2  [To do] OAuth login · about 40 min · cut: 40 min behind\n  3  [To do] An index\n  4  [Done] Archive\n"} {
				if !strings.Contains(stdout.String(), words) {
					t.Fatalf("the plan doesn't show %q: %s", words, stdout.String())
				}
			}
			if !strings.Contains(tty.written.String(), test.asks) {
				t.Fatalf("asked %q", tty.written.String())
			}
			select {
			case params := <-moves:
				if test.move == nil {
					t.Fatalf("moved without a yes: %+v", params.Move)
				}
				test.move.Revision, test.move.WorkRevision = 3, 7
				if params.Run != run || *params.Move != *test.move {
					t.Fatalf("moved %+v of %s", params.Move, params.Run)
				}
			default:
				if test.move != nil {
					t.Fatal("lost the confirmed move")
				}
			}
		})
	}
}
