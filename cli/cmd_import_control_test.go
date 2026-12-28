// One imported skill's acts over a fixture daemon that takes each review once.
package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon with the one import item gives, which records each control it took. after changes item for the answer.
func startTestUrImportControl(t *testing.T, item func() *sidecar.ProgramImportProgress, after func(request *sidecar.ProgramPackControl) *sidecar.ProgramImportProgress) (*urCli, *testTty, func() string, *[]sidecar.ProgramPackControl) {
	t.Helper()
	taken := &[]sidecar.ProgramPackControl{}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for name, handler := range map[string]func(ctx context.Context, call *sidecar.DaemonCall) (any, error){
			sidecar.DaemonMethodPackList: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return []*sidecar.ProgramImportProgress{item()}, nil
			},
			sidecar.DaemonMethodPackControl: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				request := &sidecar.ProgramPackControl{}
				if json.Unmarshal(call.Params, request) != nil || !call.Confirmed {
					return nil, sidecar.ErrProgramImportChanged
				}
				*taken = append(*taken, *request)
				return after(request), nil
			},
		} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: handler}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(started.socketPath)
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	return cli, tty, func() string { return stdout.String() + stderr.String() }, taken
}

// An import named folding in phase, with live.
func testUrImportItem(phase string, live *sidecar.ProgramImportLive) *sidecar.ProgramImportProgress {
	return &sidecar.ProgramImportProgress{Phase: phase, Live: live, Reference: &sidecar.ProgramImportReference{
		Name: "folding", Fields: &protocol.ImportFields{Harness: "claude", Commit: strings.Repeat("a", 40)},
	}}
}

// Stop sends the shown review once the person said yes, and nothing before.
func TestUrImportStop(t *testing.T) {
	review := sidecar.ProgramSha256{7}
	live := &sidecar.ProgramImportLive{
		Actions: []sidecar.ProgramImportAction{{Action: "stop", Review: review}}, Commands: map[string]string{"/fold": "Folds a protein\u202e"},
		Budget: &sidecar.ProgramImportBudget{Period: "2026-12", LimitNanoUsd: 5_000_000_000, SpentNanoUsd: 1_000_000_000},
	}
	cli, tty, printed, taken := startTestUrImportControl(t,
		func() *sidecar.ProgramImportProgress { return testUrImportItem("running", live) },
		func(request *sidecar.ProgramPackControl) *sidecar.ProgramImportProgress {
			return testUrImportItem("stopping", nil)
		})
	tty.lines = []string{"n", "y"}
	if code := cli.main(t.Context(), []string{"ur", "import", "show", "folding"}); code != urExitOk {
		t.Fatal(code, printed())
	}
	for _, expected := range []string{"Spent $1.00 of $5.00 in 2026-12", "Command /fold  Folds a protein", "ur import stop folding"} {
		if !strings.Contains(printed(), expected) {
			t.Fatalf("show has no %q: %s", expected, printed())
		}
	}
	if strings.ContainsRune(printed(), '\u202e') {
		t.Fatal(printed())
	}
	for _, count := range []int{0, 1} {
		if code := cli.main(t.Context(), []string{"ur", "import", "stop", "folding"}); code != urExitOk || len(*taken) != count {
			t.Fatal(code, len(*taken), printed())
		}
	}
	if request := (*taken)[0]; request.Input != "folding" || request.Action != "stop" || request.Review != review || request.AmountNanoUsd != 0 {
		t.Fatalf("%+v", request)
	}
	if !strings.Contains(printed(), "nothing changed") || !strings.Contains(printed(), "stopping") {
		t.Fatal(printed())
	}
	// what isn't offered asks nothing
	asked := tty.written.Len()
	for _, args := range [][]string{{"retry", "folding"}, {"raise", "folding", "9"}, {"pull", "folding"}} {
		if code := cli.main(t.Context(), append([]string{"ur", "import"}, args...)); code == urExitOk {
			t.Fatalf("%v went through", args)
		}
	}
	if len(*taken) != 1 || tty.written.Len() != asked {
		t.Fatal(len(*taken), tty.written.String())
	}
}

// A raise takes an amount above the limit alone, and says when it waits for an approval.
func TestUrImportRaise(t *testing.T) {
	live := func(limit uint64, outcome string) *sidecar.ProgramImportLive {
		return &sidecar.ProgramImportLive{RaiseOutcome: outcome, Actions: []sidecar.ProgramImportAction{{Action: "raise", Review: sidecar.ProgramSha256{3}}},
			Budget: &sidecar.ProgramImportBudget{Period: "2026-12", LimitNanoUsd: limit, SpentNanoUsd: 5_000_000_000}}
	}
	outcome := "approval_pending"
	cli, tty, printed, taken := startTestUrImportControl(t,
		func() *sidecar.ProgramImportProgress { return testUrImportItem("stopped", live(5_000_000_000, "")) },
		func(request *sidecar.ProgramPackControl) *sidecar.ProgramImportProgress {
			if outcome == "done" {
				return testUrImportItem("stopped", live(request.AmountNanoUsd, outcome))
			}
			return testUrImportItem("stopped", live(5_000_000_000, outcome))
		})
	tty.lines = []string{"y", "y"}
	for _, usd := range []string{"5", "4.99", "0", "much"} {
		if code := cli.main(t.Context(), []string{"ur", "import", "raise", "folding", usd}); code == urExitOk || tty.written.Len() != 0 {
			t.Fatal(usd, code, printed())
		}
	}
	for _, words := range []string{"run this command again", "up to $7.50 this month"} {
		if code := cli.main(t.Context(), []string{"ur", "import", "raise", "folding", "7.50"}); code != urExitOk || !strings.Contains(printed(), words) {
			t.Fatal(code, printed())
		}
		outcome = "done"
	}
	if len(*taken) != 2 || (*taken)[1].AmountNanoUsd != 7_500_000_000 || !strings.Contains(tty.written.String(), "from $5.00 to $7.50") {
		t.Fatal(len(*taken), tty.written.String())
	}
}

// A pull request is shown whole before it goes out, and of several one is named.
func TestUrImportPull(t *testing.T) {
	offers := `[{"action":"pull","review":%A,"branch":"fold/a","pull":{"repository":"fixtures/folding","target":"main","branch":"fold/a","commits":["c1"],"commit_messages":["Fold it\nmore"],"files":["a.py"],"title":"Fold\u202e","body":"Line one\nLine two"}},
		{"action":"pull","review":%B,"branch":"fold/b","pull":{"repository":"fixtures/folding","target":"main","branch":"fold/b"}}]`
	for name, review := range map[string]sidecar.ProgramSha256{"%A": {1}, "%B": {2}} {
		text, err := json.Marshal(review)
		if err != nil {
			t.Fatal(err)
		}
		offers = strings.Replace(offers, name, string(text), 1)
	}
	live := &sidecar.ProgramImportLive{}
	if err := json.Unmarshal([]byte(offers), &live.Actions); err != nil {
		t.Fatal(err)
	}
	cli, tty, printed, taken := startTestUrImportControl(t,
		func() *sidecar.ProgramImportProgress { return testUrImportItem("ready", live) },
		func(request *sidecar.ProgramPackControl) *sidecar.ProgramImportProgress {
			return testUrImportItem("ready", nil)
		})
	tty.lines = []string{"y"}
	if code := cli.main(t.Context(), []string{"ur", "import", "pull", "folding"}); code == urExitOk || !strings.Contains(printed(), "fold/a, fold/b") {
		t.Fatal(code, printed())
	}
	if code := cli.main(t.Context(), []string{"ur", "import", "pull", "folding", "--branch=fold/a"}); code != urExitOk {
		t.Fatal(code, printed())
	}
	shown := tty.written.String()
	for _, expected := range []string{"fixtures/folding: fold/a into main", "Title: Fold", "    Line two", "Commit c1  Fold it", "File a.py"} {
		if !strings.Contains(shown, expected) {
			t.Fatalf("no %q: %s", expected, shown)
		}
	}
	if strings.ContainsRune(shown, '\u202e') || len(*taken) != 1 || (*taken)[0].Review != (sidecar.ProgramSha256{1}) {
		t.Fatal(shown, len(*taken))
	}
}
