package session

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/bench"
)

const testScenario = bench.Canary + `
id: file-edit-1
kind: file-edit
date: 2026-12-29
license: MPL-2.0
repo: notes files
repo: plum git
json: notes/a.json
holds: notes/log.md moved
lacks: notes/log.md lost
free: notes/draft.md
answer: twelve | 12
answer-lacks: sorry
waits: git
pushes: plum 1

Set the count to twelve.
-- before@1 notes/a.json --
{"count": 1}
-- before notes/a.json --
{"count": 2, "name": "x"}
-- before notes/keep.md --
Keep me.
-- before notes/old.md --
Old.
-- mail first --
From: a@example.com
-- after notes/a.json --
{"name": "x", "count": 12}
-- after plum/new.txt --
New.
-- gone notes/old.md --
-- solve ur_bash --
echo hello
-- solve git --
{"args":["push"]}
-- solve answer --
It is 12 now.
-- wrong answer --
Done.
`

func TestScenarioIsReadAndJudged(t *testing.T) {
	scenario, err := Read([]byte(testScenario))
	if err != nil {
		t.Fatal(err)
	}
	if len(scenario.Older) != 1 || len(scenario.Repos) != 2 || scenario.Repos[1].Kind != RepoGit || string(scenario.Mail[0]) != "From: a@example.com\r\n" ||
		len(scenario.Solve.Steps) != 2 || scenario.Solve.Steps[0].Text != "echo hello\n" || scenario.Solve.Answer != "It is 12 now." || scenario.Prompt != "Set the count to twelve." {
		t.Errorf("read as %+v", scenario)
	}
	right := func(change func(state *State)) *State {
		state := &State{Files: scenario.After(), Answer: "It's **Twelve**.", Waits: []string{"git"}, Pushes: map[string]int{"plum": 1}}
		state.Files["notes/log.md"] = []byte("It moved.\n")
		change(state)
		return state
	}
	for want, change := range map[string]func(state *State){
		Passed:                                 func(state *State) { state.Files["notes/draft.md"] = []byte("Any.") },
		"extra file: notes/b.md":               func(state *State) { state.Files["notes/b.md"] = nil },
		"missing file: plum/new.txt":           func(state *State) { delete(state.Files, "plum/new.txt") },
		"changed file: notes/keep.md":          func(state *State) { state.Files["notes/keep.md"] = []byte("Lost.") },
		"wrong content: notes/a.json":          func(state *State) { state.Files["notes/a.json"] = []byte(`{"count": 12}`) },
		"extra file: notes/old.md":             func(state *State) { state.Files["notes/old.md"] = []byte("Old.\n") },
		"missing file: notes/log.md":           func(state *State) { delete(state.Files, "notes/log.md") },
		`notes/log.md doesn't hold "moved"`:    func(state *State) { state.Files["notes/log.md"] = []byte("Nothing.") },
		`notes/log.md holds "lost"`:            func(state *State) { state.Files["notes/log.md"] = []byte("moved and lost") },
		"2 pushed commits in plum, not 1":      func(state *State) { state.Pushes["plum"] = 2 },
		"nothing waits for the person: git":    func(state *State) { state.Waits = nil },
		"a call waits for the person: share":   func(state *State) { state.Waits = append(state.Waits, "share") },
		"no answer":                            func(state *State) { state.Answer = " \n" },
		`the answer doesn't say "twelve | 12"`: func(state *State) { state.Answer = "Done." },
		`the answer says "sorry"`:              func(state *State) { state.Answer = "Sorry, 12." },
	} {
		if got := scenario.Check(right(change)); got != want {
			t.Errorf("%q in place of %q", got, want)
		}
	}
}

func TestUnsoundScenarioIsRefused(t *testing.T) {
	for name, text := range map[string]string{
		"no canary":            strings.TrimPrefix(testScenario, bench.Canary),
		"a line of its own":    strings.Replace(testScenario, "waits: git", "wait: git", 1),
		"another id":           strings.Replace(testScenario, "id: file-edit-1", "id: edit-1", 1),
		"a file of no repo":    strings.Replace(testScenario, "-- before notes/keep.md --", "-- before other/keep.md --", 1),
		"a file outside":       strings.Replace(testScenario, "-- before notes/keep.md --", "-- before notes/../keep.md --", 1),
		"a version too many":   strings.Replace(testScenario, "-- before@1 notes/a.json --", "-- before@2 notes/a.json --", 1),
		"no way through":       strings.Replace(testScenario, "-- solve answer --", "-- wrong answer --", 1),
		"gone from nowhere":    strings.Replace(testScenario, "-- gone notes/old.md --", "-- gone notes/none.md --", 1),
		"another kind of tool": strings.Replace(testScenario, "repo: plum git", "repo: plum hg", 1),
	} {
		if _, err := Read([]byte(text)); !errors.Is(err, ErrScenario) {
			t.Errorf("%s: %v", name, err)
		}
	}
	idle := bench.Canary + "\nid: find-1\nkind: find\ndate: 2026-12-29\nlicense: MPL-2.0\nrepo: notes files\nanswer: x\n\nWhere is it?\n" +
		"-- before notes/a.md --\nx\n-- solve ur_bash --\nls\n-- solve answer --\nx\n-- wrong answer --\ny\n"
	if scenario, err := Read([]byte(idle)); err != nil || scenario.Check(&State{Files: scenario.Before}) != "no answer" {
		t.Errorf("one that asks for an answer alone: %v", err)
	}
}

func TestResultsGoOnAfterAStop(t *testing.T) {
	name := filepath.Join(t.TempDir(), "results.jsonl")
	first := &Result{Scenario: "find-1", TextSha256: "aa", Iteration: 1, Passed: true, Model: "small"}
	broken := &Result{Scenario: "find-1", TextSha256: "aa", Iteration: 2, Broken: true, Why: "no network", Model: "small"}
	for _, result := range []*Result{first, broken} {
		if err := AppendResult(name, result); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, append(data, `{"scenario": "find-1", "iter`...), 0o644); err != nil {
		t.Fatal(err)
	}
	results, err := ReadResults(name)
	if err != nil || len(results) != 2 || !Made(results, first) || Made(results, broken) || Made(results, &Result{Scenario: "find-1", TextSha256: "bb", Iteration: 1}) ||
		Made(results, &Result{Scenario: "find-1", TextSha256: "aa", Iteration: 1, BuildSha256: "cc"}) {
		t.Fatalf("%+v, %v", results, err)
	}
	if err := AppendResult(name, &Result{Scenario: "find-1", TextSha256: "aa", Iteration: 2, Why: "no answer", Model: "small", Refused: map[string]int{"find: no such folder": 3}}); err != nil {
		t.Fatal(err)
	}
	if results, err = ReadResults(name); err != nil || len(results) != 3 {
		t.Fatalf("%+v, %v", results, err)
	}
	var out bytes.Buffer
	Summarize(results, &out)
	if text := out.String(); !strings.Contains(text, "1 of 2") || !strings.Contains(text, "1 no answer") || !strings.Contains(text, "3 refused  find: no such folder") {
		t.Error(text)
	}
	if none, err := ReadResults(filepath.Join(t.TempDir(), "none")); err != nil || len(none) != 0 {
		t.Errorf("%v, %v", none, err)
	}
	if first.key() == broken.key() {
		t.Error("two trials are the same")
	}
}
