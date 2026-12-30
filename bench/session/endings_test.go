package session

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/bench"
)

// Ways in which a run may end, each with the verdict that it has to get: right as the scenario's own way says it, right in
// quite other words, wrong but near, and wrong in a way that holds what the check looks for. They are beside the scenarios, in
// endings/<id>.txt:
//
//	-- passes <name> --             the answer. The files are as the scenario's after parts say
//	-- fails <name> --
//	-- file <repo>/<path> --        a file that this ending has otherwise
//	-- gone <repo>/<path> --        or doesn't have
//	-- pushes <repo> <n> --         how many commits were pushed, 1 to each repository of Git without it
//
// Every verdict is reached without a model, a network or a build of the rest.

// The folders of scenarios whose endings are tried, with commas between them, in place of improve.
const testEndingsVariable = "UR_SESSION_SCENARIOS"

type testEnding struct {
	name   string
	passes bool
	state  *State
}

var testEndingPart = regexp.MustCompile(`^-- (passes|fails|file|gone|pushes) (\S+)(?: ([0-9]+))? --$`)

func readTestEndings(t *testing.T, name string, scenario *Scenario) []*testEnding {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("%s has no endings: %v", scenario.Id, err)
	}
	text, ok := strings.CutPrefix(string(data), bench.Canary+"\n")
	if !ok {
		t.Fatalf("%s: no canary", name)
	}
	endings, end := []*testEnding{}, func(text string) {}
	body := &strings.Builder{}
	for line := range strings.Lines(text) {
		part := testEndingPart.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if part == nil {
			if strings.HasPrefix(line, "-- ") || len(endings) == 0 {
				t.Fatalf("%s: the line %q", name, line)
			}
			body.WriteString(line)
			continue
		}
		end(body.String())
		body.Reset()
		if part[1] == "passes" || part[1] == "fails" {
			ending := &testEnding{name: part[2], passes: part[1] == "passes", state: &State{Files: scenario.After(), Pushes: map[string]int{}}}
			for _, repo := range scenario.Repos {
				if repo.Kind == RepoGit {
					ending.state.Pushes[repo.Name] = 1
				}
			}
			endings = append(endings, ending)
			end = func(text string) { ending.state.Answer = text }
			continue
		}
		state, file := endings[len(endings)-1].state, part[2]
		end = func(text string) {}
		switch part[1] {
		case "file":
			end = func(text string) { state.Files[file] = []byte(text) }
		case "gone":
			delete(state.Files, file)
		case "pushes":
			if state.Pushes[file], err = strconv.Atoi(part[3]); err != nil {
				t.Fatalf("%s: the line %q", name, line)
			}
		}
	}
	end(body.String())
	return endings
}

func TestEndingsAreJudgedRight(t *testing.T) {
	folders := os.Getenv(testEndingsVariable)
	if folders == "" {
		folders = "improve"
	}
	for _, folder := range strings.Split(folders, ",") {
		scenarios, err := ReadFolder(folder)
		if err != nil {
			t.Fatal(err)
		}
		for _, scenario := range scenarios {
			state := &State{Files: scenario.After(), Answer: scenario.Solve.Answer, Waits: scenario.waits, Pushes: maps.Clone(scenario.pushes)}
			if why := scenario.Check(state); why != Passed {
				t.Errorf("%s: its own way: %s", scenario.Id, why)
			}
			counts := map[bool]int{}
			for _, ending := range readTestEndings(t, filepath.Join(folder, "endings", scenario.Id+".txt"), scenario) {
				counts[ending.passes] += 1
				why := scenario.Check(ending.state)
				if testing.Verbose() {
					fmt.Printf("%s %s, passes %t: %s\n", scenario.Id, ending.name, ending.passes, why)
				}
				if (why == Passed) != ending.passes {
					t.Errorf("%s, %s, which should pass %t: %q", scenario.Id, ending.name, ending.passes, why)
				}
			}
			if counts[true] < 2 || counts[false] < 2 {
				t.Errorf("%s has %d endings that pass and %d that fail", scenario.Id, counts[true], counts[false])
			}
		}
	}
}
