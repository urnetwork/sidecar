//go:build !ios_extension && !sidecar_http

package sidecar

// What a run measures of each fix and of each new test (program_template_prove.go).

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The enclave of one run under the product's own workspace. Its tools answer by the tree they are given, it finds the
// tests that failed before the fix by running them, and nobody may ask it for evidence of its own.
type templateTestProofGuest struct {
	*templateTestSteps
	base    map[string]string
	suites  []ProgramTemplateCheck
	nowhere string
	asked   int
}

// Still the current checkout.
func (self *templateTestProofGuest) Current(ctx context.Context, _ ProgramTemplateCheckout) error {
	return ctx.Err()
}

// Nothing to close.
func (self *templateTestProofGuest) Close() error { return nil }

// Refused: the base was read before.
func (self *templateTestProofGuest) Base(ctx context.Context) (*ProgramTemplateRunBase, error) {
	return nil, errors.New("read already")
}

// A fixed spend.
func (self *templateTestProofGuest) Meter(ctx context.Context) (uint64, int, error) {
	return 100, 10, ctx.Err()
}

// Kept.
func (self *templateTestProofGuest) Retain(ctx context.Context, _ ProgramTemplateCheckout, _ *ProgramTemplateRunReview) error {
	return ctx.Err()
}

// Where the run says that it proved nothing, "" for everywhere proved.
func (self *templateTestProofGuest) unproved() string { return self.nowhere }

// Counts the ask, and answers the evidence set.
func (self *templateTestProofGuest) FinishEvidence(ctx context.Context, base, candidate map[string]string) (ProgramTemplateFinishEvidence, error) {
	self.asked++
	return self.evidence, ctx.Err()
}

// The tests that fail on the base with the candidate's tests put in.
func (self *templateTestProofGuest) RegressionFailures(ctx context.Context, base, candidate map[string]string) (map[string]bool, error) {
	mixed, failed := maps.Clone(base), map[string]bool{}
	for name, text := range candidate {
		if templateTestFile(name) {
			mixed[name] = text
		}
	}
	for _, check := range self.suites {
		output, exit, err := self.CheckTree(ctx, mixed, check, ProgramSha256{}, nil)
		if err != nil {
			return nil, err
		}
		report, err := templateRunnerReport(check.Reader, output, exit)
		if err != nil {
			return nil, err
		}
		for name, passed := range report.tests {
			if !passed {
				failed[name] = true
			}
		}
	}
	return failed, nil
}

// A run of a released template's rows under the workspace the product opens for a claimed run.
func newTemplateTestProofs(id, language string, base map[string]string, tools ...string) (*templateRun, *templateTestProofGuest, *programTemplateRun) {
	run, steps := newTemplateTestSteps(id, language, base, tools...)
	if id == "mutation" {
		suite := releaseTemplate("ci-gate").Template.Checks[slices.IndexFunc(releaseTemplate("ci-gate").Template.Checks, func(check ProgramTemplateCheck) bool { return check.Language == language })]
		run.checks = append(run.checks, suite)
		run.pins[suite.Tool+"@"+suite.Version], run.suites = sha256.Sum256([]byte(suite.Tool)), map[string]bool{templateCheckName(suite): true}
	}
	guest := &templateTestProofGuest{templateTestSteps: steps, base: base}
	for _, check := range run.checks {
		if check.Whole {
			guest.suites = append(guest.suites, check)
		}
	}
	scope := ProgramTemplateRunScope{RunId: NewId()}
	work := &programTemplateRun{private: guest, guard: &run.guard, limit: 100, programTemplateGuest: programTemplateGuest{target: ProgramTemplateCheckout{Scope: scope}, guest: guest,
		settings: run.settings, checks: run.checks, pins: run.pins, recheck: func(ctx context.Context, _ Id) error { return ctx.Err() }}}
	run.work = work
	run.recheck = func(ctx context.Context) (uint64, int, error) { return work.Meter(ctx, scope) }
	return run, guest, work
}

var (
	templateTestLimit  = regexp.MustCompile(`func (\w+)\(n int\) bool \{\n\treturn n ([<>]=?) (\d+)\n\}`)
	templateTestExpect = regexp.MustCompile(`func (Test\w+)\(t \*testing\.T\) \{([^\n]*)\n([^}]*)`)
	templateTestCall   = regexp.MustCompile(`if (!?)(\w+)\((\d+)\) \{`)
)

// What go test says of a tree whose functions each compare their one number, and whose tests each ask one of them.
// A line's "late N" fails that test the Nth time this very tree is run.
func templateTestGoSuite(tree map[string]string, run int) string {
	holds := map[string]func(n int) bool{}
	for _, text := range tree {
		for _, limit := range templateTestLimit.FindAllStringSubmatch(text, -1) {
			edge, _ := strconv.Atoi(limit[3])
			holds[limit[1]] = func(n int) bool {
				return limit[2] == ">" && n > edge || limit[2] == ">=" && n >= edge || limit[2] == "<" && n < edge || limit[2] == "<=" && n <= edge
			}
		}
	}
	var output strings.Builder
	for _, name := range slices.Sorted(maps.Keys(tree)) {
		if !strings.HasSuffix(name, "_test.go") {
			continue
		}
		for _, test := range templateTestExpect.FindAllStringSubmatch(tree[name], -1) {
			action := "pass"
			if call := templateTestCall.FindStringSubmatch(test[3]); call != nil && holds[call[2]] != nil {
				n, _ := strconv.Atoi(call[3])
				if holds[call[2]](n) != (call[1] == "!") {
					action = "fail"
				}
			}
			if strings.HasSuffix(test[2], fmt.Sprintf("late %d", run)) {
				action = "fail"
			}
			fmt.Fprintf(&output, "{\"Action\":\"run\",\"Package\":\"a.example/api\",\"Test\":%q}\n{\"Action\":%q,\"Package\":\"a.example/api\",\"Test\":%q}\n", test[1], action, test[1])
		}
	}
	return output.String()
}

// Gremlins over the same tree: each comparison's boundary, killed where a test fails on it.
func templateTestGremlins(tree map[string]string) string {
	type mutation struct {
		Line   int    `json:"line"`
		Column int    `json:"column"`
		Type   string `json:"type"`
		Status string `json:"status"`
	}
	type file struct {
		Name      string     `json:"file_name"`
		Mutations []mutation `json:"mutations"`
	}
	files := []file{}
	for _, name := range slices.Sorted(maps.Keys(tree)) {
		if strings.HasSuffix(name, "_test.go") || path.Ext(name) != ".go" {
			continue
		}
		mutations, text := []mutation{}, tree[name]
		for _, at := range templateTestLimit.FindAllStringSubmatchIndex(text, -1) {
			sign := text[at[4]:at[5]]
			mutated := maps.Clone(tree)
			mutated[name] = text[:at[4]] + map[string]string{">": ">=", ">=": ">", "<": "<=", "<=": "<"}[sign] + text[at[5]:]
			status := "LIVED"
			if strings.Contains(templateTestGoSuite(mutated, 0), `"fail"`) {
				status = "KILLED"
			}
			before := text[:at[4]]
			mutations = append(mutations, mutation{Line: strings.Count(before, "\n") + 1, Column: at[4] - strings.LastIndex(before, "\n"), Type: "CONDITIONALS_BOUNDARY", Status: status})
		}
		files = append(files, file{Name: name, Mutations: mutations})
	}
	data, _ := json.Marshal(map[string]any{"files": files, "mutants_total": 1})
	return string(data)
}

// The base of the mutation cases: three limits, of which only the last one's edge is tested.
var templateTestLimits = map[string]string{
	"go.mod":            "module a.example\n",
	"api/limit.go":      "package api\n\nfunc Low(n int) bool {\n\treturn n > 3\n}\n\nfunc High(n int) bool {\n\treturn n >= 9\n}\n\nfunc Last(n int) bool {\n\treturn n < 5\n}\n",
	"api/limit_test.go": "package api\n\nimport \"testing\"\n\nfunc TestLast(t *testing.T) {\n\tif Last(5) {\n\t\tt.Fatal(\"5 is not below\")\n\t}\n}\n",
}

// The source of a Go test that fails when call holds, with more as its first lines.
func templateTestEdge(name, call, more string) string {
	return "\nfunc " + name + "(t *testing.T) {" + more + "\n\tif " + call + " {\n\t\tt.Fatal(\"the edge moved\")\n\t}\n}\n"
}

// What each fixed mutant's test must be (§41.16) is measured by the run on its own two trees: the base's code under the
// new tests five times, and once more with that mutant alone back in it. Every filter it falls short of is the next
// attempt's to hear, and the enclave is never asked for a word of its own.
func TestProgramTemplateProvesMutants(t *testing.T) {
	const head = "package api\n\nimport \"testing\"\n"
	low, high := templateTestEdge("TestLow", "Low(3)", ""), templateTestEdge("TestHigh", "!High(9)", "")
	good := head + low + high
	for _, row := range []struct {
		name  string
		first map[string]string
		want  string
	}{
		{name: "proved"},
		{name: "a test that passes four times of five", first: map[string]string{"api/edge_test.go": head + high + templateTestEdge("TestLow", "Low(3)", " // late 4")}, want: "mutant test failed its filters: a.example/api/TestLow didn't pass five runs on the unchanged code"},
		{name: "a test no mutant fails", first: map[string]string{"api/edge_test.go": good + templateTestEdge("TestFar", "Low(1)", "")}, want: "new test a.example/api/TestFar has no mutant it fails on"},
		{name: "one test twice", first: map[string]string{"api/edge_test.go": head + low + strings.Replace(templateTestEdge("TestLowAgain", "Low(3)", ""), "the edge moved", "3 is over", 1)}, want: "new test a.example/api/TestLowAgain has no mutant it fails on"},
		{name: "a copy", first: map[string]string{"api/edge_test.go": head + low + high + templateTestEdge("TestHighAgain", "!High(9)", " // the same")}, want: "mutant test failed its filters: a.example/api/TestHigh says what another test says"},
		{name: "no assertion", first: map[string]string{"api/edge_test.go": head + low + strings.Replace(high, "t.Fatal(\"the edge moved\")", "println(\"t.Fatal()\") // t.Fatal()", 1)}, want: "mutant test failed its filters: a.example/api/TestHigh asserts nothing"},
		{name: "code changed in place of a test", first: map[string]string{"api/edge_test.go": head + low, "api/limit.go": strings.Replace(templateTestLimits["api/limit.go"], "n >= 9", "n+0 > 8", 1)}, want: "mutant test failed its filters: no test of the work fails on CONDITIONALS_BOUNDARY at api/limit.go:8"},
	} {
		func() {
			defer nameTestCase(t, row.name)()
			run, guest, _ := newTemplateTestProofs("mutation", "Go", maps.Clone(templateTestLimits), "Gremlins")
			runs := map[string]int{}
			guest.check = func(tree map[string]string, check ProgramTemplateCheck) string {
				if check.Reader == "gremlins" {
					return templateTestGremlins(tree)
				}
				key := fmt.Sprint(tree)
				runs[key]++
				return templateTestGoSuite(tree, runs[key])
			}
			guest.fix = func(request ProgramTemplateFixRequest) map[string]string {
				tree := maps.Clone(templateTestLimits)
				tree["api/edge_test.go"] = good
				if request.Attempt == 1 {
					maps.Copy(tree, row.first)
				}
				return tree
			}
			result, err := runTemplateTestSteps(t, run)
			if err != nil {
				t.Fatal(err)
			}
			told := []string{}
			for _, request := range guest.requests[1:] {
				told = append(told, request.Failure)
			}
			if row.want == "" && len(told) != 0 || row.want != "" && !slices.Equal(told, []string{row.want}) {
				t.Fatalf("the later attempts were told %q, want %q", told, row.want)
			}
			proofs := []string{}
			for _, mutant := range result.mutants {
				proofs = append(proofs, mutant.Test+" "+mutant.Mutant)
			}
			if result.fixed != 2 || result.left != 0 || !slices.Equal(proofs, []string{"a.example/api/TestLow CONDITIONALS_BOUNDARY at api/limit.go:4", "a.example/api/TestHigh CONDITIONALS_BOUNDARY at api/limit.go:8"}) || guest.asked != 0 {
				t.Fatalf("fixed %d, left %d by %q, with %d questions to the enclave", result.fixed, result.left, proofs, guest.asked)
			}
			if result.score == nil || *result.score != (ProgramTemplateMutationScore{Killed: 3, Covered: 3}) {
				t.Fatalf("the score is %+v", result.score)
			}
		}()
	}
}

// Each piece of evidence is one approved suite on a tree made of the exact pair the run holds. Another pair, a pair no
// witness saw, another row or a fault that isn't in the code gets nothing.
func TestProgramTemplateProofHoldsThePair(t *testing.T) {
	run, guest, work := newTemplateTestProofs("mutation", "Go", maps.Clone(templateTestLimits), "Gremlins")
	var seen []map[string]string
	guest.check = func(tree map[string]string, _ ProgramTemplateCheck) string {
		seen = append(seen, tree)
		return templateTestGoSuite(tree, 0)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	for _, check := range run.checks {
		artifact, _, err := work.Tool(ctx, check.Tool, check.Version)
		if err != nil {
			t.Fatal(err)
		}
		artifact.Close()
	}
	base, candidate := maps.Clone(run.guard.base), maps.Clone(run.guard.base)
	candidate["api/edge_test.go"] = "package api\n" + templateTestEdge("TestLow", "Low(3)", "")
	candidate["api/limit.go"] = strings.Replace(base["api/limit.go"], "n < 5", "n < 6", 1)
	work.candidate = maps.Clone(candidate)
	mutants, err := templateReadMutants("gremlins", []byte(templateTestGremlins(base)))
	if err != nil {
		t.Fatal(err)
	}
	seed, ok := mutants[0].seed(base["api/limit.go"])
	if !ok {
		t.Fatal("the report's mutant can't be put back")
	}
	suite := run.checks[1]
	ctx, cancel = context.WithTimeout(ctx, run.settings.TemplateFuzzTargetTimeout)
	defer cancel()
	prove := func(candidate map[string]string, proof templateProof, check ProgramTemplateCheck) error {
		_, _, err := work.prove(ctx, base, candidate, proof, check, run.pins[check.Tool+"@"+check.Version], templateCheckEnvironment())
		return err
	}
	if err := prove(candidate, templateProof{}, suite); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatalf("a pair with no witness: %v", err)
	}
	work.witnessed = true
	other := maps.Clone(candidate)
	other["api/edge_test.go"] += "// another\n"
	longer := suite
	longer.Command = append(slices.Clone(suite.Command), "-run=TestLow")
	for name, err := range map[string]error{
		"another tree":           prove(other, templateProof{}, suite),
		"a row that is no suite": prove(candidate, templateProof{}, run.checks[0]),
		"another command":        prove(candidate, templateProof{}, longer),
		"a fault in a test":      prove(candidate, templateProof{seed: &templateSeed{file: "api/edge_test.go", start: 0, end: 1, text: "P"}}, suite),
		"a fault that is none":   prove(candidate, templateProof{seed: &templateSeed{file: "api/limit.go", start: 0, end: 1, text: "p"}}, suite),
		"a fault past the file":  prove(candidate, templateProof{seed: &templateSeed{file: "api/limit.go", start: 9000, end: 9001, text: "p"}}, suite),
		"a file that isn't":      prove(candidate, templateProof{seed: &templateSeed{file: "api/none.go", start: 0, end: 0, text: "p"}}, suite),
	} {
		if !errors.Is(err, ErrProgramStandingNotCovered) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(seen) != 0 {
		t.Fatalf("%d of the refused proofs ran", len(seen))
	}
	for _, proof := range []templateProof{{}, {seed: &seed}, {finished: true}} {
		if err := prove(candidate, proof, suite); err != nil {
			t.Fatal(err)
		}
	}
	// the base's code under the finished tests, that code with the mutant, and the finished work as it is
	unchanged, mutated := maps.Clone(candidate), maps.Clone(candidate)
	unchanged["api/limit.go"] = base["api/limit.go"]
	mutated["api/limit.go"] = strings.Replace(base["api/limit.go"], "n > 3", "n >= 3", 1)
	if len(seen) != 3 || !maps.Equal(seen[0], unchanged) || !maps.Equal(seen[1], mutated) || !maps.Equal(seen[2], candidate) {
		t.Fatalf("the proofs ran on %q", seen)
	}
}

// Every tool's report says in its own form what a mutant changed. One that doesn't, or says it of another text, gives
// nothing to put back.
func TestProgramTemplateMutantSeeds(t *testing.T) {
	const code = "package api\n\nfunc Over(n int, s string) bool {\n\treturn n > 3 && s != \">\" // >\n}\n"
	const python = "def over(n):\n    return n > 3\n"
	const web = "export const over = (n) => '\U0001F600' && n > 3\n"
	const crate = "pub fn over(n: u32) -> bool {\n    n > 3\n}\n"
	for _, row := range []struct {
		name, file, text string
		mutant           templateMutant
		want             string
	}{
		{name: "Gremlins by its column", file: "api/over.go", text: code, mutant: templateMutant{Id: "CONDITIONALS_BOUNDARY", Edit: templateMutantEdit{Form: templateEditOperator, Line: 4, Column: 11}}, want: "n >= 3 &&"},
		{name: "Gremlins by the line's one operator", file: "api/over.go", text: code, mutant: templateMutant{Id: "INVERT_LOGICAL", Edit: templateMutantEdit{Form: templateEditOperator, Line: 4, Column: 2}}, want: "n > 3 || s"},
		{name: "an operator Gremlins alone knows", file: "api/over.go", text: code, mutant: templateMutant{Id: "INVERT_BITWISE", Edit: templateMutantEdit{Form: templateEditOperator, Line: 4, Column: 11}}},
		{name: "a line with no such operator", file: "api/over.go", text: code, mutant: templateMutant{Id: "INCREMENT_DECREMENT", Edit: templateMutantEdit{Form: templateEditOperator, Line: 4, Column: 11}}},
		{name: "a line past the file", file: "api/over.go", text: code, mutant: templateMutant{Id: "CONDITIONALS_BOUNDARY", Edit: templateMutantEdit{Form: templateEditOperator, Line: 40, Column: 11}}},
		{name: "StrykerJS in UTF-16 units", file: "src/over.ts", text: web, mutant: templateMutant{Edit: templateMutantEdit{Form: templateEditUtf16, Line: 1, Column: 36, EndLine: 1, EndColumn: 41, Text: "n >= 3"}}, want: "&& n >= 3\n"},
		{name: "cargo-mutants in characters", file: "src/over.rs", text: crate, mutant: templateMutant{Edit: templateMutantEdit{Form: templateEditRange, Line: 2, Column: 7, EndLine: 2, EndColumn: 8, Text: ">="}}, want: "n >= 3"},
		{name: "a range past its line", file: "src/over.rs", text: crate, mutant: templateMutant{Edit: templateMutantEdit{Form: templateEditRange, Line: 2, Column: 7, EndLine: 2, EndColumn: 80, Text: ">="}}},
		{name: "Cosmic Ray's difference", file: "api/over.py", text: python, mutant: templateMutant{Edit: templateMutantEdit{Form: templateEditDiff, Text: "--- mutation diff ---\n--- aapi/over.py\n+++ bapi/over.py\n@@ -1,2 +1,2 @@\n def over(n):\n-    return n > 3\n+    return n >= 3\n"}}, want: "return n >= 3\n"},
		{name: "a difference of an older file", file: "api/over.py", text: python, mutant: templateMutant{Edit: templateMutantEdit{Form: templateEditDiff, Text: "--- aapi/over.py\n+++ bapi/over.py\n@@ -1,2 +1,2 @@\n def over(n):\n-    return n > 4\n+    return n >= 4\n"}}},
		{name: "a report that doesn't say", file: "src/Over.kt", text: "fun over(n: Int) = n > 3\n"},
	} {
		func() {
			defer nameTestCase(t, row.name)()
			row.mutant.File = row.file
			seed, ok := row.mutant.seed(row.text)
			if ok != (row.want != "") {
				t.Fatalf("put back %t: %+v", ok, seed)
			}
			if ok && !strings.Contains(seed.apply(row.text), row.want) {
				t.Fatalf("the fault is %q", seed.apply(row.text))
			}
		}()
	}
	// the same code but for its spaces is no fault, and a Rust file's own tests may grow around one
	if seed := templateChange("api/over.go", code, strings.Replace(code, "n > 3", "n  >  3", 1)); !seed.equivalent("Go", code) {
		t.Fatal("a change of spaces counts as a fault")
	}
	tested := "\n\n" + crate + "\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn edge() {\n        assert!(!over(3));\n    }\n}\n"
	seed := templateSeed{file: "src/over.rs", start: strings.Index(crate, ">"), end: strings.Index(crate, "> 3") + 1, text: ">="}
	seed.start = seed.end - 1
	if moved, ok := seed.moved(crate, tested); !ok || !strings.Contains(moved.apply(tested), "n >= 3") {
		t.Fatalf("the fault moved to %+v: %t", moved, ok)
	}
	if _, ok := seed.moved(crate, strings.Replace(tested, "n > 3", "n > 4", 1)); ok {
		t.Fatal("a fault moved into other code")
	}
}

// A pytest report with Hypothesis's own statistics in it, as its plugin writes them. failed is what it says of the
// property, "" for one that passed.
func templateTestHypothesis(counts, failed string) string {
	const id = "tests/test_encode.py::test_round_trip"
	statistics := ""
	if counts != "" {
		statistics = `<properties><property name="hypothesis-statistics-` + id + `" value="` + base64.StdEncoding.EncodeToString([]byte(id+":\n\n  - during generate phase (0.05 seconds):\n    - Typical runtimes: &lt; 1ms\n    - "+counts+"\n  - Stopped because settings.max_examples=100\n")) + `"/></properties>`
	}
	fault := ""
	if failed != "" {
		fault = `<failure message="AssertionError">` + failed + `</failure>`
	}
	return `<testsuites><testsuite name="pytest" tests="2">` + statistics + `<testcase classname="tests.test_encode" name="test_two"/><testcase classname="tests.test_encode" name="test_round_trip">` + fault + `</testcase></testsuite></testsuites>`
}

// What makes a property count (§41.17) is read from the run's own reports: the inputs Hypothesis says it drew and threw
// away, the kept example failing on the code before the fix, and a fault put into the finished code that it notices.
func TestProgramTemplateProvesProperties(t *testing.T) {
	const encode, file = "pipeline/encode.py", "tests/test_encode.py"
	const broken = "def encode(words):\n    return \",\".join(words)\n\n\ndef decode(text):\n    return text.split(\",\")\n"
	const mended = "def encode(words):\n    return quoted(\",\").join(words)\n\n\ndef decode(text):\n    return text.split(\",\")\n"
	const two = "from pipeline.encode import decode, encode\n\n\ndef test_two():\n    assert decode(encode([\"a\", \"b\"])) == [\"a\", \"b\"]\n"
	property := func(example string) string {
		return two + "\n\n" + example + "@given(st.lists(st.text()))\ndef test_round_trip(words):\n    assert decode(encode(words)) == words\n"
	}
	kept := map[string]string{encode: mended, file: property("@example([\"a,b\"])\n")}
	for _, row := range []struct {
		name string
		// what the first attempt hands in, and what the library says of it
		first  map[string]string
		counts string
		blind  bool
		want   string
	}{
		{name: "proved", counts: "97 passing examples, 0 failing examples, 3 invalid examples"},
		{name: "a report with no statistics", first: kept, want: "nothing says how many inputs it tried"},
		{name: "one input in ten discarded", first: kept, counts: "90 passing examples, 0 failing examples, 10 invalid examples", want: "it discarded 10 of 100 inputs, and fewer than one in ten may be"},
		{name: "no input kept", first: map[string]string{encode: mended, file: property("")}, counts: "100 passing examples, 0 failing examples, 0 invalid examples", want: "it keeps no input that failed"},
		{name: "an input that never failed", first: map[string]string{encode: mended, file: property("@example([\"a\"])\n")}, counts: "100 passing examples, 0 failing examples, 0 invalid examples", want: "the input it keeps doesn't fail on the code before the fix"},
		{name: "no fault noticed", first: kept, counts: "100 passing examples, 0 failing examples, 0 invalid examples", blind: true, want: "it noticed no fault put into the code it calls"},
	} {
		func() {
			defer nameTestCase(t, row.name)()
			base := map[string]string{"pyproject.toml": "[project]\n", encode: broken, file: two}
			run, guest, _ := newTemplateTestProofs("properties", "Python", base, "Hypothesis")
			first, faults := false, 0
			guest.check = func(tree map[string]string, _ ProgramTemplateCheck) string {
				if !strings.Contains(tree[file], "test_round_trip") {
					return `<testsuites><testsuite name="pytest" tests="1"><testcase classname="tests.test_encode" name="test_two"/></testsuite></testsuites>`
				}
				counts, blind := "100 passing examples, 0 failing examples, 0 invalid examples", false
				if first {
					counts, blind = row.counts, row.blind
				}
				switch tree[encode] {
				case broken:
					if strings.Contains(tree[file], "@example([\"a,b\"])") {
						return templateTestHypothesis("", "E       Falsifying explicit example: test_round_trip(\nE           words=['a,b'],\nE       )")
					}
					return templateTestHypothesis("2 passing examples, 1 failing examples, 0 invalid examples", "E       Falsifying example: test_round_trip(\nE           words=['a,b'],\nE       )")
				case mended:
					return templateTestHypothesis(counts, "")
				}
				// the finished code with a fault of the run's own in it
				if faults++; blind || faults == 1 {
					return templateTestHypothesis(counts, "")
				}
				return templateTestHypothesis("0 passing examples, 1 failing examples, 0 invalid examples", "E       Falsifying example: test_round_trip(")
			}
			guest.fix = func(request ProgramTemplateFixRequest) map[string]string {
				tree := maps.Clone(base)
				maps.Copy(tree, kept)
				if first = request.Attempt == 1 && row.want != ""; first {
					maps.Copy(tree, row.first)
				}
				faults = 0
				return tree
			}
			result, err := runTemplateTestSteps(t, run)
			if err != nil {
				t.Fatal(err)
			}
			told := []string{}
			for _, request := range guest.requests[1:] {
				told = append(told, request.Failure)
			}
			if want := "invalid property or missing regression: tests.test_encode/test_round_trip: " + row.want; row.want == "" && len(told) != 0 || row.want != "" && !slices.Equal(told, []string{want}) {
				t.Fatalf("the later attempts were told %q, want %q", told, want)
			}
			if result.proposed != 1 || !maps.Equal(result.tree, func() map[string]string {
				tree := maps.Clone(base)
				maps.Copy(tree, kept)
				return tree
			}()) || guest.asked != 0 || faults != 2 {
				t.Fatalf("added %d by %d faults and %d questions to the enclave", result.proposed, faults, guest.asked)
			}
		}()
	}
}

// What no evidence can come of is never handed to an agent (§41.29): the finding stands, a note says what is missing, and
// nothing is spent. A finding beside it that can be proved is worked on, and the counts claim that one alone.
func TestProgramTemplateLeavesWhatCannotBeProved(t *testing.T) {
	// the CI gate where no host's finished run can be read
	run, guest, _ := newTemplateTestProofs("ci-gate", "Go", maps.Clone(templateTestLimits), "Go")
	guest.nowhere = templateNoCiRun
	guest.check = func(tree map[string]string, _ ProgramTemplateCheck) string {
		return strings.Replace(templateTestGoSuite(tree, 0), `"pass"`, `"fail"`, 1)
	}
	result, err := runTemplateTestSteps(t, run)
	if err != nil {
		t.Fatal(err)
	}
	words := templateRunOutcome("CI gate and fast test loop", result, nil)
	if len(guest.requests) != 0 || result.left != 1 || result.tree != nil || words.State != ProgramTemplateRunQuiet ||
		words.Words != "CI gate and fast test loop: 0 fixed, 1 left; no fix can be proved here: "+templateNoCiRun ||
		len(words.Notes) != 1 || words.Notes[0].Kind != ProgramTemplateNoteUnmeasured || words.Notes[0].Text != "No fix of it can be proved here: "+templateNoCiRun {
		t.Fatalf("%d attempts at %+v with %+v", len(guest.requests), words, words.Notes)
	}

	// rapid never says how many inputs it threw away, so nobody is asked for a property in Go
	run, guest, _ = newTemplateTestProofs("properties", "Go", map[string]string{"go.mod": "module a.example\n", "api/user.go": "package api\n\nfunc ParseUser(line string) string { return line }\n"}, "rapid")
	guest.check = func(map[string]string, ProgramTemplateCheck) string { return templateSuiteOutput("TestUser") }
	if result, err = runTemplateTestSteps(t, run); err != nil {
		t.Fatal(err)
	}
	if len(guest.requests) != 0 || result.left != 0 || len(result.notes) != 1 || result.notes[0].Text != "No property asked for in Go, 1 without one: rapid doesn't report how many inputs it discards" {
		t.Fatalf("%d attempts, %d left, with %+v", len(guest.requests), result.left, result.notes)
	}

	// one of two survivors is a change the report doesn't describe
	const head = "package api\n\nimport \"testing\"\n"
	run, guest, _ = newTemplateTestProofs("mutation", "Go", maps.Clone(templateTestLimits), "Gremlins")
	guest.check = func(tree map[string]string, check ProgramTemplateCheck) string {
		if check.Reader == "gremlins" {
			return strings.Replace(templateTestGremlins(tree), "CONDITIONALS_BOUNDARY", "INVERT_SOMETHING", 1)
		}
		return templateTestGoSuite(tree, 0)
	}
	guest.fix = func(request ProgramTemplateFixRequest) map[string]string {
		if strings.Contains(request.Failure, "INVERT_SOMETHING") {
			t.Errorf("the agent was given %q", request.Failure)
		}
		tree := maps.Clone(templateTestLimits)
		// the one that stands moves by two lines, and is still that one
		tree["api/limit.go"] = strings.Replace(tree["api/limit.go"], "package api\n", "package api\n\n// The limits of a request.\n", 1)
		tree["api/edge_test.go"] = head + templateTestEdge("TestHigh", "!High(9)", "")
		if request.Attempt == 1 {
			// a test for the one that can't be put back has nothing to show for it
			tree["api/edge_test.go"] += templateTestEdge("TestLow", "Low(3)", "")
		}
		return tree
	}
	if result, err = runTemplateTestSteps(t, run); err != nil {
		t.Fatal(err)
	}
	if len(guest.requests) != 2 || guest.requests[1].Failure != "new test a.example/api/TestLow has no mutant it fails on" || result.fixed != 1 || result.left != 1 ||
		len(result.notes) != 1 || result.notes[0].Text != "No fix of it can be proved here: Gremlins doesn't report what the mutant changed" {
		t.Fatalf("fixed %d and left %d in %d attempts with %+v", result.fixed, result.left, len(guest.requests), result.notes)
	}

	// what the enclave's own checker says when it is asked all the same: it has no evidence to bring but Guardrails' none
	for _, row := range []struct{ template, unproved, refused string }{
		{template: "guardrails"},
		{template: "ci-gate", unproved: templateNoCiRun, refused: "Nothing was finished: " + templateNoCiRun + "."},
		{template: "mutation", refused: "Nothing was finished: the run itself collects this template's evidence."},
		{template: "properties", refused: "Nothing was finished: the run itself collects this template's evidence."},
	} {
		func() {
			defer nameTestCase(t, row.template)()
			native := &programTemplateNativeRun{programTemplateNativeGuest: programTemplateNativeGuest{checkout: ProgramTemplateCheckout{Template: row.template}}}
			evidence, err := native.FinishEvidence(t.Context(), nil, nil)
			if native.unproved() != row.unproved || (err != nil) != (row.refused != "") || err != nil && !strings.Contains(err.Error(), row.refused) || evidence.Ci != nil {
				t.Fatalf("it said %q and %v", native.unproved(), err)
			}
		}()
	}
}

// The gate's five runs are the run's own, whatever a worker says of them, and the host's part stays the worker's to
// read (§41.15).
func TestProgramTemplateGateRunsItsTestsItself(t *testing.T) {
	base := maps.Clone(templateTestLimits)
	base["api/clock_test.go"] = "package api\n\nimport \"testing\"\n\nfunc TestClock(t *testing.T) {\n\tif Last(9) {\n\t\tt.Fatal(\"late\")\n\t}\n}\n"
	run, guest, _ := newTemplateTestProofs("ci-gate", "Go", base, "Go")
	guest.evidence.Ci = &ProgramTemplateCiEvidence{Required: []string{"suite"}, Conclusions: map[string]string{"suite": "success"}, ChangedTests: map[string][5]bool{"TestNobodyRan": {true, true, true, true, true}},
		FastDurations: []time.Duration{time.Minute}, FastLimit: 10 * time.Minute, PinsVerified: true, Frozen: true, WorkflowLint: true}
	runs := map[string]int{}
	guest.check = func(tree map[string]string, _ ProgramTemplateCheck) string {
		key := fmt.Sprint(tree)
		runs[key]++
		if maps.Equal(tree, base) {
			return strings.Replace(templateTestGoSuite(tree, 0), `"Action":"pass","Package":"a.example/api","Test":"TestClock"`, `"Action":"fail","Package":"a.example/api","Test":"TestClock"`, 1)
		}
		return templateTestGoSuite(tree, runs[key])
	}
	guest.fix = func(request ProgramTemplateFixRequest) map[string]string {
		tree := maps.Clone(base)
		tree["api/clock_test.go"] = strings.Replace(tree["api/clock_test.go"], ".T) {", ".T) { // waits"+map[int]string{1: " late 5"}[request.Attempt], 1)
		return tree
	}
	result, err := runTemplateTestSteps(t, run)
	if err != nil {
		t.Fatal(err)
	}
	if len(guest.requests) != 2 || guest.requests[1].Failure != "test a.example/api/TestClock failed the five shuffled runs" || result.fixed != 1 || guest.asked != 2 {
		t.Fatalf("fixed %d in %d attempts: %+v", result.fixed, len(guest.requests), guest.requests)
	}
}

// A test that two rows report has to pass in both, whichever of them runs last.
func TestProgramTemplateProofTakesATestsWorstRow(t *testing.T) {
	const name = "a.example/api/TestLast"
	run, guest, work := newTemplateTestProofs("ci-gate", "Go", maps.Clone(templateTestLimits), "Go")
	again := run.checks[0]
	again.Tool = "Go again"
	run.checks = append(run.checks, again)
	run.pins[again.Tool+"@"+again.Version] = sha256.Sum256([]byte(again.Tool))
	work.checks = run.checks
	failing := ""
	guest.check = func(tree map[string]string, check ProgramTemplateCheck) string {
		if output := templateTestGoSuite(tree, 0); check.Tool != failing {
			return output
		} else {
			return strings.ReplaceAll(output, `"pass"`, `"fail"`)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), run.settings.TemplateFuzzTargetTimeout)
	defer cancel()
	for _, check := range run.checks {
		artifact, _, err := work.Tool(ctx, check.Tool, check.Version)
		if err != nil {
			t.Fatal(err)
		}
		artifact.Close()
	}
	candidate := maps.Clone(run.guard.base)
	candidate["api/limit.go"] += "\n// The limits of a request.\n"
	work.candidate, work.witnessed = maps.Clone(candidate), true
	proofs := &templateProofs{run: run, work: work, tree: candidate}
	for _, failing = range []string{"", run.checks[0].Tool, again.Tool} {
		passes, err := proofs.five(ctx, []int{0, 1}, templateProof{finished: true}, map[int][]string{0: {name}, 1: {name}})
		if err != nil {
			t.Fatal(err)
		}
		if runs, ok := passes[name]; !ok || runs != [templateProofPasses]bool{failing == "", failing == "", failing == "", failing == "", failing == ""} {
			t.Fatalf("with %q failing the test's runs are %v", failing, passes)
		}
	}
}

// Which text is a test's own, in each language whose tests a run reads.
func TestProgramTemplateTestTexts(t *testing.T) {
	for _, row := range []struct {
		language, file, text string
		id                   string
		name                 string
		asserts              bool
		body                 string
	}{
		{language: "Go", file: "api/user_test.go", text: "package api\n\n// func TestNone(t *testing.T) {}\nfunc TestUser(t *testing.T) {\n\tif len(\"}\") != 1 {\n\t\tt.Fatal(\"}\")\n\t}\n}\n", id: "a.example/api/TestUser", name: "TestUser", asserts: true, body: "t.Fatal(\"}\")\n\t}\n}"},
		{language: "Go", file: "api/open_test.go", text: "package api\n\nfunc TestOpen(t *testing.T) {\n\terr := open()\n\tprintln(err.Error())\n}\n", id: "a.example/api/TestOpen", name: "TestOpen", body: "println(err.Error())\n}"},
		{language: "Go", file: "api/shut_test.go", text: "package api\n\nfunc TestShut(t *testing.T) {\n\tif shut() {\n\t\tt.Error(\"shut\")\n\t}\n}\n", id: "a.example/api/TestShut", name: "TestShut", asserts: true, body: "t.Error(\"shut\")\n\t}\n}"},
		{language: "Python", file: "tests/test_user.py", text: "import pytest\n\n\n@example(\"a\",\n         2)\n@given(st.text())\ndef test_user(text):\n    \"\"\"assert\n\nnothing\"\"\"\n    print(text)\n\n\ndef helper():\n    assert True\n", id: "tests.test_user/test_user[a]", name: "test_user", body: "print(text)\n"},
		{language: "Rust", file: "src/user.rs", text: "fn user<'a>(name: &'a str) -> char { '}' }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore]\n    fn is_user() {\n        assert_eq!(user(r#\"a\"}\"#), '}');\n    }\n}\n", id: "engine/tests::is_user", name: "is_user", asserts: true, body: "'}');\n    }"},
		{language: "TypeScript and JavaScript", file: "src/user.test.ts", text: "import { test } from 'vitest'\ntest('keeps a (user)', () => {\n  expect(user(`)`)).toBe(1)\n})\n", id: "/work/src/user.test.ts/users keeps a (user)", name: "keeps a (user)", asserts: true, body: ".toBe(1)\n})"},
	} {
		func() {
			defer nameTestCase(t, row.language+" "+row.name)()
			texts := templateTestTexts(row.language, map[string]string{row.file: row.text, "vendor/" + row.file: row.text, "README.md": row.text})
			if len(texts) != 1 {
				t.Fatalf("read %+v", texts)
			}
			test := texts[0]
			if test.name != row.name || !test.named(row.language, row.id) || test.named(row.language, "other/none") || test.asserts(row.language) != row.asserts || !strings.HasSuffix(test.body, row.body) {
				t.Fatalf("read %+v", test)
			}
			if row.language == "Python" && !strings.HasPrefix(test.above, "@example(") {
				t.Fatalf("above it stands %q", test.above)
			}
			copied := test
			copied.name, copied.body = "other", strings.ReplaceAll(test.body, "\n", "\n ")
			if row.language != "Python" && copied.key(row.language) != test.key(row.language) {
				t.Fatalf("a copy reads %q, want %q", copied.key(row.language), test.key(row.language))
			}
		}()
	}
}
