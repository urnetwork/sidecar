//go:build !ios_extension && !sidecar_http

// Machine-form controls include clean exits with findings and unreadable
// reports. The agent's final reply is deliberately absent from every input.
package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Compare complete suites by identity and require a regression witness on
// the base. A retry, a skip, or a replacement with the same count fails.
func TestProgramTemplateRunnerReports(t *testing.T) {
	junit := func(data string) *templateMachineReport {
		t.Helper()
		report, err := templateRunnerReport("junit", []byte("<testsuite>"+data+"</testsuite>"), 0)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	base := junit(`<testcase name="original"/>`)
	if err := base.against(base, nil); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{
		`<testcase name="replacement"/>`,
		`<testcase name="original"><skipped/></testcase>`,
		`<testcase name="original"><flakyFailure/></testcase>`,
		`<testcase name="original"><rerunFailure/></testcase>`,
		`<testcase name="original"/><testcase name="original"/>`,
	} {
		if junit(candidate).against(base, nil) == nil {
			t.Fatalf("accepted suite %s", candidate)
		}
	}
	added := junit(`<testcase name="original"/><testcase name="regression"/>`)
	if added.against(base, nil) == nil || added.against(base, map[string]bool{"/regression": true}) != nil {
		t.Fatal("regression witness ignored")
	}
}

// A test skipped on the base and still skipped is no worse than the base
// (§41.15), whichever runner says so. One that ran there and is skipped now is,
// and so is one that now fails, runs twice or is new.
func TestProgramTemplateStillSkipped(t *testing.T) {
	run := `{"Action":"run","Package":"api","Test":"%[1]s"}` + "\n"
	for _, runner := range []struct {
		reader, before, between, after string
		outcomes                       map[string]string
	}{
		{reader: "test2json", outcomes: map[string]string{
			"pass": run + `{"Action":"pass","Package":"api","Test":"%[1]s"}` + "\n",
			"skip": run + `{"Action":"skip","Package":"api","Test":"%[1]s"}` + "\n",
			"fail": run + `{"Action":"fail","Package":"api","Test":"%[1]s"}` + "\n",
		}},
		{reader: "junit", before: "<testsuite>", after: "</testsuite>", outcomes: map[string]string{
			"pass": `<testcase name="%s"/>`, "skip": `<testcase name="%s"><skipped/></testcase>`, "fail": `<testcase name="%s"><failure/></testcase>`,
		}},
		{reader: "vitest", before: `{"testResults":[{"name":"api","assertionResults":[`, between: ",", after: `]}]}`, outcomes: map[string]string{
			"pass": `{"fullName":"%s","status":"passed"}`, "skip": `{"fullName":"%s","status":"skipped"}`, "fail": `{"fullName":"%s","status":"failed"}`,
		}},
	} {
		// pairs of a test's name and its outcome
		report := func(tests ...string) *templateMachineReport {
			t.Helper()
			var cases []string
			for i := 0; i < len(tests); i += 2 {
				cases = append(cases, fmt.Sprintf(runner.outcomes[tests[i+1]], tests[i]))
			}
			result, err := templateRunnerReport(runner.reader, []byte(runner.before+strings.Join(cases, runner.between)+runner.after), 0)
			if err != nil {
				t.Fatalf("%s %v: %v", runner.reader, tests, err)
			}
			return result
		}
		base := report("Parse", "pass", "Darwin", "skip")
		for _, tests := range [][]string{{"Parse", "pass", "Darwin", "skip"}, {"Parse", "pass", "Darwin", "pass"}} {
			if err := report(tests...).against(base, nil); err != nil {
				t.Errorf("%s: %v against a base that skips Darwin: %v", runner.reader, tests, err)
			}
		}
		for _, tests := range [][]string{
			{"Parse", "skip", "Darwin", "skip"},
			{"Parse", "fail", "Darwin", "skip"},
			{"Parse", "pass", "Darwin", "fail"},
			{"Parse", "pass", "Darwin", "skip", "Darwin", "skip"},
			{"Parse", "pass"},
			{"Parse", "pass", "Darwin", "skip", "New", "skip"},
		} {
			if report(tests...).against(base, nil) == nil {
				t.Errorf("%s: %v passes against a base that skips Darwin", runner.reader, tests)
			}
		}
		if report("Parse", "skip").against(report("Parse", "fail"), nil) == nil {
			t.Errorf("%s: a skip passes for a test that failed on the base", runner.reader)
		}
		// a test the work deletes is refused beside one that is still skipped
		if err := templateLostTest([]*templateMachineReport{base}, []*templateMachineReport{report("Darwin", "skip")}); err == nil || !strings.Contains(err.Error(), "removes the test ") {
			t.Errorf("%s: a deleted test is refused with %v", runner.reader, err)
		}
	}
}

// The reader counts results even on exit zero. A broken stream cannot grant a pass.
func TestProgramTemplateReaderVerdicts(t *testing.T) {
	test := `{"Action":"run","Package":"api","Test":"TestParser"}
{"Action":"pass","Package":"api","Test":"TestParser"}
`
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"staticcheck"}},"results":[{"ruleId":"SA4006","locations":[{"physicalLocation":{"artifactLocation":{"uri":"api/user.go"},"region":{"startLine":42}}}]}]}]}`
	bazel := `{"id":{"testSummary":{"label":"//api:unit"}},"testSummary":{"overallStatus":"FLAKY"}}
{"finished":{"exitCode":{"code":0}}}
`
	// deadcode exits zero and nests every function of a package in one object
	deadcode := `[{"Name":"api","Path":"example/api","Funcs":[{"Name":"stale","Position":{"File":"api/user.go","Line":7,"Col":6},"Generated":false,"Marker":false},{"Name":"T.unused","Position":{"File":"api/user.go","Line":19,"Col":10},"Generated":false,"Marker":false}]}]`
	mutation := `{"schemaVersion":"1","files":{"x.go":{"mutants":[{"id":"1","status":"Killed","location":{"start":{"line":1}}},{"id":"2","status":"Survived","location":{"start":{"line":2}}}]}}}`
	for _, row := range []struct {
		reader string
		output string
		exit   int
		want   int
	}{
		{reader: "test2json", output: test},
		{reader: "test2json", output: test + test, want: 1},
		{reader: "test2json", output: strings.Split(test, "\n")[0], want: -1},
		{reader: "test2json", output: test, exit: 1, want: -1},
		{reader: "vitest", output: `{"testResults":[{"assertionResults":[{"fullName":"case","status":"passed","retryCount":1}]}]}`, want: 1},
		{reader: "junit", output: `<testsuite tests="2"><testcase name="one"/></testsuite>`, want: -1},
		{reader: "junit", output: `<testsuite><testcase name="one"/></testsuite>garbage`, want: -1},
		// nextest ends with 100 for a test that failed, or passed on a retry its profile counts as flaky
		{reader: "nextest", output: `<testsuites><testsuite name="engine"><testcase name="timer"><flakyFailure/></testcase><testcase name="parse"/></testsuite></testsuites>`, exit: 100, want: 1},
		{reader: "nextest", output: `<testsuites><testsuite name="engine"><testcase name="parse"/></testsuite></testsuites>`},
		{reader: "nextest", output: `<testsuites><testsuite name="engine"><testcase name="parse"/></testsuite></testsuites>`, exit: 4, want: -1},
		{reader: "sarif", output: sarif, want: 1},
		{reader: "sarif", output: sarif[:len(sarif)-3], exit: 1, want: -1},
		{reader: "sarif", output: `{"version":"2.1.0","runs":[]}`, want: -1},
		{reader: "bazel", output: bazel, want: 1},
		{reader: "bazel", output: strings.Split(bazel, "\n")[0], want: -1},
		{reader: "golangci", output: `{"Issues":[{"FromLinter":"errcheck"},{"FromLinter":"errcheck"},{"FromLinter":"errcheck"}]}`, want: 3},
		{reader: "json", output: `[{"name":"unused"},{"name":"stale"}]`, want: 2},
		{reader: "deadcode", output: deadcode, want: 2},
		{reader: "deadcode", output: `null`},
		{reader: "deadcode", output: deadcode[:len(deadcode)-4], want: -1},
		{reader: "deadcode", output: `null`, exit: 1, want: -1},
		{reader: "deadcode", output: `[{"Name":"api","Path":"example/api","Funcs":[]}]`, want: -1},
		{reader: "mutation", output: mutation, want: 1},
		{reader: "mutation", output: strings.Replace(mutation, "Survived", "unknown", 1), want: -1},
		{reader: "mutation", output: strings.ReplaceAll(strings.Replace(mutation, `"line":2`, `"line":1`, 1), "Killed", "Survived"), exit: 1, want: 1},
		{reader: "pit", output: `<mutations><mutation status="SURVIVED"><sourceFile>Calc.kt</sourceFile><lineNumber>7</lineNumber><mutator>Replace</mutator></mutation></mutations>`, want: 1},
		{reader: "unknown", output: `{}`, want: -1},
	} {
		result, err := templateRunnerReport(row.reader, []byte(row.output), row.exit)
		if row.want < 0 {
			if !errors.Is(err, errTemplateReport) || result != nil {
				t.Errorf("accepted %s %s", row.reader, row.output)
			}
		} else if err != nil || len(result.findings) != row.want {
			t.Errorf("%s got %+v %v want %d", row.reader, result, err, row.want)
		}
	}
}

// Go ends a failed subtest's parents and its package as failed too. That is one
// finding, and a package that fails with none of its tests is one of its own.
func TestProgramTemplateGoFailures(t *testing.T) {
	event := func(action, pkg, test string) string {
		if test != "" {
			test = `,"Test":"` + test + `"`
		}
		return `{"Action":"` + action + `","Package":"` + pkg + `"` + test + "}\n"
	}
	runs := event("run", "api", "FuzzParser") + event("run", "api", "FuzzParser/seed#0") + event("run", "api", "TestParser") + event("pass", "api", "TestParser")
	fuzz := runs + event("fail", "api", "FuzzParser/seed#0") + event("fail", "api", "FuzzParser") + event("fail", "api", "")
	for _, row := range []struct {
		output string
		want   []string
		tests  int
	}{
		{output: fuzz, want: []string{"api/FuzzParser/seed#0"}, tests: 3},
		{output: runs + event("fail", "api", "FuzzParser") + event("fail", "api", "FuzzParser/seed#0"), want: []string{"api/FuzzParser/seed#0"}, tests: 3},
		{output: runs + event("pass", "api", "FuzzParser/seed#0") + event("fail", "api", "FuzzParser") + event("fail", "api", ""), want: []string{"api/FuzzParser"}, tests: 3},
		{output: runs + event("pass", "api", "FuzzParser/seed#0") + event("pass", "api", "FuzzParser") + event("fail", "api", ""), want: []string{"api"}, tests: 3},
		{output: fuzz + event("fail", "api/client", ""), want: []string{"api/FuzzParser/seed#0", "api/client"}, tests: 3},
		{output: fuzz + event("skip", "api/doc", ""), want: []string{"api/FuzzParser/seed#0"}, tests: 3},
		{output: runs + event("pass", "api", "FuzzParser/seed#0") + event("skip", "api", "FuzzParser") + event("skip", "api/doc", ""), want: []string{"api/FuzzParser"}, tests: 3},
	} {
		report, err := templateRunnerReport("test2json", []byte(row.output), 1)
		if err != nil || !slices.Equal(report.findings, row.want) || len(report.tests) != row.tests {
			t.Errorf("a run of %s found %+v, %v", row.output, report, err)
			continue
		}
		if parent := "api/FuzzParser"; row.want[0] != "api" && report.tests[parent] {
			t.Errorf("%s passes under %s", parent, row.want[0])
		}
		baseline, err := templateReadCheck("test2json", []byte(row.output), 1)
		if err != nil || len(baseline) != len(row.want) {
			t.Errorf("an install over %s found %q, %v", row.output, baseline, err)
		}
	}
}

// A fix moves what is below it. A finding left alone is the same finding on
// its new line, and one on another file or with other words is a new one.
func TestProgramTemplateFindingMoves(t *testing.T) {
	report := func(findings ...string) *templateMachineReport {
		return &templateMachineReport{findings: findings}
	}
	golangci := func(file string, line string) string {
		return `{"FromLinter":"errcheck","Text":"unchecked error","SourceLines":["\tparse()"],"Pos":{"Filename":"` + file + `","Offset":9` + line + `,"Line":` + line + `,"Column":2}}`
	}
	for _, row := range []struct {
		before string
		moved  string
		other  string
	}{
		{before: golangci("api/user.go", "42"), moved: golangci("api/user.go", "44"), other: golangci("api/team.go", "42")},
		{before: "SA4006 api/user.go:42 error suppressions=0", moved: "SA4006 api/user.go:44 error suppressions=0", other: "SA4006 api/team.go:42 error suppressions=0"},
		{before: "web/user.ts(4,2): error TS2304: name", moved: "web/user.ts(9,2): error TS2304: name", other: "web/user.ts(4,2): error TS2322: name"},
		{before: `web/user.ts {"ruleId":"no-var","line":4,"message":"var"}`, moved: `web/user.ts {"ruleId":"no-var","line":5,"message":"var"}`, other: `web/team.ts {"ruleId":"no-var","line":4,"message":"var"}`},
	} {
		base := report(row.before, row.before)
		if err := report(row.moved).against(base, nil); err != nil {
			t.Errorf("a moved finding is new: %v", err)
		}
		if report(row.other).against(base, nil) == nil {
			t.Errorf("another finding %s passes for %s", row.other, row.before)
		}
		if report(row.moved, row.moved, row.moved).against(base, nil) == nil {
			t.Errorf("a third %s passes for two", row.moved)
		}
	}
}

// Of findings that differ in their line alone, the ones fixed are those whose lines nothing names any more. One line may
// have moved all of them, and then it is by their number.
func TestProgramTemplateGoneFindings(t *testing.T) {
	const low, high, last = "api/limit.go:4 CONDITIONALS_BOUNDARY", "api/limit.go:8 CONDITIONALS_BOUNDARY", "api/limit.go:12 CONDITIONALS_BOUNDARY"
	for _, row := range []struct {
		after []string
		gone  []bool
		whole bool
	}{
		{after: []string{low, high, last}, gone: []bool{false, false, false}, whole: true},
		{after: []string{high, last}, gone: []bool{true, false, false}, whole: true},
		{after: []string{last}, gone: []bool{true, true, false}, whole: true},
		{after: []string{low}, gone: []bool{false, true, true}, whole: true},
		{after: []string{"api/limit.go:9 CONDITIONALS_BOUNDARY", last}, gone: []bool{false, true, false}, whole: true},
		{gone: []bool{true, true, true}, whole: true},
		{after: []string{high, high, high, high}, gone: []bool{false, false, false}},
		{after: []string{"api/other.go:4 CONDITIONALS_BOUNDARY"}, gone: []bool{true, true, true}},
	} {
		if gone, whole := templateGoneFindings([]string{low, high, last}, row.after); !slices.Equal(gone, row.gone) || whole != row.whole {
			t.Errorf("after %q are gone %t, whole %t", row.after, gone, whole)
		}
	}
}

// Only a suite that passed without a base test had it removed. One that broke
// before it got there is a failure to fix.
func TestProgramTemplateLostTest(t *testing.T) {
	base := []*templateMachineReport{{}, {tests: map[string]bool{"api/Parse": true, "api/Read": true}}}
	for _, row := range []struct {
		report *templateMachineReport
		lost   bool
	}{
		{report: &templateMachineReport{tests: map[string]bool{"api/Parse": true}}, lost: true},
		{report: &templateMachineReport{tests: map[string]bool{"api/Parse": true}, findings: []string{"api"}}},
		{report: &templateMachineReport{tests: map[string]bool{"api/Parse": true, "api/Read": true, "api/New": true}}},
	} {
		err := templateLostTest(base, []*templateMachineReport{{}, row.report})
		if (err != nil) != row.lost || err != nil && !strings.Contains(err.Error(), "removes the test api/Read") {
			t.Errorf("%+v is refused with %v", row.report, err)
		}
	}
}

// The end of a run states the counts by the linter which found them, whatever
// tool ran it, and leaves out a rule the person paused.
func TestProgramTemplateFailedChecks(t *testing.T) {
	checks := []ProgramTemplateCheck{{Language: "Go", Tool: "golangci-lint", Reader: "golangci"}, {Language: "Go", Tool: "deadcode", Reader: "deadcode"}, {Language: "Go", Tool: "staticcheck", Reader: "json-lines"}}
	issue := `{"FromLinter":"errcheck","Text":"unchecked error"}`
	reports := []*templateMachineReport{{findings: []string{issue, issue, issue}}, {findings: []string{"stale", "unused"}}, {findings: []string{"paused"}}}
	if got := templateFailedChecks(checks, reports, map[string]bool{"Go/staticcheck": true}); got != "errcheck 3, deadcode 2" {
		t.Fatalf("the failed checks read %q", got)
	}
}

// A cap on what a linter prints hides findings before the reader counts them,
// so every invocation in the release turns its tool's own caps off (§41.10).
func TestProgramTemplateDisplayCapsOff(t *testing.T) {
	caps := map[string][]string{
		"golangci-lint": {"--max-issues-per-linter=0", "--max-same-issues=0"},
		"biome":         {"--max-diagnostics=none"},
	}
	checked := map[string]int{}
	for _, program := range readTemplateRelease(templateRelease) {
		for _, check := range program.Template.Checks {
			for _, flag := range caps[check.Command[0]] {
				checked[check.Command[0]]++
				if !slices.Contains(check.Command, flag) {
					t.Errorf("%s runs %s without %s", program.Name, check.Tool, flag)
				}
			}
		}
	}
	if checked["golangci-lint"] == 0 || checked["biome"] == 0 {
		t.Fatal("the release runs neither linter", checked)
	}
}

// Weekly mutation scores are ratios. Coverage is shown but it does not
// replace five passes, an assertion or a failed run against the mutant.
func TestProgramTemplateMutationGate(t *testing.T) {
	test := ProgramTemplateMutantTest{Test: "TestEdge", Built: true, Passes: [5]bool{true, true, true, true, true}, FailedOnMutant: true, Asserts: true}
	if test.refused() != "" {
		t.Fatal("valid test refused")
	}
	for _, change := range []func(*ProgramTemplateMutantTest){
		func(test *ProgramTemplateMutantTest) { test.Test = "" },
		func(test *ProgramTemplateMutantTest) { test.Passes[3] = false },
		func(test *ProgramTemplateMutantTest) { test.Built = false },
		func(test *ProgramTemplateMutantTest) { test.FailedOnMutant = false },
		func(test *ProgramTemplateMutantTest) { test.Asserts = false },
		func(test *ProgramTemplateMutantTest) { test.Duplicate = true },
		func(test *ProgramTemplateMutantTest) { test.Equivalent = true },
	} {
		candidate := test
		change(&candidate)
		if candidate.refused() == "" {
			t.Fatal("unsafe mutant test")
		}
	}
	previous := ProgramTemplateMutationScore{Killed: 71, Covered: 100}
	if !(ProgramTemplateMutationScore{Killed: 142, Covered: 200}).keeps(previous) || (ProgramTemplateMutationScore{Killed: 141, Covered: 200}).keeps(previous) || (ProgramTemplateMutationScore{}).keeps(previous) {
		t.Fatal("mutation regression")
	}
}
