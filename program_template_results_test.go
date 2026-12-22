//go:build !ios_extension && !sidecar_http

// Machine-form controls include clean exits with findings and unreadable
// reports. The agent's final reply is deliberately absent from every input.
package sidecar

import (
	"errors"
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
		{reader: "mutation", output: strings.Replace(mutation, `"line":2`, `"line":1`, 1), want: -1},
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
	test := ProgramTemplateMutantTest{Built: true, Passes: [5]bool{true, true, true, true, true}, FailedOnMutant: true, Asserts: true}
	if !test.accepted() {
		t.Fatal("valid test refused")
	}
	for _, change := range []func(*ProgramTemplateMutantTest){
		func(test *ProgramTemplateMutantTest) { test.Passes[3] = false },
		func(test *ProgramTemplateMutantTest) { test.Built = false },
		func(test *ProgramTemplateMutantTest) { test.FailedOnMutant = false },
		func(test *ProgramTemplateMutantTest) { test.Asserts = false },
		func(test *ProgramTemplateMutantTest) { test.Duplicate = true },
		func(test *ProgramTemplateMutantTest) { test.Equivalent = true },
	} {
		candidate := test
		change(&candidate)
		if candidate.accepted() {
			t.Fatal("unsafe mutant test")
		}
	}
	previous := ProgramTemplateMutationScore{Killed: 71, Covered: 100}
	if !(ProgramTemplateMutationScore{Killed: 142, Covered: 200}).keeps(previous) || (ProgramTemplateMutationScore{Killed: 141, Covered: 200}).keeps(previous) || (ProgramTemplateMutationScore{}).keeps(previous) {
		t.Fatal("mutation regression")
	}
}
