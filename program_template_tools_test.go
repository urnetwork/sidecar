//go:build !ios_extension && !sidecar_http

// The tools' own reports as each writes them, read alike by an installation's
// first run and by a recurring one.
package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Each tool's completed run reads to its findings, whatever code it ends with
// for having some. A crash, a wrong option's code and output of another form
// stay a broken check on both paths.
func TestProgramTemplateToolReports(t *testing.T) {
	gremlins := `{"go_module":"acme.example/api","files":[{"file_name":"queue.go","mutations":[` +
		`{"line":12,"column":7,"type":"CONDITIONALS_BOUNDARY","status":"LIVED"},{"line":12,"column":7,"type":"CONDITIONALS_NEGATION","status":"LIVED"},` +
		`{"line":20,"column":3,"type":"INCREMENT_DECREMENT","status":"KILLED"},{"line":31,"column":3,"type":"ARITHMETIC_BASE","status":"NOT COVERED"},` +
		`{"line":40,"column":3,"type":"INVERT_LOOPCTRL","status":"TIMED OUT"},{"line":41,"column":3,"type":"ARITHMETIC_BASE","status":"LIVED"}]}],"mutants_total":6,"mutants_lived":3}`
	cargo := `{"outcomes":[{"scenario":"Baseline","summary":"Success"},` +
		`{"scenario":{"Mutant":{"name":"src/lib.rs:12:5: replace add -> u32 with 0","file":"src/lib.rs","span":{"start":{"line":12,"column":5}},"genre":"FnValue"}},"summary":"MissedMutant"},` +
		`{"scenario":{"Mutant":{"name":"src/lib.rs:20:5: replace drain with ()","file":"src/lib.rs","span":{"start":{"line":20,"column":5}},"genre":"FnValue"}},"summary":"CaughtMutant"},` +
		`{"scenario":{"Mutant":{"name":"src/lib.rs:30:9: replace < with <=","file":"src/lib.rs","span":{"start":{"line":30,"column":9}},"genre":"BinaryOperator"}},"summary":"Unviable"}],"total_mutants":3}`
	knip := `{"files":["src/unused.ts"],"issues":[{"file":"src/flags.ts","owners":["@dana"],"dependencies":[],"exports":[{"name":"oldBanner","line":4,"col":14,"pos":88}],"types":[],"enumMembers":{"Mode":[{"name":"Legacy","line":9,"col":3,"pos":140}]}}]}`
	vulture := "encode.py:12: unused function 'legacy' (60% confidence)\nencode.py:40: unreachable code after 'return' (100% confidence)\n"
	diff := "--- a/queue.go\n+++ b/queue.go\n@@ -3,3 +3,3 @@\n import \"errors\"\n-// was\n+// is\n \n@@ -20 +20 @@ func drain() {\n--- old\n+\tslices.Sort(all)\n" +
		"--- a/worker.go\t2026-12-01\n+++ b/worker.go\t2026-12-02\n@@ -1,2 +1,1 @@\n package queue\n-// gone\n\\ No newline at end of file\n"
	stryker := `{"schemaVersion":"2","files":{"src/cart.ts":{"mutants":[{"id":"7","mutatorName":"LogicalOperator","status":"Survived","location":{"start":{"line":4,"column":3}}},` +
		`{"id":"8","mutatorName":"BlockStatement","status":"Survived","location":{"start":{"line":4,"column":1}}},{"id":"9","mutatorName":"BlockStatement","status":"NoCoverage","location":{"start":{"line":9,"column":1}}}]}}}`
	mutant := func(line int, work, test string) string {
		return fmt.Sprintf(`[{"job_id":"a","mutations":[{"module_path":"cart.py","operator_name":"core/NumberReplacer","occurrence":0,"start_pos":[%d,4],"end_pos":[%d,6],"operator_args":{}}]},{"worker_outcome":"%s","output":"","test_outcome":%s,"diff":""}]`+"\n", line, line, work, test)
	}
	cosmic := mutant(4, "normal", `"survived"`) + mutant(9, "normal", `"killed"`) + mutant(12, "normal", `"incompetent"`) + mutant(15, "skipped", "null")
	deptry := `[{"error":{"code":"DEP002","message":"'attrs' defined as a dependency but not used in the codebase"},"module":"attrs","location":{"file":"pyproject.toml","line":null,"column":null}},` +
		`{"error":{"code":"DEP001","message":"'yaml' imported but missing from the dependency definitions"},"module":"yaml","location":{"file":"cart.py","line":3,"column":8}}]`
	for _, row := range []struct {
		reader, output string
		exit           int
		// nil for a broken check
		want []string
	}{
		{reader: "gremlins", output: gremlins, exit: 10, want: []string{"queue.go:12 CONDITIONALS_BOUNDARY", "queue.go:41 ARITHMETIC_BASE"}},
		{reader: "gremlins", output: `{"files":[],"mutants_total":0}`, want: []string{}},
		{reader: "gremlins", output: strings.ReplaceAll(gremlins, "LIVED", "KILLED"), exit: 11, want: []string{}},
		{reader: "gremlins", output: strings.ReplaceAll(gremlins, "LIVED", "KILLED"), exit: 10},
		{reader: "gremlins", output: gremlins, exit: 1},
		{reader: "gremlins", output: strings.Replace(gremlins, "TIMED OUT", "MAYBE", 1), exit: 10},
		{reader: "gremlins", output: `{}`},
		{reader: "cargo-mutants", output: cargo, exit: 2, want: []string{"src/lib.rs:12 replace add -> u32 with 0"}},
		{reader: "cargo-mutants", output: `{"outcomes":[{"scenario":"Baseline","summary":"Success"}],"total_mutants":0}`, want: []string{}},
		{reader: "cargo-mutants", output: strings.Replace(cargo, `"Success"`, `"Failure"`, 1), exit: 2},
		{reader: "cargo-mutants", output: strings.Replace(cargo, `{"scenario":"Baseline","summary":"Success"},`, "", 1), exit: 2},
		{reader: "cargo-mutants", output: cargo, exit: 4},
		{reader: "mutation", output: stryker, exit: 1, want: []string{"src/cart.ts:4 LogicalOperator"}},
		{reader: "mutation", output: strings.ReplaceAll(stryker, "Survived", "Killed"), exit: 1, want: []string{}},
		{reader: "mutation", output: strings.NewReplacer("Survived", "Killed", "NoCoverage", "Killed").Replace(stryker), exit: 1},
		{reader: "mutation", output: stryker, exit: 2},
		{reader: "knip", output: knip, exit: 1, want: []string{"src/unused.ts files", `src/flags.ts enumMembers Mode {"name":"Legacy","line":9,"col":3,"pos":140}`,
			`src/flags.ts exports {"name":"oldBanner","line":4,"col":14,"pos":88}`}},
		{reader: "knip", output: `{"files":[],"issues":[]}`, want: []string{}},
		{reader: "knip", output: `{"files":[],"issues":[]}`, exit: 1},
		{reader: "knip", output: knip, exit: 2},
		{reader: "knip", output: `[]`},
		{reader: "vulture", output: vulture, exit: 3, want: []string{"encode.py:12: unused function 'legacy' (60% confidence)", "encode.py:40: unreachable code after 'return' (100% confidence)"}},
		{reader: "vulture", output: "", want: []string{}},
		{reader: "vulture", output: vulture, exit: 1},
		{reader: "vulture", output: "Error: encode.py could not be found.\n", exit: 3},
		{reader: "shear", output: "engine -- Cargo.toml:\n  serde\n", exit: 1, want: []string{"engine -- Cargo.toml:", "serde"}},
		{reader: "shear", output: "No issues found\n", want: []string{}},
		{reader: "shear", output: "", exit: 1},
		{reader: "shear", output: "engine", exit: 2},
		{reader: "cosmic-ray", output: cosmic, want: []string{"cart.py:4 core/NumberReplacer"}},
		{reader: "cosmic-ray", output: strings.ReplaceAll(cosmic, "survived", "killed"), want: []string{}},
		{reader: "cosmic-ray", output: cosmic, exit: 1},
		{reader: "cosmic-ray", output: ""},
		{reader: "cosmic-ray", output: strings.Replace(cosmic, `"worker_outcome":"normal"`, `"worker_outcome":"exception"`, 1)},
		// a session that never ran to its end
		{reader: "cosmic-ray", output: cosmic[:strings.Index(cosmic, `,{"worker_outcome"`)] + ",null]\n"},
		{reader: "deptry", output: deptry, exit: 1, want: []string{"pyproject.toml DEP002 'attrs' defined as a dependency but not used in the codebase", "cart.py:3 DEP001 'yaml' imported but missing from the dependency definitions"}},
		{reader: "deptry", output: `[]`, want: []string{}},
		{reader: "deptry", output: `[]`, exit: 1},
		{reader: "deptry", output: `null`},
		{reader: "deptry", output: deptry, exit: 2},
		{reader: "diff", output: diff, exit: 1, want: []string{"queue.go\n-// was\n+// is", "queue.go\n--- old\n+\tslices.Sort(all)", "worker.go\n-// gone"}},
		{reader: "diff", output: diff, want: []string{"queue.go\n-// was\n+// is", "queue.go\n--- old\n+\tslices.Sort(all)", "worker.go\n-// gone"}},
		{reader: "diff", output: "", want: []string{}},
		{reader: "diff", output: "", exit: 1},
		{reader: "diff", output: diff[:len(diff)-60], exit: 1},
		{reader: "diff", output: "@@ -1 +1 @@\n-a\n+b\n", exit: 1},
	} {
		installed, err := templateReadCheck(row.reader, []byte(row.output), row.exit)
		report, runErr := templateRunnerReport(row.reader, []byte(row.output), row.exit)
		if row.want == nil {
			if !errors.Is(err, errTemplateReport) || !errors.Is(runErr, errTemplateReport) || report != nil {
				t.Errorf("%s took exit %d with %q: %q, %v and %v", row.reader, row.exit, row.output, installed, err, runErr)
			}
			continue
		}
		if err != nil || runErr != nil || !slices.Equal(installed, row.want) || !slices.Equal(report.findings, row.want) {
			t.Errorf("%s exit %d: %q %v, %+v %v, want %q", row.reader, row.exit, installed, err, report, runErr, row.want)
		}
	}
}

// Every check a release's template carries has a reader both paths know, and
// each template a recurring run can finish has the whole suite for each of its
// languages: without one the run is refused as unproved (§41.8, §41.10).
func TestProgramTemplateReleaseReaders(t *testing.T) {
	gate := map[string]bool{}
	for _, check := range releaseTemplate("ci-gate").Template.Checks {
		gate[check.Language] = gate[check.Language] || check.Whole
	}
	for _, row := range ProgramTemplates() {
		template := releaseTemplate(row.Id).Template
		whole := map[string]bool{}
		for _, check := range template.Checks {
			if whole[check.Language] = whole[check.Language] || check.Whole; check.Whole && !check.Holds {
				t.Errorf("%s: %s runs the suite without holding", row.Id, templateCheckName(check))
			}
			if templateToolExits[check.Reader] != nil || templateLintExits[check.Reader] != nil || check.step() {
				// each has rows of its own
				continue
			}
			sample := map[string]string{
				"test2json": "{\"Action\":\"run\",\"Package\":\"a\",\"Test\":\"T\"}\n{\"Action\":\"pass\",\"Package\":\"a\",\"Test\":\"T\"}\n",
				"junit":     `<testsuite><testcase name="t"/></testsuite>`,
				"nextest":   `<testsuites><testsuite name="a"><testcase name="t"/></testsuite></testsuites>`,
				"vitest":    `{"testResults":[{"name":"a","assertionResults":[{"fullName":"t","status":"passed"}]}]}`,
				"cargo":     `{"reason":"build-finished","success":true}`,
				"golangci":  `{"Issues":[]}`, "biome": `{"diagnostics":[]}`, "pyright": `{"generalDiagnostics":[]}`, "violations": `{"summary":{"violations":[]}}`,
				"json": `[]`, "eslint": `[]`, "deadcode": `[]`,
				"import-linter": "Contracts: 1 kept, 0 broken.\n", "cargo-deny": `{"type":"summary","fields":{}}`, "sarif": `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"a"}},"results":[]}]}`,
			}[check.Reader]
			if _, err := templateReadCheck(check.Reader, []byte(sample), 0); err != nil {
				t.Errorf("%s: %s's reader %q reads no clean run", row.Id, templateCheckName(check), check.Reader)
			}
		}
		for language, suite := range whole {
			if suite || gate[language] || language == "Any" {
				continue
			}
			// The gate has no suite for these two yet (§41.15).
			marker := map[string]string{"Swift": "Package.swift", "Kotlin": "build.gradle.kts"}[language]
			if marker == "" {
				t.Errorf("%s runs no whole suite for %s, and the gate has none", row.Id, language)
				continue
			}
			repo := &ProgramTemplateRepository{Files: map[string]string{marker: ""}}
			preview := &ProgramTemplatePreview{}
			preview.detectChecks(template, repo)
			if preview.addSuite(repo); !slices.Equal(preview.Unsupported, []string{language}) {
				t.Errorf("a scheduled run of %s on %s would end with no suite: %v", row.Id, language, preview.Unsupported)
			}
		}
	}
}
