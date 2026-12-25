//go:build !ios_extension && !sidecar_http

package sidecar

// The words of a template's findings and pull requests (program_template_body.go).

import (
	"strings"
	"testing"
)

// Each reader's form of a finding names its file, or none.
func TestProgramTemplateFindingFile(t *testing.T) {
	for _, row := range []struct{ reader, finding, want string }{
		{reader: "paths", finding: "api/user.go", want: "api/user.go"},
		{reader: "format-diff", finding: "app/main.py", want: "app/main.py"},
		{reader: "diff", finding: "api/user.go\n-\tparse(old)\n+\tparse(new)", want: "api/user.go"},
		{reader: "golangci", finding: `{"FromLinter":"errcheck","Text":"unchecked","Pos":{"Filename":"api/user.go","Line":4}}`, want: "api/user.go"},
		{reader: "deadcode", finding: `{"File":"api/old.go","Line":3,"Package":"example/api","Text":"unreachable func: old"}`, want: "api/old.go"},
		{reader: "json-lines", finding: `{"code":"SA4006","location":{"file":"api/user.go","line":42},"message":"never used"}`, want: "api/user.go"},
		{reader: "json-lines", finding: `{"file":"encode/queue.py","line":2,"message":"incompatible","code":"arg-type"}`, want: "encode/queue.py"},
		{reader: "json", finding: `{"code":"F401","filename":"encode/queue.py","location":{"row":1,"column":8}}`, want: "encode/queue.py"},
		{reader: "json", finding: `{"file":"App/Main.swift","line":3,"rule_id":"force_cast"}`, want: "App/Main.swift"},
		{reader: "biome", finding: `{"category":"lint/a","location":{"path":"src/a.ts","start":{"line":1}}}`, want: "src/a.ts"},
		{reader: "biome", finding: `{"category":"lint/a","location":{"path":{"file":"src/a.ts"}}}`, want: ""},
		{reader: "pyright", finding: `{"file":"encode/queue.py","severity":"error","message":"no"}`, want: "encode/queue.py"},
		{reader: "violations", finding: `{"type":"cycle","from":"src/a.ts","to":"src/b.ts"}`, want: "src/a.ts"},
		{reader: "cargo", finding: `{"reason":"compiler-message","message":{"level":"warning","spans":[{"file_name":"src/lib.rs","line_start":1}]}}`, want: "src/lib.rs"},
		{reader: "cargo", finding: `{"reason":"compiler-message","message":{"level":"warning","spans":[]}}`, want: ""},
		{reader: "eslint", finding: `src/a file.ts {"ruleId":"no-debugger","line":2}`, want: "src/a file.ts"},
		{reader: "tsc", finding: "src/a file.ts(12,5): error TS2322: Type 'x' is not assignable.", want: "src/a file.ts"},
		{reader: "tsc", finding: "error TS5023: Unknown compiler option 'x'.", want: ""},
		{reader: "sarif", finding: "detekt.style.MagicNumber app/Old.kt:3 warning suppressions=0", want: "app/Old.kt"},
		{reader: "import-linter", finding: "broken contract: Encode stays below web", want: ""},
	} {
		if got := templateFindingFile(row.reader, row.finding); got != row.want {
			t.Errorf("%s names %q in %s, want %q", row.reader, got, row.finding, row.want)
		}
	}
}

// The description counts what the readers found and says how to require the check. A repository without CI has no
// check to require, and no text of a finding is repeated.
func TestProgramTemplateInstallBody(t *testing.T) {
	const (
		lint   = `{"FromLinter":"errcheck","Text":"canary","Pos":{"Filename":"api/user.go","Line":4}}`
		others = `{"FromLinter":"errcheck","Text":"canary","Pos":{"Filename":"api/store.go","Line":4}}`
	)
	preview := &ProgramTemplatePreview{Template: "guardrails", Name: "Guardrails", Version: "1.0", Sha256: "00ff", Baseline: ".ur/guardrails/baseline.json",
		Instructions: "Goal\nKeep it clean.\nWhy\nIt pays.\nDone\nNo findings.\n", Actions: true}
	check := ProgramTemplateCheck{Tool: "golangci-lint", Reader: "golangci"}
	const (
		head     = "Guardrails 1.0, SHA-256 00ff\n\nKeep it clean.\n\n"
		recorded = " here already, recorded in `.ur/guardrails/baseline.json` so they hold nothing.\n"
		require  = "\n`ur-guardrails` checks every pull request and holds none until you require it. To do that, add `ur-guardrails` to the required status checks in your own branch protection. This program never changes it.\n"
	)
	for _, row := range []struct {
		findings []string
		reader   string
		want     string
	}{
		{want: head + "The checks found nothing here, which `.ur/guardrails/baseline.json` records.\n" + require},
		{findings: []string{lint}, want: head + "1 finding in 1 file" + recorded + require},
		{findings: []string{lint, others, lint}, want: head + "3 findings in 2 files" + recorded + require},
		{findings: []string{"broken contract: a"}, reader: "import-linter", want: head + "1 finding" + recorded + require},
	} {
		var baseline templateBaseline
		read := check
		if row.reader != "" {
			read.Reader = row.reader
		}
		baseline.add(read, row.findings)
		if got := preview.body(&baseline); got != row.want || strings.Contains(got, "canary") {
			t.Errorf("%d findings are described as:\n%s\nwant:\n%s", len(row.findings), got, row.want)
		}
	}
	preview.Actions = false
	if got := preview.body(&templateBaseline{}); strings.Contains(got, "require") {
		t.Errorf("a repository without CI is told to require a check:\n%s", got)
	}
	preview.Template, preview.Actions = "ci-gate", true
	if got := preview.body(&templateBaseline{}); !strings.Contains(got, "add `ur-gate` to the required status checks") {
		t.Errorf("the CI gate's check is described as:\n%s", got)
	}
}
