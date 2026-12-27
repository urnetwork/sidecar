//go:build !ios_extension && !sidecar_http

// The forms the Guardrails tools really print, a clean run and a red one of each.
package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// A finding is never read as a broken check, nor a header or a broken run as findings.
func TestProgramTemplateLintReaders(t *testing.T) {
	const kept = "=============\nImport Linter\n=============\n\nContracts\n---------\n\nAnalyzed 26 files, 31 dependencies.\n-----------------------------------\n\n"
	const summary = `{"fields":{"bans":{"errors":1,"helps":0,"notes":0,"warnings":0}},"type":"summary"}` + "\n"
	const banned = `{"fields":{"code":"banned","graphs":[],"labels":[],"message":"crate 'left-pad = 1.0.0' is explicitly banned","severity":"error"},"type":"diagnostic"}`
	const sarif = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"detekt"}},"results":[{"ruleId":"detekt.style.MagicNumber","level":"warning","locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/User.kt"},"region":{"startLine":3}}}]}]}]}`
	for _, check := range []struct {
		name, reader, output string
		exit                 int
		want                 []string
		broken               bool
	}{
		{name: "tsc clean", reader: "tsc"},
		{name: "tsc errors", reader: "tsc", exit: 2, output: "src/user.ts(12,5): error TS2322: Type 'string' is not assignable.\n  The expected type comes from here.\nerror TS5083: Cannot read file.\n",
			want: []string{"src/user.ts(12,5): error TS2322: Type 'string' is not assignable.", "error TS5083: Cannot read file."}},
		{name: "tsc crash", reader: "tsc", exit: 1, output: "Error: Cannot find module 'typescript'\n", broken: true},
		{name: "tsc silent failure", reader: "tsc", exit: 1, broken: true},
		{name: "contracts kept", reader: "import-linter", output: kept + "Layers KEPT\n\nContracts: 1 kept, 0 broken.\n"},
		{name: "a contract broken", reader: "import-linter", exit: 1, output: kept + "Layers KEPT\nNo web in encode BROKEN\n\nContracts: 1 kept, 1 broken.\n\n----------------\nBroken contracts\n",
			want: []string{"broken contract: No web in encode"}},
		{name: "contracts cut short", reader: "import-linter", output: kept, broken: true},
		{name: "deny clean", reader: "cargo-deny", output: `{"fields":{"level":"INFO","message":"checking"},"type":"log"}` + "\n" + summary},
		{name: "deny banned", reader: "cargo-deny", exit: 2, output: banned + "\n" + summary, want: []string{banned}},
		{name: "deny cut short", reader: "cargo-deny", exit: 2, output: banned + "\n", broken: true},
		{name: "sarif", reader: "sarif", exit: 1, output: sarif, want: []string{"detekt.style.MagicNumber src/User.kt:3 warning suppressions=0"}},
		{name: "a killed run", reader: "tsc", exit: 137, broken: true},
		// ESLint says with 2 that its list of suppressions has more than the code, and its report still decides
		{name: "eslint after a fix of a suppressed finding", reader: "eslint", exit: 2, output: `[{"filePath":"src/user.ts","messages":[]}]`},
		{name: "eslint with another finding beside it", reader: "eslint", exit: 2, output: `[{"filePath":"src/user.ts","messages":[{"ruleId":"no-debugger","line":2}]}]`, want: []string{`src/user.ts {"ruleId":"no-debugger","line":2}`}},
		{name: "eslint that broke off", reader: "eslint", exit: 2, broken: true},
		// a listed file that no longer parses meets none of its suppressions, and is the finding it is with 1
		{name: "eslint with a listed file it can't read", reader: "eslint", exit: 2, output: `[{"filePath":"src/user.ts","messages":[{"ruleId":null,"fatal":true,"line":2}]}]`, want: []string{`src/user.ts {"ruleId":null,"fatal":true,"line":2}`}},
		{name: "eslint with a file it can't read", reader: "eslint", exit: 1, output: `[{"filePath":"src/user.ts","messages":[{"ruleId":null,"fatal":true,"line":2}]}]`, want: []string{`src/user.ts {"ruleId":null,"fatal":true,"line":2}`}},
		{name: "eslint with a suppression nothing needs", reader: "eslint", exit: 2, output: `[{"filePath":"src/user.ts","messages":[{"ruleId":null,"message":"Unused directive","line":2}]}]`, want: []string{`src/user.ts {"ruleId":null,"message":"Unused directive","line":2}`}},
		{name: "eslint with a message that says nothing", reader: "eslint", exit: 2, output: `[{"filePath":"src/user.ts","messages":[{}]}]`, broken: true},
		{name: "a formatter's list", reader: "format-diff", exit: 1, output: "src/a.ts\nsrc/b.ts\n", want: []string{"src/a.ts", "src/b.ts"}},
		{name: "a formatter's diff", reader: "format-diff", exit: 1, output: "--- app/a.py\t2026-01-01 00:00:00.000000+00:00\n+++ app/a.py\t2026-01-01 00:00:09.000000+00:00\n@@ -1 +1 @@\n-x = {  }\n+x = {}\n@@ -4,2 +4,2 @@\n y = 1\n---- a.py\n+-- a.py\n--- app/b.py\n+++ app/b.py\n@@ -1 +1 @@\n-z=1\n+z = 1\n",
			want: []string{"app/a.py", "app/b.py"}},
		{name: "a formatted tree", reader: "format-diff"},
		{name: "a formatter that stopped", reader: "format-diff", exit: 123, broken: true},
	} {
		findings, err := templateReadCheck(check.reader, []byte(check.output), check.exit)
		if check.broken != errors.Is(err, errTemplateReport) || !slices.Equal(findings, check.want) {
			t.Errorf("%s: installed as %q, %v", check.name, findings, err)
		}
		report, err := templateRunnerReport(check.reader, []byte(check.output), check.exit)
		if check.broken != errors.Is(err, errTemplateReport) || !check.broken && !slices.Equal(report.findings, check.want) {
			t.Errorf("%s: run as %+v, %v", check.name, report, err)
		}
	}
}
