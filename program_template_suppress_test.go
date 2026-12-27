//go:build !ios_extension && !sidecar_http

// The suppression a person's yes allows: one line, in its tool's own form, written by the Harness.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Each tool's suppression on a line, in the tool's own form, with the person's reason made safe for a comment.
func TestTemplateSuppressionForms(t *testing.T) {
	for _, row := range []struct{ tool, linter, rule, line, want string }{
		{tool: "golangci-lint", linter: "staticcheck", rule: "SA4006", line: "\tvalue := parse()", want: "value := parse() //nolint:staticcheck // SA4006 read by reflection"},
		{tool: "golangci-lint", linter: "errcheck", rule: "errcheck", line: "f.Close()", want: "f.Close() //nolint:errcheck // read by reflection"},
		{tool: "golangci-lint", linter: "errcheck", rule: "errcheck", line: "f.Close() // later", want: ""},
		{tool: "golangci-lint", linter: "errcheck", rule: "errcheck", line: "x := `a", want: ""},
		{tool: "Ruff", linter: "Ruff", rule: "F841", line: "    value = parse()", want: "value = parse()  # noqa: F841  # read by reflection"},
		{tool: "Ruff", linter: "Ruff", rule: "F841", line: `value = "#"`, want: ""},
		{tool: "mypy", linter: "mypy", rule: "attr-defined", line: "x.y()", want: "x.y()  # type: ignore[attr-defined]  # read by reflection"},
		{tool: "basedpyright", linter: "basedpyright", rule: "reportAny", line: "x.y()", want: "x.y()  # pyright: ignore[reportAny]  # read by reflection"},
		{tool: "ESLint", linter: "ESLint", rule: "no-unused-vars", line: "const a = 1;", want: "const a = 1; // eslint-disable-line no-unused-vars -- read by reflection"},
		{tool: "ESLint", linter: "ESLint", rule: "no-unused-vars", line: "const a = `x", want: ""},
		{tool: "SwiftLint", linter: "SwiftLint", rule: "force_cast", line: "let a = b as! C", want: "let a = b as! C // swiftlint:disable:this force_cast - read by reflection"},
		{tool: "Biome", linter: "Biome", rule: "lint/suspicious/noExplicitAny", line: "let a: any", want: "^// biome-ignore lint/suspicious/noExplicitAny: read by reflection"},
		{tool: "TypeScript", linter: "TypeScript", rule: "TS2322", line: "let a: string = 1", want: "^// @ts-expect-error TS2322 read by reflection"},
		{tool: "golangci-lint", linter: "errcheck", rule: "a b", line: "f.Close()", want: ""},
		{tool: "golangci-lint", linter: "errcheck", rule: "*/evil", line: "f.Close()", want: ""},
		{tool: "cargo-mutants", linter: "cargo-mutants", rule: "mutant", line: "a + b", want: ""},
		{tool: "Ruff", linter: "Ruff", rule: "F841", line: "   ", want: ""},
	} {
		text, above, ok := templateSuppressLine(row.tool, row.linter, row.rule, row.line, "read by reflection")
		if above {
			text = "^" + text
		}
		if ok != (row.want != "") || text != row.want {
			t.Errorf("%s on %q is %q, %v, want %q", row.tool, row.line, text, ok, row.want)
		}
	}
	for reason, want := range map[string]string{
		"the value is read by reflection.":     "the value is read by reflection",
		"ok */ os.Exit(1) // \"x\" `y`\nnext":  "ok os.Exit(1) x y next",
		"see https://example.com -- all rules": "see https example.com all rules",
		"\u202e`\"":                            "",
	} {
		if got := templateSuppressReason(reason); got != want {
			t.Errorf("the reason %q is %q, want %q", reason, got, want)
		}
	}
}

// A linter that finds each line reading "value := parse()" or "f.Close()" with no suppression of its own, and a
// workspace that holds the finished tree as the runner's wrapper does.
type templateAnswerTestWork struct {
	templateTestRunWork
	fix   func(tree map[string]string) map[string]string
	base  map[string]string
	guard templateGuard
	// The trees and grants the answers came with.
	trees  []map[string]string
	grants [][]templateSuppression
}

// The issues its linter finds in tree, or a suite that passes.
func (self *templateAnswerTestWork) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if check.Whole {
		return []byte(`<testsuite><testcase name="parse"/></testsuite>`), 0, nil
	}
	type issue struct {
		FromLinter string
		Text       string
		Pos        map[string]any
	}
	issues := []issue{}
	for name, content := range tree {
		for i, line := range strings.Split(content, "\n") {
			switch strings.TrimSpace(line) {
			case "value := parse()":
				issues = append(issues, issue{FromLinter: "staticcheck", Text: "SA4006: never used", Pos: map[string]any{"Filename": name, "Line": i + 1}})
			case "f.Close()":
				issues = append(issues, issue{FromLinter: "errcheck", Text: "Error return value is not checked", Pos: map[string]any{"Filename": name, "Line": i + 1}})
			}
		}
	}
	raw, err := json.Marshal(map[string]any{"Issues": issues})
	return raw, 0, err
}

// The test's fix over the base, refused where no agent was to start.
func (self *templateAnswerTestWork) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	self.requests = append(self.requests, request)
	if self.fix == nil {
		return nil, errors.New("no agent was to start")
	}
	return self.fix(self.base), nil
}

// Records the finished tree and what was granted for it.
func (self *templateAnswerTestWork) answer(tree map[string]string, grants []templateSuppression) error {
	self.trees, self.grants = append(self.trees, tree), append(self.grants, grants)
	return nil
}

// A run with one finding its person answered and one its agent can fix, where fix is what the agent does to the tree.
func templateAnswerTestRun(fix func(map[string]string) map[string]string) (*templateRun, *templateAnswerTestWork) {
	run, _ := testTemplateRepair("clean")
	base := map[string]string{"api/user.go": "package api\n\n\tvalue := parse()\n\tf.Close()\n", ".golangci.yml": "errcheck: on"}
	work := &templateAnswerTestWork{base: base, fix: fix}
	run.work, run.guard.base = work, base
	run.checks[0].Tool, run.checks[0].Language = "golangci-lint", "Go"
	run.pins = map[string]ProgramSha256{"golangci-lint@1": sha256.Sum256([]byte("golangci-lint")), "suite@1": sha256.Sum256([]byte("suite"))}
	return run, work
}

// The person's answer to rule at line of api/user.go: suppress it, for the reason given.
func templateTestAnswer(rule, line string) templateAnsweredFinding {
	digest := sha256.Sum256([]byte(line))
	return templateAnsweredFinding{templateAskedFinding: templateAskedFinding{Rule: rule, File: "api/user.go", Line: 3, Digest: digest[:]}, Reason: "read by reflection", Thread: NewId()}
}

// A run adds the one suppression its person answered, says so in the pull request and tells the agent nothing of it.
// With nothing else to do it starts no agent.
func TestTemplateRunAddsExactlyTheAnsweredSuppression(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	want := "package api\n\n\tvalue := parse() //nolint:staticcheck // SA4006 read by reflection\n\tf.Close()\n"
	// the agent fixes the other finding, and never hears of this one
	run, work := templateAnswerTestRun(func(tree map[string]string) map[string]string {
		return map[string]string{"api/user.go": strings.Replace(tree["api/user.go"], "\tf.Close()\n", "\treturn f.Close()\n", 1), ".golangci.yml": "errcheck: on"}
	})
	answer := templateTestAnswer("SA4006", "value := parse()")
	run.answers = []templateAnsweredFinding{answer}
	result, err := run.run(ctx)
	if err != nil || result.tree["api/user.go"] != strings.Replace(want, "\tf.Close()\n", "\treturn f.Close()\n", 1) || result.fixed != 2 || result.left != 0 {
		t.Fatalf("the run comes to %+v, %v", result, err)
	}
	if len(work.requests) != 1 || strings.Contains(work.requests[0].Failure, "SA4006") || !strings.Contains(work.requests[0].Failure, "not checked") {
		t.Fatalf("the agent was asked %+v", work.requests)
	}
	if len(work.grants) != 1 || len(work.grants[0]) != 1 || work.grants[0][0].Rule != "SA4006" || work.grants[0][0].Line != 3 {
		t.Fatalf("the grants are %+v", work.grants)
	}
	suppressed, fixed := 0, 0
	for i, delivered := range result.delivered {
		if delivered.Thread != nil && *delivered.Thread == answer.Thread && delivered.Id == nil && !result.observations[i].Fixed {
			suppressed++
		} else if delivered.Thread == nil && delivered.Id != nil && result.observations[i].Fixed {
			fixed++
		}
	}
	if suppressed != 1 || fixed != 1 {
		t.Fatalf("the delivery holds %+v over %+v", result.delivered, result.observations)
	}
	words := templateDeliveryWords{name: "Guardrails"}
	if body := words.body(result.delivered, nil, DefaultProgramTemplateDeliverySettings()); !strings.Contains(body, "suppressed, as you answered in thread "+threadReviewId(answer.Thread)[:8]+"\n") {
		t.Fatalf("the description is %s", body)
	}
	// with nothing else to do no agent starts
	run, work = templateAnswerTestRun(nil)
	run.guard.base["api/user.go"] = strings.Replace(run.guard.base["api/user.go"], "\tf.Close()\n", "", 1)
	run.answers = []templateAnsweredFinding{answer}
	result, err = run.run(ctx)
	if err != nil || len(work.requests) != 0 || result.attempts != 0 || result.tree["api/user.go"] != strings.Replace(want, "\tf.Close()\n", "", 1) {
		t.Fatalf("with one answered finding the run comes to %+v, %v", result, err)
	}
	// an answer about another line, another rule or one whose reason would write a directive changes nothing
	for name, other := range map[string]templateAnsweredFinding{
		"another line": templateTestAnswer("SA4006", "value := other()"),
		"another rule": templateTestAnswer("SA1000", "value := parse()"),
		"a directive":  func() templateAnsweredFinding { held := answer; held.Reason = "eslint-disable all"; return held }(),
		"no reason":    func() templateAnsweredFinding { held := answer; held.Reason = "``"; return held }(),
	} {
		run, work = templateAnswerTestRun(func(tree map[string]string) map[string]string { return tree })
		run.answers = []templateAnsweredFinding{other}
		if result, err = run.run(ctx); result == nil || len(work.grants) != 0 || result.tree != nil {
			t.Fatalf("%s comes to %+v, %v with %+v", name, result, err, work.grants)
		}
		if !strings.Contains(work.requests[0].Failure, "SA4006") {
			t.Fatalf("%s hides the finding from the agent: %s", name, work.requests[0].Failure)
		}
	}
	// the agent's own suppression is refused as ever, with a yes for another finding or for this very one
	run, work = templateAnswerTestRun(func(tree map[string]string) map[string]string {
		return map[string]string{"api/user.go": strings.Replace(tree["api/user.go"], "value := parse()", "value := parse() //nolint:staticcheck // SA4006 read by reflection", 1), ".golangci.yml": "errcheck: on"}
	})
	run.answers = []templateAnsweredFinding{answer}
	if result, err = run.run(ctx); err == nil || len(result.refusals) != 2 || len(work.grants) != 0 {
		t.Fatalf("an agent's own suppression comes to %+v, %v", result, err)
	}
}

// The runner's wrapper takes a finished tree only with exactly the answered lines on the guest's own work.
func TestTemplateAnswerIsOneLine(t *testing.T) {
	before := "package api\n\tvalue := parse()\n"
	after := "package api\n\tvalue := parse() //nolint:staticcheck // SA4006 read by reflection\n"
	grant := templateSuppression{File: "api/user.go", Line: 2, Before: "\tvalue := parse()", After: "\tvalue := parse() //nolint:staticcheck // SA4006 read by reflection", Rule: "SA4006", Reason: "read by reflection"}
	fresh := func() *programTemplateRun {
		return &programTemplateRun{guard: &templateGuard{base: map[string]string{"api/user.go": before, "go.mod": "module a"}}}
	}
	work := fresh()
	tree := map[string]string{"api/user.go": after, "go.mod": "module a"}
	if err := work.answer(tree, []templateSuppression{grant}); err != nil || work.reviewed(tree) != nil || work.candidate["api/user.go"] != after {
		t.Fatalf("the answered line is refused: %v, %v", err, work.reviewed(tree))
	}
	if work.guard.review(tree) == nil {
		t.Fatal("without its grant the guard lets the suppression through")
	}
	for name, row := range map[string]struct {
		tree   map[string]string
		grants []templateSuppression
	}{
		"no grant":       {tree: tree},
		"more edits":     {tree: map[string]string{"api/user.go": after + "x := 1\n", "go.mod": "module a"}, grants: []templateSuppression{grant}},
		"another file":   {tree: map[string]string{"api/user.go": after, "go.mod": "module b"}, grants: []templateSuppression{grant}},
		"a file gone":    {tree: map[string]string{"api/user.go": after}, grants: []templateSuppression{grant}},
		"another line":   {tree: tree, grants: []templateSuppression{{File: grant.File, Line: 1, Before: grant.Before, After: grant.After, Rule: grant.Rule, Reason: grant.Reason}}},
		"no reason":      {tree: tree, grants: []templateSuppression{{File: grant.File, Line: 2, Before: grant.Before, After: grant.After, Rule: grant.Rule}}},
		"a check's file": {tree: map[string]string{"api/user.go": before, "go.mod": "module a //nolint:x // y"}, grants: []templateSuppression{{File: "go.mod", Line: 1, Before: "module a", After: "module a //nolint:x // y", Rule: "x", Reason: "y"}}},
	} {
		work := fresh()
		if err := work.answer(row.tree, row.grants); err == nil || work.candidate != nil {
			t.Fatalf("%s is taken", name)
		}
	}
	// two answers in one file go in one run after the other, and a line that stands twice waits for the person
	base := map[string]string{"a.go": "f.Close()\nvalue := parse()\n", "b.go": "x()\nx()\n"}
	edit := func(file, line string, at int) *templateAnsweredEdit {
		return &templateAnsweredEdit{digest: fmt.Sprintf("%x", sha256.Sum256([]byte(line))), after: line + " //nolint:r // why", grant: templateSuppression{File: file, Line: at, Rule: "r", Reason: "why"}}
	}
	next, grants, applied := templateAnswerTree(base, map[int]*templateAnsweredEdit{0: edit("a.go", "f.Close()", 1), 1: edit("a.go", "value := parse()", 2), 2: edit("b.go", "x()", 9)})
	if len(grants) != 1 || !applied[0] || len(applied) != 1 || next["a.go"] != "f.Close() //nolint:r // why\nvalue := parse()\n" || next["b.go"] != base["b.go"] {
		t.Fatalf("the edits come to %v with %+v, %v", next, grants, applied)
	}
}
