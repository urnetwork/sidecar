//go:build !ios_extension && !sidecar_http

// The tools' own fixes before an agent's, over the workspace the product opens for a claimed run. Only the enclave is a
// stand-in: a linter that names each easy and each hard line, fixes the easy ones, and a suite that a broken line fails.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// See the file header.
type templateToolTestGuest struct {
	*testTemplateCheckGuest
	// "breaks", "ends" or "revokes" is what goes wrong as the tool fixes.
	tool string
	// Whether the agent's work never passes, and whether the guard refuses each of it.
	hopeless bool
	refused  bool
	verdicts []*HarnessReview
	judged   []*ProgramTemplateReviewWork
	commands [][]string
}

// Answers as a test check that fails on a broken file, or as the linter with a finding for each easy and hard line.
func (self *templateToolTestGuest) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if check.Whole {
		if strings.Contains(strings.Join(slices.Collect(maps.Values(tree)), "\n"), "broken") {
			return []byte(`<testsuite><testcase name="parse"><failure message="want 2"/></testcase></testsuite>`), 1, ctx.Err()
		}
		return []byte(`<testsuite><testcase name="parse"/></testsuite>`), 0, ctx.Err()
	}
	issues := []map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(tree)) {
		for i, line := range strings.Split(tree[name], "\n") {
			if line == "easy" || line == "hard" {
				issues = append(issues, map[string]any{"FromLinter": "errcheck", "Text": line, "Pos": map[string]any{"Filename": name, "Line": i + 1}})
			}
		}
	}
	report, err := json.Marshal(map[string]any{"Issues": issues})
	return report, 0, errors.Join(err, ctx.Err())
}

// The linter's own fix, with a file it had no finding in, one it adds and one of the checks' own.
func (self *templateToolTestGuest) fixTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) (map[string]string, error) {
	self.commands = append(self.commands, check.Command)
	switch self.tool {
	case "ends":
		return nil, errTemplateReport
	case "revokes":
		self.revoked = true
	}
	left := maps.Clone(tree)
	for name, text := range left {
		left[name] = strings.ReplaceAll(text, "easy", map[bool]string{false: "done", true: "broken"}[self.tool == "breaks"])
	}
	left["api/other.go"], left["api/new.go"], left[".golangci.yml"] = "rewritten\n", "made\n", "errcheck: off"
	return left, nil
}

// The agent's work: every finding written away, or two new ones for each hard one where it is hopeless.
func (self *templateToolTestGuest) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	self.requests = append(self.requests, request)
	tree := maps.Clone(request.Start)
	if tree == nil {
		tree = maps.Clone(self.base.Files)
	}
	for name, text := range tree {
		if self.hopeless {
			tree[name] = strings.ReplaceAll(text, "hard", "easy\neasy")
			continue
		}
		lines := strings.Split(text, "\n")
		for i, line := range lines {
			switch {
			case line != "easy" && line != "hard":
			case self.refused:
				lines[i] = line + " //nolint:errcheck"
			default:
				lines[i] = "written"
			}
		}
		tree[name] = strings.Join(lines, "\n")
	}
	return tree, ctx.Err()
}

// The next scripted verdict, or none to be had.
func (self *templateToolTestGuest) ReviewWork(ctx context.Context, work *ProgramTemplateReviewWork) (*HarnessReview, error) {
	self.judged = append(self.judged, work)
	if len(self.verdicts) == 0 {
		return nil, ErrHarnessReviewUnavailable
	}
	verdict := self.verdicts[0]
	self.verdicts = self.verdicts[1:]
	return verdict, ctx.Err()
}

// A claimed run on these files, with the linter's row in its release's form, and what the product holds its enclave by.
func newTemplateToolTest(files map[string]string) (*templateRun, *templateToolTestGuest, *programTemplateRun) {
	run, tools := testTemplateRepair("clean")
	run.checks[0].Command = []string{"golangci-lint", "run"}
	run.guard.base = map[string]string{".golangci.yml": "errcheck: on", "api/other.go": "kept\n"}
	maps.Copy(run.guard.base, files)
	target := ProgramTemplateCheckout{Scope: ProgramTemplateRunScope{RunId: NewId()}, Template: "guardrails"}
	guest := &templateToolTestGuest{testTemplateCheckGuest: &testTemplateCheckGuest{testTemplateGuest: &testTemplateGuest{templateTestRunWork: tools, target: target},
		base: &ProgramTemplateRunBase{Files: maps.Clone(run.guard.base)}, remaining: 90}}
	work := &programTemplateRun{private: guest, guard: &run.guard, limit: 100, programTemplateGuest: programTemplateGuest{target: target, guest: guest,
		settings: run.settings, checks: run.checks, pins: run.pins, recheck: func(ctx context.Context, _ Id) error { return ctx.Err() }}}
	run.work = work
	run.recheck = func(ctx context.Context) (uint64, int, error) { return work.Meter(ctx, target.Scope) }
	return run, guest, work
}

// What a tool fixes by itself, no agent is asked for; what is left, the agent goes on with from the tool's work; and a
// tool whose fix is worse for any check changes nothing about the run.
func TestProgramTemplateToolsFixFirst(t *testing.T) {
	for _, row := range []struct {
		name  string
		files map[string]string
		// Of the guest, and the findings the pull request still takes, 0 for the release's most.
		tool     string
		hopeless bool
		room     int
		// How often the agent was asked, whether it started from the tool's work, and what it was asked for.
		asked   int
		started bool
		failure []string
		want    map[string]string
		fixed   int
		left    int
	}{
		{name: "all of it", files: map[string]string{"api/a.go": "easy\n", "api/b.go": "one\neasy\n"}, want: map[string]string{"api/a.go": "done\n", "api/b.go": "one\ndone\n"}, fixed: 2},
		{name: "some of it", files: map[string]string{"api/a.go": "easy\n", "api/b.go": "hard\n"}, asked: 1, started: true, failure: []string{"api/b.go"},
			want: map[string]string{"api/a.go": "done\n", "api/b.go": "written\n"}, fixed: 2},
		{name: "both in one file", files: map[string]string{"api/a.go": "easy\nhard\n"}, asked: 1, started: true, failure: []string{"hard"}, want: map[string]string{"api/a.go": "done\nwritten\n"}, fixed: 2},
		{name: "an agent that never passes", files: map[string]string{"api/a.go": "easy\n", "api/b.go": "hard\n"}, hopeless: true, asked: 3, started: true, failure: []string{"api/b.go"},
			want: map[string]string{"api/a.go": "done\n", "api/b.go": "hard\n"}, fixed: 1, left: 1},
		{name: "a fix that breaks a test", files: map[string]string{"api/a.go": "easy\n", "api/b.go": "hard\n"}, tool: "breaks", asked: 1, failure: []string{"api/a.go", "api/b.go"},
			want: map[string]string{"api/a.go": "written\n", "api/b.go": "written\n"}, fixed: 2},
		{name: "a tool that ends", files: map[string]string{"api/a.go": "easy\n"}, tool: "ends", asked: 1, failure: []string{"api/a.go"}, want: map[string]string{"api/a.go": "written\n"}, fixed: 1},
		{name: "a full pull request", files: map[string]string{"api/a.go": "easy\n", "api/b.go": "easy\n"}, room: 1, want: map[string]string{"api/a.go": "done\n", "api/b.go": "easy\n"}, fixed: 1, left: 1},
		{name: "a tool that rewrites a line with a suppression", files: map[string]string{"api/a.go": "easy\n", "api/b.go": "easy //nolint:errcheck\neasy\n"}, asked: 1, started: true, failure: []string{"api/b.go"},
			want: map[string]string{"api/a.go": "done\n", "api/b.go": "easy //nolint:errcheck\nwritten\n"}, fixed: 2},
		{name: "nothing a tool fixes", files: map[string]string{"api/b.go": "hard\n"}, asked: 1, failure: []string{"api/b.go"}, want: map[string]string{"api/b.go": "written\n"}, fixed: 1},
	} {
		func() {
			defer nameTestCase(t, row.name)()
			run, guest, _ := newTemplateToolTest(row.files)
			guest.tool, guest.hopeless = row.tool, row.hopeless
			if row.room != 0 {
				run.room = &templateRunRoom{findings: row.room, lines: 400}
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			result, err := run.run(ctx)
			if err != nil || result.fixed != row.fixed || result.left != row.left || result.attempts != row.asked || len(guest.requests) != row.asked {
				t.Fatalf("the run came to %+v with %d requests: %v", result, len(guest.requests), err)
			}
			want := maps.Clone(run.guard.base)
			maps.Copy(want, row.want)
			if !maps.Equal(result.tree, want) {
				t.Fatalf("the finished work is %q, want %q", result.tree, want)
			}
			if len(guest.commands) != 1 || !slices.Equal(guest.commands[0], []string{"golangci-lint", "run", "--fix"}) {
				t.Fatalf("the enclave was told to fix by %q", guest.commands)
			}
			if row.asked == 0 || row.hopeless {
				if result.reply != "" {
					t.Fatalf("the tools' work says %q", result.reply)
				}
			}
			if row.asked == 0 {
				return
			}
			first := guest.requests[0]
			if (first.Start != nil) != row.started || (len(first.Tools) != 0) != row.started || row.started && !strings.Contains(templateAttemptPrompt(&first), "fixed there already, so a line may have moved: lint.") {
				t.Fatalf("the agent started from %q of %v", first.Start, first.Tools)
			}
			if lines := strings.Split(first.Failure, "\n"); len(lines) != len(row.failure) {
				t.Fatalf("the agent was asked for %q", lines)
			}
			for _, words := range row.failure {
				if !strings.Contains(first.Failure, words) {
					t.Fatalf("the agent wasn't told of %s: %q", words, first.Failure)
				}
			}
		}()
	}
}

// A run whose authority ends while a tool fixes asks no agent, and a reviewer that fails the tools' work has an agent go
// on from it.
func TestProgramTemplateToolsFixUnderTheRunsAuthority(t *testing.T) {
	run, guest, _ := newTemplateToolTest(map[string]string{"api/a.go": "easy\n"})
	guest.tool = "revokes"
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if result, err := run.run(ctx); !errors.Is(err, ErrProgramStandingNotCovered) || result.tree != nil || len(guest.requests) != 0 {
		t.Fatalf("a revoked run came to %+v with %d requests: %v", result, len(guest.requests), err)
	}

	fail := templateTestVerdict(false)
	run, guest, _ = newTemplateToolTest(map[string]string{"api/a.go": "easy\n"})
	guest.verdicts = []*HarnessReview{fail, templateTestVerdict(true)}
	run.approval.Agents = []*ProgramStandingAgent{{Name: "fixer", Model: "example", Reviewer: ProgramStandingReviewer{Choice: "auto"}}}
	result, err := run.run(ctx)
	if err != nil || len(guest.judged) != 2 || guest.judged[0].Tree["api/a.go"] != "done\n" || len(guest.requests) != 1 {
		t.Fatalf("the review of the tools' work came to %+v with %d requests: %v", result, len(guest.requests), err)
	}
	request := guest.requests[0]
	if request.Attempt != 1 || request.Start["api/a.go"] != "done\n" || request.Reviewer != fail.Model || request.Failure != fail.reasons() ||
		!strings.Contains(templateAttemptPrompt(&request), "what these tools fixed by themselves") {
		t.Fatalf("the agent was given %+v", request)
	}
}

// Two refused changes end the agent's part of a run, not what the tools fixed by themselves: it goes on alone, the
// result names both refusals, and a reviewer that fails it leaves it to the person rather than ask the agent a third time.
func TestProgramTemplateToolsWorkOutlivesTwoRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, row := range []struct {
		name    string
		verdict *HarnessReview
		state   string
	}{
		{name: "without a reviewer", state: ProgramTemplateRunPassed},
		{name: "a reviewer that passes it", verdict: templateTestVerdict(true), state: ProgramTemplateRunPassed},
		{name: "a reviewer that fails it", verdict: templateTestVerdict(false), state: ProgramTemplateRunHeld},
	} {
		func() {
			defer nameTestCase(t, row.name)()
			run, guest, _ := newTemplateToolTest(map[string]string{"api/a.go": "easy\n", "api/b.go": "hard\n"})
			guest.refused = true
			if row.verdict != nil {
				guest.verdicts = []*HarnessReview{row.verdict}
				run.approval.Agents = []*ProgramStandingAgent{{Name: "fixer", Model: "example", Reviewer: ProgramStandingReviewer{Choice: "auto"}}}
			}
			result, err := run.run(ctx)
			if err != nil || len(guest.requests) != 2 || result.fixed != 1 || result.left != 1 || result.tree["api/a.go"] != "done\n" || result.tree["api/b.go"] != "hard\n" {
				t.Fatalf("the run came to %+v with %d requests: %v", result, len(guest.requests), err)
			}
			if row.verdict != nil && (len(guest.judged) != 1 || !guest.judged[0].Last || guest.judged[0].Tree["api/b.go"] != "hard\n") {
				t.Fatalf("the reviewer judged %d works", len(guest.judged))
			}
			outcome := templateRunOutcome("Guardrails", result, err)
			if outcome.State != row.state || len(outcome.Refusals) != 2 || !strings.Contains(outcome.Refusals[1], "`//nolint:errcheck` at api/b.go:1") {
				t.Fatalf("the result is %s with the refusals %q", outcome.State, outcome.Refusals)
			}
		}()
	}
}

// The product's side of an enclave has a tool fix for a row of the release alone, before any agent worked there, and
// holds every check to a tree that is the base's but for what the tools returned.
func TestProgramTemplateToolTreeIsHeld(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	run, guest, work := newTemplateToolTest(map[string]string{"api/a.go": "easy\n", "api/b.go": "hard\n"})
	if err := run.verify(ctx); err != nil {
		t.Fatal(err)
	}
	lint, suite, env, base := run.checks[0], run.checks[1], templateCheckEnvironment(), maps.Clone(run.guard.base)
	pin := func(check ProgramTemplateCheck) ProgramSha256 { return run.pins[check.Tool+"@"+check.Version] }
	fixed, err := work.toolFix(ctx, base, lint, pin(lint), env)
	if err != nil || fixed["api/a.go"] != "done\n" || fixed["api/other.go"] != "rewritten\n" || fixed[".golangci.yml"] != "errcheck: on" || len(fixed) != len(base) {
		t.Fatalf("the tool left %q: %v", fixed, err)
	}
	edited := func(name, text string) map[string]string {
		tree := maps.Clone(base)
		tree[name] = text
		return tree
	}
	other := lint
	other.Command = []string{"golangci-lint", "run", "--config=mine.yml"}
	for _, row := range []struct {
		name  string
		tree  map[string]string
		check ProgramTemplateCheck
	}{
		{name: "a suite", tree: base, check: suite},
		{name: "another command", tree: base, check: other},
		{name: "another tree", tree: edited("api/a.go", "mine\n"), check: lint},
		{name: "one more file", tree: edited("api/more.go", "mine\n"), check: lint},
	} {
		if _, err := work.toolFix(ctx, row.tree, row.check, pin(row.check), env); !errors.Is(err, ErrProgramStandingNotCovered) {
			t.Errorf("%s was fixed: %v", row.name, err)
		}
	}
	if err := work.toolTree(edited("api/a.go", "mine\n")); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatalf("a tree no tool made was taken: %v", err)
	}
	tools := edited("api/a.go", "done\n")
	reads := func(tree map[string]string) error {
		_, _, err := work.CheckTree(ctx, tree, lint, pin(lint), env)
		return err
	}
	if err := reads(tools); !errors.Is(err, ErrProgramStandingNotCovered) {
		t.Fatalf("a tree was read before it was held: %v", err)
	}
	if err := work.toolTree(tools); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(reads(tools), work.pair(ctx, run.guard.base, tools)); err != nil {
		t.Fatalf("the tools' work isn't read: %v", err)
	}
	if err := work.toolTree(nil); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(reads(base), work.toolTree(nil)); err != nil || reads(tools) == nil {
		t.Fatalf("the dropped work is still read, or the base isn't: %v", err)
	}
	if _, _, err := work.Meter(ctx, work.target.Scope); err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if _, err := work.Fix(ctx, ProgramTemplateFixRequest{Failure: "a finding", Attempt: 1, RemainingNanoUsd: 90, Turns: 4, Deadline: deadline}); err != nil {
		t.Fatal(err)
	}
	if _, err := work.toolFix(ctx, base, lint, pin(lint), env); !errors.Is(err, ErrProgramStandingNotCovered) || len(guest.commands) != 1 {
		t.Fatalf("a tool fixed after an agent worked there, %d in all: %v", len(guest.commands), err)
	}
}

// Every row of the shipped releases, and the command by which its tool fixes what it finds, "" for one that only
// reports: none takes a suppression, a deletion or a fix its own tool calls unsafe.
func TestProgramTemplateToolFixCommands(t *testing.T) {
	want := map[string]string{
		"guardrails/gofumpt":                  "gofumpt -w .",
		"guardrails/golangci-lint":            "golangci-lint run --fix --max-issues-per-linter=0 --max-same-issues=0 --output.json.path=stdout",
		"guardrails/nolintlint":               "golangci-lint run --fix --enable-only=nolintlint --max-issues-per-linter=0 --max-same-issues=0 --output.json.path=stdout",
		"guardrails/Biome/biome-check":        "biome check --write --max-diagnostics=none --reporter=json .",
		"guardrails/Biome/biome-format":       "biome format --write --max-diagnostics=none --reporter=json .",
		"guardrails/Biome/biome-lint":         "biome lint --write --max-diagnostics=none --reporter=json .",
		"guardrails/Prettier/prettier":        "prettier --write .",
		"guardrails/ESLint/eslint":            "eslint --fix --format json --report-unused-disable-directives-severity error --suppressions-location eslint-suppressions.json .",
		"guardrails/typescript-eslint/eslint": "eslint --fix --format json --config .ur/guardrails/typescript-eslint.mjs .",
		"guardrails/Ruff":                     "ruff check --fix --no-unsafe-fixes --output-format=json .",
		"guardrails/Black/black":              "black .",
		"guardrails/Ruff/ruff-format":         "ruff format .",
		"guardrails/rustfmt":                  "cargo fmt",
		"guardrails/Clippy":                   "cargo clippy --fix --allow-no-vcs --allow-dirty --allow-staged --locked --message-format=json -- -W clippy::allow_attributes_without_reason",
		"guardrails/SwiftFormat":              "swiftformat --reporter sarif --report .ur/guardrails/swiftformat.sarif .",
		"guardrails/SwiftLint":                "swiftlint lint --fix --lenient --quiet --reporter json",
		"guardrails/ktfmt":                    "ktfmt .",
		"dead-code/go fix":                    "go fix ./...",
		"dead-code/Ruff":                      "ruff check --fix --no-unsafe-fixes --select=UP --output-format=json .",
	}
	seen := map[string]bool{}
	for _, program := range readTemplateRelease(templateReleaseFiles()) {
		for _, check := range program.Template.Checks {
			row := program.Template.Id + "/" + check.Tool
			if check.When != "" {
				row += "/" + check.When
			}
			command := slices.Clone(check.Command)
			if got := strings.Join(templateToolFix(program.Template.Id, check), " "); got != want[row] {
				t.Errorf("%s fixes by %q, want %q", row, got, want[row])
			}
			if !slices.Equal(command, check.Command) {
				t.Errorf("%s: the check's own command became %q", row, check.Command)
			}
			seen[row] = true
		}
	}
	for row := range want {
		if !seen[row] {
			t.Errorf("no release has %s", row)
		}
	}
}
