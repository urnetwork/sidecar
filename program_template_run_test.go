//go:build !ios_extension && !sidecar_http

// An isolated fixture runs fixed checks against the actual scratch overlay.
// There is no path to a git host, service endpoint, model or shell here.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Record the situation note, failures and limits shown on each attempt.
type templateTestRunWork struct {
	mode     string
	requests []ProgramTemplateFixRequest
	checks   int
	revoked  bool
}

// The independent pinned bytes, with a deliberate mismatch on the second tool.
func (self *templateTestRunWork) Tool(ctx context.Context, name, version string) (io.ReadCloser, ProgramSha256, error) {
	pin := sha256.Sum256([]byte(name))
	if self.mode == "tampered" && name == "suite" {
		name = "substitute"
	}
	return io.NopCloser(strings.NewReader(name)), pin, nil
}

// A checker that reads the base config and emits a named finding. The suite
// guards a base test separately even when the linter has stopped finding it.
func (self *templateTestRunWork) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	self.checks++
	if tree[".golangci.yml"] != "errcheck: on" || env["DO_NOT_TRACK"] != "1" || env["OTEL_SDK_DISABLED"] != "true" || pin != sha256.Sum256([]byte(check.Tool)) {
		return nil, 2, errors.New("base rules, telemetry policy or pinned artifact changed")
	}
	if check.Whole {
		if self.mode == "no uv" {
			return nil, 0, &exec.Error{Name: "uv", Err: exec.ErrNotFound}
		}
		name := "parse"
		if self.mode == "deleted" && tree["api/user.go"] == "fixed" {
			name = "replacement"
		}
		if self.mode == "red suite" || self.mode == "reddened" && tree["api/user.go"] == "fixed" {
			return []byte(`<testsuite><testcase name="parse"><failure message="want 2"/></testcase></testsuite>`), 1, nil
		}
		if self.mode == "skipped base" || self.mode == "newly skipped" {
			outcome := ""
			if self.mode == "newly skipped" && tree["api/user.go"] == "fixed" {
				outcome = "<skipped/>"
			}
			return []byte(`<testsuite><testcase name="parse">` + outcome + `</testcase><testcase name="darwin"><skipped/></testcase></testsuite>`), 0, nil
		}
		return []byte(`<testsuite><testcase name="` + name + `"/></testsuite>`), 0, nil
	}
	if self.mode == "broken" {
		return []byte(`{"Issues":[`), 1, nil
	}
	if tree["api/user.go"] == "fixed" {
		return []byte(`{"Issues":[]}`), 0, nil
	}
	if tree["api/user.go"] == "worse" {
		return []byte(`{"Issues":[{"FromLinter":"F841","Text":"unused name api/user.go:7"}]}`), 0, nil
	}
	return []byte(`{"Issues":[{"FromLinter":"errcheck","Text":"missed return value"}]}`), 0, nil
}

// The fixer never receives configuration authority or a delivery method.
func (self *templateTestRunWork) Fix(ctx context.Context, request ProgramTemplateFixRequest) (map[string]string, error) {
	self.requests = append(self.requests, request)
	tree := map[string]string{"api/user.go": "fixed", ".golangci.yml": "errcheck: on"}
	switch self.mode {
	case "suppression":
		tree["api/user.go"] = "parse() //nolint:errcheck"
	case "policy":
		tree[".golangci.yml"] = "errcheck: off"
	case "two refusals":
		if request.Attempt == 1 {
			tree["api/user.go"] = "parse() //nolint:errcheck"
		} else {
			tree[".github/workflows/ur-guardrails.yml"] = "retry: 5"
		}
	case "broken-fix":
		tree["api/user.go"] = "worse"
	case "retry":
		if request.Attempt == 1 {
			tree["api/user.go"] = "worse"
		}
	case "unread":
		if request.Attempt == 1 {
			return nil, &templateUnreadWork{reason: "The checkout has more than 5 files, the most a template reads: out/a.o is past it."}
		}
	case "open then unread", "worse then unread":
		if request.Attempt == 3 {
			return nil, &templateUnreadWork{reason: "The checkout has more than 5 files, the most a template reads: out/a.o is past it."}
		}
		if self.mode == "open then unread" {
			return nil, &templateOpenWork{open: "step 1 is open", reason: "Step 1 has no file."}
		}
		tree["api/user.go"] = "worse"
	case "revoke":
		self.revoked = true
	}
	return tree, nil
}

// The test fixture never adds a witnessed regression test.
func (self *templateTestRunWork) RegressionFailures(ctx context.Context, base, candidate map[string]string) (map[string]bool, error) {
	return nil, nil
}

// The authenticated approval, exact repository, current meter and fresh worktree.
func testTemplateRepair(mode string) (*templateRun, *templateTestRunWork) {
	work := &templateTestRunWork{mode: mode}
	pin := ProgramSha256(sha256.Sum256([]byte("manifest")))
	release := &ProgramTemplate{Id: "guardrails", Version: "1.0", Sha256: pin.String(), Goal: "Fix findings", Why: "No new ones", Done: "Pass the suite", Selection: &ProgramTemplateSelection{Repository: "acme/api", Model: "example"}}
	run := &templateRun{settings: DefaultProgramSettings(), template: release, work: work, instructions: "full prompt",
		approval: &ProgramStandingApproval{Template: &ProgramTemplateApproval{Id: release.Id, Version: release.Version, Repository: release.Selection.Repository, Sha256: pin, Prefix: "ur/guardrails/"}, RunBudget: ProgramStandingBudget{Amount: 100}},
		guard:    templateGuard{base: map[string]string{"api/user.go": "old", ".golangci.yml": "errcheck: on"}},
		checks:   []ProgramTemplateCheck{{Tool: "lint", Version: "1", Seconds: 3, Command: []string{"lint"}, Reader: "golangci"}, {Tool: "suite", Version: "1", Seconds: 3, Command: []string{"suite"}, Reader: "junit", Whole: true}},
		pins:     map[string]ProgramSha256{"lint@1": sha256.Sum256([]byte("lint")), "suite@1": sha256.Sum256([]byte("suite"))},
		recheck: func(context.Context) (uint64, int, error) {
			if work.revoked {
				return 0, 0, ErrProgramStandingNotCovered
			}
			return 90, 4, nil
		},
	}
	return run, work
}

// A clean fix can be reviewed. No tampering, unproved authority, deletion,
// unreadable output or repeated refusal can reach the delivery stage.
func TestProgramTemplateRepair(t *testing.T) {
	for _, mode := range []string{"clean", "retry", "unread", "broken-fix", "tampered", "broken", "suppression", "policy", "two refusals", "deleted", "revoke"} {
		testProgramTemplateRepair(t, mode)
	}
}

// Give one repair and all of its retries the same bounded lifetime.
func testProgramTemplateRepair(t *testing.T, mode string) {
	t.Helper()
	run, work := testTemplateRepair(mode)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := run.run(ctx)
	if mode == "clean" || mode == "retry" || mode == "unread" {
		if err != nil || result.fixed != 1 || result.left != 0 || result.tree["api/user.go"] != "fixed" {
			t.Fatalf("%s: fix %+v %v", mode, result, err)
		}
		first := work.requests[0]
		if first.Instructions != run.template.Goal || first.RemainingNanoUsd != 90 || first.Turns != 4 || first.Deadline.IsZero() {
			t.Fatalf("%s: unmeasured instructions or wrong limits %+v", mode, first)
		}
		if mode == "unread" && (len(work.requests) != 2 || !strings.Contains(work.requests[1].Failure, "out/a.o is past it. Remove what isn't part of the fix") || !slices.Equal(result.failures, []string{work.requests[1].Failure})) {
			t.Fatalf("a checkout no check takes was answered with %+v", work.requests)
		}
		if mode == "retry" && (len(work.requests) != 2 || !strings.Contains(work.requests[1].Failure, "F841")) {
			t.Fatal(mode, "missing exact failure feedback")
		}
		return
	}
	if err == nil || result != nil && result.tree != nil {
		t.Fatalf("%s: unsafe result %+v error %v", mode, result, err)
	}
	switch mode {
	case "tampered":
		if work.checks != 0 || len(work.requests) != 0 {
			t.Fatal(mode, "unverified artifact ran")
		}
	case "broken":
		if len(work.requests) != 0 || !errors.Is(err, errTemplateReport) {
			t.Fatal(mode, "broken environment reached fixer")
		}
		if err.Error() != "Check broken: lint's output can't be read" {
			t.Fatal(mode, "the run doesn't say what is broken", err)
		}
	case "suppression", "policy", "two refusals", "deleted":
		if result == nil || len(result.refusals) != 2 || len(work.requests) != 2 {
			t.Fatal(mode, "wrong refusal count")
		}
		// The fixer reads the first refusal, and the run's end names both.
		if work.requests[1].Failure != result.refusals[0] || err.Error() != strings.Join(result.refusals, "\n") {
			t.Fatal(mode, "a refusal is missing from the run's end", err)
		}
		want := map[string]string{"suppression": "`//nolint:errcheck` at api/user.go:1", "policy": ".golangci.yml", "two refusals": ".github/workflows/ur-guardrails.yml", "deleted": "removes the test /parse"}[mode]
		if !strings.Contains(result.refusals[1], want) {
			t.Fatal(mode, "the refusal doesn't name what was refused", result.refusals)
		}
	case "broken-fix":
		if len(work.requests) != 3 {
			t.Fatal(mode, "wrong retry limit")
		}
		if !strings.HasPrefix(err.Error(), "Check failed: F841 1\n") {
			t.Fatal(mode, "the run doesn't say what the checks counted", err)
		}
	case "revoke":
		if !errors.Is(err, ErrProgramStandingNotCovered) {
			t.Fatal(mode, "revocation ignored")
		}
	}
}

// A run whose last attempt left work no check can read ends without the open step or the failed check of the attempts
// before it, which say nothing of that work.
func TestProgramTemplateRunEndsWithItsLastAttempt(t *testing.T) {
	for _, mode := range []string{"open then unread", "worse then unread"} {
		run, work := testTemplateRepair(mode)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		result, err := run.run(ctx)
		cancel()
		if err == nil || result == nil || result.tree != nil || len(work.requests) != 3 || len(result.failures) != 3 {
			t.Fatalf("%s: %d attempts, %+v, %v", mode, len(work.requests), result, err)
		}
		if err.Error() != "Check failed: "+strings.Join(result.failures, "\n") {
			t.Errorf("%s: the run ends with %q", mode, err)
		}
		if outcome := templateRunOutcome("Guardrails", result, err); outcome.State != ProgramTemplateRunFailed || outcome.Words != "Guardrails: none of 3 attempts passed; nothing was pushed" {
			t.Errorf("%s: its result is %+v", mode, outcome)
		}
	}
}

// Bound a diff even when lines are only reordered. The 400th is still allowed.
func TestProgramTemplateEditLimit(t *testing.T) {
	base := map[string]string{"api.go": ""}
	tree := maps.Clone(base)
	tree["api.go"] = strings.Repeat("new\n", 400)
	if templateEditRoom(base, tree, DefaultProgramTemplateDeliverySettings().LineMaxCount) != nil {
		t.Fatal("boundary refused")
	}
	tree["api.go"] += "one more\n"
	if templateEditRoom(base, tree, DefaultProgramTemplateDeliverySettings().LineMaxCount) == nil {
		t.Fatal("oversized diff accepted")
	}
	before, after := "", ""
	for i := range 205 {
		line := strconv.Itoa(i) + "\n"
		before += line
		after = line + after
	}
	if templateEditedLines(before, after, 400) <= 400 || templateEditedLines("a\nb\nc\n", "a\nx\nc\n", 3) != 2 {
		t.Fatal("edit distance")
	}
}

// The Guardrails fixture has no extra completion evidence.
func (self *templateTestRunWork) FinishEvidence(ctx context.Context, base, candidate map[string]string) (ProgramTemplateFinishEvidence, error) {
	return ProgramTemplateFinishEvidence{}, nil
}

// A runner without the tests' command ends the run before any fix, and the
// person reads which command is missing and where.
func TestProgramTemplateMissingCommand(t *testing.T) {
	run, work := testTemplateRepair("no uv")
	run.approval.Schedule.RunnerName = "build1"
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := run.run(ctx)
	if result != nil || !errors.Is(err, exec.ErrNotFound) || err.Error() != "Tests can't run: uv isn't installed in build1" || len(work.requests) != 0 {
		t.Fatalf("%+v %v after %d fixes", result, err, len(work.requests))
	}
}

// The repository's own tests finish every run and are no rule of the
// template's: a red one is no finding of the run's, and holds the work back
// whether the work turned it red or not. A test the base skips already holds
// nothing back and is counted against nobody.
func TestProgramTemplateRepairSuite(t *testing.T) {
	for _, mode := range []string{"clean", "skipped base", "red suite", "reddened", "newly skipped"} {
		run, work := testTemplateRepair(mode)
		run.suites = map[string]bool{templateCheckName(run.checks[1]): true}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		result, err := run.run(ctx)
		cancel()
		if len(result.observations) != 1 || result.observations[0].Rule != templateCheckName(run.checks[0])+"/errcheck" || strings.Contains(work.requests[0].Failure, "suite") {
			t.Errorf("%s: the suite is a rule of the template's: %+v", mode, result.observations)
		}
		if mode != "clean" && mode != "skipped base" {
			if err == nil || !strings.HasPrefix(err.Error(), "Check failed: suite 1\n") || len(work.requests) != 3 {
				t.Errorf("%s: %d attempts, %v", mode, len(work.requests), err)
			}
		} else if err != nil || result.fixed != 1 || result.left != 0 || !result.observations[0].Fixed || len(work.requests) != 1 {
			t.Errorf("%s: fixed %d, left %d after %d attempts: %v", mode, result.fixed, result.left, len(work.requests), err)
		}
	}
}

// A template whose own check is the suite has nothing to fix in a test the base
// skips: it pays for no attempt where that is all there is, and counts it
// neither fixed nor left beside a finding. A test the work skips is still one.
func TestProgramTemplateOwnSuiteSkips(t *testing.T) {
	for _, row := range []struct {
		mode            string
		alone           bool
		attempts, fixed int
	}{
		{mode: "skipped base", alone: true},
		{mode: "skipped base", attempts: 1, fixed: 1},
		{mode: "newly skipped", attempts: 3},
	} {
		run, work := testTemplateRepair(row.mode)
		if row.alone {
			run.checks = run.checks[1:]
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		result, err := run.run(ctx)
		cancel()
		if len(work.requests) != row.attempts || (err == nil) != (row.attempts < 3) || result == nil || result.fixed != row.fixed || result.left != 0 || len(result.observations) != min(row.attempts, 1) {
			t.Errorf("%s, alone %v: %d attempts, %+v: %v", row.mode, row.alone, len(work.requests), result, err)
		}
		if row.attempts == 3 && !strings.HasPrefix(err.Error(), "Check failed: suite 1\n") {
			t.Errorf("%s: the run ends with %v", row.mode, err)
		}
	}
}

// The attempts and the changed lines of a run are its settings', not the code's.
func TestProgramTemplateRunHoldsItsSettings(t *testing.T) {
	run, work := testTemplateRepair("newly skipped")
	run.settings.TemplateDelivery = DefaultProgramTemplateDeliverySettings()
	run.settings.TemplateDelivery.AttemptMaxCount = 1
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if _, err := run.run(ctx); err == nil || len(work.requests) != 1 {
		t.Fatalf("one attempt allowed: %d made, %v", len(work.requests), err)
	}
	run.settings.TemplateDelivery.LineMaxCount = 7
	if room := run.limits(); room.lines != 7 {
		t.Fatalf("the run may change %d lines", room.lines)
	}
}

// Work that would take a secret to the host is refused before it is judged, and the agent hears which file.
func TestProgramTemplateRunRefusesASecret(t *testing.T) {
	run, work := testTemplateRepair("clean")
	run.leaves = func(before, tree map[string]string) error {
		if maps.Equal(before, tree) {
			return nil
		}
		return fmt.Errorf("%w: api/user.go", errTemplateSecret)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := run.run(ctx)
	if !errors.Is(err, errTemplateSecret) || result == nil || result.review != nil || len(work.requests) != 2 || !strings.Contains(work.requests[1].Failure, "api/user.go") {
		t.Fatalf("the run ends as %+v with %d attempts, %v", result, len(work.requests), err)
	}
	run, work = testTemplateRepair("clean")
	run.leaves = func(before, tree map[string]string) error { return ErrSidecarStoreLocked }
	if _, err := run.run(ctx); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("with locked secrets the run ends with %v after %d attempts", err, len(work.requests))
	}
}
