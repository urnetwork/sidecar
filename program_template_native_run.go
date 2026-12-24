//go:build !ios_extension && !sidecar_http

// One claimed run's checkout in the member's agents' enclave (DESIGN-COMPUTE §41.8, §41.10, §41.29). The scheduler's
// verified claim opened it; the outer workspace decides what may be asked of it and in which order. Its evidence is
// what the checks said here, on copies of the base and of the agent's work, and never what the agent says of them.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"
	"time"
)

// See the file header. One caller at a time.
type programTemplateNativeRun struct {
	programTemplateNativeGuest
	access *programTemplateRunAccess
	// The whole suites as they were last asked for, which prove a new test on the base.
	suites map[string]programTemplateSuite
	// What the run's agent used of the approval's budget and turns so far (program_template_native_fix.go).
	usedNanoUsd uint64
	usedTurns   int
	// The run's agent, nil before its first attempt, with the directory of its own that it works in and the files it was
	// given there, each true.
	agent *programTemplateAgent
	desk  *programTemplateSandbox
	given map[string]bool
	// The commits an evaluation read last (program_template_eval_host.go).
	evals programTemplateEvalTrees
}

// One whole suite's check with the pin and the environment its caller verified.
type programTemplateSuite struct {
	check ProgramTemplateCheck
	pin   ProgramSha256
	env   map[string]string
}

// The run of an opened guest. An installed version's own pins come before this release's (§41.22).
func newProgramTemplateNativeRun(guest *programTemplateNativeGuest, access *programTemplateRunAccess) *programTemplateNativeRun {
	run := &programTemplateNativeRun{programTemplateNativeGuest: *guest, access: access, suites: map[string]programTemplateSuite{}}
	platform := run.native.settings.TemplateToolPlatform
	run.pinned = releaseTemplateTools(platform)
	if version := access.start.Version; version != nil && version.Program != nil {
		maps.Copy(run.pinned, templateTools(platform, version.Program.Template))
	}
	return run
}

// The whole tree at the run's commit, and the exact release and model it runs under.
func (self *programTemplateNativeRun) Base(ctx context.Context) (*ProgramTemplateRunBase, error) {
	files, err := self.files(ctx)
	if err != nil {
		return nil, err
	}
	return &ProgramTemplateRunBase{Scope: self.checkout.Scope, Files: files,
		Cell: ProgramTemplateCell{Template: self.checkout.Template, Manifest: self.checkout.ReleaseSha256, Model: self.checkout.Scope.Model}}, nil
}

// What is left of the approval's budget for one run and of the harness's turns.
func (self *programTemplateNativeRun) Meter(ctx context.Context) (uint64, int, error) {
	budget := self.access.start.Approval.RunBudget.Amount
	harness := self.native.device.settings.Harness
	if harness == nil {
		harness = DefaultHarnessSettings()
	}
	if budget <= self.usedNanoUsd || harness.MaxTurnCount <= self.usedTurns {
		return 0, 0, templateRefusal(ErrProgramStandingNotCovered, "The run used its whole budget or all its turns.")
	}
	return budget - self.usedNanoUsd, harness.MaxTurnCount - self.usedTurns, ctx.Err()
}

// Runs one check on its own copy of the tree the caller overlaid.
func (self *programTemplateNativeRun) CheckTree(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	if self.tree == nil {
		return nil, 0, ErrProgramStandingNotCovered
	}
	if check.Whole {
		self.suites[templateCheckName(check)] = programTemplateSuite{check: templateGuestCheck(check), pin: pin, env: maps.Clone(env)}
	}
	return self.check(ctx, tree, check, pin, env)
}

// Whether a file holds tests alone, by the place or name each of the templates' languages gives them. One that mixes
// tests with the code they test, as Rust's own modules do, is not one: put on the base, it would bring its fix along.
func templateTestFile(name string) bool {
	lower := strings.ToLower(name)
	leaf := path.Base(lower)
	for _, part := range strings.Split(path.Dir(lower), "/") {
		switch part {
		case "test", "tests", "__tests__", "testdata", "androidtest":
			return true
		}
	}
	return strings.HasSuffix(leaf, "_test.go") || strings.HasPrefix(leaf, "test_") && strings.HasSuffix(leaf, ".py") || strings.HasSuffix(leaf, "_test.py") ||
		strings.Contains(leaf, ".test.") || strings.Contains(leaf, ".spec.") || strings.HasSuffix(leaf, "tests.swift") || strings.HasSuffix(leaf, "test.kt")
}

// Which of the candidate's tests fail on the base: its test files alone over the base's tree, and every whole suite run
// on that. A suite that can't be read there proves none of them.
func (self *programTemplateNativeRun) RegressionFailures(ctx context.Context, base, candidate map[string]string) (map[string]bool, error) {
	failed := map[string]bool{}
	mixed := maps.Clone(base)
	changed := false
	for name, text := range candidate {
		if before, ok := base[name]; templateTestFile(name) && (!ok || before != text) {
			mixed[name], changed = text, true
		}
	}
	if !changed || len(self.suites) == 0 {
		return failed, ctx.Err()
	}
	for _, name := range slices.Sorted(maps.Keys(self.suites)) {
		suite := self.suites[name]
		checkCtx, cancel := context.WithTimeout(ctx, time.Duration(suite.check.Seconds)*time.Second)
		output, exit, err := self.check(checkCtx, mixed, suite.check, suite.pin, suite.env)
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			continue
		}
		report, err := templateRunnerReport(suite.check.Reader, output, exit)
		if err != nil {
			continue
		}
		for _, test := range report.findings {
			if !report.skips[test] {
				failed[test] = true
			}
		}
	}
	return failed, nil
}

// Why no fix of the CI gate's can be finished here (§41.15). Its proof is the repository's own CI, ended green on the
// very commit of the fix. A run finishes its work, and has it judged, before the person's tap lets the first of it
// leave, so the host has no run of that commit to read yet, and one of any other commit proves nothing of it.
const templateNoCiRun = "the repository's CI has to pass on the fixed commit first, and it runs on none before the person lets its branch leave"

// See templateProofWorkspace.
func (self *programTemplateNativeRun) unproved() string {
	if self.checkout.Template == "ci-gate" {
		return templateNoCiRun
	}
	return ""
}

// The evidence beyond the checks that a template's own rule asks of a fix (§41.14 to §41.19). Guardrails asks for none,
// and the run itself collects the others' (program_template_prove.go) but for a CI host's finished run, without which
// no fix of the gate's is ever called finished.
func (self *programTemplateNativeRun) FinishEvidence(ctx context.Context, base, candidate map[string]string) (ProgramTemplateFinishEvidence, error) {
	if self.checkout.Template != "guardrails" {
		return ProgramTemplateFinishEvidence{}, templateRefusal(nil, "Nothing was finished: %s.", cmp.Or(self.unproved(), "the run itself collects this template's evidence"))
	}
	return ProgramTemplateFinishEvidence{}, ctx.Err()
}

// Keeps the run's private result on this enclave, sealed, until the schedule's next run replaces it.
func (self *programTemplateNativeRun) Retain(ctx context.Context, checkout ProgramTemplateCheckout, review *ProgramTemplateRunReview) error {
	if self.closed || checkout != self.checkout || review == nil {
		return ErrProgramStandingNotCovered
	}
	data, err := json.Marshal(review)
	if err != nil {
		return err
	}
	store, err := self.native.device.LocalStore().Directory("template-runs", "template-runs")
	if err != nil {
		return err
	}
	writer, err := store.Create(checkout.Scope.ScheduleId.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}
