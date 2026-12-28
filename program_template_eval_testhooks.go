//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The eval suite's seam for the test worlds outside this package (DESIGN-COMPUTE §41.19): the product's own plan and
// statistics over the runs a world scripts, as the evidence an enclave's report reader answers with. The product's
// own runs mine their tasks and start by themselves (program_template_eval_run.go); this one states a plan's facts for a
// world that shows a report alone. Only the sidecar_testhooks build has it, so no shipped build can be given a report
// from here.

package sidecar

import (
	"context"
)

// One pull request of the repository's history, and what its detectors proved of it.
type ProgramTemplateEvalExampleForTest struct {
	Task         ProgramEvalTask
	Merged       bool
	FailedBefore bool
	PassedAfter  bool
}

// What the worker of an evaluation does with one run: an isolated checkout, the agent's work and the grade.
type ProgramTemplateEvalWorkerForTest = templateEvalWorker

// What an arm puts before the agent, and what the worker read back of it.
type ProgramTemplateEvalPlacementForTest = templateEvalPlacement

// What an evaluation of a template reached in a scripted world, under a name that tests outside this package can use.
type ProgramTemplateEvalReachForTest = templateEvalReach

// One rule's evaluation, as its preview states it before a run.
type ProgramTemplateEvalForTest struct {
	Scope ProgramTemplateReadScope
	Path  string
	// No rule, "", then the rule and its rewordings.
	Arms       []string
	Examples   []ProgramTemplateEvalExampleForTest
	Family     string
	Model      string
	CliVersion string
	Settings   ProgramSha256
	Runs       int
	// How far a task's mean moves in a verified pilot of the same cell. Zero is no pilot.
	PilotDeviation float64
	Margin         float64
	RunNanoUsd     uint64
	BudgetNanoUsd  uint64
	Rates          PickerRates
	Price          PickerPrice
	// Asks the person once for a budget the plan passes.
	Raise func(ctx context.Context, nanoUsd uint64) error
}

// Plans the evaluation and runs it with worker.
func (self *ProgramTemplateEvalForTest) Evaluate(ctx context.Context, worker ProgramTemplateEvalWorkerForTest) (*ProgramTemplateReportEvidence, error) {
	cell := templateEvalCell{Family: self.Family, Model: self.Model, CliVersion: self.CliVersion, Settings: self.Settings, Runs: self.Runs}
	var pilot *templateEvalPilot
	if self.PilotDeviation != 0 {
		pilot = &templateEvalPilot{cell: cell, verified: true, taskDeviation: self.PilotDeviation}
	}
	var examples []templateEvalExample
	for _, example := range self.Examples {
		examples = append(examples, templateEvalExample{task: example.Task, merged: example.Merged, failedBefore: example.FailedBefore, passedAfter: example.PassedAfter})
	}
	plan := &templateEvalPlan{preview: ProgramTemplateEvalPreview{Path: self.Path}, arms: self.Arms, rates: self.Rates, worker: self.Price}
	if err := plan.prepare(cell, examples, pilot, self.Margin, self.RunNanoUsd); err != nil {
		return nil, err
	}
	report, err := plan.evaluate(ctx, worker, self.BudgetNanoUsd, self.Raise)
	if err != nil {
		return nil, err
	}
	return &ProgramTemplateReportEvidence{Scope: self.Scope, Preview: plan.preview, Tasks: plan.tasks, Arms: plan.arms, Report: report}, nil
}
