//go:build !ios_extension && !sidecar_http

// Each synthetic task gets an isolated, fresh guest and a hidden checker.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Script success by the rule and task, without exposing the hidden test.
type testTemplateEvalWorker struct {
	mode     string
	task     int
	arm      string
	work     int
	previous Id
	// The runs of one task and arm so far, and of these how many open a skill and leave no record.
	run    int
	opens  int
	silent int
	// What was put before the agents, in order.
	placed []*templateEvalPlacement
	// Every word the agents were given.
	prompts []string
}

// Supply a receipt before the work. Deliberately broken snapshots cannot be used.
func (self *testTemplateEvalWorker) Admit(ctx context.Context, task ProgramEvalTask) (ProgramEvalSnapshot, error) {
	snapshot := ProgramEvalSnapshot{Guest: NewId(), BaseCommit: task.BaseCommit, DependenciesReady: true, RemoteRemoved: true, LaterHistoryRemoved: true, Egress: "none", Tainted: true}
	switch self.mode {
	case "remote":
		snapshot.RemoteRemoved = false
	case "egress":
		snapshot.Egress = "any"
	case "later":
		snapshot.LaterHistoryRemoved = false
	case "stale":
		snapshot.BaseCommit = "other"
	case "reuse":
		if self.previous != (Id{}) {
			snapshot.Guest = self.previous
		}
	}
	self.previous = snapshot.Guest
	return snapshot, nil
}

// A guest that holds the arm and nothing else of the rule or skill.
func (self *testTemplateEvalWorker) Place(ctx context.Context, snapshot ProgramEvalSnapshot, placement *templateEvalPlacement) (*templateEvalReach, error) {
	self.placed = append(self.placed, placement)
	reach := &templateEvalReach{Rule: placement.Rule, HistoryRemoved: true}
	self.arm = placement.Rule
	if len(placement.Files) != 0 {
		reach.Folders = []templateSkillFolder{{Name: placement.Skill, Files: maps.Clone(placement.Files)}}
		self.arm = placement.Files[skillFileName]
	}
	switch self.mode {
	case "history":
		reach.HistoryRemoved = false
	case "copy":
		reach.Folders = append(reach.Folders, templateSkillFolder{Name: "other", Files: map[string]string{"notes.md": testEvalSkillText}})
	case "twice":
		reach.Folders = append(reach.Folders, reach.Folders...)
	case "elsewhere":
		reach.Folders = nil
	}
	return reach, nil
}

// The record of a run that had the skill: every third one from the first opens it, as often as the test says.
func (self *testTemplateEvalWorker) Transcript(ctx context.Context, snapshot ProgramEvalSnapshot) (*SkillTranscript, error) {
	run := self.run % 3
	self.run++
	if 3-run <= self.silent {
		return nil, nil
	}
	output := "nothing to do with it"
	if run < self.opens {
		output = self.arm
	}
	line := func(value map[string]any) string {
		data, err := json.Marshal(value)
		if err != nil {
			panic(err)
		}
		return string(data) + "\n"
	}
	return &SkillTranscript{Form: SkillTranscriptCodex, Files: [][]byte{[]byte(
		line(map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call", "name": "exec_command", "call_id": "1", "arguments": "{}"}}) +
			line(map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call_output", "call_id": "1", "output": output}}) +
			line(map[string]any{"type": "event_msg", "payload": map[string]any{"type": "task_complete"}}))}}, nil
}

// Capture the unprivileged task description, which is all that an agent is told.
func (self *testTemplateEvalWorker) Work(ctx context.Context, snapshot ProgramEvalSnapshot, name string) error {
	self.work++
	self.prompts = append(self.prompts, name)
	task, err := strconv.Atoi(strings.TrimPrefix(name, "task-"))
	if err != nil {
		return err
	}
	self.task = task
	return nil
}

// Grade privately, after work. Failures cost the same as passes in this model.
func (self *testTemplateEvalWorker) Grade(ctx context.Context, snapshot ProgramEvalSnapshot) (PickerCounts, error) {
	passed := self.task%2 == 0
	spend := int64(10)
	switch self.mode {
	case "gain":
		if self.arm != "" {
			passed = true
		}
	case "wording":
		if self.arm == "written" {
			passed = true
		}
	case "harm":
		if self.arm != "" {
			passed = false
		}
	case "cost":
		if self.arm != "" {
			spend = 20
		}
	}
	counts := PickerCounts{Worker: PickerUsage{Tokens: PickerClasses{Fresh: spend, Output: spend}, ActiveMs: 1000}, ElapsedMs: 3000, Passed: passed}
	if passed {
		counts.Useful = PickerUseful{Tokens: PickerClasses{Output: 5}, Calls: 1, ActiveMs: 500}
	}
	return counts, nil
}

// Use a verified pilot with a known variance only for the matched model and tasks.
func testTemplateEvalPlan(t *testing.T, n int, oneModule bool, pilotModel string) *templateEvalPlan {
	t.Helper()
	var examples []templateEvalExample
	for i := range n {
		module := fmt.Sprintf("module-%d", i)
		if oneModule {
			module = "one"
		}
		task := ProgramEvalTask{Name: fmt.Sprintf("task-%d", i), Module: module, BaseCommit: fmt.Sprintf("base-%d", i)}
		examples = append(examples, templateEvalExample{task: task, merged: true, failedBefore: true, passedAfter: true})
	}
	examples = append(examples, templateEvalExample{merged: true, passedAfter: true})
	price := PickerClasses{Fresh: 1, Output: 1}
	plan := &templateEvalPlan{preview: ProgramTemplateEvalPreview{Path: "AGENTS.md"}, arms: []string{"", "written", "reworded"}, rates: PickerReferenceRates(price, 1), worker: PickerPrice{NanoUsd: price}}
	cell := templateEvalCell{Family: "checks", Model: "model", CliVersion: "1.0", Settings: ProgramSha256{1}, Runs: 3}
	pilot := &templateEvalPilot{cell: cell, verified: true, taskDeviation: .19}
	pilot.cell.Model = pilotModel
	if err := plan.prepare(cell, examples, pilot, .02, 20); err != nil {
		t.Fatal(err)
	}
	return plan
}

// The pre-run planning bound is independent of the result. Wordings have to
// agree before a rule helps; eight tasks or one module cannot show a verdict.
func TestProgramTemplateEvalReport(t *testing.T) {
	plan := testTemplateEvalPlan(t, 36, false, "model")
	if plan.preview.TotalRuns != 324 || plan.preview.MinimumPoints != 9 || math.Abs(plan.preview.Minimum-2.8016*.19/6) > 1e-14 || plan.preview.Conservative {
		t.Fatalf("wrong planning bound %+v", plan.preview)
	}
	for mode, verdict := range map[string]string{"gain": "helps", "harm": "hurts", "neutral": "no detectable difference", "wording": "no detectable difference", "cost": "costs more for nothing"} {
		worker := &testTemplateEvalWorker{mode: mode}
		raises := 0
		report, err := plan.evaluate(t.Context(), worker, 1, func(ctx context.Context, price uint64) error {
			raises++
			if price != 6480 {
				t.Fatal("estimate changed")
			}
			return nil
		})
		if err != nil || report.Verdict != verdict || worker.work != 324 || raises != 1 || report.Arms[0].PassAll != .5 || report.Arms[0].Metrics.NanoUsdPerPass != 40 {
			t.Fatalf("mode %s expected %s, report %+v, error %v", mode, verdict, report, err)
		}
	}
	for _, small := range []*templateEvalPlan{testTemplateEvalPlan(t, 8, false, "other"), testTemplateEvalPlan(t, 36, true, "other")} {
		report, err := small.evaluate(t.Context(), &testTemplateEvalWorker{mode: "gain"}, 6480, nil)
		if err != nil || report.Verdict != "no detectable difference" || !report.Preview.Conservative {
			t.Fatal("low-powered verdict", err)
		}
	}
}

// A failed budget or snapshot cannot leak a task or silently switch the
// execution model. No unchanged weekly rerun is due before the monthly one.
func TestProgramTemplateEvalAdmission(t *testing.T) {
	plan := testTemplateEvalPlan(t, 36, false, "model")
	for _, mode := range []string{"remote", "egress", "later", "stale", "reuse"} {
		worker := &testTemplateEvalWorker{mode: mode}
		if report, err := plan.evaluate(t.Context(), worker, 6480, nil); report != nil || !errors.Is(err, ErrProgramEvalEvidence) || worker.work > 1 {
			t.Fatalf("%s admitted %v", mode, err)
		}
	}
	worker := &testTemplateEvalWorker{mode: "gain"}
	if _, err := plan.evaluate(t.Context(), worker, 0, nil); err == nil || worker.work != 0 {
		t.Fatal("bypassed budget")
	}
	then := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if plan.preview.due(plan.preview, then, then.AddDate(0, 0, 7)) || !plan.preview.due(plan.preview, then, then.AddDate(0, 1, 0)) {
		t.Fatal("incorrect cadence")
	}
	previous := plan.preview
	previous.CliVersion = "old"
	if !plan.preview.due(previous, then, then.AddDate(0, 0, 7)) {
		t.Fatal("changed CLI ignored")
	}
}

// The stated power estimate accounts for correlated tasks even before the
// trial starts. A missing or stale pilot cannot silently reuse the prior.
func TestProgramTemplateEvalPower(t *testing.T) {
	plan := testTemplateEvalPlan(t, 36, false, "stale")
	if !plan.preview.Conservative || plan.preview.MinimumPoints != 47 {
		t.Fatal("wrong conservative estimate")
	}
	var examples []templateEvalExample
	for i, task := range plan.tasks {
		switch {
		case i < 18:
			task.Module = "core"
		case i < 27:
			task.Module = "sdk"
		default:
			task.Module = "cli"
		}
		examples = append(examples, templateEvalExample{task: task, manual: true})
	}
	plan.tasks = nil
	cell := templateEvalCell{Family: "checks", Model: "model", CliVersion: "1.0", Settings: ProgramSha256{1}, Runs: 3}
	pilot := &templateEvalPilot{cell: cell, verified: true, taskDeviation: .19}
	if err := plan.prepare(cell, examples, pilot, .02, 20); err != nil || plan.preview.MinimumPoints != 33 || plan.preview.Conservative {
		t.Fatalf("clustered estimation %+v %v", plan.preview, err)
	}
}

// Repetitions of a single task and clustered history cannot increase the
// planning sample. An unrelated or unverified pilot cannot lower the bound.
func TestProgramTemplateEvalPowerPlans(t *testing.T) {
	cell := templateEvalCell{Family: "suite", Model: "selected", CliVersion: "1.0", Settings: ProgramSha256{1}, Runs: 3}
	plan := testTemplateEvalPlan(t, 36, false, "selected")
	pilot := &templateEvalPilot{cell: cell, verified: true, taskDeviation: .19}
	planned := templateMinimumEffect(cell, plan.tasks, pilot)
	if planned.conservative || planned.points != 9 || planned.deviation != .19 || math.Abs(planned.minimum-2.8016*.19/6) > 1e-14 {
		t.Fatalf("planning variance changed %+v", planned)
	}
	for _, alter := range []func(*templateEvalPilot){
		func(p *templateEvalPilot) { p.verified = false },
		func(p *templateEvalPilot) { p.cell.Family = "other" },
		func(p *templateEvalPilot) { p.cell.Model = "other" },
		func(p *templateEvalPilot) { p.cell.CliVersion = "other" },
		func(p *templateEvalPilot) { p.cell.Settings = ProgramSha256{2} },
		func(p *templateEvalPilot) { p.cell.Runs++ },
		func(p *templateEvalPilot) { p.taskDeviation = math.NaN() },
		func(p *templateEvalPilot) { p.taskDeviation = 0 },
		func(p *templateEvalPilot) { p.taskDeviation = 2 },
	} {
		other := *pilot
		alter(&other)
		prior := templateMinimumEffect(cell, plan.tasks, &other)
		if prior != templateMinimumEffect(cell, plan.tasks, nil) || !prior.conservative || prior.points != 47 || prior.deviation != 1 {
			t.Fatalf("invalid pilot reduced threshold %+v", prior)
		}
	}
	for i := range plan.tasks {
		plan.tasks[i].Module = fmt.Sprintf("module-%d", max(1, i/9))
	}
	clustered := templateMinimumEffect(cell, plan.tasks, pilot)
	if clustered.conservative || clustered.points != 33 || templateMinimumEffect(cell, plan.tasks, nil).minimum <= 1 {
		t.Fatalf("wrong clustered bound %+v", clustered)
	}
}
