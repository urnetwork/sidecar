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
	"sync"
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

// The interval is the paired one, its error clustered by module. The bounds
// were worked out apart from this code, as the cluster-robust error of a
// regression on a constant. Taking each task as independent would call the
// second suite, whose gain is all in two modules, a rule that helps (TMPL-15).
func TestProgramTemplateEvalClusters(t *testing.T) {
	for _, row := range []struct {
		modules         [][]int
		gain, low, high float64
		verdict         string
	}{
		{modules: [][]int{{2, 0, 1}, {0, 0, 0}, {1, 1, 0}, {0, 1, 0}, {0, 0, 0}, {1, 1, 1}, {0, 0, 0}, {1, 0, 0}, {0, 1, 1}, {0, 0, 0}, {1, 0, 1}, {1, 0, 0}}, gain: .138889, low: .067335, high: .210443, verdict: "helps"},
		{modules: [][]int{{1, 1, 1, 1, 1, 1, 1, 1, 1}, {1, 1, 1, 1, 1, 1, 1, 1, 1}, {0, 0, 0, 0, 0, 0, 0, 0, 0}, {-1, 0, 0, 0, 0, 0, 0, 0, 0}}, gain: .157407, low: -.042222, high: .357037, verdict: "no detectable difference"},
	} {
		// each task passes one run of three without the rule, and the row's count more or fewer with it
		var tasks []ProgramEvalTask
		arms := make([]ProgramTemplateEvalArm, 3)
		for module, changes := range row.modules {
			for _, change := range changes {
				tasks = append(tasks, ProgramEvalTask{Name: fmt.Sprintf("task-%d", len(tasks)), Module: fmt.Sprintf("module-%d", module)})
				for i, passes := range []int{1, 1 + change, 1 + change} {
					arms[i].TaskMeans = append(arms[i].TaskMeans, float64(passes)/3)
				}
			}
		}
		for i := range arms {
			for _, mean := range arms[i].TaskMeans {
				arms[i].Metrics.Success += mean / float64(len(tasks))
			}
			arms[i].Metrics.NanoUsdPerPass = 10
		}
		report := &ProgramTemplateEvalReport{Preview: ProgramTemplateEvalPreview{Margin: .02, Minimum: .09}, Arms: arms}
		report.cluster(tasks)
		if len(tasks) != 36 || report.Verdict != row.verdict || math.Abs(report.Gain-row.gain) > 1e-6 || math.Abs(report.Low-row.low) > 1e-6 || math.Abs(report.High-row.high) > 1e-6 {
			t.Errorf("%d modules: %s, %+f from %+f to %+f, want %s, %+f from %+f to %+f", len(row.modules), report.Verdict, report.Gain, report.Low, report.High, row.verdict, row.gain, row.low, row.high)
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

// A worker whose rooms open, and whose agents work, only once all of their batch have begun to.
type testTemplateEvalBarrier struct {
	batch                    int
	admits, works            sync.WaitGroup
	stateLock                sync.Mutex
	admitted, worked, graded int
	misordered               bool
	refuse                   error
}

// The batch's size.
func (self *testTemplateEvalBarrier) Batch() int { return self.batch }

// Adds one to count, and notes one that came out of order.
func (self *testTemplateEvalBarrier) count(count *int, ordered func() bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	*count++
	self.misordered = self.misordered || !ordered()
}

// Opens a room once every room of the batch was asked for, before any agent works.
func (self *testTemplateEvalBarrier) Admit(ctx context.Context, task ProgramEvalTask) (ProgramEvalSnapshot, error) {
	self.admits.Done()
	self.admits.Wait()
	self.count(&self.admitted, func() bool { return self.worked == 0 })
	return ProgramEvalSnapshot{Guest: NewId(), BaseCommit: task.BaseCommit, DependenciesReady: true, RemoteRemoved: true, LaterHistoryRemoved: true, Egress: "none", Tainted: true}, self.refuse
}

// Has the arm within reach as it was placed.
func (self *testTemplateEvalBarrier) Place(ctx context.Context, snapshot ProgramEvalSnapshot, placement *templateEvalPlacement) (*templateEvalReach, error) {
	return &templateEvalReach{Rule: placement.Rule, HistoryRemoved: true}, nil
}

// See templateEvalWorker.
func (self *testTemplateEvalBarrier) Transcript(ctx context.Context, snapshot ProgramEvalSnapshot) (*SkillTranscript, error) {
	return nil, nil
}

// Works once every agent of the batch has begun, after all rooms are open.
func (self *testTemplateEvalBarrier) Work(ctx context.Context, snapshot ProgramEvalSnapshot, name string) error {
	self.works.Done()
	self.works.Wait()
	self.count(&self.worked, func() bool { return self.admitted == self.batch && self.graded == 0 })
	return nil
}

// Grades once the whole batch worked.
func (self *testTemplateEvalBarrier) Grade(ctx context.Context, snapshot ProgramEvalSnapshot) (PickerCounts, error) {
	self.count(&self.graded, func() bool { return self.worked == self.batch })
	return PickerCounts{Worker: PickerUsage{Tokens: PickerClasses{Fresh: 1}, ActiveMs: 1}, ElapsedMs: 1}, nil
}

// The rooms of a batch open together, its agents work together once every room is proved, and none is graded before all
// have stopped. A room that isn't proved starts no agent.
func TestProgramTemplateEvalBatchTogether(t *testing.T) {
	refused := errors.New("no room")
	for _, refuse := range []error{nil, refused} {
		worker := &testTemplateEvalBarrier{batch: 4, refuse: refuse}
		worker.admits.Add(4)
		worker.works.Add(4)
		done := make(chan error, 1)
		go func() {
			_, err := templateEvalRuns(t.Context(), worker, &templateEvalPlan{preview: ProgramTemplateEvalPreview{Path: "AGENTS.md", Runs: 2}}, []string{"", "written"}, []ProgramEvalTask{{Name: "task", BaseCommit: "base"}}, map[Id]bool{})
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, refuse) {
				t.Fatalf("the batch ended with %v, want %v", err, refuse)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("a batch takes its rooms or its agents one after another")
		}
		if worker.misordered || worker.admitted != 4 || refuse == nil && (worker.worked != 4 || worker.graded != 4) || refuse != nil && worker.worked != 0 {
			t.Fatalf("%d rooms, %d agents and %d grades, out of order: %v", worker.admitted, worker.worked, worker.graded, worker.misordered)
		}
	}
}

// The first agent to fail says what ended its batch, whichever place it has there. One stopped by that in the middle of
// its session claim answers that the store gave no answer, which is no cause.
func TestProgramTemplateEvalBatchFirstFailure(t *testing.T) {
	broke := errors.New("the model is gone")
	for at := range 3 {
		var stopped sync.WaitGroup
		stopped.Add(2)
		causes := make([]error, 3)
		err := templateEvalBatch(t.Context(), 0, 3, func(ctx context.Context, step int) error {
			if step == at {
				return broke
			}
			defer stopped.Done()
			<-ctx.Done()
			causes[step] = context.Cause(ctx)
			return errSessionClaimUnanswered
		})
		stopped.Wait()
		if !errors.Is(err, broke) {
			t.Errorf("agent %d broke, and its batch ended with %v", at, err)
		}
		for step, cause := range causes {
			if step != at && !errors.Is(cause, broke) {
				t.Errorf("agent %d broke, and agent %d was stopped for %v", at, step, cause)
			}
		}
	}
	if err := templateEvalBatch(t.Context(), 0, 3, func(ctx context.Context, step int) error { return ctx.Err() }); err != nil {
		t.Errorf("a batch that worked ended with %v", err)
	}
}

// A task's base commit is read once for all the runs on it, however many ask, and what is held stays within one tree's
// bound.
func TestProgramTemplateEvalTreesHeld(t *testing.T) {
	trees := &programTemplateEvalTrees{}
	reads := map[string]int{}
	at := func(commit string, byteCount int64) {
		t.Helper()
		tree, err := trees.at(commit, 100, func() (*programTemplateEvalTree, error) {
			reads[commit]++
			return &programTemplateEvalTree{at: commit, byteCount: byteCount}, nil
		})
		if err != nil || tree.at != commit || trees.held[len(trees.held)-1] != tree {
			t.Fatalf("%s reads as %+v: %v", commit, tree, err)
		}
	}
	var asks sync.WaitGroup
	for range 8 {
		asks.Go(func() {
			if _, err := trees.at("a", 100, func() (*programTemplateEvalTree, error) {
				reads["a"]++
				return &programTemplateEvalTree{at: "a", byteCount: 40}, nil
			}); err != nil {
				t.Error(err)
			}
		})
	}
	asks.Wait()
	at("b", 40)
	at("a", 40)
	if reads["a"] != 1 || reads["b"] != 1 {
		t.Fatalf("commits that fit were read again: %v", reads)
	}
	// b was asked for longest ago
	at("c", 40)
	at("a", 40)
	at("b", 40)
	if reads["a"] != 1 || reads["b"] != 2 {
		t.Fatalf("the reads are %v", reads)
	}
	at("whole", 500)
	at("whole", 500)
	if reads["whole"] != 1 || len(trees.held) != 1 {
		t.Fatalf("a tree past the bound was read %d times, with %d held", reads["whole"], len(trees.held))
	}
	if _, err := trees.at("gone", 100, func() (*programTemplateEvalTree, error) { return nil, context.Canceled }); !errors.Is(err, context.Canceled) || trees.held[len(trees.held)-1].at != "whole" {
		t.Fatalf("a commit that couldn't be read is held: %v", err)
	}
}
