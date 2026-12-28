//go:build !ios_extension && !sidecar_http

// A staged partial preflight read from signed local trials through the local fixture source.

package record

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// A bench host without the enclave profile stages M11 for a local model. Each staged task's trial, in each strength and
// round, is a signed native run read through the local fixture source under the task's staged time limit, and the
// rows score as a partial preflight that the full comparison refuses. A trial held to another size's limit fails the
// preflight. The trials and checkers are synthetic: the official fixtures and checkers go in this repository's bench/.
func TestStagedLocalPreflightReadsSignedTrials(t *testing.T) {
	stage, err := harnessbench.StageTasks(harnessbench.StageArgs{Milestone: harnessbench.MilestoneM11, Billing: harnessbench.BillingLocal})
	if err != nil {
		t.Fatal(err)
	}
	if !stage.PartialPreflight() || len(stage.Tasks) != 21 {
		t.Fatalf("the local M11 stage without the enclave profile staged %v and left out %v", stage.TaskIds(), stage.OmittedTaskIds)
	}
	expected := harnessbench.Provenance{
		HarnessVersion: testHarnessVersion, Model: testModel, ModelVersion: "local-scripted-r1", FixtureVersion: "fixtures-synthetic-r1",
		Milestone: harnessbench.MilestoneM11, Billing: harnessbench.BillingLocal,
	}
	checks := 0
	// One signed trial of a staged task, held to timeLimit, whose checker passes unless failed is set.
	trial := func(taskId string, timeLimit time.Duration, failed bool) LocalFixtureTask {
		t.Helper()
		task, _ := newLocalFixtureTask(t, taskId, false, true)
		task.TimeLimit = timeLimit
		task.Checker = func(_ context.Context, observation *Observation) (harnessbench.CheckerVerdict, harnessbench.RecordVerdict, error) {
			checks += 1
			if observation.Checkpoint.RunId != task.Cut.RunId || len(observation.ToolActions) != 1 {
				t.Errorf("the %s checker did not receive its own signed trial", taskId)
			}
			if failed {
				return harnessbench.CheckerFail, harnessbench.RecordClean, nil
			}
			return harnessbench.CheckerPass, harnessbench.RecordClean, nil
		}
		return task
	}

	var rounds []harnessbench.Round
	for number := 1; number <= 3; number += 1 {
		for _, strength := range []harnessbench.Strength{harnessbench.StrengthStrong, harnessbench.StrengthWeak} {
			tasks := make([]LocalFixtureTask, 0, len(stage.Tasks))
			for _, staged := range stage.Tasks {
				if staged.Profile != harnessbench.ProfileLocal || staged.BashEnabled || staged.Limit.Duration <= 0 {
					t.Fatalf("%s is staged off the local profile's time limit: %+v", staged.TaskId, staged)
				}
				// Weak's first round fails HB-3's synthetic checker.
				failed := number == 1 && strength == harnessbench.StrengthWeak && staged.TaskId == "HB-3"
				tasks = append(tasks, trial(staged.TaskId, staged.Limit.Duration, failed))
			}
			rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), tasks)
			if err != nil {
				t.Fatalf("%s round %d: %v", strength, number, err)
			}
			for _, row := range rows {
				staged, ok := stage.Task(row.TaskId)
				if !ok || row.AppliedLimit != staged.Limit || row.Profile != staged.Profile || row.BashEnabled != staged.BashEnabled {
					t.Fatalf("%s round %d row %+v differs from its staged task %+v", strength, number, row, staged)
				}
			}
			rounds = append(rounds, harnessbench.Round{Number: number, Strength: strength, Provenance: expected, Tasks: rows})
		}
	}
	if checks != 6*len(stage.Tasks) {
		t.Fatalf("the checkers ran %d times for %d trials", checks, 6*len(stage.Tasks))
	}

	strong, weak, err := harnessbench.ScorePreflight(expected, rounds)
	if err != nil {
		t.Fatal(err)
	}
	// A local model has no settled charge, so neither strength's charge is measured.
	wantStrong := harnessbench.Score{RunCount: 63, PassedRunCount: 63}
	wantWeak := harnessbench.Score{RunCount: 63, PassedRunCount: 62}
	if strong != wantStrong || weak != wantWeak {
		t.Fatalf("the preflight scored %+v and %+v, want %+v and %+v", strong, weak, wantStrong, wantWeak)
	}
	comparison, err := harnessbench.Compare(expected, rounds)
	if _, ok := comparison.Measurement(); err == nil || ok || comparison.Strength() != harnessbench.StrengthStrong ||
		!strings.Contains(err.Error(), "covers 21 tasks, need 32") {
		t.Fatalf("the full comparison took the partial stage: strength %s, error %v", comparison.Strength(), err)
	}

	// HB-2 is medium, staged at 30 minutes; a trial held to the small tasks' 10 minutes is not its staged run.
	staged, ok := stage.Task("HB-2")
	if !ok || staged.Limit.Duration != 30*time.Minute {
		t.Fatalf("HB-2 staged as %+v", staged)
	}
	rows, err := ReadLocalFixtureTasks(t.Context(), localFixtureLabels(), []LocalFixtureTask{trial("HB-2", 10*time.Minute, false)})
	if err != nil || len(rows) != 1 {
		t.Fatalf("the short trial was not read: %+v, %v", rows, err)
	}
	for index := range rounds[0].Tasks {
		if rounds[0].Tasks[index].TaskId == "HB-2" {
			rounds[0].Tasks[index] = rows[0]
		}
	}
	if strong, weak, err := harnessbench.ScorePreflight(expected, rounds); err == nil || !strings.Contains(err.Error(), "HB-2 applied limit") ||
		(strong != harnessbench.Score{}) || (weak != harnessbench.Score{}) {
		t.Fatalf("a trial under another size's limit scored %+v and %+v, error %v", strong, weak, err)
	}
}
