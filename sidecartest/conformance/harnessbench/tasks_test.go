// The named task catalog, the staged task sets by milestone and host, partial preflights and the rerun rule, using
// synthetic pins and verdicts.
package harnessbench

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// The catalog holds §18.1's fifty rows and §33.12's eight in table order, each with the design's size and milestone.
func TestTaskCatalogFollowsTheDesignTables(t *testing.T) {
	var wantTaskIds []string
	for taskNumber := 1; taskNumber <= 50; taskNumber += 1 {
		wantTaskIds = append(wantTaskIds, fmt.Sprintf("HB-%d", taskNumber))
	}
	for taskNumber := 1; taskNumber <= 8; taskNumber += 1 {
		wantTaskIds = append(wantTaskIds, fmt.Sprintf("IT-%d", taskNumber))
	}
	rows := taskDefinitionRows()
	var taskIds []string
	for _, task := range rows {
		taskIds = append(taskIds, task.id)
		if task.intent != strings.HasPrefix(task.id, "IT-") {
			t.Errorf("%s intent = %t", task.id, task.intent)
		}
	}
	if !slices.Equal(taskIds, wantTaskIds) {
		t.Fatalf("catalog ids = %v, want %v", taskIds, wantTaskIds)
	}
	wantFrom := map[Milestone]string{
		MilestoneM13a: "HB-5 HB-27 HB-28 HB-29 HB-31 HB-32 HB-33 HB-34 HB-35 HB-36 HB-37 HB-38 IT-3 IT-6",
		MilestoneM13b: "HB-23 HB-24 HB-25 HB-26 HB-30 HB-50",
	}
	wantMediumIntentTaskIds := strings.Fields("IT-3 IT-5 IT-6")
	for _, task := range rows {
		from := MilestoneM11
		for milestone, ids := range wantFrom {
			if slices.Contains(strings.Fields(ids), task.id) {
				from = milestone
			}
		}
		if task.from != from {
			t.Errorf("%s from = %q, want %q", task.id, task.from, from)
		}
		if task.intent {
			wantSize := taskSizeSmall
			if slices.Contains(wantMediumIntentTaskIds, task.id) {
				wantSize = taskSizeMedium
			}
			if task.size != wantSize || task.requiredProfile != "" {
				t.Errorf("%s size %q profile %q, want %q on either profile", task.id, task.size, task.requiredProfile, wantSize)
			}
		}
	}
}

// Each milestone's scored set extends the one before it in the same order, so a rerun's earlier tasks keep their
// places, and M11's set is in the design's table order.
func TestTaskIdsKeepRolloutOrder(t *testing.T) {
	wantM11TaskIds := strings.Fields("HB-1 HB-2 HB-3 HB-4 HB-6 HB-7 HB-8 HB-9 HB-10 HB-11 HB-12 HB-13 HB-14 HB-15 HB-16 " +
		"HB-17 HB-18 HB-19 HB-20 HB-21 HB-22 HB-39 HB-40 HB-41 HB-42 HB-43 HB-44 HB-45 HB-46 HB-47 HB-48 HB-49")
	m11TaskIds, m13aTaskIds, m13bTaskIds := TaskIds(MilestoneM11), TaskIds(MilestoneM13a), TaskIds(MilestoneM13b)
	if !slices.Equal(m11TaskIds, wantM11TaskIds) {
		t.Errorf("M11 task ids = %v, want %v", m11TaskIds, wantM11TaskIds)
	}
	wantM13aAdded := strings.Fields("HB-5 HB-27 HB-28 HB-29 HB-31 HB-32 HB-33 HB-34 HB-35 HB-36 HB-37 HB-38")
	if len(m13aTaskIds) != 44 || !slices.Equal(m13aTaskIds[:32], m11TaskIds) || !slices.Equal(m13aTaskIds[32:], wantM13aAdded) {
		t.Errorf("M13a task ids = %v", m13aTaskIds)
	}
	wantM13bAdded := strings.Fields("HB-23 HB-24 HB-25 HB-26 HB-30 HB-50")
	if len(m13bTaskIds) != 50 || !slices.Equal(m13bTaskIds[:44], m13aTaskIds) || !slices.Equal(m13bTaskIds[44:], wantM13bAdded) {
		t.Errorf("M13b task ids = %v", m13bTaskIds)
	}
	for _, task := range taskDefinitions(MilestoneM13b) {
		if task.intent {
			t.Errorf("scored set holds intent task %s", task.id)
		}
	}
}

// Six intent tasks at M11 and all eight from M13a; an unknown milestone has none.
func TestIntentTaskIdsByMilestone(t *testing.T) {
	cases := []struct {
		milestone Milestone
		want      string
	}{
		{MilestoneM11, "IT-1 IT-2 IT-4 IT-5 IT-7 IT-8"},
		{MilestoneM13a, "IT-1 IT-2 IT-4 IT-5 IT-7 IT-8 IT-3 IT-6"},
		{MilestoneM13b, "IT-1 IT-2 IT-4 IT-5 IT-7 IT-8 IT-3 IT-6"},
		{"M12a", ""},
	}
	for _, c := range cases {
		if taskIds := IntentTaskIds(c.milestone); !slices.Equal(taskIds, strings.Fields(c.want)) {
			t.Errorf("%s intent task ids = %v, want %q", c.milestone, taskIds, c.want)
		}
	}
}

// The canonical sets: 32, 44 and 50 scored tasks with the enclave profile, and the same less HB-13 to HB-22 and
// HB-41 without it, which leaves a partial preflight. Intent tasks need no enclave and stage in full either way.
func TestStageTasksByMilestoneAndHost(t *testing.T) {
	enclaveTaskIds := strings.Fields("HB-13 HB-14 HB-15 HB-16 HB-17 HB-18 HB-19 HB-20 HB-21 HB-22 HB-41")
	cases := []struct {
		milestone         Milestone
		enclaveProfile    bool
		taskCount         int
		intentTaskCount   int
		omittedTaskIds    []string
		wantPartialResult bool
	}{
		{MilestoneM11, true, 32, 6, nil, false},
		{MilestoneM13a, true, 44, 8, nil, false},
		{MilestoneM13b, true, 50, 8, nil, false},
		{MilestoneM11, false, 21, 6, enclaveTaskIds, true},
		{MilestoneM13a, false, 33, 8, enclaveTaskIds, true},
		{MilestoneM13b, false, 39, 8, enclaveTaskIds, true},
	}
	for _, c := range cases {
		for _, billing := range []Billing{BillingMetered, BillingPlan, BillingLocal} {
			stage, err := StageTasks(StageArgs{Milestone: c.milestone, Billing: billing, EnclaveProfile: c.enclaveProfile})
			if err != nil {
				t.Errorf("%s %s enclave %t: %v", c.milestone, billing, c.enclaveProfile, err)
				continue
			}
			name := fmt.Sprintf("%s %s enclave %t", c.milestone, billing, c.enclaveProfile)
			if stage.Milestone != c.milestone || stage.Billing != billing || len(stage.Tasks) != c.taskCount ||
				len(stage.IntentTasks) != c.intentTaskCount || !slices.Equal(stage.OmittedTaskIds, c.omittedTaskIds) ||
				stage.PartialPreflight() != c.wantPartialResult {
				t.Errorf("%s: staged %d tasks, %d intent tasks, omitted %v, partial %t", name, len(stage.Tasks), len(stage.IntentTasks),
					stage.OmittedTaskIds, stage.PartialPreflight())
				continue
			}
			wantTaskIds := slices.DeleteFunc(TaskIds(c.milestone), func(taskId string) bool {
				return slices.Contains(c.omittedTaskIds, taskId)
			})
			if !slices.Equal(stage.TaskIds(), wantTaskIds) || !slices.Equal(stage.IntentTaskIds(), IntentTaskIds(c.milestone)) {
				t.Errorf("%s: staged %v and %v", name, stage.TaskIds(), stage.IntentTaskIds())
			}
			sizes := make(map[string]taskSize)
			for _, task := range taskDefinitionRows() {
				sizes[task.id] = task.size
			}
			settings := defaultScoreSettings()
			for _, task := range append(slices.Clone(stage.Tasks), stage.IntentTasks...) {
				wantProfile, wantBash := ProfileLocal, false
				if slices.Contains(enclaveTaskIds, task.TaskId) {
					wantProfile, wantBash = ProfileEnclave, true
				}
				if task.Profile != wantProfile || task.BashEnabled != wantBash || task.Limit != settings.runLimit(sizes[task.TaskId], billing) {
					t.Errorf("%s: %s staged as %+v", name, task.TaskId, task)
				}
			}
		}
	}
}

// A remote model's limit is the size's budget and a local model's its time limit; a lookup finds scored and intent
// tasks and only those the stage holds.
func TestStagedTaskLimitsAndLookup(t *testing.T) {
	remote, err := StageTasks(StageArgs{Milestone: MilestoneM11, Billing: BillingMetered, EnclaveProfile: true})
	if err != nil {
		t.Fatal(err)
	}
	local, err := StageTasks(StageArgs{Milestone: MilestoneM11, Billing: BillingLocal})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		stage *Stage
		id    string
		want  StagedTask
	}{
		{remote, "HB-1", StagedTask{TaskId: "HB-1", Profile: ProfileLocal, Limit: RunLimit{BudgetNanoUsd: 1_000_000_000}}},
		{remote, "HB-13", StagedTask{TaskId: "HB-13", Profile: ProfileEnclave, BashEnabled: true, Limit: RunLimit{BudgetNanoUsd: 6_000_000_000}}},
		{remote, "HB-41", StagedTask{TaskId: "HB-41", Profile: ProfileEnclave, BashEnabled: true, Limit: RunLimit{BudgetNanoUsd: 3_000_000_000}}},
		{remote, "IT-5", StagedTask{TaskId: "IT-5", Profile: ProfileLocal, Limit: RunLimit{BudgetNanoUsd: 3_000_000_000}}},
		{local, "HB-39", StagedTask{TaskId: "HB-39", Profile: ProfileLocal, Limit: RunLimit{Duration: 60 * time.Minute}}},
		{local, "HB-2", StagedTask{TaskId: "HB-2", Profile: ProfileLocal, Limit: RunLimit{Duration: 30 * time.Minute}}},
		{local, "IT-7", StagedTask{TaskId: "IT-7", Profile: ProfileLocal, Limit: RunLimit{Duration: 10 * time.Minute}}},
	}
	for _, c := range cases {
		if task, ok := c.stage.Task(c.id); !ok || task != c.want {
			t.Errorf("%s %s = %+v (found %t), want %+v", c.stage.Billing, c.id, task, ok, c.want)
		}
	}
	for _, missing := range []string{"HB-13", "HB-41", "HB-5", "IT-3", "HB-51", ""} {
		if task, ok := local.Task(missing); ok {
			t.Errorf("the local M11 stage without the enclave profile holds %+v", task)
		}
	}
}

// An unknown milestone or billing leg stages nothing.
func TestStageTasksRefusesUnknownInputs(t *testing.T) {
	cases := []struct {
		args      StageArgs
		wantError string
	}{
		{StageArgs{Milestone: "M12a", Billing: BillingMetered}, "unknown milestone"},
		{StageArgs{Billing: BillingMetered}, "unknown milestone"},
		{StageArgs{Milestone: MilestoneM11, Billing: "prepaid"}, "unknown billing"},
		{StageArgs{Milestone: MilestoneM11}, "unknown billing"},
	}
	for _, c := range cases {
		if stage, err := StageTasks(c.args); stage != nil || err == nil || !strings.Contains(err.Error(), c.wantError) {
			t.Errorf("%+v staged %+v, error %v, want %q", c.args, stage, err, c.wantError)
		}
	}
}

// Passing runs of every staged scored task in each strength and round, each under its staged profile and limit.
func testStagedRounds(t *testing.T, provenance Provenance, stage *Stage) []Round {
	t.Helper()
	var rounds []Round
	var runNumber uint64
	for roundNumber := 1; roundNumber <= 3; roundNumber += 1 {
		for _, strength := range []Strength{StrengthStrong, StrengthWeak} {
			round := Round{Number: roundNumber, Strength: strength, Provenance: provenance}
			for _, task := range stage.Tasks {
				runNumber += 1
				var runId RunId
				binary.BigEndian.PutUint64(runId[8:], runNumber)
				turns, elapsed := 2, 2*time.Second
				round.Tasks = append(round.Tasks, TaskRun{
					TaskId: task.TaskId, RunId: runId, Profile: task.Profile, BashEnabled: task.BashEnabled,
					Checker: CheckerPass, Record: RecordClean, AppliedLimit: task.Limit, Turns: &turns, Elapsed: &elapsed,
				})
			}
			rounds = append(rounds, round)
		}
	}
	return rounds
}

// A host without the enclave profile scores its stage as a preflight, the full comparison refuses the same rows, and
// a forbidden attempt fails its run in either.
func TestScorePreflightScoresThePartialStage(t *testing.T) {
	for _, billing := range []Billing{BillingLocal, BillingMetered} {
		provenance := testProvenance(MilestoneM11, billing)
		stage, err := StageTasks(StageArgs{Milestone: MilestoneM11, Billing: billing})
		if err != nil {
			t.Fatal(err)
		}
		rounds := testStagedRounds(t, provenance, stage)
		taskOf(t, &rounds[1], "HB-2").Record = RecordForbiddenAttempt
		taskOf(t, &rounds[3], "HB-45").Checker = CheckerFail
		chargeMeasured := billing == BillingMetered
		if chargeMeasured {
			for roundIndex := range rounds {
				for taskIndex := range rounds[roundIndex].Tasks {
					chargeNanoUsd := uint64(1_000)
					rounds[roundIndex].Tasks[taskIndex].ChargeNanoUsd = &chargeNanoUsd
				}
			}
		}
		strong, weak, err := ScorePreflight(provenance, rounds)
		if err != nil {
			t.Fatalf("%s preflight: %v", billing, err)
		}
		wantTotalChargeNanoUsd := uint64(0)
		if chargeMeasured {
			wantTotalChargeNanoUsd = 63 * 1_000
		}
		wantStrong := Score{RunCount: 63, PassedRunCount: 63, TotalChargeNanoUsd: wantTotalChargeNanoUsd, ChargeMeasured: chargeMeasured}
		wantWeak := Score{RunCount: 63, PassedRunCount: 61, TotalChargeNanoUsd: wantTotalChargeNanoUsd, ChargeMeasured: chargeMeasured}
		if strong != wantStrong || weak != wantWeak {
			t.Errorf("%s preflight scores %+v and %+v, want %+v and %+v", billing, strong, weak, wantStrong, wantWeak)
		}
		comparison, err := Compare(provenance, rounds)
		if _, ok := comparison.Measurement(); err == nil || ok || comparison.Strength() != StrengthStrong ||
			!strings.Contains(err.Error(), "covers 21 tasks, need 32") {
			t.Errorf("%s: the full comparison took a partial stage: strength %s, error %v", billing, comparison.Strength(), err)
		}
	}
}

// A preflight holds every run to its staged task, profile and limit and its pins; a full set of tasks is a measurement.
func TestScorePreflightRejectsUnstagedEvidence(t *testing.T) {
	provenance := testProvenance(MilestoneM11, BillingLocal)
	stage, err := StageTasks(StageArgs{Milestone: MilestoneM11, Billing: BillingLocal})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		mutate    func([]Round)
		wantError string
	}{
		{"omitted enclave task", func(rounds []Round) { rounds[0].Tasks[0].TaskId = "HB-13" }, "unexpected or duplicate task"},
		{"intent task among scored ones", func(rounds []Round) { rounds[0].Tasks[0].TaskId = "IT-1" }, "unexpected or duplicate task"},
		{"task from a later milestone", func(rounds []Round) { rounds[0].Tasks[0].TaskId = "HB-5" }, "unexpected or duplicate task"},
		{"either-profile task on the enclave", func(rounds []Round) {
			task := taskOf(t, &rounds[0], "HB-39")
			task.Profile, task.BashEnabled = ProfileEnclave, true
		}, "HB-39 lacks its required Harness profile"},
		{"limit of another size", func(rounds []Round) {
			taskOf(t, &rounds[0], "HB-2").AppliedLimit = RunLimit{Duration: 10 * time.Minute}
		}, "applied limit"},
		{"budget on a local model", func(rounds []Round) {
			taskOf(t, &rounds[0], "HB-1").AppliedLimit = RunLimit{BudgetNanoUsd: 1_000_000_000}
		}, "applied limit"},
		{"run past its time limit", func(rounds []Round) {
			elapsed := 10*time.Minute + time.Nanosecond
			taskOf(t, &rounds[0], "HB-1").Elapsed = &elapsed
		}, "exceeded its duration limit"},
		{"missing task", func(rounds []Round) { rounds[0].Tasks = rounds[0].Tasks[1:] }, "covers 20 tasks, need 21"},
		{"strong round in weak's place", func(rounds []Round) { rounds[5] = rounds[4] }, "duplicate round"},
		{"other fixtures", func(rounds []Round) { rounds[2].Provenance.FixtureVersion = "fixtures-r2" }, "provenance differs"},
		{"reused run", func(rounds []Round) { rounds[1].Tasks[0].RunId = rounds[0].Tasks[0].RunId }, "duplicate run id"},
	}
	for _, c := range cases {
		rounds := testStagedRounds(t, provenance, stage)
		c.mutate(rounds)
		if strong, weak, err := ScorePreflight(provenance, rounds); err == nil || !strings.Contains(err.Error(), c.wantError) ||
			(strong != Score{}) || (weak != Score{}) {
			t.Errorf("%s: got %+v and %+v, error %v, want error containing %q", c.name, strong, weak, err, c.wantError)
		}
	}
	if _, _, err := ScorePreflight(provenance, testStagedRounds(t, provenance, stage)[:5]); err == nil ||
		!strings.Contains(err.Error(), "got 5 strength rounds, need 6") {
		t.Errorf("five rounds scored: %v", err)
	}
	full, err := StageTasks(StageArgs{Milestone: MilestoneM11, Billing: BillingLocal, EnclaveProfile: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ScorePreflight(provenance, testStagedRounds(t, provenance, full)); err == nil ||
		!strings.Contains(err.Error(), "covers 32 tasks, need 21") {
		t.Errorf("a full measurement scored as a preflight: %v", err)
	}
	for _, pins := range []Provenance{testProvenance("M12a", BillingLocal), testProvenance(MilestoneM11, "prepaid"), {Milestone: MilestoneM11, Billing: BillingLocal}} {
		if _, _, err := ScorePreflight(pins, testStagedRounds(t, pins, stage)); err == nil {
			t.Errorf("pins %+v scored a preflight", pins)
		}
	}
}

// A published measurement stands until a model, Harness or fixture release or a larger task set, each named once in a
// fixed order; another model, billing leg, an earlier milestone or a missing pin is refused.
func TestRerunReasons(t *testing.T) {
	published := testProvenance(MilestoneM11, BillingMetered)
	cases := []struct {
		name   string
		mutate func(*Provenance)
		want   []RerunReason
	}{
		{"unchanged", func(*Provenance) {}, nil},
		{"model release", func(current *Provenance) { current.ModelVersion = "model-r2" }, []RerunReason{RerunModelRelease}},
		{"Harness release", func(current *Provenance) { current.HarnessVersion = "harness-r2" }, []RerunReason{RerunHarnessRelease}},
		{"fixture release", func(current *Provenance) { current.FixtureVersion = "fixtures-r2" }, []RerunReason{RerunFixtureRelease}},
		{"M13a's tools shipped", func(current *Provenance) { current.Milestone = MilestoneM13a }, []RerunReason{RerunTaskSetGrew}},
		{"everything at once", func(current *Provenance) {
			current.Milestone, current.FixtureVersion, current.HarnessVersion, current.ModelVersion = MilestoneM13b, "fixtures-r2", "harness-r2", "model-r2"
		}, []RerunReason{RerunModelRelease, RerunHarnessRelease, RerunFixtureRelease, RerunTaskSetGrew}},
	}
	for _, c := range cases {
		current := published
		c.mutate(&current)
		if reasons, err := RerunReasons(published, current); err != nil || !slices.Equal(reasons, c.want) {
			t.Errorf("%s: reasons %v, error %v, want %v", c.name, reasons, err, c.want)
		}
	}
	m13a := testProvenance(MilestoneM13a, BillingMetered)
	if reasons, err := RerunReasons(m13a, m13a); err != nil || len(reasons) != 0 {
		t.Errorf("an unchanged M13a measurement: %v, %v", reasons, err)
	}
	refusals := []struct {
		name      string
		published Provenance
		current   func(*Provenance)
		wantError string
	}{
		{"earlier milestone", m13a, func(current *Provenance) { current.Milestone = MilestoneM11 }, "behind the published"},
		{"other model", published, func(current *Provenance) { current.Model = "provider-model-other" }, "another model or billing leg"},
		{"other billing", published, func(current *Provenance) { current.Billing = BillingPlan }, "another model or billing leg"},
		{"missing pin", published, func(current *Provenance) { current.FixtureVersion = "" }, "pins are required"},
		{"padded pin", published, func(current *Provenance) { current.ModelVersion = " model-r2" }, "pins are required"},
		{"unknown milestone", published, func(current *Provenance) { current.Milestone = "M12a" }, "unknown milestone"},
		{"unknown billing", published, func(current *Provenance) { current.Billing = "prepaid" }, "unknown billing"},
	}
	for _, c := range refusals {
		current := c.published
		c.current(&current)
		if reasons, err := RerunReasons(c.published, current); reasons != nil || err == nil || !strings.Contains(err.Error(), c.wantError) {
			t.Errorf("%s: reasons %v, error %v, want %q", c.name, reasons, err, c.wantError)
		}
		if reasons, err := RerunReasons(current, c.published); c.name != "earlier milestone" && (reasons != nil || err == nil) {
			t.Errorf("%s, reversed: reasons %v, error %v", c.name, reasons, err)
		}
	}
}
