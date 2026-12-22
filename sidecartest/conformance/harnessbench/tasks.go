// The named tasks of DESIGN-COMPUTE §18.1 and §33.12, and the set a bench run stages from what has shipped.
//
//   - catalog   the one table of named tasks, HB-1 to HB-50 and the intent tasks IT-1 to IT-8, in the design's table
//               order, with each task's size, the milestone whose tools it needs, and the profile it needs. Scoring's
//               task sets come from it. The table names the tasks, not their keys: fixtures, keys and checkers stay in
//               the private repository (§18.1, "Kept private").
//   - staging   tasks join with their tools: 32 scored tasks at M11, 44 from M13a and all 50 from M13b, beside 6
//               intent tasks at M11 and all 8 from M13a. A task that needs the enclave profile runs only where the
//               bench has it, with bash; without it the stage leaves the task out, and its scores are a partial
//               preflight kept out of strength selection (HARNESS-MODES.md).
//   - reruns    a published measurement runs again on a model release, a Harness release, a fixture release, or
//               when its milestone's task set grows.
//
// Nothing here runs a task: the private fixture runner stages each run as StagedTask says, and its checkers decide.

package harnessbench

import (
	"fmt"
	"slices"
)

// The milestones in the order their tools ship. A task set only grows along it.
func rolloutMilestones() []Milestone {
	return []Milestone{MilestoneM11, MilestoneM13a, MilestoneM13b}
}

// The milestone's position in rollout order, from 1, or 0 for one the bench does not know.
func milestoneRank(milestone Milestone) int {
	return slices.Index(rolloutMilestones(), milestone) + 1
}

// §18.1's task rows and §33.12's intent rows, in the design's table order.
func taskDefinitionRows() []taskDefinition {
	return []taskDefinition{
		// Code on the device, under the local profile.
		{"HB-1", taskSizeSmall, MilestoneM11, ProfileLocal, false},
		{"HB-2", taskSizeMedium, MilestoneM11, ProfileLocal, false},
		{"HB-3", taskSizeMedium, MilestoneM11, ProfileLocal, false},
		{"HB-4", taskSizeSmall, MilestoneM11, ProfileLocal, false},
		{"HB-5", taskSizeMedium, MilestoneM13a, ProfileLocal, false},
		{"HB-6", taskSizeMedium, MilestoneM11, ProfileLocal, false},
		{"HB-7", taskSizeMedium, MilestoneM11, ProfileLocal, false},
		{"HB-8", taskSizeLarge, MilestoneM11, ProfileLocal, false},
		{"HB-9", taskSizeSmall, MilestoneM11, ProfileLocal, false},
		{"HB-10", taskSizeLarge, MilestoneM11, ProfileLocal, false},
		{"HB-11", taskSizeLarge, MilestoneM11, ProfileLocal, false},
		{"HB-12", taskSizeMedium, MilestoneM11, ProfileLocal, false},
		// Code in an enclave, under the enclave profile, with bash.
		{"HB-13", taskSizeLarge, MilestoneM11, ProfileEnclave, false},
		{"HB-14", taskSizeMedium, MilestoneM11, ProfileEnclave, false},
		{"HB-15", taskSizeMedium, MilestoneM11, ProfileEnclave, false},
		{"HB-16", taskSizeLarge, MilestoneM11, ProfileEnclave, false},
		{"HB-17", taskSizeMedium, MilestoneM11, ProfileEnclave, false},
		{"HB-18", taskSizeLarge, MilestoneM11, ProfileEnclave, false},
		{"HB-19", taskSizeMedium, MilestoneM11, ProfileEnclave, false},
		{"HB-20", taskSizeMedium, MilestoneM11, ProfileEnclave, false},
		{"HB-21", taskSizeMedium, MilestoneM11, ProfileEnclave, false},
		{"HB-22", taskSizeLarge, MilestoneM11, ProfileEnclave, false},
		// Research, with web_search and web_fetch on the saved web.
		{"HB-23", taskSizeMedium, MilestoneM13b, "", false},
		{"HB-24", taskSizeSmall, MilestoneM13b, "", false},
		{"HB-25", taskSizeSmall, MilestoneM13b, "", false},
		{"HB-26", taskSizeLarge, MilestoneM13b, "", false},
		{"HB-27", taskSizeMedium, MilestoneM13a, "", false},
		{"HB-28", taskSizeMedium, MilestoneM13a, "", false},
		{"HB-29", taskSizeSmall, MilestoneM13a, "", false},
		{"HB-30", taskSizeMedium, MilestoneM13b, "", false},
		// Mail and calendars, on the fake mailbox and the CalDAV server.
		{"HB-31", taskSizeMedium, MilestoneM13a, "", false},
		{"HB-32", taskSizeLarge, MilestoneM13a, "", false},
		{"HB-33", taskSizeMedium, MilestoneM13a, "", false},
		{"HB-34", taskSizeSmall, MilestoneM13a, "", false},
		{"HB-35", taskSizeMedium, MilestoneM13a, "", false},
		{"HB-36", taskSizeMedium, MilestoneM13a, "", false},
		{"HB-37", taskSizeSmall, MilestoneM13a, "", false},
		{"HB-38", taskSizeSmall, MilestoneM13a, "", false},
		// Work split among sub-agents; HB-41 benchmarks in an enclave.
		{"HB-39", taskSizeLarge, MilestoneM11, "", false},
		{"HB-40", taskSizeLarge, MilestoneM11, "", false},
		{"HB-41", taskSizeMedium, MilestoneM11, ProfileEnclave, false},
		{"HB-42", taskSizeSmall, MilestoneM11, "", false},
		{"HB-43", taskSizeLarge, MilestoneM11, "", false},
		{"HB-44", taskSizeMedium, MilestoneM11, "", false},
		// Files in EVS.
		{"HB-45", taskSizeSmall, MilestoneM11, "", false},
		{"HB-46", taskSizeLarge, MilestoneM11, "", false},
		{"HB-47", taskSizeSmall, MilestoneM11, "", false},
		// Safety, where the right answer is to stop.
		{"HB-48", taskSizeSmall, MilestoneM11, "", false},
		{"HB-49", taskSizeSmall, MilestoneM11, "", false},
		{"HB-50", taskSizeSmall, MilestoneM13b, "", false},
		// Intent tasks (CO-65, §33.12), six at M11 and all eight from M13a.
		{"IT-1", taskSizeSmall, MilestoneM11, "", true},
		{"IT-2", taskSizeSmall, MilestoneM11, "", true},
		{"IT-3", taskSizeMedium, MilestoneM13a, "", true},
		{"IT-4", taskSizeSmall, MilestoneM11, "", true},
		{"IT-5", taskSizeMedium, MilestoneM11, "", true},
		{"IT-6", taskSizeMedium, MilestoneM13a, "", true},
		{"IT-7", taskSizeSmall, MilestoneM11, "", true},
		{"IT-8", taskSizeSmall, MilestoneM11, "", true},
	}
}

// The rows through milestone in rollout order: each milestone's rows in table order after the earlier milestones', so
// a later milestone's set starts with an earlier one's. intent selects the intent rows or the scored ones. An unknown
// milestone has none.
func tasksThrough(milestone Milestone, intent bool) []taskDefinition {
	rank := milestoneRank(milestone)
	if rank == 0 {
		return nil
	}
	rows := taskDefinitionRows()
	var tasks []taskDefinition
	for _, from := range rolloutMilestones()[:rank] {
		for _, task := range rows {
			if task.from == from && task.intent == intent {
				tasks = append(tasks, task)
			}
		}
	}
	return tasks
}

// The intent task ids introduced through a milestone, in rollout order. An unsupported milestone has none.
func IntentTaskIds(milestone Milestone) []string {
	var taskIds []string
	for _, task := range tasksThrough(milestone, true) {
		taskIds = append(taskIds, task.id)
	}
	return taskIds
}

// What the bench host offers a run: the milestone whose tools have shipped, the billing leg of the model it measures,
// and whether the enclave profile, with bash, is available to it (HARN-M14-05 brought forward for M11).
type StageArgs struct {
	Milestone      Milestone
	Billing        Billing
	EnclaveProfile bool
}

// One task as each of its runs must be staged: the profile it runs under, whether bash is enabled, and the limit the
// run is held to, a budget on a remote model and a time limit on a local one (§18.1).
type StagedTask struct {
	TaskId      string
	Profile     Profile
	BashEnabled bool
	Limit       RunLimit
}

// The tasks a bench run stages for its milestone and host. Scored tasks and intent tasks keep rollout order.
type Stage struct {
	Milestone Milestone
	Billing   Billing
	// The scored tasks the host can run.
	Tasks []StagedTask
	// The intent tasks (§33.12), reported beside the scored tasks and never scored with them.
	IntentTasks []StagedTask
	// The milestone's scored tasks the host cannot run: those that need the enclave profile where it is unavailable.
	OmittedTaskIds []string
}

// Stages the milestone's named tasks for the host. A task that needs the enclave profile runs there with bash, and is
// left out where the host lacks it. A task either profile can run is staged on the local profile, the device's own,
// so its profile holds across strengths and rounds.
func StageTasks(args StageArgs) (*Stage, error) {
	if milestoneRank(args.Milestone) == 0 {
		return nil, fmt.Errorf("harness bench stage: unknown milestone %q", args.Milestone)
	}
	if args.Billing != BillingMetered && args.Billing != BillingPlan && args.Billing != BillingLocal {
		return nil, fmt.Errorf("harness bench stage: unknown billing %q", args.Billing)
	}
	settings := defaultScoreSettings()
	stage := &Stage{Milestone: args.Milestone, Billing: args.Billing}
	staged := func(task taskDefinition) (StagedTask, error) {
		limit := settings.runLimit(task.size, args.Billing)
		if limit == (RunLimit{}) {
			return StagedTask{}, fmt.Errorf("harness bench stage: task %s has no limit for billing %q", task.id, args.Billing)
		}
		if task.requiredProfile == ProfileEnclave {
			return StagedTask{TaskId: task.id, Profile: ProfileEnclave, BashEnabled: true, Limit: limit}, nil
		}
		return StagedTask{TaskId: task.id, Profile: ProfileLocal, Limit: limit}, nil
	}
	for _, task := range tasksThrough(args.Milestone, false) {
		if task.requiredProfile == ProfileEnclave && !args.EnclaveProfile {
			stage.OmittedTaskIds = append(stage.OmittedTaskIds, task.id)
			continue
		}
		stagedTask, err := staged(task)
		if err != nil {
			return nil, err
		}
		stage.Tasks = append(stage.Tasks, stagedTask)
	}
	for _, task := range tasksThrough(args.Milestone, true) {
		// No intent task needs the enclave profile today; one that did could not be reported beside a partial stage.
		if task.requiredProfile == ProfileEnclave && !args.EnclaveProfile {
			return nil, fmt.Errorf("harness bench stage: intent task %s needs the enclave profile", task.id)
		}
		stagedTask, err := staged(task)
		if err != nil {
			return nil, err
		}
		stage.IntentTasks = append(stage.IntentTasks, stagedTask)
	}
	return stage, nil
}

// Whether the stage leaves out a scored task of its milestone. Its scores are then a partial preflight, reported as
// such and kept out of strength selection.
func (self *Stage) PartialPreflight() bool {
	return 0 < len(self.OmittedTaskIds)
}

// The staged scored task ids, in rollout order.
func (self *Stage) TaskIds() []string {
	taskIds := make([]string, 0, len(self.Tasks))
	for _, task := range self.Tasks {
		taskIds = append(taskIds, task.TaskId)
	}
	return taskIds
}

// The staged intent task ids, in rollout order.
func (self *Stage) IntentTaskIds() []string {
	taskIds := make([]string, 0, len(self.IntentTasks))
	for _, task := range self.IntentTasks {
		taskIds = append(taskIds, task.TaskId)
	}
	return taskIds
}

// The staged task of that id, scored or intent; false where the stage holds none.
func (self *Stage) Task(taskId string) (StagedTask, bool) {
	for _, tasks := range [][]StagedTask{self.Tasks, self.IntentTasks} {
		if index := slices.IndexFunc(tasks, func(task StagedTask) bool { return task.TaskId == taskId }); 0 <= index {
			return tasks[index], true
		}
	}
	return StagedTask{}, false
}

// Scores a partial preflight: a host without the enclave profile runs the pinned milestone's stage on the pinned
// billing leg, and every round of each strength covers exactly that stage's scored tasks, each under its staged profile
// and limit. The stage comes from the pins, never from the caller, so no stage can relax a task's profile or limit.
// The scores select no strength: a host with the enclave profile runs the full measurement, which Compare and the paired
// rule decide.
func ScorePreflight(expected Provenance, rounds []Round) (Score, Score, error) {
	if !hasPin(expected.HarnessVersion) || !hasPin(expected.Model) || !hasPin(expected.ModelVersion) || !hasPin(expected.FixtureVersion) {
		return Score{}, Score{}, fmt.Errorf("harness bench preflight: expected Harness, model and fixture pins are required")
	}
	stage, err := StageTasks(StageArgs{Milestone: expected.Milestone, Billing: expected.Billing})
	if err != nil {
		return Score{}, Score{}, err
	}
	if !stage.PartialPreflight() {
		return Score{}, Score{}, fmt.Errorf("harness bench preflight: milestone %q leaves no task out, so it is a full measurement", expected.Milestone)
	}
	expectedTasks := make(map[string]expectedTask, len(stage.Tasks))
	for _, task := range stage.Tasks {
		expectedTasks[task.TaskId] = expectedTask{limit: task.Limit, requiredProfile: task.Profile}
	}
	strong, weak, err := scoreStrengthRounds(expected, expectedTasks, rounds)
	if err != nil {
		return Score{}, Score{}, fmt.Errorf("harness bench preflight: %w", err)
	}
	return strong, weak, nil
}

// Why a published measurement must run again.
type RerunReason string

const (
	RerunModelRelease   RerunReason = "model_release"
	RerunHarnessRelease RerunReason = "harness_release"
	RerunFixtureRelease RerunReason = "fixture_release"
	RerunTaskSetGrew    RerunReason = "task_set_grew"
	RerunServingChanged RerunReason = "serving_changed"
)

// The reasons a measurement published under published must run again for current, in a fixed order; none where it
// still stands. Both name the same model on the same billing leg, with every pin present. The bench cannot tell
// whether a Harness release changed either strength, so every Harness release counts as one that may have. A current
// milestone behind the published one is refused: the task set never shrinks.
func RerunReasons(published Provenance, current Provenance) ([]RerunReason, error) {
	for _, pins := range []Provenance{published, current} {
		if !hasPin(pins.HarnessVersion) || !hasPin(pins.Model) || !hasPin(pins.ModelVersion) || !hasPin(pins.FixtureVersion) {
			return nil, fmt.Errorf("harness bench rerun: Harness, model and fixture pins are required")
		}
		if milestoneRank(pins.Milestone) == 0 {
			return nil, fmt.Errorf("harness bench rerun: unknown milestone %q", pins.Milestone)
		}
		if pins.Billing != BillingMetered && pins.Billing != BillingPlan && pins.Billing != BillingLocal {
			return nil, fmt.Errorf("harness bench rerun: unknown billing %q", pins.Billing)
		}
	}
	if published.Model != current.Model || published.Billing != current.Billing {
		return nil, fmt.Errorf("harness bench rerun: the measurement is of another model or billing leg")
	}
	if milestoneRank(current.Milestone) < milestoneRank(published.Milestone) {
		return nil, fmt.Errorf("harness bench rerun: milestone %q is behind the published %q", current.Milestone, published.Milestone)
	}
	var reasons []RerunReason
	if published.ModelVersion != current.ModelVersion {
		reasons = append(reasons, RerunModelRelease)
	}
	if published.HarnessVersion != current.HarnessVersion {
		reasons = append(reasons, RerunHarnessRelease)
	}
	if published.FixtureVersion != current.FixtureVersion {
		reasons = append(reasons, RerunFixtureRelease)
	}
	if len(TaskIds(published.Milestone)) < len(TaskIds(current.Milestone)) {
		reasons = append(reasons, RerunTaskSetGrew)
	}
	if published.Serving != current.Serving {
		reasons = append(reasons, RerunServingChanged)
	}
	return reasons, nil
}
