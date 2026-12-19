// One round of the bench's improvement search (§31.14.1). The release's own family budget includes
// packs and tuning already paid for. An admission reserve is held before the first proposal.

package harnessbench

import (
	"cmp"
	"errors"
	"math"
	"slices"
)

// One task's record under the unchanged harness. Empty evidence cannot be treated as a failure.
type ImprovementTask struct {
	TaskId string
	Passed int
	Rounds int
}

// Priority is independent of the order in which workers returned their runs. Ties follow the named
// task set's order. Ranking does not consult a model, the held-out checker or its answer.
func (self ImprovementTask) priority() int {
	switch self.Passed {
	case 0:
		return 0
	case self.Rounds:
		return 2
	default:
		return 1
	}
}

// The price ceiling of each session and run, never an estimate of typical spend. A repair is inside
// its session's allowance. The runner must stop the session before that ceiling binds.
type ImprovementPrices struct {
	CapNanoUsd          uint64
	AlreadySpentNanoUsd uint64
	SessionNanoUsd      uint64
	RunNanoUsd          uint64
}

// The plan at most authorizes one pass. Counts are the worst case, for a full round on each listed
// task. A tripwire or a dropped candidate can reduce the actual spend.
type ImprovementPlan struct {
	Tasks            []ImprovementTask
	Sessions         int
	Runs             int
	AdmissionRuns    int
	ProtocolNanoUsd  uint64
	RunNanoUsd       uint64
	ReservedNanoUsd  uint64
	AvailableNanoUsd uint64
	Stop             string
}

// Fixed protocol counts. The held-out pair is measured in the same three rounds as the paired bench.
type improvementSettings struct {
	heldOutTaskCount int
	admissionRounds  int
	sessionsPerTask  int
	runsPerTask      int
}

// Two proposers and a composer. Base, two probes and composed probe for each task.
func defaultImprovementSettings() improvementSettings {
	return improvementSettings{heldOutTaskCount: 20, admissionRounds: defaultScoreSettings().RoundCount, sessionsPerTask: 3, runsPerTask: 4}
}

// Reserve the whole cost of a group before including it in the plan. Overflow cannot make it cheaper.
func (self *ImprovementPlan) reserve(count int, price uint64) bool {
	if count <= 0 || price == 0 || price > self.AvailableNanoUsd/uint64(count) {
		return false
	}
	self.AvailableNanoUsd -= price * uint64(count)
	return true
}

// Plan the tasks for one family and release. Do nothing when every task passes. Existing spend
// remains charged even when nothing fits, and no admission runs are needed for an empty pass.
func PlanImprovement(tasks []ImprovementTask, prices ImprovementPrices) (*ImprovementPlan, error) {
	if len(tasks) == 0 || prices.CapNanoUsd == 0 || prices.AlreadySpentNanoUsd > prices.CapNanoUsd || prices.RunNanoUsd == 0 || prices.SessionNanoUsd == 0 {
		return nil, errors.New("incomplete search inputs or exhausted family budget")
	}
	seen := map[string]bool{}
	for _, task := range tasks {
		if !hasPin(task.TaskId) || seen[task.TaskId] || task.Rounds <= 0 || task.Passed < 0 || task.Passed > task.Rounds {
			return nil, errors.New("missing or duplicate task evidence")
		}
		seen[task.TaskId] = true
	}
	ordered := slices.Clone(tasks)
	slices.SortStableFunc(ordered, func(a, b ImprovementTask) int { return cmp.Compare(a.priority(), b.priority()) })
	available := prices.CapNanoUsd - prices.AlreadySpentNanoUsd
	plan := &ImprovementPlan{AvailableNanoUsd: available}
	if ordered[0].Passed == ordered[0].Rounds {
		plan.Stop = "all tasks passed"
		return plan, nil
	}
	settings := defaultImprovementSettings()
	admissionRuns := settings.heldOutTaskCount * 2 * settings.admissionRounds
	if !plan.reserve(admissionRuns, prices.RunNanoUsd) {
		plan.Stop = "insufficient admission budget"
		return plan, nil
	}
	plan.AdmissionRuns = admissionRuns
	plan.ReservedNanoUsd = available - plan.AvailableNanoUsd
	for _, task := range ordered {
		before := plan.AvailableNanoUsd
		if !plan.reserve(settings.sessionsPerTask, prices.SessionNanoUsd) || !plan.reserve(settings.runsPerTask, prices.RunNanoUsd) {
			plan.AvailableNanoUsd = before
			plan.Stop = "family budget"
			break
		}
		if plan.Sessions > math.MaxInt-settings.sessionsPerTask || plan.Runs > math.MaxInt-settings.runsPerTask {
			return nil, errors.New("too many search tasks")
		}
		plan.Sessions += settings.sessionsPerTask
		plan.Runs += settings.runsPerTask
		plan.ProtocolNanoUsd += uint64(settings.sessionsPerTask) * prices.SessionNanoUsd
		plan.RunNanoUsd += uint64(settings.runsPerTask) * prices.RunNanoUsd
		plan.Tasks = append(plan.Tasks, task)
	}
	if len(plan.Tasks) == 0 {
		plan.AvailableNanoUsd = available
		plan.AdmissionRuns = 0
		plan.ReservedNanoUsd = 0
	}
	return plan, nil
}
