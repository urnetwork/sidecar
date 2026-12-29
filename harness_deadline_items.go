//go:build !ios_extension && !sidecar_http

// Continuous programs have no run clock. The journaled item receipt
// owns an immutable start time for each item (§35.12, QD-2046).
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"
)

// The item page returns these readings by id. The reporter's item
// schema has no field for them, so a repeated upsert cannot reset time.
type HarnessItemDeadline struct {
	Arrived  time.Time `json:"arrived"`
	Due      time.Time `json:"due"`
	GraceEnd time.Time `json:"grace_end,omitzero"`
	Checked  time.Time `json:"checked,omitzero"`
	Phase    string    `json:"phase,omitempty"`
	// Whole minutes until Due, or past it while Overdue, at the reading.
	Minutes int `json:"minutes,omitempty"`
}

// A reading never changes a clock or grants another grace.
func (self HarnessItemDeadline) at(now time.Time) HarnessItemDeadline {
	switch {
	case !self.Checked.IsZero():
		self.Phase = "delivered"
	case now.Before(self.Due):
		self.Phase, self.Minutes = "first pass", harnessDueMinutes(self.Due.Sub(now))
	case now.Before(self.GraceEnd):
		self.Phase, self.Minutes = "Overdue", harnessDueMinutes(now.Sub(self.Due))
	default:
		self.Phase = "stop"
	}
	return self
}

// The words beside the item on its program's page, "35 min left · due 11:40 am".
func (self HarnessItemDeadline) CardLine() string {
	due := "due " + self.Due.Local().Format("3:04 pm")
	switch self.Phase {
	case "delivered":
		return "Delivered " + self.Checked.Local().Format("3:04 pm") + " · " + due
	case "Overdue":
		return fmt.Sprintf("Overdue %d min · %s", self.Minutes, due)
	case "stop":
		return "Stopped · " + due
	}
	return fmt.Sprintf("%d min left · %s", self.Minutes, due)
}

// Observe arrival metadata from the native mail tools alone. Header
// text, predictions and the agent's stated dates have no authority.
func (self *harnessAgent) observeItemArrivals(name string, result *harnessCallResult, now time.Time) {
	if self.spec == nil || self.spec.programItemWindow == 0 || !result.builtIn || result.isError ||
		name != HarnessToolMailList && name != HarnessToolMailRead {
		return
	}
	tool, spec, ok := self.toolSet.tool(name)
	if _, native := tool.(*harnessMailTool); !ok || !native || spec == nil || !spec.BuiltIn {
		return
	}
	var details harnessMailDetails
	if json.Unmarshal(result.details, &details) != nil || details.Kind != name {
		return
	}
	state := &self.deadline
	limit := self.harness.workSettings().StepItemCount
	state.lock.Lock()
	defer state.lock.Unlock()
	if state.arrivals == nil {
		state.arrivals = map[string]time.Time{}
	}
	for _, item := range details.Messages {
		if item == nil || item.Id == "" || item.TimeMillis == 0 || item.TimeMillis > math.MaxInt64 {
			continue
		}
		arrived := time.UnixMilli(int64(item.TimeMillis)).UTC()
		if arrived.After(now) {
			continue
		}
		prior, found := state.arrivals[item.Id]
		if (!found && len(state.arrivals) < limit) || found && arrived.Before(prior) {
			state.arrivals[item.Id] = arrived
		}
	}
}

// Find an already validated list on a staged or replayed run.
func (self *agentWorkRun) itemStep(id string) *agentWorkStepState {
	if self.current != nil {
		for i := range self.current.steps {
			if self.current.steps[i].step.Id == id {
				return &self.current.steps[i]
			}
		}
	}
	return nil
}

// A grace belongs to known work alone and cannot be enlarged by
// rewriting a step after its deadline.
func (self *harnessAgent) itemGrace(step AgentWorkStep, window time.Duration) time.Duration {
	grace := window / 100 * time.Duration(self.harness.settings.Deadline.GracePercent)
	if step.State == AgentWorkBlocked || step.Pass == AgentWorkLater || len(step.Makes) == 0 || step.Estimate <= 0 ||
		harnessInvestigation().MatchString(step.Title) || self.correctedDuration(step.Estimate) > grace {
		return 0
	}
	return grace
}

// Validate the entire update before committing any new deadlines. The first
// native observation is the fallback for work which has no mail origin.
func (self *harnessAgent) itemClocks(update *agentWorkItemUpdate, work *agentWorkRun, checked bool) ([]HarnessItemDeadline, error) {
	if update == nil || self.spec.programItemWindow <= 0 {
		return nil, nil
	}
	step := work.itemStep(update.Step)
	if step == nil || step.items == nil || !work.current.openEnded {
		return nil, errors.New("keep the open-ended program's item list")
	}
	window := self.spec.programItemWindow
	grace := self.itemGrace(step.step, window)
	now := work.observedAt
	clocks := make([]HarnessItemDeadline, 0, len(update.Items))
	for _, item := range update.Items {
		clock, known := step.items.clocks[item.Id]
		if !known {
			self.deadline.lock.Lock()
			start := self.deadline.arrivals[item.Id]
			self.deadline.lock.Unlock()
			if start.IsZero() || start.After(now) {
				start = now
			}
			clock = HarnessItemDeadline{Arrived: start, Due: start.Add(window)}
			if grace > 0 {
				clock.GraceEnd = clock.Due.Add(grace)
			}
		}
		if clock.Checked.IsZero() && (item.State == AgentWorkBlocked || grace == 0) {
			clock.GraceEnd = time.Time{}
		}
		if item.State == AgentWorkDoing && clock.at(now).Phase == "stop" {
			return nil, errors.New("the item deadline has passed")
		}
		if clock.Checked.IsZero() && item.State == AgentWorkDone && checked && clock.at(now).Phase != "stop" {
			clock.Checked = now
		}
		clocks = append(clocks, clock)
	}
	return clocks, nil
}

// Run the same independent checks before taking the work journal's
// writer lock. A report of "done" cannot stand in for an observed output.
func (self *harnessAgent) checkItemUpdate(ctx context.Context, call *HarnessPiToolCall, settings *AgentWorkSettings) (*agentWorkItemUpdate, bool) {
	if call.Name != AgentToolWorkItems || self.spec == nil || self.spec.programItemWindow <= 0 {
		return nil, false
	}
	report, err := decodeAgentWorkUpdate(call.Name, call.workArguments(settings), settings)
	if err != nil || report.Items == nil {
		return nil, false
	}
	if !slices.ContainsFunc(report.Items.Items, func(item AgentWorkItem) bool { return item.State == AgentWorkDone }) {
		return report.Items, false
	}
	plan, _ := self.run.work.deadlinePlan()
	if plan != nil {
		for _, step := range plan.Steps {
			if step.Id == report.Items.Step && len(step.Makes) > 0 {
				for _, name := range step.Makes {
					if !self.amplifier.files[name] {
						return report.Items, false
					}
				}
				return report.Items, self.deliveryChecks(ctx, "").status == "passed"
			}
		}
	}
	return report.Items, false
}

// Restore only native, ordered timestamps for items of this receipt. The
// live caller uses a staged copy to avoid any mutation on journal error.
func (self *agentWorkRun) applyItemClocks(report *agentWorkItemUpdate, clocks []HarnessItemDeadline) error {
	if len(clocks) == 0 {
		return nil
	}
	if report == nil || len(clocks) != len(report.Items) {
		return ErrHarnessWorkHistory
	}
	step := self.itemStep(report.Step)
	if step == nil || step.items == nil || !self.current.openEnded {
		return ErrHarnessWorkHistory
	}
	if step.items.clocks == nil {
		step.items.clocks = map[string]HarnessItemDeadline{}
	}
	for i, item := range report.Items {
		clock := clocks[i]
		prior, known := step.items.clocks[item.Id]
		if clock.Arrived.IsZero() || clock.Arrived.After(self.observedAt) || !clock.Due.After(clock.Arrived) ||
			!clock.GraceEnd.IsZero() && !clock.GraceEnd.After(clock.Due) || clock.Checked.After(self.observedAt) ||
			!clock.Checked.IsZero() && (clock.Checked.Before(clock.Arrived) ||
				!clock.Checked.Before(clock.Due) && !clock.Checked.Before(clock.GraceEnd)) ||
			known && (!prior.Arrived.Equal(clock.Arrived) || !prior.Due.Equal(clock.Due) ||
				!prior.Checked.IsZero() && !prior.Checked.Equal(clock.Checked)) {
			return ErrHarnessWorkHistory
		}
		step.items.clocks[item.Id] = clock
	}
	return nil
}

// Only a step currently doing a live item borrows its clock. When there
// are several, use the earliest due item. The program itself stays open.
func (self *harnessAgent) activeItemClock(now time.Time) HarnessItemDeadline {
	if self.spec == nil || self.spec.programItemWindow == 0 || self.run == nil {
		return HarnessItemDeadline{}
	}
	work := &self.run.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	var earliest HarnessItemDeadline
	if work.current == nil || !work.current.openEnded {
		return earliest
	}
	for _, step := range work.current.steps {
		if step.items == nil || step.step.State.finished() {
			continue
		}
		for id, clock := range step.items.clocks {
			if step.items.idItems[id].State != AgentWorkDoing || !clock.Checked.IsZero() {
				continue
			}
			if earliest.Due.IsZero() || clock.Due.Before(earliest.Due) {
				earliest = clock
			}
		}
	}
	if earliest.Due.IsZero() {
		return earliest
	}
	return earliest.at(now)
}
