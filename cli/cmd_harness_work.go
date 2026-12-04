// Shows the selected agent's authorized work snapshots as terminal text.

package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The full checklist tier from DESIGN-UI's work update card.
const urHarnessSmallPlanSteps = 12

// The current projection and ordering for a single agent and run view.
type urHarnessWorkView struct {
	agentId, runId sidecar.Id
	latest         *sidecar.HarnessWorkUpdate
	activity       *sidecar.AgentWorkActivity
	lastStatus     string
}

// Opens a view over the agent and run selected by the authorized connection.
func newUrHarnessWorkView(agent, run string) *urHarnessWorkView {
	agentId, agentErr := sidecar.ParseId(agent)
	runId, runErr := sidecar.ParseId(run)
	if agentErr != nil || runErr != nil || agentId == (sidecar.Id{}) || runId == (sidecar.Id{}) {
		return nil
	}
	return &urHarnessWorkView{agentId: agentId, runId: runId}
}

// Takes an event from the authorized stream for this agent. A withheld event
// has no update to render.
func (self *urHarnessWorkView) event(event *sidecar.HarnessEvent, notice func(string)) {
	if event.Agent == self.agentId.String() {
		self.accept(event.WorkUpdate(), notice)
	}
}

// The ordering within one accepted report when delivery samples ETA alone.
func urHarnessWorkSample(update *sidecar.HarnessWorkUpdate) time.Time {
	if update.Work == nil || update.Work.Progress == nil {
		return time.Time{}
	}
	return update.Work.Progress.SampledAt
}

// Accepts the newest report, progress revision and sample in this view.
// Initial and gap snapshots use the same ordering as live events.
func (self *urHarnessWorkView) accept(update *sidecar.HarnessWorkUpdate, notice func(string)) {
	if update == nil || update.RunId != self.runId || update.Revision == 0 ||
		update.Work != nil && update.Work.Revision != update.Revision {
		return
	}
	previous := self.latest
	if previous != nil && (update.Revision < previous.Revision || update.Revision == previous.Revision &&
		(update.ProgressRevision < previous.ProgressRevision || update.ProgressRevision == previous.ProgressRevision &&
			!urHarnessWorkSample(previous).Before(urHarnessWorkSample(update)))) {
		return
	}
	self.latest = update
	var lastPlan *sidecar.AgentWorkSnapshot
	if previous != nil {
		lastPlan = previous.Work
	}
	if update.Work != nil && (previous == nil || previous.Revision != update.Revision) {
		if checklist := urHarnessChecklist(lastPlan, update.Work); checklist != "" {
			notice(checklist)
			self.lastStatus = ""
		}
	}
	self.showStatus(notice)
}

// Prints current measured activity and progress as a single status line.
func (self *urHarnessWorkView) showStatus(notice func(string)) {
	if self.latest == nil {
		return
	}
	plan := self.latest.Work
	line := "Work · No goal"
	if plan != nil {
		progress := plan.Progress
		if progress == nil {
			// An older native view supplies plan counts without a timed sample.
			fallback := sidecar.ProjectAgentWorkRun(self.runId, self.agentId, []sidecar.AgentWorkMember{{
				AgentId: self.agentId, RunId: self.runId, ScopeRunId: self.runId, Work: plan,
			}}, nil)
			progress = &fallback.Progress
		}
		line = urHarnessWorkStatus(self.activity, progress)
	}
	if self.lastStatus != line {
		notice(line)
		self.lastStatus = line
	}
}

// The display words for the reported states, independent of color.
func urHarnessWorkStateWord(state sidecar.AgentWorkState) string {
	switch state {
	case sidecar.AgentWorkTodo:
		return "To do"
	case sidecar.AgentWorkDoing:
		return "Doing"
	case sidecar.AgentWorkDone:
		return "Done"
	case sidecar.AgentWorkFailed:
		return "Failed"
	case sidecar.AgentWorkSkipped:
		return "Skipped"
	case sidecar.AgentWorkBlocked:
		return "Blocked"
	default:
		return "Unknown"
	}
}

// Formats each step as plain text, with any batch or list kept in its own units.
func urHarnessWorkRows(plan *sidecar.AgentWorkSnapshot) map[string]string {
	rows := map[string]string{}
	if plan == nil {
		return rows
	}
	for _, step := range plan.Steps {
		title := sidecar.HarnessSanitizeLine(step.Title)
		if title == "" {
			title = sidecar.HarnessSanitizeLine(step.Id)
		}
		row := "  [" + urHarnessWorkStateWord(step.State) + "] " + title
		if step.Note != "" {
			row += " · " + sidecar.HarnessSanitizeLine(step.Note)
		}
		if count := step.Count; count != nil {
			unit := sidecar.HarnessSanitizeLine(count.Unit)
			if unit == "" {
				unit = "items"
			}
			row += fmt.Sprintf(" · %d of %d %s", count.Done, count.Total, unit)
		} else if items := step.Items; items != nil {
			counts := items.Counts
			row += fmt.Sprintf(" · %d of %d items finished", counts.Done+counts.Failed+counts.Skipped, items.Total)
			if counts.Failed > 0 {
				row += fmt.Sprintf(" · %d failed", counts.Failed)
			}
			if counts.Blocked > 0 {
				row += fmt.Sprintf(" · %d blocked", counts.Blocked)
			}
			if counts.Skipped > 0 {
				row += fmt.Sprintf(" · %d skipped", counts.Skipped)
			}
		}
		rows[step.Id] = row
	}
	return rows
}

// Prints a new goal or small checklist in full, and changes to larger ones
// by step identity. An incomplete projection can omit still-current steps.
func urHarnessChecklist(previous, plan *sidecar.AgentWorkSnapshot) string {
	newGoal := previous == nil || previous.GoalRevision != plan.GoalRevision || previous.Source != plan.Source
	rows, previousRows := urHarnessWorkRows(plan), urHarnessWorkRows(previous)
	if !newGoal && maps.Equal(rows, previousRows) && previous.OmittedSteps == plan.OmittedSteps {
		return ""
	}
	label := "Work reported by the agent"
	if plan.Source == "manifest" {
		label = "Declared work"
	}
	lines := []string{label + " · " + sidecar.HarnessSanitizeLine(plan.Goal)}
	full := newGoal || len(plan.Steps)+plan.OmittedSteps <= urHarnessSmallPlanSteps
	for _, step := range plan.Steps {
		if row := rows[step.Id]; full || row != previousRows[step.Id] {
			lines = append(lines, row)
		}
	}
	if !newGoal && !plan.Truncated {
		for _, step := range previous.Steps {
			if _, present := rows[step.Id]; !present {
				lines = append(lines, "  [No longer listed] "+sidecar.HarnessSanitizeLine(step.Title))
			}
		}
	}
	if plan.OmittedSteps > 0 {
		lines = append(lines, fmt.Sprintf("  %d steps omitted", plan.OmittedSteps))
	}
	return strings.Join(lines, "\n")
}

// Renders the shared projection without deriving activity or an estimate from
// the plan or from the progress bar.
func urHarnessWorkStatus(activity *sidecar.AgentWorkActivity, progress *sidecar.AgentWorkProgress) string {
	parts := []string{"Work"}
	if activity != nil {
		word := ""
		switch activity.Busy {
		case sidecar.AgentStateWorking:
			word = "Working"
		case sidecar.AgentStateWaiting, sidecar.AgentStateBlocked:
			word = "Waiting"
		case sidecar.AgentStateIdle:
			word = "Idle"
		case sidecar.AgentStateOffline:
			word = "Offline"
		}
		if word != "" {
			parts = append(parts, word)
		}
		if detail := sidecar.HarnessSanitizeLine(activity.Activity); detail != "" && !strings.EqualFold(detail, word) {
			parts = append(parts, detail)
		}
		if activity.NeedsYou > 0 {
			parts = append(parts, fmt.Sprintf("Needs you (%d)", activity.NeedsYou))
		}
	}
	parts = append(parts, urHarnessWorkBar(progress))
	if progress.Failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", progress.Failed))
	}
	if progress.Skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", progress.Skipped))
	}
	if progress.Added > 0 {
		parts = append(parts, fmt.Sprintf("%d added", progress.Added))
	}
	if progress.Done24h != nil {
		parts = append(parts, fmt.Sprintf("%d done in 24 h", *progress.Done24h))
	}
	if progress.TimeLeftS != nil && *progress.TimeLeftS > 0 && progress.Ended == nil &&
		(progress.Kind == sidecar.AgentWorkProgressSteps || progress.Kind == sidecar.AgentWorkProgressCount) &&
		(activity == nil || activity.NeedsYou == 0) {
		seconds := *progress.TimeLeftS
		if seconds < 3600 {
			parts = append(parts, fmt.Sprintf("about %d min left", max(1, seconds/60)))
		} else {
			parts = append(parts, fmt.Sprintf("about %d h left", seconds/3600))
		}
	}
	return strings.Join(parts, " · ")
}

// The completed share and its words, or a still striped bar for open-ended work.
func urHarnessWorkBar(progress *sidecar.AgentWorkProgress) string {
	if progress.Kind == sidecar.AgentWorkProgressNone {
		return "Progress unavailable"
	}
	bar, count := "[//////////]", fmt.Sprintf("%d open", progress.Open)
	if progress.Kind != sidecar.AgentWorkProgressOpenEnded {
		unit := "steps"
		if progress.Kind == sidecar.AgentWorkProgressCount {
			unit = sidecar.HarnessSanitizeLine(progress.Unit)
			if unit == "" {
				unit = "items"
			}
		}
		count = fmt.Sprintf("%d of %d %s finished", progress.Done+progress.Failed+progress.Skipped, progress.Total, unit)
		if progress.Fraction != nil && !math.IsNaN(*progress.Fraction) {
			ticks := int(math.Round(10 * max(0, min(1, *progress.Fraction))))
			bar = "[" + strings.Repeat("#", ticks) + strings.Repeat("-", 10-ticks) + "]"
		} else {
			bar = ""
		}
	}
	if progress.Ended != nil {
		switch *progress.Ended {
		case sidecar.AgentWorkOutcomeDone:
			count = "Done"
		case sidecar.AgentWorkOutcomeStopped:
			count = "Stopped at " + count
		case sidecar.AgentWorkOutcomeFailed:
			count = "Failed at " + count
		case sidecar.AgentWorkOutcomeEnded:
			count = "Ended at " + count
		}
	}
	return strings.TrimSpace(bar + " " + count)
}

// Shows the earlier goals page for the agent and run named by this view.
func (self *urHarnessView) earlierWork(ctx context.Context, cursor string) error {
	params := &sidecar.HarnessWorkEarlierParams{Network: self.network, Agent: self.work.agentId, Run: self.work.runId}
	if cursor != "" {
		before, err := strconv.ParseUint(cursor, 10, 64)
		if err != nil || before == 0 {
			return errors.New("use /work earlier [before] with the goal revision of the last row")
		}
		params.Before = before
	}
	reply := &sidecar.HarnessWorkEarlierReply{}
	if err := self.call(ctx, sidecar.HarnessDaemonMethodWorkEarlier, params, reply); err != nil {
		return err
	}
	if len(reply.Goals) == 0 {
		self.notice("No earlier goals.")
		return nil
	}
	lines := []string{"Earlier goals"}
	for _, goal := range reply.Goals {
		counts := goal.Counts
		lines = append(lines, fmt.Sprintf("  %s · %d done · %d failed · %d skipped · %d left open",
			sidecar.HarnessSanitizeLine(goal.Goal), counts.Done, counts.Failed, counts.Skipped, counts.Todo+counts.Doing+counts.Blocked))
	}
	if reply.NextBefore != 0 {
		lines = append(lines, fmt.Sprintf("Older goals · /work earlier %d", reply.NextBefore))
	}
	self.notice(strings.Join(lines, "\n"))
	return nil
}
