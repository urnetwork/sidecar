// Shows the selected agent's authorized work snapshots as terminal text.

package cli

import (
	"context"
	"encoding/json"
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
	agentId, runId           sidecar.Id
	latest                   *sidecar.HarnessWorkUpdate
	activity                 *sidecar.AgentWorkActivity
	retainedTerminalActivity bool
	lastStatus               string
	// What the run did so far, nil from an older daemon, and the counts as they were last printed.
	counts     *sidecar.AgentWorkCounts
	lastCounts string
	// The console shows the counts at its foot all the time.
	isFooted bool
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

// Whether the update carries a frozen terminal projection.
func urHarnessWorkEnded(update *sidecar.HarnessWorkUpdate) bool {
	return update != nil && update.Work != nil && update.Work.Progress != nil && update.Work.Progress.Ended != nil
}

// The optional snapshot is decoded after the close has been accepted.
type urHarnessCloseReply struct {
	WorkRunId sidecar.Id      `json:"work_run"`
	Work      json.RawMessage `json:"work"`
}

// A close fallback can carry an ended plan or an explicit clear. The view
// still checks the run, revision, and order against its drained events.
func (self *urHarnessCloseReply) finalWork() *sidecar.HarnessWorkUpdate {
	var wire struct {
		sidecar.HarnessWorkUpdate
		Plan json.RawMessage `json:"work"`
	}
	if err := json.Unmarshal(self.Work, &wire); err != nil || wire.Plan == nil {
		return nil
	}
	update := wire.HarnessWorkUpdate
	if err := json.Unmarshal(wire.Plan, &update.Work); err != nil {
		return nil
	}
	if !urHarnessWorkEnded(&update) && (update.Work != nil || update.ProgressRevision != 0) {
		return nil
	}
	return &update
}

// A closed poll may omit activity because the agent was removed. Keep its
// last measurement for the already displayed terminal work cursor.
func (self *urHarnessWorkView) setActivity(activity *sidecar.AgentWorkActivity, closed bool) {
	self.retainedTerminalActivity = closed && activity == nil && self.activity != nil && urHarnessWorkEnded(self.latest)
	if !self.retainedTerminalActivity {
		self.activity = activity
	}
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
	if self.retainedTerminalActivity && (update.Revision != previous.Revision ||
		update.ProgressRevision != previous.ProgressRevision || !urHarnessWorkEnded(update)) {
		self.activity = nil
		self.retainedTerminalActivity = false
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

// A time-only sample can refresh the same report and progress cursor.
// Lifecycle and plan changes still arrive as full snapshots.
func (self *urHarnessWorkView) sampleEstimate(sample *sidecar.HarnessWorkEstimateSample, notice func(string)) {
	current := self.latest
	if sample == nil || current == nil || current.Work == nil || current.Work.Progress == nil ||
		current.Work.Progress.Ended != nil || sample.RunId != current.RunId ||
		sample.Revision != current.Revision || sample.ProgressRevision != current.ProgressRevision {
		return
	}
	update, plan, progress := *current, *current.Work, *current.Work.Progress
	progress.SampledAt, progress.TimeLeftS = sample.SampledAt, sample.TimeLeftS
	plan.Progress, update.Work = &progress, &plan
	self.accept(&update, notice)
}

// Prints current measured activity and progress as a single status line.
func (self *urHarnessWorkView) showStatus(notice func(string)) {
	if self.latest == nil && (self.activity == nil || self.activity.RunningCount < 2 && len(self.activity.Waits) == 0) {
		return
	}
	var progress *sidecar.AgentWorkProgress
	if self.latest != nil && self.latest.Work != nil {
		plan := self.latest.Work
		progress = plan.Progress
		if progress == nil {
			// An older native view supplies plan counts without a timed sample.
			fallback := sidecar.ProjectAgentWorkRun(self.runId, self.agentId, []sidecar.AgentWorkMember{{
				AgentId: self.agentId, RunId: self.runId, ScopeRunId: self.runId, Work: plan,
			}}, nil)
			progress = &fallback.Progress
		}
	}
	line := urHarnessWorkStatus(self.activity, progress, self.latest != nil && progress == nil)
	if self.lastStatus == line {
		return
	}
	self.lastStatus = line
	if progress == nil && !self.isFooted {
		// a count alone prints no line: it changes with every call
		if words := urHarnessCountsText(self.counts, false); words != "" {
			line, self.lastCounts = line+" · "+words, words
		}
	}
	notice(line)
}

// Takes what the run did so far, for the line of a run without a plan.
func (self *urHarnessWorkView) setCounts(activity *sidecar.HarnessRunActivity) {
	if activity != nil && activity.Activity != nil {
		self.counts = activity.Activity.Counts
	}
}

// Prints what the run did so far once its prompt has settled, where it has no plan to print and did more since the last line.
func (self *urHarnessWorkView) showCounts(notice func(string)) {
	if self.isFooted || self.latest != nil && self.latest.Work != nil {
		return
	}
	if words := urHarnessCountsText(self.counts, false); words != "" && words != self.lastCounts {
		notice("Work · " + words)
		self.lastCounts = words
	}
}

// What a run did so far in one line, "" for nothing yet: a count of nothing is left out. isPage adds how many approvals the
// person gave and refused, which only the run's own page shows.
func urHarnessCountsText(counts *sidecar.AgentWorkCounts, isPage bool) string {
	if counts == nil || counts.V != sidecar.AgentWorkCountsVersion {
		return ""
	}
	parts := []string{}
	add := func(count int64, one, many string) {
		switch {
		case count == 1:
			parts = append(parts, "1 "+one)
		case 1 < count:
			parts = append(parts, fmt.Sprintf("%d %s", count, many))
		}
	}
	if files := counts.Files; files != nil {
		add(files.Read, "file read", "files read")
		// the first of them says that it counts files
		if len(parts) == 0 {
			add(files.Written, "file written", "files written")
		} else {
			add(files.Written, "written", "written")
		}
		if len(parts) == 0 {
			add(files.Open, "file open now", "files open now")
		} else {
			add(files.Open, "open now", "open now")
		}
	}
	add(counts.ToolCalls, "tool call", "tool calls")
	add(counts.ApprovalsWaiting, "approval waiting", "approvals waiting")
	if isPage {
		add(counts.ApprovalsGiven, "approval given", "approvals given")
		add(counts.ApprovalsRefused, "approval refused", "approvals refused")
	}
	return strings.Join(parts, " · ")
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
			for _, detail := range []struct {
				count int
				state string
			}{
				{count: counts.Todo, state: "to do"},
				{count: counts.Doing, state: "doing"},
				{count: counts.Failed, state: "failed"},
				{count: counts.Blocked, state: "blocked"},
				{count: counts.Skipped, state: "skipped"},
			} {
				if detail.count > 0 {
					row += fmt.Sprintf(" · %d %s", detail.count, detail.state)
				}
			}
		}
		rows[step.Id] = row
	}
	return rows
}

// Identifies changes to the relative order of steps present in both views.
// Inserting or removing another step does not move a retained one.
func urHarnessMovedSteps(previous, plan *sidecar.AgentWorkSnapshot, rows map[string]string) map[string]bool {
	previousPositions := map[string]int{}
	for _, step := range previous.Steps {
		if _, retained := rows[step.Id]; retained {
			previousPositions[step.Id] = len(previousPositions)
		}
	}
	moved := map[string]bool{}
	position := 0
	for _, step := range plan.Steps {
		if old, retained := previousPositions[step.Id]; retained {
			if old != position {
				moved[step.Id] = true
			}
			position++
		}
	}
	return moved
}

// Prints a new goal or small checklist in full, and changes to larger ones
// by step identity. An incomplete projection can omit still-current steps.
func urHarnessChecklist(previous, plan *sidecar.AgentWorkSnapshot) string {
	newGoal := previous == nil || previous.GoalRevision != plan.GoalRevision || previous.Source != plan.Source
	rows, previousRows := urHarnessWorkRows(plan), urHarnessWorkRows(previous)
	var moved map[string]bool
	if !newGoal {
		moved = urHarnessMovedSteps(previous, plan, rows)
		if len(moved) == 0 && maps.Equal(rows, previousRows) && previous.OmittedSteps == plan.OmittedSteps {
			return ""
		}
	}
	label := "Work reported by the agent"
	if plan.Source == "manifest" {
		label = "Declared work"
	}
	lines := []string{label + " · " + sidecar.HarnessSanitizeLine(plan.Goal)}
	full := newGoal || len(plan.Steps)+plan.OmittedSteps <= urHarnessSmallPlanSteps
	for position, step := range plan.Steps {
		row := rows[step.Id]
		if !full && moved[step.Id] {
			row += fmt.Sprintf(" · now row %d", position+1)
			lines = append(lines, row)
		} else if full || row != previousRows[step.Id] {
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
// the plan or from the progress bar. isCleared is a run whose agent took its goal back.
func urHarnessWorkStatus(activity *sidecar.AgentWorkActivity, progress *sidecar.AgentWorkProgress, isCleared bool) string {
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
			parts = append(parts, urHarnessParallelStatus(activity.RunningCount, activity.NeedsYou, activity.Waits)...)
		}
		if detail := sidecar.HarnessSanitizeLine(activity.Activity); detail != "" && !strings.EqualFold(detail, word) {
			parts = append(parts, detail)
		}
		if activity.NeedsYou > 0 {
			parts = append(parts, fmt.Sprintf("Needs you (%d)", activity.NeedsYou))
		}
	}
	if progress == nil {
		if isCleared {
			parts = append(parts, "Goal cleared")
		}
		return strings.Join(parts, " · ")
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

// Keep the needs count visible while other work advances and summarize
// waits that reached a minute. The card itself appears at the start.
func urHarnessParallelStatus(running, needs int, waits []sidecar.HarnessWaitRecord) []string {
	var parts []string
	if 0 < running && 0 < needs {
		parts = append(parts, fmt.Sprintf("%d waiting on you", needs))
	}
	if 1 < running {
		parts = append(parts, fmt.Sprintf("%d running", running))
	}
	for _, wait := range waits {
		if mins := wait.DurationMs / time.Minute.Milliseconds(); 0 < mins {
			parts = append(parts, fmt.Sprintf("waiting on %s · %d min", sidecar.HarnessSanitizeLine(wait.On), mins))
		}
	}
	return parts
}
