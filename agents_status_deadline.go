//go:build !ios_extension && !sidecar_http

// The clock of a run in its agent's status (§20.6, §35.5): when the run is due and how far its first pass is, for a
// person or another agent who reads the status from elsewhere and holds no link to the run.
package sidecar

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// What a status says of a run's first pass beside a count of its checked items, such as "3/5".
const (
	AgentFirstPassReady   = "ready"
	AgentFirstPassOverdue = "overdue"
)

// Whether text is a status's first pass: ready, overdue, or its checked items of its items.
func agentFirstPassValid(text string) bool {
	if text == AgentFirstPassReady || text == AgentFirstPassOverdue {
		return true
	}
	checked, count, ok := agentFirstPassCount(text)
	return ok && 0 < count && checked <= count
}

// The two counts of a first pass under way, false for any other text.
func agentFirstPassCount(text string) (checked int, count int, ok bool) {
	before, after, _ := strings.Cut(text, "/")
	checked, checkedErr := strconv.Atoi(before)
	count, countErr := strconv.Atoi(after)
	return checked, count, checkedErr == nil && countErr == nil && text == agentFirstPassCountText(checked, count) && 0 <= checked
}

// The one way a status writes the counts: the checked items, then the run's items.
// The text of a first pass under way: its checked items of its items.
func agentFirstPassCountText(checked int, count int) string {
	return fmt.Sprintf("%d/%d", checked, count)
}

// A run's clock as a person reads it on one line, its time in zone: "" for a run with no deadline.
func AgentClockText(deadline string, firstPass string, zone *time.Location) string {
	due, err := parseAgentCardTime(deadline, "deadline", false)
	if err != nil {
		return ""
	}
	text := "due " + due.In(zone).Format("Jan 2, 3:04 pm")
	switch checked, count, counted := agentFirstPassCount(firstPass); {
	case firstPass == AgentFirstPassReady:
		return "first pass ready, " + text
	case firstPass == AgentFirstPassOverdue:
		return "first pass overdue, " + text
	case counted:
		return fmt.Sprintf("first pass %d of %d, %s", checked, count, text)
	}
	return text
}

// How far the first pass is at at, "" with no deadline or before a plan names an item.
func (self *HarnessDeadline) statusFirstPass(at time.Time) string {
	if self.Stopped && !self.StoppedAt.IsZero() && self.StoppedAt.Before(at) {
		// a run that ended in time is not late for having ended
		at = self.StoppedAt
	}
	switch {
	case self.Due.IsZero():
		return ""
	case !self.FirstReady.IsZero():
		return AgentFirstPassReady
	case !at.Before(self.Due):
		return AgentFirstPassOverdue
	case self.FirstCount <= 0:
		return ""
	}
	return agentFirstPassCountText(min(max(self.FirstChecked, 0), self.FirstCount), self.FirstCount)
}

// Sets the clock of status's run in status, and clears it where the agent works on another run or has no deadline.
func (self *harnessAgent) noteStatusClock(status *AgentStatus) {
	status.Deadline, status.FirstPass = time.Time{}, ""
	run := self.Run()
	if self.harness == nil || run == nil || status.RunId == (Id{}) || run.Id() != status.RunId {
		return
	}
	now := self.harness.clock.Now()
	if reading := self.deadlineSnapshot(now); reading.Revision != 0 && reading.Run == status.RunId && !reading.Due.IsZero() {
		status.Deadline, status.FirstPass = reading.Due, reading.statusFirstPass(now)
	}
}
