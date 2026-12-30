//go:build !ios_extension && !sidecar_http

// Clock framing and absolute boundaries of the turn loop (§35.8–9).
package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A meter contains counters only, no user words, paths or time zone.
type HarnessDeadlineMeter struct {
	Phase     string `json:"phase"`
	Tier      string `json:"tier,omitempty"`
	Used      int    `json:"used"`
	Window    int    `json:"window"`
	PhaseOnly bool   `json:"phase_only,omitempty"`
	Checked   int    `json:"checked,omitempty"`
	Total     int    `json:"total,omitempty"`
	Remaining int    `json:"remaining,omitempty"`
	Behind    int    `json:"behind,omitempty"`
	Delivered int    `json:"delivered,omitempty"`
}

// Accept only known phases and counts. A recorded tool result must never
// inject its own instructions into the trusted meter.
func (self *HarnessDeadlineMeter) valid() bool {
	if self == nil {
		return true
	}
	if self.Used < 0 || self.Window < 0 || self.Checked < 0 || self.Total < self.Checked || self.Remaining < 0 || self.Behind < 0 || self.Delivered < 0 {
		return false
	}
	switch self.Phase {
	case "first pass", "later", "finalize", "wrap-up", "Overdue", "stop":
	default:
		return false
	}
	switch self.Tier {
	case "", "HIGH", "MEDIUM", "LOW", "CRITICAL":
		return true
	}
	return false
}

// Round up a remaining interval to the next minute without overflowing.
func harnessDueMinutes(span time.Duration) int {
	if span <= 0 {
		return 0
	}
	return int((span-1)/time.Minute) + 1
}

// Sample only when the prompt has a clock. A deliberate removal keeps the
// elapsed-only meter.
func (self *harnessAgent) deadlineMeter(at time.Time) *HarnessDeadlineMeter {
	reading := self.deadlineSnapshot(at)
	if item := self.activeItemClock(at); !item.Due.IsZero() {
		// the run's pauses are not the item's
		reading.Requested, reading.Due, reading.GraceEnd, reading.Paused = item.Arrived, item.Due, item.GraceEnd, 0
		reading.phaseAt(at, self.harness.settings.Deadline)
		reading.FirstChecked, reading.FirstCount = 0, 1
	}
	if reading.Revision == 0 || reading.Due.IsZero() {
		return nil
	}
	meter := &HarnessDeadlineMeter{Used: int(max(0, at.Sub(reading.began())) / time.Minute),
		Window: harnessDueMinutes(reading.Due.Sub(reading.began())), Phase: reading.Phase,
		Tier: reading.Tier, PhaseOnly: self.controls.DeadlineClock == "phase"}
	switch reading.Phase {
	case "first pass", "Overdue":
		meter.Checked, meter.Total = reading.FirstChecked, reading.FirstCount
		meter.Remaining, meter.Behind = reading.RemainingMinutes, reading.BehindMinutes
	case "later":
		meter.Checked, meter.Total = reading.LaterKept, reading.LaterCount
		meter.Delivered = int(max(0, reading.FirstReady.Sub(reading.began())) / time.Minute)
	}
	return meter
}

// The clock as the model reads it: the time alone while the first pass has nothing to count, which is what every run is in
// until its plan says more.
func (self *HarnessDeadlineMeter) modelText() string {
	if self.Phase == "first pass" && !self.PhaseOnly && self.Total == 0 && self.Remaining == 0 && self.Behind == 0 {
		return fmt.Sprintf("%d of %d min", self.Used, self.Window)
	}
	return self.text()
}

// The whole allowed time is public. The private first-pass target never is.
func (self *HarnessDeadlineMeter) text() string {
	label := self.Phase
	if !self.PhaseOnly {
		if self.Phase == "Overdue" {
			label = fmt.Sprintf("Overdue %d min · first pass", max(0, self.Used-self.Window))
		} else {
			label = fmt.Sprintf("%d of %d min · %s", self.Used, self.Window, label)
		}
	}
	if self.Total > 0 {
		label += fmt.Sprintf(" %d of %d", self.Checked, self.Total)
	}
	if !self.PhaseOnly {
		if self.Remaining > 0 {
			label += fmt.Sprintf(" · about %d min for it", self.Remaining)
		}
		if self.Behind > 0 {
			label += fmt.Sprintf(" · %d min behind", self.Behind)
		}
		if self.Phase == "later" {
			label += fmt.Sprintf(" · first pass ready at %d min", self.Delivered)
		}
	}
	return label
}

// A grace needs an entirely known remaining path. An incomplete plan, a
// failed check or an investigation gets no automatic extension.
func (self *harnessAgent) deadlineGrace(reading HarnessDeadline) time.Time {
	settings := self.harness.settings.Deadline
	if reading.Stopped || !reading.GraceEnd.IsZero() || !reading.FirstReady.IsZero() || reading.Due.IsZero() {
		return time.Time{}
	}
	grace := reading.Due.Sub(reading.began()) / 100 * time.Duration(settings.GracePercent)
	if grace <= 0 || self.parent != nil {
		return time.Time{}
	}
	plan := self.remainingPass()
	if len(plan.Steps) == 0 || len(self.failedSteps()) != 0 {
		return time.Time{}
	}
	for _, step := range plan.Steps {
		if len(step.Makes) == 0 || step.Estimate <= 0 || step.State == AgentWorkBlocked || harnessInvestigation().MatchString(step.Title) {
			return time.Time{}
		}
	}
	graph, err := plan.Graph()
	if err != nil || graph.Estimate == 0 || self.correctedDuration(graph.Estimate) > grace {
		return time.Time{}
	}
	return reading.Due.Add(grace)
}

// Between steps, and after an in-flight response has finished, stop even
// when the last response requests tools. Only a newly qualified grace
// allows the next first-pass step.
func (self *harnessAgent) deadlineBoundary(ctx context.Context) *harnessRunEnd {
	if err := self.pauseLaterWork(ctx); err != nil {
		return self.slotEnd(ctx, err)
	}
	return self.deadlineEnd(ctx)
}

// The end of a run whose time is up, nil where it has some left or its known first-pass work gets the grace.
func (self *harnessAgent) deadlineEnd(ctx context.Context) *harnessRunEnd {
	now := self.harness.clock.Now()
	if self.deadlineSnapshot(now).Revision == 0 {
		return nil
	}
	self.stopAtDeadline(now, true)
	if err := self.journalDeadlines(ctx); err != nil {
		return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
	}
	if err := self.deliverPartial(ctx); err != nil {
		return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
	}
	if self.deadlineSnapshot(now).Phase == "stop" {
		return &harnessRunEnd{stopReason: HarnessStopEnded}
	}
	return nil
}

// Records the stop of a run whose time is up, or grants the one grace where the run can go on in it. The later list and
// the run's card go by the recorded stop, so a run that came to any other end past its deadline takes it too.
func (self *harnessAgent) stopAtDeadline(now time.Time, goesOn bool) {
	reading := self.deadlineSnapshot(now)
	if reading.Revision == 0 || reading.Phase != "stop" || reading.Stopped {
		return
	}
	var grace time.Time
	if goesOn {
		grace = self.deadlineGrace(reading)
	}
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	if state.current.Revision != reading.Revision {
		return
	}
	reading.Stopped = !now.Before(grace)
	if reading.Stopped {
		reading.StoppedAt = now
	} else {
		reading.GraceEnd = grace
	}
	self.setDeadlineWithLock(reading, now)
}

// The end of a run one of whose waits was cut short: the person's stop where they gave one, else its own deadline's
// (§35.9). A provider at capacity as the time runs out is no stop of the person's. Nil where the run has time after all,
// its deadline moved as the wait ended.
func (self *harnessAgent) cutEnd(ctx context.Context) *harnessRunEnd {
	if ctx.Err() != nil {
		return self.aborted()
	}
	return self.deadlineEnd(ctx)
}

// Whether a run that came to end delivers what works where its time is up: not one that goes on later, waits for its
// plan's go, or was refused what it would deliver.
func (self *harnessRunEnd) deliversPartial() bool {
	switch self.stopReason {
	case HarnessStopBackgrounded, HarnessStopPlanPending, HarnessStopCheckFailed, HarnessStopDisclosureRequired:
		return false
	}
	return true
}

// Only the loop writes the reminder cursor. A weak model receives no
// drift or scope reminder even if a signed row opts into phase changes.
func (self *harnessAgent) deadlineSteer(at time.Time) string {
	settings := self.harness.settings.Deadline
	reading := self.deadlineSnapshot(at)
	if reading.Revision == 0 || reading.Due.IsZero() {
		return ""
	}
	state := &self.deadline
	weak := self.weakHarness()
	state.lock.Lock()
	defer state.lock.Unlock()
	if state.lastPhase != reading.Phase {
		state.lastPhase = reading.Phase
		if self.controls.PhaseSteers.enabled(!weak) {
			switch reading.Phase {
			case "first pass":
				if reading.Source != HarnessDeadlineDefault {
					return "Deliver the first pass on its checks. Later work follows once it passes."
				}
			case "later":
				return "First pass ready. Take the later items that fit. The rest carry over."
			case "finalize":
				return "Finalize. Finish and check what is in hand. Start no new later item."
			case "wrap-up":
				return "Time's up: finish the step in hand and deliver what works now."
			case "Overdue":
				return "Overdue. Finish known first-pass work alone. Deliver what works."
			}
		}
	}
	if weak || !self.controls.DeadlineReminders.enabled(true) || !reading.FirstReady.IsZero() {
		return ""
	}
	if !state.reminded && reading.Due.Sub(at) <= reading.Due.Sub(reading.began())/100*time.Duration(settings.ReminderPercent) {
		state.reminded = true
		return "Wrap up: deliver what works."
	}
	threshold := self.controls.DeadlineDriftTurns
	if threshold == 0 {
		threshold = settings.DriftTurns
	}
	if threshold > 0 && threshold <= state.drift {
		state.drift = 0
		state.driftWarned = true
		return "This isn't in the first pass. Note it under later. Next in the first pass: " + HarnessUntrustedText("the plan", HarnessSanitizeLine(state.nextStep))
	}
	return ""
}

// Deliver a trusted phase change before the next request, through the same
// custom-message journal as the graph and batching reminders.
func (self *harnessAgent) beforeDeadlineCall(ctx context.Context, messages *[]*HarnessPiMessage) *harnessRunEnd {
	if end := self.deadlineBoundary(ctx); end != nil {
		return end
	}
	now := self.harness.clock.Now()
	fit := self.reviewFit(now)
	refitting := fit != "" && !self.firstPassBegun()
	self.deadline.lock.Lock()
	self.deadline.refitting = refitting
	self.deadline.lock.Unlock()
	lines := slices.DeleteFunc([]string{self.deadlineSteer(now), self.restoredSteer(), fit}, func(line string) bool { return line == "" })
	if len(lines) == 0 {
		return nil
	}
	text := strings.Join(lines, "\n")
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	const kind = harnessDeadlineCustomType
	entry := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, now, kind, text, false)
	if err := self.journalWith(ctx, entry, nil, false, ""); err != nil {
		return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
	}
	tokens := self.entryTokens(entry)
	self.stateLock.Lock()
	self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: tokens})
	self.stateLock.Unlock()
	self.emitDeliveredMessage(NewHarnessPiCustomMessage(kind, text, false, nil, now.UnixMilli()).journaledAs(entry, false), messages)
	return nil
}
