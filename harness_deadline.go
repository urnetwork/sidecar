//go:build !ios_extension && !sidecar_http

// The deadline belongs to the person. A model can propose an estimate once.
// All decisions use the same absolute device clock, including waits (§35.5).
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Run limits, independent of a model's framing and its estimate correction.
type HarnessDeadlineSettings struct {
	Default              time.Duration
	ProposalCap          time.Duration
	ProposalMultiple     int
	MinimumWrap          time.Duration
	MaximumWrap          time.Duration
	WrapPercent          int
	GracePercent         int
	HighPercent          int
	FinalizePercent      int
	ReminderPercent      int
	DriftTurns           int
	SkeletonPercent      int
	ReviewPercent        int
	ReviewTimePercent    int
	BufferPercent        int
	MinimumBufferPercent int
	HistoryCount         int
	NotifyFirstPass      bool
	// The fraction of each run cap left for final checks, in percent.
	CheckReservePercent int
}

// Only these sources appear in a recorded change. A parent's bound always applies.
const (
	HarnessDeadlinePerson   = "person"
	HarnessDeadlineProgram  = "program"
	HarnessDeadlineParent   = "parent"
	HarnessDeadlineSpec     = "spec"
	HarnessDeadlineProposal = "proposal"
	HarnessDeadlineDefault  = "default"
	HarnessDeadlineNone     = "none"

	HarnessEventDeadline  HarnessEventType = "deadline"
	HarnessEventFirstPass HarnessEventType = "first_pass"
	HarnessEventLaterStep HarnessEventType = "later_step"
	HarnessEventPlanCut   HarnessEventType = "plan_cut"
	HarnessEventSkeleton  HarnessEventType = "skeleton"
	harnessDeadlineEntry                   = "ur_deadline"
)

// Public clock and delivery counts. No unverified goal, paths or model text.
type HarnessDeadline struct {
	Run              Id        `json:"run"`
	Revision         uint64    `json:"revision"`
	Requested        time.Time `json:"requested"`
	Due              time.Time `json:"due,omitzero"`
	Source           string    `json:"source"`
	WrapAt           time.Time `json:"wrap_at,omitzero"`
	FinalizeAt       time.Time `json:"finalize_at,omitzero"`
	GraceEnd         time.Time `json:"grace_end,omitzero"`
	Stopped          bool      `json:"stopped,omitempty"`
	Phase            string    `json:"phase"`
	Tier             string    `json:"tier,omitempty"`
	FirstReady       time.Time `json:"first_ready,omitzero"`
	FirstCount       int       `json:"first_count,omitempty"`
	FirstChecked     int       `json:"first_checked,omitempty"`
	LaterCount       int       `json:"later_count,omitempty"`
	LaterKept        int       `json:"later_kept,omitempty"`
	EstimateMinutes  int       `json:"estimate_minutes,omitempty"`
	RemainingMinutes int       `json:"remaining_minutes,omitempty"`
	BehindMinutes    int       `json:"behind_minutes,omitempty"`
	// How long the run has stood at a question, no part of the time it had; Due is that much later.
	Paused time.Duration `json:"paused,omitempty"`
}

// The instant the run's time counts from: when it was asked for, later by what it stood at a question.
func (self *HarnessDeadline) began() time.Time {
	return self.Requested.Add(self.Paused)
}

// A card binds each action to the clock the person actually saw.
type HarnessDeadlineParams struct {
	Move           *HarnessPlanMove       `json:"move,omitempty"`
	Card           bool                   `json:"card,omitempty"`
	ReviewRevision uint64                 `json:"review_revision,omitempty"`
	Network        string                 `json:"network,omitempty"`
	Agent          string                 `json:"agent"`
	Run            Id                     `json:"run,omitzero"`
	Change         *HarnessDeadlineChange `json:"change,omitempty"`
}

// A reused name or an old revision must never apply a change to a newer run.
func (self *Harness) DeadlineAction(ctx context.Context, agent HarnessAgent, params *HarnessDeadlineParams) (*HarnessDeadline, error) {
	if params.Card || params.ReviewRevision != 0 || params.Move != nil {
		return nil, errors.New("choose one deadline action")
	}
	if params.Change == nil {
		return self.Deadline(agent.Id(), agent.Run().Id())
	}
	if params.Run != agent.Run().Id() || params.Change.Revision == 0 {
		return nil, errors.New("read the current deadline first")
	}
	return self.ChangeDeadline(ctx, agent.Id(), params.Run, *params.Change)
}

// Exactly one change. Removal is explicit so an omitted or zero time cannot end a clock.
type HarnessDeadlineChange struct {
	Revision uint64        `json:"revision,omitempty"`
	Due      time.Time     `json:"due,omitzero"`
	Extend   time.Duration `json:"extend,omitempty"`
	Remove   bool          `json:"remove,omitempty"`
	Stop     bool          `json:"stop,omitempty"`
}

// The private journal preserves the admitted plan alongside its clock.
// Only the clock is sent in the event, including on replays. The plan
// can restrict later work but it can never confer a new permission.
type harnessRecordedDeadline struct {
	HarnessDeadline
	Scope    *agentWorkIntent `json:"admitted_scope,omitempty"`
	Limit    time.Time        `json:"parent_limit,omitzero"`
	Skeleton bool             `json:"skeleton_working,omitempty"`
}

// Writes can arrive while a response streams. Serialize deadline entries
// on a side branch so a change never replaces the active model history.
type harnessDeadlineState struct {
	moving       bool
	checking     bool
	arrivals     map[string]time.Time
	driftWarned  bool
	started      map[string]harnessDurationSample
	cuts         []HarnessPlanCut
	overruns     map[string]bool
	quarter      int
	reviewNeeded bool
	reviewed     bool
	skeleton     bool
	nextStep     string
	slice        *harnessWorkspace
	base         map[string][32]byte
	scope        *agentWorkIntent
	writeLock    sync.Mutex
	publishing   bool
	events       []HarnessDeadline
	lock         sync.Mutex
	current      HarnessDeadline
	pending      []harnessRecordedDeadline
	lastPhase    string
	reminded     bool
	drift        int
	actions      map[*harnessTimedAction]bool
	retired      map[Id]bool
	retiredCalls map[Id]bool
	limit        time.Time
}

// A relative interval or a clock time in the person's zone. The model's
// account of the same words has no authority over the bound.
var harnessRelativeTime = &lazyRegexp{expression: `(?i)\b(?:in|within)\s+([1-9][0-9]{0,5}|an?|one)\s*(minutes?|mins?|hours?|hrs?|days?)\b`}
var harnessWallTime = &lazyRegexp{expression: `(?i)\bby\s+([0-9]{1,2})(?::([0-9]{2}))?\s*(am|pm)?\b`}

// Resolve a concrete time from the admitted person's request only.
func harnessRequestDeadline(text string, now time.Time, zone *time.Location) time.Time {
	if zone != nil {
		now = now.In(zone)
	}
	if parts := harnessRelativeTime.FindStringSubmatch(text); parts != nil {
		count, err := strconv.Atoi(parts[1])
		if err != nil {
			count = 1
		}
		unit := time.Minute
		switch strings.ToLower(parts[2])[0] {
		case 'h':
			unit = time.Hour
		case 'd':
			unit = 24 * time.Hour
		}
		if int64(count) <= (1<<63-1)/int64(unit) {
			return now.Add(time.Duration(count) * unit)
		}
	}
	if parts := harnessWallTime.FindStringSubmatch(text); parts != nil {
		hour, _ := strconv.Atoi(parts[1])
		minute, _ := strconv.Atoi(parts[2])
		if hour > 23 || minute > 59 || parts[3] == "" && parts[2] == "" {
			return time.Time{}
		}
		if parts[3] != "" {
			if hour == 0 || hour > 12 {
				return time.Time{}
			}
			hour %= 12
			if strings.EqualFold(parts[3], "pm") {
				hour += 12
			}
		}
		due := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, now.Location())
		if !due.After(now) {
			due = due.AddDate(0, 0, 1)
		}
		return due
	}
	return time.Time{}
}

// Use the person's signed proposal policy only when the accepted estimate is known.
func (self *harnessAgent) startDeadline(input *harnessInput) {
	settings := self.deadlineSettings()
	requested := input.requested
	if requested.IsZero() {
		requested = self.harness.clock.Now()
	}
	reading := HarnessDeadline{Requested: requested, Due: requested.Add(settings.Default), Source: HarnessDeadlineDefault}
	if self.spec.programWindow > 0 {
		reading.Due, reading.Source = requested.Add(self.spec.programWindow), HarnessDeadlineProgram
	}
	if !self.spec.Deadline.IsZero() {
		reading.Due, reading.Source = self.spec.Deadline, HarnessDeadlineSpec
		if self.spec.programStart {
			reading.Source = HarnessDeadlinePerson
		}
	}
	if scheduled, ok := any(self.run).(interface{ ScheduledDeadline() time.Time }); ok {
		if due := scheduled.ScheduledDeadline(); !due.IsZero() {
			reading.Due, reading.Source = due, HarnessDeadlineProgram
		}
	}
	if self.spec.continuousProgram {
		reading.Due, reading.Source = time.Time{}, HarnessDeadlineNone
	}
	if !self.spec.programStart && reading.Source != HarnessDeadlineProgram && input.origin != nil && input.origin.Kind == HarnessOriginPerson {
		if due := harnessRequestDeadline(input.text, requested, self.harness.deadlineZone); !due.IsZero() {
			reading.Due, reading.Source = due, HarnessDeadlinePerson
		}
	}
	var limit time.Time
	if self.parent != nil {
		self.parent.deadline.lock.Lock()
		defer self.parent.deadline.lock.Unlock()
		parent := self.parent.deadline.current
		limit, reading.Stopped = parent.WrapAt, parent.Stopped
		if !limit.IsZero() && (self.spec.Deadline.IsZero() || !reading.Due.Before(limit)) {
			reading.Due, reading.Source = limit, HarnessDeadlineParent
		}
	}
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	if input.wake && state.current.Revision != 0 {
		return
	}
	// Older actions keep their timers when a new prompt starts.
	state.actions = nil
	state.driftWarned = false
	state.started, state.overruns, state.cuts = nil, nil, nil
	state.quarter, state.reviewNeeded, state.reviewed, state.skeleton, state.nextStep = 0, false, false, false, ""
	self.resetDelivery()
	state.scope = nil
	state.limit, state.lastPhase, state.reminded, state.drift = limit, "", false, 0
	self.setDeadlineWithLock(reading, requested)
}

// Compute windows once per change. The last final check may need more than the usual cap.
func (self *harnessAgent) setDeadlineWithLock(reading HarnessDeadline, at time.Time) {
	settings := self.harness.settings.Deadline
	state := &self.deadline
	if self.run != nil {
		reading.Run = self.run.Id()
	}
	reading.Revision = state.current.Revision + 1
	reading.WrapAt, reading.FinalizeAt = time.Time{}, time.Time{}
	if !reading.Due.IsZero() {
		span := max(0, reading.Due.Sub(reading.began()))
		wrap := settings.WrapPercent
		if self.controls.DeadlineWrapPercent > 0 {
			wrap = self.controls.DeadlineWrapPercent
		}
		window := min(settings.MaximumWrap, max(settings.MinimumWrap, span/100*time.Duration(wrap)))
		window = max(window, time.Duration(self.controls.DeadlineDeliveryMs)*time.Millisecond)
		reading.WrapAt = reading.Due.Add(-window)
		reading.FinalizeAt = reading.Due.Add(-span / 100 * time.Duration(settings.FinalizePercent))
	}
	reading.phaseAt(at, settings)
	state.current = reading
	for action := range state.actions {
		action.armWithLock(reading)
	}
	record := harnessRecordedDeadline{HarnessDeadline: reading, Limit: state.limit, Skeleton: state.skeleton}
	if scope := state.scope; scope != nil {
		record.Scope = (&agentWorkIntent{Done: scope.Done, FirstPass: scope.FirstPass, Later: scope.Later}).clone()
	}
	state.pending = append(state.pending, record)
}

// Recompute phase from absolute times, including the interval spent asleep.
func (self *HarnessDeadline) phaseAt(at time.Time, settings HarnessDeadlineSettings) {
	self.Tier, self.Phase, self.BehindMinutes = "", "first pass", 0
	if !self.FirstReady.IsZero() {
		self.Phase = "later"
	}
	if self.Stopped {
		self.Phase = "stop"
		return
	}
	if self.Due.IsZero() {
		return
	}
	span := max(0, self.Due.Sub(self.began()))
	left := self.Due.Sub(at)
	target := self.Due.Add(-span / 100 * time.Duration(settings.BufferPercent))
	if self.EstimateMinutes > 0 && self.EstimateMinutes < harnessDueMinutes(span) {
		if estimated := self.began().Add(time.Duration(self.EstimateMinutes) * time.Minute); estimated.Before(target) {
			target = estimated
		}
	}
	if self.FirstReady.IsZero() && target.Before(at) {
		self.BehindMinutes = harnessDueMinutes(at.Sub(target))
	}
	switch {
	case left <= 0:
		self.Phase = "stop"
		if at.Before(self.GraceEnd) && self.FirstReady.IsZero() {
			self.Phase = "Overdue"
		}
	case !at.Before(self.WrapAt):
		self.Tier, self.Phase = "CRITICAL", "wrap-up"
	case !at.Before(self.FinalizeAt):
		self.Tier, self.Phase = "LOW", "finalize"
	case left < span/100*time.Duration(settings.HighPercent):
		self.Tier = "MEDIUM"
	default:
		self.Tier = "HIGH"
	}
}

// A detached reading. The zero revision means the run has never had a prompt.
func (self *harnessAgent) deadlineSnapshot(at time.Time) HarnessDeadline {
	state := &self.deadline
	state.lock.Lock()
	reading := state.current
	state.lock.Unlock()
	reading.phaseAt(at, self.harness.settings.Deadline)
	return reading
}

// Authoritative device reading scoped to both ids.
func (self *Harness) Deadline(agentId, runId Id) (*HarnessDeadline, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	reading := agent.deadlineSnapshot(self.clock.Now())
	if reading.Revision == 0 {
		return nil, errors.New("the run has not started")
	}
	return &reading, nil
}

// Only the person's API exposes this operation. No tool accepts it.
func (self *Harness) ChangeDeadline(ctx context.Context, agentId, runId Id, change HarnessDeadlineChange) (*HarnessDeadline, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	reading, err := agent.changeDeadline(now, change)
	if err != nil {
		return nil, err
	}
	children := agent.boundDescendants(now)
	if change.Stop {
		agent.AbortAs(HarnessPersonOrigin())
	}
	if err := agent.journalDeadlines(ctx); err != nil {
		return nil, err
	}
	for _, child := range children {
		if err := child.journalDeadlines(ctx); err != nil && !child.isClosed() {
			return nil, err
		}
	}
	return reading, nil
}

// The next request sees the changed time. Reject conflicting actions and
// any attempt to move a child outside the time its parent can spare.
func (self *harnessAgent) changeDeadline(now time.Time, change HarnessDeadlineChange) (*HarnessDeadline, error) {
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	reading := state.current
	count := 0
	for _, present := range []bool{!change.Due.IsZero(), change.Extend != 0, change.Remove, change.Stop} {
		if present {
			count++
		}
	}
	if change.Revision != 0 && change.Revision != reading.Revision {
		return nil, errors.New("the deadline changed, reload the card")
	}
	if self.spec != nil && self.spec.continuousProgram && !change.Stop {
		return nil, errors.New("this program keeps a separate deadline for each item")
	}
	if reading.Revision == 0 || count != 1 || change.Extend < 0 || change.Extend > 0 && reading.Due.IsZero() {
		return nil, errors.New("choose one deadline change")
	}
	reading.Source, reading.GraceEnd = HarnessDeadlinePerson, time.Time{}
	switch {
	case change.Stop:
		reading.Stopped = true
	case change.Remove:
		reading.Due, reading.Source = time.Time{}, HarnessDeadlineNone
	case change.Extend > 0:
		reading.Due = reading.Due.Add(change.Extend)
	default:
		reading.Due = change.Due
	}
	if !change.Stop && (!reading.Due.IsZero() && (!now.Before(reading.Due) || reading.Due.Year() > 9999) ||
		!state.limit.IsZero() && (reading.Due.IsZero() || state.limit.Before(reading.Due))) {
		return nil, errors.New("the deadline must fit the remaining time")
	}
	self.setDeadlineWithLock(reading, now)
	result := state.current
	return &result, nil
}

// Moves the run's limit by the time it stood at a question since then: a paused run doesn't work, so the wait is no part
// of its time. The limit stays within its parent's.
func (self *harnessAgent) resumeDeadline(since time.Time) {
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	now := self.harness.clock.Now()
	reading := state.current
	waited := now.Sub(since)
	if reading.Revision == 0 || reading.Stopped || reading.Due.IsZero() || waited <= 0 {
		return
	}
	reading.Due, reading.Paused = reading.Due.Add(waited), reading.Paused+waited
	if !reading.GraceEnd.IsZero() {
		reading.GraceEnd = reading.GraceEnd.Add(waited)
	}
	if !state.limit.IsZero() && state.limit.Before(reading.Due) {
		reading.Due = state.limit
	}
	self.setDeadlineWithLock(reading, now)
}

// Append one revision in accepted order. Retain a failed write for retry.
func (self *harnessAgent) journalDeadline(ctx context.Context) (bool, error) {
	state := &self.deadline
	state.writeLock.Lock()
	defer state.writeLock.Unlock()
	state.lock.Lock()
	if len(state.pending) == 0 {
		state.lock.Unlock()
		return false, nil
	}
	reading := state.pending[0]
	state.lock.Unlock()
	data, err := json.Marshal(reading)
	if err != nil {
		return false, err
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), harnessDeadlineEntry, data)
	if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
		return false, err
	}
	state.lock.Lock()
	state.pending = state.pending[1:]
	state.events = append(state.events, reading.HarnessDeadline)
	state.lock.Unlock()
	return true, nil
}

// A single publisher preserves event order across concurrent changes,
// including a change made by an observer while handling a deadline event.
func (self *harnessAgent) journalDeadlines(ctx context.Context) error {
	state := &self.deadline
	for {
		wrote, err := self.journalDeadline(ctx)
		if err != nil {
			return err
		}
		if !wrote {
			break
		}
	}
	state.lock.Lock()
	if state.publishing {
		state.lock.Unlock()
		return nil
	}
	state.publishing = true
	for len(state.events) > 0 {
		reading := state.events[0]
		state.events = state.events[1:]
		state.lock.Unlock()
		self.emitClockEvent(newHarnessEventOf(HarnessEventDeadline, "deadline", reading, "observed", self.harness.clock.Now()))
		state.lock.Lock()
	}
	state.publishing = false
	state.lock.Unlock()
	return nil
}

// Recover native state in verified writer order. Vault delivery can arrive
// out of sequence. An in-memory journal already supplies its append order.
func (self *harnessAgent) restoreDeadline(nodes []*HarnessJournalNode) error {
	nodes = slices.DeleteFunc(slices.Clone(nodes), func(node *HarnessJournalNode) bool {
		return node == nil || node.Entry == nil || node.AgentId != self.id || node.RunId != self.run.Id()
	})
	slices.SortStableFunc(nodes, func(a, b *HarnessJournalNode) int {
		return cmp.Compare(a.recordSequence, b.recordSequence)
	})
	for _, node := range nodes {
		entry := node.Entry
		var kind string
		if entry.Type() != HarnessPiEntryCustom || json.Unmarshal(entry.Field("customType"), &kind) != nil {
			continue
		}
		if kind == "ur_step_duration" {
			var sample harnessDurationSample
			if node.Untrusted || node.untrustedAccounting || json.Unmarshal(entry.Field("data"), &sample) != nil || sample.Key.Model == "" || sample.Step == "" || sample.Estimate < 1 {
				return ErrHarnessReopenUnread
			}
			self.harness.durations.add(entry.Id(), sample, self.harness.settings.Deadline.HistoryCount)
			continue
		}
		if kind == harnessTimedParkEntry {
			if err := self.restoreTimedPark(node); err != nil {
				return err
			}
			continue
		}
		if kind == harnessPassResultEntry {
			if err := self.restorePass(node); err != nil {
				return err
			}
			continue
		}
		if kind == harnessReviewEntry {
			if err := self.restoreFirstReview(node); err != nil {
				return err
			}
			continue
		}
		if kind != harnessDeadlineEntry {
			continue
		}
		var reading harnessRecordedDeadline
		if node.Untrusted || node.untrustedAccounting || json.Unmarshal(entry.Field("data"), &reading) != nil || reading.Revision <= self.deadline.current.Revision ||
			reading.Run != node.RunId || reading.Requested.IsZero() || reading.Due.IsZero() && reading.Source != HarnessDeadlineNone {
			return fmt.Errorf("%w: invalid recorded deadline", ErrHarnessReopenUnread)
		}
		if !self.deadline.current.Requested.Equal(reading.Requested) ||
			!self.deadline.current.FirstReady.IsZero() && reading.FirstReady.IsZero() {
			self.delivery.results = nil
			self.deadline.reviewed = false
		}
		self.deadline.scope, self.deadline.limit, self.deadline.skeleton = reading.Scope, reading.Limit, reading.Skeleton
		self.deadline.current = reading.HarnessDeadline
		if !reading.FirstReady.IsZero() {
			self.delivery.notified = true
		}
	}
	// Retain cut provenance on replay. Do not infer any new authority
	// from the model's most recent optional list.
	if self.run != nil && self.run.work.current != nil {
		for _, row := range self.run.work.current.steps {
			if row.cut != nil {
				self.deadline.cuts = append(self.deadline.cuts, *row.cut)
			}
		}
	}
	return nil
}
