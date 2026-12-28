//go:build !ios_extension && !sidecar_http

// T25 personal plan edits keep the native goal, checks and original grant.
// A drag reorders pending later items. Move back takes only an actual cut.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

const harnessPlanMoveEntry = "ur_plan_move"

var errHarnessPlanMove = errors.New("the displayed plan no longer permits that change")

// The clock and work revisions are separate. Both belong to the displayed
// run. An empty Before moves to the end. A restore cannot also reorder.
type HarnessPlanMove struct {
	Revision     uint64 `json:"revision"`
	WorkRevision uint64 `json:"work_revision"`
	Step         string `json:"step"`
	Before       string `json:"before,omitempty"`
	MoveBack     bool   `json:"move_back,omitempty"`
}

// A surviving step carries its own cut through plan reports and replay.
// A step initially declared later never qualifies as a cut.
func harnessStepCut(old agentWorkStepState, step AgentWorkStep, at time.Time) *HarnessPlanCut {
	if old.step.Id == "" || step.Pass != AgentWorkLater {
		return nil
	}
	if old.step.Pass == AgentWorkLater {
		return old.cut
	}
	why := strings.TrimSpace(step.Note)
	if why == "" {
		why = "The remaining first pass would miss the deadline."
	}
	return &HarnessPlanCut{Step: step.Id, Title: step.Title, Why: why, At: at}
}

// Stamp the forecast's miss on the steps the newest report cut. Its receipt
// carries the same figure, so a replayed cut keeps it.
func (self *agentWorkRun) markCuts(behind int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current == nil || behind <= 0 {
		return
	}
	for _, row := range self.current.steps {
		if row.cut != nil && row.cut.BehindMinutes == 0 && row.cut.At.Equal(self.observedAt) {
			row.cut.BehindMinutes = behind
		}
	}
}

// The first-pass steps of the plan before that a report cut, in its order.
func (self *agentWorkRun) newCuts(before *AgentWorkPlan) []HarnessPlanCut {
	if before == nil {
		return nil
	}
	first := map[string]bool{}
	for _, step := range before.Steps {
		first[step.Id] = step.Pass != AgentWorkLater
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var cuts []HarnessPlanCut
	if self.current != nil {
		for _, row := range self.current.steps {
			if row.cut != nil && first[row.step.Id] {
				cuts = append(cuts, *row.cut)
			}
		}
	}
	return cuts
}

// Only pending, unclaimed items can change position.
func harnessPendingLater(row agentWorkStepState) bool {
	return row.step.Pass == AgentWorkLater && row.step.State == AgentWorkTodo && row.launch == ""
}

// Identify the exact ranked item. Ambiguous text cannot select a grant.
func harnessLaterPosition(later []agentWorkLaterItem, step AgentWorkStep) int {
	index := -1
	for i, item := range later {
		if item.Text == step.Id || strings.EqualFold(item.Text, step.Title) {
			if index != -1 {
				return -2
			}
			index = i
		}
	}
	return index
}

// Reorder existing entries only. In particular, an offer remains an offer
// and a reordered item cannot acquire the authority of another. A step that
// no agreed item names moves in the plan alone. after are the steps that follow
// the step's new place, the first of which with an item says where its item goes.
func (self HarnessPlanMove) moveIntent(intent *agentWorkIntent, from AgentWorkStep, after []agentWorkStepState) error {
	if intent == nil {
		return errHarnessPlanMove
	}
	i := harnessLaterPosition(intent.Later, from)
	if i == -2 {
		return errHarnessPlanMove
	}
	if self.MoveBack {
		if i >= 0 {
			intent.Later = slices.Delete(intent.Later, i, i+1)
		}
		if !slices.Contains(intent.FirstPass, from.Id) {
			intent.FirstPass = append(intent.FirstPass, from.Id)
		}
		return nil
	}
	if i < 0 {
		return nil
	}
	item := intent.Later[i]
	intent.Later = slices.Delete(intent.Later, i, i+1)
	j := len(intent.Later)
	for _, row := range after {
		position := harnessLaterPosition(intent.Later, row.step)
		if position == -2 {
			return errHarnessPlanMove
		}
		if position >= 0 {
			j = position
			break
		}
	}
	intent.Later = slices.Insert(intent.Later, j, item)
	return nil
}

// Puts the items that rank places in its order, each in a place one of them already had. The others, whose rank is
// negative, stay where they are.
func harnessRanked[T any](items []T, rank func(T) int) []T {
	ranked := slices.Clone(items)
	var places []int
	var moving []T
	for i, item := range items {
		if rank(item) >= 0 {
			places, moving = append(places, i), append(moving, item)
		}
	}
	slices.SortStableFunc(moving, func(a, b T) int { return rank(a) - rank(b) })
	for i, place := range places {
		ranked[place] = moving[i]
	}
	return ranked
}

// Puts later items in the order that ranked names them. A name the agreed items lack adds nothing, and an item keeps
// its own kind, so a new order grants nothing (§35.6).
func harnessRankLater(later, ranked []agentWorkLaterItem) []agentWorkLaterItem {
	return harnessRanked(later, func(item agentWorkLaterItem) int {
		return slices.IndexFunc(ranked, func(other agentWorkLaterItem) bool { return strings.EqualFold(other.Text, item.Text) })
	})
}

// Keeps the order the person or the mentor gave the later items in a report that lists the same ones, whose agent may
// not know of it.
func (self *agentWorkGoal) keepMoved(plan *AgentWorkPlan, intent *agentWorkIntent) (*AgentWorkPlan, *agentWorkIntent) {
	if !self.moved && !self.ranked {
		return plan, intent
	}
	kept := *plan
	kept.Steps = harnessRanked(plan.Steps, func(step AgentWorkStep) int {
		if step.Pass != AgentWorkLater {
			return -1
		}
		return slices.IndexFunc(self.steps, func(row agentWorkStepState) bool { return row.step.Id == step.Id && row.step.Pass == AgentWorkLater })
	})
	if intent != nil && self.intent != nil {
		intent = intent.clone()
		intent.Later = harnessRankLater(intent.Later, self.intent.Later)
	}
	return &kept, intent
}

// Called only on an isolated staged copy or during replay. The step owns
// all item counts and launch metadata across the move.
func (self *agentWorkRun) applyPlanMove(move HarnessPlanMove, at time.Time, scope *agentWorkIntent) error {
	goal := self.current
	if goal == nil || goal.openEnded || move.Step == "" || move.Step == move.Before || move.MoveBack && move.Before != "" ||
		move.WorkRevision == 0 || move.Revision == 0 || move.WorkRevision != self.revision {
		return errHarnessPlanMove
	}
	index := slices.IndexFunc(goal.steps, func(row agentWorkStepState) bool { return row.step.Id == move.Step })
	if index < 0 || !harnessPendingLater(goal.steps[index]) {
		return errHarnessPlanMove
	}
	row := goal.steps[index]
	if move.MoveBack && row.cut == nil {
		return errHarnessPlanMove
	}
	steps := slices.Delete(slices.Clone(goal.steps), index, index+1)
	target := len(steps)
	if move.Before != "" {
		target = slices.IndexFunc(steps, func(item agentWorkStepState) bool { return item.step.Id == move.Before })
		if target < 0 || !harnessPendingLater(steps[target]) {
			return errHarnessPlanMove
		}
	}
	intent := goal.intent.clone()
	if err := move.moveIntent(intent, row.step, steps[target:]); err != nil {
		return err
	}
	if scope != nil {
		if err := move.moveIntent(scope, row.step, steps[target:]); err != nil {
			return err
		}
	}
	if move.MoveBack {
		row.step.Pass = AgentWorkFirstPass
		row.cut, row.restored = nil, true
		for i, other := range steps {
			if other.step.Pass == AgentWorkLater {
				if slices.Contains(row.step.After, other.step.Id) {
					return errHarnessPlanMove
				}
				target = min(target, i)
			}
		}
	} else if index == target {
		return errHarnessPlanMove
	}
	steps = slices.Insert(steps, target, row)
	plan := AgentWorkPlan{Goal: goal.goal}
	for _, next := range steps {
		plan.Steps = append(plan.Steps, next.step)
	}
	if _, err := plan.Graph(); err != nil {
		return errHarnessPlanMove
	}
	if at.Before(self.observedAt) {
		at = self.observedAt
	}
	goal.steps, goal.intent, goal.updatedAt = steps, intent, at
	goal.moved = goal.moved || !move.MoveBack
	self.observedAt = at
	self.revision++
	return nil
}

// Read the display order and the exact revision that produced it together.
func (self *agentWorkRun) fillCard(card *HarnessRunCard) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	card.WorkRevision = self.revision
	if self.current != nil {
		card.Goal = self.current.goal
		if intent := self.current.intent; intent != nil {
			card.Ask, card.Done = intent.Ask, intent.Done
			card.Asks = slices.Clone(intent.Asks)
			for _, item := range intent.Also {
				card.Also = append(card.Also, HarnessCardAlso(item))
			}
			for _, item := range intent.Unclear {
				card.Unclear = append(card.Unclear, HarnessCardUnclear(item))
			}
			card.FirstPass = slices.Clone(intent.FirstPass)
			card.Estimate = intent.Estimate
			for _, item := range intent.Later {
				card.Later = append(card.Later, HarnessCardLater{Text: item.Text, Why: item.Why, Kind: item.Kind})
			}
		}
		for _, row := range self.current.steps {
			step := row.step
			card.Steps = append(card.Steps, HarnessCardStep{Id: step.Id, Title: step.Title, State: step.State, Estimate: step.Estimate, Later: step.Pass == AgentWorkLater, Skeleton: step.Skeleton})
		}
	}
}

// The steps the person moved back, which no cut takes again.
func (self *agentWorkRun) restoredSteps() map[string]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	restored := map[string]bool{}
	if self.current != nil {
		for _, row := range self.current.steps {
			if row.restored {
				restored[row.step.Id] = true
			}
		}
	}
	return restored
}

// Names the steps the person moved back since the last model call, by id alone:
// a model's own titles never become trusted text.
func (self *harnessAgent) restoredSteer() string {
	state := &self.deadline
	state.lock.Lock()
	restored := state.restored
	state.restored = nil
	state.lock.Unlock()
	if len(restored) == 0 {
		return ""
	}
	ids, err := json.Marshal(restored)
	if err != nil {
		return ""
	}
	return "Your person moved steps back into the first pass. Keep them there. Step ids follow.\n" + string(ids)
}

// Takes the next agreed later item off the order, once a move under way is done, passing over those that wait. What is
// taken keeps its place, which names its result.
func (self *harnessAgent) takeLater(waits func(agentWorkLaterItem) bool) (agentWorkLaterItem, int) {
	work, state := &self.run.work, &self.deadline
	work.writeLock.Lock()
	defer work.writeLock.Unlock()
	state.lock.Lock()
	defer state.lock.Unlock()
	if state.scope == nil {
		return agentWorkLaterItem{}, 0
	}
	position := slices.IndexFunc(state.scope.Later[state.laterTaken:], func(item agentWorkLaterItem) bool { return !waits(item) })
	if position < 0 {
		return agentWorkLaterItem{}, 0
	}
	index := self.placeLaterWithLock(position, agentWorkLaterItem{})
	return state.scope.Later[index-1], index
}

// One change to the order of the plan: the entry it is replayed from, when the clock permits it, and what it does to a
// staged copy of the plan and of the agreed scope.
type harnessPlanChange struct {
	entry   string
	data    any
	permits func(clock HarnessDeadline, checking bool) bool
	apply   func(work *agentWorkRun, at time.Time, scope *agentWorkIntent) error
	// Runs with the clock's lock held once the change is recorded.
	settled func(state *harnessDeadlineState, at time.Time)
}

// Applies the person's own edit of the plan.
func (self *harnessAgent) movePlan(ctx context.Context, move HarnessPlanMove) error {
	var back *HarnessPlanCut
	err := self.changePlan(ctx, harnessPlanChange{
		entry: harnessPlanMoveEntry,
		data:  move,
		// once the first pass is delivered the person still orders what is left, but nothing goes back into it (Q-DUE-6)
		permits: func(clock HarnessDeadline, checking bool) bool {
			return clock.Revision == move.Revision && !checking && (clock.FirstReady.IsZero() || !move.MoveBack)
		},
		apply: func(work *agentWorkRun, at time.Time, scope *agentWorkIntent) error {
			return work.applyPlanMove(move, at, scope)
		},
		settled: func(state *harnessDeadlineState, at time.Time) {
			if !move.MoveBack {
				return
			}
			state.cuts = slices.DeleteFunc(state.cuts, func(cut HarnessPlanCut) bool {
				if cut.Step != move.Step {
					return false
				}
				back = &HarnessPlanCut{Step: cut.Step, Title: cut.Title, Why: "Moved back by the person.", Back: true, At: at}
				return true
			})
			state.restored = append(state.restored, move.Step)
		},
	})
	if back != nil {
		self.emitClockEvent(newHarnessEventOf(HarnessEventPlanCut, "cut", *back))
	}
	return err
}

// Serialize a change with the ordinary native work receipts. Keep the
// private entry off the model's active leaf. A failed write leaves the
// previous work and its authorization intact.
func (self *harnessAgent) changePlan(ctx context.Context, change harnessPlanChange) error {
	work, state := &self.run.work, &self.deadline
	work.writeLock.Lock()
	defer work.writeLock.Unlock()
	at := self.harness.clock.Now()
	state.lock.Lock()
	clock := state.current
	clock.phaseAt(at, self.harness.settings.Deadline)
	if state.scope == nil || state.moving || !change.permits(clock, state.checking) ||
		clock.Phase == "stop" || clock.Phase == "Overdue" || clock.Phase == "wrap-up" {
		state.lock.Unlock()
		return errHarnessPlanMove
	}
	state.moving = true
	scope := state.scope.clone()
	taken := slices.Clone(scope.Later[:state.laterTaken])
	state.lock.Unlock()
	defer func() {
		state.lock.Lock()
		state.moving = false
		state.lock.Unlock()
	}()
	settings := self.harness.workSettings()
	staged := self.run.stageWorkWithLock(&HarnessPiToolCall{}, settings)
	if err := change.apply(&staged.work, at, scope); err != nil {
		return err
	}
	if len(scope.Later) < len(taken) || !slices.Equal(scope.Later[:len(taken)], taken) {
		return errHarnessPlanMove
	}
	data, err := json.Marshal(change.data)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, at, change.entry, data)
	if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
		return err
	}
	if !work.commitWorkWithLock(&staged.work, settings) {
		return errHarnessPlanMove
	}
	state.lock.Lock()
	if state.current.Requested.Equal(clock.Requested) {
		state.scope = scope
		if change.settled != nil {
			change.settled(state, at)
		}
		reading := state.current
		reading.FirstCount = len(scope.FirstPass)
		reading.LaterCount = len(scope.Later)
		self.setDeadlineWithLock(reading, at)
		state.reviewNeeded = true
	}
	state.lock.Unlock()
	self.acceptDeadlinePlan(at)
	self.workChanged()
	return self.journalDeadlines(ctx)
}
