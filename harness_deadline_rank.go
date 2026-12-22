//go:build !ios_extension && !sidecar_http

// A mentor's order for the later items (DESIGN-COMPUTE §35.6, Q-DUE-6). The mentor may reorder what the agent ranked,
// in the consults it already gives: one line of its answer names pending items by id. The line moves items and nothing
// else. An offer stays an offer, an item in hand keeps its place, and an order the person gave stands.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

const harnessPlanRankEntry = "ur_plan_rank"

// The line of a mentor's answer that holds its order, a JSON list of step ids after it.
const harnessMentorOrderLine = "LATER:"

// The mentor's order, and the plan's revision it was applied to.
type harnessPlanRank struct {
	WorkRevision uint64   `json:"work_revision"`
	Steps        []string `json:"steps"`
}

// A pending later item as the mentor is shown it.
type harnessRankItem struct {
	Id       string `json:"id"`
	Title    string `json:"title"`
	Estimate int    `json:"estimate_minutes,omitempty"`
}

// The later items a mentor may reorder, none where the person already ordered them.
func (self *agentWorkRun) rankItems() []harnessRankItem {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current == nil || self.current.openEnded || self.current.moved || self.current.intent == nil {
		return nil
	}
	var items []harnessRankItem
	for _, row := range self.current.steps {
		if harnessPendingLater(row) {
			items = append(items, harnessRankItem{Id: row.step.Id, Title: row.step.Title, Estimate: row.step.Estimate})
		}
	}
	return items
}

// What a consult asks beside its own question where two items or more could change places.
func (self *harnessAgent) mentorRankAsk() string {
	items := self.run.work.rankItems()
	if len(items) < 2 {
		return ""
	}
	data, err := json.Marshal(items)
	if err != nil {
		return ""
	}
	return "\nIf the pending later items would give more value per minute in another order, add one line that starts with " + harnessMentorOrderLine +
		" and lists their ids in that order as a JSON array. It changes only their order.\n" + HarnessUntrustedText("later items", string(data))
}

// The order a mentor's answer gives, nil where it gives none.
func harnessMentorOrder(advice string) []string {
	for line := range strings.Lines(advice) {
		listed, ok := strings.CutPrefix(strings.TrimSpace(line), harnessMentorOrderLine)
		if !ok {
			continue
		}
		var steps []string
		if json.Unmarshal([]byte(listed), &steps) == nil {
			return steps
		}
	}
	return nil
}

// Applies the order a consult gave. One the plan no longer permits changes nothing, and the advice stands without it.
func (self *harnessAgent) rankPlan(ctx context.Context, advice string) {
	steps := harnessMentorOrder(advice)
	if len(steps) < 2 {
		return
	}
	rank := &harnessPlanRank{Steps: steps}
	err := self.changePlan(ctx, harnessPlanChange{
		entry: harnessPlanRankEntry,
		data:  rank,
		permits: func(clock HarnessDeadline, checking bool) bool {
			return !checking || !clock.FirstReady.IsZero()
		},
		apply: func(work *agentWorkRun, at time.Time, scope *agentWorkIntent) error {
			if work.current == nil {
				return errHarnessPlanMove
			}
			rank.WorkRevision = work.revision
			// an id the plan lacks is not kept
			rank.Steps = slices.DeleteFunc(rank.Steps, func(id string) bool {
				return !slices.ContainsFunc(work.current.steps, func(row agentWorkStepState) bool { return row.step.Id == id && harnessPendingLater(row) })
			})
			return work.applyPlanRank(*rank, at, scope)
		},
	})
	if err != nil && !errors.Is(err, errHarnessPlanMove) && ctx.Err() == nil {
		self.harness.log.Warningf("[harness]a mentor's order was not recorded: %v", err)
	}
}

// Called only on an isolated staged copy or during replay, as applyPlanMove is.
func (self *agentWorkRun) applyPlanRank(rank harnessPlanRank, at time.Time, scope *agentWorkIntent) error {
	goal := self.current
	if goal == nil || goal.openEnded || goal.moved || goal.intent == nil || rank.WorkRevision == 0 || rank.WorkRevision != self.revision {
		return errHarnessPlanMove
	}
	position := func(row agentWorkStepState) int {
		if !harnessPendingLater(row) {
			return -1
		}
		return slices.Index(rank.Steps, row.step.Id)
	}
	steps := harnessRanked(goal.steps, position)
	plan := AgentWorkPlan{Goal: goal.goal}
	var order []agentWorkLaterItem
	changed := false
	for i, row := range steps {
		plan.Steps = append(plan.Steps, row.step)
		changed = changed || row.step.Id != goal.steps[i].step.Id
		if position(row) >= 0 {
			// an item names its step by title or by id
			order = append(order, agentWorkLaterItem{Text: row.step.Title}, agentWorkLaterItem{Text: row.step.Id})
		}
	}
	if !changed {
		return errHarnessPlanMove
	}
	if _, err := plan.Graph(); err != nil {
		return errHarnessPlanMove
	}
	intent := goal.intent.clone()
	intent.Later = harnessRankLater(intent.Later, order)
	if scope != nil {
		scope.Later = harnessRankLater(scope.Later, order)
	}
	if at.Before(self.observedAt) {
		at = self.observedAt
	}
	goal.steps, goal.intent, goal.updatedAt, goal.ranked = steps, intent, at, true
	self.observedAt = at
	self.revision++
	return nil
}
