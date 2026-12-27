//go:build !ios_extension && !sidecar_http

// A graph's child steps run under the same ceiling, model checks, budget
// and origin as agent_launch. Only the parent writes its work history.
// A child can complete before launch returns, or while the parent has a
// tool batch in flight. Its receipt travels with the queued answer (§34.8).

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

const harnessStepEntry = "ur_work_step"

// One execution of one named step. A launch identity prevents a late
// answer from finishing a replacement under the same goal and step id.
type harnessStepReceipt struct {
	Goal   uint64         `json:"goal"`
	Step   string         `json:"step"`
	Launch string         `json:"launch"`
	State  AgentWorkState `json:"state"`
	// The step's files its child was refused and did not write after that, for a parent opened again after a restart.
	Refused []string `json:"refused,omitempty"`
}

// Give the parent a detached terminal receipt for this execution.
func (self *harnessStepReceipt) finish(state AgentWorkState) *harnessStepReceipt {
	if self == nil {
		return nil
	}
	finished := *self
	finished.State = state
	return &finished
}

// Match against live state and against exactly the same state in replay.
func (self *agentWorkRun) stepWithLock(receipt *harnessStepReceipt) *agentWorkStepState {
	if self.current == nil || self.current.revision != receipt.Goal || receipt.Launch == "" {
		return nil
	}
	for i := range self.current.steps {
		item := &self.current.steps[i]
		if item.step.Id != receipt.Step || item.step.Agent == nil {
			continue
		}
		switch receipt.State {
		case AgentWorkDoing:
			if item.step.State == AgentWorkTodo && item.launch == "" {
				return item
			}
		case AgentWorkDone, AgentWorkFailed:
			if item.step.State == AgentWorkDoing && item.launch == receipt.Launch {
				return item
			}
		}
	}
	return nil
}

// Whether the step still waits for this launch, and not for one of a plan
// that replaced it.
func (self *agentWorkRun) awaitsStep(receipt *harnessStepReceipt) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stepWithLock(receipt.finish(AgentWorkDone)) != nil
}

// A receipt commits only once its encrypted entry is durable. Reopening
// reads the launch and its end as state and never launches it a second time.
func (self *agentWorkRun) applyStep(receipt *harnessStepReceipt, at time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	item := self.stepWithLock(receipt)
	if item == nil {
		return ErrHarnessWorkHistory
	}
	if at.Before(self.observedAt) {
		at = self.observedAt
	}
	self.observedAt = at
	self.current.updatedAt = at
	self.revision += 1
	item.step.State = receipt.State
	if receipt.State == AgentWorkDoing {
		item.launch = receipt.Launch
	} else {
		item.launch = ""
		item.finishedAt = at
	}
	return nil
}

// A superseded child still has an answer, but no longer owns a step.
func (self *harnessAgent) recordStep(ctx context.Context, receipt *harnessStepReceipt) error {
	if receipt == nil {
		return nil
	}
	self.delivery.endLaterItem(receipt)
	work := &self.run.work
	work.writeLock.Lock()
	defer work.writeLock.Unlock()
	work.stateLock.Lock()
	live := work.stepWithLock(receipt) != nil
	work.stateLock.Unlock()
	if !live {
		return nil
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, self.harness.clock.Now(), harnessStepEntry, data)
	if err := self.journalWith(ctx, entry, nil, false, ""); err != nil {
		return err
	}
	if err := work.applyStep(receipt, entry.Timestamp()); err != nil {
		return err
	}
	if err := self.observeDeadlineSteps(ctx); err != nil {
		return err
	}
	self.acceptDeadlinePlan(self.harness.clock.Now())
	self.workChanged()
	return nil
}

// Snapshot under the work lock. The caller owns the parent turn and
// releases that lock before any activity that could wait on a child. In a
// weak harness the steps keep the plan's own order, later ones included:
// the model ordered them, and canStartStep holds back only what is past
// the first pass's due point (§42.14).
func (self *agentWorkRun) readyChildren(weak bool) (uint64, []AgentWorkStep) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current == nil {
		return 0, nil
	}
	plan := AgentWorkPlan{}
	waiting, first := false, false
	for _, item := range self.current.steps {
		step := item.step
		plan.Steps = append(plan.Steps, step)
		waiting = waiting || step.Agent != nil && step.State == AgentWorkTodo
		first = first || step.Pass != AgentWorkLater && !step.State.finished()
	}
	if !waiting {
		return 0, nil
	}
	graph, err := plan.Graph()
	if err != nil {
		return 0, nil
	}
	var ready []AgentWorkStep
	for _, step := range plan.Steps {
		if step.Agent != nil && slices.Contains(graph.Ready, step.Id) && (weak || !(first && step.Pass == AgentWorkLater)) {
			ready = append(ready, step)
		}
	}
	if weak {
		return self.current.revision, ready
	}
	slices.SortStableFunc(ready, func(left, right AgentWorkStep) int {
		a, b := slices.Contains(graph.CriticalPath, left.Id), slices.Contains(graph.CriticalPath, right.Id)
		switch {
		case a == b:
			return 0
		case a:
			return -1
		default:
			return 1
		}
	})
	return self.current.revision, ready
}

// Launch the ready frontier on the owning turn. A declined launch blocks only its dependents.
func (self *harnessAgent) startReadySteps(ctx context.Context) error {
	// A new prompt can resume with a ready step from the previous plan.
	// Its launch stays read-only until the person accepts the current plan.
	if self.planning.required {
		return nil
	}
	// A guest's work starts no helper. The person's own steps wait for their next prompt, neither started nor failed.
	if self.worksForGuest() {
		return nil
	}
	// Work starts on a plan that fits (§35.11). The turn asked to cut an unfit
	// first draft answers before any child of the draft launches.
	self.deadline.lock.Lock()
	refitting := self.deadline.refitting
	self.deadline.lock.Unlock()
	if refitting {
		return nil
	}

	weak := self.weakHarness()
	goal, ready := self.run.work.readyChildren(weak)
	if self.harness.hostPool() != nil && !weak && len(ready) > 1 {
		if plan, _ := self.run.work.deadlinePlan(); plan != nil {
			if forecast, err := self.forecast(plan); err == nil {
				slices.SortStableFunc(ready, func(a, b AgentWorkStep) int {
					return slices.Index(forecast.Order, a.Id) - slices.Index(forecast.Order, b.Id)
				})
			}
		}
	}
	if !weak {
		// the skeleton first, each part in the order above
		slices.SortStableFunc(ready, func(a, b AgentWorkStep) int {
			switch {
			case a.Skeleton == b.Skeleton:
				return 0
			case a.Skeleton:
				return -1
			}
			return 1
		})
	}
	for _, step := range ready {
		now := self.harness.clock.Now()
		if self.canStartStep(step, self.deadlineSnapshot(now), now) != nil {
			continue
		}
		// each launch above changed the plan, so read it again
		if plan, _ := self.run.work.deadlinePlan(); self.checkSkeletonFirst(plan, step) != nil {
			continue
		}
		if self.offersLaterStep(step) || self.holdsLaterStep(step) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		receipt := &harnessStepReceipt{Goal: goal, Step: step.Id, Launch: NewHarnessPiEntryId(), State: AgentWorkDoing}
		if err := self.recordStep(ctx, receipt); err != nil {
			return err
		}
		err := self.launchWorkStep(ctx, receipt, step)
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := self.recordStep(ctx, receipt.finish(AgentWorkFailed)); err != nil {
			return err
		}
		// Do not let one refused launch stop its independent siblings.
		notice := fmt.Sprintf("Step %q could not start (%v). Its dependents are blocked.", step.Id, err)
		origin := HarnessRunOrigin(self.run.Id(), self.id, self.run.Tainted()).workOf(self)
		if err := self.deliverRunMessage(ctx, origin, notice); err != nil {
			return err
		}
	}
	return nil
}

// Require native launch authority before opening a child from a plan.
func (self *harnessAgent) launchWorkStep(ctx context.Context, receipt *harnessStepReceipt, step AgentWorkStep) error {
	self.stateLock.Lock()
	tool, spec, ok := self.toolSet.tool(HarnessToolAgentLaunch)
	self.stateLock.Unlock()
	native, nativeTool := tool.(*harnessAgentTool)
	if !ok || !nativeTool || native.harness != self.harness || !spec.BuiltIn || !slices.Contains(spec.Profiles, self.profile) {
		return ErrHarnessToolOutsideProfile
	}
	child := step.Agent
	specification := &HarnessLaunchSpec{
		Name: "step-" + receipt.Launch, Model: child.Model, Instructions: child.Instructions,
		AnswerSchema: slices.Clone(child.AnswerSchema),
		Tools:        slices.Clone(child.Tools), Workspace: child.Workspace, Paths: slices.Clone(step.Makes),
	}
	if self.separatesStep(step) {
		return self.launchLaterItem(ctx, receipt, step, specification)
	}
	place := self.newStepPlace(receipt, step, specification)
	if placed, err := self.placeStep(ctx, place); placed {
		return err
	}
	return self.startHere(ctx, place)
}

// Starts a step's child in this Harness, which its host's scheduler may
// still ask to move (harness_host_move.go).
func (self *harnessAgent) startHere(ctx context.Context, place *harnessStepPlace) error {
	spec := *place.spec
	spec.place = place
	_, err := self.harness.launchStep(ctx, self.id, &spec, place.receipt)
	return err
}

// Return only ids from the parent plan. Child instructions and authored
// titles cannot become instructions to the model through this reminder.
func (self *agentWorkRun) graphReminder() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current == nil {
		return ""
	}
	plan := AgentWorkPlan{}
	explicit, first := false, false
	for _, item := range self.current.steps {
		step := item.step
		plan.Steps = append(plan.Steps, step)
		explicit = explicit || step.Agent != nil || len(step.After) != 0 || step.Pass != "" || step.Skeleton
		first = first || step.Pass != AgentWorkLater && !step.State.finished()
	}
	if !explicit {
		return ""
	}
	graph, err := plan.Graph()
	if err != nil {
		return ""
	}
	// a ready child is started for the model, so it holds back nothing here
	starts := func(id string) bool {
		return slices.Contains(graph.Ready, id) &&
			slices.ContainsFunc(plan.Steps, func(step AgentWorkStep) bool { return step.Id == id && step.Agent != nil })
	}
	ready := []string{}
	for _, step := range plan.Steps {
		if step.Agent == nil && slices.Contains(graph.Ready, step.Id) && !(first && step.Pass == AgentWorkLater) &&
			len(slices.DeleteFunc(harnessSkeletonFirst(&plan, step), starts)) == 0 {
			ready = append(ready, step.Id)
		}
	}
	if len(ready) == 0 && len(graph.BlockedBy) == 0 {
		return ""
	}
	data, err := json.Marshal(struct {
		Ready   []string          `json:"ready"`
		Blocked map[string]string `json:"blocked_by,omitempty"`
	}{Ready: ready, Blocked: graph.BlockedBy})
	if err != nil {
		return ""
	}
	return "You can take ready plan steps together. Each blocked step names the prerequisite that failed, was skipped or is blocked. Step ids follow.\n" + string(data)
}

// Tell the strong harness when the set of independent steps changes.
// Commit the notice to the same journal branch before exposing it.
func (self *harnessAgent) deliverGraphReminder(ctx context.Context, messages *[]*HarnessPiMessage) {
	if self.weakHarness() {
		return
	}
	text := self.run.work.graphReminder()
	if text == "" || text == self.lastGraphReminder {
		self.lastGraphReminder = text
		return
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	now := self.harness.clock.Now()
	const kind = harnessGraphReminderCustomType
	entry := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, now, kind, text, false)
	untrusted := self.run.Tainted()
	if err := self.journalWith(ctx, entry, nil, untrusted, "work plan"); err != nil {
		self.harness.log.Warningf("[harness]a graph reminder was not journaled: %v", err)
		return
	}
	self.lastGraphReminder = text
	self.stateLock.Lock()
	self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)})
	self.stateLock.Unlock()
	self.emitDeliveredMessage(NewHarnessPiCustomMessage(kind, text, false, nil, now.UnixMilli()).journaledAs(entry, untrusted), messages)
}
