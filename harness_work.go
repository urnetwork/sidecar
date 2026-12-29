//go:build !ios_extension && !sidecar_http

// Publishes a native run's work reports after the existing session journal accepts
// the tool receipt. Views see a bounded latest update, while item pages are scoped
// to a live run or to the same run's encrypted session history.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"
)

// The reported goal and its progress for this person's views.
type AgentWorkSnapshot = agentWorkSnapshot

// The filter and cursor for a step's item list.
type HarnessWorkItemQuery = agentWorkItemQuery

// The matching items in this page, with tallies for the whole step.
type HarnessWorkItemPage = agentWorkItemPage

// An accepted report's content-free receipt in the existing tool result node.
type harnessWorkReceipt struct {
	// How many minutes the forecast missed the deadline by when this report
	// cut steps from the first pass.
	Behind     int                   `json:"behind,omitempty"`
	ItemClocks []HarnessItemDeadline `json:"item_clocks,omitempty"`
	Revision   uint64                `json:"revision"`
	Reported   time.Time             `json:"reported,omitzero"`
}

// A successful work receipt can have been withheld or lost with its session context.
var ErrHarnessWorkHistory = errors.New("the run's work history is incomplete")

// Work's effective settings, shared by event, status, replay and item views.
func (self *Harness) workSettings() *AgentWorkSettings {
	if self.settings.Work == nil {
		return DefaultAgentWorkSettings()
	}
	return self.settings.Work
}

// Whether this name is a native work-reporting tool.
func harnessWorkToolName(name string) bool {
	return name == AgentToolWorkPlan || name == AgentToolWorkItems
}

// Copies only the mutable parts this report can change. The original's write lock
// serializes staging against other reports, while readers keep seeing committed work.
func (self *HarnessRun) stageWorkWithLock(call *HarnessPiToolCall, settings *AgentWorkSettings) *HarnessRun {
	var step struct {
		Id string `json:"step"`
	}
	if call.Name == AgentToolWorkItems && len(call.Arguments) <= settings.ToolArgumentByteCount {
		_ = json.Unmarshal(call.workArguments(settings), &step)
	}
	staged := &HarnessRun{runId: self.runId, agentId: self.agentId, runs: self.runs}
	work, next := &self.work, &staged.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	next.revision, next.observedAt = work.revision, work.observedAt
	if work.current != nil {
		goal := *work.current
		goal.steps = slices.Clone(goal.steps)
		goal.retiredIdFinishes = maps.Clone(goal.retiredIdFinishes)
		goal.recentIdDoneTimes = maps.Clone(goal.recentIdDoneTimes)
		for i := range goal.steps {
			if current := &goal.steps[i]; current.step.Id == step.Id && current.items != nil {
				items := *current.items
				items.idItems = maps.Clone(items.idItems)
				items.clocks = maps.Clone(items.clocks)
				current.items = &items
				break
			}
		}
		next.current = &goal
	}
	key := sha256.Sum256([]byte(call.Id))
	if existing, ok := work.keyCalls[key]; ok {
		next.keyCalls = map[[sha256.Size]byte]agentWorkAppliedCall{key: existing}
	}
	return staged
}

// Makes a journaled report visible. A view may have aged the source while the
// receipt was being written, so retain its later observed time.
func (self *agentWorkRun) commitWorkWithLock(next *agentWorkRun, settings *AgentWorkSettings) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if next.revision == self.revision {
		return false
	}
	self.revision, self.current = next.revision, next.current
	if self.observedAt.Before(next.observedAt) {
		self.observedAt = next.observedAt
	}
	if self.current != nil {
		self.current.expireWithLock(self.observedAt.Add(-settings.FinishedStepWindow))
	}
	self.earlierGoals = append(self.earlierGoals, next.earlierGoals...)
	if self.keyCalls == nil {
		self.keyCalls = next.keyCalls
	} else {
		maps.Copy(self.keyCalls, next.keyCalls)
	}
	return true
}

// Runs a native work call with its ordinary journaled tool result as the commit.
// Other tools retain their existing result path, including parallel read calls.
func (self *harnessAgent) runWorkCall(ctx context.Context, call *HarnessPiToolCall, settings *AgentWorkSettings, emitEnd func(*harnessCallResult), settleMeter func() *HarnessTurnMeter) (*HarnessPiMessage, error) {
	work := &self.run.work
	key := self.run.Id().String()
	testHookBarrier("harness_work.write.before", key)
	var result *harnessCallResult
	var changed bool
	var previous *AgentWorkPlan
	var behind int
	items, checked := self.checkItemUpdate(ctx, call, settings)
	admission := self.admitLaterSteps(ctx, call, settings)
	message, err := func() (*HarnessPiMessage, error) {
		work.writeLock.Lock()
		defer work.writeLock.Unlock()
		staged := self.run.stageWorkWithLock(call, settings)
		result = self.runCall(ctx, staged, call)
		if !result.isError && call.Name == AgentToolWorkPlan {
			previous, _ = work.deadlinePlan()
			if err := cmp.Or(admission, self.checkDeadlinePlan(&staged.work)); err != nil {
				result.text, result.isError, result.details = err.Error(), true, nil
			} else if len(staged.work.newCuts(previous)) > 0 {
				// The committed plan still holds the steps this report cuts.
				behind = self.deadlineFit(self.harness.clock.Now()).BehindMinutes
				staged.work.markCuts(behind)
			}
			if !result.isError {
				result.text += self.firstPlanNote(&staged.work)
			}
		}
		var clocks []HarnessItemDeadline
		if !result.isError && items != nil && staged.work.revision != work.revision {
			var err error
			clocks, err = self.itemClocks(items, &staged.work, checked)
			if err != nil {
				result.text, result.isError, result.details = err.Error(), true, nil
			} else if err := staged.work.applyItemClocks(items, clocks); err != nil {
				return nil, err
			}
		}
		if !result.isError {
			receipt := &harnessWorkReceipt{}
			if err := json.Unmarshal(result.details, receipt); err != nil {
				return nil, ErrHarnessRunInvalid
			}
			if receipt.Revision == staged.work.revision {
				receipt.Reported = staged.work.observedAt
				receipt.ItemClocks = clocks
				receipt.Behind = behind
			}
			encoded, err := json.Marshal(receipt)
			if err != nil {
				return nil, ErrHarnessRunInvalid
			}
			result.details = encoded
		}
		message, err := self.journalToolResult(ctx, result, settleMeter)
		if err == nil && !result.isError {
			changed = work.commitWorkWithLock(&staged.work, settings)
			if changed {
				at := self.harness.clock.Now()
				update := self.run.workUpdate(at, settings)
				entry := self.workEntryAgent()
				entry.workActivity.observePlan(self.id, self == entry, update, at, false)
			}
		}
		return message, err
	}()
	testHookBarrier("harness_work.write.after", key)
	if err != nil {
		result.isError, result.details = true, nil
		result.text = "The work report did not journal."
		emitEnd(result)
		return nil, err
	}
	emitEnd(result)
	self.emitToolResult(message)
	if changed {
		if call.Name == AgentToolWorkPlan {
			self.planCuts(previous)
			if err := self.observeDeadlineSteps(ctx); err != nil {
				return nil, err
			}
			self.acceptDeadlinePlan(self.harness.clock.Now())
			if err := self.journalDeadlines(ctx); err != nil {
				return nil, err
			}
		}
		if self.harness.threads != nil && call.Name == AgentToolWorkPlan {
			self.threadCheck.planAsks(work, settings)
		}
		self.workChanged()
	}
	return message, nil
}

// Reads one consistent event payload, retaining a revision after a goal is cleared.
// Item text is available through the run's page interface.
func (self *HarnessRun) workUpdate(now time.Time, settings *AgentWorkSettings) *HarnessWorkUpdate {
	work := &self.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	if work.revision == 0 {
		return nil
	}
	update := &HarnessWorkUpdate{RunId: self.Id(), Revision: work.revision}
	if work.current != nil {
		if work.observedAt.Before(now) {
			work.observedAt = now.UTC()
		}
		update.Work = work.current.snapshotWithLock(work.revision, work.observedAt, settings.FinishedStepWindow, 0)
	}
	return update
}

// The local run named by the view. A stale agent or run id never selects another plan.
func (self *Harness) workAgent(agentId Id, runId Id) (*harnessAgent, error) {
	agent, ok := self.agentOf(agentId)
	if !ok || agent.isClosed() || agent.Run().Id() != runId {
		return nil, ErrHarnessAgentUnknown
	}
	return agent, nil
}

// Returns the current plan and its numeric projection, including for a view
// that first opens after the report. An unreported run has no work state.
func (self *Harness) WorkState(agentId Id, runId Id) (*HarnessWorkUpdate, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	at := self.clock.Now()
	update := agent.run.workUpdate(at, self.workSettings())
	if update != nil {
		update.ProgressRevision = agent.projectWorkSnapshot(update.Work, at)
	}
	return update, nil
}

// Registers a local run view before reading its current work revision. A
// report before registration is in the snapshot, and later reports can reach
// the listener. Compare accepted plan revisions first, then progress revisions
// for the same plan and sample times within the same cursor. A fresh initial
// snapshot starts a new subscription's ordering.
func (self *Harness) SubscribeWork(agentId Id, runId Id, listener func(*HarnessEvent)) (*HarnessWorkUpdate, func(), error) {
	if listener == nil {
		return nil, nil, ErrHarnessSpecInvalid
	}
	agentText := agentId.String()
	unsubscribe := self.Subscribe(func(event *HarnessEvent) {
		if event.Type == HarnessEventWorkUpdate && event.Agent == agentText {
			if update := event.WorkUpdate(); update != nil && update.RunId == runId {
				listener(event)
			}
		}
	})
	testHookBarrier("harness.work_subscribe.registered", runId.String())
	state, err := self.WorkState(agentId, runId)
	if err != nil {
		unsubscribe()
		return nil, nil, err
	}
	return state, unsubscribe, nil
}

// Reads an item page for the person's local view of a live run.
func (self *Harness) WorkItems(agentId Id, runId Id, query HarnessWorkItemQuery) (*HarnessWorkItemPage, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	return agent.run.workItemPage(query, self.clock.Now(), self.workSettings())
}

// Pages earlier goals in the person's live run view. Before is the preceding
// page's last goal revision, or zero for the first page.
func (self *Harness) EarlierWorkGoals(agentId Id, runId Id, before uint64) ([]*AgentWorkSnapshot, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	return agent.run.work.history(before, self.workSettings()), nil
}

// Delivers at most one update per interval for an agent. The newest pending
// update replaces the previous one and the timer also publishes a final clear.
type harnessWorkEvents struct {
	stateLock sync.Mutex
	latest    uint64
	// the last that made an event, before latest where nothing watched at the change
	told    uint64
	next    time.Time
	pending *HarnessWorkUpdate
	active  chan struct{}
}

// An accepted report can change or clear the plan.
func (self *harnessAgent) workChanged() {
	self.publishWork(true)
}

// A lifecycle or attention change publishes progress for an existing plan.
func (self *harnessAgent) workProgressChanged() {
	self.publishWork(false)
}

// Tells the plan as it is to a view that began to watch the agent by its events alone, where no event did: a plan that
// changed with nothing watching, or that the run was opened again with. To be called once the view watches. A change at the
// same moment is read here, or finds the view and tells it after this: the serial keeps the order, and no change is told
// twice.
func (self *harnessAgent) tellWork() {
	at := self.harness.clock.Now()
	if update := self.run.workUpdate(at, self.harness.workSettings()); update != nil {
		self.offerWork(update, at)
	}
}

// Offers the current revision to the existing bounded work event stream.
func (self *harnessAgent) publishWork(allowClear bool) {
	at := self.harness.clock.Now()
	update := self.run.workUpdate(at, self.harness.workSettings())
	if update == nil || update.Work == nil && !allowClear {
		return
	}
	agentsHarnessTurnHook.noteWork(self)
	self.offerWork(update, at)
}

// Offers update to the agent's work events, numbered as the agent of the work entry knows its plan.
func (self *harnessAgent) offerWork(update *HarnessWorkUpdate, at time.Time) {
	entry := self.workEntryAgent()
	serial := entry.workActivity.observePlan(self.id, self == entry, update, at, false)
	if update.Work != nil {
		update.ProgressRevision = serial
	}
	interval := max(self.harness.settings.WorkUpdateMinInterval, DefaultHarnessSettings().WorkUpdateMinInterval)
	self.workEvents.offer(update, serial, self.workObserved(), self.harness.clock, interval, self.emitWorkUpdate)
}

// Refreshes the ETA at delivery only while the selected plan and cursor still
// describe that sample. An accepted clear is itself a complete report.
func (self *harnessAgent) emitWorkUpdate(update *HarnessWorkUpdate) {
	if update.Work != nil && self.projectWorkSnapshot(update.Work, self.harness.clock.Now()) != update.ProgressRevision {
		return
	}
	self.emit(NewHarnessWorkUpdateEvent(update))
}

// Carries the numeric addendum on each copy held by a person's work view.
func (self *harnessAgent) projectWorkSnapshot(snapshot *agentWorkSnapshot, at time.Time) uint64 {
	if snapshot == nil {
		return 0
	}
	progress, publication := self.workProgress(snapshot, at)
	snapshot.Progress = &progress
	return publication
}

// Primes the estimator from the recovered counts before the agent is visible.
func (self *harnessAgent) restoreWorkProgress() {
	at := self.harness.clock.Now()
	if update := self.run.workUpdate(at, self.harness.workSettings()); update != nil {
		entry := self.workEntryAgent()
		entry.workActivity.observePlan(self.id, self == entry, update, at, true)
	}
}

// A view attaching later reads current state through the subscription handoff.
func (self *harnessAgent) workObserved() bool {
	harness := self.harness
	if harness.observer != nil || harness.subscribers.hasListeners() {
		return true
	}
	if view := harness.view.Load(); view != nil && view.watches(self.id) {
		return true
	}
	for agent := self; agent != nil; agent = agent.parent {
		if agent.subscribers.hasListeners() {
			return true
		}
	}
	return false
}

// Gives this agent's latest revision to the existing publication or starts one.
func (self *harnessWorkEvents) offer(update *HarnessWorkUpdate, serial uint64, observed bool, clock Clock, interval time.Duration, emit func(*HarnessWorkUpdate)) {
	self.stateLock.Lock()
	if serial <= self.told || serial < self.latest {
		self.stateLock.Unlock()
		return
	}
	self.latest = serial
	if !observed && self.active == nil {
		self.stateLock.Unlock()
		return
	}
	self.told = serial
	self.pending = update
	if self.active != nil {
		self.stateLock.Unlock()
		return
	}
	self.active = make(chan struct{})
	next := self.next
	self.stateLock.Unlock()
	self.schedule(next, clock, interval, emit)
}

// Sends the newest pending payload when due, with no state lock across callbacks.
func (self *harnessWorkEvents) schedule(at time.Time, clock Clock, interval time.Duration, emit func(*HarnessWorkUpdate)) {
	deliver := func() {
		now := clock.Now()
		self.stateLock.Lock()
		update := self.pending
		self.pending, self.next = nil, now.Add(interval)
		self.stateLock.Unlock()
		emit(update)
		self.stateLock.Lock()
		if self.pending == nil {
			close(self.active)
			self.active = nil
			self.stateLock.Unlock()
			return
		}
		next := self.next
		self.stateLock.Unlock()
		self.schedule(next, clock, interval, emit)
	}
	if clock.Now().Before(at) {
		ClockAfterFuncAt(clock, at, deliver)
	} else {
		deliver()
	}
}

// Waits for an accepted trailing report before this agent's view log closes.
func (self *harnessWorkEvents) wait() {
	self.stateLock.Lock()
	active := self.active
	self.stateLock.Unlock()
	if active != nil {
		<-active
	}
}

// Reads successful native receipts using the arguments on their own assistant
// branch. The returned time is the selected goal's close, or zero for a live
// goal. Other tools, failed reports, and inherited context are ignored.
func (self *HarnessRun) replayWork(ctx context.Context, nodes []*HarnessJournalNode, goalRevision uint64, settings *AgentWorkSettings) (time.Time, error) {
	batches := map[string][]*HarnessPiToolCall{}
	for _, node := range nodes {
		if node == nil || node.RunId != self.Id() || node.Entry == nil {
			continue
		}
		entry := node.Entry
		if entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessPlanMoveEntry {
			var move HarnessPlanMove
			if node.AgentId == (Id{}) || self.agentId != (Id{}) && node.AgentId != self.agentId || node.Untrusted || node.untrustedAccounting || !entry.object.decode("data", &move) || self.work.applyPlanMove(move, entry.Timestamp(), nil) != nil {
				return time.Time{}, ErrHarnessWorkHistory
			}
			continue
		}
		if entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessPlanRankEntry {
			var rank harnessPlanRank
			if node.AgentId == (Id{}) || self.agentId != (Id{}) && node.AgentId != self.agentId || node.Untrusted || node.untrustedAccounting || !entry.object.decode("data", &rank) || self.work.applyPlanRank(rank, entry.Timestamp(), nil) != nil {
				return time.Time{}, ErrHarnessWorkHistory
			}
			continue
		}
		if entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessProgramWorkEntry {
			if err := self.replayProgramWork(ctx, entry, settings); err != nil {
				return time.Time{}, err
			}
			continue
		}
		if entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessStepEntry {
			receipt := &harnessStepReceipt{}
			if !entry.object.decode("data", receipt) || self.work.applyStep(receipt, entry.Timestamp()) != nil {
				return time.Time{}, ErrHarnessWorkHistory
			}
			continue
		}
		message := entry.Message()
		if message == nil {
			continue
		}
		switch message.Role() {
		case HarnessPiRoleAssistant:
			calls, err := harnessRecordedToolCalls(message)
			if err != nil {
				return time.Time{}, ErrHarnessWorkHistory
			}
			batches[entry.Id()] = calls
		case HarnessPiRoleToolResult:
			parent, _ := entry.ParentId()
			calls := batches[parent]
			batches[entry.Id()] = calls
			name := message.ToolName()
			if message.IsError() || !harnessWorkToolName(name) {
				continue
			}
			receipt := &harnessWorkReceipt{}
			if err := json.Unmarshal(message.Details(), receipt); err != nil || receipt.Revision == 0 {
				return time.Time{}, ErrHarnessWorkHistory
			}
			callIndex := slices.IndexFunc(calls, func(call *HarnessPiToolCall) bool {
				return call.Name == name && call.Id == message.ToolCallId()
			})
			if callIndex < 0 {
				return time.Time{}, ErrHarnessWorkHistory
			}
			call := calls[callIndex]
			report, err := decodeAgentWorkUpdate(name, call.workArguments(settings), settings)
			if err != nil {
				return time.Time{}, ErrHarnessWorkHistory
			}
			reported := receipt.Reported
			if reported.IsZero() {
				reported = time.UnixMilli(message.TimestampMs()).UTC()
			}
			work := &self.work
			if goalRevision != 0 && work.current != nil && work.current.revision == goalRevision &&
				work.revision+1 == receipt.Revision && report.Items == nil &&
				(report.Plan == nil || report.Plan.Goal != work.current.goal) {
				if reported.Before(work.observedAt) {
					reported = work.observedAt
				}
				return reported, ctx.Err()
			}
			revision, err := work.apply(ctx, call.Id, report, reported, settings)
			if err != nil || revision != receipt.Revision || work.applyItemClocks(report.Items, receipt.ItemClocks) != nil {
				if ctx.Err() != nil {
					return time.Time{}, ctx.Err()
				}
				return time.Time{}, ErrHarnessWorkHistory
			}
			work.markCuts(receipt.Behind)
		}
	}
	if goalRevision != 0 && (self.work.current == nil || self.work.current.revision != goalRevision) {
		return time.Time{}, ErrHarnessWorkHistory
	}
	return time.Time{}, ctx.Err()
}
