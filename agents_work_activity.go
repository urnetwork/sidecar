//go:build !ios_extension && !sidecar_http

// Tracks actual Harness work for one agent tree. Individual operations can wait
// while their siblings keep working. The run clock counts overlapping work once.

package sidecar

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"
)

// The reason a run is waiting for the person's attention.
type AgentWorkAttentionKind string

const (
	AgentWorkAttentionApproval       AgentWorkAttentionKind = "approval"
	AgentWorkAttentionQuestion       AgentWorkAttentionKind = "question"
	AgentWorkAttentionHarnessPrompt  AgentWorkAttentionKind = "harness_prompt"
	AgentWorkAttentionPlanLimit      AgentWorkAttentionKind = "plan_limit"
	AgentWorkAttentionPausedSchedule AgentWorkAttentionKind = "paused_schedule"
	// The person's model settings, which every model call waits for (harness_settings_confirm.go).
	AgentWorkAttentionSettings AgentWorkAttentionKind = "settings"
)

// A target the person's view can open. The contents of the request stay with
// the existing approval, question, prompt, limit or schedule.
type AgentWorkAttention struct {
	Kind AgentWorkAttentionKind `json:"kind"`
	Id   string                 `json:"id"`
	At   time.Time              `json:"at"`
}

// An authorized observation of an agent, from local execution, live attach or
// its latest status. ScopeRunId identifies the entry's run for this observation.
type AgentWorkMember struct {
	AgentId      Id
	RunId        Id
	ScopeRunId   Id
	DeviceId     Id
	Reachable    bool
	Running      bool
	RunningCount int
	Waits        []HarnessWaitRecord
	External     bool
	Busy         AgentState
	Activity     string
	LastActive   time.Time
	Attention    []AgentWorkAttention
	Progress     *AgentWorkProgress
	// What its run did so far, with that of its sub-agents, nil from a writer that says nothing of it.
	Counts *AgentWorkCounts
	// Authenticated status work for older native writers or a current fallback.
	Work *AgentWorkSnapshot
}

// A work view's four-state busy indicator and its independent human waits.
type AgentWorkActivity struct {
	RunningCount   int                 `json:"running_count,omitempty"`
	Waits          []HarnessWaitRecord `json:"waits,omitempty"`
	Busy           AgentState          `json:"busy"`
	Activity       string              `json:"activity,omitempty"`
	LastActive     time.Time           `json:"last_active,omitzero"`
	NeedsYou       int                 `json:"needs_you"`
	Oldest         *AgentWorkAttention `json:"oldest,omitempty"`
	DevicesOffline int                 `json:"devices_offline"`
	OfflineDevices []Id                `json:"offline_devices,omitempty"`
	// What the run did so far in plain numbers, nil from an older writer.
	Counts *AgentWorkCounts `json:"counts,omitempty"`
}

// A projection of the given run. Callers supply the run's authoritative entry
// agent and select the newest running run when displaying a program row.
type AgentWorkRunProjection struct {
	RunId Id `json:"run"`
	AgentWorkActivity
	Progress AgentWorkProgress `json:"progress"`
}

// Maps the agent status vocabulary to the four states used by work views.
func agentWorkBusyRank(state AgentState) int {
	switch state {
	case AgentStateWorking:
		return 3
	case AgentStateWaiting, AgentStateBlocked:
		return 2
	case AgentStateIdle:
		return 1
	default:
		return 0
	}
}

// Uses the busiest reachable agent and only the matching entry agent's plan.
// Run-level attention can include a paused schedule even when no agent exists.
func ProjectAgentWorkRun(runId Id, entryAgentId Id, members []AgentWorkMember, runAttention []AgentWorkAttention) AgentWorkRunProjection {
	view := AgentWorkRunProjection{RunId: runId, AgentWorkActivity: AgentWorkActivity{Busy: AgentStateOffline}}
	offlineDeviceIds, reachableDeviceIds := map[Id]bool{}, map[Id]bool{}
	runningAgentIds := map[Id]bool{}
	attention := agentWorkAttentionSet{}
	attention.add(runAttention)
	var busiest AgentWorkMember
	var entryProgress *AgentWorkProgress
	for _, member := range members {
		if runId != member.ScopeRunId || member.AgentId == (Id{}) {
			continue
		}
		attention.add(member.Attention)
		if view.LastActive.Before(member.LastActive) {
			view.LastActive = member.LastActive
		}
		if member.AgentId == entryAgentId && member.RunId == runId && !member.External {
			// the entry agent's counts have those of its sub-agents in them
			view.Counts = member.Counts.copy()
			entryProgress = member.Progress
			if entryProgress == nil && agentStatusWorkValid(member.Work, DefaultAgentWorkSettings()) {
				entryProgress = member.Work.Progress
				if entryProgress == nil {
					progress := agentWorkProgressOf(member.Work, 0)
					entryProgress = &progress
				}
			}
		}
		if !member.Reachable || member.Busy == AgentStateOffline {
			if member.DeviceId != (Id{}) {
				offlineDeviceIds[member.DeviceId] = true
			}
			continue
		}
		reachableDeviceIds[member.DeviceId] = true
		view.RunningCount += member.RunningCount
		view.Waits = append(view.Waits, member.Waits...)
		if member.Running {
			runningAgentIds[member.AgentId] = true
		}
		if agentWorkBusyRank(member.Busy) == 0 {
			member.Busy = AgentStateIdle
		}
		rank := agentWorkBusyRank(member.Busy) - agentWorkBusyRank(busiest.Busy)
		if 0 < rank || rank == 0 && (busiest.LastActive.Before(member.LastActive) ||
			busiest.LastActive.Equal(member.LastActive) && member.AgentId.String() < busiest.AgentId.String()) {
			busiest = member
		}
	}
	if len(members) == 0 && runId == (Id{}) {
		view.Busy = AgentStateIdle
	} else if busiest.AgentId != (Id{}) {
		view.Busy, view.Activity = busiest.Busy, busiest.Activity
		if view.Busy == AgentStateBlocked {
			view.Busy = AgentStateWaiting
		}
	}
	for id := range offlineDeviceIds {
		if !reachableDeviceIds[id] {
			view.OfflineDevices = append(view.OfflineDevices, id)
		}
	}
	slices.SortFunc(view.OfflineDevices, Id.Cmp)
	slices.SortFunc(view.Waits, compareHarnessWaits)
	view.DevicesOffline = len(view.OfflineDevices)
	view.NeedsYou, view.Oldest = len(attention), attention.oldest()
	if entryProgress != nil {
		view.Progress = entryProgress.copy()
	} else {
		view.Progress = agentWorkProgressOf(nil, 0)
	}
	if view.Progress.Kind == AgentWorkProgressNone && view.Progress.Ended == nil {
		view.Progress.Open = int64(len(runningAgentIds))
	}
	if 0 < view.NeedsYou {
		view.Progress.TimeLeftS = nil
	}
	return view
}

// Deduplicates a target shared by several agents using its earliest observation.
type agentWorkAttentionSet map[agentWorkAttentionKey]AgentWorkAttention

// A stable identity used to deduplicate the same outstanding action.
type agentWorkAttentionKey struct {
	kind AgentWorkAttentionKind
	id   string
}

// Keeps each target's first time, regardless of delivery order.
func (self agentWorkAttentionSet) add(actions []AgentWorkAttention) {
	for _, action := range actions {
		if action.Id == "" || action.Kind == "" {
			continue
		}
		key := agentWorkAttentionKey{kind: action.Kind, id: action.Id}
		if earlier, ok := self[key]; !ok || action.At.Before(earlier.At) {
			self[key] = action
		}
	}
}

// Picks a stable target even when several requests arrive at the same time.
func (self agentWorkAttentionSet) oldest() *AgentWorkAttention {
	var oldest *AgentWorkAttention
	for _, action := range self {
		if oldest == nil || action.At.Before(oldest.At) || action.At.Equal(oldest.At) &&
			(action.Kind < oldest.Kind || action.Kind == oldest.Kind && action.Id < oldest.Id) {
			oldest = &action
		}
	}
	return oldest
}

// The elapsed union of in-flight work, accumulated at transitions.
type agentWorkTime struct {
	total   time.Duration
	started time.Time
	active  int
}

// Adds time only when the last overlapping operation ends.
func (self *agentWorkTime) adjust(at time.Time, delta int) {
	if self.active == 0 {
		self.started = at
	}
	self.active += delta
	if self.active == 0 {
		self.total += at.Sub(self.started)
	}
}

// Includes work in progress at the view's sample time.
func (self agentWorkTime) duration(at time.Time) time.Duration {
	if self.active == 0 {
		return self.total
	}
	return self.total + at.Sub(self.started)
}

// State for one registered agent. All fields are owned by the tree lock.
type agentWorkActivityState struct {
	planWait string
	// why the agent's inbox messages wait, past a wake limit
	inboxWait string
	// why others wait for a turn the person drives (K-63), which a limit's reason goes before
	inboxHeld string
	running   bool
	queued    bool
	// parked calls whose answers will wake the agent
	parked     int
	lastActive time.Time
	clock      agentWorkTime
	operations map[*agentWorkOperationState]bool

	reportRevision uint64
	publication    uint64
	estimate       agentWorkEstimator
	pendingStop    string
	terminal       *agentWorkTerminal
}

// Scope for local observations that share a program run. External agents and
// reachability changes are read through ProjectAgentWorkRun.
type agentWorkActivity struct {
	stateLock     sync.Mutex
	observedAt    time.Time
	serial        uint64
	clock         agentWorkTime
	parallel      harnessParallelClock
	agentIdStates map[Id]*agentWorkActivityState
}

// Finds or registers an agent's measurement state.
func (self *agentWorkActivity) stateWithLock(agentId Id) *agentWorkActivityState {
	if self.agentIdStates == nil {
		self.agentIdStates = map[Id]*agentWorkActivityState{}
	}
	state := self.agentIdStates[agentId]
	if state == nil {
		state = &agentWorkActivityState{operations: map[*agentWorkOperationState]bool{}}
		self.agentIdStates[agentId] = state
	}
	return state
}

// A clock change never takes back a measured period.
func (self *agentWorkActivity) observeWithLock(at time.Time) time.Time {
	if self.observedAt.Before(at) {
		self.observedAt = at
	}
	return self.observedAt
}

// Tracks queued or between-call work, and clears the run's active flag at settle.
func (self *agentWorkActivity) setRunning(agentId Id, running bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.stateWithLock(agentId)
	state.running = running
	if running {
		state.planWait = ""
	}
}

// Records steering and follow-up queues without reading their contents.
func (self *agentWorkActivity) setQueued(agentId Id, queued bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stateWithLock(agentId).queued = queued
}

// Counts the agent's parked calls. One that leaves after its agent registers nothing anew.
func (self *agentWorkActivity) addParked(agentId Id, delta int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if delta < 0 && self.agentIdStates[agentId] == nil {
		return
	}
	state := self.stateWithLock(agentId)
	state.parked = max(0, state.parked+delta)
}

// An actual invocation, with independent nested waits while it is blocked.
type agentWorkOperationState struct {
	label       string
	tool        bool
	serial      uint64
	waitOnly    bool
	waitActions map[*agentWorkWait]bool
}

// A particular wait within an invocation, with an optional human-action target.
type agentWorkWait struct {
	label        string
	serial       uint64
	attention    *AgentWorkAttention
	entryAgentId Id
}

// A handle used by the exact model or tool invocation. All changes go through
// the owning tracker and stop when the invocation finishes.
type agentWorkOperation struct {
	activity         *agentWorkActivity
	agentId          Id
	clock            Clock
	state            *agentWorkOperationState
	changed          func()
	attentionChanged func()
}

// Starts measuring when an invocation is actually entered, not when announced.
func (self *agentWorkActivity) begin(agentId Id, clock Clock, label string, waitOnly bool, changed func()) *agentWorkOperation {
	return self.beginOperation(agentId, clock, label, waitOnly, false, changed)
}

// A tool contributes work only between slot admission and completion, less
// any interval in which it waits for an answer.
func (self *agentWorkActivity) beginOperation(agentId Id, clock Clock, label string, waitOnly, tool bool, changed func()) *agentWorkOperation {
	now := clock.Now()
	self.stateLock.Lock()
	at := self.observeWithLock(now)
	state := self.stateWithLock(agentId)
	self.serial++
	operation := &agentWorkOperationState{label: label, serial: self.serial, waitOnly: waitOnly, tool: tool}
	state.operations[operation] = true
	if !waitOnly {
		self.adjustWithLock(state, at, 1, operation.tool)
	}
	self.stateLock.Unlock()
	handle := &agentWorkOperation{activity: self, agentId: agentId, clock: clock, state: operation, changed: changed}
	handle.notify()
	return handle
}

// Applies a clock change to the agent and the whole run.
func (self *agentWorkActivity) adjustWithLock(state *agentWorkActivityState, at time.Time, delta int, tool bool) {
	self.parallel.advance(at, self.clock.active)
	if tool {
		self.parallel.tools.adjust(at, delta)
	}
	state.clock.adjust(at, delta)
	self.clock.adjust(at, delta)
	state.lastActive = at
}

// Publishes changes outside the measurement lock.
func (self *agentWorkOperation) notify() {
	if self.changed != nil {
		self.changed()
	}
}

// Orders attention changes on the agent's own and the entry's measured views.
func (self *agentWorkOperation) advanceAttentionWithLock(state *agentWorkActivityState, wait *agentWorkWait) bool {
	if wait.attention == nil {
		return false
	}
	changed := state.terminal == nil
	if changed {
		state.publication++
	}
	if entry := self.activity.agentIdStates[wait.entryAgentId]; entry != nil && entry != state && entry.terminal == nil {
		entry.publication++
		changed = true
	}
	return changed
}

// Refreshes the work event after a change in the waiting actions.
func (self *agentWorkOperation) notifyAttention(changed bool) {
	if changed && self.attentionChanged != nil {
		self.attentionChanged()
	}
}

// Finishes the invocation. Repeated finishes and late wait releases are harmless.
func (self *agentWorkOperation) finish() {
	activity := self.activity
	activity.stateLock.Lock()
	state := activity.agentIdStates[self.agentId]
	if state == nil || !state.operations[self.state] {
		activity.stateLock.Unlock()
		return
	}
	delete(state.operations, self.state)
	changed := false
	for wait := range self.state.waitActions {
		if self.advanceAttentionWithLock(state, wait) {
			changed = true
		}
	}
	if !self.state.waitOnly && len(self.state.waitActions) == 0 {
		activity.adjustWithLock(state, activity.observeWithLock(self.clock.Now()), -1, self.state.tool)
	}
	activity.stateLock.Unlock()
	self.notify()
	self.notifyAttention(changed)
}

// Marks a blocked invocation without hiding other in-flight work by its agent.
func (self *agentWorkOperation) wait(label string, attention *AgentWorkAttention, entryAgentId Id) func() {
	activity := self.activity
	activity.stateLock.Lock()
	state := activity.agentIdStates[self.agentId]
	if state == nil || !state.operations[self.state] {
		activity.stateLock.Unlock()
		return func() {}
	}
	at := activity.observeWithLock(self.clock.Now())
	if !self.state.waitOnly && len(self.state.waitActions) == 0 {
		activity.adjustWithLock(state, at, -1, self.state.tool)
	}
	if attention != nil {
		copy := *attention
		if copy.At.IsZero() {
			copy.At = at.UTC()
		}
		attention = &copy
	}
	activity.serial++
	wait := &agentWorkWait{label: label, attention: attention, serial: activity.serial, entryAgentId: entryAgentId}
	if self.state.waitActions == nil {
		self.state.waitActions = map[*agentWorkWait]bool{}
	}
	self.state.waitActions[wait] = true
	changed := self.advanceAttentionWithLock(state, wait)
	activity.stateLock.Unlock()
	self.notify()
	self.notifyAttention(changed)

	return func() {
		activity.stateLock.Lock()
		state := activity.agentIdStates[self.agentId]
		if state == nil || !state.operations[self.state] || !self.state.waitActions[wait] {
			activity.stateLock.Unlock()
			return
		}
		delete(self.state.waitActions, wait)
		changed := self.advanceAttentionWithLock(state, wait)
		if !self.state.waitOnly && len(self.state.waitActions) == 0 {
			activity.adjustWithLock(state, activity.observeWithLock(self.clock.Now()), 1, self.state.tool)
		}
		activity.stateLock.Unlock()
		self.notify()
		self.notifyAttention(changed)
	}
}

// Reads the agent's observed state and both of its working clocks. Waiting
// labels cannot mask an overlapping active model or tool.
func (self *agentWorkActivity) member(agentId Id, at time.Time) (AgentWorkMember, time.Duration, time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at = self.observeWithLock(at)
	member := AgentWorkMember{AgentId: agentId, Reachable: true, Busy: AgentStateIdle}
	state := self.agentIdStates[agentId]
	if state == nil {
		return member, 0, self.clock.duration(at)
	}
	member.Running, member.LastActive = state.running, state.lastActive.UTC()
	if state.planWait != "" {
		member.Busy = AgentStateWaiting
		member.Activity = state.planWait
	} else if !state.running && !state.queued {
		// it stays idle: only its messages wait
		member.Activity = cmp.Or(state.inboxWait, state.inboxHeld)
	}
	member.RunningCount = state.clock.active
	if state.running || state.queued || 0 < len(state.operations) {
		member.Busy = AgentStateWaiting
	}
	if 0 < state.clock.active {
		member.Busy, member.LastActive = AgentStateWorking, at.UTC()
	}
	var current uint64
	for operation := range state.operations {
		operationIsWorking := !operation.waitOnly && len(operation.waitActions) == 0
		if operationIsWorking == (member.Busy == AgentStateWorking) && current < operation.serial {
			member.Activity, current = operation.label, operation.serial
		}
		for wait := range operation.waitActions {
			if member.Busy == AgentStateWaiting && current < wait.serial {
				member.Activity, current = wait.label, wait.serial
			}
			if wait.attention != nil {
				member.Attention = append(member.Attention, *wait.attention)
			}
		}
	}
	return member, state.clock.duration(at), self.clock.duration(at)
}

// The native context establishes which run's operation actually entered a tool
// or wait. The tool name and its arguments cannot supply that identity.
type harnessWorkContextKey struct{}

// The current native run and, within a tool, its independent activity handle.
type harnessWorkContext struct {
	agent     *harnessAgent
	operation *agentWorkOperation
}

// Binds a new prompt's derived operations to its native agent.
func (self *harnessAgent) workContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, harnessWorkContextKey{}, &harnessWorkContext{agent: self})
}

// Only the native agent's matching run can contribute activity or attention.
func harnessWorkContextOf(ctx context.Context, runId, agentId Id) *harnessWorkContext {
	native, ok := ctx.Value(harnessWorkContextKey{}).(*harnessWorkContext)
	if !ok || native.agent.id != agentId || native.agent.run.Id() != runId {
		return nil
	}
	return native
}

// A native program's entry agent owns the measurements shared with its children.
func (self *harnessAgent) workEntryAgent() *harnessAgent {
	entry := self
	for entry.parent != nil {
		entry = entry.parent
	}
	return entry
}

// Starts working or a wait at its actual boundary, and refreshes the existing
// native status writer after a state change.
func (self *harnessAgent) beginWorkOperation(label string, waitOnly bool) *agentWorkOperation {
	entry := self.workEntryAgent()
	operation := entry.workActivity.begin(self.id, self.harness.clock, label, waitOnly, self.workActivityChanged)
	operation.attentionChanged = self.workAttentionChanged
	return operation
}

// Makes ETA suppression visible on the agent and on its entry's shared plan.
func (self *harnessAgent) workAttentionChanged() {
	self.workProgressChanged()
	if entry := self.workEntryAgent(); entry != self && !entry.isClosed() {
		entry.workProgressChanged()
	}
}

// The following reads would be wrong if a tool's queued announcement counted as
// work. This wrapper is entered only after the actual invocation is admitted.
func harnessObserveToolWork(ctx context.Context, call *HarnessCall) (context.Context, func()) {
	if call.run == nil {
		return ctx, func() {}
	}
	native := harnessWorkContextOf(ctx, call.run.Id(), call.run.AgentId())
	if native == nil {
		return ctx, func() {}
	}
	label, waitOnly := "running "+call.toolName, false
	switch call.toolName {
	case HarnessToolAgentWait:
		label, waitOnly = "waiting for another agent", true
	case HarnessToolJobWait:
		label, waitOnly = "waiting for a job", true
	case "harness_run_wait":
		label, waitOnly = "waiting for a harness run", true
	}
	agent := native.agent
	operation := agent.workEntryAgent().workActivity.beginOperation(agent.id, agent.harness.clock, label, waitOnly, true, agent.workActivityChanged)
	operation.attentionChanged = agent.workAttentionChanged
	observed := &harnessWorkContext{agent: native.agent, operation: operation}
	return context.WithValue(ctx, harnessWorkContextKey{}, observed), operation.finish
}

// A question asks one agent or tool to wait. Other tools and sibling agents
// keep their activity, while the waiting target is visible independently.
func harnessObserveWorkWait(ctx context.Context, runId, agentId Id, label string, kind AgentWorkAttentionKind, targetId string) func() {
	native := harnessWorkContextOf(ctx, runId, agentId)
	if native == nil {
		return func() {}
	}
	attention := &AgentWorkAttention{Kind: kind, Id: targetId}
	entryId := native.agent.workEntryAgent().id
	answered := func() {}
	if kind == AgentWorkAttentionApproval {
		answered = native.agent.run.runCounts().waits(targetId)
	}
	if native.operation != nil {
		resume := native.operation.wait(label, attention, entryId)
		return func() {
			answered()
			resume()
		}
	}
	wait := native.agent.beginWorkOperation(label, true)
	wait.wait(label, attention, entryId)
	return func() {
		answered()
		wait.finish()
	}
}

// Only the admitted stream interval is work. Infer can refuse before it
// returns a stream, and a shared local engine can queue before sending Start.
// A router that binds model selections accepts the request only under the
// selection that rendered it and carries the native dispatch observation.
func (self *harnessAgent) inferWithObservedWork(ctx context.Context, request *InferRequest, expected *InferCatalogResolution,
	activity, waitRow string, receive func(*InferEvent), observed *inferDispatchedCall) error {
	// Mask the request before either router can dispatch it.
	checked := self.liveCheckRequest(request, expected)
	self.noteRedactedHistory(ctx, request, checked)
	open := self.harness.router.Infer
	if router, ok := self.harness.router.(harnessSelectionRouter); ok && (expected != nil || observed != nil) {
		open = func(ctx context.Context, request *InferRequest) (<-chan *InferEvent, error) {
			return router.inferObserved(ctx, request, expected, observed)
		}
	}
	sent := checked
	if request != nil && expected != nil && expected.Entry != nil && expected.Entry.Kind == InferCatalogKindLocal {
		// the engine is handed the watched copy, while request and checked stay what maskedFrom compares
		var loaded func()
		sent, loaded = self.watchModelLoad(checked)
		defer loaded()
		inner := receive
		receive = func(event *InferEvent) {
			loaded()
			inner(event)
		}
	}
	events, err := open(ctx, sent)
	if err != nil {
		return err
	}
	observed.maskedFrom(request, checked)
	self.relayInferenceWork(ctx, events, activity, waitRow, receive)
	return nil
}

// What a run says while the model that it asks loads on this device, which can take half a minute.
const agentWorkModelLoad = "loading the model"

// request as its engine takes it, telling the person while its model loads, and what ends that.
func (self *harnessAgent) watchModelLoad(request *InferRequest) (*InferRequest, func()) {
	var stateLock sync.Mutex
	var operation *agentWorkOperation
	began, ended := false, false
	watched := *request
	watched.loading = func() {
		first := func() bool {
			stateLock.Lock()
			defer stateLock.Unlock()
			first := !began && !ended
			began = true
			return first
		}()
		if !first {
			return
		}
		load := self.beginWorkOperation(agentWorkModelLoad, false)
		overtaken := func() bool {
			stateLock.Lock()
			defer stateLock.Unlock()
			operation = load
			return ended
		}()
		if overtaken {
			load.finish()
		}
	}
	return &watched, func() {
		load := func() *agentWorkOperation {
			stateLock.Lock()
			defer stateLock.Unlock()
			ended = true
			return operation
		}()
		if load != nil {
			load.finish()
		}
	}
}

// Opens an already rendered request through the native router under its selected model.
func (self *harnessAgent) inferSelectedWithWork(ctx context.Context, request *InferRequest, expected *InferCatalogResolution,
	activity string, receive func(*InferEvent)) error {
	if request == nil || expected == nil || expected.Entry == nil {
		return newInferError(InferErrorModelRefused, "the Harness call needs its rendered request and selected model")
	}
	if expected.Name == "" || request.Model != expected.Name {
		return newInferError(InferErrorModelRefused, "the rendered request must name the selected model")
	}
	router, ok := self.harness.router.(*harnessSidecarRouter)
	if !ok || router == nil {
		return newInferError(InferErrorModelRefused, "the Harness router cannot bind the selected model")
	}
	request = self.liveCheckRequest(request, expected)
	events, err := router.infer(ctx, request, expected)
	if err != nil {
		return err
	}
	self.relayInferenceWork(ctx, events, activity, "K-6", receive)
	return nil
}

// Measures and forwards an accepted inference stream.
func (self *harnessAgent) relayInferenceWork(ctx context.Context, events <-chan *InferEvent, activity, waitRow string, receive func(*InferEvent), prefix ...*InferEvent) {
	var operation *agentWorkOperation
	stream := self.newScrubStream(receive)
	// Finish the clock on receipt. Publish the terminal only after this
	// stream's provider wait has closed, so a callback sees the right Work
	// state even when other calls on the same run are still waiting.
	var terminal *InferEvent
	take := func(event *InferEvent) {
		switch event.Kind {
		case InferEventStart:
			if operation == nil {
				operation = self.beginWorkOperation(activity, false)
			}
		case InferEventEnd, InferEventError:
			if operation != nil {
				operation.finish()
			}
			terminal = event
			return
		}
		stream.accept(event)
	}
	defer func() {
		stream.flush()
		if operation != nil {
			operation.finish()
		}
	}()
	// A hedge can return the winner's first token separately. Keep a
	// single redaction stream across that boundary and its next delta.
	for len(prefix) != 0 && terminal == nil {
		event := prefix[0]
		prefix = prefix[1:]
		if event != nil {
			take(event)
		}
	}
	// Buffered responses need no wait. After the first gap, the router owns
	// the stream deadline (the nonce limit or the TEE stall timer) and closes
	// its event channel after delivering the terminal usage and outcome.
	for terminal == nil {
		select {
		case event, ok := <-events:
			if !ok {
				return
			}
			take(event)
		default:
			ready := make(chan struct{})
			var relay sync.WaitGroup
			relay.Go(func() {
				defer close(ready)
				for event := range events {
					take(event)
					if terminal != nil {
						return
					}
				}
			})
			on := "the model's response"
			holds := HarnessWaitHoldsAgent
			switch waitRow {
			case "K-25":
				on = "the model's context summary"
			case "K-91":
				// The worker can continue while the consult is open.
				holds = HarnessWaitHoldsCall
				on = "the mentor's advice"
			case "K-92":
				on = "the mentor's delivery review"
			}
			wait := &HarnessWait{Row: waitRow, Cause: HarnessWaitProvider, Holds: holds,
				On: on, RunId: self.run.Id(), AgentId: self.id}
			err := self.harness.Wait(ctx, wait, ready, nil)
			// Cancellation must not race the router's terminal receipt.
			relay.Wait()
			if err != nil && ctx.Err() == nil {
				self.harness.log.Warningf("[harness]the model stream wait did not register: %v", err)
			}
			if terminal == nil {
				return
			}
		}
	}
	stream.accept(terminal)
	// The router closes after its final event. Drain through close without
	// opening a second wait or hiding malformed trailing events from the collector.
	for _, event := range prefix {
		if event != nil {
			stream.accept(event)
		}
	}
	for event := range events {
		stream.accept(event)
	}
}

// Detaches a closed agent and hands off its immutable terminal projection.
func (self *agentWorkActivity) forget(agentId Id) *agentWorkTerminal {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.agentIdStates[agentId]
	if state == nil {
		return nil
	}
	delete(self.agentIdStates, agentId)
	return state.terminal
}

// The current native activity and the local and whole-run working clocks.
func (self *harnessAgent) workMember(at time.Time) (AgentWorkMember, time.Duration, time.Duration) {
	entry := self.workEntryAgent()
	member, own, total := entry.workActivity.member(self.id, at)
	member.RunId, member.ScopeRunId = self.run.Id(), entry.run.Id()
	member.Counts = self.run.runCounts().numbers()
	if self.harness.waits != nil {
		for _, wait := range self.harness.RunWaits(member.RunId).Open {
			wait.DurationMs = max(int64(0), at.Sub(wait.Started).Milliseconds())
			member.Waits = append(member.Waits, *wait)
		}
		if member.Busy == AgentStateIdle && len(member.Waits) != 0 {
			member.Busy = AgentStateWaiting
		}
	}
	member.Activity = AgentStatusText(member.Activity, DefaultSkillSettings().StatusActivityCharCount)
	return member, own, total
}

// Refreshes the existing native writer without pushing to another network.
func (self *harnessAgent) workActivityChanged() {
	self.hooks(func(hook HarnessTurnHook) {
		if status, ok := hook.(*agentsTurnHook); ok {
			status.noteMeasured(self, nil)
		}
	})
}

// Reads the measured activity of the exact local agent and run.
func (self *Harness) WorkActivity(agentId Id, runId Id) (AgentWorkActivity, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return AgentWorkActivity{}, err
	}
	member, _, _ := agent.workMember(self.clock.Now())
	attention := agentWorkAttentionSet{}
	attention.add(member.Attention)
	return AgentWorkActivity{
		Busy: member.Busy, Activity: member.Activity, LastActive: member.LastActive,
		RunningCount: member.RunningCount, Waits: member.Waits,
		NeedsYou: len(attention), Oldest: attention.oldest(), Counts: member.Counts,
	}, nil
}

// Reads a native activity projection through the existing authorized attach view.
func (self *HarnessRpcWorkView) Activity() (AgentWorkActivity, error) {
	if err := self.admit(); err != nil {
		return AgentWorkActivity{}, err
	}
	return self.harness.WorkActivity(self.agentId, self.runId)
}

// Keep a detached agent's wait visible until the person's next prompt.
func (self *agentWorkActivity) setPlanWait(agentId Id, reason string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stateWithLock(agentId).planWait = reason
}

// Keeps why an idle agent's messages wait past a limit visible until one is handed on or its person speaks. Whether what
// shows changed.
func (self *agentWorkActivity) setInboxWait(agentId Id, reason string) bool {
	return self.setInbox(agentId, func(state *agentWorkActivityState) { state.inboxWait = reason })
}

// Keeps why an idle agent's messages from outside wait visible while one does, "" once none does. Whether what shows
// changed.
func (self *agentWorkActivity) setInboxHeld(agentId Id, reason string) bool {
	return self.setInbox(agentId, func(state *agentWorkActivityState) { state.inboxHeld = reason })
}

// Makes one change of an agent's inbox reasons.
func (self *agentWorkActivity) setInbox(agentId Id, change func(state *agentWorkActivityState)) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.stateWithLock(agentId)
	before := cmp.Or(state.inboxWait, state.inboxHeld)
	change(state)
	return before != cmp.Or(state.inboxWait, state.inboxHeld)
}
