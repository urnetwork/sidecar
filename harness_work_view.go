//go:build !ios_extension && !sidecar_http

// What a person's view of the Harness shows: every open agent, and one run's work with its measured activity
// (DESIGN-UI.md's T1, T5, T8 and T25 to T27). An app reads these from its own Harness, and a desktop app from ur
// daemon's (harness_daemon_work.go), so both draw the same values.
//
// Nothing here checks who asks. A caller on another machine or behind a socket is checked first, since a goal, a
// note and a job's output are the person's private text.

package sidecar

import (
	"cmp"
	"context"
	"reflect"
	"slices"
	"time"
)

// One open agent as the bot tab lists it.
type HarnessAgentState struct {
	RunActivity     *HarnessRunActivity   `json:"run_activity,omitempty"`
	Task            string                `json:"task,omitempty"`
	HarnessSettings *HarnessModelSettings `json:"harness_settings,omitempty"`
	// Which of them are the person's own (§55.6).
	HarnessPersonal *HarnessTunedSettings `json:"harness_personal,omitempty"`
	Agent           string                `json:"agent"`
	Name            string                `json:"name"`
	Model           string                `json:"model,omitempty"`
	Strength        HarnessStrength       `json:"harness,omitempty"`
	Run             string                `json:"run"`
	Running         bool                  `json:"running"`
	// its last prompt ended with the process that ran it, and nothing goes on until the person says so (harness_cut_off.go)
	CutOff bool `json:"cut_off,omitempty"`
	// read untrusted content, so its sends wait for the person (§7.8)
	Tainted bool `json:"tainted"`
	// the context's tokens and the model's window: the session pill's share and the Compact screen's figure
	ContextTokens int64 `json:"context_tokens,omitempty"`
	ContextWindow int64 `json:"context_window,omitempty"`
	// for a helper, the agent that leads its session here, by its id, also once that one closed; "" for one that leads
	Session string `json:"session,omitempty"`
	// its session is open elsewhere, in a connected harness or in another device's, so it is none of this Harness's
	SessionElsewhere bool `json:"session_elsewhere,omitempty"`
}

// A session of this device that was open as its last process ended and that goes on here by itself, once its claim can be asked for and its
// entries read.
type HarnessWaitingRun struct {
	Agent string `json:"agent"`
	Name  string `json:"name"`
	Run   string `json:"run"`
	// for a helper, as HarnessAgentState's Session
	Session string `json:"session,omitempty"`
}

// The sessions that wait to go on here, oldest first.
func (self *Harness) WaitingRuns() []*HarnessWaitingRun {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	waiting := make([]*HarnessWaitingRun, 0, len(self.waitingRuns))
	for _, run := range self.waitingRuns {
		copied := *run
		waiting = append(waiting, &copied)
	}
	slices.SortFunc(waiting, func(a, b *HarnessWaitingRun) int { return cmp.Compare(a.Run, b.Run) })
	return waiting
}

// Notes runs, which this process is about to reopen.
func (self *Harness) runsWait(runs []*harnessOpenRun) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.waitingRuns == nil {
		self.waitingRuns = map[Id]*HarnessWaitingRun{}
	}
	for _, run := range runs {
		waiting := &HarnessWaitingRun{Agent: run.AgentId.String(), Name: run.Name, Run: run.RunId.String()}
		if run.Root != nil {
			waiting.Session = run.Root.String()
		} else if run.Parent != nil {
			waiting.Session = run.Parent.String()
		}
		self.waitingRuns[run.RunId] = waiting
	}
}

// The run is open, or won't go on here.
func (self *Harness) runWaitsNoMore(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.waitingRuns, runId)
}

// Every open agent's state, oldest first.
func (self *Harness) AgentStates(ctx context.Context) []*HarnessAgentState {
	agents := self.Agents()
	slices.SortFunc(agents, func(a, b HarnessAgent) int {
		return cmp.Compare(a.Id().String(), b.Id().String())
	})
	states := []*HarnessAgentState{}
	for _, agent := range agents {
		tokens, window := HarnessAgentContext(ctx, agent)
		activity, _ := self.RunActivityState(agent.Id(), agent.Run().Id())
		session, elsewhere := harnessAgentSession(agent)
		states = append(states, &HarnessAgentState{
			RunActivity:     activity,
			Task:            HarnessAgentTask(agent),
			HarnessSettings: HarnessAgentSettings(agent),
			HarnessPersonal: HarnessAgentPersonalSettings(agent),
			Agent:           agent.Id().String(),
			Name:            agent.Name(),
			Model:           HarnessAgentModel(agent),
			Strength:        HarnessAgentStrength(agent),
			Run:             agent.Run().Id().String(),
			Running:         harnessAgentAtPrompt(agent),
			CutOff:          HarnessAgentCutOff(agent),
			Tainted:         agent.Run().Tainted(),
			ContextTokens:   tokens,
			ContextWindow:   window,
			Session:         session, SessionElsewhere: elsewhere,
		})
	}
	return states
}

// HarnessAgentState's Running of agent.
func harnessAgentAtPrompt(agent HarnessAgent) bool {
	if opened, ok := agent.(*harnessAgent); ok {
		return opened.atPrompt()
	}
	return agent.Running()
}

// HarnessAgentState's Session and SessionElsewhere of agent.
func harnessAgentSession(agent HarnessAgent) (string, bool) {
	opened, ok := agent.(*harnessAgent)
	if !ok {
		return "", false
	}
	session := ""
	if opened.rootId != (Id{}) {
		session = opened.rootId.String()
	}
	return session, opened.sessionElsewhere
}

// How many sessions of this Harness states are of: a session counts once, however many agents it has.
func HarnessSessionCount(states []*HarnessAgentState) int {
	sessions := map[string]bool{}
	for _, state := range states {
		if state != nil && !state.SessionElsewhere {
			sessions[cmp.Or(state.Session, state.Agent)] = true
		}
	}
	return len(sessions)
}

// One run's work as a view draws it. The plan and its numeric progress share the report's revision. The activity is a
// separate measurement and can be absent once the agent closed.
type HarnessWorkView struct {
	Jobs             []HarnessRunningJob   `json:"jobs,omitempty"`
	Parallel         *HarnessParallelMeter `json:"parallel,omitempty"`
	Parked           []*HarnessParkedCall  `json:"parked,omitempty"`
	Agent            Id                    `json:"agent"`
	Run              Id                    `json:"run"`
	Revision         uint64                `json:"revision"`
	ProgressRevision uint64                `json:"progress_revision"`
	Work             *AgentWorkSnapshot    `json:"work"`
	Progress         *AgentWorkProgress    `json:"progress,omitempty"`
	Activity         *AgentWorkActivity    `json:"activity,omitempty"`
}

// The agent's report alone, with nothing measured beside it. A nil update is a run that reported nothing.
func NewHarnessWorkView(agentId Id, runId Id, update *HarnessWorkUpdate) *HarnessWorkView {
	view := &HarnessWorkView{Agent: agentId, Run: runId}
	if update == nil {
		return view
	}
	view.Revision = update.Revision
	view.ProgressRevision = update.ProgressRevision
	if update.Work != nil {
		work := *update.Work
		view.Progress = work.Progress
		work.Progress = nil
		view.Work = &work
	}
	return view
}

// The report with the run's activity, and with its own progress sample where it names no goal.
func (self *Harness) WorkView(agentId Id, runId Id, update *HarnessWorkUpdate) *HarnessWorkView {
	view := NewHarnessWorkView(agentId, runId, update)
	if view.Work == nil {
		// a later report and clear can leave no goal again: take the sample only while this is still the report
		if progress, err := self.WorkProgress(agentId, runId); err == nil && progress.Kind == AgentWorkProgressNone {
			current, err := self.WorkState(agentId, runId)
			currentRevision := uint64(0)
			if current != nil {
				currentRevision = current.Revision
			}
			if err == nil && currentRevision == view.Revision {
				view.Progress = &progress
			}
		}
	}
	if observed, err := self.RunActivityState(agentId, runId); err == nil {
		view.Activity = observed.Activity
		view.Parallel = observed.Parallel
		view.Parked = observed.Parked
		view.Jobs = observed.Jobs
	}
	return view
}

// Whether a view of a and one of b look the same: a new sample time alone changes nothing a person sees. A wait counts
// by the whole minute on its card, and while an agent works its last active time only says that it still does.
func (self *HarnessWorkView) ShowsSame(other *HarnessWorkView) bool {
	if self == nil || other == nil {
		return self == other
	}
	return reflect.DeepEqual(self.withoutSampleTimes(), other.withoutSampleTimes())
}

// The view with nothing in it that moves by the clock alone, to compare two reads by.
func (self HarnessWorkView) withoutSampleTimes() HarnessWorkView {
	if self.Progress != nil {
		progress := *self.Progress
		progress.SampledAt = time.Time{}
		self.Progress = &progress
	}
	// usage publishes the exact counters: a clock tick alone is no report
	self.Parallel = nil
	if self.Activity != nil {
		activity := *self.Activity
		if self.Activity.Busy == AgentStateWorking {
			activity.LastActive = time.Time{}
		}
		activity.Waits = append([]HarnessWaitRecord(nil), self.Activity.Waits...)
		for i := range activity.Waits {
			activity.Waits[i].DurationMs -= activity.Waits[i].DurationMs % time.Minute.Milliseconds()
		}
		self.Activity = &activity
	}
	return self
}

// Orders two updates of one run by report, then by progress within the report, then by sample time. A nil update is
// before every report.
func CompareHarnessWorkUpdates(a *HarnessWorkUpdate, b *HarnessWorkUpdate) int {
	cursorOf := func(update *HarnessWorkUpdate) (uint64, uint64, time.Time) {
		if update == nil {
			return 0, 0, time.Time{}
		}
		if update.Work == nil || update.Work.Progress == nil {
			return update.Revision, update.ProgressRevision, time.Time{}
		}
		return update.Revision, update.ProgressRevision, update.Work.Progress.SampledAt
	}
	aRevision, aProgressRevision, aSampledAt := cursorOf(a)
	bRevision, bProgressRevision, bSampledAt := cursorOf(b)
	return cmp.Or(
		cmp.Compare(aRevision, bRevision),
		cmp.Compare(aProgressRevision, bProgressRevision),
		aSampledAt.Compare(bSampledAt),
	)
}

// The daemon's methods for this view (harness_daemon_work.go).
const (
	HarnessDaemonMethodAgents    = "harness.agents"
	HarnessDaemonMethodCompact   = "harness.compact"
	HarnessDaemonMethodWorkState = "harness.work.state"
	HarnessDaemonMethodWorkItems = "harness.work.items"
)

// harness.agents' params.
type HarnessAgentsParams struct {
	Network string `json:"network,omitempty"`
}

// harness.agents' reply.
type HarnessAgentsReply struct {
	Agents []*HarnessAgentState `json:"agents"`
	// the sessions that wait to go on here
	Waiting []*HarnessWaitingRun `json:"waiting,omitempty"`
}

// harness.compact's params: Instructions start one, and Compaction names one that a reply said still runs.
type HarnessCompactParams struct {
	Network      string `json:"network,omitempty"`
	Agent        string `json:"agent"`
	Instructions string `json:"instructions,omitempty"`
	Compaction   *Id    `json:"compaction,omitempty"`
	// How long to wait for its end, in milliseconds, at most DaemonViewWait.
	WaitMs int64 `json:"wait_ms,omitempty"`
}

// harness.compact's reply. A compaction that failed answers its error in place of one.
type HarnessCompactReply struct {
	Compaction Id   `json:"compaction"`
	Done       bool `json:"done"`
}

// harness.work.state's params.
type HarnessWorkStateParams struct {
	Network string `json:"network,omitempty"`
	Agent   Id     `json:"agent"`
	Run     Id     `json:"run"`
	// The version of the last state this session took, 0 for none.
	After uint64 `json:"after,omitempty"`
	// How long to wait for a state past After, in milliseconds, at most DaemonViewWait. Zero or less reads the state
	// once and follows nothing.
	WaitMs int64 `json:"wait_ms,omitempty"`
}

// harness.work.state's reply.
type HarnessWorkStateReply struct {
	// Nil when the wait passed with nothing new, or once the agent closed with nothing new since After.
	State *HarnessWorkView `json:"state,omitempty"`
	// What to send as After next. It counts within one session.
	Version uint64 `json:"version,omitempty"`
	// The agent closed, and nothing follows.
	Closed bool `json:"closed,omitempty"`
	// The last state is the closed agent's final report.
	FinalStateAvailable bool `json:"final_state_available,omitempty"`
}

// harness.work.items' params.
type HarnessWorkItemsParams struct {
	Network string         `json:"network,omitempty"`
	Agent   Id             `json:"agent"`
	Run     Id             `json:"run"`
	Step    string         `json:"step"`
	State   AgentWorkState `json:"state,omitempty"`
	Search  string         `json:"search,omitempty"`
	Cursor  string         `json:"cursor,omitempty"`
	Cells   int            `json:"cells,omitempty"`
}
