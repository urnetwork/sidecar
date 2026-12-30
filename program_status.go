//go:build !ios_extension && !sidecar_http

// Each program's status (DESIGN-UI.md "Program progress and activity", UI-27, UI-28; DESIGN-COMPUTE §29.6, §15.3):
// the v1 object the sdk's Programs() gives and its Subscribe sends again, ur program ls and show print, and the apps
// and ur.io draw, built over the program list's own sources (ProgramListSources), so every surface means the same.
//
//	runs        a program's agents grouped by the run their entry agent started: this device's agents by the run its
//	            Harness measures them in, another device's by its card's launching agents up to an entry agent, whose
//	            status names the run; runs_running counts the runs with an agent running
//	run         the newest running run, else the newest run, else none (null)
//	busy        the run's busiest reachable agent: working, then waiting, then idle, and offline only where none is
//	            reachable (ProjectAgentWorkRun). This device's agents are its Harness's own measure; another device's
//	            are its status, where offline, or working, waiting or blocked and older than StatusStaleAfter, reads as
//	            unreachable. A retired agent is settled, so idle
//	needs_you   this run's measured waits, each remote agent's latest sealed summary, and a paused schedule.
//	            Losing reachability changes busy independently of a person's unanswered requests.
//	progress    the run's entry agent's plan: this device's Harness's live projection, else the entry's status's work,
//	            checked as a status reader checks it; kind none, its running agents as open, where neither holds one
//	text        the goal, step titles and item names are the program's plain text, and activity is cleaned and cut as
//	            status text is (AgentStatusText); the object carries no other text
//
// A status is never guessed without the agents' cards: where that source failed or is unbuilt, Status and Statuses
// answer ErrComputeComponentUnavailable and the list's rows carry none, so an outage never reads as idle. Items pages a
// step's whole item list from this device's Harness; a run elsewhere answers ErrProgramItemsElsewhere, its counts and
// failed items being in its status's plan (ProgramPage.Work).
//
// Safe for concurrent use, as the list is.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The status object's "v".
const ProgramStatusVersion = 1

// A run's whole item lists are read only on the device that runs it.
var ErrProgramItemsElsewhere = errors.New("items_elsewhere: a run's whole item lists are read on the device that runs it")

// The bar's numbers and enums, for each app to word in its own language, and the program's own goal.
type ProgramStatusProgress struct {
	// steps, count, open_ended or none.
	Kind AgentWorkProgressKind `json:"kind"`
	// Null with no goal.
	Goal    *string `json:"goal"`
	Done    int64   `json:"done"`
	Failed  int64   `json:"failed"`
	Skipped int64   `json:"skipped"`
	Open    int64   `json:"open"`
	Total   int64   `json:"total"`
	// The bar's fill from 0 to 1, null for an indefinite program.
	Fraction *float64 `json:"fraction"`
	// A lone batch's unit, null otherwise.
	Unit  *string `json:"unit"`
	Added int     `json:"added"`
	// An open-ended goal's steps finished in the last 24 hours, null for any other.
	Done24h *int `json:"done_24h"`
	// The rounded guess in seconds, null until it appears and while the run waits on the person.
	TimeLeftS *int64 `json:"time_left_s"`
	// Null while the run goes on, then done, stopped, failed or ended.
	Ended *AgentWorkOutcome `json:"ended"`
	// manifest until the entry agent first reports, then agent; null with no plan.
	Source *string `json:"source"`
	// When the plan last changed, null with none.
	Updated *time.Time `json:"updated"`
}

// One program's status, the object DESIGN-UI.md writes (see the file header).
type ProgramStatus struct {
	RunningCount int                 `json:"running_count,omitempty"`
	Waits        []HarnessWaitRecord `json:"waits,omitempty"`
	// ProgramStatusVersion.
	V       int `json:"v"`
	Program Id  `json:"program"`
	// The run shown: the newest running, else the newest; null for a program with no run seen.
	Run         *Id `json:"run"`
	RunsRunning int `json:"runs_running"`
	// working, waiting, idle or offline.
	Busy AgentState `json:"busy"`
	// The Harness's one line of what happens now, "" for none.
	Activity string `json:"activity"`
	// Null where no agent of the run was seen active.
	LastActive     *time.Time            `json:"last_active"`
	NeedsYou       int                   `json:"needs_you"`
	DevicesOffline int                   `json:"devices_offline"`
	Progress       ProgramStatusProgress `json:"progress"`
	// What the run shown did so far in plain numbers, which a view shows where Progress has no goal. Absent from an older
	// writer's.
	Counts *AgentWorkCounts `json:"counts,omitempty"`
}

// Every program's status, in the definitions' order.
type ProgramStatusView struct {
	Programs    []*ProgramStatus         `json:"programs"`
	Unavailable []ProgramListUnavailable `json:"unavailable"`
}

// What an Items read asks.
type ProgramItemsArgs struct {
	// The run, nil for the one the program's status shows.
	Run *Id
	// The step whose items to page.
	Step string
	// One state's items, "" for every state.
	State AgentWorkState
	// Narrows to names holding it, "" for none.
	Search string
	// The previous page's cursor, "" for the first page.
	Cursor string
	// The most cells the page may show the whole list as, 0 for none.
	Cells int
}

// One page of a step's items, with the run they are of.
type ProgramItemsPage struct {
	Program Id                   `json:"program"`
	Run     Id                   `json:"run"`
	Step    string               `json:"step"`
	Page    *HarnessWorkItemPage `json:"page"`
}

// The progress object of a projection: its numbers, the optional ones null where unset.
func programStatusProgressOf(progress AgentWorkProgress) ProgramStatusProgress {
	result := ProgramStatusProgress{
		Kind: progress.Kind, Done: progress.Done, Failed: progress.Failed, Skipped: progress.Skipped, Open: progress.Open,
		Total: progress.Total, Added: progress.Added,
	}
	if result.Kind == "" {
		result.Kind = AgentWorkProgressNone
	}
	optional := func(text string) *string {
		if text == "" {
			return nil
		}
		return &text
	}
	result.Goal, result.Unit, result.Source = optional(progress.Goal), optional(progress.Unit), optional(progress.Source)
	if progress.Fraction != nil {
		fraction := *progress.Fraction
		result.Fraction = &fraction
	}
	if progress.Done24h != nil {
		done := *progress.Done24h
		result.Done24h = &done
	}
	if progress.TimeLeftS != nil {
		seconds := *progress.TimeLeftS
		result.TimeLeftS = &seconds
	}
	if progress.Ended != nil {
		ended := *progress.Ended
		result.Ended = &ended
	}
	if !progress.Updated.IsZero() {
		updated := progress.Updated.UTC()
		result.Updated = &updated
	}
	return result
}

// One run of a program as its status reads it.
type programStatusRun struct {
	runId Id
	// The agent whose run it is, nil where none of the program's agents is.
	entry   *programLiveAgent
	started time.Time
	running bool
	agents  []*programLiveAgent
}

// The program's agents grouped by run, newest first (see the file header).
func programStatusRuns(agents []*programLiveAgent) []*programStatusRun {
	byName := map[string][]*programLiveAgent{}
	for _, agent := range agents {
		byName[agent.name] = append(byName[agent.name], agent)
	}
	// the newest agent of the parent's name started no later than agent, else its newest
	parentOf := func(agent *programLiveAgent) *programLiveAgent {
		if agent.parent == "" || agent.parent == agent.name {
			return nil
		}
		var before, newest *programLiveAgent
		for _, candidate := range byName[agent.parent] {
			if newest == nil || newest.started.Before(candidate.started) {
				newest = candidate
			}
			if !candidate.started.After(agent.started) && (before == nil || before.started.Before(candidate.started)) {
				before = candidate
			}
		}
		if before != nil {
			return before
		}
		return newest
	}
	scopeOf := func(agent *programLiveAgent) Id {
		current := agent
		for range len(agents) + 1 {
			if current.measured != nil {
				return current.measured.ScopeRunId
			}
			parent := parentOf(current)
			if parent == nil {
				return current.runId
			}
			current = parent
		}
		return Id{}
	}
	runs := []*programStatusRun{}
	byRun := map[Id]*programStatusRun{}
	for _, agent := range agents {
		scope := scopeOf(agent)
		if scope == (Id{}) {
			continue
		}
		run := byRun[scope]
		if run == nil {
			run = &programStatusRun{runId: scope}
			byRun[scope] = run
			runs = append(runs, run)
		}
		run.agents = append(run.agents, agent)
		run.running = run.running || agent.running
		if agent.runId == scope && (run.entry == nil || run.entry.measured == nil && agent.measured != nil) {
			run.entry = agent
		}
	}
	for _, run := range runs {
		if run.entry != nil {
			run.started = run.entry.started
			continue
		}
		for _, agent := range run.agents {
			if run.started.IsZero() || agent.started.Before(run.started) {
				run.started = agent.started
			}
		}
	}
	slices.SortFunc(runs, func(a *programStatusRun, b *programStatusRun) int {
		if order := b.started.Compare(a.started); order != 0 {
			return order
		}
		return a.runId.Cmp(b.runId)
	})
	return runs
}

// The run a status shows: the newest running, else the newest, nil for none.
func programStatusSelected(runs []*programStatusRun) *programStatusRun {
	for _, run := range runs {
		if run.running {
			return run
		}
	}
	if 0 < len(runs) {
		return runs[0]
	}
	return nil
}

// An agent's measure in its run: this device's Harness's, else its status's (see the file header).
func (self *ProgramList) statusMember(agent *programLiveAgent, scope Id, now time.Time) AgentWorkMember {
	if agent.measured != nil {
		member := *agent.measured
		member.Attention = slices.Clone(member.Attention)
		return member
	}
	member := AgentWorkMember{
		AgentId: agent.agentId, RunId: agent.runId, ScopeRunId: scope, DeviceId: agent.place.SidecarId, Reachable: true,
		Running: agent.running, Busy: agent.state, Work: agent.work, Counts: agent.counts,
		Activity: AgentStatusText(agent.activity, DefaultSkillSettings().StatusActivityCharCount),
	}
	if !agent.statusTime.IsZero() {
		member.LastActive = agent.statusTime.UTC()
	}
	switch agent.state {
	case AgentStateOffline:
		member.Reachable = false
	case AgentStateWorking, AgentStateWaiting, AgentStateBlocked:
		if self.settings.StatusStaleAfter <= now.Sub(agent.statusTime) {
			member.Reachable, member.Busy = false, AgentStateOffline
		}
	}
	if agent.retired {
		member.Reachable, member.Running, member.Busy = true, false, AgentStateIdle
	}
	return member
}

// The run's projection: its agents' measures, its entry's plan, and a paused schedule's wait on the person.
func (self *ProgramList) runProjection(read *programListRead, program Id, run *programStatusRun, selected bool) AgentWorkRunProjection {
	if run == nil {
		run = &programStatusRun{}
	}
	members := []AgentWorkMember{}
	for _, agent := range run.agents {
		members = append(members, self.statusMember(agent, run.runId, read.now))
	}
	entryId := Id{}
	if run.entry != nil {
		entryId = run.entry.agentId
		if run.entry.measured != nil {
			// the Harness measures an agent under its own id, not its card's
			entryId = run.entry.measured.AgentId
		}
	}
	projection := ProjectAgentWorkRun(run.runId, entryId, members, nil)
	// A pause belongs to the program once, including without a run. It has no measured
	// start time, so count it without displacing the oldest timed observation.
	if schedule := read.schedules[program]; selected && schedule != nil && schedule.Paused {
		projection.NeedsYou++
		projection.Progress.TimeLeftS = nil
	}
	run.addRemoteWaits(&projection)
	return projection
}

// The program's status over one read's agents.
func (self *ProgramList) statusOf(read *programListRead, program Id, agents []*programLiveAgent) *ProgramStatus {
	mine := []*programLiveAgent{}
	for _, agent := range agents {
		if agent.program == program {
			mine = append(mine, agent)
		}
	}
	runs := programStatusRuns(mine)
	selected := programStatusSelected(runs)
	projection := self.runProjection(read, program, selected, true)
	status := &ProgramStatus{
		V: ProgramStatusVersion, Program: program, Busy: projection.Busy, Activity: projection.Activity,
		NeedsYou: projection.NeedsYou, DevicesOffline: projection.DevicesOffline,
		RunningCount: projection.RunningCount, Waits: projection.Waits, Counts: projection.Counts,
		Progress: programStatusProgressOf(projection.Progress),
	}
	if status.Busy == AgentStateBlocked {
		status.Busy = AgentStateWaiting
	}
	if selected != nil {
		run := selected.runId
		status.Run = &run
	}
	if !projection.LastActive.IsZero() {
		lastActive := projection.LastActive.UTC()
		status.LastActive = &lastActive
	}
	for _, run := range runs {
		if run.running {
			status.RunsRunning += 1
		}
	}
	return status
}

// Whether a read holds the agents' cards a status is built on.
func (self *programListRead) agentsRead() bool {
	for _, missing := range self.unavailable {
		if missing.Source == programListSourceAgents {
			return false
		}
	}
	return true
}

// The program's status (see the file header). ErrProgramNotFound for an id the member has no definition of.
func (self *ProgramList) Status(ctx context.Context, id Id) (*ProgramStatus, error) {
	read, err := self.look(ctx, false)
	if err != nil {
		return nil, err
	}
	if !read.agentsRead() {
		return nil, fmt.Errorf("%w: the agents' cards and statuses", ErrComputeComponentUnavailable)
	}
	if programVersionIn(read.versions, id) == nil {
		return nil, ErrProgramNotFound
	}
	status := self.statusOf(read, id, self.liveAgents(read))
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return status, nil
}

// Every program's status, from one read.
func (self *ProgramList) Statuses(ctx context.Context) (*ProgramStatusView, error) {
	read, err := self.look(ctx, false)
	if err != nil {
		return nil, err
	}
	if !read.agentsRead() {
		return nil, fmt.Errorf("%w: the agents' cards and statuses", ErrComputeComponentUnavailable)
	}
	agents := self.liveAgents(read)
	view := &ProgramStatusView{Programs: []*ProgramStatus{}, Unavailable: read.unavailable}
	for _, version := range read.versions {
		if version == nil || version.Program == nil {
			continue
		}
		view.Programs = append(view.Programs, self.statusOf(read, version.Program.Id, agents))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return view, nil
}

// The run's entry agent's plan: this device's Harness's live one, else its status's, nil for none readable.
func programStatusPlan(run *programStatusRun) *AgentWorkSnapshot {
	if run == nil || run.entry == nil {
		return nil
	}
	if local := run.entry.local; local != nil && local.Plan != nil {
		if update, err := local.Plan(); err == nil && update != nil {
			return update.Work
		}
	}
	if agentStatusWorkValid(run.entry.work, DefaultAgentWorkSettings()) {
		return run.entry.work
	}
	return nil
}

// The devices none of the run's agents can be reached on, each once, in the projection's order.
func programStatusUnreachable(run *programStatusRun, projection *AgentWorkRunProjection) []ProgramListPlace {
	places := []ProgramListPlace{}
	for _, id := range projection.OfflineDevices {
		index := slices.IndexFunc(run.agents, func(agent *programLiveAgent) bool { return agent.place.SidecarId == id })
		if 0 <= index {
			place := run.agents[index].place
			place.Running = 0
			places = append(places, place)
		}
	}
	return places
}

// Fills a page's status, its shown run's plan, the devices that run has and can't be reached on, and each run's busy
// state, waits on the person and progress.
func (self *ProgramList) pageStatus(read *programListRead, page *ProgramPage, program Id, agents []*programLiveAgent) {
	if !read.agentsRead() {
		return
	}
	page.Status = self.statusOf(read, program, agents)
	mine := []*programLiveAgent{}
	for _, agent := range agents {
		if agent.program == program {
			mine = append(mine, agent)
		}
	}
	runs := programStatusRuns(mine)
	selected := programStatusSelected(runs)
	page.Work = programStatusPlan(selected)
	if selected != nil {
		projection := self.runProjection(read, program, selected, true)
		page.Unreachable = programStatusUnreachable(selected, &projection)
	}
	for _, pageRun := range page.Runs {
		index := slices.IndexFunc(runs, func(run *programStatusRun) bool { return run.runId == pageRun.RunId })
		if pageRun.RunId == (Id{}) || index < 0 {
			continue
		}
		projection := self.runProjection(read, program, runs[index], selected == runs[index])
		progress := programStatusProgressOf(projection.Progress)
		pageRun.Busy, pageRun.NeedsYou, pageRun.Progress = projection.Busy, projection.NeedsYou, &progress
		pageRun.Oldest, pageRun.Counts = programStatusOldest(&projection), projection.Counts
		if pageRun.Busy == AgentStateBlocked {
			pageRun.Busy = AgentStateWaiting
		}
	}
}

// A page of one step's items of the program's run: the run named, else the one its status shows. Only this device's
// Harness holds a run's whole lists, so a run elsewhere answers ErrProgramItemsElsewhere.
func (self *ProgramList) Items(ctx context.Context, id Id, args *ProgramItemsArgs) (*ProgramItemsPage, error) {
	if args == nil || args.Step == "" {
		return nil, fmt.Errorf("%w: name the step whose items to list", ErrProgramInvalid)
	}
	read, err := self.look(ctx, false)
	if err != nil {
		return nil, err
	}
	if programVersionIn(read.versions, id) == nil {
		return nil, ErrProgramNotFound
	}
	mine := []*programLiveAgent{}
	for _, agent := range self.liveAgents(read) {
		if agent.program == id {
			mine = append(mine, agent)
		}
	}
	runs := programStatusRuns(mine)
	run := programStatusSelected(runs)
	if args.Run != nil {
		index := slices.IndexFunc(runs, func(candidate *programStatusRun) bool { return candidate.runId == *args.Run })
		if index < 0 {
			return nil, fmt.Errorf("%w: the program has no such run", ErrProgramInvalid)
		}
		run = runs[index]
	}
	if run == nil {
		return nil, fmt.Errorf("%w: the program has no run", ErrProgramInvalid)
	}
	if run.entry == nil || run.entry.local == nil || run.entry.local.Items == nil {
		return nil, ErrProgramItemsElsewhere
	}
	page, err := run.entry.local.Items(HarnessWorkItemQuery{Step: args.Step, State: args.State, Search: args.Search, Cursor: args.Cursor, Cells: args.Cells})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &ProgramItemsPage{Program: id, Run: run.runId, Step: args.Step, Page: page}, nil
}

// This device's Harness agents with their measures: each open agent's activity, its entry's progress on an entry
// agent, and the entry's plan and item pages.
func programLocalAgentsOf(harness *Harness, sidecarId Id) []*ProgramLocalAgent {
	agents := []*ProgramLocalAgent{}
	at := harness.clock.Now()
	for _, agent := range harness.Agents() {
		program, _ := harnessAgentProgramOf(agent)
		local := &ProgramLocalAgent{
			AgentId: agent.Id(), Name: agent.Name(), Program: program, Model: HarnessAgentModel(agent),
			Running: agent.Running(), Abort: func() { agent.AbortAs(HarnessPersonOrigin()) },
		}
		if inner, ok := agent.(*harnessAgent); ok && !inner.isClosed() {
			agentId, runId := inner.id, inner.run.Id()
			local.billingAgentId, local.subagent, local.cardId = agentId, inner.spec.Asker != nil, inner.statusCardId
			if billing := inner.run.billingAgentId; billing != nil && *billing != (Id{}) {
				local.billingAgentId = *billing
			}
			member, _, _ := inner.workMember(at)
			member.DeviceId = sidecarId
			if inner.workEntryAgent() == inner {
				if progress, err := harness.WorkProgress(agentId, runId); err == nil {
					member.Progress = &progress
				}
				local.Plan = func() (*HarnessWorkUpdate, error) { return harness.WorkState(agentId, runId) }
				local.Items = func(query HarnessWorkItemQuery) (*HarnessWorkItemPage, error) {
					return harness.WorkItems(agentId, runId, query)
				}
			}
			local.RunId, local.Measured = runId, &member
			local.charge, local.started = inner.completedProgramCharge(), inner.meterStarted()
		}
		agents = append(agents, local)
	}
	return agents
}

// Calls changed at each change a program's status may follow: a program record, and each event of this device's
// Harness, which it calls on its subscriber's own goroutine, so changed must not block. A Sidecar with no Harness
// watches its records alone. The returned func ends both.
func (self *Sidecar) WatchProgramStatus(changed func()) (func(), error) {
	if changed == nil {
		return nil, fmt.Errorf("%w: no listener", ErrProgramInvalid)
	}
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	stopStore, err := store.AddListener(changed)
	if err != nil {
		return nil, err
	}
	// A skipped occurrence or refused start can change the schedule
	// without opening a local Harness run. Re-read the verified view.
	stopNotices := func() {}
	if standing, err := self.ProgramStanding(); err == nil && standing != nil {
		id := standing.notices.Add(changed)
		stopNotices = func() { standing.notices.Remove(id) }
	}
	stopHarness := func() {}
	if component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName); err == nil && component.harness != nil {
		stopHarness = component.harness.Subscribe(func(event *HarnessEvent) { changed() })
	}
	return func() {
		stopNotices()
		stopHarness()
		stopStore()
	}, nil
}
