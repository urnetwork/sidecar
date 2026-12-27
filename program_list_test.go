//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// The saved view keeps the selected definitions in id order and returns an empty collection for no favorites.
func TestProgramFavoriteRows(t *testing.T) {
	snapshot := &ProgramDefinitionSnapshot{Versions: []*ProgramVersion{
		{Program: &Program{Id: Id{1}, Name: "First", Kind: ProgramKindPrompt, Favorite: true}},
		{Program: &Program{Id: Id{2}, Name: "Unstarred", Kind: ProgramKindImported}},
		{Program: &Program{Id: Id{3}, Name: "Third", Kind: ProgramKindDerived, Favorite: true}},
	}}
	want := []ProgramFavoriteRow{
		{Id: Id{1}, Name: "First", Kind: ProgramKindPrompt},
		{Id: Id{3}, Name: "Third", Kind: ProgramKindDerived},
	}
	if got := programFavoriteRows(snapshot); !slices.Equal(got, want) {
		t.Fatalf("saved favorite rows = %+v, want %+v", got, want)
	}
	if got := programFavoriteRows(&ProgramDefinitionSnapshot{}); got == nil || 0 < len(got) {
		t.Fatalf("empty saved favorite rows = %#v, want an empty slice", got)
	}
}

// A list's sources as plain values a test sets, with what Put and Abort were asked.
type testProgramListWorld struct {
	now       time.Time
	self      Id
	versions  []*ProgramVersion
	agents    []*ProgramListAgent
	agentsErr error
	local     []*ProgramLocalAgent
	spend     map[Id]ProgramAgentSpend
	spendErr  error
	schedules []*ProgramListSchedule
	shares    []*ProgramListShare
	tagged    bool
	puts      []*ProgramPutArgs
	aborted   []string
}

// A world at a fixed time with no programs or agents.
func newTestProgramListWorld() *testProgramListWorld {
	return &testProgramListWorld{now: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC), self: NewId(), spend: map[Id]ProgramAgentSpend{}}
}

// The list over the world's values, schedules and shares unbuilt unless set.
func (self *testProgramListWorld) list(t *testing.T) *ProgramList {
	t.Helper()
	sources := &ProgramListSources{
		Definitions: func(ctx context.Context) ([]*ProgramVersion, error) { return self.versions, nil },
		Agents: func(ctx context.Context) ([]*ProgramListAgent, error) {
			return self.agents, self.agentsErr
		},
		LocalAgents: func() ([]*ProgramLocalAgent, error) { return self.local, nil },
		Spend: func(ctx context.Context) (map[Id]ProgramAgentSpend, error) {
			if self.spendErr != nil {
				return nil, self.spendErr
			}
			return self.spend, nil
		},
		Put: func(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error) {
			self.puts = append(self.puts, args)
			return &RecordEntryRef{EntryId: NewId()}, nil
		},
		Tagged:    func() bool { return self.tagged },
		SidecarId: self.self,
		Now:       func() time.Time { return self.now },
	}
	if self.schedules != nil {
		sources.Schedules = func(ctx context.Context) ([]*ProgramListSchedule, error) { return self.schedules, nil }
	}
	if self.shares != nil {
		sources.Shares = func(ctx context.Context) ([]*ProgramListShare, error) { return self.shares, nil }
	}
	list, err := NewProgramList(sources, nil)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// Adds a program whose manifest names agents, each with a role.
func (self *testProgramListWorld) program(name string, agents ...string) *Program {
	program := &Program{Id: NewId(), Kind: ProgramKindPrompt, Name: name, Trusted: true}
	for _, agent := range agents {
		program.Agents = append(program.Agents, ProgramAgent{
			Spec: HarnessAgentSpec{Name: agent, Model: "example-model", Profile: HarnessProfileLocal}, Role: agent + " role",
		})
	}
	if 0 < len(agents) {
		program.Entry = agents[0]
	}
	self.versions = append(self.versions, &ProgramVersion{Program: program, EntryId: NewId()})
	return program
}

// Adds a card of program's on sidecarId with a status of state written age ago, started started ago.
func (self *testProgramListWorld) card(name string, program Id, sidecarId Id, host string, state AgentState, age time.Duration,
	started time.Duration) *ProgramListAgent {
	agent := &ProgramListAgent{
		Name: name, AgentId: NewId(), SidecarId: sidecarId, Host: host, Model: "example-model", Program: program,
		Started: self.now.Add(-started), State: state, RunId: NewId(),
	}
	if state != "" {
		agent.StatusTime = self.now.Add(-age)
	}
	self.agents = append(self.agents, agent)
	return agent
}

// Running counts every harness's fresh working agents, by place: this device, other desktops by name, an enclave.
func TestProgramListRunningAcrossDevices(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Nightly review", "entry", "tester")
	idle := world.program("Idle program", "entry")
	desk2, desk3, enclave := NewId(), NewId(), NewId()
	world.card("entry", program.Id, world.self, "", AgentStateWorking, time.Minute, time.Hour)
	world.card("tester", program.Id, desk2, "desk2", AgentStateWaiting, time.Minute, time.Hour)
	world.card("tester-2", program.Id, desk3, "desk3", AgentStateBlocked, time.Minute, time.Hour)
	builder := world.card("builder", program.Id, enclave, "agents", AgentStateWorking, time.Minute, time.Hour)
	builder.Enclave = true
	world.card("entry-idle", idle.Id, desk2, "desk2", AgentStateIdle, time.Minute, time.Hour)
	view, err := world.list(t).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Running) != 1 || view.Running[0].Id != program.Id {
		t.Fatalf("running = %+v", view.Running)
	}
	row := view.Running[0]
	if row.AgentsRunning != 4 || row.AgentsTotal != 4 || row.Name != "Nightly review" {
		t.Fatalf("running row = %+v", row)
	}
	want := []ProgramListPlace{
		{Kind: ProgramPlaceThisDevice, SidecarId: world.self, Running: 1},
		{Kind: ProgramPlaceDevice, SidecarId: desk2, Name: "desk2", Running: 1},
		{Kind: ProgramPlaceDevice, SidecarId: desk3, Name: "desk3", Running: 1},
		{Kind: ProgramPlaceEnclave, SidecarId: enclave, Name: "agents", Running: 1},
	}
	if !slices.Equal(row.Places, want) {
		t.Fatalf("places = %+v, want %+v", row.Places, want)
	}
	if len(view.All) != 2 {
		t.Fatalf("all = %+v", view.All)
	}
}

// A stale, idle, offline or retired agent's status never reads as running; this device's Harness decides its own.
func TestProgramListStaleStatusNeverRuns(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Stale", "entry")
	stale := DefaultProgramSettings().StatusStaleAfter
	world.card("stale", program.Id, NewId(), "desk2", AgentStateWorking, stale, time.Hour)
	world.card("offline", program.Id, NewId(), "desk2", AgentStateOffline, time.Minute, time.Hour)
	world.card("idle", program.Id, NewId(), "desk2", AgentStateIdle, time.Minute, time.Hour)
	world.card("none", program.Id, NewId(), "desk2", "", 0, time.Hour)
	retired := world.card("retired", program.Id, NewId(), "desk2", AgentStateWorking, time.Minute, time.Hour)
	retired.Retired = true
	// this device's card says working, but its Harness says it runs no prompt now
	local := world.card("local", program.Id, world.self, "", AgentStateWorking, time.Minute, time.Hour)
	world.local = []*ProgramLocalAgent{{AgentId: local.AgentId, Name: "local", Program: program.Id}}
	view, err := world.list(t).List(t.Context(), &ProgramListArgs{Part: ProgramListPartRunning})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Running) != 0 {
		t.Fatalf("a stale status read as running: %+v", view.Running[0])
	}
	world.local[0].Running = true
	view, err = world.list(t).List(t.Context(), &ProgramListArgs{Part: ProgramListPartRunning})
	if err != nil || len(view.Running) != 1 || view.Running[0].AgentsRunning != 1 {
		t.Fatalf("this device's running agent: %+v, %v", view, err)
	}
}

// This device's Harness knows an agent by an id of its own, new each run, and its card by the one its name registered:
// the page shows the two as one agent of one run, with the start the card holds and the plan the Harness does.
func TestProgramPageMatchesThisDevicesCard(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Release", "release")
	card := world.card("release", program.Id, world.self, "", AgentStateWaiting, time.Minute, time.Hour)
	step := world.card("step-docs", program.Id, world.self, "", AgentStateWaiting, time.Minute, time.Hour)
	step.Parent = "release"
	entry, child, runId := NewId(), NewId(), NewId()
	measured := func(agentId, run Id) *AgentWorkMember {
		return &AgentWorkMember{AgentId: agentId, RunId: run, ScopeRunId: runId, DeviceId: world.self, Reachable: true, Busy: AgentStateIdle}
	}
	lead := measured(entry, runId)
	lead.Progress = &AgentWorkProgress{Kind: "steps", Goal: "Cut release 2.4", Done: 3, Failed: 1, Total: 4}
	world.local = []*ProgramLocalAgent{
		{AgentId: entry, cardId: card.AgentId, Name: "release", Program: program.Id, RunId: runId, Measured: lead},
		{AgentId: child, cardId: step.AgentId, Name: "step-docs", Program: program.Id, RunId: NewId(), Measured: measured(child, NewId())},
	}
	page, err := world.list(t).Show(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Runs) != 1 || page.Runs[0].RunId != runId || !page.Runs[0].Started.Equal(card.Started) || page.Runs[0].Running ||
		!slices.Equal(page.Runs[0].Agents, []string{"release", "step-docs"}) {
		t.Fatalf("one run of two agents shows as %+v", page.Runs)
	}
	if page.Runs[0].Progress == nil || page.Runs[0].Progress.Goal == nil || *page.Runs[0].Progress.Goal != lead.Progress.Goal {
		t.Fatalf("the run lost its entry agent's plan: %+v", page.Runs[0].Progress)
	}
	view, err := world.list(t).List(t.Context(), &ProgramListArgs{Part: ProgramListPartRunning})
	if err != nil || len(view.Running) != 0 {
		t.Fatalf("a settled run still counts as running: %+v, %v", view, err)
	}
}

// Each run this device starts of one agent shares the card its name registered: the page lists every one, latest first,
// with its own children, and a refined run beside the plain run before it (HIMP-14).
func TestProgramPageListsEachRunOfOneCard(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Release", "release")
	card := world.card("release", program.Id, world.self, "", AgentStateWaiting, time.Minute, 24*time.Hour)
	step := world.card("step-docs", program.Id, world.self, "", AgentStateWaiting, time.Minute, 24*time.Hour)
	step.Parent = "release"
	world.spend = map[Id]ProgramAgentSpend{card.AgentId: {TodayNanoUsd: 600}}
	starts := []time.Duration{3 * time.Hour, 2 * time.Hour, time.Hour}
	runs := []Id{NewId(), NewId(), NewId()}
	for index, ago := range starts {
		started := world.now.Add(-ago)
		charge := &programRunCharge{program: program.Id, model: "local", started: started, completed: started.Add(time.Minute), nanoUsd: uint64(100 * (index + 1)), refined: index == 2}
		child := *charge
		child.refined = false
		entry, helper := NewId(), NewId()
		world.local = append(world.local,
			&ProgramLocalAgent{AgentId: entry, cardId: card.AgentId, Name: "release", Program: program.Id, RunId: runs[index], started: started, charge: charge,
				Measured: &AgentWorkMember{AgentId: entry, RunId: runs[index], ScopeRunId: runs[index], DeviceId: world.self, Reachable: true}},
			&ProgramLocalAgent{AgentId: helper, cardId: step.AgentId, Name: "step-docs", Program: program.Id, RunId: NewId(), started: started, charge: &child,
				Measured: &AgentWorkMember{AgentId: helper, RunId: NewId(), ScopeRunId: runs[index], DeviceId: world.self, Reachable: true}})
	}
	// the Harness keeps its agents in no order
	for range 2 {
		slices.Reverse(world.local)
		page, err := world.list(t).Show(t.Context(), program.Id)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Runs) != len(runs) || page.Program.AgentsTotal != 2 {
			t.Fatalf("three runs of two agents show as %d runs of %d agents", len(page.Runs), page.Program.AgentsTotal)
		}
		for index, run := range page.Runs {
			at := len(runs) - 1 - index
			if run.RunId != runs[at] || !run.Started.Equal(world.now.Add(-starts[at])) || !slices.Equal(run.Agents, []string{"release", "step-docs"}) {
				t.Errorf("run %d of the page: %+v", index, run)
			}
			// the agent's day is counted on its latest run alone
			if (run.SpendTodayNanoUsd != nil) != (index == 0) {
				t.Errorf("run %d shows its agent's day as %v", index, run.SpendTodayNanoUsd)
			}
		}
		if page.Status == nil || page.Status.Run == nil || *page.Status.Run != runs[2] {
			t.Errorf("the program's status shows another run than its latest: %+v", page.Status)
		}
		spend := page.Runs[0].RefinementSpend
		if spend == nil || spend.RunNanoUsd != 600 || spend.PreviousPlainRunId == nil || *spend.PreviousPlainRunId != runs[1] ||
			spend.PreviousPlainNanoUsd == nil || *spend.PreviousPlainNanoUsd != 400 {
			t.Errorf("the refined run's spend: %+v", spend)
		}
	}
}

// Scheduled lists a paused run first, with what it waits on, then by next run; schedules unbuilt are named.
func TestProgramListScheduledPausedFirst(t *testing.T) {
	world := newTestProgramListWorld()
	soon, later, paused := world.program("Soon", "entry"), world.program("Later", "entry"), world.program("Paused", "entry")
	world.program("Unscheduled", "entry")
	view, err := world.list(t).List(t.Context(), &ProgramListArgs{Part: ProgramListPartScheduled})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Scheduled) != 0 || !slices.Contains(view.Unavailable, ProgramListUnavailable{Source: "schedules", Reason: "unavailable"}) {
		t.Fatalf("unbuilt schedules: %+v", view)
	}
	world.schedules = []*ProgramListSchedule{
		{ProgramId: later.Id, Trigger: "daily 09:00", Runner: "desk2", NextRun: world.now.Add(2 * time.Hour)},
		{ProgramId: soon.Id, Trigger: "every 1h", Runner: "desk2", NextRun: world.now.Add(time.Hour)},
		{ProgramId: paused.Id, Trigger: "daily 08:00", Runner: "desk2", Paused: true, WaitsOn: "approval_pending"},
	}
	view, err = world.list(t).List(t.Context(), &ProgramListArgs{Part: ProgramListPartScheduled})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, row := range view.Scheduled {
		names = append(names, row.Name)
	}
	if !slices.Equal(names, []string{"Paused", "Soon", "Later"}) || view.Scheduled[0].Schedule.WaitsOn != "approval_pending" {
		t.Fatalf("scheduled = %v", names)
	}
	if 0 < len(view.Running)+len(view.All)+len(view.Favorites)+len(view.Recent)+len(view.External) {
		t.Fatalf("one part asked, others answered: %+v", view)
	}
}

// Recent holds programs run within RecentWindow, newest first; All holds every program by name.
func TestProgramListRecentWindow(t *testing.T) {
	world := newTestProgramListWorld()
	window := DefaultProgramSettings().RecentWindow
	old, yesterday, lastWeek := world.program("old", "entry"), world.program("Yesterday", "entry"), world.program("last week", "entry")
	never := world.program("Never run", "entry")
	world.card("old-entry", old.Id, NewId(), "desk2", AgentStateIdle, window, window+time.Hour)
	world.card("yesterday-entry", yesterday.Id, NewId(), "desk2", AgentStateIdle, time.Hour, 24*time.Hour)
	world.card("week-entry", lastWeek.Id, NewId(), "desk2", AgentStateIdle, time.Hour, 7*24*time.Hour)
	list := world.list(t)
	view, err := list.List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(rows []*ProgramListRow) []Id {
		ids := []Id{}
		for _, row := range rows {
			ids = append(ids, row.Id)
		}
		return ids
	}
	if got := ids(view.Recent); !slices.Equal(got, []Id{yesterday.Id, lastWeek.Id}) {
		t.Fatalf("recent = %v", got)
	}
	if got := ids(view.All); !slices.Equal(got, []Id{lastWeek.Id, never.Id, old.Id, yesterday.Id}) {
		t.Fatalf("all = %v", got)
	}
	// the clock moves past the window
	world.now = world.now.Add(window)
	if view, err = list.List(t.Context(), nil); err != nil || len(view.Recent) != 0 {
		t.Fatalf("recent past the window = %+v, %v", view.Recent, err)
	}
}

// Search narrows Recent and All by name and description, case-folded.
func TestProgramListSearch(t *testing.T) {
	world := newTestProgramListWorld()
	named := world.program("Straße report", "entry")
	described := world.program("Weekly", "entry")
	described.Description = "Summarizes the STRASSE project."
	world.program("Other", "entry")
	view, err := world.list(t).List(t.Context(), &ProgramListArgs{Search: "strasse"})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.All) != 2 || view.All[0].Id != named.Id || view.All[1].Id != described.Id {
		t.Fatalf("search = %+v", view.All)
	}
	if _, err := world.list(t).List(t.Context(), &ProgramListArgs{Search: "line\nbreak"}); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("a search with a control character: %v", err)
	}
	if _, err := world.list(t).List(t.Context(), &ProgramListArgs{Part: "other"}); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("an unknown part: %v", err)
	}
}

// A removed import keeps its row, which says so. An installed one and any other program never do.
func TestProgramListRemovedImport(t *testing.T) {
	world := newTestProgramListWorld()
	installed, _ := testProgramImportDefinition(t)
	installed.Name = "Installed"
	removed, _ := testProgramImportDefinition(t)
	removed.Id = NewId()
	removed.Name = "Removed"
	removed.Import.Removed = true
	for _, program := range []*Program{installed, removed} {
		world.versions = append(world.versions, &ProgramVersion{Program: program, EntryId: NewId()})
	}
	world.program("Weekly", "entry")
	view, err := world.list(t).List(t.Context(), &ProgramListArgs{})
	if err != nil || len(view.All) != 3 {
		t.Fatalf("list %+v, %v", view, err)
	}
	for _, row := range view.All {
		if row.Removed != (row.Id == removed.Id) {
			t.Errorf("%s: removed %t", row.Name, row.Removed)
		}
	}
}

// Agents of no program list under External, with where a running one runs; retired ones do not.
func TestProgramListExternalAgents(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Program", "entry")
	world.card("entry", program.Id, NewId(), "desk2", AgentStateWorking, time.Minute, time.Hour)
	gateway := world.card("claude-code", Id{}, NewId(), "desk3", AgentStateWorking, time.Minute, time.Hour)
	gateway.Harness = "claude-code 2.1.300"
	world.card("cursor", Id{}, NewId(), "desk3", AgentStateIdle, time.Minute, time.Hour)
	retired := world.card("gone", Id{}, NewId(), "desk3", AgentStateIdle, time.Minute, time.Hour)
	retired.Retired = true
	view, err := world.list(t).List(t.Context(), &ProgramListArgs{Part: ProgramListPartExternal})
	if err != nil {
		t.Fatal(err)
	}
	if len(view.External) != 2 || view.External[0].Name != "claude-code" || !view.External[0].Running ||
		view.External[0].Place == nil || view.External[0].Place.Name != "desk3" || view.External[0].Harness != "claude-code 2.1.300" ||
		view.External[1].Name != "cursor" || view.External[1].Running || view.External[1].Place != nil {
		t.Fatalf("external = %+v", view.External)
	}
}

// Today's spend sums the charges of the program's agents; an unreadable spend view answers no figure, never a zero.
func TestProgramListSpendToday(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Spender", "entry", "child")
	other := world.program("Other", "entry")
	entry := world.card("entry", program.Id, world.self, "", AgentStateWorking, time.Minute, time.Hour)
	child := world.card("child", program.Id, NewId(), "desk2", AgentStateWorking, time.Minute, time.Hour)
	foreign := world.card("foreign", other.Id, NewId(), "desk2", AgentStateWorking, time.Minute, time.Hour)
	world.spend[entry.AgentId] = ProgramAgentSpend{TodayNanoUsd: 120_000_000, WindowNanoUsd: 500_000_000}
	world.spend[child.AgentId] = ProgramAgentSpend{TodayNanoUsd: 30_000_000, WindowNanoUsd: 30_000_000}
	world.spend[foreign.AgentId] = ProgramAgentSpend{TodayNanoUsd: 7_000_000_000, WindowNanoUsd: 7_000_000_000}
	list := world.list(t)
	view, err := list.List(t.Context(), &ProgramListArgs{Part: ProgramListPartRunning})
	if err != nil {
		t.Fatal(err)
	}
	spends := map[Id]int64{}
	for _, row := range view.Running {
		if row.SpendTodayNanoUsd == nil {
			t.Fatalf("no spend on %s", row.Name)
		}
		spends[row.Id] = *row.SpendTodayNanoUsd
	}
	if spends[program.Id] != 150_000_000 || spends[other.Id] != 7_000_000_000 {
		t.Fatalf("spend today = %v", spends)
	}
	world.spendErr = errors.New("spend view unreachable")
	view, err = list.List(t.Context(), &ProgramListArgs{Part: ProgramListPartRunning})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range view.Running {
		if row.SpendTodayNanoUsd != nil {
			t.Fatalf("an unread spend view answered %d", *row.SpendTodayNanoUsd)
		}
	}
	if !slices.Contains(view.Unavailable, ProgramListUnavailable{Source: "spend", Reason: "unavailable"}) {
		t.Fatalf("unavailable = %+v", view.Unavailable)
	}
}

// A program's page: the manifest's agents with role, model and live state, then those its runs launched, the
// declared edges and the launches the cards show, its runs newest first with their spend, and its trust's actions.
func TestProgramPageGraphLiveState(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Graph", "lead", "reviewer")
	program.Edges = []ProgramEdge{{From: "lead", To: "reviewer", Kind: ProgramEdgeMessages}}
	desk2 := NewId()
	firstLead := world.card("lead", program.Id, desk2, "desk2", AgentStateIdle, time.Hour, 48*time.Hour)
	reviewer := world.card("reviewer", program.Id, world.self, "", AgentStateWorking, time.Minute, time.Hour)
	reviewer.Parent = "lead-2"
	secondLead := world.card("lead-2", program.Id, desk2, "desk2", AgentStateWorking, time.Minute, 2*time.Hour)
	world.spend[firstLead.AgentId] = ProgramAgentSpend{TodayNanoUsd: 0, WindowNanoUsd: 900}
	world.spend[secondLead.AgentId] = ProgramAgentSpend{TodayNanoUsd: 50, WindowNanoUsd: 70}
	world.shares = []*ProgramListShare{{ProgramId: program.Id, ShareId: "share", Host: "programs-example"}}
	page, err := world.list(t).Show(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Nodes) != 3 || page.Nodes[0].Name != "lead" || page.Nodes[0].Role != "lead role" || page.Nodes[0].State != "idle" ||
		page.Nodes[0].Running || page.Nodes[1].Name != "reviewer" || !page.Nodes[1].Running ||
		page.Nodes[1].Place == nil || page.Nodes[1].Place.Kind != ProgramPlaceThisDevice ||
		page.Nodes[2].Name != "lead-2" || page.Nodes[2].Model != "example-model" || !page.Nodes[2].Running {
		t.Fatalf("nodes = %+v", page.Nodes)
	}
	wantEdges := []ProgramEdge{
		{From: "lead", To: "reviewer", Kind: ProgramEdgeMessages}, {From: "lead-2", To: "reviewer", Kind: ProgramEdgeLaunches},
	}
	if !slices.Equal(page.Edges, wantEdges) {
		t.Fatalf("edges = %+v", page.Edges)
	}
	if len(page.Runs) != 2 || page.Runs[0].Entry != "lead-2" || !page.Runs[0].Running ||
		!slices.Equal(page.Runs[0].Agents, []string{"lead-2", "reviewer"}) || page.Runs[0].RunId != secondLead.RunId ||
		*page.Runs[0].SpendTodayNanoUsd != 50 || *page.Runs[0].SpendWindowNanoUsd != 70 ||
		page.Runs[1].Entry != "lead" || page.Runs[1].Running || *page.Runs[1].SpendWindowNanoUsd != 900 {
		t.Fatalf("runs = %+v", page.Runs)
	}
	if len(page.Shares) != 1 || !slices.Equal(page.Actions, []string{"run", "stop", "favorite", "export", "share", "schedule"}) {
		t.Fatalf("shares %+v, actions %v", page.Shares, page.Actions)
	}
	program.Trusted = false
	if page, err = world.list(t).Show(t.Context(), program.Id); err != nil || page.Actions[len(page.Actions)-1] != "trust" {
		t.Fatalf("an untrusted program's actions: %+v, %v", page, err)
	}
	if _, err := world.list(t).Show(t.Context(), NewId()); !errors.Is(err, ErrProgramNotFound) {
		t.Fatalf("an unknown program's page: %v", err)
	}
}

// Favorite writes a new version with the star flipped on the newest, confirmed, as the person's own source, refusing
// a journal still holding an unpublished version; a star already standing writes nothing.
func TestProgramListFavoriteWritesNewVersion(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Starred", "entry")
	list := world.list(t)
	if _, err := list.Favorite(t.Context(), program.Id, true, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("unconfirmed star: %v", err)
	}
	ref, err := list.Favorite(t.Context(), program.Id, true, true)
	if err != nil || ref == nil || len(world.puts) != 1 {
		t.Fatalf("star: %+v, %v", ref, err)
	}
	put := world.puts[0]
	if !put.Program.Favorite || put.Program == program || *put.Replaces != world.versions[0].EntryId ||
		put.Source != RecordSourceApprover || !put.Confirmed || !put.NoPending || put.Program.Name != program.Name {
		t.Fatalf("put = %+v", put)
	}
	if program.Favorite {
		t.Fatal("the star changed the definition it read")
	}
	if ref, err := list.Favorite(t.Context(), program.Id, false, true); ref != nil || err != nil || len(world.puts) != 1 {
		t.Fatalf("unstarring an unstarred program: %+v, %v", ref, err)
	}
	if _, err := list.Favorite(t.Context(), NewId(), true, true); !errors.Is(err, ErrProgramNotFound) {
		t.Fatalf("an unknown program's star: %v", err)
	}
}

// Stop aborts this device's running agents of the program and no other program's, and lists the program's agents
// running elsewhere by where they run.
func TestProgramStopAbortsOnlyItsLocalAgents(t *testing.T) {
	world := newTestProgramListWorld()
	program, other := world.program("Stop me", "entry"), world.program("Keep me", "entry")
	abort := func(name string) func() {
		return func() { world.aborted = append(world.aborted, name) }
	}
	world.local = []*ProgramLocalAgent{
		{AgentId: NewId(), Name: "entry", Program: program.Id, Running: true, Abort: abort("entry")},
		{AgentId: NewId(), Name: "child", Program: program.Id, Running: true, Abort: abort("child")},
		{AgentId: NewId(), Name: "idle", Program: program.Id, Abort: abort("idle")},
		{AgentId: NewId(), Name: "other", Program: other.Id, Running: true, Abort: abort("other")},
		{AgentId: NewId(), Name: "external", Running: true, Abort: abort("external")},
	}
	// a card of this device's for a local agent is the Harness's to decide, never listed as elsewhere
	local := world.card("entry", program.Id, world.self, "", AgentStateWorking, time.Minute, time.Hour)
	local.AgentId = world.local[0].AgentId
	world.card("remote", program.Id, NewId(), "desk2", AgentStateWorking, time.Minute, time.Hour)
	world.card("remote-other", other.Id, NewId(), "desk2", AgentStateWorking, time.Minute, time.Hour)
	list := world.list(t)
	if _, err := list.Stop(t.Context(), program.Id, false); !errors.Is(err, ErrProgramConfirmationRequired) || 0 < len(world.aborted) {
		t.Fatalf("unconfirmed stop: %v, aborted %v", err, world.aborted)
	}
	result, err := list.Stop(t.Context(), program.Id, true)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(world.aborted)
	if !slices.Equal(world.aborted, []string{"child", "entry"}) || !slices.Equal(result.Stopped, []string{"child", "entry"}) {
		t.Fatalf("aborted %v, stopped %v", world.aborted, result.Stopped)
	}
	if len(result.Elsewhere) != 1 || result.Elsewhere[0].Name != "remote" || result.Elsewhere[0].Place.Name != "desk2" {
		t.Fatalf("elsewhere = %+v", result.Elsewhere)
	}
	if _, err := list.Stop(t.Context(), NewId(), true); !errors.Is(err, ErrProgramNotFound) {
		t.Fatalf("an unknown program's stop: %v", err)
	}
}

// A tagged sidecar lists, shows and stops the programs a person starts there, but refuses the person's star.
func TestTaggedSidecarRefusesPersonOnlyActs(t *testing.T) {
	world := newTestProgramListWorld()
	world.tagged = true
	program := world.program("CI", "entry")
	world.local = []*ProgramLocalAgent{{AgentId: NewId(), Name: "entry", Program: program.Id, Running: true, Abort: func() {}}}
	list := world.list(t)
	if _, err := list.Favorite(t.Context(), program.Id, true, true); !errors.Is(err, ErrProgramTaggedSidecar) || 0 < len(world.puts) {
		t.Fatalf("a tagged sidecar's star: %v", err)
	}
	if view, err := list.List(t.Context(), nil); err != nil || len(view.Running) != 1 {
		t.Fatalf("a tagged sidecar's list: %+v, %v", view, err)
	}
	page, err := list.Show(t.Context(), program.Id)
	if err != nil || !slices.Equal(page.Actions, []string{"run", "stop"}) {
		t.Fatalf("a tagged sidecar's page: %+v, %v", page, err)
	}
	if result, err := list.Stop(t.Context(), program.Id, true); err != nil || !slices.Equal(result.Stopped, []string{"entry"}) {
		t.Fatalf("a tagged sidecar's stop: %+v, %v", result, err)
	}
	// with no word on tagging the star is refused too, the closed reading
	list, err = NewProgramList(&ProgramListSources{Definitions: func(ctx context.Context) ([]*ProgramVersion, error) {
		return world.versions, nil
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := list.Favorite(t.Context(), program.Id, true, true); !errors.Is(err, ErrProgramTaggedSidecar) {
		t.Fatalf("a star with no tagging source: %v", err)
	}
}

// Every source a list cannot read is named, and only the definitions' failure fails it.
func TestProgramListNamesUnavailableSources(t *testing.T) {
	world := newTestProgramListWorld()
	world.program("Program", "entry")
	world.agentsErr = errors.New("agents repo unreachable")
	view, err := world.list(t).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []ProgramListUnavailable{
		{Source: "agents", Reason: "unavailable"}, {Source: "schedules", Reason: "unavailable"},
	}
	if !slices.Equal(view.Unavailable, want) || len(view.All) != 1 {
		t.Fatalf("unavailable = %+v", view.Unavailable)
	}
	failing, err := NewProgramList(&ProgramListSources{Definitions: func(ctx context.Context) ([]*ProgramVersion, error) {
		return nil, ErrProgramVaultUnavailable
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failing.List(t.Context(), nil); !errors.Is(err, ErrProgramVaultUnavailable) {
		t.Fatalf("unreadable definitions: %v", err)
	}
	if _, err := NewProgramList(&ProgramListSources{}, nil); !errors.Is(err, ErrProgramVaultUnavailable) {
		t.Fatalf("a list with no definitions: %v", err)
	}
}

// A missing duration does not distinguish a finite program with no
// default from a continuous one without an item window. The T14 page
// carries that signed distinction without changing the status object.
func TestProgramDeadlineOpenEndedPage(t *testing.T) {
	for _, step := range []struct {
		plan *AgentWorkPlan
		want bool
	}{
		{plan: nil, want: false},
		{plan: &AgentWorkPlan{Goal: "Finish this batch"}, want: false},
		{plan: &AgentWorkPlan{Goal: "Watch this inbox", OpenEnded: true}, want: true},
	} {
		world := newTestProgramListWorld()
		program := world.program("support", "lead")
		program.DeclaredWork = step.plan
		page, err := world.list(t).Show(t.Context(), program.Id)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(page)
		if err != nil {
			t.Fatal(err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatal(err)
		}
		if raw["deadline_seconds"] != nil || raw["item_deadline_seconds"] != nil || raw["open_ended"] == nil {
			t.Fatal("missing run scope or unexpected override")
		}
		var result ProgramPage
		if err := json.Unmarshal(body, &result); err != nil || result.OpenEnded == nil || *result.OpenEnded != step.want {
			t.Fatalf("incorrect run scope, want %v: %v", step.want, err)
		}
	}
	var old ProgramPage
	if err := json.Unmarshal([]byte(`{"entry":"lead"}`), &old); err != nil || old.OpenEnded != nil {
		t.Fatal("legacy response implied a finite run")
	}
}

// Changing a pick replaces only the reviewed entry agent. It cannot grant trust,
// change task defaults or carry an obsolete standing approval into a new manifest.
func TestProgramPickerVersionAndRole(t *testing.T) {
	world := newTestProgramListWorld()
	source := world.program("Reports", "writer", "editor")
	source.Trusted = false
	list := world.list(t)
	list.sources.ValidatePick = func(ctx context.Context, change *InferModelsChange) error {
		if change.Picks["files"] == "worker+mentor:expert" && !change.AcknowledgePair {
			return ErrModelsKeyInvalid
		}
		if change.Picks["files"] == "lost" {
			return ErrInferPickRequired
		}
		return nil
	}
	page, err := list.Show(t.Context(), source.Id)
	if err != nil || page.Pick == nil || page.Pick.Id != "example-model" || page.Pick.Version != world.versions[0].EntryId {
		t.Fatalf("page %+v, %v", page, err)
	}
	pick := &ProgramPick{Task: "files", Id: "worker+mentor:expert", Version: page.Pick.Version}
	apply := func(acknowledged, confirmed bool) error {
		return list.SetPick(t.Context(), source.Id, pick, acknowledged, confirmed)
	}
	if !errors.Is(apply(false, true), ErrModelsKeyInvalid) || !errors.Is(apply(true, false), ErrProgramConfirmationRequired) {
		t.Fatal("missing confirmation accepted")
	}
	pick.Version = NewId()
	if !errors.Is(apply(true, true), ErrProgramInvalid) {
		t.Fatal("stale version accepted")
	}
	pick.Version = page.Pick.Version
	world.tagged = true
	if !errors.Is(apply(true, true), ErrProgramTaggedSidecar) {
		t.Fatal("tagged edit accepted")
	}
	world.tagged = false
	pick.Id = "lost"
	if !errors.Is(apply(true, true), ErrInferPickRequired) || len(world.puts) != 0 {
		t.Fatal("unavailable row accepted")
	}
	before, err := ProgramManifestSha256(source)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"worker+mentor:expert", "worker+fallback:backup", "worker"} {
		previous := world.versions[0].EntryId
		pick.Version = previous
		pick.Id = id
		if err := apply(true, true); err != nil || len(world.puts) != i+1 {
			t.Fatalf("%s refused: %v", id, err)
		}
		write := world.puts[i]
		program := write.Program
		spec := program.Agents[0].Spec
		if write.Replaces == nil || *write.Replaces != previous || !write.Confirmed || !write.NoPending || write.Source != RecordSourceApprover ||
			program.Trusted || program.Agents[1].Spec.Model != "example-model" || source.Agents[0].Spec.Model != "example-model" ||
			spec.Task != "files" || spec.Model != "worker" || spec.Mentor != []string{"expert", "", ""}[i] || spec.MentorLabelAcknowledged != (i == 0) || spec.Fallback != []string{"", "backup", ""}[i] {
			t.Fatalf("wrong replacement %+v, entry %+v", write, spec)
		}
		digest, err := ProgramManifestSha256(program)
		if err != nil || digest == before {
			t.Fatalf("standing approval did not change: %v", err)
		}
		before = digest
		world.versions[0] = &ProgramVersion{Program: program, EntryId: NewId()}
		if got := programPickOf(world.versions[0]); got.Id != id || got.Task != "files" {
			t.Fatalf("saved %+v", got)
		}
	}
	pick.Version = world.versions[0].EntryId
	if err := apply(false, true); err != nil || len(world.puts) != 3 {
		t.Fatal("unchanged choice wrote another version")
	}
}

// A pick answers once the version it wrote is published, since a run started right after reads published versions
// alone. A version that has not landed is told as such, and an unchanged pick has nothing to wait for.
func TestProgramPickLandsBeforeItAnswers(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Reports", "writer")
	list := world.list(t)
	list.sources.ValidatePick = func(ctx context.Context, change *InferModelsChange) error { return nil }
	var written *RecordEntryRef
	put := list.sources.Put
	list.sources.Put = func(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error) {
		ref, err := put(ctx, args)
		written = ref
		return ref, err
	}
	landed := []*RecordEntryRef{}
	var landErr error
	list.sources.Land = func(ctx context.Context, refs []*RecordEntryRef) error {
		landed = append(landed, refs...)
		return landErr
	}
	pick := &ProgramPick{Task: "files", Id: "worker", Version: world.versions[0].EntryId}
	if err := list.SetPick(t.Context(), program.Id, pick, false, true); err != nil {
		t.Fatal(err)
	}
	if written == nil || !slices.Equal(landed, []*RecordEntryRef{written}) {
		t.Fatalf("the pick answered with %v landed, want %v", landed, written)
	}
	landErr = ErrRecordNotLanded
	pick.Id = "other"
	if err := list.SetPick(t.Context(), program.Id, pick, false, true); !errors.Is(err, ErrRecordNotLanded) {
		t.Fatalf("a version that did not land: %v", err)
	}
	world.versions[0] = &ProgramVersion{Program: world.puts[0].Program, EntryId: written.EntryId}
	pick.Id, pick.Version = "worker", written.EntryId
	if err := list.SetPick(t.Context(), program.Id, pick, false, true); err != nil || len(landed) != 2 || len(world.puts) != 2 {
		t.Fatalf("an unchanged pick wrote %d versions and waited for %d: %v", len(world.puts), len(landed), err)
	}
}
