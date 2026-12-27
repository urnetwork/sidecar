//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A status-file plan of the world's time: goal with steps of states, revision 1, reported by the agent.
func (self *testProgramListWorld) statusWork(goal string, states ...AgentWorkState) *AgentWorkSnapshot {
	work := &AgentWorkSnapshot{Goal: goal, GoalRevision: 1, Revision: 1, Source: "agent", UpdatedAt: self.now.Add(-time.Minute)}
	for i, state := range states {
		work.Steps = append(work.Steps, agentWorkStepView{Id: string(rune('a' + i)), Title: "Step " + string(rune('A'+i)), State: state})
		work.Counts.add(state, 1)
	}
	return work
}

// The status object carries exactly the v1 fields DESIGN-UI.md writes, at the top and in progress.
func testProgramStatusKeys(t *testing.T, status *ProgramStatus) {
	t.Helper()
	data, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	progress := map[string]json.RawMessage{}
	if err := json.Unmarshal(fields["progress"], &progress); err != nil {
		t.Fatal(err)
	}
	keys := func(fields map[string]json.RawMessage) []string {
		names := []string{}
		for name := range fields {
			names = append(names, name)
		}
		slices.Sort(names)
		return names
	}
	if got, want := keys(fields), []string{"activity", "busy", "devices_offline", "last_active", "needs_you", "program",
		"progress", "run", "runs_running", "v"}; !slices.Equal(got, want) {
		t.Fatalf("status keys %v, want %v", got, want)
	}
	if got, want := keys(progress), []string{"added", "done", "done_24h", "ended", "failed", "fraction", "goal", "kind",
		"open", "skipped", "source", "time_left_s", "total", "unit", "updated"}; !slices.Equal(got, want) {
		t.Fatalf("progress keys %v, want %v", got, want)
	}
	if string(fields["v"]) != "1" {
		t.Fatalf("v = %s", fields["v"])
	}
}

// The newest running run is shown: its entry agent's status plan drives the bar, its busiest agent the dot, and an
// ended earlier run, whose entry retired, counts in no running run; another program's agents stay out.
func TestProgramStatusShowsNewestRunningRunsEntryPlan(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Nightly review", "entry", "tester")
	other := world.program("Other", "entry")
	desk2 := NewId()
	// last night's run: ended, its entry retired with its final plan
	oldEntry := world.card("entry", program.Id, desk2, "desk2", AgentStateIdle, 10*time.Hour, 12*time.Hour)
	oldEntry.Retired = true
	oldEntry.Work = world.statusWork("Last night", AgentWorkDone, AgentWorkDone)
	// tonight's run on desk2: the entry waits, its tester works
	entry := world.card("entry", program.Id, desk2, "desk2", AgentStateWaiting, time.Minute, time.Hour)
	entry.Work = world.statusWork("Review tonight's changes", AgentWorkDone, AgentWorkFailed, AgentWorkDoing, AgentWorkTodo)
	entry.Activity = "waiting on tester"
	tester := world.card("tester", program.Id, desk2, "desk2", AgentStateWorking, time.Minute, 30*time.Minute)
	tester.Parent, tester.Activity = "entry", "running go test\n"
	world.card("entry", other.Id, desk2, "desk2", AgentStateWorking, time.Minute, time.Hour)

	list := world.list(t)
	status, err := list.Status(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	testProgramStatusKeys(t, status)
	if status.V != 1 || status.Program != program.Id || status.Run == nil || *status.Run != entry.RunId || status.RunsRunning != 1 {
		t.Fatalf("run selection: %+v", status)
	}
	if status.Busy != AgentStateWorking || status.Activity != "running go test" || status.NeedsYou != 0 || status.DevicesOffline != 0 {
		t.Fatalf("busy: %+v", status)
	}
	if status.LastActive == nil || !status.LastActive.Equal(world.now.Add(-time.Minute)) {
		t.Fatalf("last active: %v", status.LastActive)
	}
	progress := status.Progress
	if progress.Kind != AgentWorkProgressSteps || progress.Goal == nil || *progress.Goal != "Review tonight's changes" ||
		progress.Done != 1 || progress.Failed != 1 || progress.Open != 2 || progress.Total != 4 || progress.Fraction == nil ||
		*progress.Fraction != 0.5 || progress.Source == nil || *progress.Source != "agent" || progress.Ended != nil ||
		progress.Unit != nil || progress.TimeLeftS != nil {
		t.Fatalf("progress: %+v", progress)
	}

	// the page shows the same status, the shown run's plan, and each run's own state
	page, err := list.Show(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	if page.Status == nil || *page.Status.Run != entry.RunId || page.Work == nil || page.Work.Goal != "Review tonight's changes" ||
		len(page.Work.Steps) != 4 {
		t.Fatalf("page status %+v, work %+v", page.Status, page.Work)
	}
	if len(page.Runs) != 2 || page.Runs[0].RunId != entry.RunId || page.Runs[0].Busy != AgentStateWorking ||
		page.Runs[0].Progress == nil || page.Runs[0].Progress.Total != 4 {
		t.Fatalf("page runs: %+v", page.Runs)
	}
	ended := page.Runs[1]
	if ended.RunId != oldEntry.RunId || ended.Busy != AgentStateIdle || ended.Progress == nil || ended.Progress.Done != 2 {
		t.Fatalf("the ended run: %+v", ended)
	}

	// once tonight's run ends too, the newest run shows with no run running
	entry.Retired, tester.Retired = true, true
	entry.State, tester.State = AgentStateIdle, AgentStateIdle
	status, err = list.Status(t.Context(), program.Id)
	if err != nil || status.Run == nil || *status.Run != entry.RunId || status.RunsRunning != 0 || status.Busy != AgentStateIdle {
		t.Fatalf("after the run ended: %+v, %v", status, err)
	}
}

// Another device's stale working status, and an offline one, read as unreachable: the dot is offline only where no
// agent of the run is reachable, and each unreachable device counts once.
func TestProgramStatusOfflineOnlyWhereNoneIsReachable(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Support mail", "entry", "helper")
	desk2, desk3 := NewId(), NewId()
	entry := world.card("entry", program.Id, desk2, "desk2", AgentStateWorking, time.Hour, 2*time.Hour)
	helper := world.card("helper", program.Id, desk3, "desk3", AgentStateOffline, time.Minute, time.Hour)
	helper.Parent = "entry"
	list := world.list(t)
	status, err := list.Status(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	if status.Run == nil || *status.Run != entry.RunId || status.Busy != AgentStateOffline || status.DevicesOffline != 2 ||
		status.RunsRunning != 0 {
		t.Fatalf("every agent unreachable: %+v", status)
	}
	// the page names each unreachable device, not only how many there are
	unreachable := func() []string {
		page, err := list.Show(t.Context(), program.Id)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, place := range page.Unreachable {
			names = append(names, place.Name)
		}
		slices.Sort(names)
		return names
	}
	if names := unreachable(); !slices.Equal(names, []string{"desk2", "desk3"}) {
		t.Fatalf("the page names %q as unreachable", names)
	}
	// the helper comes back idle: the run is idle, and only the entry's device is offline
	helper.State = AgentStateIdle
	status, err = list.Status(t.Context(), program.Id)
	if err != nil || status.Busy != AgentStateIdle || status.DevicesOffline != 1 {
		t.Fatalf("one agent reachable: %+v, %v", status, err)
	}
	if names := unreachable(); !slices.Equal(names, []string{"desk2"}) {
		t.Fatalf("with one agent reachable the page names %q as unreachable", names)
	}
}

// A program with no run shows no run, idle, and no plan; a paused schedule needs the person; without the agents'
// cards no status is read, and the list's rows carry none rather than an idle one.
func TestProgramStatusWithoutRunsAndWithoutCards(t *testing.T) {
	world := newTestProgramListWorld()
	program := world.program("Weekly report", "entry")
	world.schedules = []*ProgramListSchedule{{ProgramId: program.Id, Trigger: "weekly", Runner: "this device", Paused: true,
		WaitsOn: "approval"}}
	list := world.list(t)
	status, err := list.Status(t.Context(), program.Id)
	if err != nil {
		t.Fatal(err)
	}
	testProgramStatusKeys(t, status)
	if status.Run != nil || status.RunsRunning != 0 || status.Busy != AgentStateIdle || status.NeedsYou != 1 ||
		status.LastActive != nil || status.Progress.Kind != AgentWorkProgressNone || status.Progress.Goal != nil ||
		status.Progress.Open != 0 {
		t.Fatalf("no run: %+v", status)
	}
	data, err := json.Marshal(status)
	if err != nil || !strings.Contains(string(data), `"run":null`) || !strings.Contains(string(data), `"goal":null`) {
		t.Fatalf("no run's JSON: %s, %v", data, err)
	}
	if _, err := list.Status(t.Context(), NewId()); !errors.Is(err, ErrProgramNotFound) {
		t.Fatalf("an unknown program: %v", err)
	}
	view, err := list.List(t.Context(), &ProgramListArgs{Status: true})
	if err != nil || len(view.All) != 1 || view.All[0].Status == nil || view.All[0].Status.NeedsYou != 1 {
		t.Fatalf("a row's status: %+v, %v", view, err)
	}
	view, err = list.List(t.Context(), &ProgramListArgs{})
	if err != nil || view.All[0].Status != nil {
		t.Fatalf("a row unasked carried a status: %+v, %v", view.All[0], err)
	}
	statuses, err := list.Statuses(t.Context())
	if err != nil || len(statuses.Programs) != 1 || statuses.Programs[0].Program != program.Id {
		t.Fatalf("every status: %+v, %v", statuses, err)
	}

	world.agentsErr = errors.New("agents repo unreachable")
	if _, err := list.Status(t.Context(), program.Id); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("a status without the cards: %v", err)
	}
	if _, err := list.Statuses(t.Context()); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("every status without the cards: %v", err)
	}
	view, err = list.List(t.Context(), &ProgramListArgs{Status: true})
	if err != nil || view.All[0].Status != nil {
		t.Fatalf("a row without the cards carried a status: %+v, %v", view.All[0], err)
	}
	page, err := list.Show(t.Context(), program.Id)
	if err != nil || page.Status != nil || page.Work != nil {
		t.Fatalf("a page without the cards carried a status: %+v, %v", page, err)
	}
	world.agentsErr = nil
	if _, err := list.Items(t.Context(), program.Id, &ProgramItemsArgs{Step: "a"}); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("items of a program with no run: %v", err)
	}
}

// This device's Harness runs a program's agent: the status is the Harness's own live measure of its plan, items
// and activity, the page shows its live plan, Items pages a step's whole list from the Harness, and the run elsewhere
// answers items_elsewhere; once the run settles its bar freezes where it stopped.
func TestProgramStatusFromThisDevicesHarness(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	lists := newTestProgramListWorld()
	lists.now = world.clock.Now()
	program := lists.program("Repo migration", "migrator")
	programId := program.Id
	// This program runs one worker. It has no model assigned to review the delivery.
	agent := world.agent(t, &HarnessAgentSpec{Name: "migrator", Program: &programId, Reviewer: &HarnessReviewer{Model: "auto", On: false}})
	planning := harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Migrate the repos","done":"Migrate every repo","first_pass":["scan","migrate"],"deadline":"in an hour","steps":[{"id":"scan","title":"Scan","state":"done"},{"id":"migrate","title":"Migrate","state":"doing"}]}`})
	items := harnessToolsCall([3]string{"items", AgentToolWorkItems,
		`{"step":"migrate","total":3,"items":[{"id":"r1","name":"billing-api","state":"done"},{"id":"r2","name":"search-ui","state":"failed","note":"tests time out"}]}`})
	answer := harnessTextCall("One repo left.")
	answer.release = make(chan struct{})
	release := sync.OnceFunc(func() { close(answer.release) })
	t.Cleanup(release)
	world.router.script(planning, items, answer)
	var localLock sync.Mutex
	sidecarId := lists.self
	list, err := NewProgramList(&ProgramListSources{
		Definitions: func(ctx context.Context) ([]*ProgramVersion, error) { return lists.versions, nil },
		Agents:      func(ctx context.Context) ([]*ProgramListAgent, error) { return lists.agents, nil },
		LocalAgents: func() ([]*ProgramLocalAgent, error) {
			localLock.Lock()
			defer localLock.Unlock()
			return programLocalAgentsOf(world.harness, sidecarId), nil
		},
		Tagged:    func() bool { return false },
		SidecarId: sidecarId,
		Now:       world.clock.Now,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	if err := agent.Prompt(ctx, "Migrate the repos.", nil); err != nil {
		t.Fatal(err)
	}
	// Observe the plan, items and held reply along with the live wait.
	// A prompt that already settled cannot supply the missing events.
	calls := 0
	seenItems, seenText := false, false
	var waiting *HarnessWaitRecord
	for calls < 3 || waiting == nil || !seenText {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-world.router.called:
			calls++
		case event := <-log.events:
			if event.Type == HarnessEventAgentSettled {
				t.Fatalf("run settled before the live report: %s", event.fields.str("stopReason"))
			}
			if event.Type == HarnessEventToolExecutionEnd && event.fields.str("toolCallId") == "items" {
				seenItems = true
			}
			if update := event.AssistantMessageEvent(); update != nil && update.Delta == "One repo left." {
				seenText = true
			}
			if wait := event.Wait(); seenItems && wait != nil && wait.Row == "K-6" && wait.Phase == HarnessWaitPhaseStart {
				waiting = wait
			}
		}
	}
	if got := len(world.router.made()); got != 3 {
		t.Fatalf("plan, items and reply made %d calls, want 3", got)
	}
	status, err := list.Status(ctx, program.Id)
	if err != nil {
		t.Fatal(err)
	}
	if status.Run == nil || *status.Run != agent.Run().Id() || status.RunsRunning != 1 || status.Busy != AgentStateWorking ||
		len(status.Waits) != 1 || status.Waits[0].Id != waiting.Id || status.Waits[0].Row != "K-6" ||
		status.DevicesOffline != 0 || status.LastActive == nil {
		t.Fatalf("live run: %+v", status)
	}
	progress := status.Progress
	if progress.Kind != AgentWorkProgressSteps || progress.Goal == nil || *progress.Goal != "Migrate the repos" ||
		progress.Total != 2 || progress.Done != 1 || progress.Source == nil || *progress.Source != "agent" ||
		progress.Fraction == nil || *progress.Fraction <= 0.5 || progress.Ended != nil {
		t.Fatalf("live progress: %+v", progress)
	}
	page, err := list.Show(ctx, program.Id)
	if err != nil || page.Work == nil || len(page.Work.Steps) != 2 || page.Work.Steps[1].Items == nil ||
		page.Work.Steps[1].Items.Total != 3 {
		t.Fatalf("the live plan on the page: %+v, %v", page.Work, err)
	}
	itemsPage, err := list.Items(ctx, program.Id, &ProgramItemsArgs{Step: "migrate"})
	if err != nil || itemsPage.Run != agent.Run().Id() || itemsPage.Page == nil || len(itemsPage.Page.Items) != 2 ||
		itemsPage.Page.Items[1].Name != "search-ui" {
		t.Fatalf("items: %+v, %v", itemsPage, err)
	}
	failed, err := list.Items(ctx, program.Id, &ProgramItemsArgs{Step: "migrate", State: AgentWorkFailed, Cells: 5})
	if err != nil || len(failed.Page.Items) != 1 || failed.Page.Items[0].Id != "r2" || len(failed.Page.Cells) != 1 {
		t.Fatalf("failed items: %+v, %v", failed, err)
	}
	if _, err := list.Items(ctx, program.Id, &ProgramItemsArgs{}); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("items without a step: %v", err)
	}
	// a newer run of the same program on another device: shown, and its items are read there
	elsewhere := lists.card("migrator", program.Id, NewId(), "desk2", AgentStateWorking, 0, 0)
	elsewhere.StatusTime = world.clock.Now()
	elsewhere.Started = world.clock.Now().Add(time.Second)
	status, err = list.Status(ctx, program.Id)
	if err != nil || *status.Run != elsewhere.RunId || status.RunsRunning != 2 {
		t.Fatalf("two runs: %+v, %v", status, err)
	}
	if _, err := list.Items(ctx, program.Id, &ProgramItemsArgs{Step: "migrate"}); !errors.Is(err, ErrProgramItemsElsewhere) {
		t.Fatalf("items of a run elsewhere: %v", err)
	}
	run := agent.Run().Id()
	if page, err := list.Items(ctx, program.Id, &ProgramItemsArgs{Step: "migrate", Run: &run}); err != nil || len(page.Page.Items) != 2 {
		t.Fatalf("items of the named local run: %+v, %v", page, err)
	}
	lists.agents = nil

	release()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.harness.settings.WorkUpdateMinInterval)
	status, err = list.Status(ctx, program.Id)
	if err != nil || status.Busy != AgentStateIdle || status.RunsRunning != 0 || status.Progress.Ended == nil ||
		*status.Progress.Ended != AgentWorkOutcomeEnded || status.Progress.TimeLeftS != nil {
		t.Fatalf("after the run settled: %+v, %v", status, err)
	}
}
