//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A program's next run starts from the graph its last approved plan left (DESIGN-COMPUTE §34.8), and a plan nobody
// approved is not kept.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A programs double that notes each plan it is asked to keep.
type testHarnessKeptPrograms struct {
	*testHarnessPrograms
	works chan *AgentWorkPlan
	// how each question to the person ended, nil where nobody is asked. No answer comes
	ended chan error
}

// Hands the plan to the test.
func (self *testHarnessKeptPrograms) KeepProgramWork(ctx context.Context, programId Id, plan *AgentWorkPlan) error {
	self.works <- plan
	if self.ended == nil {
		return nil
	}
	<-ctx.Done()
	self.ended <- ctx.Err()
	return ctx.Err()
}

// Whether the plan waits for the person's answer.
func (self *testHarnessKeptPrograms) AsksForProgramWork() bool { return self.ended != nil }

// A child agent for each step of testAgentReleasePlan, its first pass included.
func testProgramReleaseWork(t *testing.T) *AgentWorkPlan {
	t.Helper()
	agent := func(instructions string) *AgentWorkLaunch {
		return &AgentWorkLaunch{Instructions: instructions, Model: harnessTestModel}
	}
	return &AgentWorkPlan{Goal: "Cut a release", Steps: []AgentWorkStep{
		{Id: "A", Title: "Changelog", State: AgentWorkTodo, Estimate: 2, Agent: agent("Write the changelog")},
		{Id: "B", Title: "Version", State: AgentWorkTodo, Estimate: 4, Agent: agent("Set the version")},
		{Id: "C", Title: "Tag", State: AgentWorkTodo, Estimate: 3, After: []string{"A", "B"}, Agent: agent("Tag it")},
		{Id: "D", Title: "Announcement", State: AgentWorkTodo, Estimate: 2, After: []string{"A"}, Agent: agent("Announce it")},
	}}
}

// A run of a program that declares a graph starts the ready steps before its first model call and runs the rest as
// their needs end; the run's journal replays to the same work. A program that plans first shows the declared plan for
// review instead, and starts nothing before Go.
func TestProgramRunStartsFromDeclaredWork(t *testing.T) {
	for _, planFirst := range []bool{false, true} {
		program := testRunProgram(true)
		if !planFirst {
			// a prompt program whose own /plan had its Go
			program.Kind, program.Inputs, program.startingPrompt = ProgramKindPrompt, nil, "/plan Cut a release"
		}
		program.DeclaredWork = testProgramReleaseWork(t)
		program.DeclaredWork.Steps[0].State, program.DeclaredWork.Steps[0].Note = AgentWorkDone, "an earlier run's"
		program.Agents[0].Spec.PlanFirst = planFirst
		world := newTestProgramRunWorldWithTools(t, program, nil, harnessAgentTestSpecs())
		// the harness closes once the plan's last update is out, which waits on this clock
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		for range 24 {
			world.router.script(harnessTextCall("Complete."))
		}
		inputs := testRunInputs()
		if !planFirst {
			inputs = nil
		}
		result, err := world.run.Start(t.Context(), &ProgramRunArgs{Program: program.Id, Inputs: inputs, Confirmed: true,
			started: func(harness *Harness, agentId Id) {
				// the plan's card shows only where the person watches the run
				if agent, ok := harness.Agent(agentId); planFirst && ok {
					t.Cleanup(harness.UiBroker().AttachPerson(agent.Run().Id()))
				}
			}})
		if err != nil {
			t.Fatal(err)
		}
		if planFirst {
			guard := time.After(testScaled(30 * time.Second))
			var request *HarnessUiRequest
			for request == nil {
				select {
				case event := <-world.events:
					if event.Type == HarnessEventUiRequest {
						request = event.UiRequest()
					}
				case <-guard:
					t.Fatal("the declared plan was not shown for review")
				}
			}
			if !strings.Contains(request.Title, "Critical path · B → C · 7 min") || len(world.router.made()) != 0 {
				t.Fatalf("the review %+v after %d calls", request, len(world.router.made()))
			}
			choice := "Go"
			if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &choice}); err != nil {
				t.Fatal(err)
			}
		}
		lead := world.idle(t, result.Agent).(*harnessAgent)
		settings := world.harness.workSettings()
		guard := time.After(testScaled(30 * time.Second))
		for finished := false; !finished; {
			view := lead.run.work.snapshot(world.clock.Now(), settings)
			finished = view != nil && view.Counts.Done == 4
			select {
			case <-world.events:
			case <-guard:
				heard := []string{}
				for _, request := range world.router.made() {
					heard = append(heard, request.Messages[len(request.Messages)-1].Text())
				}
				t.Fatalf("plan first %t: the graph stopped at %+v, each request ending in %.400q", planFirst, view, heard)
			}
		}
		world.idle(t, result.Agent)
		said := false
		for _, request := range world.router.made() {
			for _, message := range request.Messages {
				said = said || strings.Contains(message.Text(), "This program keeps the plan below")
				if strings.Contains(message.Text(), "an earlier run's") {
					t.Fatal("the run was told of an earlier run's progress")
				}
			}
		}
		if !said {
			t.Fatal("the agent was not told of the plan it started from")
		}
		nodes, err := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), lead.run.Id())
		if err != nil {
			t.Fatal(err)
		}
		replayed := &HarnessRun{runId: lead.run.Id()}
		if _, err := replayed.replayWork(t.Context(), nodes, 1, settings); err != nil {
			t.Fatal(err)
		}
		if view := replayed.work.snapshot(world.clock.Now(), settings); view == nil || view.Counts.Done != 4 {
			t.Fatalf("the journal replays to %+v", view)
		}
	}
}

// The device's own journal takes a program's plan of any length its settings allow, and a restart replays it. The journal
// keeps an entry past 16 KiB only by setting its largest strings apart, and a plan's are all small.
func TestProgramRunRecordsALongDeclaredPlan(t *testing.T) {
	for _, count := range []int{4, 100} {
		world := newHarnessRecordTestWorld(t, nil, nil)
		// the harness closes once the plan's last update is out, which waits on this clock
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, nil).(*harnessAgent)
		plan := &AgentWorkPlan{Goal: "Cut a release"}
		for i := range count {
			step := AgentWorkStep{Id: fmt.Sprintf("step-%03d", i), State: AgentWorkTodo, Estimate: 2,
				Title: fmt.Sprintf("Bring service %03d over to the new release and take its old one down", i),
				Note:  fmt.Sprintf("Service %03d answers its health check on the new release before the old one goes, and its owner knows", i)}
			if i != 0 {
				step.After = []string{fmt.Sprintf("step-%03d", i-1)}
			}
			plan.Steps = append(plan.Steps, step)
		}
		agent.programWork = plan
		log := harnessCollect(t, agent)
		world.router.script(harnessTextCall("The release is under way."))
		harnessPromptIdle(t, agent, "Cut a release")
		events := log.until(t, HarnessEventAgentSettled)
		if end := events[len(events)-1]; harnessStopReason(end) != HarnessStopEnded || len(world.router.made()) == 0 {
			message := ""
			end.Decode("errorMessage", &message)
			t.Fatalf("%d steps: the run ended %q after %d calls: %s", count, harnessStopReason(end), len(world.router.made()), message)
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		replayed := &HarnessRun{runId: agent.run.Id()}
		if _, err := replayed.replayWork(t.Context(), testPinsRecordedNodes(t, world), 1, world.harness.workSettings()); err != nil {
			t.Fatalf("%d steps: %v", count, err)
		}
		held, _ := replayed.work.deadlinePlan()
		if held == nil || len(held.Steps) != count || held.Steps[count-1].Title != plan.Steps[count-1].Title || held.Goal != plan.Goal {
			t.Fatalf("%d steps: the restart holds %+v", count, held)
		}
	}
}

// The plan the person's Go approved is kept with the program, and one they stopped, or a tainted run's, is not.
func TestHarnessKeepsApprovedProgramWork(t *testing.T) {
	for _, c := range []struct {
		choice string
		taint  bool
		kept   bool
	}{{choice: "Go", kept: true}, {choice: "Stop"}, {choice: "Go", taint: true}} {
		router := newHarnessScriptedRouter(t)
		programs := &testHarnessKeptPrograms{testHarnessPrograms: &testHarnessPrograms{}, works: make(chan *AgentWorkPlan, 4)}
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
			AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, &HarnessArgs{Programs: programs})
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
		t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
		log := harnessCollect(t, agent)
		router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
			`{"goal":"Cut a release","steps":[{"id":"A","title":"Changelog","state":"doing","note":"halfway"},{"id":"B","title":"Tag","state":"todo","after":["A"]}]}`}),
			harnessTextCall("Complete."), harnessTextCall("Complete."))
		if err := agent.Prompt(t.Context(), "/plan Cut a release", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventUiRequest)
		if c.taint {
			if err := agent.Run().Taint(t.Context(), RunTaintUntrustedData); err != nil {
				t.Fatal(err)
			}
		}
		if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: events[len(events)-1].UiRequest().Id, Value: &c.choice}); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		select {
		case plan := <-programs.works:
			if !c.kept || len(plan.Steps) != 2 || plan.Steps[0].State != AgentWorkTodo || plan.Steps[0].Note != "" || plan.Steps[1].After[0] != "A" {
				t.Fatalf("%+v kept %+v", c, plan)
			}
		default:
			if c.kept {
				t.Fatalf("%+v kept no plan", c)
			}
		}
	}
}

// Where the person confirms the plan that is kept, as in a browser, the run doesn't wait for their answer: it is idle with
// the question open. The question outlives the run, and ends with the Harness.
func TestHarnessRunGoesOnWhileThePersonIsAskedToKeepItsPlan(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	programs := &testHarnessKeptPrograms{testHarnessPrograms: &testHarnessPrograms{}, works: make(chan *AgentWorkPlan, 4), ended: make(chan error, 4)}
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, &HarnessArgs{Programs: programs})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	log := harnessCollect(t, agent)
	router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan,
		`{"goal":"Cut a release","steps":[{"id":"A","title":"Changelog","state":"todo"},{"id":"B","title":"Tag","state":"todo","after":["A"]}]}`}),
		harnessTextCall("Complete."), harnessTextCall("Complete."))
	if err := agent.Prompt(t.Context(), "/plan Cut a release", nil); err != nil {
		t.Fatal(err)
	}
	events, choice := log.until(t, HarnessEventUiRequest), "Go"
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: events[len(events)-1].UiRequest().Id, Value: &choice}); err != nil {
		t.Fatal(err)
	}
	guard, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	select {
	case <-programs.works:
	case <-guard.Done():
		t.Fatal("nobody was asked about the plan")
	}
	if err := agent.WaitForIdle(guard); err != nil {
		t.Fatalf("the run waits for the answer: %v", err)
	}
	world.clock.Advance(time.Second)
	agent.Close()
	select {
	case err := <-programs.ended:
		t.Fatalf("the question ended with the run: %v", err)
	default:
	}
	world.harness.Close()
	select {
	case err := <-programs.ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the question ended with %v", err)
		}
	default:
		t.Fatal("the Harness closed with the question open")
	}
}

// A plan step that stops short names itself and why to the agent whose plan it is.
func TestHarnessStoppedStepSaysWhy(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	held := make(chan struct{})
	defer close(held)
	router.script(&harnessScriptedCall{events: harnessTextCall("never").events, release: held}, harnessTextCall("read"))
	receipt := &harnessStepReceipt{Goal: 1, Step: "docs version", Launch: "launch", State: AgentWorkDoing}
	child, err := world.harness.launchStep(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Instructions: "help"}, receipt)
	if err != nil {
		t.Fatal(err)
	}
	harnessLaunchRequest(t, router)
	child.Abort()
	request := harnessLaunchRequest(t, router)
	last := request.Messages[len(request.Messages)-1].Text()
	if !strings.Contains(last, `Step "docs version" stopped: it was stopped. The steps that need it cannot start.`) {
		t.Fatalf("the parent was told %q", last)
	}
	if err := parent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
}
