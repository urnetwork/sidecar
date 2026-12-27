//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"
)

// A write in the same batch as a plan must fail, even if the model says Go.
// Only a later turn following the person's native Go response may write.
func TestHarnessPlanFirstWaitsForPerson(t *testing.T) {
	for _, choice := range []string{"Stop", "Go"} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
			AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], "write": harnessToolSpecs["write"],
		}, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
		detach := world.harness.UiBroker().AttachPerson(agent.Run().Id())
		t.Cleanup(detach)
		log := harnessCollect(t, agent)
		router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Go","done":"Report saved","deadline":"in an hour","first_pass":["files"],"steps":[{"id":"files","title":"Create the report","state":"doing"}]}`},
			[3]string{"early", "write", `{"path":"report.txt","content":"early"}`}),
			harnessToolsCall([3]string{"late", "write", `{"path":"report.txt","content":"approved"}`}), harnessTextCall("Created report.txt"),
			harnessTextCall(`[{"criterion":"approved contents","met":true,"evidence":"approved"}]`))
		if err := agent.Prompt(t.Context(), "/plan Make a report", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventUiRequest)
		request := events[len(events)-1].UiRequest()
		if request.Method != HarnessUiSelect || !strings.Contains(request.Title, "Create the report") || !slices.Equal(request.Options, []string{"Go", "Steer", "Stop"}) {
			t.Fatalf("plan request %+v", request)
		}
		workspace := agent.(*harnessAgent).workspace
		if _, _, err := workspace.ReadFile("report.txt", 128); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("early write, %v", err)
		}
		if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &choice}); err != nil {
			t.Fatal(err)
		}
		events = log.until(t, HarnessEventAgentSettled)
		data, _, err := workspace.ReadFile("report.txt", 128)
		if choice == "Go" {
			if err != nil || string(data) != "approved" {
				t.Fatalf("after Go %q, %v", data, err)
			}
			requests := router.made()
			seen, err := json.Marshal(requests[1])
			if err != nil || !strings.Contains(string(seen), "planning is read-only") {
				t.Fatalf("first refusal %s, %v", seen, err)
			}
		} else if !errors.Is(err, fs.ErrNotExist) || harnessStopReason(events[len(events)-1]) != HarnessStopPlanPending {
			t.Fatalf("after Stop %q, %v", data, err)
		}
	}
}

// Stop ends a run held at its plan's review as aborted, whichever of the
// review's two questions is open, so a view tells it from a plan left waiting.
func TestHarnessPlanReviewStopped(t *testing.T) {
	for _, method := range []HarnessUiKind{HarnessUiSelect, HarnessUiInput} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
		t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
		log := harnessCollect(t, agent)
		router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Go","done":"Report saved","deadline":"in an hour","first_pass":["files"],"steps":[{"id":"files","title":"Create the report","state":"doing"}]}`}))
		if err := agent.Prompt(t.Context(), "/plan Make a report", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventUiRequest)
		if method == HarnessUiInput {
			steer := "Steer"
			if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: events[len(events)-1].UiRequest().Id, Value: &steer}); err != nil {
				t.Fatal(err)
			}
			events = log.until(t, HarnessEventUiRequest)
		}
		if asked := events[len(events)-1].UiRequest().Method; asked != method {
			t.Fatalf("the review asks by %s, want %s", asked, method)
		}
		agent.Abort()
		events = log.until(t, HarnessEventAgentSettled)
		aborted := false
		if settled := events[len(events)-1]; !settled.Decode("aborted", &aborted) || !aborted || harnessStopReason(settled) != HarnessStopAborted {
			t.Fatalf("a stopped review of %s settled aborted %t as %q", method, aborted, harnessStopReason(settled))
		}
	}
}

// DUE-15. With a deadline the person set, the first pass's reads go on while
// the plan's card waits, and nothing is written before Go (K-96).
func TestHarnessPlanFirstReadsOnUntilGo(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], "write": harnessToolSpecs["write"], "read": harnessToolSpecs["read"],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	workspace := agent.(*harnessAgent).workspace
	if _, err := workspace.WriteFile("notes.txt", []byte("synthetic notes")); err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, agent)
	router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Report","done":"Report saved","deadline":"in 20 minutes","first_pass":["files"],"steps":[{"id":"files","title":"Create the report","state":"doing","estimate":4,"makes":["report.txt"]}]}`}),
		harnessToolsCall([3]string{"notes", "read", `{"path":"notes.txt"}`}),
		harnessToolsCall([3]string{"early", "write", `{"path":"report.txt","content":"early"}`}),
		harnessTextCall("Ready."),
		harnessToolsCall([3]string{"late", "write", `{"path":"report.txt","content":"approved"}`}), harnessTextCall("Created report.txt"),
		harnessTextCall(`[{"criterion":"approved contents","met":true,"evidence":"approved"}]`))
	if err := agent.Prompt(t.Context(), "/plan Make a report in 20 minutes", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventUiRequest)
	request := events[len(events)-1].UiRequest()
	for range 4 {
		<-router.called
	}
	seen, err := json.Marshal(router.made()[3])
	if err != nil || !strings.Contains(string(seen), "synthetic notes") || !strings.Contains(string(seen), "planning is read-only") {
		t.Fatalf("the run did not read on alone before Go: %s, %v", seen, err)
	}
	if _, _, err := workspace.ReadFile("report.txt", 128); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("early write, %v", err)
	}
	choice := "Go"
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &choice}); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	if data, _, err := workspace.ReadFile("report.txt", 128); err != nil || string(data) != "approved" {
		t.Fatalf("after Go %q, %v", data, err)
	}
}

// A plan that does not fit the person's deadline is cut before its card is shown, so the person is asked about the plan
// that fits, and the turn that cuts it is told of no card.
func TestHarnessPlanFirstShowsThePlanThatFits(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"}).(*harnessAgent)
	t.Cleanup(world.harness.UiBroker().AttachPerson(agent.Run().Id()))
	log := harnessCollect(t, agent)
	const draft = `{"goal":"Report","done":"It parses","deadline":"in 20 minutes","first_pass":["count","charts"],"steps":[` +
		`{"id":"count","title":"Count rows","state":"todo","estimate":6},` +
		`{"id":"charts","title":"Draw charts","state":"todo","estimate":9,"after":["count"]}]}`
	fitted := strings.Replace(strings.Replace(draft, `["count","charts"]`, `["count"]`, 1), `"estimate":9`, `"estimate":9,"pass":"later"`, 1)
	router.script(harnessToolsCall([3]string{"draft", AgentToolWorkPlan, draft}), harnessToolsCall([3]string{"cut", AgentToolWorkPlan, fitted}),
		harnessTextCall("Ready."))
	if err := agent.Prompt(t.Context(), "/plan Count and draw in 20 minutes", nil); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		<-router.called
	}
	for index, shown := range []bool{false, false, true} {
		told, err := json.Marshal(router.made()[index])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(told), "The plan waits for your person's Go") != shown {
			t.Fatalf("request %d reads that a card is on show: %t, want %t", index, !shown, shown)
		}
	}
	events := log.until(t, HarnessEventUiRequest)
	request := events[len(events)-1].UiRequest()
	if _, card := agent.currentPlan(); request.Title != "Review the plan\n"+card {
		t.Fatalf("the person is asked about\n%s\nwhile the plan is\n%s", request.Title, card)
	}
	choice := "Stop"
	if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &choice}); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
}
