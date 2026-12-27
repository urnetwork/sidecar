//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A continuous program counts elapsed time independently for each item,
// including after replay of a completed turn.
package sidecar

import (
	"testing"
	"time"
)

// DUE-12. An upsert must not restart a clock or substitute a report for
// verified first-pass delivery.
func TestHarnessDeadlineContinuousItems(t *testing.T) {
	world, _ := newHarnessWorkEventWorld(t, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "support", programStart: true, continuousProgram: true, programItemWindow: 2 * time.Hour})
	start := world.clock.Now()
	const plan = `{"goal":"Support mail","open_ended":true,"done":"Each answer is checked","first_pass":["reply"],"steps":[{"id":"reply","title":"Answer a letter","state":"doing","estimate":15,"makes":["answer.json"]}]}`
	const first = `{"step":"reply","items":[{"id":"one","name":"First","state":"doing"}]}`
	const next = `{"step":"reply","items":[{"id":"one","name":"First","state":"doing"},{"id":"two","name":"Second","state":"doing"}]}`
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, plan}, [3]string{"arrived", AgentToolWorkItems, first})
	world.clock.Advance(40 * time.Minute)
	harnessWorkPrompt(t, world, agent, [3]string{"resume", AgentToolWorkPlan, plan}, [3]string{"another", AgentToolWorkItems, next})
	id := agent.Run().Id()
	if clock, err := world.harness.Deadline(agent.Id(), id); err != nil || !clock.Due.IsZero() {
		t.Fatalf("run clock %+v %v", clock, err)
	}
	query := HarnessWorkItemQuery{Step: "reply"}
	words := func(after time.Duration) string {
		t.Helper()
		page, err := world.harness.WorkItems(agent.Id(), id, query)
		if err != nil {
			t.Fatal(err)
		}
		clock := page.Deadlines["two"].at(start.Add(after))
		return clock.CardLine()
	}
	due := "due " + start.Add(160*time.Minute).Local().Format("3:04 pm")
	for after, want := range map[time.Duration]string{40 * time.Minute: "120 min left · " + due, 165 * time.Minute: "Overdue 5 min · " + due, 190 * time.Minute: "Stopped · " + due} {
		if line := words(after); line != want {
			t.Fatalf("after %s the item reads %q, want %q", after, line, want)
		}
	}
	world.clock.Advance(2 * time.Hour)
	page, err := world.harness.WorkItems(agent.Id(), id, query)
	if err != nil {
		t.Fatal(err)
	}
	prior, current := page.Deadlines["one"], page.Deadlines["two"]
	if !prior.Due.Equal(start.Add(2*time.Hour)) || prior.Phase != "stop" ||
		!current.Due.Equal(start.Add(160*time.Minute)) || current.Phase != "Overdue" || !current.GraceEnd.Equal(start.Add(190*time.Minute)) {
		t.Fatalf("item clocks %+v", page.Deadlines)
	}
	reader := &harnessTestRunReader{journal: world.journal}
	nodes, err := reader.Nodes(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	restored := &HarnessRun{runId: id}
	settings := world.harness.workSettings()
	if _, err := restored.replayWork(t.Context(), nodes, 0, settings); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(30 * time.Minute)
	reopened, err := restored.workItemPage(query, world.clock.Now(), settings)
	if err != nil || reopened.Deadlines["two"].Phase != "stop" || !reopened.Deadlines["one"].Due.Equal(prior.Due) {
		t.Fatalf("replayed clocks %+v %v", reopened, err)
	}
}
