//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// A completed item rotates the working context while keeping the native
// run and a bounded status-only checkpoint.
func TestHarnessLongRunHandoff(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems], "write": harnessToolSpecs["write"],
	}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Sort files","done":"Each file sorted","deadline":"in an hour","first_pass":["sort"],"open_ended":true,"steps":[{"id":"sort","title":"Sort","state":"doing"}]}`}),
		harnessToolsCall([3]string{"items", AgentToolWorkItems, `{"step":"sort","items":[{"id":"blue","name":"private item name","note":"private item note","state":"done"},{"id":"green","name":"green","state":"todo"}]}`}),
		harnessTextCall("Finished first item."))
	harnessAmplifierPrompt(t, agent)
	data, _, err := agent.(*harnessAgent).workspace.ReadFile(".ur-progress-"+agent.Run().Id().String()+".json", 4096)
	var status harnessSessionHandoff
	if err != nil || json.Unmarshal(data, &status) != nil || status.Previous == "" || len(status.Items) != 2 || status.Items[0].Item != "blue" || strings.Contains(string(data), "private item") {
		t.Fatalf("checkpoint %s, %v", data, err)
	}
	requests := router.made()
	if len(requests) != 3 {
		t.Fatalf("requests %d", len(requests))
	}
	prompt, err := json.Marshal(requests[2].Messages)
	if err != nil || strings.Contains(string(prompt), "private item") || !strings.Contains(string(prompt), status.Previous) || !strings.Contains(string(prompt), "Check the result.") {
		t.Fatalf("handoff %s, %v", prompt, err)
	}
}

// An ordinary prompt is filed as a program of its own once it is admitted, and stays one conversation: a finished item
// starts no fresh session. A program's run starts one, with the messages that waited for that turn after the handoff.
func TestHarnessLongRunFollowsTheProgram(t *testing.T) {
	const handoff, steer, followUp = "Continue with the remaining items", "Use the blue folder.", "Work on the labels."
	for _, program := range []bool{false, true} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, nil)
		t.Cleanup(func() { world.clock.Advance(time.Second) })
		world.harness.programs = &testHarnessPrograms{}
		spec := &HarnessAgentSpec{Name: "planner"}
		if program {
			// no other model is here to review a program's result, which is on unless turned off
			spec.Reviewer = &HarnessReviewer{Model: "auto"}
			id := NewId()
			spec.Program = &id
		}
		agent := world.agent(t, spec)
		plan := func(sorted, labeled string) string {
			return `{"goal":"Sort files","done":"Each file sorted","deadline":"in an hour","first_pass":["sort","label"],"steps":[{"id":"sort","title":"Sort","state":"` +
				sorted + `"},{"id":"label","title":"Label","state":"` + labeled + `"}]}`
		}
		router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan("done", "todo")}), harnessTextCall("The files are sorted."),
			harnessToolsCall([3]string{"label", AgentToolWorkPlan, plan("done", "done")}), harnessTextCall("The files have labels."))
		agent.Steer(steer)
		agent.FollowUp(followUp)
		events := harnessAmplifierPrompt(t, agent)
		if inner := agent.(*harnessAgent); inner.spec.Program == nil || inner.promptProgram != nil {
			t.Fatal("the run has no program that stands")
		}
		requests := router.made()
		if len(requests) != 4 {
			reason, message := "", ""
			events[len(events)-1].Decode("stopReason", &reason)
			events[len(events)-1].Decode("errorMessage", &message)
			t.Fatalf("with a program %t, %d requests, ended %q %s", program, len(requests), reason, message)
		}
		var texts []string
		for _, request := range requests {
			data, err := json.Marshal(request.Messages)
			if err != nil {
				t.Fatal(err)
			}
			texts = append(texts, string(data))
		}
		if fresh := strings.Index(texts[1], handoff); (fresh >= 0) != program || strings.LastIndex(texts[1], steer) <= fresh {
			t.Fatalf("with a program %t, the steered turn was asked %s", program, texts[1])
		}
		// the clock comes with the handoff, since the tool results that carried it stayed behind
		if meter := strings.LastIndex(texts[1], harnessMeterLinePrefix+"1 of "); program && (meter <= strings.Index(texts[1], handoff) || !strings.Contains(texts[1][meter:], "0 of 60 min")) {
			t.Fatalf("the turn after the first item reads no clock: %s", texts[1])
		}
		// the follow-up finds the first item long done, so nothing takes its place
		if !strings.Contains(texts[2], followUp) || strings.LastIndex(texts[2], handoff) > strings.LastIndex(texts[2], followUp) {
			t.Fatalf("with a program %t, the follow-up was asked %s", program, texts[2])
		}
		// a handoff quotes the follow-up it answers, so its own list tells that it is new
		if strings.Contains(texts[3], `\"step\":\"label\",\"state\":\"done\"`) != program {
			t.Fatalf("with a program %t, the second item was handed off as %s", program, texts[3])
		}
	}
}

// A follow-up counts what the run finished before it. A plan that finishes nothing more then starts no fresh session,
// which would leave the conversation behind.
func TestHarnessLongRunFollowUpKeepsTheCount(t *testing.T) {
	const followUp, answer = "Work on the labels.", "The files are sorted."
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan]}, nil)
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	world.harness.programs = &testHarnessPrograms{}
	program := NewId()
	// no other model is here to review a program's result, which is on unless turned off
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner", Program: &program, Reviewer: &HarnessReviewer{Model: "auto"}})
	plan := func(id, labeled string) *harnessScriptedCall {
		return harnessToolsCall([3]string{id, AgentToolWorkPlan, `{"goal":"Sort files","done":"Each file sorted","deadline":"in an hour","first_pass":["sort","label"],"steps":[{"id":"sort","title":"Sort","state":"done"},{"id":"label","title":"Label","state":"` + labeled + `"}]}`})
	}
	router.script(plan("sorted", "todo"), harnessTextCall(answer), plan("labeling", "doing"), plan("labeled", "done"), harnessTextCall("The files have labels."))
	agent.FollowUp(followUp)
	harnessAmplifierPrompt(t, agent)
	requests := router.made()
	if len(requests) != 5 {
		t.Fatalf("%d requests", len(requests))
	}
	data, err := json.Marshal(requests[3].Messages)
	if err != nil || !strings.Contains(string(data), answer) || !strings.Contains(string(data), followUp) {
		t.Fatalf("after a plan that finished nothing more, the run was asked %s, %v", data, err)
	}
}

// A large list does not force an immediate compaction of the new context.
// The native work graph keeps the completed rows dropped from this preview.
func TestHarnessLongRunBoundedPreview(t *testing.T) {
	status := harnessSessionHandoff{Previous: "previous", Revision: 1}
	for _, id := range []string{"one", "two", "three"} {
		status.add(harnessItemStatus{Step: "sort", Item: id, State: AgentWorkDone}, 2)
	}
	status.add(harnessItemStatus{Step: "sort", Item: "next", State: AgentWorkTodo}, 2)
	full, err := status.encode(4096)
	if err != nil || status.Omitted != 2 || len(status.Items) != 2 {
		t.Fatalf("count cap: %+v %v", status, err)
	}
	bounded, err := status.encode(len(full) - 1)
	var preview harnessSessionHandoff
	if err != nil || json.Unmarshal(bounded, &preview) != nil || len(preview.Items) != 1 || preview.Items[0].Item != "next" || preview.Omitted != 3 || preview.Previous != status.Previous || len(status.Items) != 2 {
		t.Fatalf("byte cap: %s, %v", bounded, err)
	}
}

// An admitted enclave writes only in the identified workspace, using
// the normal container gate with the checklist encoded as literal JSON.
func TestHarnessLongRunEnclaveProgress(t *testing.T) {
	container := &harnessAmplifierContainer{}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{harnessToolBash: harnessToolSpecs[harnessToolBash]}, &HarnessArgs{Container: container})
	agent := world.agent(t, nil).(*harnessAgent)
	status := harnessSessionHandoff{Previous: "previous", Items: []harnessItemStatus{
		{Step: "sort", Item: "person's file", State: AgentWorkDoing},
	}}
	data, err := status.encode(4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.progressNote(t.Context(), data); err != nil || len(container.commands) != 0 {
		t.Fatalf("unknown workspace received a note: %v", err)
	}
	agent.enclaveDir = harnessAttemptSource
	if err := agent.progressNote(t.Context(), data); err != nil || len(container.commands) != 1 || !agent.run.Tainted() {
		t.Fatalf("expected one ordinary container command: %v", err)
	}
	command := container.commands[0][len(container.commands[0])-1]
	if strings.Contains(command, "person's file") || !strings.Contains(command, "person\\u0027s file") || !strings.HasSuffix(command, ".ur-progress-"+agent.run.Id().String()+".json") {
		t.Fatalf("wrong progress command: %s", command)
	}
	limited := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Container: container}).agent(t, nil).(*harnessAgent)
	limited.enclaveDir = harnessAttemptSource
	if err := limited.progressNote(t.Context(), data); err != nil || len(container.commands) != 1 {
		t.Fatalf("read-only workspace received a note: %v", err)
	}
}
