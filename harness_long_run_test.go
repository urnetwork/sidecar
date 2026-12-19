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
