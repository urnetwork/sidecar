//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

// A completed item rotates the working context while keeping the native
// run and a bounded status-only checkpoint.
func TestHarnessLongRunHandoff(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan], AgentToolWorkItems: harnessToolSpecs[AgentToolWorkItems], "write": harnessToolSpecs["write"],
	}, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "planner"})
	router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Sort files","open_ended":true,"steps":[{"id":"sort","title":"Sort","state":"doing"}]}`}),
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
