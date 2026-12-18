//go:build !ios_extension && !sidecar_http && !js

// Preserve declared work through validation, projection and program storage.

package sidecar

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"
)

const testAgentReleasePlan = `{"goal":"Cut a release","steps":[
 {"id":"A","title":"Changelog","state":"todo","estimate":2,"pass":1,"skeleton":true,"makes":["CHANGELOG"],
  "agent":{"instructions":"Prepare the changelog","model":"engy-glm-5.2-high","tools":["read"],"workspace":"branch"}},
 {"id":"B","title":"Version","state":"todo","estimate":4},
 {"id":"C","title":"Tag","state":"todo","after":["A","B"],"estimate":3},
 {"id":"D","title":"Announcement","state":"todo","after":["A"],"estimate":2,"pass":"later"}
]}`

// Preserve declared work through validation, projection and program storage.
func TestAgentWorkGraph(t *testing.T) {
	work := newTestAgentWorkHarness(t)
	work.accept(t, AgentToolWorkPlan, "graph", testAgentReleasePlan)
	view := work.snapshot()
	want := &AgentWorkGraph{Lanes: [][]string{{"A", "B"}, {"C", "D"}}, CriticalPath: []string{"B", "C"}, Estimate: 7, Ready: []string{"A", "B"}, BlockedBy: map[string]string{}}
	if !reflect.DeepEqual(view.Graph, want) || !view.Steps[0].Agent || view.Steps[3].Pass != AgentWorkLater {
		t.Fatalf("work plan %#v", view)
	}
	view.Steps[2].After[0] = "changed"
	view.Steps[0].Makes[0] = "changed"
	if work.snapshot().Steps[2].After[0] != "A" || work.snapshot().Steps[0].Makes[0] != "CHANGELOG" {
		t.Fatal("view mutated the graph")
	}
	update, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(testAgentReleasePlan), work.settings)
	if err != nil {
		t.Fatal(err)
	}
	plan := update.Plan
	copy, err := ValidateAgentWorkPlan(plan, work.settings)
	if err != nil {
		t.Fatal(err)
	}
	copy.Steps[0].Agent.Tools[0] = "write"
	if plan.Steps[0].Agent.Tools[0] != "read" {
		t.Fatal("shared child's privileges")
	}
	plan.Steps[0].State = AgentWorkDone
	plan.Steps[1].State = AgentWorkFailed
	plan.Steps = append(plan.Steps, AgentWorkStep{Id: "E", Title: "Publish", State: AgentWorkTodo, After: []string{"C"}})
	graph, err := plan.Graph()
	if err != nil || !slices.Equal(graph.Ready, []string{"D"}) || graph.BlockedBy["C"] != "B" || graph.BlockedBy["E"] != "B" {
		t.Fatalf("failed step %#v: %v", graph, err)
	}
	data, err := encodeProgramDeclaredWork(plan, work.settings)
	if err != nil {
		t.Fatal(err)
	}
	restored, canonical, err := decodeProgramDeclaredWork(data, work.settings)
	if err != nil || !bytes.Equal(data, canonical) || !reflect.DeepEqual(restored, plan) {
		t.Fatalf("program lost graph %s: %v", data, err)
	}
}

// Reject invalid edges, passes and child declarations.
func TestAgentWorkGraphRefusals(t *testing.T) {
	settings := DefaultAgentWorkSettings()
	for _, fields := range []string{
		`"after":["A"]`, `"after":["Z"]`, `"after":["B","B"]`, `"after":["B"]`, `"pass":2`, `"pass":"soon"`,
		`"pass":"later","skeleton":true`, `"estimate":-1`, `"agent":{"instructions":"run"}`,
		`"agent":{"instructions":"run","model":"engy-glm-5.2-high","workspace":"outside"}`,
	} {
		raw := `{"goal":"release","steps":[{"id":"A","title":"Version","state":"todo",` + fields + `},{"id":"B","title":"Tag","state":"todo","after":["A"]}]}`
		if _, err := decodeAgentWorkUpdate(AgentToolWorkPlan, []byte(raw), settings); !errors.Is(err, ErrAgentToolArguments) {
			t.Errorf("accepted %s: %v", fields, err)
		}
	}
}
