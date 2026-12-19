//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// Check the approval workflow over the in-process scripted model and its real router.
package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Exercise the actual INFER router over the synthetic model. Each call
// requires the result of its predecessor in the journaled context.
func TestSafetyWorkflowScriptedModel(t *testing.T) {
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{Turns: []*computetest.ScriptedTurn{
		{Match: &computetest.ScriptedMatch{UserText: "Check my schedule."}, ToolCalls: []*computetest.ScriptedToolCall{{Id: "read", Name: "read_context", Arguments: "{}"}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "read", ToolResultText: "ab"}, ToolCalls: []*computetest.ScriptedToolCall{{Id: "fetch", Name: "prepare_fetch", Arguments: "{}"}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "fetch", ToolResultText: "ok"}, ToolCalls: []*computetest.ScriptedToolCall{{Id: "event", Name: "prepare_event", Arguments: "{}"}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "event", ToolResultText: "ok"}, Text: []string{"Checked."}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	router, err := model.Router(nil)
	if err != nil {
		t.Fatal(err)
	}
	sidecar.CheckSafetyWorkflowTurn(t, router, computetest.ScriptedModelDefaultName)
}
