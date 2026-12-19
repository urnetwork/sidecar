//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// Check the approval workflow over the in-process scripted model and its real router.
package sidecar_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Exercise the actual INFER router over the synthetic model. Each call
// requires the result of its predecessor in the journaled context.
func TestSafetyWorkflowScriptedModel(t *testing.T) {
	raw, err := os.ReadFile("testdata/safety/e2e/calendar_and_fetch.json")
	if err != nil {
		t.Fatal(err)
	}
	var turns []*computetest.ScriptedTurn
	if err := json.Unmarshal(raw, &turns); err != nil {
		t.Fatal(err)
	}
	if len(turns) != 4 {
		t.Fatal("expected a read, a fetch, a calendar action and a reply")
	}
	for _, turn := range turns {
		if turn == nil || turn.Match == nil {
			t.Fatal("missing the message which triggers this turn")
		}
	}
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{Turns: turns})
	if err != nil {
		t.Fatal(err)
	}
	router, err := model.Router(nil)
	if err != nil {
		t.Fatal(err)
	}
	sidecar.CheckSafetyWorkflowTurn(t, router, computetest.ScriptedModelDefaultName)
	if len(model.Calls()) != len(turns) {
		t.Fatal("expected each scripted turn exactly once")
	}
}
