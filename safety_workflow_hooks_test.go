//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// Verify the complete scripted approval flow on the native synthetic model.
package sidecar_test

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"io"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The script holds only synthetic prompts and tool results.
//
//go:embed testdata/safety/e2e/automatic_fetch_calendar.json
var testSafetyWorkflowScript []byte

// Exercise the actual INFER router over the synthetic model. Each call
// requires the result of its predecessor in the journaled context.
func TestSafetyWorkflowScriptedModel(t *testing.T) {
	var turns []*computetest.ScriptedTurn
	decoder := json.NewDecoder(bytes.NewReader(testSafetyWorkflowScript))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&turns); err != nil || len(turns) != 4 || decoder.Decode(new(any)) != io.EOF {
		t.Fatal("invalid automatic approval script", err)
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
