//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The sidecar_testhooks seam for the session scenarios' stand-in engine (bench/session, cli/session_standin_test.go): a
// call as the engine of this device takes it, so that a model that the engine can't load yet reads the same words from
// another runtime. Only the sidecar_testhooks build has it (DESIGN-COMPUTE §22.4), so no shipped build runs a model that
// its release manifest does not pin.

package sidecar

import (
	"encoding/json"
	"errors"
	"slices"
)

// A call's conversation as LiteRT-LM takes it.
type InferEngineTurnsForTest struct {
	// The system text, without the run's salt.
	System string
	// The turns as a JSON array of the engine's messages: the run's mark in the first of the person's, the Harness's notes
	// at the end of the tools' results, every control token broken. The results of one turn's tool calls are one message.
	Turns json.RawMessage
	// The tools as a JSON array of function tools; nil for a call without any.
	Tools json.RawMessage
}

// Request as ur-engine would be sent it and would give it to LiteRT-LM (inferEngineRequestOf, inferEngineConversationOf).
func NewInferEngineTurnsForTest(request *InferRequest) (*InferEngineTurnsForTest, error) {
	if request == nil {
		return nil, errors.New("the engine's turns: a request")
	}
	taken, runMark := inferEngineRequestOf(request)
	system, history, last, err := inferEngineConversationOf(taken.Messages)
	if err != nil {
		return nil, err
	}
	turns := slices.Concat(history, []*inferEngineMessage{last})
	inferEngineMarkTurns(runMark, turns)
	encoded, err := json.Marshal(turns)
	if err != nil {
		return nil, err
	}
	converted := &InferEngineTurnsForTest{System: system, Turns: encoded}
	if 0 < len(taken.Tools) {
		if converted.Tools, err = inferEngineToolsJson(taken.Tools); err != nil {
			return nil, err
		}
	}
	return converted, nil
}
