//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
)

// One of the tuning's methods, by the tuning's own name for it, and its params (harness_remote_tune.go).
type HarnessTuneCall struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// The method's answer, or by its id why the tuning refused.
type HarnessTuneReply struct {
	Answer  json.RawMessage `json:"answer,omitempty"`
	Refusal string          `json:"refusal,omitempty"`
}

// HarnessTuneReply.Refusal of a device that runs no tuning.
const HarnessTuneRefusalNone = "none"

// Answers the person's other devices for this one's tuning. An error tells them only that it was refused.
type HarnessTuneHandler func(ctx context.Context, call *HarnessTuneCall) (*HarnessTuneReply, error)

// Installs what answers the person's other devices for this one's tuning, nil for nothing.
func (self *Sidecar) SetHarnessTune(handler HarnessTuneHandler) {
	self.harnessTune.Store(handler)
}

// What SetHarnessTune installed, nil for nothing.
func (self *Sidecar) harnessTuneHandler() HarnessTuneHandler {
	handler, _ := self.harnessTune.Load().(HarnessTuneHandler)
	return handler
}
