//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
)

// One of the methods for the public names of a computer's own ports, by the daemon's name for it, and its params
// (harness_remote_names.go).
type HarnessNamesCall struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// What the method answers on that computer's own daemon, or by its id why it refused: an error's text stays there.
type HarnessNamesReply struct {
	Answer  json.RawMessage `json:"answer,omitempty"`
	Refusal string          `json:"refusal,omitempty"`
}

// HarnessNamesReply.Refusal.
const (
	// The device publishes no names: a phone, a browser, an enclave.
	HarnessNamesRefusalNone = "none"
	// It publishes no such name.
	HarnessNamesRefusalAbsent = "absent"
	// The name can't be filed again that way (ErrTlsRefileRefused).
	HarnessNamesRefusalRefused = "refused"
	// The params are none.
	HarnessNamesRefusalInvalid = "invalid"
	// Anything else: it can't be done now.
	HarnessNamesRefusalUnavailable = "unavailable"
)

// Answers the person's other devices for the public names of this one's ports. An error tells them only that it was
// refused.
type HarnessNamesHandler func(ctx context.Context, call *HarnessNamesCall) (*HarnessNamesReply, error)
