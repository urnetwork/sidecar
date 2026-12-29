//go:build !ios_extension && !sidecar_http

// The run marks a Sidecar's router checks (InferMarkSource; DESIGN-COMPUTE §6.4, §8.9, §25.10, IC-20): a run's as the
// network's run store holds them (Sidecar.RunMarks), and a gateway binding's as the gateway that bound the call reads
// their union then (GatewayServer.BindingMarks). The binding carries its gateway, since a process may run several, the
// daemon's and one for each of its agents' containers, each with its own processes; a binding no gateway of this
// process made has no marks to read, which refuses its call.

package sidecar

import (
	"context"
	"fmt"
)

// The name the source installs under.
const inferMarksSourceName = "run-marks"

// Registers the marks source, which every Sidecar's router then checks remote calls with.
func init() {
	registerInferCheckSources(inferMarksSourceName, func(sidecar *Sidecar, sources *InferCheckSources) error {
		sources.Marks = &sidecarInferMarks{sidecar: sidecar}
		return nil
	})
}

// What reads the marks of the bindings it made: the gateway.
type inferBindingMarks interface {
	// The union of the marks of every run binding may name, as they stand now; an error where it cannot say.
	BindingMarks(ctx context.Context, binding *InferBinding) ([]string, error)
	// See InferMarkSource.
	BindingLimitedSessions(ctx context.Context, binding *InferBinding) ([]Id, error)
}

// A Sidecar's marks source.
type sidecarInferMarks struct {
	sidecar *Sidecar
}

var _ InferMarkSource = (*sidecarInferMarks)(nil)

// See InferMarkSource.
func (self *sidecarInferMarks) RunMarks(ctx context.Context, runId Id) ([]string, error) {
	return self.sidecar.RunMarks(ctx, runId)
}

// See InferMarkSource.
func (self *sidecarInferMarks) BindingMarks(ctx context.Context, binding *InferBinding) ([]string, error) {
	if binding == nil || binding.gateway == nil {
		return nil, fmt.Errorf("%w: no gateway here made the call's binding", ErrRunMarksUnread)
	}
	return binding.gateway.BindingMarks(ctx, binding)
}

// See InferMarkSource.
func (self *sidecarInferMarks) RunSession(ctx context.Context, runId Id) (Id, error) {
	runs, err := self.sidecar.Runs()
	if err != nil {
		return Id{}, fmt.Errorf("%w: %w", ErrRunMarksUnread, err)
	}
	return runs.Session(runId)
}

// See InferMarkSource.
func (self *sidecarInferMarks) BindingLimitedSessions(ctx context.Context, binding *InferBinding) ([]Id, error) {
	if binding == nil || binding.gateway == nil {
		return nil, fmt.Errorf("%w: no gateway here made the call's binding", ErrRunMarksUnread)
	}
	return binding.gateway.BindingLimitedSessions(ctx, binding)
}
