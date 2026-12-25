//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A Sidecar's own router with scripted answers, for the tests outside the package.

import (
	"context"
	"sync/atomic"
	"testing"
)

// A Sidecar's own router, which gives each call the receipt its record is made from, answering answers in turn, and
// the name of the model it runs.
func NewHarnessReceiptRouterForTest(t *testing.T, answers ...string) (InferRouter, string) {
	t.Helper()
	infer, _, _ := testInferHarnessStrengthCheck(t)
	host := &Sidecar{log: NewNoopLogger()}
	registration := newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: infer.router}, nil
	}, nil)
	host.compute.Store(newSidecarComputeComponents(host, []*sidecarComputeRegistration{registration}))
	t.Cleanup(host.closeComputeComponents)
	var turn atomic.Int32
	infer.direct.script = func(ctx context.Context, _ *InferCall, emit InferEmit) error {
		answer := answers[turn.Add(1)-1]
		emit(&InferEvent{Kind: InferEventStart})
		emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 12, OutputTokens: 7, ChargeNanoUsd: 4250}})
		emit(&InferEvent{Kind: InferEventText, Text: answer})
		return nil
	}
	return &harnessSidecarRouter{sidecar: host}, testHarnessResponseModel
}
