//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Applications see the same paused response and retry interval through the gateway.
package sidecar

import (
	"net/http"
	"testing"
	"time"
)

// A paused call is unavailable until its retry time. A balance has no bearing on the decision.
func TestPausedGatewayResponse(t *testing.T) {
	now := time.Date(2026, 12, 1, 1, 2, 3, 0, time.UTC)
	got := gatewayErrorOfInfer(t.Context(), &InferError{Code: InferErrorPaused, RetryAtMs: now.Add(15 * time.Minute).UnixMilli()}, nil, now)
	if got.Status != http.StatusServiceUnavailable || got.Code != ComputeRefusalPaused || got.RetryAfter != 15*time.Minute {
		t.Fatalf("gateway pause %+v", got)
	}
}
