//go:build !ios_extension && !sidecar_http

// A real Responses limit against the synthetic company's listener.
package sidecar_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The issuer sees nothing from a second call before the promised reset.
func TestPlanLimitSecondCallHeldUntilReset(t *testing.T) {
	path := newTestPlanPath(t)
	reset := path.world.Clock().Now().Add(time.Minute).Truncate(time.Second)
	if err := path.api.Script(computetest.FakePlanTurn{Model: "plain", Status: http.StatusTooManyRequests, ResetAt: reset}); err != nil {
		t.Fatal(err)
	}
	stream, err := path.router.Infer(t.Context(), path.request)
	if err != nil {
		t.Fatal(err)
	}
	var failure *sidecar.InferError
	for event := range stream {
		if event.Kind == sidecar.InferEventError {
			failure = event.Error
		}
	}
	if failure == nil || failure.Code != sidecar.InferErrorPlanLimit || failure.RetryAtMs != reset.UnixMilli() {
		t.Fatalf("limit: %+v", failure)
	}
	now := path.world.Clock().Now()
	path.world.Advance(reset.Sub(now) - time.Millisecond)
	if _, err := path.router.Infer(t.Context(), path.request); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorPlanLimit || len(path.api.Requests()) != 2 {
		t.Fatalf("premature retry: %v", err)
	}
	path.world.Advance(time.Millisecond)
	path.answer()
	entry, err := path.deviceA.Plans.Get(t.Context(), sidecar.PlanIdGrok)
	if err != nil || entry.Connection.State != sidecar.ConnectionStateActive || entry.Connection.Plan.LimitedUntilMs != 0 || path.router.Priced() != 0 {
		t.Fatal("reset did not release the plan alone")
	}
}

// A stored preference is one bit on this login, and only the person can change it.
func TestPlanLimitStandingWaitSaved(t *testing.T) {
	path := newTestPlanPath(t)
	_, end := path.deviceA.TestSignin(sidecar.DefaultPlanSettings(), path.world.Clock(), false)
	if end.SetLimitWait(t.Context(), sidecar.SidecarActMcp, sidecar.PlanIdGrok, true) == nil {
		t.Fatal("unconfirmed preference")
	}
	if err := end.SetLimitWait(t.Context(), sidecar.SidecarActConfirmed, sidecar.PlanIdGrok, true); err != nil {
		t.Fatal(err)
	}
	login, err := path.deviceA.Plans.Get(t.Context(), sidecar.PlanIdGrok)
	if err != nil || !login.Connection.Plan.WaitAtLimit {
		t.Fatal("standing wait did not persist")
	}
}
