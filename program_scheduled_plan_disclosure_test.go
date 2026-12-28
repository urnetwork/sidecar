//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Carry a scheduled selection through the real router, credential
// store and local plan provider while keeping paid routes unused.
package sidecar_test

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A plan whose person allowed it for runs that nobody started, a schedule's among them.
func newTestScheduledPlanPath(t *testing.T) *testPlanPath {
	t.Helper()
	path := newTestPlanPath(t)
	_, end := path.deviceA.TestSignin(sidecar.DefaultPlanSettings(), path.world.Clock(), false)
	if err := end.SetBackground(t.Context(), sidecar.SidecarActConfirmed, sidecar.PlanIdGrok, true); err != nil {
		t.Fatal(err)
	}
	return path
}

// The previous personal acknowledgment is still valid on this clock.
// Only the exact active plan and current standing version may use it.
func TestScheduledPlanStandingAndPersonal(t *testing.T) {
	path := newTestScheduledPlanPath(t)
	before := len(path.api.Requests())
	ctx := path.router.ScheduledPlanCall(t, path.request)
	if len(path.api.Requests()) != before || path.router.Priced() != 0 {
		t.Fatal("a refusal or preflight reached a provider")
	}
	if err := path.api.Script(computetest.FakePlanTurn{Model: "plain", TextDeltas: []string{"answer"}, Usage: computetest.FakeInferenceUsage{InputTokens: 13, OutputTokens: 7}}); err != nil {
		t.Fatal(err)
	}
	stream, err := path.router.Infer(ctx, path.request)
	if err != nil {
		t.Fatal(err)
	}
	ended := false
	for event := range stream {
		if event.Kind == sidecar.InferEventError {
			t.Fatal(event.Error)
		}
		ended = event.Kind == sidecar.InferEventEnd
	}
	if !ended || len(path.api.Requests()) != before+1 || path.router.Priced() != 0 {
		t.Fatal("scheduled plan did not finish once on its own route")
	}
}

// A catalog refresh has no registered run or selected model. Even
// an active occurrence cannot lend it the prior personal consent.
func TestScheduledPlanRefusesListRefresh(t *testing.T) {
	path := newTestScheduledPlanPath(t)
	before := len(path.api.Requests())
	ctx := path.router.ScheduledPlanCall(t, path.request)
	path.world.Advance(24 * time.Hour)
	renewals := path.transport.Renewals()
	if _, err := path.router.Catalog(ctx); err != nil {
		t.Fatal(err)
	}
	if len(path.api.Requests()) != before || path.transport.Renewals() != renewals {
		t.Fatal("a scheduled list requested credentials or contacted the plan")
	}
	if path.model() == nil || len(path.api.Requests()) != before+1 {
		t.Fatal("the due refresh failed on the ordinary account")
	}
}
