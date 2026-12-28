//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A schedule uses only the plan its person signed in to on the device that
// runs it, never one that another device of theirs holds.
package sidecar

import (
	"context"
	"testing"
)

// A successful check still needs a login on this exact device.
func TestScheduledPlanNeedsALoginHere(t *testing.T) {
	world, member, definitions, desktop := newTestPlanWorld(t)
	_, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("synthetic-renew", "synthetic-access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	other := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil, false)
	selection := ProgramScheduledModel{Model: "chatgpt-example", Agent: "lead"}
	check := func(ctx context.Context, request *InferRequest) error {
		if request.Model != selection.Model || len(request.Messages) != 0 {
			t.Fatal("schedule changed the selection or sent a prompt")
		}
		return nil
	}
	if checkScheduledPlanCopy(t.Context(), selection, PlanIdChatGpt, check, other.plans) != ErrScheduledPlanEnded {
		t.Fatal("a machine that never signed in could run")
	}
	if _, err := other.plans.Save(t.Context(), testPlanChatGptSave("synthetic-renew-here", "synthetic-access-here", testPlanHostIdLaptop)); err != nil {
		t.Fatal(err)
	}
	if err := checkScheduledPlanCopy(t.Context(), selection, PlanIdChatGpt, check, other.plans); err != nil {
		t.Fatal(err)
	}
	limited := func(context.Context, *InferRequest) error { return &InferError{Code: InferErrorPlanLimit} }
	if checkScheduledPlanCopy(t.Context(), selection, PlanIdChatGpt, limited, other.plans) != ErrScheduledPlanLimit {
		t.Fatal("a limited plan was runnable")
	}
	offline := func(context.Context, *InferRequest) error {
		return &InferError{Code: InferErrorModelRefused, Reason: InferRefusedRuleConnection}
	}
	if checkScheduledPlanCopy(t.Context(), selection, PlanIdChatGpt, offline, other.plans) != ErrScheduledModelAway {
		t.Fatal("a device that is offline has lost its plan")
	}
}
