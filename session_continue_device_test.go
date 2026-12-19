//go:build !ios_extension && !sidecar_http && !js

// Two independently opened records on a synthetic signed member vault.
// No model or host lies outside the in-memory journal fixture.
package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Each host must derive the same active node, agent and context. A revoked
// reader, an interrupted claim and replay must never launch a second agent.
func TestSessionDeviceContinuationReadsBothVaults(t *testing.T) {
	ctx := t.Context()
	world := newTestSessionJournalWorld(t, nil, nil)
	source, _ := testSessionContinueSource(t, world, "Review the draft.", "Looks good.")
	sender := newTestSessionHarnessHost(t, world.world, false)
	receiver := newTestSessionHarnessHost(t, world.world, false)
	limited := world.world.device(false)
	plan, err := sender.continues.Plan(ctx, &sidecar.SessionContinueSpec{RunId: source.run.RunId})
	if err != nil {
		t.Fatal(err)
	}
	review := sidecar.HarnessDeviceReview{
		Target:         sidecar.HarnessDeviceTarget{Network: sidecar.NewId(), Member: world.world.memberId, Caller: sender.device.sidecarId, Device: receiver.device.sidecarId, Name: "desk"},
		ConfirmationId: sidecar.NewId(), AgentName: "reader", Plan: *plan,
	}
	store := sidecartest.NewFakeStore().Root()
	live := func() bool { return true }
	for i, edit := range []func(*sidecar.HarnessDeviceReview){
		func(r *sidecar.HarnessDeviceReview) { r.Target.Caller = limited.sidecarId },
		func(r *sidecar.HarnessDeviceReview) { r.Target.Device = sender.device.sidecarId },
		func(r *sidecar.HarnessDeviceReview) { r.Target.Member = sidecar.NewId() },
		func(r *sidecar.HarnessDeviceReview) { r.Plan.Private = !r.Plan.Private },
		func(r *sidecar.HarnessDeviceReview) { r.Plan.Tainted = !r.Plan.Tainted },
		func(r *sidecar.HarnessDeviceReview) { r.Plan.EntryId = sidecar.NewId() },
	} {
		changed := review
		edit(&changed)
		if got, err := receiver.continues.ReceiveDeviceContinuationForTest(ctx, changed, store, live); err == nil || got != nil {
			t.Fatalf("substitution %d: %v %v", i, got, err)
		}
	}
	interrupted := review
	interrupted.ConfirmationId = sidecar.NewId()
	checks := 0
	if _, err := receiver.continues.ReceiveDeviceContinuationForTest(ctx, interrupted, store, func() bool { checks++; return checks < 3 }); err == nil || checks != 3 {
		t.Fatalf("interrupted start: %v after %d checks", err, checks)
	}
	if _, err := receiver.continues.ReceiveDeviceContinuationForTest(ctx, interrupted, store, live); !errors.Is(err, sidecar.ErrSessionEnclaveReplay) {
		t.Fatalf("interrupted replay: %v", err)
	}
	got, err := receiver.continues.ReceiveDeviceContinuationForTest(ctx, review, store, live)
	if err != nil || got == nil || got.Plan == nil || got.NewRunId == (sidecar.Id{}) || got.NewRunId == plan.RunId ||
		got.Plan.AgentId != plan.AgentId || got.Plan.NodeId != plan.NodeId || got.Plan.EntryId != plan.EntryId || got.Plan.Enclave != nil {
		t.Fatalf("continued: %v %v", got, err)
	}
	if _, err := receiver.continues.ReceiveDeviceContinuationForTest(ctx, review, store, live); !errors.Is(err, sidecar.ErrSessionEnclaveReplay) {
		t.Fatalf("replay: %v", err)
	}
}
