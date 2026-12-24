//go:build !ios_extension

// A gate built again while the one before it still spends (record_gate_flights.go, record_gate_restart.go): a use whose effect runs is
// passed over by the new gate's Reconcile and joined by its callers, a caller that comes during a look waits and then spends, and a use
// that ended since Reconcile made its list keeps its Outcome.

package sidecar

import (
	"bytes"
	"context"
	"testing"
)

// The effect runs through the first gate as the second one starts. Its Lookup proves that nothing is done, which holds only until it is.
func TestRebuiltGateLeavesARunningEffectAlone(t *testing.T) {
	world := newTestApprovalWorld(t)
	world.effect.lookupProvesNone = true
	stored := world.mailAction("someone@example.com")
	request := world.approved(stored)
	actionId := stored.ActionId(request.ApprovalId())
	world.effect.running = make(chan struct{}, 2)
	world.effect.release = make(chan struct{})
	first, retry := world.action(stored), world.action(stored)
	errs := make(chan error, 2)
	before := world.gate
	go func() {
		errs <- before.Authorize(context.Background(), first, nil)
	}()
	<-world.effect.running

	world.open()
	if world.gate == before {
		t.Fatal("the gate was not built again")
	}
	recordedCount, err := world.gate.Reconcile(t.Context())
	if err != nil || recordedCount != 0 {
		t.Errorf("reconcile recorded %d for a use that is being spent, %v", recordedCount, err)
	}
	if outcome := world.state(request.ApprovalId()).Outcome(actionId[:]); outcome != nil {
		t.Errorf("a use that is being spent has the outcome %s", outcome.State)
	}
	joined := make(chan struct{}, 1)
	world.gate.flights.onJoin = func(key string) {
		joined <- struct{}{}
	}
	after := world.gate
	go func() {
		errs <- after.Authorize(context.Background(), retry, nil)
	}()
	select {
	case <-joined:
	case <-world.effect.running:
		t.Error("the retry ran the effect beside the first")
	case err := <-errs:
		t.Errorf("the retry was answered while the effect ran: %v", err)
		errs <- err
	}
	close(world.effect.release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if runCount, effectCount := world.effect.counts(); runCount != 1 || effectCount != 1 {
		t.Errorf("%d runs, %d effects", runCount, effectCount)
	}
	if first.Outcome.State != ApprovalOutcomeDone || retry.Outcome.State != ApprovalOutcomeDone ||
		!bytes.Equal(first.Outcome.EffectRef, retry.Outcome.EffectRef) {
		t.Errorf("outcomes %+v and %+v", first.Outcome, retry.Outcome)
	}
	if outcome := world.state(request.ApprovalId()).Outcome(actionId[:]); outcome == nil || outcome.State != ApprovalOutcomeDone {
		t.Errorf("the record says %+v", outcome)
	}
}

// A caller that comes while a use is looked at waits for the look, and then completes the use, which the look left uncertain.
func TestCallerWaitsForARestartsLook(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored := world.mailAction("someone@example.com")
	request := world.approved(stored)
	world.reserveDirect(request, stored)
	looking, looked := make(chan struct{}), make(chan struct{})
	world.lookups[SidecarActionMail] = func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		close(looking)
		<-looked
		return world.effect.lookup(ctx, canonical, effectKey)
	}
	reconciled := make(chan error, 1)
	go func() {
		_, err := world.gate.Reconcile(context.Background())
		reconciled <- err
	}()
	<-looking
	joined := make(chan struct{}, 1)
	world.gate.flights.onJoin = func(key string) {
		joined <- struct{}{}
	}
	action := world.action(stored)
	authorized := make(chan error, 1)
	go func() {
		authorized <- world.gate.Authorize(context.Background(), action, nil)
	}()
	select {
	case <-joined:
	case err := <-authorized:
		t.Errorf("the caller did not wait for the look: %v", err)
		authorized <- err
	}
	if runCount, _ := world.effect.counts(); runCount != 0 {
		t.Errorf("%d runs during the look", runCount)
	}
	close(looked)
	if err := <-reconciled; err != nil {
		t.Fatal(err)
	}
	testGateExpectOutcome(t, "after the look", <-authorized, action, ApprovalOutcomeDone)
	outcomes := world.state(request.ApprovalId()).Outcomes
	if len(outcomes) != 2 || outcomes[0].State != ApprovalOutcomeUncertain || outcomes[1].State != ApprovalOutcomeDone {
		t.Errorf("%d outcomes, want the look's uncertain and then done: %+v", len(outcomes), outcomes)
	}
	if runCount, effectCount := world.effect.counts(); runCount != 1 || effectCount != 1 {
		t.Errorf("%d runs, %d effects", runCount, effectCount)
	}
}

// Two uses stand reserved. While the first is looked at the other is spent, so the list that Reconcile goes by is old for it.
func TestReconcileReadsAUseAgain(t *testing.T) {
	world := newTestApprovalWorld(t)
	actions := map[string]*StoredCanonicalAction{}
	approvals := map[string]Id{}
	for _, recipient := range []string{"a@example.com", "b@example.com"} {
		stored := world.mailAction(recipient)
		request := world.approved(stored)
		key := string(world.reserveDirect(request, stored))
		actions[key], approvals[key] = stored, request.ApprovalId()
	}
	other := ""
	world.lookups[SidecarActionMail] = func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		if other != "" {
			t.Error("a use that ended meanwhile was looked at")
			return world.effect.lookup(ctx, canonical, effectKey)
		}
		for key, stored := range actions {
			if key != string(effectKey) {
				other = key
				action := world.action(stored)
				testGateExpectOutcome(t, "the other use", world.gate.Authorize(ctx, action, nil), action, ApprovalOutcomeDone)
			}
		}
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	recordedCount, err := world.gate.Reconcile(t.Context())
	if err != nil || recordedCount != 1 {
		t.Errorf("reconcile recorded %d, %v", recordedCount, err)
	}
	outcomes := world.state(approvals[other]).Outcomes
	if len(outcomes) != 1 || outcomes[0].State != ApprovalOutcomeDone {
		t.Errorf("the other use has the outcomes %+v", outcomes)
	}
}
