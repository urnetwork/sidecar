// Exercise the stop at admission, after a wait and after the durable provider claim.
package computeservice

import (
	"context"
	"errors"
	"testing"
)

// The fixture changes the observed stop at explicit lifecycle barriers.
type testEnclaveChainStop struct {
	stopped bool
	err     error
}

// A failed read deliberately returns false to exercise the error path.
func (self *testEnclaveChainStop) Standing(ctx context.Context) (bool, error) {
	return self.stopped, self.err
}

// No launch may depend on a missing stop reader, a failed read or an old approval.
func TestEnclaveCreatePaused(t *testing.T) {
	for _, stop := range []EnclaveChainStop{nil, &testEnclaveChainStop{stopped: true}, &testEnclaveChainStop{err: errors.New("private read failure")}} {
		orchestrator, store, provider, holds, _, request := newTestEnclaveLifecycle(t)
		orchestrator.chainStop = stop
		record, err := orchestrator.Create(t.Context(), request)
		if err != ErrEnclavePaused || record != nil || store.record != nil || holds.holds != 0 || provider.createCount != 0 {
			t.Fatal("a stopped launch committed work or exposed private state", record, err)
		}
	}
}

// Once an operation has dispatched, a matching replay still answers.
// Stop and cleanup stay available but a new incarnation cannot start.
func TestEnclaveStartPaused(t *testing.T) {
	orchestrator, store, provider, holds, _, request := newTestEnclaveLifecycle(t)
	initial, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	orchestrator.chainStop = &testEnclaveChainStop{stopped: true}
	replay, err := orchestrator.Create(t.Context(), request)
	if err != nil || replay == nil || replay.VmId != initial.VmId || provider.createCount != 1 {
		t.Fatal("a completed launch was lost on replay", err)
	}
	changed := *request
	changed.PricePerHourNanoUsd++
	authorization := *request.Authorization
	changed.Authorization = &authorization
	testPrepareEnclaveApproval(t, &changed)
	if record, err := orchestrator.Create(t.Context(), &changed); record != nil || err != ErrEnclavePaused {
		t.Fatal("a new request received a different launch's answer", err)
	}
	stopped, err := orchestrator.Stop(t.Context(), initial.Ref)
	if err != nil || stopped.State != enclaveStopped {
		t.Fatal("the payment stop blocked termination", err)
	}
	next := initial.Ref
	next.Incarnation++
	request.Authorization = nil
	request.ApprovedAction = nil
	request.Spec = testEnclaveLaunchSpec(t, next, request.SidecarId, request.Role, orchestrator.settings.Enclave.Formats)
	record, err := orchestrator.Start(t.Context(), request)
	if err != ErrEnclavePaused || record != nil || store.record.Ref != initial.Ref || provider.createCount != 1 || holds.holds != 1 {
		t.Fatal("a stopped start claimed a new incarnation", err)
	}
}

// The operator can set the stop during admission or during the first hold.
func TestEnclaveCreatePausedAfterWait(t *testing.T) {
	for _, afterHold := range []bool{false, true} {
		orchestrator, store, provider, holds, _, request := newTestEnclaveLifecycle(t)
		stop := &testEnclaveChainStop{}
		orchestrator.chainStop = stop
		if afterHold {
			store.afterCreating = func(*enclaveLease) { stop.stopped = true }
		} else {
			store.afterAccept = func(*EnclaveRecord) { stop.stopped = true }
		}
		_, err := orchestrator.Create(t.Context(), request)
		if !errors.Is(err, ErrEnclavePaused) || provider.createCount != 0 || provider.deleteCount != 0 {
			t.Fatal("a stop during a wait reached the provider", afterHold, err)
		}
		if afterHold {
			if holds.holds != 1 || holds.releases != 1 || store.record.State != enclaveFailed || !store.record.VmGone {
				t.Fatal("the first hold did not unwind")
			}
		} else if holds.holds != 0 || store.record.State != enclaveRequested {
			t.Fatal("the stopped request took a hold")
		}
		stop.stopped = false
		if _, err := orchestrator.Create(t.Context(), request); err != nil {
			t.Fatal("replay after the stop cleared", err)
		}
		if afterHold && provider.createCount != 0 || !afterHold && provider.createCount != 1 {
			t.Fatal("replay dispatched the wrong number of rooms", afterHold, provider.createCount)
		}
	}
}

// Pause immediately after the provisional month is held, while both
// ledger operations can still be withdrawn without any provider effect.
type testEnclavePausedMonth struct {
	testEnclaveMonthReserve
	stop *testEnclaveChainStop
}

// The stop may change independently of the person's earlier approval.
func (self *testEnclavePausedMonth) Reserve(ctx context.Context, record *EnclaveRecord) error {
	err := self.testEnclaveMonthReserve.Reserve(ctx, record)
	self.stop.stopped = true
	return err
}

// Pausing at either ledger boundary closes both reservation keys.
// Neither replay nor cleanup may create a room after this refusal.
func TestEnclaveCreatePausedWithMonth(t *testing.T) {
	for _, afterFirstHold := range []bool{false, true} {
		orchestrator, store, provider, holds, _, request := newTestEnclaveLifecycle(t)
		stop := &testEnclaveChainStop{}
		orchestrator.chainStop = stop
		calls := []string{}
		month := &testEnclavePausedMonth{testEnclaveMonthReserve: testEnclaveMonthReserve{calls: &calls}, stop: stop}
		orchestrator.monthly = month
		if afterFirstHold {
			orchestrator.monthly = &month.testEnclaveMonthReserve
			store.afterCreating = func(*enclaveLease) { stop.stopped = true }
		}
		request.ReserveMonth = new(true)
		testPrepareEnclaveApproval(t, request)
		failed, err := orchestrator.Create(t.Context(), request)
		if !errors.Is(err, ErrEnclavePaused) || failed == nil || !failed.VmGone || failed.State != enclaveFailed ||
			failed.StateCause != EnclaveCauseProvisioningRefused || provider.createCount != 0 || provider.deleteCount != 0 ||
			(holds.holds == 1) != afterFirstHold || holds.releases != 1 || len(month.ended) != 1 || month.ended[0].Ref != failed.Ref {
			t.Fatalf("month cleanup %+v, %v, %v, holds %+v", failed, err, calls, holds)
		}
		if _, err := orchestrator.Create(t.Context(), request); err != nil || provider.createCount != 0 || len(month.ended) != 1 {
			t.Fatal("replayed a stopped launch", err)
		}
	}
}
