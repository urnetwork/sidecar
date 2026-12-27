// The orchestrator's month hooks (enclave_reserve.go; DESIGN-SECOND-PASS.md §48.13): a start that asks for its month
// reserves it before its first interval is held and before any provider call; an unfunded month refuses the start; a
// stop ends it. The ledger's half runs in server/computet3/compute_enclave_reserve_t3_test.go.
package computeservice

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A month reserve that records its calls in order with the first holds'.
type testEnclaveMonthReserve struct {
	calls      *[]string
	reserveErr error
	ended      []*EnclaveRecord
}

// Record the quoted price and incarnation before applying the configured reservation outcome.
func (self *testEnclaveMonthReserve) Reserve(ctx context.Context, record *EnclaveRecord) error {
	*self.calls = append(*self.calls, fmt.Sprintf("reserve %d at %d", record.Ref.Incarnation, record.PricePerHourNanoUsd))
	return self.reserveErr
}

// Retain each stopped record so the test can check the order and state at release.
func (self *testEnclaveMonthReserve) Ended(ctx context.Context, record *EnclaveRecord) error {
	*self.calls = append(*self.calls, fmt.Sprintf("ended %d %v", record.Ref.Incarnation, record.State))
	self.ended = append(self.ended, record)
	return nil
}

// A hold that records its calls beside the month's.
type testEnclaveOrderedHold struct {
	testEnclaveFirstHold
	calls *[]string
}

// Trace the first interval alongside the monthly reservation.
func (self *testEnclaveOrderedHold) Hold(ctx context.Context, record *EnclaveRecord) error {
	*self.calls = append(*self.calls, fmt.Sprintf("hold %d", record.Ref.Incarnation))
	return self.testEnclaveFirstHold.Hold(ctx, record)
}

// A successful start must fund the month before the first hold and return the month at stop.
func TestEnclaveMonthIsReservedBeforeTheFirstHoldAndEndedAtStop(t *testing.T) {
	orchestrator, _, provider, _, _, request := newTestEnclaveLifecycle(t)
	calls := []string{}
	monthly := &testEnclaveMonthReserve{calls: &calls}
	orchestrator.monthly = monthly
	orchestrator.firstHold = &testEnclaveOrderedHold{calls: &calls}
	request.ReserveMonth = new(true)
	testPrepareEnclaveApproval(t, request)
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil || created == nil || provider.createCount != 1 {
		t.Fatalf("create: %+v, %v", created, err)
	}
	if len(calls) != 2 || calls[0] != "reserve 1 at 24000000" || calls[1] != "hold 1" {
		t.Fatalf("the month and the first hold: %v", calls)
	}
	stopped, err := orchestrator.Stop(t.Context(), created.Ref)
	if err != nil || stopped == nil || stopped.State != enclaveStopped {
		t.Fatalf("stop: %+v, %v", stopped, err)
	}
	if len(monthly.ended) == 0 || monthly.ended[0].Ref != created.Ref {
		t.Fatalf("the stop did not end the month: %v", calls)
	}
}

// A refused reservation must leave both the interval ledger and the provider untouched.
func TestEnclaveUnfundedMonthRefusesTheStartBeforeTheProvider(t *testing.T) {
	orchestrator, _, provider, holds, _, request := newTestEnclaveLifecycle(t)
	calls := []string{}
	monthly := &testEnclaveMonthReserve{calls: &calls, reserveErr: fmt.Errorf("%w: synthetic", ErrEnclaveReserveUnfunded)}
	orchestrator.monthly = monthly
	request.ReserveMonth = new(true)
	testPrepareEnclaveApproval(t, request)
	failed, err := orchestrator.Create(t.Context(), request)
	if refusal := enclaveFundsRefusal(err); refusal == nil || refusal.Code != ComputeRefusalInsufficientQuota || refusal.Reason != "balance" {
		t.Fatalf("an unfunded month doesn't name the balance: %+v, %v", refusal, err)
	}
	if !errors.Is(err, ErrEnclaveReserveUnfunded) || errors.Is(err, ErrEnclaveFirstHold) || failed == nil ||
		failed.State != enclaveFailed || provider.createCount != 0 || holds.holds != 0 || holds.releases != 1 {
		t.Fatalf("an unfunded month: %+v, %v, %d calls, %d holds", failed, err, provider.createCount, holds.holds)
	}
	if len(monthly.ended) != 1 {
		t.Fatalf("the failed start's month: %v", calls)
	}
}

// A task pays for its intervals without taking out a monthly reservation.
func TestEnclaveTaskStartReservesNoMonth(t *testing.T) {
	orchestrator, _, provider, holds, _, request := newTestEnclaveLifecycle(t)
	calls := []string{}
	orchestrator.monthly = &testEnclaveMonthReserve{calls: &calls}
	if created, err := orchestrator.Create(t.Context(), request); err != nil || created == nil || provider.createCount != 1 || holds.holds != 1 {
		t.Fatalf("create: %+v, %v", created, err)
	}
	if len(calls) != 0 {
		t.Fatalf("a task's start reserved: %v", calls)
	}
}

// A keeper or indexer takes the default unless the person explicitly opted out. The choice is kept with the enclave.
func TestEnclaveMonthDefaultsAndExplicitChoiceAtLaunch(t *testing.T) {
	for _, c := range []struct {
		indexer, kept bool
		choice        *bool
		want          bool
	}{
		{indexer: true, want: true},
		{kept: true, want: true},
		{indexer: true, choice: new(false)},
		{kept: true, choice: new(false)},
	} {
		orchestrator, store, provider, _, _, request := newTestEnclaveLifecycle(t)
		calls := []string{}
		orchestrator.monthly = &testEnclaveMonthReserve{calls: &calls}
		request.Kept, request.ReserveMonth = c.kept, c.choice
		if c.indexer {
			request.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
			ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: request.Spec.EnclaveId, Incarnation: request.Spec.Incarnation}
			request.Spec = testEnclaveLaunchSpec(t, ref, request.SidecarId, request.Role, orchestrator.settings.Enclave.Formats)
		}
		testPrepareEnclaveApproval(t, request)
		if _, err := orchestrator.Create(t.Context(), request); err != nil || provider.createCount != 1 || (len(calls) == 1) != c.want {
			t.Fatalf("launch %+v, calls %v, provider calls %d, error %v", c, calls, provider.createCount, err)
		}
		if store.monthOff == nil || *store.monthOff == c.want {
			t.Fatalf("launch %+v kept the month's off as %v", c, store.monthOff)
		}
	}
}

// Missing accounting must refuse a requested month before any provider or billing effect.
func TestEnclaveMonthCannotBeSkippedWhenTheLedgerIsMissing(t *testing.T) {
	orchestrator, _, provider, holds, _, request := newTestEnclaveLifecycle(t)
	request.ReserveMonth = new(true)
	testPrepareEnclaveApproval(t, request)
	if _, err := orchestrator.Create(t.Context(), request); !errors.Is(err, ErrEnclaveInvalid) || provider.createCount != 0 || holds.holds != 0 {
		t.Fatalf("missing month ledger, provider calls %d, holds %d, error %v", provider.createCount, holds.holds, err)
	}
}

// A standard broker has only the granted environment. Its default launches and later cleanup use the real
// ledger even before the caller has supplied a custom reserve adapter.
func TestEnclaveMonthLedgerUsesTheBrokersEnvironment(t *testing.T) {
	fixture, _, provider, holds, clock, _ := newTestEnclaveLifecycle(t)
	env := &testEnclaveWindowEnv{}
	args := &EnclaveOrchestratorArgs{
		Env: env, Redis: fixture.redis, Provider: provider, FirstHold: holds, Clock: clock,
	}
	orchestrator, err := NewEnclaveOrchestrator(args)
	if err != nil {
		t.Fatal(err)
	}
	accounting, ok := orchestrator.monthly.(*EnclaveMonthReserveAccounting)
	if !ok || accounting.env != env || accounting.settings == nil || accounting.settings.MonthReserveTime <= 0 {
		t.Fatal("missing broker month accounting")
	}
	args.MonthReserve = &testEnclaveMonthReserve{}
	overridden, err := NewEnclaveOrchestrator(args)
	if err != nil || overridden.monthly != args.MonthReserve {
		t.Fatalf("caller’s month accounting was not retained: %v", err)
	}
}
