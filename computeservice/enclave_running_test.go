package computeservice

import (
	"errors"
	"testing"
	"time"
)

// The relay must never be able to open the billing window with a bare milestone.
func TestEnclaveJoiningRefusesUncheckedRunning(t *testing.T) {
	orchestrator, lifecycle, _, _, _, request := newTestEnclaveLifecycle(t)
	record, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	joining := testEnclaveAdvanceMilestones(t, orchestrator, record, enclaveJoining)
	if accepted, err := orchestrator.Transition(t.Context(), joining.Ref, enclaveRunning); !errors.Is(err, ErrEnclaveInvalid) {
		t.Fatalf("unchecked running transition accepted: %+v, %v", accepted, err)
	}
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	testReadEnclaveRunWindow(t, store, joining, time.Time{}, time.Time{})
}
