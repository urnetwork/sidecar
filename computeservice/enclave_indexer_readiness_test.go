package computeservice

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The real admission and journal over the in-memory lifecycle store. Only the
// verified agent of a joining incarnation may report that its role is ready.
func TestIndexerRunningWindowStartsAtHealthAndEndsAtProviderLoss(t *testing.T) {
	orchestrator, lifecycle, provider, _, clock, request := newTestEnclaveLifecycle(t)
	request.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: request.Spec.EnclaveId, Incarnation: request.Spec.Incarnation}
	request.Spec = testEnclaveLaunchSpec(t, ref, request.SidecarId, request.Role, orchestrator.settings.Enclave.Formats)
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	joining := testEnclaveAdvanceMilestones(t, orchestrator, created, enclaveJoining)
	var noTime time.Time
	for _, partial := range []sidecar.EnclaveReadiness{
		{HarnessServing: true, CardsTakenOver: true}, {MailReceiverUp: true}, {SearchUp: true},
	} {
		if partial.RoleReady(joining.Role) {
			t.Fatalf("incomplete role health accepted: %+v", partial)
		}
		clock.Advance(time.Second)
		testReadEnclaveRunWindow(t, store, joining, noTime, noTime)
	}
	up := sidecar.EnclaveReadiness{MailReceiverUp: true, SearchUp: true}
	if !up.RoleReady(joining.Role) {
		t.Fatal("a healthy indexer was held for an unrelated service")
	}
	start := clock.Now()
	running, err := orchestrator.Transition(t.Context(), ref, enclaveRunning)
	if err != nil {
		t.Fatal(err)
	}
	testReadEnclaveRunWindow(t, store, running, start, noTime)
	// A late listen grant, a Team's entire notice period and lack of a
	// heartbeat never change the start time or end the charge.
	clock.Advance(orchestrator.settings.Enclave.IndexerTeamReceptionDelay)
	silent, err := orchestrator.Reconcile(t.Context(), ref)
	if err != nil || !orchestrator.Unreachable(silent) {
		t.Fatalf("unreachable: %v, %v", silent, err)
	}
	testReadEnclaveRunWindow(t, store, silent, start, noTime)
	provider.state = ComputeVmLost
	lost, err := orchestrator.Reconcile(t.Context(), ref)
	if err != nil || lost == nil || lost.StateCause != EnclaveCauseProviderLost {
		t.Fatalf("provider loss: %v, %v", lost, err)
	}
	testReadEnclaveRunWindow(t, store, lost, start, clock.Now())
}

// Joining does not count toward running, including when the second service
// never becomes healthy and the initial reservation must be released.
func TestIndexerDelayedDaemonHeldInJoining(t *testing.T) {
	orchestrator, lifecycle, provider, holds, clock, request := newTestEnclaveLifecycle(t)
	request.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	ref := EnclaveIncarnation{NetworkId: request.NetworkId, EnclaveId: request.Spec.EnclaveId, Incarnation: request.Spec.Incarnation}
	request.Spec = testEnclaveLaunchSpec(t, ref, request.SidecarId, request.Role, orchestrator.settings.Enclave.Formats)
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	joining := testEnclaveAdvanceMilestones(t, orchestrator, created, enclaveJoining)
	var noTime time.Time
	health := sidecar.EnclaveReadiness{MailReceiverUp: true}
	if health.RoleReady(joining.Role) {
		t.Fatal("charged before search was ready")
	}
	clock.Advance(orchestrator.settings.Enclave.JoiningTimeout)
	failed, err := orchestrator.Reconcile(t.Context(), ref)
	if err != nil || failed == nil || failed.StateCause != EnclaveCauseTimeout || !failed.VmGone || provider.deleteCount != 1 || holds.releases != 1 {
		t.Fatalf("joining timed out without cleanup: %v, %v", failed, err)
	}
	testReadEnclaveRunWindow(t, store, failed, noTime, noTime)
}
