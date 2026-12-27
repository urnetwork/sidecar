package computeservice

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The device that launched a room vanishes in each state before running: the review alone fails the incarnation at its
// timeout, not a moment before, and destroys the room.
func TestEnclaveReviewEndsAbandonedLaunches(t *testing.T) {
	for _, state := range []protocol.EnclaveState{enclaveCreating, enclaveAttesting, enclaveProvisioned, enclaveJoining} {
		orchestrator, store, provider, holds, clock, request := newTestEnclaveLifecycle(t)
		orchestrator.reviewCursor = new(atomic.Pointer[EnclaveIncarnation])
		record, err := orchestrator.Create(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		for next := enclaveAttesting; next <= state; next++ {
			if record, err = orchestrator.Transition(t.Context(), record.Ref, next); err != nil {
				t.Fatal(err)
			}
		}
		timeout, _ := orchestrator.settings.Enclave.StateTimeout(state)
		clock.Advance(timeout - 1)
		if err := orchestrator.ReviewRooms(t.Context()); err != nil || store.record.State != state || provider.deleteCount != 0 {
			t.Fatalf("%v ended before its timeout: %+v, %v", state, store.record, err)
		}
		clock.Advance(1)
		if err := orchestrator.ReviewRooms(t.Context()); err != nil {
			t.Fatal(err)
		}
		failed := store.record
		if failed.State != enclaveFailed || failed.StateCause != EnclaveCauseTimeout || !failed.VmGone || provider.deleteCount != 1 || holds.releases != 1 {
			t.Fatalf("%v outlived its timeout: %+v, %d deletes, %d releases", state, failed, provider.deleteCount, holds.releases)
		}
		if err := orchestrator.ReviewRooms(t.Context()); err != nil || provider.deleteCount != 1 {
			t.Fatalf("%v was destroyed again: %v, %d deletes", state, err, provider.deleteCount)
		}
	}
}

// A running room its provider lost fails at the next review, and one it still runs is left without taking its lease.
func TestEnclaveReviewEndsLostRooms(t *testing.T) {
	orchestrator, store, provider, _, _, request := newTestEnclaveLifecycle(t)
	orchestrator.reviewCursor = new(atomic.Pointer[EnclaveIncarnation])
	record, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	testEnclaveAdvanceMilestones(t, orchestrator, record, enclaveRunning)
	fence := store.fence
	if err := orchestrator.ReviewRooms(t.Context()); err != nil || store.record.State != enclaveRunning || store.fence != fence {
		t.Fatalf("a healthy room was touched: %+v, %v", store.record, err)
	}
	provider.state = ComputeVmLost
	if err := orchestrator.ReviewRooms(t.Context()); err != nil {
		t.Fatal(err)
	}
	if failed := store.record; failed.State != enclaveFailed || failed.StateCause != EnclaveCauseProviderLost || !failed.VmGone {
		t.Fatalf("a lost room still runs: %+v", failed)
	}
}

// A provider that accepts a removal's delete and keeps the room is asked again until the room is gone.
func TestEnclaveReviewFinishesARemoval(t *testing.T) {
	orchestrator, store, provider, _, _, request := newTestEnclaveLifecycle(t)
	orchestrator.reviewCursor = new(atomic.Pointer[EnclaveIncarnation])
	record, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	provider.deletePending = true
	deleting, err := orchestrator.Delete(t.Context(), record.Ref)
	if err != nil || deleting.State != enclaveDeleting || deleting.VmGone {
		t.Fatalf("an unconfirmed delete removed the room: %+v, %v", deleting, err)
	}
	provider.deletePending = false
	if err := orchestrator.ReviewRooms(t.Context()); err != nil {
		t.Fatal(err)
	}
	if removed := store.record; removed.State != enclaveDeleted || !removed.VmGone || provider.deleteCount != 2 {
		t.Fatalf("the review left the removal open: %+v, %d deletes", removed, provider.deleteCount)
	}
}

// A deleted network's enclave is removed whether it runs, where its room goes too, or its person had stopped it.
func TestEnclaveReviewRemovesAClosedAccountsRooms(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		orchestrator, store, provider, _, _, request := newTestEnclaveLifecycle(t)
		orchestrator.reviewCursor = new(atomic.Pointer[EnclaveIncarnation])
		orchestrator.admitted = func(context.Context, EnclaveIncarnation) bool { return true }
		record, err := orchestrator.Create(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		want := enclaveRunning
		if stopped {
			record, err = orchestrator.Stop(t.Context(), record.Ref)
			want = enclaveStopped
		} else {
			record = testEnclaveAdvanceMilestones(t, orchestrator, record, enclaveRunning)
		}
		if err != nil || record.State != want {
			t.Fatalf("the enclave did not come to %v: %+v, %v", want, record, err)
		}
		if err := orchestrator.ReviewRooms(t.Context()); err != nil || store.record.State != want {
			t.Fatalf("the review changed an open account's enclave: %+v, %v", store.record, err)
		}
		store.accountClosed = true
		for range 2 {
			if err := orchestrator.ReviewRooms(t.Context()); err != nil {
				t.Fatal(err)
			}
			if removed := store.record; removed.State != enclaveDeleted || !removed.VmGone || removed.RemovedTime.IsZero() || provider.deleteCount != 1 {
				t.Fatalf("a deleted network's %v enclave stands: %+v, %d deletes", want, removed, provider.deleteCount)
			}
		}
	}
}

// A stop keeps a room that ran until its incarnation has revoked itself, so the next start finds it revoked.
func TestEnclaveStopWaitsForTheRevocation(t *testing.T) {
	orchestrator, _, provider, _, clock, request := newTestEnclaveLifecycle(t)
	admitted := true
	orchestrator.admitted = func(context.Context, EnclaveIncarnation) bool { return admitted }
	record, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	record = testEnclaveAdvanceMilestones(t, orchestrator, record, enclaveRunning)
	clock.Advance(1)
	stopping, err := orchestrator.Stop(t.Context(), record.Ref)
	if err != nil || stopping.State != enclaveStopping || stopping.VmGone || provider.deleteCount != 0 {
		t.Fatalf("the stop destroyed an admitted room: %+v, %v", stopping, err)
	}
	admitted = false
	stopped, err := orchestrator.Reconcile(t.Context(), record.Ref)
	if err != nil || stopped.State != enclaveStopped || !stopped.VmGone || provider.deleteCount != 1 {
		t.Fatalf("the revoked room still stands: %+v, %v", stopped, err)
	}
}

// A guest that never revokes itself keeps its room no longer than the grace, and one stopped before it ran, or
// removed, keeps it not at all.
func TestEnclaveStopGraceEnds(t *testing.T) {
	orchestrator, _, provider, _, clock, request := newTestEnclaveLifecycle(t)
	orchestrator.admitted = func(context.Context, EnclaveIncarnation) bool { return true }
	record, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	record = testEnclaveAdvanceMilestones(t, orchestrator, record, enclaveRunning)
	if _, err := orchestrator.Stop(t.Context(), record.Ref); err != nil {
		t.Fatal(err)
	}
	clock.Advance(orchestrator.settings.StopGrace - 1)
	if waiting, err := orchestrator.Reconcile(t.Context(), record.Ref); err != nil || waiting.State != enclaveStopping || provider.deleteCount != 0 {
		t.Fatalf("the grace ended early: %+v, %v", waiting, err)
	}
	clock.Advance(1)
	if stopped, err := orchestrator.Reconcile(t.Context(), record.Ref); err != nil || stopped.State != enclaveStopped || provider.deleteCount != 1 {
		t.Fatalf("the grace did not end: %+v, %v", stopped, err)
	}

	orchestrator, _, provider, _, _, request = newTestEnclaveLifecycle(t)
	orchestrator.admitted = func(context.Context, EnclaveIncarnation) bool { return true }
	if record, err = orchestrator.Create(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if stopped, err := orchestrator.Stop(t.Context(), record.Ref); err != nil || stopped.State != enclaveStopped || provider.deleteCount != 1 {
		t.Fatalf("a room that never ran waited for a revocation: %+v, %v", stopped, err)
	}
}

// A store that tells of each review it is read for, and finds no room.
type testEnclaveReviewedStore struct {
	enclaveLifecycleStore
	reviewed chan struct{}
}

// Tells of the review.
func (self *testEnclaveReviewedStore) reviewRooms(ctx context.Context, before enclaveReviewTimes, limit int, after *EnclaveIncarnation) ([]*EnclaveRecord, error) {
	select {
	case self.reviewed <- struct{}{}:
	case <-ctx.Done():
	}
	return nil, ctx.Err()
}

// An installed broker reviews its rooms as it starts and at every ReviewInterval from then on, with no request asking.
func TestEnclaveLoopsReviewRooms(t *testing.T) {
	orchestrator, _, clock, _, _ := newTestEnclaveRetention(t)
	store := &testEnclaveReviewedStore{enclaveLifecycleStore: orchestrator.store, reviewed: make(chan struct{})}
	orchestrator.store = store
	// the room list has the same interval: apart from it, the timer waited for below is the review's own
	orchestrator.settings.ReviewInterval += time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), sidecartest.Scaled(10*time.Second))
	defer cancel()
	engine := &ComputeEngine{ctx: ctx, clock: clock, log: sidecar.NewNoopLogger(), draining: make(chan struct{}), deps: &ComputeEngineDeps{
		enclaves: &EnclaveBroker{rooms: orchestrator}, EnclaveRecoveryHeld: func(context.Context) bool { return false },
	}}
	orchestrator.installation = &enclaveBrokerInstallation{engine: engine}
	engine.startEnclaveLoops()
	for pass := range 3 {
		testEnclaveRetentionReceive(t, ctx, store.reviewed)
		if pass == 2 {
			break
		}
		next := clock.Now().Add(orchestrator.settings.ReviewInterval)
		for {
			pending, changed := clock.WatchTimers()
			if slices.Contains(pending, next) {
				break
			}
			testEnclaveRetentionReceive(t, ctx, changed)
		}
		clock.Advance(orchestrator.settings.ReviewInterval)
	}
}

// What an installed broker's stop waits for is the network's own newest verified state: the enclave is admitted until its
// incarnation is revoked, and where the state is not read the broker cannot tell, so it counts as admitted.
func TestAnInstalledEnclaveBrokerReadsWhetherAnEnclaveIsAdmitted(t *testing.T) {
	network, incarnation, _ := newTestEnclaveOwnRow(t)
	gate := newTestComputeGate()
	settings := DefaultComputeEngineSettings()
	settings.Providers = testComputeProviderSettings("main", ComputeDeploymentProduction, ComputeProviderIdCathedral)
	fixture := newComputeFixture(t, &computeFixtureOptions{settings: settings, editDeps: func(deps *ComputeEngineDeps) {
		deps.Env = &testEnclaveWindowEnv{}
		deps.AuthState = NewComputeAuthState(gate, &testComputeRevocations{}, network.Clock())
		deps.EnclaveInstallation = &ComputeEnclaveInstallation{
			Authority: &testEnclaveBrokerAuthority{},
			Attribution: func(context.Context, EnclaveIncarnation, time.Time) (controller.ComputeEnclaveChargeSource, error) {
				return controller.ComputeEnclaveChargeSource{}, ErrEnclaveInvalid
			},
		}
	}})
	broker := fixture.engine.deps.enclaves
	if broker == nil || broker.rooms.admitted == nil {
		t.Fatal("the installed broker asks nobody whether an enclave is admitted")
	}
	ref := EnclaveIncarnation{NetworkId: network.NetworkId(), EnclaveId: network.Id("test schedule enclave"), Incarnation: 1}
	other := EnclaveIncarnation{NetworkId: ref.NetworkId, EnclaveId: network.Id("another enclave"), Incarnation: 1}
	read := func() {
		config := network.State()
		acl, err := config.Acl()
		if err != nil {
			t.Fatal(err)
		}
		gate.snapshots[ref.NetworkId] = &sidecar.AclGateSnapshot{Pin: config.Pin(), Config: config, Acl: acl}
	}
	check := func(when string, ref EnclaveIncarnation, want bool) {
		t.Helper()
		if admitted := broker.rooms.admitted(t.Context(), ref); admitted != want {
			t.Errorf("%s: admitted %v, want %v", when, admitted, want)
		}
	}
	check("with no state read", ref, true)
	read()
	check("its row standing", ref, true)
	check("no row of its own", other, false)
	network.MustLand(network.Sign(incarnation, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		network.Revocation(incarnation, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED, 0)))
	check("its revocation not read yet", ref, true)
	read()
	check("revoked", ref, false)
}
