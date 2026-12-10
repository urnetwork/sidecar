package computeservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The orchestration fixture. PostgreSQL acceptance, constraints and fencing are exercised separately
// on the private stack. A callback's change becomes visible only after it returns successfully.
type testEnclaveLifecycleStore struct {
	record        *EnclaveRecord
	fence         int64
	afterCreating func(*enclaveLease)
}

func (self *testEnclaveLifecycleStore) accept(ctx context.Context, requested *EnclaveRecord, _ bool, _ enclaveLaunchLimits) (*EnclaveRecord, bool, error) {
	if self.record != nil {
		if self.record.Ref != requested.Ref || self.record.BootstrapSha256 != requested.BootstrapSha256 {
			return nil, false, ErrEnclaveConflict
		}
		copy := *self.record
		return &copy, false, nil
	}
	copy := *requested
	self.record = &copy
	return requested, true, nil
}

func (self *testEnclaveLifecycleStore) claimFence(ctx context.Context, lease *enclaveLease) error {
	if err := lease.check(ctx); err != nil {
		return err
	}
	self.fence++
	lease.fence = self.fence
	return nil
}

func (self *testEnclaveLifecycleStore) change(ctx context.Context, lease *enclaveLease, change func(*EnclaveRecord) error) (*EnclaveRecord, error) {
	if lease.fence != self.fence {
		return nil, ErrEnclaveLease
	}
	if err := lease.check(ctx); err != nil {
		return nil, err
	}
	next := *self.record
	if err := change(&next); err != nil {
		return nil, err
	}
	before := self.record.State
	self.record = &next
	if before == enclaveRequested && next.State == enclaveCreating && self.afterCreating != nil {
		self.afterCreating(lease)
	}
	copy := next
	return &copy, nil
}

func (self *testEnclaveLifecycleStore) Read(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	if self.record == nil || self.record.Ref != ref {
		return nil, ErrEnclaveNotFound
	}
	copy := *self.record
	return &copy, nil
}

func (self *testEnclaveLifecycleStore) sweep(context.Context, time.Time, int) (int64, error) {
	return 0, nil
}

type testEnclaveLifecycleProvider struct {
	ComputeProviderBase
	state       ComputeVmState
	createErr   error
	createCount int
	deleteCount int
	onCreate    func()
}

func (self *testEnclaveLifecycleProvider) CreateVm(ctx context.Context, spec *ComputeVmSpec) (*ComputeVm, error) {
	self.createCount++
	if self.onCreate != nil {
		self.onCreate()
	}
	if self.createErr != nil {
		return nil, self.createErr
	}
	return &ComputeVm{VmId: "test-room", State: self.state}, nil
}

func (self *testEnclaveLifecycleProvider) VmStatus(ctx context.Context, vmId string) (*ComputeVm, error) {
	return &ComputeVm{VmId: vmId, State: self.state}, nil
}

func (self *testEnclaveLifecycleProvider) DeleteVm(ctx context.Context, vmId string) error {
	self.deleteCount++
	self.state = ComputeVmDeleted
	return nil
}

type testEnclaveFirstHold struct {
	holdErr      error
	holds        int
	releases     int
	acceptedTime bool
}

func (self *testEnclaveFirstHold) Hold(ctx context.Context, record *EnclaveRecord) error {
	self.holds++
	self.acceptedTime = record.State == enclaveRequested && !record.CreatedTime.IsZero()
	return self.holdErr
}

func (self *testEnclaveFirstHold) Release(ctx context.Context, record *EnclaveRecord) error {
	self.releases++
	return nil
}

func newTestEnclaveLifecycle(t *testing.T) (*EnclaveOrchestrator, *testEnclaveLifecycleStore, *testEnclaveLifecycleProvider,
	*testEnclaveFirstHold, *sidecartest.FakeClock, *EnclaveLaunchRequest) {
	t.Helper()
	settings := DefaultEnclaveOrchestratorSettings()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	redis := sidecartest.NewFakeRedis(t.Context(), clock, nil, nil, nil)
	t.Cleanup(redis.Close)
	provider := &testEnclaveLifecycleProvider{
		ComputeProviderBase: ComputeProviderBase{ProviderId: ComputeProviderIdCathedral}, state: ComputeVmRunning,
	}
	holds := &testEnclaveFirstHold{}
	store := &testEnclaveLifecycleStore{}
	orchestrator := &EnclaveOrchestrator{store: store, provider: provider, redis: redis, firstHold: holds, clock: clock, settings: settings}

	networkId, enclaveId, sidecarId := sidecar.NewId(), sidecar.NewEnclaveId(), sidecar.NewId()
	role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: enclaveId, Incarnation: 1, NetworkId: networkId, SidecarId: sidecarId, Role: role,
		ImageVersion: "synthetic", BrokerUrl: "https://compute.example", PayloadRootSha256: make([]byte, sha256.Size),
	}, settings.Enclave.Formats)
	if err != nil {
		t.Fatal(err)
	}
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	request := &EnclaveLaunchRequest{
		NetworkId: networkId, SidecarId: sidecarId, Role: role, PricePerHourNanoUsd: 24_000_000,
		Authorization: &EnclaveAuthorization{ApprovalId: sidecar.NewId(), EffectKey: sha256.Sum256([]byte("synthetic effect"))},
		Shape:         &ComputeProviderShape{ShapeId: "cpu-2", Label: sidecar.ComputeLabelNone},
		Spec: &ComputeVmSpec{
			EnclaveId: enclaveId, Incarnation: 1, ShapeId: "cpu-2", ImageVersion: "synthetic", Bootstrap: bootstrap,
			BootstrapSha256: bootstrapSha256[:], VmToken: []byte("synthetic-vm-token"),
		},
	}
	return orchestrator, store, provider, holds, clock, request
}

func TestEnclaveOneVmPerAuthorization(t *testing.T) {
	orchestrator, store, provider, holds, _, request := newTestEnclaveLifecycle(t)
	provider.createErr = errors.New("the fake created a room and lost the answer")
	provider.onCreate = func() {
		if store.record.State != enclaveCreating || holds.holds != 1 || !holds.acceptedTime {
			t.Fatal("provider create preceded the committed claim or hold")
		}
	}
	failed, err := orchestrator.Create(t.Context(), request)
	if !errors.Is(err, ErrEnclaveProvider) || !errors.Is(err, ErrEnclaveRoomUnknown) ||
		failed.State != enclaveFailed || failed.VmGone {
		t.Fatalf("lost reply carried the wrong outcome: %+v, %v", failed, err)
	}
	replica := *orchestrator
	replay, err := replica.Create(t.Context(), request)
	if err != nil || replay == nil || replay.State != enclaveFailed || provider.createCount != 1 || holds.holds != 1 {
		t.Fatalf("replay dispatched again: %+v, %v, %d calls, %d holds", replay, err, provider.createCount, holds.holds)
	}
}

func TestEnclaveLeaseMovesBeforeDispatch(t *testing.T) {
	orchestrator, store, provider, _, _, request := newTestEnclaveLifecycle(t)
	store.afterCreating = func(lease *enclaveLease) {
		if err := orchestrator.redis.Set(t.Context(), lease.key, []byte("replacement owner"), lease.ttl); err != nil {
			t.Fatal(err)
		}
	}
	_, err := orchestrator.Create(t.Context(), request)
	if !errors.Is(err, ErrEnclaveLease) || store.record.State != enclaveCreating || provider.createCount != 0 {
		t.Fatalf("the stale owner dispatched: %v, %v, %d calls", err, store.record.State, provider.createCount)
	}
	owner, found, err := orchestrator.redis.Get(t.Context(), ComputeEnclaveRedisKey(request.Spec.EnclaveId)+":lease")
	if err != nil || !found || string(owner) != "replacement owner" {
		t.Fatalf("stale release removed the successor's lease: %q, %v, %v", owner, found, err)
	}
}

func TestEnclaveFirstHoldRefusalPreventsProviderCall(t *testing.T) {
	orchestrator, _, provider, holds, _, request := newTestEnclaveLifecycle(t)
	holds.holdErr = errors.New("synthetic balance refusal")
	failed, err := orchestrator.Create(t.Context(), request)
	if !errors.Is(err, ErrEnclaveFirstHold) || failed == nil || failed.State != enclaveFailed || !failed.VmGone ||
		provider.createCount != 0 || holds.releases != 1 {
		t.Fatalf("first hold refusal left work behind: %+v, %v, %d calls, %d releases",
			failed, err, provider.createCount, holds.releases)
	}
}

func TestEnclaveTimeoutDestroysBeforeRunning(t *testing.T) {
	for _, state := range []protocol.EnclaveState{enclaveCreating, enclaveAttesting, enclaveProvisioned, enclaveJoining} {
		orchestrator, _, provider, holds, clock, request := newTestEnclaveLifecycle(t)
		record, err := orchestrator.Create(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		for next := enclaveAttesting; next <= state; next++ {
			record, err = orchestrator.Transition(t.Context(), record.Ref, next)
			if err != nil {
				t.Fatal(err)
			}
		}
		timeout, _ := orchestrator.settings.Enclave.StateTimeout(state)
		clock.Advance(timeout)
		failed, err := orchestrator.Reconcile(t.Context(), record.Ref)
		if err != nil || failed == nil || failed.State != enclaveFailed || failed == nil || failed.StateCause != EnclaveCauseTimeout || !failed.VmGone ||
			provider.deleteCount != 1 || holds.releases != 1 || !failed.LastSeenTime.IsZero() {
			t.Fatalf("%v timed out without cleanup: %+v, %v, %d deletes, %d releases",
				state, failed, err, provider.deleteCount, holds.releases)
		}
	}
}

func TestEnclaveProviderBootAndSilenceDoNotEnterOrEndRunning(t *testing.T) {
	orchestrator, _, provider, _, clock, request := newTestEnclaveLifecycle(t)
	record, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	ref := record.Ref
	record, err = orchestrator.Reconcile(t.Context(), ref)
	if err != nil || record == nil || record.State != enclaveCreating {
		t.Fatalf("provider boot moved the state: %+v, %v", record, err)
	}
	for next := enclaveAttesting; next <= enclaveRunning; next++ {
		record, err = orchestrator.Transition(t.Context(), ref, next)
		if err != nil {
			t.Fatal(err)
		}
	}
	clock.Advance(orchestrator.settings.Enclave.UnreachableAfter)
	record, err = orchestrator.Reconcile(t.Context(), ref)
	if err != nil || record == nil || record.State != enclaveRunning || !orchestrator.Unreachable(record) {
		t.Fatalf("silence changed the running state: %+v, %v", record, err)
	}
	provider.state = ComputeVmLost
	record, err = orchestrator.Reconcile(t.Context(), ref)
	if err != nil || record == nil || record.State != enclaveFailed || record == nil || record.StateCause != EnclaveCauseProviderLost {
		t.Fatalf("confirmed provider loss did not end the room: %+v, %v", record, err)
	}
}
