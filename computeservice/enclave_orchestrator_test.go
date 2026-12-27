package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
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
	records       map[EnclaveIncarnation]*EnclaveRecord
	events        map[EnclaveIncarnation][]enclaveRunWindowState
	fence         int64
	afterAccept   func(*EnclaveRecord)
	afterCreating func(*enclaveLease)
	reviews       int
	monthOff      *bool
	// Refuses every new incarnation, as the limits do; nil for none.
	acceptErr error
	// The network behind every record is deleted, so its account is closed.
	accountClosed bool
}

func (self *testEnclaveLifecycleStore) accept(ctx context.Context, requested *EnclaveRecord, start bool, limits enclaveLaunchLimits) (*EnclaveRecord, error) {
	if existing := self.records[requested.Ref]; existing != nil {
		if !enclaveLaunchMatches(existing, requested) {
			return nil, ErrEnclaveConflict
		}
		copy := *existing
		return &copy, nil
	}
	last := self.record
	for ref, record := range self.records {
		if ref.EnclaveId == requested.Ref.EnclaveId && (last.Ref.EnclaveId != ref.EnclaveId || last.Ref.Incarnation < ref.Incarnation) {
			last = record
		}
	}
	if last != nil && last.Ref.EnclaveId == requested.Ref.EnclaveId {
		if !start {
			return nil, ErrEnclaveConflict
		}
		if err := enclaveCheckStart(requested, last, limits.tryMaxCount); err != nil {
			return nil, err
		}
	} else if start {
		return nil, ErrEnclaveNotFound
	}
	if self.acceptErr != nil {
		return nil, self.acceptErr
	}
	copy := *requested
	self.record = &copy
	self.monthOff = limits.monthOff
	if self.records == nil {
		self.records = map[EnclaveIncarnation]*EnclaveRecord{}
		self.events = map[EnclaveIncarnation][]enclaveRunWindowState{}
	}
	self.records[copy.Ref] = &copy
	self.appendEvent(&copy)
	if self.afterAccept != nil {
		self.afterAccept(&copy)
	}
	return requested, nil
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
	previous := self.records[lease.ref]
	if previous == nil {
		return nil, ErrEnclaveNotFound
	}
	next := *previous
	if err := change(&next); err != nil {
		return nil, err
	}
	before := previous.State
	if before != next.State {
		next.stateSequence++
		self.appendEvent(&next)
	}
	self.records[lease.ref] = &next
	if self.record.Ref == next.Ref {
		self.record = &next
	}
	if before == enclaveRequested && next.State == enclaveCreating && self.afterCreating != nil {
		self.afterCreating(lease)
	}
	copy := next
	return &copy, nil
}

// Records the state at the same point that the fixture publishes the changed incarnation.
func (self *testEnclaveLifecycleStore) appendEvent(record *EnclaveRecord) {
	self.events[record.Ref] = append(self.events[record.Ref], enclaveRunWindowState{
		sequence: record.stateSequence,
		state:    int16(record.State),
		cause:    int16(record.StateCause),
		at:       record.StateTime,
	})
}

func (self *testEnclaveLifecycleStore) Read(ctx context.Context, ref EnclaveIncarnation) (*EnclaveRecord, error) {
	record := self.records[ref]
	if record == nil {
		return nil, ErrEnclaveNotFound
	}
	copy := *record
	return &copy, nil
}

func (self *testEnclaveLifecycleStore) seen(ctx context.Context, ref EnclaveIncarnation, at time.Time) error {
	if record := self.records[ref]; record != nil && record.State == enclaveRunning && record.LastSeenTime.Before(at) {
		next := *record
		next.LastSeenTime = at
		self.records[ref] = &next
		if self.record != nil && self.record.Ref == ref {
			self.record = &next
		}
	}
	return nil
}

// The rooms of one page, as the store's query selects them.
func (self *testEnclaveLifecycleStore) reviewRooms(ctx context.Context, before enclaveReviewTimes, limit int, after *EnclaveIncarnation) ([]*EnclaveRecord, error) {
	var from EnclaveIncarnation
	if after != nil {
		from = *after
	}
	self.reviews++
	records := []*EnclaveRecord{}
	for ref, record := range self.records {
		expired, timed := before[record.State]
		due := timed && !record.StateTime.After(expired) || record.State == enclaveRunning ||
			record.State == enclaveDeleting && record.RemovedTime.IsZero() || record.State == enclaveFailed && !record.VmGone && record.VmId != "" ||
			self.accountClosed && record.RemovedTime.IsZero()
		if due && 0 < bytes.Compare(ref.EnclaveId[:], from.EnclaveId[:]) {
			copy := *record
			copy.accountClosed = self.accountClosed
			records = append(records, &copy)
		}
	}
	slices.SortFunc(records, func(a, b *EnclaveRecord) int { return bytes.Compare(a.Ref.EnclaveId[:], b.Ref.EnclaveId[:]) })
	return records[:min(limit, len(records))], nil
}

// A list against the records, as the store's queries match it.
func (self *testEnclaveLifecycleStore) matchRooms(ctx context.Context, roomIds []string, lostBefore time.Time, limit int) (*enclaveRoomListing, error) {
	listing := &enclaveRoomListing{}
	for _, roomId := range roomIds {
		owned := false
		for _, record := range self.records {
			owned = owned || record.VmId == roomId
		}
		if !owned {
			listing.unknown = append(listing.unknown, roomId)
		}
	}
	for ref, record := range self.records {
		switch record.State {
		case enclaveRunning:
			listing.incomplete = listing.incomplete || !record.VmGone && !slices.Contains(roomIds, record.VmId)
		case enclaveFailed, enclaveStopping, enclaveDeleting:
			if record.VmId == "" && !record.VmGone && !record.StateTime.After(lostBefore) && len(listing.lost) < limit {
				listing.lost = append(listing.lost, ref)
			}
		}
	}
	return listing, nil
}

type testEnclaveLifecycleProvider struct {
	ComputeProviderBase
	state         ComputeVmState
	createErr     error
	idOnError     bool
	createCount   int
	deleteCount   int
	deletePending bool
	onCreate      func()
	// The account's rooms, or why they do not list.
	listed  []*ComputeVm
	listErr error
}

func (self *testEnclaveLifecycleProvider) ListVms(ctx context.Context) ([]*ComputeVm, error) {
	return self.listed, self.listErr
}

func (self *testEnclaveLifecycleProvider) CreateVm(ctx context.Context, spec *ComputeVmSpec) (*ComputeVm, error) {
	self.createCount++
	if self.onCreate != nil {
		self.onCreate()
	}
	roomId := fmt.Sprintf("fake-room-%d", self.createCount)
	if self.createErr != nil {
		if self.idOnError {
			return &ComputeVm{VmId: roomId}, self.createErr
		}
		return nil, self.createErr
	}
	self.state = ComputeVmRunning
	return &ComputeVm{VmId: roomId, State: self.state}, nil
}

func (self *testEnclaveLifecycleProvider) VmStatus(ctx context.Context, vmId string) (*ComputeVm, error) {
	return &ComputeVm{VmId: vmId, State: self.state}, nil
}

func (self *testEnclaveLifecycleProvider) DeleteVm(ctx context.Context, vmId string) error {
	self.deleteCount++
	if !self.deletePending {
		self.state = ComputeVmDeleted
	}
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
	orchestrator := &EnclaveOrchestrator{
		store: store, provider: provider, redis: redis, firstHold: holds,
		chainStop: &testEnclaveChainStop{}, clock: clock, settings: settings, unknownRooms: &enclaveUnknownRooms{},
	}

	networkId, enclaveId, sidecarId := sidecar.NewId(), sidecar.NewEnclaveId(), sidecar.NewId()
	role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	ref := EnclaveIncarnation{NetworkId: networkId, EnclaveId: enclaveId, Incarnation: 1}
	request := &EnclaveLaunchRequest{
		NetworkId: networkId, SidecarId: sidecarId, Role: role, PricePerHourNanoUsd: 24_000_000,
		Authorization: &EnclaveAuthorization{ApprovalId: sidecar.NewId()},
		Shape:         &ComputeProviderShape{ShapeId: "cpu-2", Label: sidecar.ComputeLabelNone},
		Spec:          testEnclaveLaunchSpec(t, ref, sidecarId, role, settings.Enclave.Formats),
	}
	testPrepareEnclaveApproval(t, request)
	return orchestrator, store, provider, holds, clock, request
}

func testEnclaveLaunchSpec(t *testing.T, ref EnclaveIncarnation, sidecarId sidecar.Id, role protocol.EnclaveRole,
	settings *sidecar.EnclaveFormatSettings) *ComputeVmSpec {
	t.Helper()
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId: ref.EnclaveId, Incarnation: ref.Incarnation, NetworkId: ref.NetworkId, SidecarId: sidecarId, Role: role,
		ImageVersion: "synthetic", BrokerUrl: "https://compute.example", PayloadRootSha256: make([]byte, sha256.Size),
	}, settings)
	if err != nil {
		t.Fatal(err)
	}
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	return &ComputeVmSpec{
		EnclaveId: ref.EnclaveId, Incarnation: ref.Incarnation, ShapeId: "cpu-2", ImageVersion: "synthetic", Bootstrap: bootstrap,
		BootstrapSha256: bootstrapSha256[:], VmToken: []byte("synthetic-vm-token"),
	}
}

func TestEnclaveReplayResumesRequestedAfterLeaseLoss(t *testing.T) {
	orchestrator, store, provider, holds, clock, request := newTestEnclaveLifecycle(t)
	store.afterAccept = func(record *EnclaveRecord) {
		key := ComputeEnclaveRedisKey(record.Ref.EnclaveId) + ":lease"
		if err := orchestrator.redis.Set(t.Context(), key, []byte("previous-owner"), orchestrator.settings.LeaseLifetime); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := orchestrator.Create(t.Context(), request); !errors.Is(err, ErrEnclaveLease) {
		t.Fatalf("the first request should commit without the lease: %v", err)
	}
	if store.record == nil || store.record.State != enclaveRequested || provider.createCount != 0 || holds.holds != 0 {
		t.Fatal("acceptance did not leave an undispatched requested incarnation")
	}
	requestedAt := store.record.CreatedTime

	clock.Advance(orchestrator.settings.LeaseLifetime)
	replica := *orchestrator
	changed := *request
	changed.SidecarId = sidecar.NewId()
	changed.Spec = testEnclaveLaunchSpec(t, store.record.Ref, changed.SidecarId, changed.Role, orchestrator.settings.Enclave.Formats)
	if _, err := replica.Create(t.Context(), &changed); !errors.Is(err, ErrEnclaveConflict) ||
		holds.holds != 0 || provider.createCount != 0 {
		t.Fatalf("a different device resumed the pending request: %v", err)
	}
	record, err := replica.Create(t.Context(), request)
	if err != nil || record == nil || record.State != enclaveCreating || !record.CreatedTime.Equal(requestedAt) ||
		provider.createCount != 1 || holds.holds != 1 {
		t.Fatalf("matching replay did not reclaim the requested incarnation once: %+v, %v, %d calls, %d holds",
			record, err, provider.createCount, holds.holds)
	}
	replay, err := orchestrator.Create(t.Context(), request)
	if err != nil || replay == nil || replay.Ref != record.Ref || replay.VmId != record.VmId ||
		provider.createCount != 1 || holds.holds != 1 {
		t.Fatalf("replay after dispatch changed the incarnation: %+v, %v", replay, err)
	}
}

func TestEnclaveStartWithoutNewApprovalReplaysSameIncarnation(t *testing.T) {
	orchestrator, _, provider, holds, _, request := newTestEnclaveLifecycle(t)
	initial, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	stopped, err := orchestrator.Stop(t.Context(), initial.Ref)
	if err != nil || stopped == nil || stopped.State != enclaveStopped {
		t.Fatalf("could not stop the original room: %+v, %v", stopped, err)
	}
	next := *request
	next.Authorization = nil
	next.ApprovedAction = nil
	nextRef := initial.Ref
	nextRef.Incarnation++
	next.Spec = testEnclaveLaunchSpec(t, nextRef, next.SidecarId, next.Role, orchestrator.settings.Enclave.Formats)
	started, err := orchestrator.Start(t.Context(), &next)
	if err != nil || started == nil || started.Ref != nextRef || started.VmId == initial.VmId {
		t.Fatalf("start did not make the next room: %+v, %v", started, err)
	}

	replay, err := orchestrator.Start(t.Context(), &next)
	if err != nil || replay == nil || replay.Ref != nextRef || replay.VmId != started.VmId ||
		provider.createCount != 2 || holds.holds != 2 {
		t.Fatalf("matching start replay dispatched a second room: %+v, %v, %d calls", replay, err, provider.createCount)
	}
	changed := next
	changed.SidecarId = sidecar.NewId()
	changed.Spec = testEnclaveLaunchSpec(t, nextRef, changed.SidecarId, changed.Role, orchestrator.settings.Enclave.Formats)
	if _, err := orchestrator.Start(t.Context(), &changed); !errors.Is(err, ErrEnclaveConflict) || provider.createCount != 2 {
		t.Fatalf("a different device took the accepted incarnation: %v, %d calls", err, provider.createCount)
	}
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

func TestEnclaveDeletesKnownRoomAfterInvalidCreateState(t *testing.T) {
	orchestrator, _, provider, _, _, request := newTestEnclaveLifecycle(t)
	provider.createErr, provider.idOnError = ErrCathedralUndocumented, true
	failed, err := orchestrator.Create(t.Context(), request)
	if !errors.Is(err, ErrEnclaveProvider) || errors.Is(err, ErrEnclaveRoomUnknown) || failed == nil ||
		failed.State != enclaveFailed || !failed.VmGone || failed.VmId != "fake-room-1" ||
		provider.createCount != 1 || provider.deleteCount != 1 {
		t.Fatalf("known room was not removed after an invalid state: %+v, %v, %d creates, %d deletes",
			failed, err, provider.createCount, provider.deleteCount)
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
	read, err := orchestrator.Create(t.Context(), request)
	if err != nil || read == nil || read.State != enclaveCreating || provider.createCount != 0 {
		t.Fatalf("replay dispatch crossed the committed create claim: %+v, %v", read, err)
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
		if err != nil || failed == nil || failed.State != enclaveFailed || failed.StateCause != EnclaveCauseTimeout || !failed.VmGone ||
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
	record = testEnclaveAdvanceMilestones(t, orchestrator, record, enclaveRunning)
	clock.Advance(orchestrator.settings.Enclave.UnreachableAfter)
	record, err = orchestrator.Reconcile(t.Context(), ref)
	if err != nil || record == nil || record.State != enclaveRunning || !orchestrator.Unreachable(record) {
		t.Fatalf("silence changed the running state: %+v, %v", record, err)
	}
	provider.state = ComputeVmLost
	record, err = orchestrator.Reconcile(t.Context(), ref)
	if err != nil || record == nil || record.State != enclaveFailed || record.StateCause != EnclaveCauseProviderLost {
		t.Fatalf("confirmed provider loss did not end the room: %+v, %v", record, err)
	}
}
