package computeservice

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// Launches an enclave whose create's answer is lost, so no room id reached its incarnation.
func testLostEnclaveCreate(t *testing.T, orchestrator *EnclaveOrchestrator, provider *testEnclaveLifecycleProvider, request *EnclaveLaunchRequest) *EnclaveRecord {
	t.Helper()
	provider.createErr = errors.New("the answer was lost")
	failed, err := orchestrator.Create(t.Context(), request)
	if !errors.Is(err, ErrEnclaveRoomUnknown) || failed.State != enclaveFailed || failed.VmGone || failed.VmId != "" {
		t.Fatalf("the lost create: %+v, %v", failed, err)
	}
	provider.createErr = nil
	return failed
}

// A create whose answer was lost and that made no room kept its enclave from ever starting again. The provider's list
// settles it once the wait has passed, not a moment before, and the enclave starts.
func TestEnclaveLostCreateIsSettledByTheRoomList(t *testing.T) {
	orchestrator, store, provider, holds, clock, request := newTestEnclaveLifecycle(t)
	failed := testLostEnclaveCreate(t, orchestrator, provider, request)

	next := *request
	next.Authorization, next.ApprovedAction = nil, nil
	nextRef := failed.Ref
	nextRef.Incarnation++
	next.Spec = testEnclaveLaunchSpec(t, nextRef, next.SidecarId, next.Role, orchestrator.settings.Enclave.Formats)
	if _, err := orchestrator.Start(t.Context(), &next); err == nil {
		t.Fatal("an enclave started beside a room that may exist")
	}
	clock.Advance(orchestrator.settings.LostRoomWait - 1)
	if standing, err := orchestrator.ReconcileRoomList(t.Context()); err != nil || len(standing) != 0 || store.record.VmGone {
		t.Fatalf("a create still on its way was settled: %+v, %v, %v", store.record, standing, err)
	}
	clock.Advance(1)
	provider.listErr = errors.New("no list")
	if _, err := orchestrator.ReconcileRoomList(t.Context()); !errors.Is(err, ErrEnclaveProvider) || store.record.VmGone {
		t.Fatalf("no list settled the create: %+v, %v", store.record, err)
	}
	provider.listErr = nil
	if standing, err := orchestrator.ReconcileRoomList(t.Context()); err != nil || len(standing) != 0 {
		t.Fatalf("the list: %v, %v", standing, err)
	}
	if settled := store.record; !settled.VmGone || settled.State != enclaveFailed || settled.StateCause != EnclaveCauseProvider || holds.releases == 0 {
		t.Fatalf("the lost create is still open: %+v", settled)
	}
	started, err := orchestrator.Start(t.Context(), &next)
	if err != nil || started.Ref != nextRef || started.VmId == "" {
		t.Fatalf("the settled enclave did not start: %+v, %v", started, err)
	}
}

// A removal that waited for an unidentified room finishes with the list, so the enclave leaves its network.
func TestEnclaveLostCreateIsRemovedByTheRoomList(t *testing.T) {
	orchestrator, store, provider, _, clock, request := newTestEnclaveLifecycle(t)
	failed := testLostEnclaveCreate(t, orchestrator, provider, request)
	deleting, err := orchestrator.Delete(t.Context(), failed.Ref)
	if !errors.Is(err, ErrEnclaveRoomUnknown) || deleting.State != enclaveDeleting {
		t.Fatalf("the removal: %+v, %v", deleting, err)
	}
	clock.Advance(orchestrator.settings.LostRoomWait)
	if _, err := orchestrator.ReconcileRoomList(t.Context()); err != nil {
		t.Fatal(err)
	}
	if removed := store.record; removed.State != enclaveDeleted || !removed.VmGone || removed.RemovedTime.IsZero() || provider.deleteCount != 0 {
		t.Fatalf("the removal is still open: %+v, %d deletes", removed, provider.deleteCount)
	}
}

// A listed room that no incarnation owns may be the lost create's, so the create stays open while it stands. It is
// named once it has stood for the wait, is never deleted from here, and once it is gone the create settles.
func TestEnclaveUnownedRoomKeepsALostCreateOpen(t *testing.T) {
	orchestrator, store, provider, _, clock, request := newTestEnclaveLifecycle(t)
	testLostEnclaveCreate(t, orchestrator, provider, request)
	provider.listed = []*ComputeVm{
		{VmId: "unowned-room", State: ComputeVmRunning}, {VmId: "gone-room", State: ComputeVmDeleted}, {VmId: "lost-room", State: ComputeVmLost},
	}
	if standing, err := orchestrator.ReconcileRoomList(t.Context()); err != nil || len(standing) != 0 {
		t.Fatalf("a room seen for the first time paged: %v, %v", standing, err)
	}
	clock.Advance(orchestrator.settings.LostRoomWait)
	standing, err := orchestrator.ReconcileRoomList(t.Context())
	if err != nil || !slices.Equal(standing, []string{"unowned-room"}) || store.record.VmGone || provider.deleteCount != 0 {
		t.Fatalf("the unowned room: %v, %v, %+v, %d deletes", standing, err, store.record, provider.deleteCount)
	}
	provider.listed = nil
	if standing, err := orchestrator.ReconcileRoomList(t.Context()); err != nil || len(standing) != 0 || !store.record.VmGone {
		t.Fatalf("the create after the room went: %v, %v, %+v", standing, err, store.record)
	}
}

// A list without the room of an incarnation that runs is not the whole account's, so it proves nothing about others.
func TestEnclaveListWithoutARunningRoomSettlesNothing(t *testing.T) {
	orchestrator, store, provider, _, clock, request := newTestEnclaveLifecycle(t)
	failed := testLostEnclaveCreate(t, orchestrator, provider, request)
	other := *failed
	other.Ref.EnclaveId = request.NetworkId
	other.State, other.VmId = enclaveRunning, "running-room"
	store.records[other.Ref] = &other
	clock.Advance(orchestrator.settings.LostRoomWait)
	if _, err := orchestrator.ReconcileRoomList(t.Context()); err != nil || store.records[failed.Ref].VmGone {
		t.Fatalf("a list that lacks a running room settled a create: %+v, %v", store.records[failed.Ref], err)
	}
	provider.listed = []*ComputeVm{{VmId: "running-room", State: ComputeVmRunning}}
	if standing, err := orchestrator.ReconcileRoomList(t.Context()); err != nil || len(standing) != 0 || !store.records[failed.Ref].VmGone {
		t.Fatalf("the whole list: %v, %v, %+v", standing, err, store.records[failed.Ref])
	}
}

// How long an unowned room has stood counts from its first list, and a room that left the list counts anew.
func TestEnclaveUnknownRoomsCountFromTheirFirstList(t *testing.T) {
	rooms, now := &enclaveUnknownRooms{}, time.Unix(1_800_000_000, 0)
	for i, step := range []struct {
		listed []string
		after  time.Duration
		want   []string
	}{
		{listed: []string{"b", "a"}, after: 0, want: []string{}},
		{listed: []string{"b", "a"}, after: time.Minute, want: []string{"a", "b"}},
		{listed: []string{"a"}, after: 2 * time.Minute, want: []string{"a"}},
		{listed: []string{"a", "b"}, after: 3 * time.Minute, want: []string{"a"}},
	} {
		if got := rooms.standing(step.listed, now.Add(step.after), time.Minute); !slices.Equal(got, step.want) {
			t.Errorf("list %d: %v, not %v", i, got, step.want)
		}
	}
}
