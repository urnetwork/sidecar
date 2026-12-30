//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// api is asked for the limits again as soon as the network's storage went elsewhere than its last answer says
// (followStorageLimits): where the storage is changes with the move, not with the plan (owner decision 1188), and the
// refresh interval is a quarter of an hour. The clock and the api are storage_component_hosts_test.go's.

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// The first wait of a follow, which no other wait of a running Sidecar uses.
const storageLimitsFollowTestInterval = 41*time.Minute + 11*time.Second

// A device whose api answers that the network's storage is with our servers, or at home, once its first answer is kept.
func newStorageLimitsFollowTest(t *testing.T, hosted bool) (*Sidecar, *storageLimitsHostTestClock, *storageLimitsHostTestApi) {
	t.Helper()
	instance, enrollment := newTestEnrolledInstance(t)
	clock := &storageLimitsHostTestClock{fixedClock: fixedClock{at: time.Now()}, armed: NewMonitorValue(0)}
	for wait := storageLimitsFollowTestInterval; wait < storageLimitsHostTestInterval; wait *= 2 {
		clock.shorter = append(clock.shorter, wait)
	}
	api := &storageLimitsHostTestApi{}
	api.setStored(storageTierCommunity, hosted)
	settings := testSidecarSettings(storageLimitsHostTestPlatform{testSidecarPlatform: newTestSidecarPlatform(), api: api})
	settings.Clock = clock
	settings.Storage.Device.LimitsRefreshInterval = storageLimitsHostTestInterval
	settings.Storage.Device.LimitsFollowInterval = storageLimitsFollowTestInterval
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	clock.awaitArmed(t, 1)
	if mode := running.StorageMode(); (mode == StorageModeHosted) != hosted {
		t.Fatalf("the first answer reads %q", mode)
	}
	return running, clock, api
}

// How long each wait for the next ask was, in their order.
func (self *storageLimitsHostTestClock) waited() []time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.lengths)
}

// Releases the newest wait: a wait that an earlier ask left behind is never waited for again.
func (self *storageLimitsHostTestClock) releaseLast(t *testing.T) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.waits) == 0 {
		t.Fatal("no wait for the next ask is armed")
	}
	self.waits[len(self.waits)-1] <- self.Now()
	self.waits = nil
}

// A storage that this device brought home is the device's own in its next answer, though the first host of api asked
// still answers from what it read before the move, and api is asked every refresh interval again from there.
func TestStorageLimitsFollowAStorageBroughtHome(t *testing.T) {
	running, clock, api := newStorageLimitsFollowTest(t, true)
	genesis := storageCurrentTestGenesis("the storage that comes home")
	if ref := running.SetCurrentStoreGenesis(genesis); !storageCurrentTestIs(ref, StorageModeHosted, nil) {
		t.Fatalf("the store in use before the move: %+v", ref)
	}
	deviceId := running.currentIdentity().SidecarId
	home := StorageStoreRef{Mode: StorageModeIsland, HolderId: &deviceId, GenesisSha256: genesis}
	if err := running.BeginStoreMoveDurably(); err != nil {
		t.Fatal(err)
	}
	kept := storageStateStoreRef(home.clone())
	if err := running.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreArriving = &kept }); err != nil {
		t.Fatal(err)
	}

	if err := running.switchWholeStore(t.Context(), home); err != nil {
		t.Fatal(err)
	}
	clock.awaitArmed(t, 2)
	if asks := api.askCount(); asks != 2 {
		t.Fatalf("api was asked %d times by the end of the move, not twice", asks)
	}
	if _, inUse := running.StorageStoreRefs(); !inUse.Equal(home) {
		t.Fatalf("the store in use after the move: %+v", inUse)
	}

	clock.releaseLast(t)
	clock.awaitArmed(t, 3)
	api.setStored(storageTierCommunity, false)
	clock.releaseLast(t)
	clock.awaitArmed(t, 4)
	if mode := running.StorageMode(); mode != StorageModeIsland {
		t.Fatalf("after api read the move the mode is %q", mode)
	}
	want := []time.Duration{
		storageLimitsHostTestInterval, storageLimitsFollowTestInterval, 2 * storageLimitsFollowTestInterval, storageLimitsHostTestInterval,
	}
	if waited := clock.waited(); !slices.Equal(waited, want) {
		t.Fatalf("the waits between the asks were %v, not %v", waited, want)
	}
}

// A store that says that the storage left it is followed to no store that api doesn't name, and api is asked at once:
// its word then has the same answer followed. An api that never names that store is asked at waits that double, and no
// sooner than any other once they reach the refresh interval.
func TestStorageLimitsAreAskedAgainAtAMovedAnswer(t *testing.T) {
	running, clock, api := newStorageLimitsFollowTest(t, false)
	deviceId := running.currentIdentity().SidecarId
	if ref := running.SetCurrentStoreGenesis(storageCurrentTestGenesis("the storage on its way up")); !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("the store in use before the move: %+v", ref)
	}
	moved := StorageMoveClaim{Mode: StorageModeHosted}
	want := []time.Duration{storageLimitsHostTestInterval}
	for wait := storageLimitsFollowTestInterval; wait < storageLimitsHostTestInterval; wait *= 2 {
		want = append(want, wait)
	}
	want = append(want, storageLimitsHostTestInterval)
	for index := 1; index < len(want); index += 1 {
		if 1 < index {
			clock.releaseLast(t)
		} else if ref, err := running.FollowStoreMoved(moved); !errors.Is(err, ErrStorageMoveUnnamed) || ref.Mode != StorageModeIsland {
			t.Fatalf("a store's word alone was followed: %+v, %v", ref, err)
		}
		clock.awaitArmed(t, index+1)
	}
	if waited := clock.waited(); !slices.Equal(waited, want) {
		t.Fatalf("the waits between the asks were %v, not %v", waited, want)
	}

	api.setStored(storageTierCommunity, true)
	if _, err := running.FollowStoreMoved(moved); !errors.Is(err, ErrStorageMoveUnnamed) {
		t.Fatalf("a store's word was followed ahead of api's: %v", err)
	}
	clock.awaitArmed(t, len(want)+1)
	if ref, err := running.FollowStoreMoved(moved); err != nil || ref.Mode != StorageModeHosted {
		t.Fatalf("the storage was not followed to our servers: %+v, %v", ref, err)
	}
}

// The end of a move up, which api's last answer doesn't name yet, has api asked, so the next try ends it.
func TestStorageLimitsAreAskedAgainAtTheEndOfAMoveUp(t *testing.T) {
	running, clock, api := newStorageLimitsFollowTest(t, false)
	genesis := storageCurrentTestGenesis("the storage that went up")
	running.SetCurrentStoreGenesis(genesis)
	if err := running.BeginStoreMoveDurably(); err != nil {
		t.Fatal(err)
	}
	api.setStored("pro", true)
	hosted := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis}
	if _, err := running.CompleteStoreMoveTo(hosted); !errors.Is(err, ErrStorageMoveUnnamed) {
		t.Fatalf("the move ended at a store that api doesn't name: %v", err)
	}
	clock.awaitArmed(t, 2)
	if ref, err := running.CompleteStoreMoveTo(hosted); err != nil || !ref.Equal(hosted) {
		t.Fatalf("the move did not end once api named its store: %+v, %v", ref, err)
	}
}
