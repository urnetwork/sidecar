//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The switch rules (storage_current_switch.go; D-EVS-80, D-TEAM-37): Current follows the tier and the designation at
// once, and InUse moves from one store to another only at a join, at the end of a move this device runs, or where a
// 409 MOVED or local_store_moved is followed to the store Current names. A re-read of Current moves InUse between no
// two stores; an answer that names another store than Current, a holder a listing alone claims among them, is
// refused; and the evs and log clients hand the moved answer on as the claim FollowStoreMoved reads. Synthetic values
// only.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A Community device of testNetworkId whose limits api answered, with no store indexer: its island is in use. The
// answer's second value is the device's sidecar_id.
func newStorageCurrentTestSidecar(t *testing.T) (*Sidecar, Id) {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	deviceId := NewId()
	sidecar := newTestStorageSidecar(t, instance, deviceId)
	// a remote store this test never dials: its dial finds no listener
	sidecar.setStorageRemoteDial(func(holder *StorageHolder) StorageHolderDial {
		return func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}
		}
	})
	storageCurrentTestCloseRemotes(t, sidecar)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	return sidecar, deviceId
}

// Closes every remote store sidecar dialed as the test ends.
func storageCurrentTestCloseRemotes(t *testing.T, sidecar *Sidecar) {
	t.Helper()
	tracker := sidecar.storeTracker()
	t.Cleanup(func() {
		tracker.stateLock.Lock()
		remotes := tracker.remotes
		tracker.remotes = nil
		tracker.stateLock.Unlock()
		for _, remote := range remotes {
			remote.close()
		}
	})
}

// Names holderId, as name, the network's store indexer from now on.
func storageCurrentTestDesignate(sidecar *Sidecar, holderId Id, name string) {
	sidecar.setStorageHolderSource(func() (*Id, string, bool) {
		id := holderId
		return &id, name, true
	})
}

// A store's Genesis hash named by label.
func storageCurrentTestGenesis(label string) []byte {
	sum := sha256.Sum256([]byte("storage current test genesis " + label))
	return sum[:]
}

// The handles a Sidecar's store listeners heard, in order.
type storageCurrentTestHeard struct {
	stateLock sync.Mutex
	refs      []StorageStoreRef
}

// Records each store selection the device announces.
func (self *storageCurrentTestHeard) listen(sidecar *Sidecar) {
	sidecar.AddStoreListener(func(handle *StorageStoreHandle) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.refs = append(self.refs, handle.Ref())
	})
}

// Returns a copy of the recorded selections.
func (self *storageCurrentTestHeard) heard() []StorageStoreRef {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]StorageStoreRef{}, self.refs...)
}

// Whether ref names mode's store of holderId, nil for hosted's none.
func storageCurrentTestIs(ref StorageStoreRef, mode StorageMode, holderId *Id) bool {
	if ref.Mode != mode || (ref.HolderId == nil) != (holderId == nil) {
		return false
	}
	return holderId == nil || *ref.HolderId == *holderId
}

// Exercises the store tracker rules for a plain refresh.
func TestStorageCurrentSwitchRefreshMovesNoStore(t *testing.T) {
	self, holder, other := evsTestId("this device"), evsTestId("holder"), evsTestId("another holder")
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	unread := StorageStoreRef{}
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &self, Name: "laptop"}
	cases := []struct {
		name        string
		inUse       StorageStoreRef
		current     StorageStoreRef
		provisional bool
		want        bool
	}{
		{name: "hosted read again", inUse: unread, current: hosted, want: true},
		{name: "an upgrade", inUse: island, current: hosted},
		{name: "a downgrade", inUse: hosted, current: island},
		{name: "a designation", inUse: island, current: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder}},
		{name: "a store's move", inUse: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder},
			current: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &other}},
		{name: "an indexer's removal", inUse: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder}, current: island},
		{name: "a lapse to hosted", inUse: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder}, current: hosted},
		{name: "the holder's own island named the store", inUse: island,
			current: StorageStoreRef{Mode: StorageModeNetwork, HolderId: &self, Name: "laptop"}, want: true},
		{name: "the holder's new name and genesis", inUse: island,
			current: StorageStoreRef{Mode: StorageModeIsland, HolderId: &self, Name: "desk", GenesisSha256: storageCurrentTestGenesis("a")}, want: true},
		{name: "no holder was known", inUse: StorageStoreRef{Mode: StorageModeIsland}, current: island, want: true},
		{name: "the first known mode", inUse: hosted, current: island, provisional: true, want: true},
	}
	for _, test := range cases {
		if got := storageRefreshMoves(test.inUse, test.current, test.provisional); got != test.want {
			t.Errorf("%s: a refresh moves %v, want %v", test.name, got, test.want)
		}
		if got := storageSwitchAllowed(test.inUse, test.current, storageSwitchRefresh, false, test.provisional); got != test.want {
			t.Errorf("%s: a refresh is allowed %v, want %v", test.name, got, test.want)
		}
		// an open move holds InUse against everything but its own end
		if storageSwitchAllowed(test.inUse, test.current, storageSwitchRefresh, true, test.provisional) ||
			storageSwitchAllowed(test.inUse, test.current, storageSwitchNamed, true, test.provisional) {
			t.Errorf("%s: InUse may move while a move is open", test.name)
		}
		if !storageSwitchAllowed(test.inUse, test.current, storageSwitchComplete, true, test.provisional) ||
			!storageSwitchAllowed(test.inUse, test.current, storageSwitchNamed, false, test.provisional) {
			t.Errorf("%s: a join, a followed answer or a move's end may not move InUse", test.name)
		}
	}
	network := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holder, GenesisSha256: storageCurrentTestGenesis("a")}
	renamed := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holder, Name: "desk"}
	if !storageSameStore(network, renamed) || !storageSameStore(hosted, unread) || storageSameStore(network, island) ||
		storageSameStore(hosted, island) || storageSameStore(StorageStoreRef{Mode: StorageModeIsland}, StorageStoreRef{Mode: StorageModeIsland}) {
		t.Fatal("the same store is one holder's, or hosted")
	}
}

// A new designation or tier changes Current while clients stay on InUse.
func TestStorageCurrentSwitchADesignationOrATierMovesCurrentAlone(t *testing.T) {
	sidecar, deviceId := newStorageCurrentTestSidecar(t)
	heard := &storageCurrentTestHeard{}
	heard.listen(sidecar)
	current, inUse := sidecar.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeIsland, &deviceId) || !storageCurrentTestIs(inUse, StorageModeIsland, &deviceId) {
		t.Fatalf("a Community device with no indexer: Current %+v, InUse %+v", current, inUse)
	}
	// a designation: the content belongs in the indexer's store, and this device keeps using its island
	holderId := evsTestId("indexer")
	storageCurrentTestDesignate(sidecar, holderId, "desk")
	current, inUse = sidecar.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeNetwork, &holderId) || current.Name != "desk" {
		t.Fatalf("Current after the designation: %+v", current)
	}
	if !storageCurrentTestIs(inUse, StorageModeIsland, &deviceId) {
		t.Fatalf("InUse after the designation: %+v", inUse)
	}
	if ref := sidecar.CurrentStore().Ref(); !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("the clients' handle after the designation: %+v", ref)
	}
	// an upgrade, then a lapse back to Community: each moves Current at once and InUse not at all
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	current, inUse = sidecar.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeHosted, nil) || !storageCurrentTestIs(inUse, StorageModeIsland, &deviceId) {
		t.Fatalf("after the upgrade: Current %+v, InUse %+v", current, inUse)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	current, inUse = sidecar.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeNetwork, &holderId) || !storageCurrentTestIs(inUse, StorageModeIsland, &deviceId) {
		t.Fatalf("after the lapse: Current %+v, InUse %+v", current, inUse)
	}
	// another indexer is named: still the island
	storageCurrentTestDesignate(sidecar, evsTestId("another indexer"), "rack")
	if ref := sidecar.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("InUse after a second designation: %+v", ref)
	}
	if refs := heard.heard(); len(refs) != 0 {
		t.Fatalf("the listeners heard %d changes of InUse", len(refs))
	}
}

// The first known tier may replace a provisional hosted selection.
func TestStorageCurrentSwitchFirstKnownModeReplacesHostedForWantOfAnAnswer(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	deviceId := NewId()
	sidecar := newTestStorageSidecar(t, instance, deviceId)
	storageCurrentTestCloseRemotes(t, sidecar)
	heard := &storageCurrentTestHeard{}
	heard.listen(sidecar)
	// no answer and no kept mode: hosted for want of one, which says nothing of where the content is
	if sidecar.storageModeKnown() {
		t.Fatal("the mode reads known before any answer")
	}
	if ref := sidecar.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeHosted, nil) {
		t.Fatalf("before any answer: %+v", ref)
	}
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if ref := sidecar.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("at the first answer: %+v", ref)
	}
	if refs := heard.heard(); len(refs) != 1 || !storageCurrentTestIs(refs[0], StorageModeIsland, &deviceId) {
		t.Fatalf("the listeners heard %+v", refs)
	}
	// from here the island is a statement of where the content is: an upgrade moves Current alone
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	if ref := sidecar.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("after the upgrade: %+v", ref)
	}

	// a restart with no answer reads the mode storage.state kept, which is known: no later answer replaces it
	restarted := newTestStorageSidecar(t, instance, deviceId)
	storageCurrentTestCloseRemotes(t, restarted)
	if err := restarted.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId, record.LastHolder = string(StorageModeIsland), &deviceId, "laptop"
	}); err != nil {
		t.Fatal(err)
	}
	if !restarted.storageModeKnown() {
		t.Fatal("a kept mode reads unknown")
	}
	if ref := restarted.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("at an offline start: %+v", ref)
	}
	restarted.setStorageLimits(&QuotaLimits{Tier: "team"})
	current, inUse := restarted.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeHosted, nil) || !storageCurrentTestIs(inUse, StorageModeIsland, &deviceId) {
		t.Fatalf("an answer after an offline start: Current %+v, InUse %+v", current, inUse)
	}
}

// A quota reply can name the hosted destination before the migration has moved the device's island.
func TestStorageCurrentSwitchQuotaKeepsInUseAcrossRestart(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	deviceId := NewId()
	first := newTestStorageSidecar(t, instance, deviceId)
	community := newTestSidecarApi(t, answerWith(http.StatusOK, "{\"tier\":\"free\",\"limits\":{}}"))
	if err := first.refreshStorageLimits(t.Context(), community); err != nil {
		t.Fatal(err)
	}
	original := first.SetCurrentStoreGenesis(storageCurrentTestGenesis("island before the upgrade"))
	if !storageCurrentTestIs(original, StorageModeIsland, &deviceId) {
		t.Fatalf("initial store: %+v", original)
	}
	if err := first.BeginStoreMoveDurably(); err != nil {
		t.Fatal(err)
	}
	paid := newTestSidecarApi(t, answerWith(http.StatusOK, "{\"tier\":\"pro\",\"limits\":{}}"))
	if err := first.refreshStorageLimits(t.Context(), paid); err != nil {
		t.Fatal(err)
	}
	if current, inUse := first.StorageStoreRefs(); !storageCurrentTestIs(current, StorageModeHosted, nil) || !inUse.Equal(original) {
		t.Fatalf("after tier change: Current %+v, InUse %+v", current, inUse)
	}

	restarted := newTestStorageSidecar(t, instance, deviceId)
	if current, inUse := restarted.StorageStoreRefs(); !storageCurrentTestIs(current, StorageModeHosted, nil) || !inUse.Equal(original) {
		t.Fatalf("offline restart before completion: Current %+v, InUse %+v", current, inUse)
	}
	if ref, err := restarted.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); !errors.Is(err, ErrStorageMoveOpen) || !ref.Equal(original) {
		t.Fatalf("a moved answer bypassed the restarted migration: %+v, %v", ref, err)
	}
	if ref, err := restarted.CompleteStoreMoveTo(original); !errors.Is(err, ErrStorageMoveUnnamed) || !ref.Equal(original) {
		t.Fatalf("a stale migration destination changed the stored selection: %+v, %v", ref, err)
	}
	target := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: original.GenesisSha256}
	completed, err := restarted.CompleteStoreMoveTo(target)
	if err != nil || !completed.Equal(target) {
		t.Fatalf("completed store: %+v, %v", completed, err)
	}
	reopened := newTestStorageSidecar(t, instance, deviceId)
	if current, inUse := reopened.StorageStoreRefs(); !storageCurrentTestIs(current, StorageModeHosted, nil) || !current.Equal(inUse) {
		t.Fatalf("offline restart after completion: Current %+v, InUse %+v", current, inUse)
	}
	if record, err := reopened.storageStateRecord(); err != nil || record.StoreMoveOpen {
		t.Fatalf("the completed move gate was not cleared: %+v, %v", record, err)
	}
}

// A verified join takes the named holder and its Genesis into use.
func TestStorageCurrentSwitchJoinMovesInUseToTheDesignatedStore(t *testing.T) {
	sidecar, deviceId := newStorageCurrentTestSidecar(t)
	heard := &storageCurrentTestHeard{}
	heard.listen(sidecar)
	genesis := storageCurrentTestGenesis("network store")
	// no store is designated: a join names nothing
	if ref, err := sidecar.CompleteStoreJoin(genesis); !errors.Is(err, ErrStorageMoveUnnamed) || !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("a join with no indexer: %+v, %v", ref, err)
	}
	holderId := evsTestId("indexer")
	storageCurrentTestDesignate(sidecar, holderId, "desk")
	// a digest that is no Genesis hash
	if ref, err := sidecar.CompleteStoreJoin(genesis[:16]); !errors.Is(err, ErrStorageMoveUnnamed) || !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("a join with half a digest: %+v, %v", ref, err)
	}
	if refs := heard.heard(); len(refs) != 0 {
		t.Fatalf("a refused join told the listeners %+v", refs)
	}
	ref, err := sidecar.CompleteStoreJoin(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) || !bytes.Equal(ref.GenesisSha256, genesis) || ref.Name != "desk" {
		t.Fatalf("InUse after the join: %+v", ref)
	}
	refs := heard.heard()
	if len(refs) != 1 || !refs[0].Equal(ref) {
		t.Fatalf("the listeners heard %+v", refs)
	}
	// the handle rides evs/store with no token
	handle := sidecar.CurrentStore()
	if handle.Err() != nil || !handle.Ref().Equal(ref) {
		t.Fatalf("the handle after the join: %+v, %v", handle.Ref(), handle.Err())
	}
	for name, endpoint := range map[string]StorageEndpoint{"evs": handle.Evs(), "gkm": handle.Gkm(), "log": handle.Log()} {
		if endpoint.Url != StorageServiceUrl || !endpoint.PeerAuthenticated || endpoint.Transport == nil ||
			endpoint.Token != nil || endpoint.ForgetToken != nil || endpoint.GrantedToken != nil {
			t.Errorf("the %s endpoint: %+v", name, endpoint)
		}
	}
	if _, err := handle.LogClient(); err != nil {
		t.Fatal(err)
	}
	// the join again changes nothing
	if again, err := sidecar.CompleteStoreJoin(genesis); err != nil || !again.Equal(ref) {
		t.Fatalf("the join again: %+v, %v", again, err)
	}
	if refs := heard.heard(); len(refs) != 1 {
		t.Fatalf("the listeners heard %d changes", len(refs))
	}
	sidecar.BeginStoreMove()
	if again, err := sidecar.completeStoreJoin(genesis, &holderId); !errors.Is(err, ErrStorageMoveOpen) || !again.Equal(ref) {
		t.Fatalf("a join to the store in use during a move: %+v, %v", again, err)
	}
	sidecar.CompleteStoreMove()
	// an upgrade after the join: Current is hosted, and the device keeps the network store until its migration
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	if after := sidecar.RefreshCurrentStore(); !after.Equal(ref) {
		t.Fatalf("InUse after an upgrade: %+v", after)
	}
}

// The verified Genesis belongs to the holder the join checked, even if the designation changed before completion.
func TestStorageCurrentSwitchJoinChecksTheVerifiedHolder(t *testing.T) {
	sidecar, _ := newStorageCurrentTestSidecar(t)
	before := sidecar.RefreshCurrentStore()
	heard := &storageCurrentTestHeard{}
	heard.listen(sidecar)
	previousHolder, holderId := evsTestId("old indexer"), evsTestId("new indexer")
	storageCurrentTestDesignate(sidecar, holderId, "new desk")
	current, _ := sidecar.StorageStoreRefs()
	wrongGenesis := storageCurrentTestGenesis("old indexer")
	if ref, err := sidecar.completeStoreJoin(wrongGenesis, &previousHolder); !errors.Is(err, ErrStorageMoveUnnamed) || !ref.Equal(before) {
		t.Fatalf("the old holder's join: %+v, %v", ref, err)
	}
	if after, inUse := sidecar.StorageStoreRefs(); !after.Equal(current) || !inUse.Equal(before) {
		t.Fatalf("after a refused join: Current %+v, InUse %+v", after, inUse)
	}
	if refs := heard.heard(); len(refs) != 0 {
		t.Fatalf("a refused join told the listeners %+v", refs)
	}
	genesis := storageCurrentTestGenesis("new indexer")
	ref, err := sidecar.completeStoreJoin(genesis, &holderId)
	if err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) || !bytes.Equal(ref.GenesisSha256, genesis) {
		t.Fatalf("the designated holder's join: %+v, %v", ref, err)
	}
}

// A refresh shares the publication lock with the join that selects a new Genesis.
func TestStorageCurrentSwitchRefreshSerializesGenesisWithAJoin(t *testing.T) {
	device, _ := newStorageCurrentTestSidecar(t)
	device.RefreshCurrentStore()
	tracker := device.storeTracker()
	holderId := evsTestId("holder selected during the refresh")
	sampled, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	blockFirst := sync.OnceFunc(func() {
		close(sampled)
		<-release
	})
	device.storage.stateLock.Lock()
	device.storage.limits.holderSource = func() (*Id, string, bool) {
		blockFirst()
		return &holderId, "desk", true
	}
	device.storage.stateLock.Unlock()
	refreshed := make(chan struct{})
	go func() {
		device.RefreshCurrentStore()
		close(refreshed)
	}()
	<-sampled
	if tracker.notifyLock.TryLock() {
		tracker.notifyLock.Unlock()
		t.Fatal("refresh sampled the designation outside the selection lock")
	}
	genesis := storageCurrentTestGenesis("the newly joined log")
	joined := make(chan error, 1)
	go func() {
		_, err := device.completeStoreJoin(genesis, &holderId)
		joined <- err
	}()
	unblock()
	<-refreshed
	if err := <-joined; err != nil {
		t.Fatal(err)
	}
	if current, inUse := device.StorageStoreRefs(); !current.Equal(inUse) || !bytes.Equal(inUse.GenesisSha256, genesis) {
		t.Fatalf("refresh rewrote the verified selection: Current %+v, InUse %+v", current, inUse)
	}
}

// A local move keeps its existing selection open until completion.
func TestStorageCurrentSwitchAMoveHoldsInUseUntilItsEnd(t *testing.T) {
	sidecar, deviceId := newStorageCurrentTestSidecar(t)
	heard := &storageCurrentTestHeard{}
	heard.listen(sidecar)
	sidecar.RefreshCurrentStore()
	sidecar.BeginStoreMove()
	holderId := evsTestId("indexer")
	storageCurrentTestDesignate(sidecar, holderId, "desk")
	genesis := storageCurrentTestGenesis("network store")
	if ref := sidecar.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("InUse during the move: %+v", ref)
	}
	if ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeNetwork}); !errors.Is(err, ErrStorageMoveOpen) ||
		!storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("a moved answer during the move: %+v, %v", ref, err)
	}
	current, inUse := sidecar.StorageStoreRefs()
	if ref, err := sidecar.CompleteStoreJoin(genesis); !errors.Is(err, ErrStorageMoveOpen) || !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
		t.Fatalf("a join during the move: %+v, %v", ref, err)
	}
	if after, stillInUse := sidecar.StorageStoreRefs(); !after.Equal(current) || !stillInUse.Equal(inUse) {
		t.Fatalf("the refused join changed Current %+v or InUse %+v", after, stillInUse)
	}
	if refs := heard.heard(); len(refs) != 0 {
		t.Fatalf("the listeners heard %+v during the move", refs)
	}
	ref := sidecar.CompleteStoreMove()
	if !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) || !ref.Equal(current) {
		t.Fatalf("InUse at the move's end: %+v", ref)
	}
	if refs := heard.heard(); len(refs) != 1 || !refs[0].Equal(ref) {
		t.Fatalf("the listeners heard %+v", refs)
	}
	// the move is closed: the next answer is followed again
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	if ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || !storageCurrentTestIs(ref, StorageModeHosted, nil) {
		t.Fatalf("a moved answer after the move: %+v, %v", ref, err)
	}
}

// The Genesis the follower reads is the one of the store in use, whose log it follows: Current's too only where
// Current names that store. While InUse is held by a move, Current keeps its prior Genesis.
func TestStorageCurrentSwitchTheFollowersGenesisIsTheStoreInUses(t *testing.T) {
	sidecar, deviceId := newStorageCurrentTestSidecar(t)
	heard := &storageCurrentTestHeard{}
	heard.listen(sidecar)
	sidecar.RefreshCurrentStore()
	// Current names the store in use: the Genesis is both's, and a new store to the listeners
	islandGenesis := storageCurrentTestGenesis("island")
	if ref := sidecar.SetCurrentStoreGenesis(islandGenesis); !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) || !bytes.Equal(ref.GenesisSha256, islandGenesis) {
		t.Fatalf("InUse after the island's Genesis: %+v", ref)
	}
	current, _ := sidecar.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeIsland, &deviceId) || !bytes.Equal(current.GenesisSha256, islandGenesis) {
		t.Fatalf("Current after the island's Genesis: %+v", current)
	}
	if refs := heard.heard(); len(refs) != 1 {
		t.Fatalf("the listeners heard %d changes", len(refs))
	}

	// a move is open and the network store is designated: Current moves and InUse waits on the island
	sidecar.BeginStoreMove()
	holderId := evsTestId("indexer")
	storageCurrentTestDesignate(sidecar, holderId, "desk")
	destination, _ := sidecar.StorageStoreRefs()
	// the follower reads the island's log again, here under a Genesis rebuilt: the island's alone
	rebuilt := storageCurrentTestGenesis("island rebuilt")
	ref := sidecar.SetCurrentStoreGenesis(rebuilt)
	if !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) || !bytes.Equal(ref.GenesisSha256, rebuilt) {
		t.Fatalf("InUse after the island's Genesis changed: %+v", ref)
	}
	current, inUse := sidecar.StorageStoreRefs()
	if !storageCurrentTestIs(current, StorageModeNetwork, &holderId) || !current.Equal(destination) {
		t.Fatalf("the follower changed Current: %+v", current)
	}
	if !inUse.Equal(ref) {
		t.Fatalf("InUse %+v, want %+v", inUse, ref)
	}
	if refs := heard.heard(); len(refs) != 2 || !refs[1].Equal(ref) {
		t.Fatalf("the listeners heard %+v", refs)
	}
	// the same Genesis again is no change
	if again := sidecar.SetCurrentStoreGenesis(rebuilt); !again.Equal(ref) || len(heard.heard()) != 2 {
		t.Fatalf("the same Genesis again: %+v, %d changes heard", again, len(heard.heard()))
	}
	// the move's end uses Current's existing Genesis
	ref = sidecar.CompleteStoreMove()
	if !ref.Equal(destination) {
		t.Fatalf("InUse at the move's end: %+v", ref)
	}

	// an upgrade waits for its migration: the island's Genesis reaches the island, and the hosted store is not in use
	upgraded, upgradedId := newStorageCurrentTestSidecar(t)
	upgraded.RefreshCurrentStore()
	upgraded.setStorageLimits(&QuotaLimits{Tier: "pro"})
	ref = upgraded.SetCurrentStoreGenesis(islandGenesis)
	if !storageCurrentTestIs(ref, StorageModeIsland, &upgradedId) || !bytes.Equal(ref.GenesisSha256, islandGenesis) {
		t.Fatalf("InUse after an upgrade and the island's Genesis: %+v", ref)
	}
	if current, _ := upgraded.StorageStoreRefs(); !storageCurrentTestIs(current, StorageModeHosted, nil) {
		t.Fatalf("Current after an upgrade: %+v", current)
	}
}

// A moved refusal must agree with every destination field the device can verify.
func TestStorageCurrentSwitchFollowsMovedOnlyToTheNamedStore(t *testing.T) {
	holderId, listed, zero := evsTestId("indexer"), evsTestId("a holder a listing claims"), Id{}
	// with no designation the store in use is the one the tier names: whatever the answer names is followed nowhere,
	// a holder a listing alone claims among them
	sidecar, deviceId := newStorageCurrentTestSidecar(t)
	heard := &storageCurrentTestHeard{}
	heard.listen(sidecar)
	for name, claim := range map[string]StorageMoveClaim{
		"a listed holder":     {HolderId: &listed},
		"the network store":   {Mode: StorageModeNetwork},
		"a listed store":      {Mode: StorageModeNetwork, HolderId: &listed},
		"the hosted store":    {Mode: StorageModeHosted},
		"no store":            {},
		"the island it holds": {Mode: StorageModeIsland, HolderId: &deviceId},
	} {
		if ref, err := sidecar.FollowStoreMoved(claim); !errors.Is(err, ErrStorageMoveUnnamed) || !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
			t.Errorf("undesignated, %s: %+v, %v", name, ref, err)
		}
	}
	// the designation names the indexer: an answer naming any other store is refused
	storageCurrentTestDesignate(sidecar, holderId, "desk")
	for name, claim := range map[string]StorageMoveClaim{
		"no store":                 {},
		"the hosted store":         {Mode: StorageModeHosted},
		"an island":                {Mode: StorageModeIsland},
		"a listed holder":          {HolderId: &listed},
		"no device":                {HolderId: &zero},
		"a listed network store":   {Mode: StorageModeNetwork, HolderId: &listed},
		"the indexer as an island": {Mode: StorageModeIsland, HolderId: &holderId},
	} {
		if ref, err := sidecar.FollowStoreMoved(claim); !errors.Is(err, ErrStorageMoveUnnamed) || !storageCurrentTestIs(ref, StorageModeIsland, &deviceId) {
			t.Errorf("designated, %s: %+v, %v", name, ref, err)
		}
	}
	if refs := heard.heard(); len(refs) != 0 {
		t.Fatalf("refused answers told the listeners %+v", refs)
	}
	// the log's answer naming the designated holder is followed, once
	ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{HolderId: &holderId})
	if err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) {
		t.Fatalf("the designated holder: %+v, %v", ref, err)
	}
	if refs := heard.heard(); len(refs) != 1 || !refs[0].Equal(ref) {
		t.Fatalf("the listeners heard %+v", refs)
	}
	// the store in use is now the one Current names: the same answer again names nothing new
	if again, err := sidecar.FollowStoreMoved(StorageMoveClaim{HolderId: &holderId}); !errors.Is(err, ErrStorageMoveUnnamed) || !again.Equal(ref) {
		t.Fatalf("the answer again: %+v, %v", again, err)
	}
	// a removal to one device: the old holder names the device that took the store, which is not the island the
	// tier names for this one
	sidecar.setStorageHolderSource(nil)
	if after, err := sidecar.FollowStoreMoved(StorageMoveClaim{HolderId: &listed}); !errors.Is(err, ErrStorageMoveUnnamed) || !after.Equal(ref) {
		t.Fatalf("a removal's answer: %+v, %v", after, err)
	}

	// evs's answer names the mode alone
	byMode, _ := newStorageCurrentTestSidecar(t)
	byMode.RefreshCurrentStore()
	storageCurrentTestDesignate(byMode, holderId, "desk")
	if ref, err := byMode.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeNetwork}); err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) {
		t.Fatalf("the network store by mode: %+v, %v", ref, err)
	}

	// an upgrade: the tier names the hosted store, which an answer naming a device does not
	for name, test := range map[string]struct {
		claim  StorageMoveClaim
		follow bool
	}{
		"the network store":  {claim: StorageMoveClaim{Mode: StorageModeNetwork}},
		"a holder":           {claim: StorageMoveClaim{HolderId: &holderId}},
		"hosted at a holder": {claim: StorageMoveClaim{Mode: StorageModeHosted, HolderId: &holderId}},
		"the hosted store":   {claim: StorageMoveClaim{Mode: StorageModeHosted}, follow: true},
		"no device":          {claim: StorageMoveClaim{HolderId: &zero}, follow: true},
	} {
		upgraded, upgradedDeviceId := newStorageCurrentTestSidecar(t)
		upgraded.RefreshCurrentStore()
		upgraded.setStorageLimits(&QuotaLimits{Tier: "pro"})
		ref, err := upgraded.FollowStoreMoved(test.claim)
		switch {
		case test.follow && (err != nil || !storageCurrentTestIs(ref, StorageModeHosted, nil)):
			t.Errorf("upgraded, %s: %+v, %v", name, ref, err)
		case !test.follow && (!errors.Is(err, ErrStorageMoveUnnamed) || !storageCurrentTestIs(ref, StorageModeIsland, &upgradedDeviceId)):
			t.Errorf("upgraded, %s: %+v, %v", name, ref, err)
		}
	}
}

// A start in the middle of a move to the hosted store: the settings are there already, and the store at home says so to the
// first read, before the device's follower runs. The files that are still at home stay in use there. A device that knows of
// no move follows the answer as a whole.
func TestStorageCurrentSwitchKeepsHomeAtAStartInTheMiddleOfAMove(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	deviceId := NewId()
	sidecar := newTestStorageSidecar(t, instance, deviceId)
	sidecar.setIdentity(nil, &SidecarIdentity{SidecarId: deviceId, NetworkId: testNetworkId})
	sidecar.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusOK, `{}`))
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	component := newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.Service() == nil {
		t.Fatal("the store at home is not open")
	}
	hosted := true
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted})
	moved := &EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED}
	repos := sidecar.hostedRepos()
	repos.add(NewId())
	handle := sidecar.CurrentStore()
	if err := handle.Err(); err != nil || handle.evs.repoRoute == nil || !handle.evs.repoRoute.follows() || handle.evs.observeStoreMove == nil {
		t.Fatalf("the store at home sends no call on: %v", err)
	}
	handle.evs.observeStoreMove(moved)
	if _, inUse := sidecar.StorageStoreRefs(); !storageCurrentTestIs(inUse, StorageModeIsland, &deviceId) {
		t.Fatalf("in use after one repo's answer: %+v", inUse)
	}
	repos.clear()
	if handle.evs.repoRoute.follows() {
		t.Fatal("a device with no follower and no move tells its repos apart")
	}
	handle.evs.observeStoreMove(moved)
	if _, inUse := sidecar.StorageStoreRefs(); !storageCurrentTestIs(inUse, StorageModeHosted, nil) {
		t.Fatalf("in use after the whole store's answer: %+v", inUse)
	}
}

// What a device learned of a move up is of that move: whichever way it goes over to the hosted store, and whatever late
// answer of the store at home comes after, the storage that has come home again has its log and its repos at home.
func TestStorageCurrentSwitchForgetsAMoveUpOnceTheStorageIsHomeAgain(t *testing.T) {
	holderId, repoId := evsTestId("nas"), evsTestId("a repo that went up and came home")
	sidecar, _ := newStorageCurrentTestSidecar(t)
	sidecar.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusOK, `{}`))
	sidecar.RefreshCurrentStore()
	storageCurrentTestDesignate(sidecar, holderId, "nas")
	if ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{HolderId: &holderId}); err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) {
		t.Fatalf("the network's store: %+v, %v", ref, err)
	}
	learn := func() {
		sidecar.hostedRepos().add(repoId)
		sidecar.hostedRepos().setLog(true)
	}
	forgot := func(when string) {
		t.Helper()
		if repos := sidecar.hostedRepos(); repos.has(repoId) || repos.hasLog() {
			t.Fatalf("%s the hosted store is held to have the repo: %t, the log: %t", when, repos.has(repoId), repos.hasLog())
		}
	}
	learn()
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
	// as a device does that finds the network's settings at the hosted store (followStoreUpgrade)
	if ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || !storageCurrentTestIs(ref, StorageModeHosted, nil) {
		t.Fatalf("the hosted store: %+v, %v", ref, err)
	}
	forgot("with all of it in use there")
	// a call that the store at home answers only now
	learn()
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{HolderId: &holderId}); err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) {
		t.Fatalf("the network's store again: %+v, %v", ref, err)
	}
	forgot("with the storage home again")
	sidecar.SetCurrentStoreGenesis(storageCurrentTestGenesis("the store that came home"))
	client, err := sidecar.storeLogClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := client.(*storageHostedLogClient); ok {
		t.Fatal("the statements of a network whose storage is home go to the hosted store")
	}
}

// A storage that went up to our servers and comes home again: this device, which joined it, learned on the way up that the
// log and a repo were there. At home neither is asked for there any more, now or after a start, also where an answer to a
// call from before the way up came late.
func TestStorageCurrentSwitchHomeForgetsWhatWentUp(t *testing.T) {
	for _, late := range []bool{false, true} {
		holderId, repoId := evsTestId("indexer"), evsTestId("a repo that went up")
		sidecar, _ := newStorageCurrentTestSidecar(t)
		sidecar.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusOK, `{}`))
		sidecar.RefreshCurrentStore()
		storageCurrentTestDesignate(sidecar, holderId, "nas")
		if ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{HolderId: &holderId}); err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) {
			t.Fatalf("the store at home: %+v, %v", ref, err)
		}
		// the Genesis that a device's follower reads there, without which no handle reaches the store
		sidecar.SetCurrentStoreGenesis(storageCurrentTestGenesis("the store at home"))
		repos := sidecar.hostedRepos()
		learn := func() {
			repos.add(repoId)
			repos.setLog(true)
		}
		learn()
		log, err := sidecar.CurrentStore().LogClient()
		if _, hosted := log.(*storageHostedLogClient); err != nil || !hosted {
			t.Fatalf("on the way up the log is read with %T, %v", log, err)
		}
		sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
		if ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || !storageCurrentTestIs(ref, StorageModeHosted, nil) {
			t.Fatalf("the store at our servers: %+v, %v", ref, err)
		}
		if late {
			learn()
		}
		sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		if ref, err := sidecar.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeNetwork}); err != nil || !storageCurrentTestIs(ref, StorageModeNetwork, &holderId) {
			t.Fatalf("the store at home again: %+v, %v", ref, err)
		}
		sidecar.SetCurrentStoreGenesis(storageCurrentTestGenesis("the store that came home"))
		home := sidecar.CurrentStore()
		if log, err = home.LogClient(); err != nil {
			t.Fatal(err)
		}
		if _, atHome := log.(*StorageLogClient); !atHome {
			t.Errorf("at home again (a late answer: %t) the log is read with %T", late, log)
		}
		if home.evs.repoRoute.has(repoId) {
			t.Errorf("at home again (a late answer: %t) the repo is asked for at our servers", late)
		}
		store, _, err := sidecar.storageStateStore()
		if err != nil {
			t.Fatal(err)
		}
		if kept, err := readStorageHostedRepos(store); err != nil || kept.LogThere || len(kept.RepoIds) != 0 {
			t.Errorf("at home again (a late answer: %t) a start finds %+v, %v", late, kept, err)
		}
	}
}

// A transport answering every request status with body.
type storageCurrentTestAnswer struct {
	status int
	body   []byte
}

// Returns the configured status and response body.
func (self *storageCurrentTestAnswer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	writer.WriteHeader(self.status)
	writer.Write(self.body)
}

// Decodes only complete, typed EVS and authorization-log moved refusals.
func TestStorageCurrentSwitchReadsTheClaimOfAMovedAnswer(t *testing.T) {
	ctx := t.Context()
	// evs's 409 MOVED names the destination's mode
	for mode, want := range map[protocol.EvsStoreMode]StorageMode{
		protocol.EvsStoreMode_EVS_STORE_HOSTED:  StorageModeHosted,
		protocol.EvsStoreMode_EVS_STORE_NETWORK: StorageModeNetwork,
		protocol.EvsStoreMode_EVS_STORE_ISLAND:  StorageModeIsland,
	} {
		body, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: mode})
		if err != nil {
			t.Fatal(err)
		}
		test := newEvsTestClient(t, &storageCurrentTestAnswer{status: http.StatusConflict, body: body}, newEvsTestStore(t))
		err = test.client.http.callMessage(ctx, storeHandleTestReadCall(), nil)
		evsError, ok := EvsErrorOf(err)
		if !ok || evsError.Status != http.StatusConflict || evsError.MovedTo != mode {
			t.Fatalf("evs's MOVED to %s: %v", mode, err)
		}
		claim, ok := StorageMoveClaimOf(err)
		if !ok || claim.Mode != want || claim.HolderId != nil {
			t.Fatalf("the claim of MOVED to %s: %+v, %v", mode, claim, ok)
		}
	}
	// another 409 of evs's is no claim, and carries no destination
	stale, err := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, MovedTo: protocol.EvsStoreMode_EVS_STORE_NETWORK})
	if err != nil {
		t.Fatal(err)
	}
	test := newEvsTestClient(t, &storageCurrentTestAnswer{status: http.StatusConflict, body: stale}, newEvsTestStore(t))
	err = test.client.http.callMessage(ctx, storeHandleTestReadCall(), nil)
	if evsError, ok := EvsErrorOf(err); !ok || evsError.MovedTo != protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED {
		t.Fatalf("BASE_STALE: %v", err)
	}
	if claim, ok := StorageMoveClaimOf(err); ok {
		t.Fatalf("BASE_STALE read as a claim %+v", claim)
	}
	if _, ok := StorageMoveClaimOf(errors.New("another error")); ok {
		t.Fatal("another error read as a claim")
	}

	// the log's 409 local_store_moved names the destination's holder, as the sequencer's routes write it
	holderId := evsTestId("the log's new holder")
	logAnswer := func(sequencerError *ConfigSequencerError) *StorageLogClient {
		body, err := json.Marshal(sequencerError.HttpErrorResultBody())
		if err != nil {
			t.Fatal(err)
		}
		return NewStorageLogClient(StorageServiceUrl, &evsTestTransport{handler: &storageCurrentTestAnswer{status: http.StatusConflict, body: body}}, nil)
	}
	base := &ConfigBasePublish{SignedHeader: []byte("header"), Rows: []byte("rows")}
	moved := logAnswer(&ConfigSequencerError{Code: storageLogMovedCode, Holder: holderId})
	_, deltaErr := moved.PostConfigDelta(ctx, []byte("signed"))
	_, readErr := moved.ReadConfigProjection(ctx, 0)
	_, baseErr := moved.PostConfigProjection(ctx, base)
	for name, err := range map[string]error{"a delta": deltaErr, "a read": readErr, "a base": baseErr} {
		var movedError *StorageLogMovedError
		var apiError *SidecarApiError
		if !errors.As(err, &movedError) || movedError.Holder != holderId || !errors.As(err, &apiError) ||
			apiError.Status != http.StatusConflict || apiError.Code != storageLogMovedCode {
			t.Fatalf("%s to a log that moved: %v", name, err)
		}
		if errors.Is(err, ErrConfigTipMoved) {
			t.Fatalf("%s to a log that moved reads as a moved tip", name)
		}
		if bytes.Contains([]byte(err.Error()), []byte(holderId.String())) {
			t.Fatalf("%s: the error's text names the holder", name)
		}
		claim, ok := StorageMoveClaimOf(err)
		if !ok || claim.Mode != "" || claim.HolderId == nil || *claim.HolderId != holderId {
			t.Fatalf("the claim of %s: %+v, %v", name, claim, ok)
		}
	}
	// a destination that is no device, as the hosted store's is, reads as the zero id
	_, err = logAnswer(&ConfigSequencerError{Code: storageLogMovedCode}).PostConfigDelta(ctx, []byte("signed"))
	if claim, ok := StorageMoveClaimOf(err); !ok || claim.HolderId == nil || *claim.HolderId != (Id{}) {
		t.Fatalf("a moved log naming no device: %+v, %v", claim, ok)
	}
	for _, holder := range []string{`"invalid"`, `""`, `null`, `42`} {
		body := []byte(`{"code":"local_store_moved","holder":` + holder + `}`)
		transport := &evsTestTransport{handler: &storageCurrentTestAnswer{status: http.StatusConflict, body: body}}
		malformed := NewStorageLogClient(StorageServiceUrl, transport, nil)
		_, err := malformed.PostConfigProjection(ctx, base)
		var apiError *SidecarApiError
		if !errors.As(err, &apiError) || apiError.Code != storageLogMovedCode || errors.Is(err, ErrConfigTipMoved) {
			t.Fatalf("holder %s: the log's refusal was lost: %v", holder, err)
		}
		if claim, ok := StorageMoveClaimOf(err); ok {
			t.Fatalf("holder %s: invalid destination read as %+v", holder, claim)
		}
	}
	// local_store names no holder and is no claim; on a base it is no moved tip either, which config_tip_moved is
	_, err = logAnswer(&ConfigSequencerError{Code: storageLogLocalCode}).PostConfigProjection(ctx, base)
	var apiError *SidecarApiError
	if !errors.As(err, &apiError) || apiError.Code != storageLogLocalCode || errors.Is(err, ErrConfigTipMoved) {
		t.Fatalf("a base to a log held elsewhere: %v", err)
	}
	if claim, ok := StorageMoveClaimOf(err); ok {
		t.Fatalf("local_store read as a claim %+v", claim)
	}
	if _, err := logAnswer(&ConfigSequencerError{Code: "config_tip_moved"}).PostConfigProjection(ctx, base); !errors.Is(err, ErrConfigTipMoved) {
		t.Fatalf("a base at a moved tip: %v", err)
	}
}
