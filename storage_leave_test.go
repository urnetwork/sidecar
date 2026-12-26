//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The island a device begins once a store left it (storage_leave.go).

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a device had not merged into the store that left it goes into the island it begins, from the start and asked
// again: every repo its old island still has, one the person left there and one half copied included, and none that is
// in the store left. A merge that is over, one into another store and a whole move stay as they are.
func TestAnUnfinishedMergeGoesIntoTheIslandOfALeftDevice(t *testing.T) {
	engine, err := NewStorageMigrationEngine(&StorageMigrationEngineArgs{Store: newTestMemoryStore(), Client: storageMergeTestNoClient})
	if err != nil {
		t.Fatal(err)
	}
	phoneId, laptopId := NewId(), NewId()
	oldGenesis, leftGenesis := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	otherGenesis, ownGenesis := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &phoneId, GenesisSha256: ownGenesis}
	record := func(genesis []byte, state SidecarMigrationState, steps ...SidecarMigrationStep) *SidecarMigration {
		t.Helper()
		proposal := &StorageMigrationProposal{
			MigrationId: NewId(), Reason: SidecarMigrationDesignated,
			Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &phoneId, GenesisSha256: oldGenesis},
			Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &laptopId, GenesisSha256: genesis}},
		}
		for range steps {
			proposal.Repos = append(proposal.Repos, &SidecarMigrationRepo{RepoId: NewId(), Admin: true, ByteCount: 5})
		}
		migration, err := engine.Propose(t.Context(), proposal)
		if err != nil {
			t.Fatal(err)
		}
		destination := migration.Destinations[0].clone()
		clashId := NewId()
		migration.State, migration.Destination, migration.Detected = state, &destination, true
		migration.Clashes = []*SidecarMigrationClash{{ClashId: &clashId, RepoId: migration.Repos[0].RepoId, Reason: SidecarMigrationClashName, Choice: SidecarMigrationSkip}}
		for i, step := range steps {
			migration.Repos[i].Step, migration.Repos[i].MergeBeganMillis = step, 7
			migration.Repos[i].BroughtGitRefs = []string{"a branch the left store took"}
		}
		if err := engine.save(migration); err != nil {
			t.Fatal(err)
		}
		return migration
	}
	open := record(leftGenesis, SidecarMigrationPaused, SidecarMigrationStepSkipped, SidecarMigrationStepCopied, SidecarMigrationStepNone,
		SidecarMigrationStepFreed, SidecarMigrationStepFreeing)
	ended := record(leftGenesis, SidecarMigrationDone, SidecarMigrationStepFreed)
	elsewhere := record(otherGenesis, SidecarMigrationPaused, SidecarMigrationStepNone)
	for range 2 {
		// again after a stop, which changes nothing more
		if err := engine.carryMerges(leftGenesis, island); err != nil {
			t.Fatal(err)
		}
	}
	carried, err := engine.Get(open.MigrationId)
	if err != nil {
		t.Fatal(err)
	}
	if carried.State != SidecarMigrationPending || carried.Destination != nil || len(carried.Destinations) != 1 || !carried.Destinations[0].Equal(island) ||
		0 < len(carried.Clashes) || carried.Detected || len(carried.Repos) != 3 || carried.ByteCount != 15 {
		t.Fatalf("the merge is %+v", carried)
	}
	for i, repo := range carried.Repos {
		if repo.RepoId != open.Repos[i].RepoId || repo.Step != SidecarMigrationStepNone || repo.MergeBeganMillis != 0 || len(repo.BroughtGitRefs) != 0 {
			t.Errorf("repo %d is %+v", i, repo)
		}
	}
	for _, kept := range []*SidecarMigration{ended, elsewhere} {
		migration, err := engine.Get(kept.MigrationId)
		if err != nil || migration.State != kept.State || !storageMoveSameRef(migration.Destinations[0], kept.Destinations[0]) {
			t.Errorf("a merge that does not go along is %+v, %v", migration, err)
		}
	}
}

// A device that left the network's store starts again on the island it began, with its Genesis and so its directory: at
// once, before api answers, and after the answer, whether or not the last mode kept is the store's it left.
func TestADeviceThatLeftStartsAgainOnItsOwnIsland(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	phoneId, laptopId := NewId(), NewId()
	first := newTestStorageSidecar(t, instance, phoneId)
	community := newTestSidecarApi(t, answerWith(http.StatusOK, "{\"tier\":\"free\",\"limits\":{}}"))
	left := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &laptopId, GenesisSha256: storageCurrentTestGenesis("the store that left it")}
	kept := storageStateStoreRef(left)
	if err := first.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId, record.StoreInUse = string(StorageModeNetwork), &laptopId, &kept
	}); err != nil {
		t.Fatal(err)
	}
	if _, inUse := first.StorageStoreRefs(); !inUse.Equal(left) {
		t.Fatalf("the store it uses first: %+v", inUse)
	}
	if err := first.selectNewIsland(phoneId, nil); err != nil {
		t.Fatal(err)
	}
	own := first.SetCurrentStoreGenesis(storageCurrentTestGenesis("its own island"))
	if !storageCurrentTestIs(own, StorageModeIsland, &phoneId) || len(own.GenesisSha256) == 0 {
		t.Fatalf("the island it began: %+v", own)
	}
	record, err := first.storageStateRecord()
	if err != nil || record.LastMode != string(StorageModeIsland) || record.LastHolderId == nil || *record.LastHolderId != phoneId {
		t.Fatalf("the last mode kept: %+v, %v", record, err)
	}
	directory := record.storeDirectoryGenesis(own.GenesisSha256)
	if len(directory) == 0 {
		t.Fatal("the island has no directory of its own")
	}
	for _, stale := range []bool{false, true} {
		if stale {
			// as a device kept it that left before the last mode went along
			if err := first.updateStorageStateRecord(func(record *StorageStateRecord) {
				record.LastMode, record.LastHolderId = string(StorageModeNetwork), &laptopId
			}); err != nil {
				t.Fatal(err)
			}
		}
		again := newTestStorageSidecar(t, instance, phoneId)
		if _, inUse := again.StorageStoreRefs(); !inUse.Equal(own) {
			t.Fatalf("started again with no answer, stale %t: %+v", stale, inUse)
		}
		if err := again.refreshStorageLimits(t.Context(), community); err != nil {
			t.Fatal(err)
		}
		current, inUse := again.StorageStoreRefs()
		if !inUse.Equal(own) || !current.Equal(own) {
			t.Fatalf("started again and answered, stale %t: Current %+v, InUse %+v", stale, current, inUse)
		}
		if record, err := again.storageStateRecord(); err != nil || !bytes.Equal(record.storeDirectoryGenesis(inUse.GenesisSha256), directory) {
			t.Fatalf("its directory, stale %t: %+v, %v", stale, record, err)
		}
	}
}

// Its person can name the island the network's store before the pass that ends the going over: the going over ends all the
// same, and the device seals and serves in it. While its Genesis, its log or its holder is not the island's own, it goes on.
func TestALeftDeviceNamedAtOnceEndsItsGoingOver(t *testing.T) {
	genesis, before := storageCurrentTestGenesis("its own island"), storageCurrentTestGenesis("the store that left it")
	for _, c := range []struct {
		mode   StorageMode
		holds  bool
		state  []byte
		inUse  []byte
		stands bool
	}{
		{mode: StorageModeIsland, holds: true, state: genesis, inUse: genesis, stands: true},
		{mode: StorageModeNetwork, holds: true, state: genesis, inUse: genesis, stands: true},
		{mode: StorageModeNetwork, holds: false, state: genesis, inUse: genesis},
		{mode: StorageModeIsland, holds: true, state: before, inUse: genesis},
		{mode: StorageModeIsland, holds: true, state: genesis},
		{mode: StorageModeHosted, state: genesis, inUse: genesis},
	} {
		instance, _, _ := enrolledInstance(t)
		thisId, otherId := NewId(), NewId()
		device := newTestStorageSidecar(t, instance, thisId)
		inUse := StorageStoreRef{Mode: c.mode, GenesisSha256: c.inUse}
		switch {
		case c.holds:
			inUse.HolderId = &thisId
		case c.mode == StorageModeNetwork:
			inUse.HolderId = &otherId
		}
		kept := storageStateStoreRef(inUse)
		if err := device.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.LastMode, record.LastHolderId, record.StoreInUse = string(c.mode), inUse.HolderId, &kept
		}); err != nil {
			t.Fatal(err)
		}
		if _, taken := device.StorageStoreRefs(); !taken.Equal(inUse) {
			t.Fatalf("the store it uses: %+v, not %+v", taken, inUse)
		}
		state := &ConfigState{genesisChain: [sha256.Size]byte(c.state), chains: [][sha256.Size]byte{[sha256.Size]byte(c.state)}}
		configLog := &ConfigLog{}
		configLog.state.Store(state)
		client := &ConfigClient{}
		client.configLog.Store(configLog)
		follower := &SidecarConfigFollower{sidecar: device, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding)}
		device.configFollower.Store(follower)
		join := device.storageJoin()
		join.leaving = &storageLeaving{
			identity: device.currentIdentity(), follower: follower, start: func() error { return nil }, selected: true, started: true,
		}
		join.rebinding.Store(true)
		device.pauseStoreJoinSealing()
		if stands := device.leaveNetworkStore(t.Context()); stands != c.stands || join.rebinding.Load() == c.stands || (join.leaving == nil) != c.stands {
			t.Errorf("%+v: ended %t, still going over %t", c, stands, join.rebinding.Load())
		}
		device.headCheckStatuses.stateLock.Lock()
		if device.headCheckStatuses.sealPaused == c.stands {
			t.Errorf("%+v: its sealing is paused: %t", c, device.headCheckStatuses.sealPaused)
		}
		device.headCheckStatuses.stateLock.Unlock()
	}
}

// What waited for the island a device began once a store left it comes onto it also where its person named that island the
// network's store before all of it came: a pass sends an unfinished merge there and may file the repos of the queued
// changes, and the status counts those as on their way. No other network store of this device's takes any of it.
func TestWhatWaitedComesOntoAnIslandNamedTheNetworksStore(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	genesis, leftGenesis := storageJoinTestGenesis(world.net), bytes.Repeat([]byte{1}, 32)
	thisId, laptopId := world.holder.sidecarId, NewId()
	for _, began := range []bool{true, false} {
		// the world's log names this device the holder, as the person did on the island
		device := newStorageJoinTestDevice(t, world.net.networkId, world.holder)
		device.ownIsland(world.net)
		device.sidecar.installStorageJoinHolder()
		if err := device.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.StoreInUse = &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: genesis}
			if began {
				record.StoresOwn = []storageStateOwnStore{{Directory: bytes.Repeat([]byte{2}, 32), GenesisSha256: genesis, LeftSha256: leftGenesis}}
			}
		}); err != nil {
			t.Fatal(err)
		}
		device.sidecar.RefreshCurrentStore()
		device.sidecar.SetCurrentStoreGenesis(genesis)
		device.sidecar.RefreshCurrentStore()
		merge, err := device.sidecar.StorageMigrations().Propose(t.Context(), &StorageMigrationProposal{
			MigrationId: NewId(), Reason: SidecarMigrationDesignated,
			Source:       StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Repeat([]byte{3}, 32)},
			Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &laptopId, GenesisSha256: leftGenesis}},
			Repos:        []*SidecarMigrationRepo{{RepoId: NewId(), Admin: true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		device.pass()
		inUse := device.inUse()
		if !storageCurrentTestIs(inUse, StorageModeNetwork, &thisId) || !bytes.Equal(inUse.GenesisSha256, genesis) {
			t.Fatalf("the store in use is %+v", inUse)
		}
		merge, err = device.sidecar.StorageMigrations().Get(merge.MigrationId)
		if err != nil {
			t.Fatal(err)
		}
		if carried := len(merge.Destinations) == 1 && storageMoveSameRef(merge.Destinations[0], inUse); carried != began {
			t.Errorf("began here %t: the merge goes into %+v", began, merge.Destinations)
		}
		want := ErrSidecarActMode
		if began {
			// the filing is let through, and only the fixture's missing client ends it
			want = ErrEvsNoConfig
		}
		create := &protocol.RepoCreate{RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL}
		if err := device.sidecar.fileLeftRepo(t.Context(), bridge.SignedType_SIGNED_REPO_CREATE, create); !errors.Is(err, want) {
			t.Errorf("began here %t: a repo for what waited: %v, not %v", began, err, want)
		}
		if state := device.sidecar.StorageStatus(); state.Mode != string(StorageModeNetwork) || state.takesLeft != began {
			t.Errorf("began here %t: the status is %+v", began, state)
		}
	}
}

// Keeps the warnings a device logs, and drops the rest.
type storageLeaveTestLog struct {
	Logger
	warnings []string
}

func (self *storageLeaveTestLog) Warningf(format string, args ...any) {
	self.warnings = append(self.warnings, fmt.Sprintf(format, args...))
}

// A device that was off as its store left it has no evs client as it goes over: what it holds waiting is noted all the
// same, from the queue as it is kept, and the island's pass says that something still waits. Once its daemon makes a
// client, which has no statement poster, the device files the repo for those changes itself.
func TestADeviceThatWasOffTakesItsQueueOntoItsIsland(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	device := newStorageJoinTestDevice(t, world.net.networkId, world.holder)
	log := &storageLeaveTestLog{Logger: NewNoopLogger()}
	device.sidecar.log = log
	store, err := device.sidecar.instance.Store(&device.networkId).Directory(evsComponentName, evsComponentName)
	if err != nil {
		t.Fatal(err)
	}

	// the change it queued before it was off, on the store that leaves it
	leftNet, writer := newTestConfigNet(t), newEvsQueueTestWriter(t)
	leftNet.mustPost(leftNet.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: leftNet.header(), RepoId: writer.world.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	left := leftNet.log.State()
	writer.test.client.args.Store, writer.holder.genesis = store, left.genesisChain
	writer.restart(t)
	writer.holder.goAway()
	writer.queue(t, "notes.txt", []byte("made on the way"), 1, nil)

	leaving := &storageLeaving{state: left, names: map[Id]string{writer.world.repoId: "notes"}}
	if err := leaving.noteQueue(device.sidecar); err != nil {
		t.Fatal(err)
	}
	if !device.sidecar.queueLeftWaits() {
		t.Fatal("nothing of the queue was noted for the island")
	}
	if device.sidecar.EvsClient() != nil {
		t.Fatal("the device has a client already")
	}
	if device.sidecar.takeQueueLeft(t.Context()) {
		t.Error("a pass with no client says that nothing waits")
	}

	// the island it began stands, and its daemon has a client
	genesis, thisId := storageJoinTestGenesis(world.net), world.holder.sidecarId
	device.ownIsland(world.net)
	device.sidecar.installStorageJoinHolder()
	if err := device.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.StoreInUse = &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: genesis}
		record.StoresOwn = []storageStateOwnStore{{Directory: bytes.Repeat([]byte{2}, 32), GenesisSha256: genesis, LeftSha256: left.genesisChain[:]}}
	}); err != nil {
		t.Fatal(err)
	}
	device.sidecar.RefreshCurrentStore()
	device.sidecar.SetCurrentStoreGenesis(genesis)
	device.sidecar.RefreshCurrentStore()
	device.pass()
	daemon := newEvsTestClient(t, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.WriteHeader(http.StatusOK)
	}), store)
	daemon.client.args.FileStatement = nil
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{&EvsComponent{client: daemon.client}}}
	log.warnings = nil
	taken := device.sidecar.takeQueueLeft(t.Context())
	// the filing is let through, and only the fixture's missing config client ends it
	if warnings := strings.Join(log.warnings, "\n"); taken || !strings.Contains(warnings, ErrEvsNoConfig.Error()) || strings.Contains(warnings, ErrEvsNoStatementPoster.Error()) {
		t.Errorf("the queue is taken %t, and the device says %q", taken, warnings)
	}
}

// As a device leaves a store, the change it holds of a general repo goes along, and one of the list it keeps of what it
// listens on ends: every device writes its own list again in the store it uses.
func TestADeviceThatLeavesEndsItsListenersList(t *testing.T) {
	for _, repo := range []struct {
		kind  protocol.RepoKind
		state EvsQueueState
	}{
		{kind: protocol.RepoKind_REPO_KIND_GENERAL, state: EvsQueueWaiting},
		{kind: protocol.RepoKind_REPO_KIND_LISTENERS, state: EvsQueueCommitted},
	} {
		leftNet, writer := newTestConfigNet(t), newEvsQueueTestWriter(t)
		leftNet.log.authFeatures = AuthFeatureListeners
		verdict, err := leftNet.log.Apply(testFeatureBase(t, leftNet, AuthFeatureListeners), leftNet.source)
		if err != nil || !verdict.Accepted() {
			t.Fatalf("the store's log takes no listeners repo: %v, %v", verdict.Refusal, err)
		}
		leftNet.statesAt[leftNet.n], leftNet.verdicts[leftNet.n] = leftNet.log.State(), verdict
		leftNet.mustPost(leftNet.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: leftNet.header(), RepoId: writer.world.repoId.Bytes(), Kind: repo.kind,
		})
		left := leftNet.log.State()
		writer.holder.genesis = left.genesisChain
		writer.restart(t)
		writer.holder.goAway()
		change := writer.queue(t, ListenersFilePath(writer.world.signer.sidecarId), []byte("a list"), 1, nil)
		leaving := &storageLeaving{state: left, evs: writer.test.client, names: map[Id]string{writer.world.repoId: "a repo"}}
		if err := leaving.noteQueue(nil); err != nil {
			t.Fatal(err)
		}
		if state := writer.entry(t, change).State; state != repo.state {
			t.Errorf("%s: the change is %s, want %s", repo.kind, state, repo.state)
		}
	}
}
