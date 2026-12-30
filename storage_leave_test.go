//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The island a device begins once a store left it (storage_leave.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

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

// A device that was off while the store it uses moved up to the hosted one and came home, and left it, still has what it
// learned of the move as it begins its own island: the island's log is its own all the same, with nobody else to ask.
func TestADeviceThatLeftReadsItsIslandsLogAtHome(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	phoneId, laptopId, repoId := NewId(), NewId(), NewId()
	device := newTestStorageSidecar(t, instance, phoneId)
	device.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusOK, "{}"))
	kept := storageStateStoreRef(StorageStoreRef{Mode: StorageModeNetwork, HolderId: &laptopId, GenesisSha256: storageCurrentTestGenesis("the store that left it")})
	if err := device.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId, record.StoreInUse = string(StorageModeNetwork), &laptopId, &kept
	}); err != nil {
		t.Fatal(err)
	}
	device.hostedRepos().add(repoId)
	device.hostedRepos().setLog(true)
	if err := device.selectNewIsland(phoneId, nil); err != nil {
		t.Fatal(err)
	}
	if _, inUse := device.StorageStoreRefs(); !storageCurrentTestIs(inUse, StorageModeIsland, &phoneId) {
		t.Fatalf("the island it began: %+v", inUse)
	}
	if !device.hostedRepos().goesOver {
		t.Error("our servers are asked about repos by the log of the store left, until the device reads its island's")
	}
	// also once it starts again before the island has its Genesis
	for _, running := range []*Sidecar{device, newTestStorageSidecar(t, instance, phoneId)} {
		if repos := running.hostedRepos(); repos.has(repoId) || repos.hasLog() {
			t.Errorf("the hosted store is held to have the island's log: %t, a repo of the store left: %t", repos.hasLog(), repos.has(repoId))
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
		device.hostedRepos().goOver()
		device.pauseStoreJoinSealing()
		if stands := device.leaveNetworkStore(t.Context()); stands != c.stands || join.rebinding.Load() == c.stands || (join.leaving == nil) != c.stands {
			t.Errorf("%+v: ended %t, still going over %t", c, stands, join.rebinding.Load())
		}
		if goesOver := device.hostedRepos().goesOver; goesOver == c.stands {
			t.Errorf("%+v: our servers are asked nothing about its repos: %t", c, goesOver)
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

// What api lists of the network's stores to a device: device's island under genesis, once the test lists it, over the
// listeners list and the identity route. A device off the network reaches neither.
type storageLeaveTestApi struct {
	t       *testing.T
	offline atomic.Bool
	looks   atomic.Int64
	island  atomic.Pointer[testSocketListenersSource]
	entry   *SocketListenersEntry
}

// Lists device's island under genesis from now on.
func (self *storageLeaveTestApi) list(networkId Id, device testConfigDevice, genesis []byte, now time.Time) {
	self.t.Helper()
	listener := &testSocketListenersListener{networkId: networkId, sidecarId: device.sidecarId, clientId: NewId(), identityKey: device.signingKey()}
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: networkId, SidecarId: device.sidecarId, ClientId: listener.clientId, Generation: 1, IssuedAt: now,
	}, device.key.Seed(), testConfigDeviceKey("client of the island's device").Seed())
	if err != nil {
		self.t.Fatal(err)
	}
	source := newTestSocketListenersSource(self.t, networkId)
	source.records[device.sidecarId] = &SidecarIdentityRecord{
		SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey(), IdentityAlg: "mldsa65-ed25519", Status: "active", Binding: binding,
	}
	self.entry = listener.entry(self.t, source.storeQuery(), SocketStoreAppModeIsland, genesis)
	self.island.Store(source)
}

// Answers one request to api.
func (self *storageLeaveTestApi) answer(request *http.Request, _ []byte) (*http.Response, error) {
	if request.URL.Path == "/socket/listeners" {
		self.looks.Add(1)
	}
	if self.offline.Load() {
		return nil, errors.New("no route to host")
	}
	var reply any = &SocketListenersResult{}
	if source := self.island.Load(); source != nil {
		reply = &SocketListenersResult{Listeners: []*SocketListenersEntry{self.entry}}
		if id, err := ParseId(strings.TrimPrefix(request.URL.Path, "/sidecar/identity/")); err == nil {
			record := source.records[id]
			reply = &sidecarIdentityReply{
				SidecarId: &id, IdentityPublicKey: record.IdentityPublicKey, IdentityAlg: record.IdentityAlg, Status: record.Status, Binding: record.Binding,
			}
		}
	}
	raw, err := json.Marshal(reply)
	if err != nil {
		return nil, err
	}
	return syntheticResponse(request, http.StatusOK, string(raw), nil), nil
}

// A phone that follows the network's store at the laptop, which the nas founded, and what api lists to it. Its join runs on a
// clock that stands still, so a pass comes of a wake alone.
type storageLeaveTestPhone struct {
	*storageJoinTestDevice
	net                *testConfigNet
	nas, laptop, phone testConfigDevice
	// the store as the laptop serves it
	store  *storageJoinTestStore
	listed *storageLeaveTestApi
	// the phone's own clock, which its link redials by
	clock  *testSocketClock
	handle *StorageStoreHandle
	// the dials of the laptop so far
	dials *atomic.Int64
}

// That phone, joined, the laptop reached and the join's loop running. Called within a synctest bubble.
func newStorageLeaveTestPhone(t *testing.T) *storageLeaveTestPhone {
	t.Helper()
	world := newStorageJoinTestWorld(t)
	network, nas, laptop := world.net, world.net.owner, world.holder
	phone := network.device("phone", network.ownerMemberId)
	network.admitDevice(nas, phone, 0)
	world.store.publish(network)
	// the log as this device follows it, which ends where it went off the network
	world.store.log = network.newReader()
	device := newStorageJoinTestDevice(t, network.networkId, phone)
	clock, dials := newTestSocketClock(), &atomic.Int64{}
	device.sidecar.clock = clock
	device.sidecar.setStorageRemoteDial(func(holder *StorageHolder) StorageHolderDial {
		dial := device.holders.remoteDial(holder)
		return func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			if holder.SidecarId == laptop.sidecarId {
				dials.Add(1)
			}
			return dial(ctx, kind)
		}
	})
	device.holders.serve(laptop.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(laptop, SocketStoreAppModeNetwork, storageJoinTestGenesis(network)))
	device.ownIsland(network)
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the network's store did not join: %+v", status)
	}
	if err := device.followJoinedStore(device.sidecar); err != nil {
		t.Fatal(err)
	}
	// the join took the clients of the store before down, and the follower of the store joined installs its own state
	device.ownIsland(network)
	listed := &storageLeaveTestApi{t: t}
	api, _ := newTestSocketsApi(t, &scriptedApiTransport{answer: listed.answer})
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{&SocketComponent{
		networkId: network.networkId, clock: clock, registrar: &socketRegistrar{state: &socketRegistrarState{}}, generation: &socketGeneration{sidecarApi: api},
	}}}
	handle := device.sidecar.CurrentStore()
	if err := device.sidecar.RetryStoreHolder(t.Context()); err != nil {
		t.Fatal(err)
	}
	// neither clock moves: a pass comes of a wake alone
	go device.sidecar.storageJoin().run(t.Context(), newTestSocketClock())
	return &storageLeaveTestPhone{
		storageJoinTestDevice: device, net: network, nas: nas, laptop: laptop, phone: phone, store: world.store, listed: listed,
		clock: clock, handle: handle, dials: dials,
	}
}

// How often the phone asked api for the store, once nothing here goes on by itself.
func (self *storageLeaveTestPhone) looks() int64 {
	synctest.Wait()
	return self.listed.looks.Load()
}

// The laptop serves no store any more, which a request of the phone's finds.
func (self *storageLeaveTestPhone) laptopStops() {
	self.t.Helper()
	func() {
		self.holders.stateLock.Lock()
		defer self.holders.stateLock.Unlock()
		self.holders.listeners[self.laptop.sidecarId].Close()
		delete(self.holders.listeners, self.laptop.sidecarId)
	}()
	storageCurrentRemoteTestCloseIdle(self.handle)
	request, err := http.NewRequestWithContext(self.t.Context(), http.MethodGet, StorageServiceUrl+"/network/config/projection?after=0", nil)
	if err != nil {
		self.t.Fatal(err)
	}
	if response, err := self.handle.Evs().Transport.RoundTrip(request); !errors.Is(err, ErrEvsHolderOffline) {
		if err == nil {
			response.Body.Close()
		}
		self.t.Fatalf("a request once the laptop serves no store: %v", err)
	}
}

// The nas took the store back into its own island, which left the laptop and the phone, and api lists it.
func (self *storageLeaveTestPhone) nasTakesTheStoreBack() {
	self.t.Helper()
	net, nas := self.net, self.nas
	net.mustPost(nas, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(nas))
	left := net.storeIndexerSet(self.laptop)
	left.Store, left.Retire = false, true
	net.mustPost(nas, bridge.SignedType_SIGNED_INDEXER_SET, left)
	for _, other := range []testConfigDevice{self.laptop, self.phone} {
		net.mustPost(nas, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(other, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	}
	self.holders.serve(nas.sidecarId, newStorageJoinTestStore(net))
	self.listed.list(net.networkId, nas, storageJoinTestGenesis(net), self.clock.Now())
}

// The device that founded the network's store took it back into its own island while this device was off the network, and
// the one that held it last serves nothing any more. This device looks for the island as it is on the network again, with
// no time gone by since the look that failed for want of one, and goes on with an island of its own. A holder that
// answers brings no look.
func TestADeviceBackOnTheNetworkLooksForTheStoreThatLeftItAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		phone := newStorageLeaveTestPhone(t)
		generation := &sidecarGeneration{sidecar: phone.sidecar, ctx: t.Context(), core: sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{})}}
		before := phone.looks()
		generation.connectionChanged(true)
		if after := phone.looks(); after != before {
			t.Fatalf("%d looks for the store of a holder that answers", after-before)
		}

		generation.connectionChanged(false)
		phone.listed.offline.Store(true)
		phone.laptopStops()
		if after := phone.looks(); after == before {
			t.Fatal("no look as the holder fell silent")
		}

		phone.nasTakesTheStoreBack()
		phone.listed.offline.Store(false)
		before = phone.looks()
		if inUse := phone.inUse(); inUse.Mode != StorageModeNetwork {
			t.Fatalf("the store in use before the device is back: %+v", inUse)
		}
		generation.connectionChanged(true)
		if after := phone.looks(); after == before {
			t.Fatal("a device back on the network does not look for the store its holder no longer serves")
		}
		if inUse := phone.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &phone.phone.sidecarId) {
			t.Fatalf("the store in use once the device is back: %+v", inUse)
		}
	})
}

// The laptop was off as the nas took the store back, and the phone, on the network all along, found nobody it could ask. Once
// the laptop speaks again, which serves no store any more, the phone looks for the store at once, with no time gone by
// since the look that found nothing, and goes on with an island of its own.
func TestADeviceWhoseHolderSpeaksAgainLooksForTheStoreThatLeftItAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		phone := newStorageLeaveTestPhone(t)
		phone.laptopStops()
		phone.looks()
		phone.nasTakesTheStoreBack()
		before := phone.looks()
		if inUse := phone.inUse(); inUse.Mode != StorageModeNetwork {
			t.Fatalf("the store in use before the laptop speaks: %+v", inUse)
		}
		storagePeerHeard(phone.sidecar, phone.laptop.sidecarId, false)
		if after := phone.looks(); after == before {
			t.Fatal("a device does not look for the store its holder speaks again without")
		}
		if inUse := phone.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &phone.phone.sidecarId) {
			t.Fatalf("the store in use once the laptop spoke: %+v", inUse)
		}
	})
}

// A holder that goes on speaking and serves no store is dialed at its words, and its store is looked for at the first of
// them alone: the others tell nothing new. Once it was reached and serves no store again, its next word is news.
func TestAHolderThatSpeaksAndServesNoStoreBringsOneLook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		phone := newStorageLeaveTestPhone(t)
		// the laptop speaks, which must bring a dial, and wantLooks looks
		speaks := func(what string, wantLooks int64) {
			t.Helper()
			looks, dials := phone.looks(), phone.dials.Load()
			storagePeerHeard(phone.sidecar, phone.laptop.sidecarId, false)
			if looks = phone.looks() - looks; looks != wantLooks {
				t.Fatalf("%s: %d looks for the store, not %d", what, looks, wantLooks)
			}
			if phone.dials.Load() == dials {
				t.Fatalf("%s: no dial of the holder", what)
			}
		}
		for _, round := range []string{"the first silence", "the silence after the holder was reached"} {
			phone.laptopStops()
			// past the time in which a word counts as one of those before the silence
			phone.clock.advance(2 * phone.sidecar.storageRemoteInUse().link.settings.HolderRetryInterval)
			speaks(round+", the first word", 1)
			for range 8 {
				phone.clock.advance(phone.sidecar.storageRemoteInUse().link.settings.HolderRetryInterval)
				speaks(round+", a word that follows", 0)
			}
			phone.holders.serve(phone.laptop.sidecarId, phone.store)
			if err := phone.sidecar.RetryStoreHolder(t.Context()); err != nil {
				t.Fatalf("%s: the holder serves its store again: %v", round, err)
			}
		}
	})
}
