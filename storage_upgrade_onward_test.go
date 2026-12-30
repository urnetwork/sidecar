//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device of a network whose storage went from first to our servers and on from there to next, before this device's clients
// left first's store. What it knows of the move up is that the log and one repo are at our servers, which say that they went
// on to a device.
type testOnwardDevice struct {
	t         *testing.T
	sidecar   *Sidecar
	component *storageComponent
	repoId    Id
	// The store of first that its clients use still, and next's, which the storage is in.
	first StorageStoreRef
	next  StorageStoreRef
}

func newTestOnwardDevice(t *testing.T, net *testConfigNet, device testConfigDevice, first testConfigDevice, next testConfigDevice) *testOnwardDevice {
	t.Helper()
	sidecar := newStorageJoinTestDeviceWith(t, net.networkId, device, &QuotaLimits{Tier: storageTierCommunity}).sidecar
	sidecar.setIdentity(nil, &SidecarIdentity{NetworkId: net.networkId, SidecarId: device.sidecarId, IdentityPublicKey: device.publicKey()})
	sidecar.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusOK, `{}`))
	t.Cleanup(sidecar.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: net.log.State()}))
	client := &ConfigClient{position: NewMonitorValue(uint64(0))}
	client.configLog.Store(net.log)
	sidecar.ConfigFollower().client = client
	sidecar.installStorageJoinHolder()
	onward := &testOnwardDevice{
		t: t, sidecar: sidecar, repoId: NewId(),
		first: storageHomeRef(net.log.State(), first.sidecarId), next: storageHomeRef(net.log.State(), next.sidecarId),
	}
	kept := storageStateStoreRef(onward.first)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreInUse = &kept }); err != nil {
		t.Fatal(err)
	}
	if inUse := sidecar.RefreshCurrentStore(); !storageSameStore(inUse, onward.first) {
		t.Fatalf("CONTROL FAILED: at the start its clients use %+v", inUse)
	}
	onward.component = newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{onward.component}}
	onward.component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: sidecar.log})
	repos := sidecar.hostedRepos()
	repos.args.Ask = func(context.Context, Id, []Id) (map[Id]bool, error) {
		return nil, errors.New("our servers are asked nothing in this test")
	}
	repos.add(onward.repoId)
	repos.setLog(true)
	return onward
}

// Has the device's evs client ask for the repo: our servers say that it went on to a device, and first's store that it went
// to our servers.
func (self *testOnwardDevice) call() {
	self.t.Helper()
	test := newEvsTestClient(self.t, storeHandleTestStatus(http.StatusOK), newEvsTestStore(self.t))
	self.sidecar.hostedRepos().args.Evs = func() (StorageEndpoint, error) {
		hosted := &testRepoStore{t: self.t, movedTo: protocol.EvsStoreMode_EVS_STORE_NETWORK}
		return StorageEndpoint{Url: "https://evs.example", Transport: hosted, Token: test.tokens.token}, nil
	}
	handle := self.sidecar.CurrentStore()
	if err := handle.Err(); err != nil {
		self.t.Fatal(err)
	}
	home := handle.Evs()
	home.Url, home.PeerAuthenticated = StorageServiceUrl, true
	home.Transport = &testRepoStore{t: self.t, movedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED}
	if err := test.client.SetStoreEndpoint(home); err != nil {
		self.t.Fatal(err)
	}
	if claim, moved := StorageMoveClaimOf(test.client.http.callMessage(self.t.Context(), testRepoCall(self.repoId), nil)); !moved || claim.Mode != StorageModeNetwork {
		self.t.Fatalf("CONTROL FAILED: the repo is said to be at %+v", claim)
	}
}

// Holds that its clients use want, and that our servers are asked for the log and the repo still where they do in the store
// that the storage went up from.
func (self *testOnwardDevice) requireUses(who string, want StorageStoreRef) {
	self.t.Helper()
	inUse, _ := self.sidecar.storageJoinInUse()
	if !storageSameStore(inUse, want) || string(inUse.GenesisSha256) != string(want.GenesisSha256) {
		self.t.Errorf("%s: its clients use the store of %v, not of %v", who, inUse.HolderId, want.HolderId)
	}
	stays := storageSameStore(want, self.first)
	if repos := self.sidecar.hostedRepos(); repos.hasLog() != stays || repos.has(self.repoId) != stays {
		self.t.Errorf("%s: our servers are asked for the log: %t, for the repo: %t", who, repos.hasLog(), repos.has(self.repoId))
	}
}

// Keeps a move of the device's store to our servers that is at stage.
func (self *testOnwardDevice) moves(stage StorageMoveStage, repos ...*SidecarMigrationRepo) *SidecarMigration {
	self.t.Helper()
	migration := &SidecarMigration{
		MigrationId: NewId(), Whole: true, Reason: SidecarMigrationUpgrade, State: SidecarMigrationRunning, Stage: stage,
		Source:      self.first.clone(),
		Destination: &StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: self.first.GenesisSha256},
		Upgrade:     &SidecarMigrationToHosted{LogMoveId: NewId(), Closed: true},
		Repos:       repos,
	}
	engine := self.sidecar.StorageMigrations()
	if _, err := engine.List(); err != nil {
		self.t.Fatal(err)
	}
	if err := engine.save(migration); err != nil {
		self.t.Fatal(err)
	}
	return migration
}

// A device that came to the network since brings the storage home from our servers while others still use the store that it
// had gone up from. They go over to its new place at our servers' word, and ask those for nothing any more. The first device
// goes too, once its own store has nothing left that no other device has.
func TestDevicesGoOnToWhereTheStorageWentFromOurServers(t *testing.T) {
	stays := NewId()
	for _, c := range []struct {
		who string
		// a device that uses the first one's store, rather than that one itself
		other bool
		stage StorageMoveStage
		repos []*SidecarMigrationRepo
		goes  bool
	}{
		{who: "another device", other: true, goes: true},
		{who: "the first device, which cleans up", stage: StorageMoveStageCleaning, goes: true,
			repos: []*SidecarMigrationRepo{{RepoId: NewId(), Step: SidecarMigrationStepFreed}}},
		{who: "the first device with a folder on its way", stage: StorageMoveStageFiles,
			repos: []*SidecarMigrationRepo{{RepoId: NewId(), Step: SidecarMigrationStepNone}}},
		{who: "the first device with a folder that it found as it cleaned up", stage: StorageMoveStageCleaning,
			repos: []*SidecarMigrationRepo{{RepoId: NewId(), Step: SidecarMigrationStepNone}}},
		{who: "the first device with a folder that another member's device brings", stage: StorageMoveStageCleaning,
			repos: []*SidecarMigrationRepo{{RepoId: NewId(), Step: SidecarMigrationStepNone, Stays: &stays}}},
	} {
		net := newStorageJoinTestNet(t, "network whose storage went on", "the device that had the storage")
		first, next, phone := net.owner, net.device("the device that brought it home", net.ownerMemberId), net.device("phone", net.ownerMemberId)
		net.admitDevice(net.owner, next, 0)
		net.admitDevice(net.owner, phone, 0)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(next))
		who := first
		if c.other {
			who = phone
		}
		device := newTestOnwardDevice(t, net, who, first, next)
		if !c.other {
			device.moves(c.stage, c.repos...)
		}
		device.call()
		want := device.first
		if c.goes {
			want = device.next
		}
		device.requireUses(c.who, want)
	}
}

// The device whose storage went to our servers still cleans up as another device brings the storage home from there. Its own
// clients go over to the storage's new place. Once nothing is left in its store it ends the move and removes that store, or
// the log would go on naming it as where a storage comes from, and the network's storage could go nowhere else.
func TestADeviceEndsItsCleaningUpThoughTheStorageWentHomeElsewhere(t *testing.T) {
	ctx := t.Context()
	net := newStorageJoinTestNet(t, "network that went home elsewhere", "the device that had the storage")
	next := net.device("the device that brought it home", net.ownerMemberId)
	net.admitDevice(net.owner, next, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(next))
	device := newTestOnwardDevice(t, net, net.owner, net.owner, next)
	sidecar, component := device.sidecar, device.component
	service := component.Service()
	if service == nil {
		t.Fatal("the store did not open")
	}
	written := map[string][]byte{ConfigEntryKey(net.networkId, 0): net.signedGenesis}
	for digest, rows := range net.source.rows {
		written[ConfigRowsKey(net.networkId, digest[:])] = rows
	}
	for i, entry := range net.entries {
		written[ConfigEntryKey(net.networkId, uint64(i)+1)] = entry
	}
	for key, body := range written {
		if err := service.ConfigSequencer().putImmutable(ctx, net.networkId, key, body); err != nil {
			t.Fatal(err)
		}
	}
	migration, engine := device.moves(StorageMoveStageCleaning), sidecar.StorageMigrations()
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	engine.args.Client = func(context.Context, StorageStoreRef) (*EvsClient, error) { return client, nil }
	device.call()
	component.reconcile()
	device.requireUses("once our servers said so", device.next)
	if component.Service() != nil || component.sourceService(migration.Source) == nil {
		t.Fatalf("its old store is in use: %t, and open to be cleaned up: %t", component.Service() != nil, component.sourceService(migration.Source) != nil)
	}

	if err := (&storageTeamMover{sidecar: sidecar}).GoOn(ctx, migration.MigrationId); err != nil {
		t.Fatalf("the end of the cleaning up: %v", err)
	}
	ended, err := engine.Get(migration.MigrationId)
	if err != nil || ended.State != SidecarMigrationDone || ended.Upgrade.LeftStore != service.Directory() {
		t.Errorf("the move: %+v, %v", ended, err)
	}
	device.requireUses("once it cleaned up", device.next)
	if component.Service() != nil || component.sourceStandsAt(service.Directory()) {
		t.Error("its old store is open still")
	}
}

// Our servers answer a call that was under way as the device went over to a store of its own: that is about the store that
// it leaves, and sends it nowhere. Once it follows its own store's log, their word on a move of that one counts.
func TestALateWordOfOurServersSendsNoDeviceOnThatGoesOverToItsOwnStore(t *testing.T) {
	repos := newTestHostedRepos(t, newEvsTestStore(t), newEvsTestClock(), &testHostedStand{})
	wentOn := &EvsError{
		Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_NETWORK,
	}
	repos.goOver()
	if repos.wentOn(wentOn) || repos.goesOnward() {
		t.Error("a device that goes over to its own store is sent on by a word on the store that it leaves")
	}
	repos.wentOver()
	if !repos.wentOn(wentOn) || !repos.goesOnward() {
		t.Error("a device that went over is not sent on by a word on the store that it uses")
	}
}
