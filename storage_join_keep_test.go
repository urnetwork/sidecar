//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A device whose own store holds anything stays with it while nothing can bring that to its network's store, and says so
// (storage_join_keep.go). Synthetic values only.

package sidecar

import (
	"context"
	"strings"
	"testing"
)

// A device with an island of its own and the network's store beside it, whose log admits the device.
type storageJoinKeepTestWorld struct {
	*storageJoinTestWorld
	island *testConfigNet
	device *storageJoinTestDevice
}

func newStorageJoinKeepTestWorld(t *testing.T, paired bool) *storageJoinKeepTestWorld {
	t.Helper()
	world := newStorageJoinTestWorld(t)
	island := newStorageJoinTestNet(t, "joined network", "a device with its own store")
	if paired {
		designating := world.net.owner
		designating.memberId = island.ownerMemberId
		island.admitDevice(island.owner, designating, configCapabilityPaired)
	}
	joinerThere := island.owner
	joinerThere.memberId = world.net.ownerMemberId
	world.net.admitDevice(world.net.owner, joinerThere, 0)
	world.store.publish(world.net)
	device := newStorageJoinTestDevice(t, world.net.networkId, island.owner)
	installTestStorageNoMerge(t, device.sidecar)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	return &storageJoinKeepTestWorld{storageJoinTestWorld: world, island: island, device: device}
}

// Fails unless the device uses its own island, and its status and its storage's say why.
func (self *storageJoinKeepTestWorld) keeps(when string, status *StorageJoinStatus) {
	self.t().Helper()
	candidate := status.Candidate(self.holder.sidecarId)
	if status.Joined != nil || status.Switching || status.Stage != StorageJoinKeepsOwn || candidate == nil || !candidate.Verified || !candidate.KeepsOwn {
		self.t().Fatalf("%s: %+v %+v", when, status, candidate)
	}
	inUse := self.device.inUse()
	if inUse.Mode != StorageModeIsland || inUse.HolderId == nil || *inUse.HolderId != self.device.device.sidecarId {
		self.t().Fatalf("%s: %+v is in use", when, inUse)
	}
	if state := self.device.sidecar.StorageStatus(); state.Apart != StorageApartKeeps || state.Mode != string(StorageModeIsland) {
		self.t().Fatalf("%s: the storage's status is %+v", when, state)
	}
}

func (self *storageJoinKeepTestWorld) t() *testing.T {
	return self.device.t
}

// Paired or not, a device with one file in its own store stays with that store, after a restart too, and an empty one
// goes on as before: a paired one joins, another waits for its person's comparison.
func TestStorageJoinDeviceKeepsAStoreThatHoldsAFile(t *testing.T) {
	file := []*SidecarMigrationRepo{{RepoId: testConfigId("a folder of the device's")}}
	for _, paired := range []bool{true, false} {
		for name, holds := range map[string]struct {
			empty bool
			err   error
		}{
			"one file":                   {},
			"a store that can't be read": {err: ErrStorageStoreUnreachable},
		} {
			world := newStorageJoinKeepTestWorld(t, paired)
			device := world.device
			device.islandHolds(world.island, file, holds.empty, holds.err)
			states := storageCurrentRemoteTestStates(device.sidecar)
			world.keeps(name, device.pass())
			for told := false; !told; {
				told = testSocketAwait(t, states, "the storage event of "+name).Apart == StorageApartKeeps
			}
			world.keeps(name+", at the next list", device.pass())

			device.restart()
			installTestStorageNoMerge(t, device.sidecar)
			device.islandHolds(world.island, file, holds.empty, holds.err)
			world.keeps(name+", after a restart", device.pass())
		}

		world := newStorageJoinKeepTestWorld(t, paired)
		device := world.device
		device.islandHolds(world.island, nil, true, nil)
		status, state := device.pass(), device.sidecar.StorageStatus()
		if paired {
			if status.Joined == nil || status.Joined.ConfirmedBy != StorageJoinConfirmedPaired || state.Apart != "" {
				t.Fatalf("a paired device with an empty store: %+v %+v", status, state)
			}
			continue
		}
		if status.Joined != nil || status.Stage != StorageJoinCompare || state.Apart != StorageApartOutside {
			t.Fatalf("a device with an empty store that nobody compared: %+v %+v", status, state)
		}
	}
}

// A person's confirmation of the number brings no files over either.
func TestStorageJoinConfirmedNumberMovesNoFile(t *testing.T) {
	world := newStorageJoinKeepTestWorld(t, false)
	world.device.islandHolds(world.island, nil, true, nil)
	world.device.pass()
	if err := world.device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, world.number(t, world.island.owner), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	// the first file is saved before the next list
	world.device.islandHolds(world.island, []*SidecarMigrationRepo{{RepoId: testConfigId("a folder")}}, false, nil)
	world.keeps("confirmed", world.device.pass())
}

// A first file that is saved while the device joins takes it back to its own store.
func TestStorageJoinGoesBackToAFileSavedMeanwhile(t *testing.T) {
	world := newStorageJoinKeepTestWorld(t, true)
	device, island := world.device, world.island
	sidecar := device.sidecar
	device.islandHolds(island, nil, true, nil)
	saved := false
	sidecar.storageJoin().islandRepos = func(context.Context, StorageStoreRef, Id) ([]*SidecarMigrationRepo, bool, error) {
		return []*SidecarMigrationRepo{{RepoId: testConfigId("a folder")}}, !saved, nil
	}
	previous := sidecar.ConfigFollower()
	previous.args.PrepareStoreJoin = func() (func() error, error) {
		// the last write the retired clients got through
		saved = true
		return func() error {
			device.installFollower(sidecar)
			// the follower that opens again on the own store installs its log's authority
			device.ownIsland(island)
			follower, handle := sidecar.ConfigFollower(), sidecar.CurrentStore()
			if ref := handle.Ref(); ref.Mode != StorageModeIsland {
				t.Errorf("the clients open again on %+v", ref)
			}
			client := &ConfigClient{cancel: follower.cancel}
			client.configLog.Store(island.log)
			follower.client, follower.storeSelection, follower.storeState = client, handle.selection, island.log.State()
			follower.moveTo(SidecarConfigFollowerStanding, "")
			return nil
		}, nil
	}
	if status := device.pass(); status.Joined != nil || status.Switching {
		t.Fatalf("the join that found a file: %+v", status)
	}
	if sidecar.ConfigFollower() == previous {
		t.Fatal("the clients of the own store didn't open again")
	}
	world.keeps("a file saved meanwhile", device.pass())
}

// The store's own device, a Community network of one device and a network with a hosted store never meet the rule: no
// store is offered to them, so what they hold isn't asked.
func TestStorageJoinKeepsNothingWhereNothingIsJoined(t *testing.T) {
	check := func(name string, device *storageJoinTestDevice) {
		t.Helper()
		device.sidecar.storageJoin().islandRepos = func(context.Context, StorageStoreRef, Id) ([]*SidecarMigrationRepo, bool, error) {
			t.Errorf("%s: its store was asked what it holds", name)
			return nil, false, nil
		}
		before := device.inUse()
		status, state := device.pass(), device.sidecar.StorageStatus()
		if status.Joined != nil || status.Stage == StorageJoinKeepsOwn || status.Stage == StorageJoinCompare || state.Apart != "" {
			t.Errorf("%s: %+v %+v", name, status, state)
		}
		if inUse := device.inUse(); before.Mode != "" && !storageSameStore(before, inUse) {
			t.Errorf("%s: %+v is in use after %+v", name, inUse, before)
		}
	}

	world := newStorageJoinTestWorld(t)
	alone := newStorageJoinTestDevice(t, world.net.networkId, world.net.owner)
	alone.ownIsland(world.net)
	check("a network of one device", alone)

	holder := newStorageJoinTestDevice(t, world.net.networkId, world.holder)
	holder.ownIsland(world.net)
	holder.sidecar.installStorageJoinHolder()
	check("the store's own device", holder)

	yes := true
	for name, limits := range map[string]*QuotaLimits{
		"a compute plan": {Tier: storageTierPro, StorageHosted: &yes},
		"a Team":         {Tier: "team"},
	} {
		hosted := newStorageJoinTestDeviceWith(t, world.net.networkId, world.net.owner, limits)
		hosted.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
		hosted.holders.serve(world.holder.sidecarId, world.store)
		check(name, hosted)
	}
}

// A device whose own log is on its disk, and which its follower hasn't read yet, counts by that log. One with no log
// holds nothing, and one whose store is closed can't say.
func TestStorageJoinReadsItsOwnStoresLog(t *testing.T) {
	home := newStorageMergeHomeWorld(t).atHome()
	source, err := home.sidecar.storageJoinOwnSource(t.Context())
	if err != nil || source == nil || string(source.GenesisSha256) != string(storageJoinTestGenesis(home.home)) {
		t.Fatalf("the store at home: %+v %v", source, err)
	}
	home.component.Locked()
	if source, err := home.sidecar.storageJoinOwnSource(t.Context()); err == nil {
		t.Fatalf("a store that is closed: %+v", source)
	}

	other := newStorageJoinTestDevice(t, home.home.networkId, home.laptop)
	component := newTestStorageComponent(t, other.sidecar, false)
	other.sidecar.leg = &sidecarConnectLeg{sidecar: other.sidecar, components: []SidecarComponent{component}}
	component.Opened(&SidecarStoreEnv{NetworkId: home.home.networkId})
	if source, err := other.sidecar.storageJoinOwnSource(t.Context()); err != nil || source != nil {
		t.Fatalf("a store with no log: %+v %v", source, err)
	}
}

// Beside a hosted store that has the network's log, a device goes on with its own store until that log designates it: its
// storage says so, and only while the network's storage is the hosted one.
func TestStorageApartFromTheHostedStore(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	home := world.atHome()
	leftOut := func(when string, want bool) {
		t.Helper()
		look, err := home.component.lookAtMerge(t.Context(), home.service())
		if got := storageSecondLeftOut(look, err, true); got != want {
			t.Fatalf("%s: left out %v, %v", when, got, err)
		}
	}
	leftOut("designated", false)
	world.retire()
	leftOut("not designated", true)
	if !storageSecondLeftOut(nil, ErrStorageMergeNotTrusted, true) || storageSecondLeftOut(nil, errStorageMergeNoLog, true) {
		t.Fatal("a log that isn't trusted leaves the store out, and none at all doesn't")
	}

	home.hostedPlan()
	mover := &storageTeamMover{sidecar: home.sidecar}
	mover.tellApart(home.component, true)
	if state := home.sidecar.StorageStatus(); state.Apart != StorageApartKeeps {
		t.Fatalf("beside the hosted store: %+v", state)
	}
	home.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if state := home.sidecar.StorageStatus(); state.Apart != "" {
		t.Fatalf("with its own storage again: %+v", state)
	}
	home.hostedPlan()
	mover.tellApart(home.component, false)
	if state := home.sidecar.StorageStatus(); state.Apart != "" {
		t.Fatalf("once a move is offered: %+v", state)
	}
}

// What a device couldn't bring into the network's storage is told with the repositories' names, the first of them, and an empty
// line for one without a name. What keeps the device apart as a whole comes first.
func TestAStorageNamesWhatDidntComeIn(t *testing.T) {
	names := []string{"taxes", "", "no\ntes"}
	for range storageNotBroughtNamed {
		names = append(names, "photos")
	}
	state := &SidecarStorageState{}
	state.tellNotBrought(names)
	if state.Apart != StorageApartSomeLeft || !strings.HasPrefix(state.ApartRepos, "taxes\n\nno tes\nphotos\n") ||
		strings.Count(state.ApartRepos, "\n") != storageNotBroughtNamed-1 || state.ApartMoreCount != 3 {
		t.Fatalf("%+v", state)
	}
	if wire := NewDaemonStorageState(state); wire.Apart != state.Apart || wire.ApartRepos != state.ApartRepos || wire.ApartMoreCount != state.ApartMoreCount {
		t.Fatalf("the daemon says %+v", wire)
	}
	unnamed, whole, further := &SidecarStorageState{}, &SidecarStorageState{}, &SidecarStorageState{Apart: StorageApartFurther}
	unnamed.tellNotBrought([]string{""})
	whole.tellNotBrought(nil)
	further.tellNotBrought(names)
	if unnamed.Apart != StorageApartSomeLeft || unnamed.ApartMoreCount != 0 || whole.Apart != "" || further.Apart != StorageApartFurther || further.ApartRepos != "" {
		t.Fatalf("%+v, %+v, %+v", unnamed, whole, further)
	}
}
