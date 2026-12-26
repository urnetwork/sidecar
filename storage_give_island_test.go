//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// An island whose own log names another device the store indexer (storage_give_island.go): the network's store in place,
// held here until the device named takes it over, and an island again once nobody does.

package sidecar

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Owner's device whose island founded the network, with a service of its own, and another of their devices.
type islandGiveTest struct {
	*storageJoinTestDevice
	net       *testConfigNet
	next      testConfigDevice
	authority *storageJoinTestAuthority
	component *storageComponent
}

func newIslandGiveTest(t *testing.T, appHost bool) *islandGiveTest {
	t.Helper()
	net := newStorageJoinTestNet(t, "network of a given island", "founding device")
	next := net.device("next holder", net.ownerMemberId)
	net.admitDevice(net.owner, next, 0)
	give := &islandGiveTest{storageJoinTestDevice: newStorageJoinTestDevice(t, net.networkId, net.owner), net: net, next: next}
	give.start(appHost)
	give.sidecar.RefreshCurrentStore()
	if inUse := give.sidecar.SetCurrentStoreGenesis(storageJoinTestGenesis(net)); !storageCurrentTestIs(inUse, StorageModeIsland, &net.owner.sidecarId) ||
		!bytes.Equal(inUse.GenesisSha256, storageJoinTestGenesis(net)) {
		t.Fatalf("the founding device's island: %+v", inUse)
	}
	return give
}

// What each start installs: the device's own log, its holder source and its service.
func (self *islandGiveTest) start(appHost bool) {
	self.t.Helper()
	self.authority = self.ownIsland(self.net)
	self.sidecar.installStorageJoinHolder()
	self.component = newTestStorageComponent(self.t, self.sidecar, appHost)
	self.sidecar.leg = &sidecarConnectLeg{sidecar: self.sidecar, components: []SidecarComponent{self.component}}
}

// Has the device read the log as it stands now, and answers its store in use and whether it is given.
func (self *islandGiveTest) follow() (StorageStoreRef, bool) {
	self.t.Helper()
	self.authority.setState(self.net.log.State())
	self.sidecar.RefreshCurrentStore()
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		self.t.Fatal(err)
	}
	return self.inUse(), record.IslandGiven
}

func (self *islandGiveTest) name(device testConfigDevice) {
	self.t.Helper()
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, self.net.storeIndexerSet(device))
}

// The founding device names another one: its island is the network's store at once, under the same Genesis and in the same
// place, and stays so over a restart. Once the device named is removed before it joined, it is an island again.
func TestAnIslandNamedToAnotherDeviceIsTheNetworksStoreUntilItIsTaken(t *testing.T) {
	give := newIslandGiveTest(t, false)
	ownerId, genesis := give.net.owner.sidecarId, storageJoinTestGenesis(give.net)
	give.name(give.next)
	inUse, given := give.follow()
	if !storageCurrentTestIs(inUse, StorageModeNetwork, &ownerId) || !bytes.Equal(inUse.GenesisSha256, genesis) || !given {
		t.Fatalf("the island named to another device: %+v, given %t", inUse, given)
	}
	if hold, network, err := give.component.holds(); !hold || !network || err != nil {
		t.Fatalf("its holder holds %t, the network's %t: %v", hold, network, err)
	}
	if directory := give.component.currentDirectoryGenesis(); directory != nil {
		t.Fatalf("the given island moved to the directory of %x", directory)
	}

	give.restart()
	give.start(false)
	if inUse, given := give.follow(); !storageCurrentTestIs(inUse, StorageModeNetwork, &ownerId) || !given {
		t.Fatalf("after a restart: %+v, given %t", inUse, given)
	}

	give.net.mustPost(give.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, give.net.revocation(give.next, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	inUse, given = give.follow()
	if !storageCurrentTestIs(inUse, StorageModeIsland, &ownerId) || !bytes.Equal(inUse.GenesisSha256, genesis) || given {
		t.Fatalf("with nobody to take it: %+v, given %t", inUse, given)
	}
	record, err := give.sidecar.storageStateRecord()
	if err != nil || record.LastMode != string(StorageModeIsland) || record.LastHolderId == nil || *record.LastHolderId != ownerId {
		t.Fatalf("the mode kept for a start: %+v, %v", record, err)
	}
}

// A store that another device of the network uses stays the network's though its naming ended, and so does one whose
// device named is suspended: only a store nobody else is on becomes an island again.
func TestAGivenIslandStaysTheNetworksStoreWhileAnotherDeviceUsesIt(t *testing.T) {
	give := newIslandGiveTest(t, false)
	ownerId := give.net.owner.sidecarId
	other := give.net.device("a device of the store", give.net.ownerMemberId)
	give.net.admitDevice(give.net.owner, other, 0)
	give.name(give.next)
	give.follow()
	give.net.mustPost(give.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, give.net.revocation(give.next, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if inUse, given := give.follow(); !storageCurrentTestIs(inUse, StorageModeNetwork, &ownerId) || !given {
		t.Fatalf("with another device on it: %+v, given %t", inUse, given)
	}
}

// A device that names itself in the place of the one it named gives its island no more: a device it names later and removes
// before it joined leaves the store the network's, as on a device that named itself at first.
func TestAnIslandItsHolderTookBackByNamingItselfIsGivenNoMore(t *testing.T) {
	for _, gives := range []bool{true, false} {
		give := newIslandGiveTest(t, false)
		owner := give.net.owner
		remove := func(device testConfigDevice) {
			give.net.mustPost(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, give.net.revocation(device, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		}
		if gives {
			give.name(give.next)
			if inUse, given := give.follow(); !storageCurrentTestIs(inUse, StorageModeNetwork, &owner.sidecarId) || !given {
				t.Fatalf("the island named to another device: %+v, given %t", inUse, given)
			}
		}
		give.name(owner)
		remove(give.next)
		if inUse, given := give.follow(); !storageCurrentTestIs(inUse, StorageModeNetwork, &owner.sidecarId) || given {
			t.Fatalf("gives %t: named to its holder: %+v, given %t", gives, inUse, given)
		}
		later := give.net.device("a later holder", give.net.ownerMemberId)
		give.net.admitDevice(owner, later, 0)
		give.name(later)
		give.net.mustPost(owner, bridge.SignedType_SIGNED_INDEXER_SET, give.net.indexerSet(owner, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
		if inUse, given := give.follow(); !storageCurrentTestIs(inUse, StorageModeNetwork, &owner.sidecarId) || given {
			t.Fatalf("gives %t: named to a later device: %+v, given %t", gives, inUse, given)
		}
		remove(later)
		if inUse, given := give.follow(); !storageCurrentTestIs(inUse, StorageModeNetwork, &owner.sidecarId) || given {
			t.Fatalf("gives %t: the later device removed: %+v, given %t", gives, inUse, given)
		}
	}
}

// Which islands give themselves: one whose log names another device after it admitted this one. Not one that names its own
// holder, one with nobody named, one named before this device came to it, as an export of a lost holder's store is, or a
// store that is no island of this device's.
func TestWhichIslandsAreGiven(t *testing.T) {
	net := newStorageJoinTestNet(t, "network of a given island", "founding device")
	next, paired := net.device("next holder", net.ownerMemberId), net.admitPaired("paired holder")
	net.admitDevice(net.owner, next, 0)
	genesis := storageJoinTestGenesis(net)
	island := func(device testConfigDevice) StorageStoreRef {
		holderId := device.sidecarId
		return StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId, GenesisSha256: genesis}
	}
	owner := net.owner.sidecarId
	if storageIslandGives(net.log.State(), island(net.owner), owner) {
		t.Error("with nobody named")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(paired))
	state := net.log.State()
	if !storageIslandGives(state, island(net.owner), owner) {
		t.Error("the paired device named takes no island")
	}
	late := net.device("a device an export came back to", net.ownerMemberId)
	net.admitDevice(net.owner, late, 0)
	state = net.log.State()
	if storageIslandGives(state, island(late), late.sidecarId) {
		t.Error("a store named to its holder before this device came to it")
	}
	if storageIslandGives(state, island(paired), paired.sidecarId) {
		t.Error("the device named gives its own island")
	}
	network := island(net.owner)
	network.Mode = StorageModeNetwork
	unread := island(net.owner)
	unread.GenesisSha256 = nil
	elsewhere := island(net.owner)
	elsewhere.GenesisSha256 = bytes.Repeat([]byte{7}, len(genesis))
	for name, inUse := range map[string]StorageStoreRef{
		"the network's store": network, "an island not read yet": unread, "another island": elsewhere, "another device's": island(next),
	} {
		if storageIslandGives(state, inUse, owner) {
			t.Errorf("%s is given", name)
		}
	}
}

// An app opens its own island as the network's store while it gives it away, with no hold on its instance, so the store
// still pauses and locks with its app. Any other network store it still refuses.
func TestAnAppServesItsOwnIslandWhileItGivesIt(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "phone", true })
	app := newTestStorageComponent(t, sidecar, true)
	if _, _, err := app.holds(); err == nil {
		t.Fatal("an app holds the network's store for good")
	}
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.IslandGiven = true }); err != nil {
		t.Fatal(err)
	}
	app.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if app.Service() == nil {
		t.Fatal("the app closed the island it gives before anyone took it")
	}
	if count := instance.holdCount.Load(); count != 0 {
		t.Fatalf("the app's store holds its instance %d times", count)
	}
}

// The device the log names joins the store at the Owner's device that lists it and is offered the move. Every other
// device refuses that listing, whose holder the log does not name.
func TestTheDeviceNamedJoinsTheStoreItTakesOver(t *testing.T) {
	give := newIslandGiveTest(t, false)
	other := give.net.device("a device of the store", give.net.ownerMemberId)
	give.net.admitDevice(give.net.owner, other, 0)
	give.name(give.next)
	owner := give.net.owner
	entry := storageJoinTestEntry(owner, SocketStoreAppModeNetwork, storageJoinTestGenesis(give.net))
	for _, joining := range []struct {
		device testConfigDevice
		takes  bool
	}{{device: give.next, takes: true}, {device: other}} {
		device := newStorageJoinTestDevice(t, give.net.networkId, joining.device)
		device.holders.serve(owner.sidecarId, newStorageJoinTestStore(give.net))
		device.listing.set(entry)
		candidate := device.pass().Candidate(owner.sidecarId)
		if candidate == nil || candidate.Verified != joining.takes {
			t.Fatalf("the named device %t: %+v", joining.takes, candidate)
		}
		if !joining.takes && !strings.Contains(candidate.Refused, "another store indexer") {
			t.Fatalf("another device's refusal: %q", candidate.Refused)
		}
	}
}

// Only an Owner's own consented device serves the store it is giving: a listing of a member's device is refused though the
// log names the device that reads it.
func TestOnlyAnOwnersDeviceGivesTheStore(t *testing.T) {
	net := newStorageJoinTestNet(t, "network of a given island", "founding device")
	_, memberDevice := net.consentedMember("a member")
	next := net.device("next holder", net.ownerMemberId)
	net.admitDevice(net.owner, next, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(next))
	state, now := net.log.State(), time.UnixMilli(net.timeMs)
	if !storageGivesStoreTo(state, net.owner.sidecarId, next.sidecarId, now) {
		t.Error("the Owner's device gives nothing to the one named")
	}
	for name, given := range map[string]bool{
		"a member's device":        storageGivesStoreTo(state, memberDevice.sidecarId, next.sidecarId, now),
		"to a device not named":    storageGivesStoreTo(state, net.owner.sidecarId, memberDevice.sidecarId, now),
		"to itself":                storageGivesStoreTo(state, next.sidecarId, next.sidecarId, now),
		"by a device not admitted": storageGivesStoreTo(state, NewId(), next.sidecarId, now),
	} {
		if given {
			t.Error(name)
		}
	}
}

// The island given in place records no move of its own, which could not run, and takes back the one recorded before: the
// device named has the move to run.
func TestAGivenIslandRecordsNoMoveOfItsOwn(t *testing.T) {
	give := newIslandGiveTest(t, false)
	give.name(give.next)
	state, engine, identity := give.net.log.State(), give.sidecar.StorageMigrations(), give.sidecar.currentIdentity()
	island := give.inUse()
	proposal := storageMoveDesignatedProposal(identity.SidecarId, island, true, state)
	if engine == nil || proposal == nil {
		t.Fatalf("engine %t, the island's own move %+v", engine != nil, proposal)
	}
	repos, err := storageMigrationReposFrom(state, identity.SidecarId, time.UnixMilli(give.net.timeMs))
	if err != nil {
		t.Fatal(err)
	}
	proposal.Repos = repos
	if _, err := storageMoveProposeOnce(t.Context(), engine, proposal, true); err != nil {
		t.Fatal(err)
	}
	give.follow()
	for range 2 {
		if migration, err := give.sidecar.ProposeStorageMoves(t.Context()); migration != nil || err != nil {
			t.Fatalf("the given island's own move: %+v, %v", migration, err)
		}
		if migrations, err := engine.List(); err != nil || len(migrations) != 0 {
			t.Fatalf("%d moves are recorded on the device that gives its store: %v", len(migrations), err)
		}
	}
}

// A phone's island stays in its backup while the phone gives it away, and the person may still switch that.
func TestAPhonesGivenIslandKeepsItsBackupSwitch(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	phone := newTestStorageSidecar(t, instance, thisId)
	phone.storage.phoneHost = true
	phone.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	phone.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "phone", true })
	if state := phone.StorageStatus(); state.Mode != string(StorageModeNetwork) || !state.HolderThis || !state.Backup {
		t.Fatalf("the phone that gives its island: %+v", state)
	}
	if err := phone.setStorageBackup(false, SidecarActConfirmed, true); err != nil {
		t.Fatal(err)
	}
	if state := phone.StorageStatus(); state.Backup {
		t.Fatal("the person's switch did not hold")
	}
	otherId := NewId()
	phone.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "server", true })
	if err := phone.setStorageBackup(true, SidecarActConfirmed, true); err == nil {
		t.Fatal("a store another device holds is in this phone's backup")
	}
}
