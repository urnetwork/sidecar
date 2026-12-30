//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"google.golang.org/protobuf/proto"
)

// Before an enclave is deleted unasked a device that made no move goes by the log: it knows each enclave that it saw
// named, counts one from before its own time, and none that came to a Team, whose storage goes into no enclave.
func TestADeviceKnowsWhichEnclavesHadTheStorage(t *testing.T) {
	world := newTestReopenWorld(t)
	net, tagId := world.net, EnclaveIdTagAtom(world.enclaveId)
	require := func(name string, state *ConfigState, tagId Id, device testConfigDevice, heldIds []Id, want bool) {
		t.Helper()
		if held := enclaveMayHaveHeld(state, tagId, device.sidecarId, &StorageStateRecord{EnclavesHeld: heldIds}); held != want {
			t.Fatalf("%s: %t", name, held)
		}
	}
	later := net.device("a later device", net.ownerMemberId)
	net.admitDevice(net.owner, later, 0)
	state := net.log.State()
	require("never seen as the holder", state, tagId, net.owner, nil, false)
	require("seen as the holder", state, tagId, net.owner, []Id{NewId(), tagId}, true)
	require("from before this device", state, tagId, later, nil, true)
	require("one that the log doesn't know", state, NewId(), net.owner, nil, true)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: testConfigId("the directory").Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY,
	})
	require("a Team since", net.log.State(), tagId, later, nil, true)
	teamsId := testConfigId("the Team's enclave")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(net.incarnation("the Team's enclave's start"), teamsId))
	last := net.device("the last device", net.ownerMemberId)
	net.admitDevice(net.owner, last, 0)
	require("one that came to a Team", net.log.State(), EnclaveIdTagAtom(teamsId), last, nil, false)
	if unseen := (&StorageStateRecord{EnclavesUnseenAt: net.log.State().Pin().GetVersion()}); !enclaveMayHaveHeld(net.log.State(), tagId, net.owner.sidecarId, unseen) ||
		enclaveMayHaveHeld(net.log.State(), EnclaveIdTagAtom(teamsId), last.sidecarId, unseen) {
		t.Fatal("one from before entries that this device never saw may have had the storage, but for a Team's")
	}

	record := &StorageStateRecord{}
	for range enclavesHeldMaxCount {
		record.noteEnclaveHeld(NewId())
	}
	record.noteEnclaveHeld(tagId)
	record.noteEnclaveHeld(tagId)
	if len(record.EnclavesHeld) != enclavesHeldMaxCount || !slices.Contains(record.clone().EnclavesHeld, tagId) {
		t.Fatalf("%d enclaves are kept", len(record.EnclavesHeld))
	}
}

// What a move may have left on the enclave is every person's own folder, whoever made the move: that of the person who
// asks too, which another Owner's move left. A network of one person has none, and nobody is asked about a deleted one.
func TestTheLogSaysWhichFoldersAMoveLeaves(t *testing.T) {
	across := newStorageAcrossTestNet(t)
	aloneId := NewId()
	across.net.mustPost(across.holder, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: across.net.header(), RepoId: aloneId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
	})
	if left, err := storageReposLeftToPeople(across.net.log.State()); err != nil || slices.Contains(left, aloneId) {
		t.Fatalf("one person's folder: %v, %v", left, err)
	}

	stays := newStorageStaysTestNet(t)
	left, err := storageReposLeftToPeople(stays.net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	for _, repoId := range []Id{stays.ownVaultId, stays.vaultId, stays.ownFolderId, stays.folderId} {
		if !slices.Contains(left, repoId) {
			t.Fatalf("a folder that a move leaves is not among %v", left)
		}
	}
	if slices.Contains(left, stays.sharedId) {
		t.Fatal("a folder that every person's device administers")
	}
	stays.net.mustPost(stays.member, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
		Header: stays.net.header(), RepoId: stays.folderId.Bytes(), DeletionId: NewId().Bytes(),
	})
	if left, err := storageReposLeftToPeople(stays.net.log.State()); err != nil || slices.Contains(left, stays.folderId) {
		t.Fatalf("a deleted folder: %v, %v", left, err)
	}
}

// A device that has just started, with a storage.state of its own and net's log: what plan the network is on it doesn't
// know yet, so the store it goes by meanwhile is ours.
func newTestHeldDevice(t *testing.T, net *testEnclaveNet) *Sidecar {
	t.Helper()
	testStandInsOnly(t)
	device, instance, _ := newIdentityTestSidecar(t)
	device.clock = newIdentityTestClock()
	api, err := newSidecarApi(device.settings, &testDeltaApi{}, device.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt("a-synthetic-client-token-for-the-held-enclave-tests")
	networkId := device.Identity().NetworkId
	device.sidecarApi, device.instance, device.networkId = api, instance, &networkId
	device.RefreshCurrentStore()
	if inUse, initialized, isModeUnknown := device.storageJoinTracked(); !initialized || !isModeUnknown || !storageRefHosted(inUse) {
		t.Fatalf("the store before the plan is known: %+v, %t, %t", inUse, initialized, isModeUnknown)
	}
	t.Cleanup(device.InstallAuthority(&testCloudEnclaveAuthority{testActAuthority: newTestActAuthority(), net: net}))
	return device
}

// An opening is signed only where this device knows who has the storage: that one could wait for this very enclave with
// its log held, and must be told before the enclave's log goes on.
func TestNoOpeningIsAllowedWhileTheHolderIsUnknown(t *testing.T) {
	world := newTestReopenWorld(t)
	running := newTestHeldDevice(t, world.net)
	allow := func() error {
		return enclaveStoreAllowRestart(t.Context(), running, world.enclaveId, &StorageEnclaveOpening{StartId: NewId()})
	}
	if err := allow(); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("with no store known: %v", err)
	}
	if waits, err := enclaveStoreMoveWaits(t.Context(), running, world.enclaveId); waits || !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("whether a move waits: %t, %v", waits, err)
	}
	// nor is an enclave that had the storage deleted unasked: whoever fetches it from there isn't known either
	tagId := EnclaveIdTagAtom(world.enclaveId)
	if err := running.updateStorageStateRecord(func(record *StorageStateRecord) { record.noteEnclaveHeld(tagId) }); err != nil {
		t.Fatal(err)
	}
	if _, err := enclaveStoreLeaves(t.Context(), running, world.enclaveId); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("whether something is left there: %v", err)
	}
	for name, test := range map[string]struct {
		holder  testConfigDevice
		allowed bool
	}{"the enclave has it": {holder: world.holder, allowed: true}, "another device has it": {holder: world.net.owner, allowed: false}} {
		if err := running.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.StoreInUse = &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: &test.holder.sidecarId}
		}); err != nil {
			t.Fatal(err)
		}
		if err := allow(); (err == nil) != test.allowed {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A device that was off for the enclave's whole time as holder reads both entries at once, so the state names another
// holder by then. It goes by the entry, and by none where its log starts again further on.
func TestAnEntryNamesTheEnclaveAfterTheStorageWentOn(t *testing.T) {
	world := newTestReopenWorld(t)
	net, tagId := world.net, EnclaveIdTagAtom(world.enclaveId)
	named, err := proto.Marshal(net.storeIndexerSet(world.holder))
	if err != nil {
		t.Fatal(err)
	}
	// a naming ends the holder's own designation, which holds the storage until then
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.owner))
	// as a move does: of two that stand the state names the earlier
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), SidecarId: world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	running := newTestHeldDevice(t, net)
	record := func() *StorageStateRecord {
		record, err := running.storageStateRecord()
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	pin := net.log.State().Pin()
	running.noteEnclaveHolders(nil)
	if held := record(); len(held.EnclavesHeld) != 0 || held.EnclavesUnseenAt != 0 {
		t.Fatalf("the state names no enclave: %v, %d", held.EnclavesHeld, held.EnclavesUnseenAt)
	}
	running.noteEnclaveHolders(&SidecarAuthorityEntry{Pin: pin, Applied: true, Effects: []*SidecarAuthorityEffect{{Type: bridge.SignedType_SIGNED_INDEXER_SET, Body: named}}})
	if held := record(); !slices.Contains(held.EnclavesHeld, tagId) || held.EnclavesUnseenAt != 0 {
		t.Fatalf("the entry named the enclave: %v, %d", held.EnclavesHeld, held.EnclavesUnseenAt)
	}
	running.noteEnclaveHolders(&SidecarAuthorityEntry{Pin: pin, Applied: true, Landed: true})
	if held := record(); held.EnclavesUnseenAt != pin.GetVersion() {
		t.Fatalf("a log that starts again: %d", held.EnclavesUnseenAt)
	}
}
