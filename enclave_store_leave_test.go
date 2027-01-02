//go:build (linux || darwin || windows) && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// The storage in an enclave, by what its log and its disk say: what proves a restart, which start has the storage now, and
// until when a disk that the storage left opens to give the rest. No real disk, guest or network is used.
package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Nothing but a log that names a later start of the same enclave proves that its disk opened after a restart, so the old
// holder lets go by nothing else.
func TestALaterStartInTheLogAloneProvesTheRestart(t *testing.T) {
	world := newTestReopenWorld(t)
	net, tagId := world.net, EnclaveIdTagAtom(world.enclaveId)
	require := func(name string, want bool) {
		t.Helper()
		startId, proven := EnclaveStoreRestartProven(net.log.State(), tagId, world.holder.sidecarId)
		if proven != want || proven && startId != world.next.sidecarId {
			t.Fatalf("%s: %v, %t", name, startId, proven)
		}
	}
	require("the start that the storage came to", false)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(world.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	require("that start gone", false)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(world.next))
	require("the next one let in, and not named", false)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(world.next))
	require("the next one named", true)

	state := net.log.State()
	for name, ids := range map[string][2]Id{
		"another enclave's": {EnclaveIdTagAtom(testConfigId("another enclave")), world.holder.sidecarId},
		"no enclave's":      {Id{}, world.holder.sidecarId},
		"no first start's":  {tagId, Id{}},
		"its own":           {tagId, world.next.sidecarId},
	} {
		if startId, proven := EnclaveStoreRestartProven(state, ids[0], ids[1]); proven {
			t.Errorf("%s restart is proven by %v", name, startId)
		}
	}
	if _, proven := EnclaveStoreRestartProven(nil, tagId, world.holder.sidecarId); proven {
		t.Error("no log proves a restart")
	}

	// a log that names another device proves nothing of the enclave's
	other := newTestReopenWorld(t)
	other.net.mustPost(other.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, other.net.revocation(other.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	other.net.mustPost(other.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, other.net.storeIndexerSet(other.net.owner))
	if startId, proven := EnclaveStoreRestartProven(other.net.log.State(), EnclaveIdTagAtom(other.enclaveId), other.holder.sidecarId); proven {
		t.Errorf("a restart is proven by %v", startId)
	}
}

// Whoever fetches the rest from an enclave asks its newest start, once the one that the record names has ended.
func TestAnEnclavesNewestStartHasItsStorage(t *testing.T) {
	world := newTestReopenWorld(t)
	net := world.net
	require := func(name string, holder testConfigDevice, want testConfigDevice) {
		t.Helper()
		if now := storageHolderNow(net.log.State(), holder.sidecarId); now != want.sidecarId {
			t.Fatalf("%s: %v, not %v", name, now, want.sidecarId)
		}
	}
	require("a start that stands", world.holder, world.holder)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(world.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	require("the last start gone", world.holder, world.holder)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(world.next))
	require("the start before the last", world.holder, world.next)
	require("the last start", world.next, world.next)

	desktop := net.device("a desktop", net.ownerMemberId)
	net.admitDevice(net.owner, desktop, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(desktop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	require("a removed desktop", desktop, desktop)
}

// The volume of world's guest in a directory of the test's own.
func mountTestStoreVolume(t *testing.T, ctx context.Context, world *testEnclaveIndexerBoot, disk *EnclaveCloudStore) *enclaveCloudVolume {
	t.Helper()
	runtime := t.TempDir()
	directory := EnclaveDataDiskStoreDirectory(runtime, world.net.networkId)
	if err := disk.mount(ctx, world.running, world.joined.Bootstrap, runtime, func(context.Context, *EnclaveDataDiskPlan, string, func() bool) (func() (os.FileInfo, error), error) {
		if err := os.MkdirAll(directory, 0700); err != nil {
			return nil, err
		}
		return func() (os.FileInfo, error) { return os.Lstat(directory) }, nil
	}); err != nil {
		t.Fatal(err)
	}
	return disk.disk.Load()
}

// Writes the log of world's network to volume as the store there has it, stopped for movedTo where that isn't zero.
func writeTestVolumeLog(t *testing.T, world *testEnclaveIndexerBoot, volume *enclaveCloudVolume, movedTo Id) {
	t.Helper()
	net, ctx := world.net, t.Context()
	backend, err := OpenStorageBackend(&enclaveKeptFs{volume: volume}, filepath.Base(volume.directory), world.running.clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	put := func(key string, content []byte) {
		if _, err := cluster.PutIfNoneMatch(ctx, key, content, nil); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	for digest, rows := range net.source.rows {
		put(ConfigRowsKey(net.networkId, digest[:]), rows)
	}
	put(ConfigEntryKey(net.networkId, 0), net.signedGenesis)
	for index, entry := range net.entries {
		put(ConfigEntryKey(net.networkId, uint64(index)+1), entry)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	if movedTo == (Id{}) {
		return
	}
	disk, err := lookAtEnclaveDisk(&enclaveKeptFs{volume: volume}, filepath.Base(volume.directory), net.networkId, world.running.clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := disk.sequencer.HandOff(ctx, net.networkId, movedTo, net.log.State().Pin(), func(*ConfigState) error { return nil }, func(context.Context) (Id, error) { return NewId(), nil }); err != nil {
		t.Fatal(err)
	}
	if err := disk.close(); err != nil {
		t.Fatal(err)
	}
}

// An enclave that starts again after its storage left is an ordinary device of the network: only its own disk says that it
// has the rest, and it opens for that alone.
func TestAnEnclaveGivesTheRestByWhatItsOwnDiskSays(t *testing.T) {
	skipEnclaveDisksOnWindows(t)
	for name, given := range map[string]struct{ written, moved, gives bool }{
		"an empty disk":             {},
		"a log that nobody took on": {written: true},
		"a log that went elsewhere": {written: true, moved: true, gives: true},
	} {
		world, disk, _ := testCloudStoreHost(t, true)
		ctx, cancel := context.WithCancel(t.Context())
		volume := mountTestStoreVolume(t, ctx, world, disk)
		holder := world.net.owner
		world.net.mustPost(holder, bridge.SignedType_SIGNED_INDEXER_SET, world.net.storeIndexerSet(holder))
		world.running.setStorageHolderSource(func() (*Id, string, bool) { return &holder.sidecarId, "", true })
		if given.written {
			movedTo := Id{}
			if given.moved {
				movedTo = holder.sidecarId
			}
			writeTestVolumeLog(t, world, volume, movedTo)
		}
		if disk.indexerHolds(world.net.networkId) {
			t.Fatalf("%s: the store opened before anybody looked at the disk", name)
		}
		if !volume.keepsGiving() {
			t.Fatalf("%s: the disk was not read", name)
		}
		if gives := disk.indexerHolds(world.net.networkId); gives != given.gives || world.running.givesHeldStore() != given.gives {
			t.Fatalf("%s: the store opens %t", name, gives)
		}
		cancel()
		if disk.indexerHolds(world.net.networkId) {
			t.Fatalf("%s: the store outlived its enclave", name)
		}
	}
}

// A Team's storage comes into no enclave, and one that has the storage as its network becomes a Team keeps it open: its
// log is in there too, and nobody could take it out of a store that is closed.
func TestAnEnclaveKeepsTheStorageAsItsNetworkBecomesATeam(t *testing.T) {
	skipEnclaveDisksOnWindows(t)
	for _, has := range []bool{false, true} {
		world, disk, _ := testCloudStoreHost(t, true)
		ctx, cancel := context.WithCancel(t.Context())
		mountTestStoreVolume(t, ctx, world, disk)
		net, guestId := world.net, world.guest.sidecarId
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(world.guest))
		if has {
			if err := world.running.updateStorageStateRecord(func(record *StorageStateRecord) {
				record.StoreInUse = &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: &guestId}
			}); err != nil {
				t.Fatal(err)
			}
		}
		if !disk.indexerHolds(net.networkId) {
			t.Fatalf("the holder is closed, in use %t", has)
		}
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: net.header(), RepoId: testConfigId("the directory").Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY,
		})
		if !net.log.State().teamNetwork() {
			t.Fatal("the network is no Team")
		}
		if disk.indexerHolds(net.networkId) != has {
			t.Fatalf("a Team's store in the enclave, in use %t: open %t", has, !has)
		}
		// named no more, it gives what it has to the device that was named
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.owner))
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
			Header: net.header(), SidecarId: guestId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
		})
		if disk.indexerHolds(net.networkId) != has {
			t.Fatalf("a Team's store that leaves the enclave, in use %t: open %t", has, !has)
		}
		cancel()
	}
}
