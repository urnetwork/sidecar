//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A full copy after the network's storage went to our servers (storage_copy_moved.go).

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestACopyGoesWithTheStorageItIsOf(t *testing.T) {
	for name, test := range map[string]struct {
		change func(own *storageCopyOwn, copied *storageCopy)
		stays  bool
	}{
		"of the storage that moved": {change: func(own *storageCopyOwn, copied *storageCopy) {}, stays: false},
		"ahead of it": {change: func(own *storageCopyOwn, copied *storageCopy) {
			state, err := copied.state(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			state.Ahead = true
			if err := copied.writeState(t.Context(), state); err != nil {
				t.Fatal(err)
			}
		}, stays: true},
		"of a device that nobody knows":       {change: func(own *storageCopyOwn, copied *storageCopy) { own.HolderId = nil }, stays: true},
		"of another device than the last one": {change: func(own *storageCopyOwn, copied *storageCopy) { other := NewId(); own.HolderId = &other }, stays: true},
	} {
		func() {
			take := newStorageTakeTestCopy(t, true)
			sidecar, holderId := take.device.sidecar, take.world.holder.sidecarId
			own := *take.record().Own
			own.HolderId = &holderId
			copied, err := sidecar.openOwnStorageCopy(t.Context(), &own)
			if err != nil {
				t.Fatal(name+":", err)
			}
			test.change(&own, copied)
			if err := copied.Close(); err != nil {
				t.Fatal(name+":", err)
			}
			state, err := sidecar.verifiedConfigState()
			if err != nil {
				t.Fatal(name+":", err)
			}
			answer, err := sidecar.storageMovedWithCopy(t.Context(), state, &own)
			if err != nil || (answer != nil) != test.stays || answer != nil && (answer.State != StorageCopyAhead || answer.CurrentAtMs == 0) {
				t.Fatalf("%s: %+v %v", name, answer, err)
			}
			if err := sidecar.removeMovedStorageCopy(t.Context(), &own); err != nil {
				t.Fatal(name+":", err)
			}
			if copied, err = sidecar.openOwnStorageCopy(t.Context(), &own); err != nil {
				t.Fatal(name+":", err)
			}
			defer copied.Close()
			if state, err := copied.state(t.Context()); err != nil || state != nil {
				t.Errorf("%s: the deleted copy: %+v %v", name, state, err)
			}
		}()
	}
}

// A naming signs the next holder's word first and the end of the old one's after it (indexerStoreEnds), so a copy may end between
// the two: the old holder has the storage at that end, and what gives it to the next one is an entry that names nobody else.
func TestACopyStaysWhereTheNextHolderWasNamedBeforeItsEnd(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	log, sidecar, holderId := take.world.net, take.device.sidecar, take.world.holder.sidecarId
	other := log.device("the next holder", log.ownerMemberId)
	log.admitDevice(log.owner, other, 0)
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(other))
	take.copiedThrough = uint64(len(log.entries))
	own := *take.record().Own
	own.HolderId = &holderId
	copied, err := sidecar.openOwnStorageCopy(t.Context(), &own)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := copied.pass(t.Context(), take.source(), storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	if err := copied.Close(); err != nil {
		t.Fatal(err)
	}
	if indexer, _ := log.log.State().StoreIndexer(); indexer.SidecarId != holderId {
		t.Fatalf("at the copy's end the storage is %s's", indexer.SidecarId)
	}
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: log.header(), SidecarId: holderId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	take.device.ownIsland(log)
	take.readThrough = uint64(len(log.entries))
	sidecar.ConfigFollower().Client().configLog.Store(take.read())
	state, err := sidecar.verifiedConfigState()
	if err != nil {
		t.Fatal(err)
	}
	if indexer, _ := state.StoreIndexer(); indexer.SidecarId != other.sidecarId {
		t.Fatalf("after the old holder's end the storage is %s's", indexer.SidecarId)
	}
	if answer, err := sidecar.storageMovedWithCopy(t.Context(), state, &own); err != nil || answer == nil || answer.State != StorageCopyAhead {
		t.Errorf("the copy of the old holder's storage: %+v %v", answer, err)
	}
}

// The device that is named last at a copy's end has the storage there only as long as an earlier one is suspended, whose own end never
// came into the log. Once that one is back the storage is its again, by an entry that names nobody, and it is what moves to our
// servers. So the copy may be all that is left of what the other device had.
func TestACopyStaysWhereAnEarlierHolderStandsBehindItsOwn(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	log, sidecar, earlierId := take.world.net, take.device.sidecar, take.world.holder.sidecarId
	holder, suspendId := log.device("the next holder", log.ownerMemberId), testConfigId("the suspension").Bytes()
	log.admitDevice(log.owner, holder, 0)
	log.mustPost(log.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: log.header(), Subject: earlierId.Bytes(), SuspendId: suspendId})
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(holder))
	take.copiedThrough = uint64(len(log.entries))
	own := *take.record().Own
	own.HolderId = &holder.sidecarId
	copied, err := sidecar.openOwnStorageCopy(t.Context(), &own)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := copied.pass(t.Context(), take.source(), storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	if err := copied.Close(); err != nil {
		t.Fatal(err)
	}
	if indexer, _ := log.log.State().StoreIndexer(); indexer.SidecarId != holder.sidecarId {
		t.Fatalf("at the copy's end the storage is %s's", indexer.SidecarId)
	}
	log.mustPost(log.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{Header: log.header(), Subject: earlierId.Bytes(), SuspendId: suspendId})
	take.device.ownIsland(log)
	take.readThrough = uint64(len(log.entries))
	sidecar.ConfigFollower().Client().configLog.Store(take.read())
	state, err := sidecar.verifiedConfigState()
	if err != nil {
		t.Fatal(err)
	}
	if indexer, _ := state.StoreIndexer(); indexer.SidecarId != earlierId {
		t.Fatalf("once the earlier holder is back the storage is %s's", indexer.SidecarId)
	}
	if answer, err := sidecar.storageMovedWithCopy(t.Context(), state, &own); err != nil || answer == nil || answer.State != StorageCopyAhead {
		t.Errorf("the copy of the later holder's storage: %+v %v", answer, err)
	}
}

// A copy whose own log doesn't read, or has less than its record says, stays, whatever the network's log says of its holder: it may
// hold what no store has any more.
func TestACopyStaysWhereItsLogSaysNothingOfItsEnd(t *testing.T) {
	for name, breaks := range map[string]func(copied *storageCopy, state *ConfigState){
		"a log with an entry missing": func(copied *storageCopy, state *ConfigState) {
			cluster, err := copied.backend.BlobStore().FirstCluster()
			if err != nil {
				t.Fatal(err)
			}
			key := ConfigEntryKey(state.NetworkId(), 2)
			if _, err := cluster.Head(t.Context(), key); err != nil {
				t.Fatal("the copy's second entry:", err)
			}
			if err := cluster.Delete(t.Context(), key); err != nil {
				t.Fatal(err)
			}
		},
		"a log that ends before the record's end": func(copied *storageCopy, state *ConfigState) {
			last, err := copied.state(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if state.Pin().GetVersion() <= last.Tip.Version {
				t.Fatalf("the copy ends at %d, the network's log at %d", last.Tip.Version, state.Pin().GetVersion())
			}
			last.Tip = newStorageStatePin(state.Pin())
			if err := copied.writeState(t.Context(), last); err != nil {
				t.Fatal(err)
			}
		},
	} {
		func() {
			take := newStorageTakeTestCopy(t, true)
			sidecar, holderId := take.device.sidecar, take.world.holder.sidecarId
			own := *take.record().Own
			own.HolderId = &holderId
			state, err := sidecar.verifiedConfigState()
			if err != nil {
				t.Fatal(name+":", err)
			}
			if answer, err := sidecar.storageMovedWithCopy(t.Context(), state, &own); err != nil || answer != nil {
				t.Fatalf("%s: the whole copy of the storage that moved: %+v %v", name, answer, err)
			}
			copied, err := sidecar.openOwnStorageCopy(t.Context(), &own)
			if err != nil {
				t.Fatal(name+":", err)
			}
			breaks(copied, state)
			if err := copied.Close(); err != nil {
				t.Fatal(name+":", err)
			}
			if answer, err := sidecar.storageMovedWithCopy(t.Context(), state, &own); err != nil || answer == nil || answer.State != StorageCopyAhead {
				t.Errorf("%s: the copy is gone with the storage: %+v %v", name, answer, err)
			}
		}()
	}
}

// Which entries of a log say that the storage was at another device.
func TestEntriesThatNameAnotherHolder(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	log := world.net
	other := log.device("another holder", log.ownerMemberId)
	log.admitDevice(log.owner, other, 0)
	before := len(log.entries)
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(other))
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: log.header(), SidecarId: world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	for i, entry := range log.entries {
		if names := storageEntryNamesAnother(entry, world.holder.sidecarId); names != (i == before) {
			t.Errorf("entry %d of %d names another device: %t", i+1, len(log.entries), names)
		}
	}
	if !storageEntryNamesAnother([]byte("no entry"), world.holder.sidecarId) {
		t.Error("what doesn't parse was taken for an entry of nobody's")
	}
}

// Who had the storage at a copy's end: whoever was named last until then, else the source of the storage's own move to our
// servers, and nobody where neither is kept here.
func TestTheHolderAtACopysEnd(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	log, holderId := world.net, world.holder.sidecarId
	other := log.device("another holder", log.ownerMemberId)
	log.admitDevice(log.owner, other, 0)
	first := uint64(len(log.entries))
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(other))
	second := uint64(len(log.entries))
	before := log.log.State()
	for _, device := range []testConfigDevice{other, world.holder} {
		log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.hostedIndexerSet(device, false))
	}
	for name, test := range map[string]struct {
		state   *ConfigState
		entries [][]byte
		through uint64
		want    *Id
	}{
		"before another was named":       {state: before, entries: log.entries, through: first, want: &holderId},
		"after another was named":        {state: before, entries: log.entries, through: second, want: &other.sidecarId},
		"by the move's entry alone":      {state: before, entries: log.entries[second:], through: second, want: &other.sidecarId},
		"by the move as it stands alone": {state: log.log.State(), through: second, want: &other.sidecarId},
		"by nothing that is kept":        {state: before, through: second},
	} {
		got, err := storageEntriesHolder(test.state, test.entries, test.through)
		if err != nil || (got == nil) != (test.want == nil) || got != nil && *got != *test.want {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
}
