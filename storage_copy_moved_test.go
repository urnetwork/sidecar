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
		t.Log(name)
		func() {
			take := newStorageTakeTestCopy(t, true)
			sidecar, holderId := take.device.sidecar, take.world.holder.sidecarId
			own := *take.record().Own
			own.HolderId = &holderId
			copied, err := sidecar.openOwnStorageCopy(t.Context(), &own)
			if err != nil {
				t.Fatal(err)
			}
			test.change(&own, copied)
			if err := copied.Close(); err != nil {
				t.Fatal(err)
			}
			state, err := sidecar.verifiedConfigState()
			if err != nil {
				t.Fatal(err)
			}
			answer, err := sidecar.storageMovedWithCopy(t.Context(), state, &own)
			if err != nil || (answer != nil) != test.stays || answer != nil && (answer.State != StorageCopyAhead || answer.CurrentAtMs == 0) {
				t.Fatalf("%+v %v", answer, err)
			}
			if err := sidecar.removeMovedStorageCopy(t.Context(), &own); err != nil {
				t.Fatal(err)
			}
			if copied, err = sidecar.openOwnStorageCopy(t.Context(), &own); err != nil {
				t.Fatal(err)
			}
			defer copied.Close()
			if state, err := copied.state(t.Context()); err != nil || state != nil {
				t.Errorf("the deleted copy: %+v %v", state, err)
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
