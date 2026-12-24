//go:build !ios_extension && !sidecar_http

// What a device's index host does for a file's DROP whose signer left the index as it was (repo_index.go, §11.14's drop
// row), over evs_index_drop_test.go's evs stand-in.

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The upkeep of a phone that no indexer serves takes out what a DROP left in the index: evs's table names the DROP, its
// lineage the file, whose name the index's own row gives, though the listed version alone is in it; a second look, and
// a table naming a version where no DROP stands, write nothing.
func TestIndexDropUpkeepTakesWhatADropLeft(t *testing.T) {
	writer, server, _, path := testIndexDropEvsWorld(t)
	before := testIndexDropEvsSlot(t, writer, path)
	dropped := testIndexDropEvsDrop(t, writer).Pushes[0]
	status := func(version uint64) *protocol.EvsDropStatus {
		return &protocol.EvsDropStatus{
			DropId: dropped.DropId.Bytes(), RefId: writer.world.refId.Bytes(), PushId: dropped.PushId.Bytes(), Version: version,
			NotBeforeMs: dropped.NotBefore.UnixMilli(), State: protocol.EvsDropState_EVS_DROP_PENDING,
		}
	}
	name := func(statuses ...*protocol.EvsDropStatus) {
		server.stateLock.Lock()
		defer server.stateLock.Unlock()
		server.drops = statuses
	}
	client := writer.test.client
	upkeep := NewRepoIndexForTest(t, client, client.args.Identity().SidecarId, writer.world.repoId, false)
	name(status(dropped.Version - 1))
	if err := upkeep.Upkeep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := testIndexDropEvsSlot(t, writer, path); after.file.version != before.file.version {
		t.Fatal("the slot moved for a version that is no DROP")
	}
	name(status(dropped.Version))
	if err := upkeep.Upkeep(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := testIndexDropEvsSlot(t, writer, path)
	if after.file.byteCount != before.file.byteCount || after.file.version == before.file.version || len(after.slot.entries) != 1 ||
		after.slot.entries[0].key != testIndexDropEvsKey(t, writer, "b.txt") {
		t.Fatalf("the slot after the upkeep: %d B at %d, %d entries", after.file.byteCount, after.file.version, len(after.slot.entries))
	}
	if err := upkeep.Upkeep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if again := testIndexDropEvsSlot(t, writer, path); again.file.version != after.file.version {
		t.Fatal("a second look wrote the slot again")
	}
}
