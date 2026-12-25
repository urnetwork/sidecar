//go:build !sidecar_http && !ios_extension

// record_evs_merge.go on the evs world of record_evs_test.go, beside the conformance suite's merge cases: the waiting
// deposits as this device's own files, and how a merge stream is found.

package sidecar_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A vault of the evs world, the device that merges into it and one that reads it.
type recordEvsMergeWorld struct {
	*recordEvsWorld
	repoId      sidecar.Id
	driverId    sidecar.Id
	readerId    sidecar.Id
	migrationId sidecar.Id
}

func newRecordEvsMergeWorld(t *testing.T) *recordEvsMergeWorld {
	t.Helper()
	world := &recordEvsMergeWorld{recordEvsWorld: newRecordEvsWorld(t), driverId: sidecar.NewId(), readerId: sidecar.NewId(), migrationId: sidecar.NewId()}
	var err error
	if world.repoId, err = world.NewRepo(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := world.Grant(world.repoId, world.driverId, sidecartest.RecordStreamsScope{Read: true, Write: true, Admin: true}); err != nil {
		t.Fatal(err)
	}
	if err := world.Grant(world.repoId, world.readerId, sidecartest.RecordStreamsScope{Read: true}); err != nil {
		t.Fatal(err)
	}
	return world
}

// A new life of a device over store, its client's own files gone.
func (self *recordEvsMergeWorld) start(sidecarId sidecar.Id, store sidecar.SidecarStore) *sidecar.RecordEvsStreams {
	client := self.newClient(sidecarId, sidecartest.NewFakeStore().Root())
	// a device that only reads a vault leaves a receipt first
	client.SetReceiptDepositor(func(context.Context, sidecar.Id, sidecar.Id, [][]byte) error { return nil })
	return self.streamsOn(sidecarId, client, store)
}

// The merge streams as streams lists them.
func (self *recordEvsMergeWorld) listed(streams *sidecar.RecordEvsStreams) []*sidecar.RecordMergeHead {
	self.t.Helper()
	heads, err := streams.MergedStreams(self.t.Context(), self.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	return heads
}

// Pushes one entry at path to the driver's merge stream.
func (self *recordEvsMergeWorld) push(driver *sidecar.RecordEvsStreams, path string) {
	self.t.Helper()
	if _, err := driver.AppendMerged(self.t.Context(), self.repoId, self.migrationId, recordEvsWorldPush(self.recordEvsWorld, self.driverId, path)); err != nil {
		self.t.Fatal(err)
	}
}

// The waiting deposits are sealed files of the device's own: nothing of them reaches evs, no other device has them, and
// a restart finds them in their order.
func TestRecordEvsMergeDepositsAreThisDevicesAndOutliveARestart(t *testing.T) {
	ctx := t.Context()
	world := newRecordEvsMergeWorld(t)
	store := sidecartest.NewFakeStore().Root()
	driver := world.start(world.driverId, store)
	sentCount := len(world.sent())
	depositIds, batches := []sidecar.Id{}, [][]byte{[]byte("the first batch"), []byte("the second batch")}
	for _, batch := range batches {
		deposit := &sidecar.RecordStreamDeposit{
			PushId: sidecar.NewEvsPushId(), DepositorSidecarId: world.driverId, DepositId: sidecar.NewId(), Batch: sidecar.BlobOf(batch), AuthPin: world.Pin(),
		}
		first, err := driver.MergeDeposit(ctx, world.repoId, world.migrationId, deposit)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := driver.MergeDeposit(ctx, world.repoId, world.migrationId, deposit); err != nil || again.Version != first.Version {
			t.Fatalf("the same deposit again: %+v, %v", again, err)
		}
		depositIds = append(depositIds, deposit.DepositId)
	}
	if count := len(world.sent()); count != sentCount {
		t.Fatalf("the deposits took %d requests", count-sentCount)
	}
	reader := world.start(world.readerId, sidecartest.NewFakeStore().Root())
	if heads, err := reader.MergeRefs(ctx, world.repoId); err != nil || len(heads) != 0 {
		t.Fatalf("another device lists %d merge refs, %v", len(heads), err)
	}

	driver = world.start(world.driverId, store)
	if heads, err := driver.MergeRefs(ctx, world.repoId); err != nil || len(heads) != 1 || heads[0].MigrationId != world.migrationId || heads[0].Version != 2 {
		t.Fatalf("after a restart: %+v, %v", heads, err)
	}
	waiting := func() [][]byte {
		t.Helper()
		found := [][]byte{}
		err := driver.ReadMergeDeposits(ctx, world.repoId, world.driverId, world.migrationId, func(deposit *sidecar.RecordStreamDepositVersion) error {
			batch, err := sidecar.RecordStreamBytes(deposit.Batch)
			found = append(found, bytes.Clone(batch))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	if found := waiting(); !slices.EqualFunc(found, batches, bytes.Equal) {
		t.Fatalf("after a restart %q wait", found)
	}
	consume := &sidecar.RecordStreamConsume{PushId: sidecar.NewEvsPushId(), DepositorSidecarId: world.driverId, DepositIds: depositIds}
	if _, err := driver.ConsumeMerge(ctx, world.repoId, world.migrationId, consume); err != nil {
		t.Fatal(err)
	}
	if found := waiting(); len(found) != 0 {
		t.Fatalf("%d deposits wait after their CONSUME", len(found))
	}
	_, err := driver.ConsumeMerge(ctx, world.repoId, world.migrationId, consume)
	if code, ok := sidecar.RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT {
		t.Fatalf("a second CONSUME: %v", err)
	}
}

// A closed stream tells its migration itself, to a device that no merge entry tells it, and takes no push any more.
func TestRecordEvsMergeStreamIsFoundByItsClose(t *testing.T) {
	ctx := t.Context()
	world := newRecordEvsMergeWorld(t)
	driver := world.start(world.driverId, sidecartest.NewFakeStore().Root())
	world.push(driver, "e/0/0/1")
	world.push(driver, "e/0/0/2")
	heads := world.listed(driver)
	if len(heads) != 1 || heads[0].Version != 2 || heads[0].Moved != nil {
		t.Fatalf("the open stream: %+v", heads)
	}
	open := heads[0]
	moved, err := sidecar.SignEvsMoved(world.signer(world.driverId).Sign, &sidecar.EvsMovedArgs{
		RepoId: world.repoId, RefId: open.RefId, Version: open.Version, Chain: [32]byte(open.Chain),
		MigrationId: world.migrationId, SourceGenesisSha256: bytes.Repeat([]byte{0x47}, 32), Auth: world.Pin(),
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{sidecartest.NewFakeGkmSigner().PublicKey()}
	if err := driver.CloseMerged(ctx, world.repoId, world.migrationId, moved, keys); err != nil {
		t.Fatal(err)
	}

	// both on stores that never held anything of the merge
	driver = world.start(world.driverId, sidecartest.NewFakeStore().Root())
	for _, streams := range []*sidecar.RecordEvsStreams{driver, world.start(world.readerId, sidecartest.NewFakeStore().Root())} {
		heads := world.listed(streams)
		if len(heads) != 1 || heads[0].SidecarId != world.driverId || heads[0].MigrationId != world.migrationId || heads[0].RefId != open.RefId {
			t.Fatalf("the closed stream: %+v", heads)
		}
		if heads[0].Version != open.Version || !bytes.Equal(heads[0].Chain, open.Chain) || !bytes.Equal(heads[0].Moved, moved) ||
			!slices.EqualFunc(heads[0].WriterKeys, keys, bytes.Equal) {
			t.Fatalf("the closed stream's head: %+v", heads[0])
		}
		versions, err := streams.ReadMerged(ctx, world.repoId, world.driverId, world.migrationId, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(versions) != 2 || !bytes.Equal(versions[1].Chain, open.Chain) {
			t.Fatalf("the closed stream read %d versions", len(versions))
		}
		sidecar.CloseRecordStreamVersions(versions)
	}
	_, err = driver.AppendMerged(ctx, world.repoId, world.migrationId, recordEvsWorldPush(world.recordEvsWorld, world.driverId, "e/0/0/3"))
	if code, ok := sidecar.RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE {
		t.Fatalf("a push after the close: %v", err)
	}
}

// An open stream is its ingester's to see, after a restart too, and right after a listing that is older than its first
// push. Nobody else is told of it.
func TestRecordEvsOpenMergeStreamIsListedForItsIngesterAlone(t *testing.T) {
	ctx := t.Context()
	world := newRecordEvsMergeWorld(t)
	store := sidecartest.NewFakeStore().Root()
	driver := world.start(world.driverId, store)
	if _, err := driver.Streams(ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.push(driver, "e/0/0/1")
	for _, life := range []string{"the first life", "a restart"} {
		heads := world.listed(driver)
		if len(heads) != 1 || heads[0].MigrationId != world.migrationId || heads[0].Version != 1 || heads[0].Moved != nil {
			t.Fatalf("%s: %+v", life, heads)
		}
		driver = world.start(world.driverId, store)
	}
	if heads := world.listed(world.start(world.readerId, sidecartest.NewFakeStore().Root())); len(heads) != 0 {
		t.Fatalf("another device lists %+v", heads)
	}
}
