//go:build !sidecar_http && !ios_extension

// record_evs_merge.go on the evs world of record_evs_test.go, beside the conformance suite's merge cases: the waiting
// deposits as this device's own files, how a merge stream is found, a push of headers alone, which has no key slot, a
// push after the close, and another admin's vouch for a closed stream, over a rotation of the repo's key and a restart.
// Synthetic values only.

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

// A vault, its merge's driver, an admin of it, and one of its other writers, which reads the merge stream.
type recordEvsMergeTest struct {
	t           *testing.T
	world       *recordEvsWorld
	repoId      sidecar.Id
	driverId    sidecar.Id
	readerId    sidecar.Id
	migrationId sidecar.Id
	// the driver's evs client and its binding's store, which a second binding opens
	client *sidecar.EvsClient
	store  sidecar.SidecarStore
}

// A record's repo granted to a driver, which administers it, and to a reader; the driver's client over it.
func newRecordEvsMergeTest(t *testing.T) *recordEvsMergeTest {
	t.Helper()
	world := newRecordEvsWorld(t)
	repoId, err := world.NewRepo(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	test := &recordEvsMergeTest{
		t: t, world: world, repoId: repoId, driverId: sidecar.NewId(), readerId: sidecar.NewId(), migrationId: sidecar.NewId(),
		store: sidecartest.NewFakeStore().Root(),
	}
	for sidecarId, admin := range map[sidecar.Id]bool{test.driverId: true, test.readerId: false} {
		if err := world.Grant(repoId, sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Admin: admin}); err != nil {
			t.Fatal(err)
		}
	}
	test.client = world.newClient(test.driverId, sidecartest.NewFakeStore().Root())
	return test
}

// A binding of the driver's over its client and store, as a restart makes one.
func (self *recordEvsMergeTest) driver() *sidecar.RecordEvsStreams {
	return self.world.streamsOn(self.driverId, self.client, self.store)
}

// Pushes entries at paths to the driver's merge stream, keyed or each a header alone.
func (self *recordEvsMergeTest) push(driver *sidecar.RecordEvsStreams, keyed bool, paths ...string) error {
	push := recordEvsWorldPush(self.world, self.driverId, paths...)
	if !keyed {
		// as the merge's ingest sends one: a slot id drawn and no row
		push.SlotRows = nil
	}
	_, err := driver.AppendMerged(self.t.Context(), self.repoId, self.migrationId, push)
	return err
}

// The driver's merge stream as its own binding lists it while it is open.
func (self *recordEvsMergeTest) open(driver *sidecar.RecordEvsStreams) *sidecar.RecordMergeHead {
	self.t.Helper()
	heads, err := driver.MergedStreams(self.t.Context(), self.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	if len(heads) != 1 || heads[0].SidecarId != self.driverId || heads[0].MigrationId != self.migrationId || heads[0].Moved != nil {
		self.t.Fatalf("the driver's merge streams read %+v", heads)
	}
	return heads[0]
}

// The one merge stream a binding of the reader's finds, by its close.
func (self *recordEvsMergeTest) head() *sidecar.RecordMergeHead {
	self.t.Helper()
	heads, err := self.world.For(self.readerId).(sidecar.RecordMergeStreams).MergedStreams(self.t.Context(), self.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	if len(heads) != 1 || heads[0].SidecarId != self.driverId || heads[0].MigrationId != self.migrationId {
		self.t.Fatalf("the merge streams read %+v", heads)
	}
	return heads[0]
}

// Closes the driver's merge stream at head, with the EvsMoved it signed.
func (self *recordEvsMergeTest) close(driver *sidecar.RecordEvsStreams, head *sidecar.RecordMergeHead) []byte {
	self.t.Helper()
	moved := self.moved(self.driverId, head)
	if err := driver.CloseMerged(self.t.Context(), self.repoId, self.migrationId, moved, nil); err != nil {
		self.t.Fatalf("the close: %v", err)
	}
	return moved
}

// The EvsMoved a sidecar signs of the merge stream at head.
func (self *recordEvsMergeTest) moved(signerId sidecar.Id, head *sidecar.RecordMergeHead) []byte {
	self.t.Helper()
	signer := func() *sidecartest.FakeGkmSigner {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		return self.world.signerWithLock(signerId)
	}()
	moved, err := sidecar.SignEvsMoved(signer.Sign, &sidecar.EvsMovedArgs{
		RepoId: self.repoId, RefId: head.RefId, Version: head.Version, Chain: [32]byte(head.Chain),
		MigrationId: self.migrationId, SourceGenesisSha256: bytes.Repeat([]byte{0x47}, 32),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return moved
}

// Headers alone go with no slot, beside keyed entries, and a reader that opens the repo after its key rotated still
// finds the stream, by its close, and reads it whole to there.
func TestRecordEvsMergeStreamKeepsHeadersAcrossARotation(t *testing.T) {
	test := newRecordEvsMergeTest(t)
	driver := test.driver()
	if err := test.push(driver, false, "e/0/0/1", "e/0/0/2"); err != nil {
		t.Fatalf("a push of headers alone: %v", err)
	}
	// a holder's removal, and the rotation the next push makes
	test.world.SetGateClosed(test.repoId, true)
	test.world.SetGateClosed(test.repoId, false)
	if err := test.push(driver, true, "e/0/0/3"); err != nil {
		t.Fatalf("a push after the rotation: %v", err)
	}
	head := test.open(driver)
	if head.Version != 2 {
		t.Fatalf("the open merge stream reads %+v", head)
	}
	moved := test.close(driver, head)
	closed := test.head()
	if closed.Version != head.Version || !bytes.Equal(closed.Chain, head.Chain) || !bytes.Equal(closed.Moved, moved) {
		t.Fatalf("the closed merge stream reads %+v", closed)
	}
	versions, err := test.world.For(test.readerId).(sidecar.RecordMergeStreams).ReadMerged(t.Context(), test.repoId, test.driverId, test.migrationId, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	if len(versions) != 2 || len(versions[0].Entries) != 2 || len(versions[1].Entries) != 1 ||
		versions[0].SlotId != (sidecar.Id{}) || versions[1].SlotId == (sidecar.Id{}) {
		t.Fatalf("the merge stream's versions read %+v", versions)
	}
	if streams, err := test.world.For(test.readerId).Streams(t.Context(), test.repoId); err != nil || len(streams) != 0 {
		t.Fatalf("the merge stream among the streams: %+v, %v", streams, err)
	}
}

// A push by a binding that read the stream open before another closed it changes nothing for a reader: the head stays the
// one the EvsMoved names, and what came past the close is never read.
func TestRecordEvsMergeStreamEndsAtItsClose(t *testing.T) {
	test := newRecordEvsMergeTest(t)
	stale := test.driver()
	if err := test.push(stale, true, "e/0/0/1"); err != nil {
		t.Fatal(err)
	}
	head := test.open(stale)
	moved := test.close(test.driver(), head)
	if err := test.push(stale, true, "e/0/0/2"); err != nil {
		t.Fatalf("a push by a binding that has not read the close: %v", err)
	}
	past := test.head()
	if past.Version != head.Version || !bytes.Equal(past.Chain, head.Chain) || !bytes.Equal(past.Moved, moved) {
		t.Fatalf("a merge stream pushed past its close reads %+v", past)
	}
	versions, err := test.world.For(test.readerId).(sidecar.RecordMergeStreams).ReadMerged(t.Context(), test.repoId, test.driverId, test.migrationId, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	if len(versions) != 1 || len(versions[0].Entries) != 1 {
		t.Fatalf("a merge stream pushed past its close gives %+v", versions)
	}
}

// Another admin's vouch is a ref of its own: the stream it is for reads as it did, a reader that opens the repo after its
// key rotated finds it, and the binding a restart makes knows the one that stands and files no second.
func TestRecordEvsMergeVouchStandsBesideItsStream(t *testing.T) {
	test := newRecordEvsMergeTest(t)
	driver := test.driver()
	if err := test.push(driver, true, "e/0/0/1"); err != nil {
		t.Fatal(err)
	}
	moved := test.close(driver, test.open(driver))
	closed := test.head()
	if len(closed.Vouches) != 0 {
		t.Fatalf("a stream nobody vouched for reads %+v", closed)
	}
	adminId := sidecar.NewId()
	if err := test.world.Grant(test.repoId, adminId, sidecartest.RecordStreamsScope{Read: true, Write: true, Admin: true}); err != nil {
		t.Fatal(err)
	}
	client, store := test.world.newClient(adminId, sidecartest.NewFakeStore().Root()), sidecartest.NewFakeStore().Root()
	vouch := test.moved(adminId, closed)
	if err := test.world.streamsOn(adminId, client, store).VouchMerged(t.Context(), test.repoId, test.driverId, test.migrationId, vouch); err != nil {
		t.Fatalf("the vouch: %v", err)
	}
	test.world.SetGateClosed(test.repoId, true)
	test.world.SetGateClosed(test.repoId, false)
	if err := test.world.streamsOn(adminId, client, store).VouchMerged(t.Context(), test.repoId, test.driverId, test.migrationId, test.moved(adminId, closed)); err != nil {
		t.Fatalf("the vouch again after a restart: %v", err)
	}
	vouched := test.head()
	if vouched.Version != closed.Version || !bytes.Equal(vouched.Chain, closed.Chain) || !bytes.Equal(vouched.Moved, moved) ||
		len(vouched.Vouches) != 1 || !bytes.Equal(vouched.Vouches[0], vouch) {
		t.Fatalf("the merge stream reads %+v with its vouch", vouched)
	}
	reader := test.world.For(test.readerId)
	versions, err := reader.(sidecar.RecordMergeStreams).ReadMerged(t.Context(), test.repoId, test.driverId, test.migrationId, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sidecar.CloseRecordStreamVersions(versions)
	if len(versions) != 1 || len(versions[0].Entries) != 1 {
		t.Fatalf("the merge stream's versions read %+v", versions)
	}
	if streams, err := reader.Streams(t.Context(), test.repoId); err != nil || len(streams) != 0 {
		t.Fatalf("the vouch among the streams: %+v, %v", streams, err)
	}
}

// The merge ref is the driver's own: its deposits stand in its store for the run after a restart, and no other device
// lists or reads them.
func TestRecordEvsMergeRefOutlivesARestart(t *testing.T) {
	test := newRecordEvsMergeTest(t)
	ctx := t.Context()
	deposit := &sidecar.RecordStreamDeposit{
		PushId: sidecar.NewEvsPushId(), DepositorSidecarId: test.driverId, DepositId: sidecar.NewId(),
		Batch: sidecar.BlobOf(bytes.Repeat([]byte{0x5a}, 4096)), AuthPin: test.world.Pin(),
	}
	first, err := test.driver().MergeDeposit(ctx, test.repoId, test.migrationId, deposit)
	if err != nil {
		t.Fatal(err)
	}
	driver := test.driver()
	again, err := driver.MergeDeposit(ctx, test.repoId, test.migrationId, deposit)
	if err != nil || again.Version != first.Version || again.TimeMillis != first.TimeMillis {
		t.Fatalf("the same deposit after a restart: %+v, %v", again, err)
	}
	read := func(streams sidecar.RecordMergeStreams) int {
		t.Helper()
		count := 0
		err := streams.ReadMergeDeposits(ctx, test.repoId, test.driverId, test.migrationId, func(held *sidecar.RecordStreamDepositVersion) error {
			batch, err := sidecar.RecordStreamBytes(held.Batch)
			if err != nil {
				return err
			}
			if held.DepositId != deposit.DepositId || held.AuthPin.GetVersion() != deposit.AuthPin.GetVersion() || !bytes.Equal(batch, bytes.Repeat([]byte{0x5a}, 4096)) {
				t.Errorf("the deposit reads %+v", held)
			}
			count += 1
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return count
	}
	reader := test.world.For(test.readerId).(sidecar.RecordMergeStreams)
	if read(driver) != 1 || read(reader) != 0 {
		t.Fatal("the deposit does not stand for the driver alone")
	}
	if refs, err := reader.MergeRefs(ctx, test.repoId); err != nil || len(refs) != 0 {
		t.Fatalf("another device lists %+v, %v", refs, err)
	}
	consume := &sidecar.RecordStreamConsume{PushId: sidecar.NewEvsPushId(), DepositorSidecarId: test.driverId, DepositIds: []sidecar.Id{deposit.DepositId}}
	if _, err := driver.ConsumeMerge(ctx, test.repoId, test.migrationId, consume); err != nil {
		t.Fatal(err)
	}
	if refs, err := driver.MergeRefs(ctx, test.repoId); err != nil || len(refs) != 0 || read(driver) != 0 {
		t.Fatalf("a consumed deposit stands: %+v, %v", refs, err)
	}
}
