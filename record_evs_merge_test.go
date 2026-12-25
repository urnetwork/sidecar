//go:build !sidecar_http && !ios_extension

// record_evs_merge.go's merge streams over the evs engine (§11.12's vault row, §11.13.1's boundary row): what
// RunRecordStreamsSuite's merge cases do not hold a binding to. A push of headers alone, which has no key slot; a
// stream found by its name after the repo's key rotated; a push after the close, which readers refuse; and a merge
// ref kept in the driver's own store across a restart. And another admin's vouch for a closed stream, over a rotation and
// a restart. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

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

// The one merge stream a binding of the reader's finds.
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
	if err := driver.CloseMerged(self.t.Context(), self.repoId, self.migrationId, moved); err != nil {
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
// finds the stream by the name its first push sealed, and reads it whole to its close.
func TestRecordEvsMergeStreamKeepsHeadersAndItsNameAcrossARotation(t *testing.T) {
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
	head := test.head()
	if head.Version != 2 || head.Moved != nil {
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

// A binding that read the stream open and pushes past its close moves the head its readers are told past the one the
// EvsMoved names, which they refuse.
func TestRecordEvsMergeStreamShowsAPushPastItsClose(t *testing.T) {
	test := newRecordEvsMergeTest(t)
	stale := test.driver()
	if err := test.push(stale, true, "e/0/0/1"); err != nil {
		t.Fatal(err)
	}
	head := test.head()
	moved := test.close(test.driver(), head)
	if err := test.push(stale, true, "e/0/0/2"); err != nil {
		t.Fatalf("a push by a binding that has not read the close: %v", err)
	}
	past := test.head()
	if past.Version != 3 || bytes.Equal(past.Chain, head.Chain) || !bytes.Equal(past.Moved, moved) {
		t.Fatalf("a merge stream pushed past its close reads %+v", past)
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
	moved := test.close(driver, test.head())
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
