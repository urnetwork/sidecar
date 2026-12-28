//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A full copy that has what the network's storage doesn't goes only by its person's yes (storage_copy_delete.go).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network uses another storage than the one the copy is of, with nothing brought along: the copy's Genesis is another.
func (self *storageTakeTestCopy) becomesAnotherStorages() {
	self.t.Helper()
	other, sidecar := sha256.Sum256([]byte("another storage")), self.device.sidecar
	copied, err := sidecar.openOwnStorageCopy(self.t.Context(), self.record().Own)
	if err != nil {
		self.t.Fatal(err)
	}
	state, err := copied.state(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	state.GenesisSha256 = other[:]
	if err := errors.Join(copied.writeState(self.t.Context(), state), copied.Close()); err != nil {
		self.t.Fatal(err)
	}
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		record.Own.GenesisSha256 = bytes.Clone(other[:])
		return nil
	}); err != nil {
		self.t.Fatal(err)
	}
}

// The state of the copy in directory, nil for no copy there.
func (self *storageTakeTestCopy) copyIn(directory []byte) *storageCopyState {
	self.t.Helper()
	copied, err := self.device.sidecar.openOwnStorageCopy(self.t.Context(), &storageCopyOwn{Directory: directory})
	if err != nil {
		self.t.Fatal(err)
	}
	defer copied.Close()
	state, err := copied.state(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return state
}

// The page's row of the copy's device.
func (self *storageTakeTestCopy) row() *StorageCopy {
	self.t.Helper()
	page, err := self.device.sidecar.StorageCopies(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	for _, row := range page.Copies {
		if row.SidecarId == self.keeper.sidecarId {
			return row
		}
	}
	self.t.Fatalf("the page has no row of the copy: %+v", page)
	return nil
}

func TestACopyOfAnotherStorageGoesOnlyByAPersonsYes(t *testing.T) {
	for name, designated := range map[string]bool{"its device is named for a copy": true, "nobody names it": false} {
		take := newStorageTakeTestCopy(t, true)
		sidecar, keeperId, ctx := take.device.sidecar, take.keeper.sidecarId, t.Context()
		sidecar.storageCopies().ask = func(context.Context, Id, *storageCopyAsk) (*storageCopyAnswer, error) {
			return nil, errors.New("away")
		}
		if !designated {
			take.designate()
		}
		directory := bytes.Clone(take.record().Own.Directory)
		remove := func(sidecarId Id) error {
			return sidecar.ActOnStorageCopies(ctx, &StorageCopiesAct{Act: StorageCopiesActDelete, SidecarId: &sidecarId}, SidecarActConfirmed, nil)
		}
		// one that isn't ahead goes by no such yes
		if err := remove(keeperId); !errors.Is(err, errStorageCopyKept) {
			t.Fatalf("%s: a copy like any other: %v", name, err)
		}
		take.becomesAnotherStorages()
		for look := range 3 {
			sidecar.storageCopies().setDue(time.Time{}, 0)
			sidecar.keepStorageCopy(ctx)
			if own := take.record().Own; own == nil || !bytes.Equal(own.Directory, directory) || take.copyIn(directory) == nil {
				t.Fatalf("%s: look %d: the copy went: %+v", name, look, own)
			}
		}
		if row := take.row(); row.State != StorageCopyAhead || !row.CanDelete || row.CanTakeOver || row.CurrentAtMs == 0 {
			t.Fatalf("%s: its row: %+v", name, row)
		}
		// nobody deletes another device's, and an agent's yes is none
		if err := remove(take.world.net.owner.sidecarId); !errors.Is(err, errStorageCopyKept) {
			t.Errorf("%s: another device's copy: %v", name, err)
		}
		if err := sidecar.ActOnStorageCopies(ctx, &StorageCopiesAct{Act: StorageCopiesActDelete, SidecarId: &keeperId}, SidecarActMcp, nil); err == nil {
			t.Error(name + ": it went without a person's yes")
		}
		if take.copyIn(directory) == nil {
			t.Fatal(name + ": a refused yes deleted it")
		}
		if err := remove(keeperId); err != nil {
			t.Fatal(name+":", err)
		}
		if record := take.record(); record.Own != nil || len(record.Deleted) != 1 {
			t.Fatalf("%s: after the yes: %+v", name, record)
		}
		sidecar.keepStorageCopy(ctx)
		record := take.record()
		if len(record.Deleted) != 0 || take.copyIn(directory) != nil {
			t.Errorf("%s: the copy is still there: %+v", name, record)
		}
		// a device that is named for a copy begins one of the storage in use
		if (record.Own != nil) != designated || designated && (bytes.Equal(record.Own.Directory, directory) || !bytes.Equal(record.Own.GenesisSha256, storageJoinTestGenesis(take.world.net))) {
			t.Errorf("%s: the next copy: %+v", name, record.Own)
		}
	}
}

// Somebody who is no Owner any more has their copy's row and its yes: the holder shows its storage to an Owner's device alone, so
// nothing else would ever take the copy away.
func TestACopyOfNoOwnersIsItsPersonsToDelete(t *testing.T) {
	take := newStorageTakeTestCopyAt(t, false, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	sidecar, keeperId, directory := take.device.sidecar, take.keeper.sidecarId, bytes.Clone(take.record().Own.Directory)
	sidecar.keepStorageCopy(t.Context())
	if own := take.record().Own; own == nil || take.copyIn(directory) == nil {
		t.Fatalf("it went by itself: %+v", own)
	}
	status := &SidecarStorageState{}
	if sidecar.fillStorageCopiesStatus(status); !status.CopyStays {
		t.Errorf("nothing leads to its page: %+v", status)
	}
	if row := take.row(); row.State != StorageCopyAhead || !row.CanDelete || row.CanAdd || row.CanRemove || row.CanTakeOver {
		t.Fatalf("its row: %+v", row)
	}
	if err := sidecar.ActOnStorageCopies(t.Context(), &StorageCopiesAct{Act: StorageCopiesActDelete, SidecarId: &keeperId}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	sidecar.keepStorageCopy(t.Context())
	if record := take.record(); record.Own != nil || len(record.Deleted) != 0 || take.copyIn(directory) != nil {
		t.Errorf("after the yes: %+v", record)
	}
}

// The device that holds the network's storage by now shows its copy from before, which nothing else would name.
func TestTheHolderShowsItsCopyThatIsAhead(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
	sidecar, keeperId := take.device.sidecar, take.keeper.sidecarId
	tracker := sidecar.storeTracker()
	tracker.stateLock.Lock()
	tracker.inUse.HolderId = &keeperId
	tracker.stateLock.Unlock()
	take.designate()
	for _, ahead := range []bool{false, true} {
		answer := *take.answer
		if ahead {
			answer.State = StorageCopyAhead
		}
		sidecar.storageCopies().setOwn(&answer)
		page, err := sidecar.StorageCopies(t.Context())
		if err != nil || !page.HolderThis {
			t.Fatalf("%+v %v", page, err)
		}
		at := slices.IndexFunc(page.Copies, func(row *StorageCopy) bool { return row.SidecarId == keeperId })
		if ahead != (0 <= at) || ahead && (!page.Copies[at].CanDelete || page.Copies[at].CanAdd || page.Copies[at].CanTakeOver) {
			t.Errorf("ahead %t: %+v", ahead, page.Copies)
		}
	}
}

// What is about to take the storage's place is deleted by nobody.
func TestACopyThatTakesOverIsNotDeleted(t *testing.T) {
	thisId, otherId, own := NewId(), NewId(), &storageCopyOwn{}
	for name, test := range map[string]struct {
		record  *storageCopiesRecord
		deletes bool
	}{
		"a copy":                    {record: &storageCopiesRecord{Own: own}, deletes: true},
		"none":                      {record: &storageCopiesRecord{}, deletes: false},
		"its yes came":              {record: &storageCopiesRecord{Own: own, Take: &storageTake{Stage: storageTakeAsked}}, deletes: false},
		"its yes was refused":       {record: &storageCopiesRecord{Own: own, Take: &storageTake{Stage: storageTakeRefused}}, deletes: true},
		"its yes is on its way":     {record: &storageCopiesRecord{Own: own, Drive: &storageTakeDrive{CopyId: thisId, Stage: storageDriveAsked}}, deletes: false},
		"another one gets its yes":  {record: &storageCopiesRecord{Own: own, Drive: &storageTakeDrive{CopyId: otherId, Stage: storageDriveAsked}}, deletes: true},
		"it was asked and is ended": {record: &storageCopiesRecord{Own: own, Drive: &storageTakeDrive{CopyId: thisId, Stage: storageDriveDone}}, deletes: true},
	} {
		if deletes := test.record.deletesOwn(thisId); deletes != test.deletes {
			t.Errorf("%s: %t", name, deletes)
		}
	}
}

// Which repos of a copy a storage must have before the copy may be changed or deleted.
func TestWhichReposOfACopyCount(t *testing.T) {
	for name, test := range map[string]struct {
		row    *protocol.AclRepo
		stands bool
	}{
		"one that the log never heard of": {row: nil, stands: true},
		"one that stands":                 {row: &protocol.AclRepo{}, stands: true},
		"a deleted one":                   {row: &protocol.AclRepo{Deletion: &protocol.AclRepoDeletionRow{DeletedAt: 3}}, stands: false},
		"one that came back":              {row: &protocol.AclRepo{Deletion: &protocol.AclRepoDeletionRow{DeletedAt: 3, RestoredAt: 4}}, stands: true},
		"the listeners'":                  {row: &protocol.AclRepo{Kind: protocol.RepoKind_REPO_KIND_LISTENERS}, stands: false},
	} {
		if stands := storageCopyRepoRowStands(test.row); stands != test.stands {
			t.Errorf("%s: %t", name, stands)
		}
	}
	log := newStorageJoinTestWorld(t).net
	if !storageCopyRepoStands(log.statesAt[uint64(len(log.entries))], NewId()) {
		t.Error("a repo that the log never heard of counts for deleted")
	}
}
