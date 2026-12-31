//go:build !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// The staged segments (§11.7's staged row) that the source's pushes introduced, in the order in which they came: a numbered
// row for each, so that they are walked without a directory's list, and a mark by id, which says whether the mirror holds
// it. The pending row repairs a process loss between those writes, as the slots' does (evsMigrationSlots).
type evsMigrationStaged struct {
	store SidecarStore
	count uint64
}

const evsMigrationStagedCountKey = "replay/staged-count"

// A staged segment's mark.
const (
	evsMigrationStagedHeld byte = 1
	// the source served nothing of it, or a version's note was cut short, which comes again
	evsMigrationStagedNamed byte = 2
)

// Opens the sealed order, and completes an entry that an interrupted append left pending.
func openEvsMigrationStaged(store SidecarStore) (*evsMigrationStaged, error) {
	count, err := evsMigrationReadVersion(store, evsMigrationStagedCountKey)
	if err != nil {
		return nil, err
	}
	staged := &evsMigrationStaged{store: store, count: count}
	segmentId, found, err := staged.numbered(count + 1)
	if err != nil {
		return nil, err
	}
	if found {
		mark, err := evsMigrationStagedMark(store, segmentId[:])
		if err == nil {
			err = staged.finishAppend(segmentId, max(mark, evsMigrationStagedNamed))
		}
		if err != nil {
			return nil, err
		}
	}
	return staged, nil
}

// The sealed row of a position in the order.
func evsMigrationStagedOrderName(number uint64) string {
	return "replay/staged-order/" + evsMirrorNumber(number)
}

// The sealed mark of a staged segment.
func evsMigrationStagedName(segmentId []byte) string {
	return "replay/staged-index/" + hex.EncodeToString(segmentId)
}

// Reads the segment at a position, from 1. The boolean says whether there is one.
func (self *evsMigrationStaged) numbered(number uint64) ([sha256.Size]byte, bool, error) {
	var segmentId [sha256.Size]byte
	found, err := evsMigrationReadRow(self.store, evsMigrationStagedOrderName(number), segmentId[:])
	return segmentId, found, err
}

// Marks the segment and counts its row.
func (self *evsMigrationStaged) finishAppend(segmentId [sha256.Size]byte, mark byte) error {
	if err := aclPrefixWriteStoreFile(self.store, evsMigrationStagedName(segmentId[:]), []byte{mark}); err != nil {
		return err
	}
	if err := evsMigrationWriteVersion(self.store, evsMigrationStagedCountKey, self.count+1); err != nil {
		return err
	}
	self.count++
	return nil
}

// Notes a staged segment, and whether the mirror holds it. One that is noted already stays where it is, and stays held.
func (self *evsMigrationStaged) note(segmentId []byte, held bool) error {
	if len(segmentId) != sha256.Size {
		return ErrEvsMirrorObjectInvalid
	}
	noted, err := evsMigrationStagedMark(self.store, segmentId)
	if err != nil || noted == evsMigrationStagedHeld || noted != 0 && !held {
		return err
	}
	if noted != 0 {
		return aclPrefixWriteStoreFile(self.store, evsMigrationStagedName(segmentId), []byte{evsMigrationStagedHeld})
	}
	if err := aclPrefixWriteStoreFile(self.store, evsMigrationStagedOrderName(self.count+1), segmentId); err != nil {
		return err
	}
	mark := evsMigrationStagedNamed
	if held {
		mark = evsMigrationStagedHeld
	}
	return self.finishAppend([sha256.Size]byte(segmentId), mark)
}

// Visits each staged segment, held or not, in the order in which they came.
func (self *evsMigrationStaged) each(ctx context.Context, visit func(segmentId [sha256.Size]byte) error) error {
	for number := uint64(1); number <= self.count; number++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		segmentId, found, err := self.numbered(number)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: the staged segments' index stopped at %d", ErrSidecarStoreFailed, number)
		}
		if err := visit(segmentId); err != nil {
			return err
		}
	}
	return nil
}

// The segment's mark, 0 for none.
func evsMigrationStagedMark(store SidecarStore, segmentId []byte) (byte, error) {
	var mark [1]byte
	_, err := evsMigrationReadRow(store, evsMigrationStagedName(segmentId), mark[:])
	return mark[0], err
}

// Whether a version that the mirror copied introduced segmentId as a staged segment, whose content the mirror holds. The
// source holds it in its push's record until evacuation, and lists nothing of it meanwhile.
func (self *EvsMirrorStore) migrationStaged(segmentId []byte) (bool, error) {
	mark, err := evsMigrationStagedMark(self.store, segmentId)
	return mark == evsMigrationStagedHeld, err
}

// Whether a copy has to hold segmentId because it was staged: the mirror holds it, and no later version replaced it.
func (self *EvsMirrorStore) migrationStagedStands(segmentId []byte) (bool, error) {
	staged, err := self.migrationStaged(segmentId)
	if err != nil || !staged {
		return false, err
	}
	replaced, err := self.migrationReplaced(EvsMirrorSegmentKey(segmentId))
	return !replaced, err
}
