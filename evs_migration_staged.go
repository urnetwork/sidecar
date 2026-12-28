//go:build !ios_extension

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
)

// The staged segments (§11.7's staged row) that the mirror holds, in the order in which they came: a numbered row for
// each, so that they are walked without a directory's list, and a mark by id. The pending row repairs a process loss
// between those writes, as the slots' does (evsMigrationSlots).
type evsMigrationStaged struct {
	store SidecarStore
	count uint64
}

const evsMigrationStagedCountKey = "replay/staged-count"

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
		if err := staged.finishAppend(segmentId); err != nil {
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
func (self *evsMigrationStaged) finishAppend(segmentId [sha256.Size]byte) error {
	if err := aclPrefixWriteStoreFile(self.store, evsMigrationStagedName(segmentId[:]), []byte{1}); err != nil {
		return err
	}
	if err := evsMigrationWriteVersion(self.store, evsMigrationStagedCountKey, self.count+1); err != nil {
		return err
	}
	self.count++
	return nil
}

// Notes a staged segment that the mirror holds. One that is noted already stays where it is.
func (self *evsMigrationStaged) note(segmentId []byte) error {
	if len(segmentId) != sha256.Size {
		return ErrEvsMirrorObjectInvalid
	}
	noted, err := evsMigrationStagedNoted(self.store, segmentId)
	if err != nil || noted {
		return err
	}
	if err := aclPrefixWriteStoreFile(self.store, evsMigrationStagedOrderName(self.count+1), segmentId); err != nil {
		return err
	}
	return self.finishAppend([sha256.Size]byte(segmentId))
}

// Whether the segment is marked.
func evsMigrationStagedNoted(store SidecarStore, segmentId []byte) (bool, error) {
	var mark [1]byte
	found, err := evsMigrationReadRow(store, evsMigrationStagedName(segmentId), mark[:])
	return found && mark[0] == 1, err
}

// Whether a version that the mirror copied introduced segmentId as a staged segment, whose content the mirror holds. The
// source holds it in its push's record until evacuation, and lists nothing of it meanwhile.
func (self *EvsMirrorStore) migrationStaged(segmentId []byte) (bool, error) {
	return evsMigrationStagedNoted(self.store, segmentId)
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
