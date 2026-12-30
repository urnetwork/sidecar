//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Advances a mirrored ref one complete version at a time. For format 2, all later records are held before checking
// a missing segment, so replacement is proved by committed changes, including across a replay page or restart.
func (self *EvsMirror) copyMigrationRef(ctx context.Context, log *evsMigrationLog, ref EvsMirrorRef, result *EvsMirrorSyncResult) error {
	held, _, err := self.store.Ref(log.refId)
	if err != nil {
		return err
	}
	var copied uint64
	if held != nil {
		copied = held.Version
		chain, err := log.chainAt(copied)
		if err != nil {
			return err
		}
		if ref.Version < copied || chain != held.Chain {
			return ErrEvsMirrorHeadLower
		}
	}
	head := &EvsVerifiedHead{RepoId: self.repoId, RefId: log.refId, Version: ref.Version}
	staged, err := openEvsMigrationStaged(self.store.store)
	if err != nil {
		return err
	}
	run := &evsMirrorRun{mirror: self, result: result, replayStaged: staged}
	if self.client.format2Reader() != nil {
		// also for a ref that is copied already, whose rows an earlier program may not have written
		if err := run.indexMigrationRecords(ctx, log, head); err != nil {
			return err
		}
	}
	for copied < head.Version {
		version := copied + 1
		if err := ctx.Err(); err != nil {
			return err
		}
		statement, err := log.checked(version)
		if err != nil {
			return err
		}
		if err := run.copyMigrationVersion(ctx, log, head, statement); err != nil {
			return err
		}
		if err := self.store.RaiseRef(&EvsMirrorRef{RefId: log.refId, Version: version, Chain: statement.Chain, MirroredAt: self.client.clock.Now()}); err != nil {
			return err
		}
		copied = version
		result.VersionCount++
	}
	return nil
}

// The newest checked change of a token path, by its SHA-256, is a point lookup, independent of a ref's or repository's
// size.
func evsMigrationLatestNameOf(pathSha256 [sha256.Size]byte) string {
	return "latest/" + hex.EncodeToString(pathSha256[:])
}

// The newest checked removal of a token path, by its SHA-256.
func evsMigrationRemovedNameOf(pathSha256 [sha256.Size]byte) string {
	return "removed/" + hex.EncodeToString(pathSha256[:])
}

// The SHA-256 of the token path of the directory above one, by that one's own.
func evsMigrationAboveNameOf(pathSha256 [sha256.Size]byte) string {
	return "above/" + hex.EncodeToString(pathSha256[:])
}

// Writes which directories hold a versionless version's path, from the root down, so a path with a row has those of all
// above it.
func (self *evsMigrationLog) noteAbove(path string) error {
	above, ok := evsPathAbove(path)
	if !ok {
		return nil
	}
	name := self.name(evsMigrationAboveNameOf(sha256.Sum256([]byte(path))))
	var row [sha256.Size]byte
	if found, err := evsMigrationReadRow(self.store, name, row[:]); err != nil || found {
		return err
	}
	if err := self.noteAbove(above); err != nil {
		return err
	}
	row = sha256.Sum256([]byte(above))
	return aclPrefixWriteStoreFile(self.store, name, row[:])
}

// Where a path epoch took a token path that a versionless version wrote, by its SHA-256.
func evsMigrationMovedNameOf(pathSha256 [sha256.Size]byte) string {
	return "moved/" + hex.EncodeToString(pathSha256[:])
}

// A token path from the version that began a path epoch on, by its SHA-256.
type evsMigrationMoved struct {
	version    uint64
	pathSha256 [sha256.Size]byte
}

// Reads where the first path epoch after a path's own took it. The boolean says whether one did.
func (self *evsMigrationLog) moved(pathSha256 [sha256.Size]byte) (evsMigrationMoved, bool, error) {
	var row [8 + sha256.Size]byte
	found, err := evsMigrationReadRow(self.store, self.name(evsMigrationMovedNameOf(pathSha256)), row[:])
	return evsMigrationMoved{version: binary.BigEndian.Uint64(row[:8]), pathSha256: [sha256.Size]byte(row[8:])}, found, err
}

// Visits a path in its own epoch and in each later one that is indexed, until visit is done.
func (self *evsMigrationLog) eachEpochPath(pathSha256 [sha256.Size]byte, visit func(pathSha256 [sha256.Size]byte) (bool, error)) error {
	for epochVersion := uint64(0); ; {
		if done, err := visit(pathSha256); err != nil || done {
			return err
		}
		moved, found, err := self.moved(pathSha256)
		if err != nil || !found || moved.version <= epochVersion {
			// each epoch begins after the one before, whatever its map says
			return err
		}
		pathSha256, epochVersion = moved.pathSha256, moved.version
	}
}

// Writes where a version that begins a path epoch takes each path that a versionless version wrote, from the map and the
// tail, as evsPathChanges follows them in memory. The new path's directories come first, so a path with a row has theirs.
func (self *evsMigrationLog) indexMoves(mirror *EvsMirrorStore, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error {
	return mirror.eachPathMove(self.refId, statement.Statement, checked, func(from EvsTokenPath, to EvsTokenPath) error {
		fromSha256 := sha256.Sum256([]byte(from.KeyString()))
		var above [sha256.Size]byte
		if followed, err := evsMigrationReadRow(self.store, self.name(evsMigrationAboveNameOf(fromSha256)), above[:]); err != nil || !followed {
			return err
		}
		if _, found, err := self.moved(fromSha256); err != nil || found {
			return err
		}
		if err := self.noteAbove(to.KeyString()); err != nil {
			return err
		}
		var row [8 + sha256.Size]byte
		binary.BigEndian.PutUint64(row[:8], statement.Version)
		toSha256 := sha256.Sum256([]byte(to.KeyString()))
		copy(row[8:], toSha256[:])
		return aclPrefixWriteStoreFile(self.store, self.name(evsMigrationMovedNameOf(fromSha256)), row[:])
	})
}

// Whether a checked version after the one given replaced what that one wrote at a path, in the path's own epoch or a later
// one, as evsPathChanges judges it in memory.
func (self *evsMigrationLog) replacedSince(version uint64, pathSha256 [sha256.Size]byte) (bool, error) {
	replaced := false
	err := self.eachEpochPath(pathSha256, func(pathSha256 [sha256.Size]byte) (bool, error) {
		var err error
		replaced, err = self.replacedInEpoch(version, pathSha256)
		return replaced, err
	})
	return replaced && err == nil, err
}

// replacedSince by the versions of the path's own epoch: the next to change the path, or one that removes a directory above
// it.
func (self *evsMigrationLog) replacedInEpoch(version uint64, pathSha256 [sha256.Size]byte) (bool, error) {
	newest, err := evsMigrationReadVersion(self.store, self.name(evsMigrationLatestNameOf(pathSha256)))
	if err != nil || version < newest {
		return err == nil, err
	}
	for range EvsTokenPathMaxLength {
		var above [sha256.Size]byte
		found, err := evsMigrationReadRow(self.store, self.name(evsMigrationAboveNameOf(pathSha256)), above[:])
		if err != nil || !found {
			return false, err
		}
		removed, err := evsMigrationReadVersion(self.store, self.name(evsMigrationRemovedNameOf(above)))
		if err != nil || version < removed {
			return err == nil, err
		}
		pathSha256 = above
	}
	return false, nil
}

// Reads the last checked version that changes a token path in this ref.
func (self *evsMigrationLog) newest(path string) (uint64, error) {
	return evsMigrationReadVersion(self.store, self.name(evsMigrationLatestNameOf(sha256.Sum256([]byte(path)))))
}

// Reads an eight-byte checkpoint. An absent checkpoint starts at zero.
func evsMigrationReadVersion(store SidecarStore, key string) (uint64, error) {
	var row [8]byte
	_, err := evsMigrationReadRow(store, key, row[:])
	return binary.BigEndian.Uint64(row[:]), err
}

// Writes the checkpoint after the corresponding copy or check has landed.
func evsMigrationWriteVersion(store SidecarStore, key string, version uint64) error {
	var row [8]byte
	binary.BigEndian.PutUint64(row[:], version)
	return aclPrefixWriteStoreFile(store, key, row[:])
}

// Indexes checked paths through the verified head before deciding whether content was replaced.
func (self *evsMirrorRun) indexMigrationRecords(ctx context.Context, log *evsMigrationLog, head *EvsVerifiedHead) error {
	cursor := log.name("indexed-epochs")
	indexed, err := evsMigrationReadVersion(log.store, cursor)
	if err != nil {
		return err
	}
	for indexed < head.Version {
		version := indexed + 1
		if err := ctx.Err(); err != nil {
			return err
		}
		statement, err := log.checked(version)
		if err != nil {
			return err
		}
		if err := self.indexMigrationRecord(ctx, log, head, statement); err != nil {
			return err
		}
		if err := evsMigrationWriteVersion(log.store, cursor, version); err != nil {
			return err
		}
		indexed = version
	}
	return nil
}

// Indexes what one checked statement changes and names, and the staged segments of it that the mirror holds.
func (self *evsMirrorRun) indexMigrationRecord(ctx context.Context, log *evsMigrationLog, head *EvsVerifiedHead, statement *EvsVerifiedStatement) error {
	content, err := self.migrationRecords(ctx, log, head, statement)
	if err != nil {
		return err
	}
	defer content.Close()
	if err := log.index(statement.Version, content); err != nil {
		return err
	}
	if err := self.migrationMap(ctx, head, statement); err != nil {
		return err
	}
	if err := log.indexMoves(self.mirror.store, statement, content.Payload); err != nil {
		return err
	}
	return self.noteMigrationStaged(content.Payload)
}

// Notes a version's staged segments, and which of them the mirror holds, in the push's record or as objects. The copy of a
// version notes those that it brings, but one that an earlier program copied has none noted.
func (self *evsMirrorRun) noteMigrationStaged(checked *EvsCheckedPayload) error {
	for _, object := range checked.NewObjects {
		if object.Kind != protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT {
			continue
		}
		held := checked.stagedWithin(object.Id) != nil
		if !held {
			var err error
			if held, err = self.mirror.store.Has(EvsMirrorSegmentKey(object.Id)); err != nil {
				return err
			}
		}
		if err := self.replayStaged.note(object.Id, held); err != nil {
			return err
		}
	}
	return nil
}

// Writes the newest version of each token path that a checked version changes, the newest that removes it, and what the
// version names of the objects that a replacement takes: versionless segments, and slots.
func (self *evsMigrationLog) index(version uint64, content *evsPushContent) error {
	if err := content.EachChange(func(change *EvsCheckedChange) error {
		path := sha256.Sum256([]byte(change.TokenPath.KeyString()))
		if !change.WritesEntry() {
			if err := evsMigrationWriteVersion(self.store, self.name(evsMigrationRemovedNameOf(path)), version); err != nil {
				return err
			}
		}
		return evsMigrationWriteVersion(self.store, self.name(evsMigrationLatestNameOf(path)), version)
	}); err != nil {
		return err
	}
	var introduced map[string]bool
	isIntroduced := func(segmentId []byte) bool {
		if introduced == nil {
			introduced = map[string]bool{}
			for _, object := range content.Payload.NewObjects {
				introduced[string(object.Id)] = true
			}
		}
		return introduced[string(segmentId)]
	}
	return content.EachChange(func(change *EvsCheckedChange) error {
		if !change.WritesEntry() || change.Elided {
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		if entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
			if err := self.noteAbove(change.TokenPath.KeyString()); err != nil {
				return err
			}
		}
		named := evsMigrationNamed{refId: self.refId, version: version, pathSha256: sha256.Sum256([]byte(change.TokenPath.KeyString()))}
		for _, locator := range entry.GetChain() {
			var err error
			switch locator.GetKind() {
			case uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT):
				err = self.noteNamed(EvsMirrorSegmentKey(locator.GetId()), named)
			case uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT):
				// a file whose versioning was turned on goes on with the versionless segments it had, which then stay (§11.7's on row)
				err = self.keepNamed(EvsMirrorSegmentKey(locator.GetId()), named, isIntroduced)
			}
			if err != nil {
				return err
			}
		}
		// a versioned version's slots stay with it
		named.isKept = entry.GetVersioning() == uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
		for _, slotId := range entry.GetSlotIds() {
			if err := self.noteNamed(EvsMirrorSlotKey(slotId), named); err != nil {
				return err
			}
		}
		return nil
	})
}

// The last checked version that names a versionless segment or a slot, and the SHA-256 of its token path. isKept says that
// the object stays whatever becomes of that path.
type evsMigrationNamed struct {
	refId      Id
	version    uint64
	pathSha256 [sha256.Size]byte
	isKept     bool
}

// The size of its sealed row.
const evsMigrationNamedRowSize = 16 + 8 + sha256.Size + 1

// The sealed row of the object under key, one for all refs of the repo.
func evsMigrationNamedName(key EvsMirrorKey) (string, error) {
	name, err := key.Name()
	return "replay/naming/" + name, err
}

// Reads the row under name. The boolean says whether there is one.
func evsMigrationReadNamed(store SidecarStore, name string) (evsMigrationNamed, bool, error) {
	var row [evsMigrationNamedRowSize]byte
	found, err := evsMigrationReadRow(store, name, row[:])
	return evsMigrationNamed{
		refId: Id(row[:16]), version: binary.BigEndian.Uint64(row[16:24]), pathSha256: [sha256.Size]byte(row[24:56]), isKept: row[56] != 0,
	}, found, err
}

// Writes the row under name.
func evsMigrationWriteNamed(store SidecarStore, name string, named evsMigrationNamed) error {
	var row [evsMigrationNamedRowSize]byte
	copy(row[:16], named.refId.Bytes())
	binary.BigEndian.PutUint64(row[16:24], named.version)
	copy(row[24:56], named.pathSha256[:])
	if named.isKept {
		row[56] = 1
	}
	return aclPrefixWriteStoreFile(store, name, row[:])
}

// Notes that a version, whose paths are indexed, names the object under key. What one version keeps is kept, whatever
// others say.
func (self *evsMigrationLog) noteNamed(key EvsMirrorKey, named evsMigrationNamed) error {
	name, err := evsMigrationNamedName(key)
	if err != nil {
		return err
	}
	held, found, err := evsMigrationReadNamed(self.store, name)
	if err != nil || found && held.isKept {
		return err
	}
	if found && held.refId != named.refId {
		named.isKept = true
	} else if found {
		// the path that the last one naming it has in this version's epoch
		if err := self.eachEpochPath(held.pathSha256, func(pathSha256 [sha256.Size]byte) (bool, error) {
			held.pathSha256 = pathSha256
			return false, nil
		}); err != nil {
			return err
		}
		if held.pathSha256 != named.pathSha256 {
			// a rename takes the object over, in the push that removes the path it had (§11.8's I-EVS-10). Where two paths name it
			// otherwise, which evs refuses, the replacement of one says nothing
			newest, err := evsMigrationReadVersion(self.store, self.name(evsMigrationLatestNameOf(held.pathSha256)))
			if err != nil {
				return err
			}
			named.isKept = named.isKept || held.version == named.version || newest != named.version
		}
	}
	return evsMigrationWriteNamed(self.store, name, named)
}

// Notes that the version named keeps the segment under key, which a versionless version may have written: in this ref before,
// or in one that is indexed later. A copy from that ref names it so once a versioned version there took it over (§11.8's 5h),
// and a DROP may have taken that one's entry since. isIntroduced says whether the version's own push introduced a segment, which
// then was no versionless one's.
func (self *evsMigrationLog) keepNamed(key EvsMirrorKey, named evsMigrationNamed, isIntroduced func(segmentId []byte) bool) error {
	name, err := evsMigrationNamedName(key)
	if err != nil {
		return err
	}
	held, found, err := evsMigrationReadNamed(self.store, name)
	if err != nil || held.isKept {
		return err
	}
	if !found {
		if isIntroduced(key.ObjectId) {
			return nil
		}
		held = named
	}
	held.isKept = true
	return evsMigrationWriteNamed(self.store, name, held)
}

// Whether the source's checked history has replaced the versionless segment or the slot under key: only versionless
// versions name it, and a later version replaced the last one. No later version may name it (§11.8's I-EVS-10), so
// each store lets go of it by itself, at a time of its own (§11.13's purge row; a re-seeded replacement purges as a commit
// does).
func (self *EvsMirrorStore) migrationReplaced(key EvsMirrorKey) (bool, error) {
	name, err := evsMigrationNamedName(key)
	if err != nil {
		return false, err
	}
	named, found, err := evsMigrationReadNamed(self.store, name)
	if err != nil || !found || named.isKept {
		return false, err
	}
	log := &evsMigrationLog{store: self.store, repoId: self.repoId, refId: named.refId}
	return log.replacedSince(named.version, named.pathSha256)
}

// Verifies one version's records and spools multipart changes to sealed scratch.
func (self *evsMirrorRun) migrationRecords(ctx context.Context, log *evsMigrationLog, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*evsPushContent, error) {
	// Each version has its own missing-report scope, with the first missing version stopping the copy.
	self.missing = &evsMirrorMissingSet{limit: 1, nameSet: map[string]bool{}}
	budget := NewBlobBudget(0)
	var spool *evsChangeSpool
	if statement.Statement.Push.GetPartCount() != 0 {
		spool = newEvsChangeSpool(self.mirror.store.store, budget)
	}
	checked, whole, err := self.mirrorRecordsWithin(ctx, head, statement, spool, budget, func(walk evsChangeWalk) (bool, error) {
		_, err := self.migrationDrops(log, head).elided(ctx, statement.Version, statement.Statement, walk)
		if errors.Is(err, ErrEvsEntryRefused) {
			// a DROP past the listed head may have taken it
			return false, self.migrationListAgain(ctx, head, err)
		}
		return true, err
	})
	if err != nil || !whole {
		spool.close()
		if err != nil {
			return nil, err
		}
		return nil, self.migrationMissing(statement.Version)
	}
	return &evsPushContent{Payload: checked, spool: spool}, nil
}

// Names the version whose required record the source did not serve.
func (self *evsMirrorRun) migrationMissing(version uint64) error {
	if len(self.missing.named) != 0 {
		return fmt.Errorf("%w: version %d is missing %s", ErrEvsReseedMirrorPartial, version, self.missing.named[0].Name)
	}
	return fmt.Errorf("%w: incomplete version %d", ErrEvsReseedMirrorPartial, version)
}

// Copies one verified version's objects and preserves the statement after they settle.
func (self *evsMirrorRun) copyMigrationVersion(ctx context.Context, log *evsMigrationLog, head *EvsVerifiedHead, statement *EvsVerifiedStatement) error {
	store := self.mirror.store
	content, err := self.migrationRecords(ctx, log, head, statement)
	if err != nil {
		return err
	}
	defer content.Close()
	checked := content.Payload
	// a DROP's job takes what the versions it lists alone named (evs_reseed_dropped.go)
	isDropped := func(names func(entry *protocol.EvsEntryVersion) bool) (bool, error) {
		if self.mirror.client.format2Reader() == nil {
			return false, nil
		}
		_, dropped, err := self.migrationDrops(log, head).absent(ctx, statement.Version, statement.Statement, content.EachChange, names)
		return dropped, err
	}
	if log.refId == EvsErasureRefId(log.repoId) && evsIsErase(statement) {
		judged, err := self.migrationErasureJudged(log, head, statement)
		if err != nil {
			return err
		}
		slotIds, keyIndexes := evsErasedSlots(checked.Erased)
		for _, slotId := range slotIds {
			if err := self.migrationEraseSlot(ctx, head, slotId.Bytes(), keyIndexes[slotId], judged); err != nil {
				return err
			}
		}
		if judged {
			self.result.ErasureCount++
		} else {
			self.result.WaitingErasureCount++
		}
	}
	for _, object := range checked.NewObjects {
		switch object.Kind {
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT:
			isStaged := object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT
			if checked.stagedWithin(object.Id) != nil {
				// the checked record holds its staged content
				if err := self.replayStaged.note(object.Id, true); err != nil {
					return err
				}
				continue
			}
			// an upload, or a staged segment of a record evacuated, re-seeded or moved here before, or of a push in parts
			key := EvsMirrorSegmentKey(object.Id)
			found, err := self.migrationObject(ctx, head, key, uint32(object.PaddedSize))
			if err != nil {
				return err
			}
			if found {
				if isStaged {
					if err := self.replayStaged.note(object.Id, true); err != nil {
						return err
					}
				}
				continue
			}
			replaced := false
			if self.mirror.client.format2Reader() != nil {
				replaced, err = store.migrationReplaced(key)
			}
			if err != nil {
				return err
			}
			if replaced {
				self.result.ReplacedMissingCount++
				continue
			}
			dropped, err := isDropped(evsEntryNamesSegment(object.Id))
			if err != nil {
				return err
			}
			if !dropped && self.mirror.client.format2Reader() != nil {
				// versionless content the source itself got back without (evs_reseed_lost.go)
				without, err := evsVersionlessAlone(content.EachChange, object.Id)
				if err == nil && without {
					without, err = store.cameWithout(statement.Statement, object.Id, true)
				}
				if err != nil {
					return err
				}
				if without {
					self.result.LostMissingCount++
					continue
				}
			}
			if !dropped {
				name, _ := key.Name()
				return self.migrationListAgain(ctx, head, fmt.Errorf("%w: version %d is missing %s", ErrEvsReseedMirrorPartial, statement.Version, name))
			}
			self.result.DroppedMissingCount++
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT:
			key := EvsMirrorSlotKey(object.Id)
			found, err := self.migrationObject(ctx, head, key, 0)
			if err != nil {
				return err
			}
			if !found {
				var erased [1]byte
				knownErased, err := evsMigrationReadRow(store.store, evsMigrationErasedName(object.Id), erased[:])
				if err != nil {
					return err
				}
				if !knownErased || erased[0] != 1 {
					consumed, err := self.migrationConsumed(ctx, log, head, content, statement.Version, object.Id)
					if err != nil {
						return err
					}
					replaced, dropped := false, false
					if !consumed {
						if replaced, err = store.migrationReplaced(key); err != nil {
							return err
						}
					}
					if !consumed && !replaced {
						if dropped, err = isDropped(evsEntryNamesSlot(object.Id)); err != nil {
							return err
						}
					}
					if consumed || replaced || dropped {
						// the arrival leaves the slot out as it does one an ERASE took
						if err := aclPrefixWriteStoreFile(store.store, evsMigrationErasedName(object.Id), []byte{1}); err != nil {
							return err
						}
						if replaced {
							self.result.ReplacedMissingCount++
						}
						if dropped {
							self.result.DroppedMissingCount++
						}
						continue
					}
					name, _ := key.Name()
					return self.migrationListAgain(ctx, head, fmt.Errorf("%w: version %d is missing %s", ErrEvsReseedMirrorPartial, statement.Version, name))
				}
			}
		default:
			return fmt.Errorf("%w: new object kind %d", ErrEvsFormatUnsupported, object.Kind)
		}
	}
	if err := self.migrationMap(ctx, head, statement); err != nil {
		return err
	}
	return store.Put(EvsMirrorStatementKey(log.refId, statement.Version), bytes.NewReader(statement.Statement.Bytes))
}

// Has the mirror hold the map of a version that begins a path epoch, which the index of the paths needs before the version is
// copied.
func (self *evsMirrorRun) migrationMap(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) error {
	push := statement.Statement.Push
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) == 0 || len(push.GetPathMapSha256()) == 0 {
		return nil
	}
	held, err := self.mirror.store.migrationHoldsMap(head.RefId, push)
	if err != nil || held {
		return err
	}
	whole, err := self.mirrorMap(ctx, head, statement)
	if err != nil {
		return err
	}
	if !whole {
		return self.migrationMissing(statement.Version)
	}
	return nil
}

// Whether the mirror holds every part of the map that push names. A part goes in only once the whole map is checked.
func (self *EvsMirrorStore) migrationHoldsMap(refId Id, push *protocol.EvsPush) (bool, error) {
	partKey := func(part uint32) EvsMirrorKey {
		return EvsMirrorMapPartKey(refId, push.GetPathEpoch(), push.GetPathMapSha256(), part)
	}
	reader, err := self.Open(partKey(1))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	partCount, err := evsReadMigrationMapPartCount(reader)
	reader.Close()
	if err != nil {
		return false, err
	}
	for part := uint32(2); part <= partCount; part += 1 {
		if held, err := self.Has(partKey(part)); err != nil || !held {
			return false, err
		}
	}
	return true, nil
}

var errEvsMigrationSlotNeeded = errors.New("evs: a checked version still needs the slot")

// Whether later CONSUMEs of the same ref, through the verified head, removed every entry this version made under a slot:
// a deposit's reader took it, and evs deleted the slot with it (§11.12's deposits rows), as each letter a mailbox ever
// received leaves behind. This proof needs the ref's records in either format.
func (self *evsMirrorRun) migrationConsumed(ctx context.Context, log *evsMigrationLog, head *EvsVerifiedHead, content *evsPushContent, version uint64, slotId []byte) (bool, error) {
	if err := self.indexMigrationRecords(ctx, log, head); err != nil {
		return false, err
	}
	return evsMigrationConsumed(content, version, slotId, log.newest, func(version uint64) (bool, error) {
		statement, err := log.checked(version)
		if err != nil {
			return false, err
		}
		return statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME) != 0, nil
	})
}

// migrationConsumed over one version's changes: newest gives a path's newest change, and consumes says whether a
// version is a CONSUME. A slot no entry names, or one an entry still needs, is missing.
func evsMigrationConsumed(content *evsPushContent, version uint64, slotId []byte, newest func(string) (uint64, error), consumes func(uint64) (bool, error)) (bool, error) {
	found := false
	err := content.EachChange(func(change *EvsCheckedChange) error {
		if !change.WritesEntry() {
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		if !slices.ContainsFunc(entry.GetSlotIds(), func(id []byte) bool { return bytes.Equal(id, slotId) }) {
			return nil
		}
		later, err := newest(change.TokenPath.KeyString())
		if err != nil {
			return err
		}
		if later <= version {
			return errEvsMigrationSlotNeeded
		}
		if consumed, err := consumes(later); err != nil {
			return err
		} else if !consumed {
			return errEvsMigrationSlotNeeded
		}
		found = true
		return nil
	})
	if errors.Is(err, errEvsMigrationSlotNeeded) {
		return false, nil
	}
	return found && err == nil, err
}

// The sealed absence record for a slot the erasure ref or a CONSUME removed.
func evsMigrationErasedName(slotId []byte) string {
	return "replay/erased/" + hex.EncodeToString(slotId)
}

// Whether the ERASE of statement counts in full (evs_erase_judged.go), judged from the log's own checked statements, so
// that the erasure ref is never whole in memory. What this device judged before counts where the log holds its chain.
func (self *evsMirrorRun) migrationErasureJudged(log *evsMigrationLog, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (bool, error) {
	if self.erasureRule == nil {
		repo := self.mirror.client.Repo(self.mirror.repoId)
		held := repo.readErasureJudged()
		var chain [sha256.Size]byte
		if held.Through <= head.Version {
			var err error
			if chain, err = log.chainAt(held.Through); err != nil {
				return false, err
			}
		}
		if hex.EncodeToString(chain[:]) != held.Chain {
			held = &evsErasureJudgedRecord{}
		}
		judge, err := repo.newErasureRule(held)
		if err != nil {
			return false, err
		}
		self.erasureRule = judge
	}
	return self.erasureRule.judged(statement)
}

// Drops the keys at keyIndexes from the slot copy held, or reads a slot not held from the source, which dropped them.
// An ERASE that doesn't count in full takes nothing from a copy held. A retry below this ERASE does the same again: the
// ref can advance only after the slot is stripped, or its absence has been recorded durably.
func (self *evsMirrorRun) migrationEraseSlot(ctx context.Context, head *EvsVerifiedHead, slotId []byte, keyIndexes []uint32, judged bool) error {
	key := EvsMirrorSlotKey(slotId)
	store := self.mirror.store
	found, err := store.Has(key)
	if err != nil || found && !judged {
		return err
	}
	readable := false
	if found {
		var keyCount int
		if keyCount, readable, err = self.stripSlot(slotId, keyIndexes); err != nil {
			return err
		}
		found = 0 < keyCount
	}
	if !readable {
		if found, err = self.migrationObject(ctx, head, key, 0); err != nil {
			return err
		}
	}
	if found {
		return store.store.Remove(evsMigrationErasedName(slotId))
	}
	return aclPrefixWriteStoreFile(store.store, evsMigrationErasedName(slotId), []byte{1})
}

// One encrypted object streams into the sealed mirror. The segment reader presents its bounded HTTP ranges as a
// single stream, so the mirror commits only after hashing the whole object to its signed SHA-256.
func (self *evsMirrorRun) migrationObject(ctx context.Context, head *EvsVerifiedHead, key EvsMirrorKey, segmentSize uint32) (bool, error) {
	mirror := self.mirror
	if found, err := mirror.store.Has(key); err != nil || found {
		return found, err
	}
	if key.Family == EvsMirrorSegments {
		if segmentSize == 0 || EvsSegmentMaxByteCount < segmentSize {
			return false, fmt.Errorf("%w: a segment of %d bytes", ErrEvsMirrorObjectInvalid, segmentSize)
		}
		reader := &evsMigrationSegmentReader{ctx: ctx, mirror: mirror, head: head, id: key.ObjectId, size: segmentSize}
		defer reader.closeRange()
		if err := mirror.store.Put(key, reader); err != nil {
			if errors.Is(err, errEvsMigrationSegmentMissing) {
				return false, nil
			}
			return false, err
		}
		self.result.ByteCount += int64(segmentSize)
	} else {
		request := &protocol.EvsReadRequest{RefId: head.RefId.Bytes(), PinVersion: head.Version, SlotIds: [][]byte{key.ObjectId}}
		_, objects, err := mirror.client.postReadWithin(ctx, mirror.repoId, request, NewBlobBudget(0))
		if err != nil {
			return false, err
		}
		defer objects.close()
		objectKey := evsReadObjectKey{kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT, id: hex.EncodeToString(key.ObjectId)}
		blob := objects.objects[objectKey]
		if blob == nil || blob.Size() == 0 {
			return false, nil
		}
		reader := blob.Reader()
		defer reader.Close()
		if err := mirror.store.Put(key, reader); err != nil {
			return false, err
		}
		self.result.ByteCount += blob.Size()
	}
	self.result.ObjectCount++
	return true, nil
}
