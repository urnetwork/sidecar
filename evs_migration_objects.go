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
	if ref.Version == copied {
		return nil
	}
	head := &EvsVerifiedHead{RepoId: self.repoId, RefId: log.refId, Version: ref.Version}
	run := &evsMirrorRun{mirror: self, result: result}
	if self.client.format2Reader() != nil {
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

// The newest checked change of a token path is a point lookup, independent of a ref's or repository's size.
func evsMigrationLatestName(path string) string {
	hash := sha256.Sum256([]byte(path))
	return "latest/" + hex.EncodeToString(hash[:])
}

// Reads the last checked version that changes a token path in this ref.
func (self *evsMigrationLog) newest(path string) (uint64, error) {
	return evsMigrationReadVersion(self.store, self.name(evsMigrationLatestName(path)))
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
	cursor := log.name("indexed-records")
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

// Writes the newest version for each token path this checked statement changes.
func (self *evsMirrorRun) indexMigrationRecord(ctx context.Context, log *evsMigrationLog, head *EvsVerifiedHead, statement *EvsVerifiedStatement) error {
	content, err := self.migrationRecords(ctx, log, head, statement)
	if err != nil {
		return err
	}
	defer content.Close()
	return content.EachChange(func(change *EvsCheckedChange) error {
		if err := evsMigrationNameVersionless(log.store, change); err != nil {
			return err
		}
		return evsMigrationWriteVersion(log.store, log.name(evsMigrationLatestName(change.TokenPath.KeyString())), statement.Version)
	})
}

// The sealed row that says a checked version of the repo names the segment as versionless content.
func evsMigrationVersionlessName(segmentId []byte) string {
	return "replay/versionless/" + hex.EncodeToString(segmentId)
}

// Writes down each segment that the change's version names as versionless content, staged or uploaded.
func evsMigrationNameVersionless(store SidecarStore, change *EvsCheckedChange) error {
	if !change.WritesEntry() || change.Elided {
		return nil
	}
	entry := &protocol.EvsEntryVersion{}
	if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
		return err
	}
	for _, locator := range entry.GetChain() {
		if locator.GetKind() != uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT) {
			continue
		}
		if err := aclPrefixWriteStoreFile(store, evsMigrationVersionlessName(locator.GetId()), []byte{1}); err != nil {
			return err
		}
	}
	return nil
}

// Whether the history copied so far names the segment as versionless content.
func (self *EvsMirrorStore) migrationNamesVersionless(segmentId []byte) (bool, error) {
	var row [1]byte
	found, err := evsMigrationReadRow(self.store, evsMigrationVersionlessName(segmentId), row[:])
	return found && row[0] == 1, err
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
	push := statement.Statement.Push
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
			if checked.stagedWithin(object.Id) != nil {
				// the checked record holds its staged content
				continue
			}
			// an upload, or a staged segment of a record evacuated, re-seeded or moved here before, or of a push in parts
			key := EvsMirrorSegmentKey(object.Id)
			found, err := self.migrationObject(ctx, head, key, uint32(object.PaddedSize))
			if err != nil {
				return err
			}
			if found {
				continue
			}
			replaced := false
			if self.mirror.client.format2Reader() != nil {
				replaced, err = evsMigrationReplaced(content, statement.Version, object.Id, log.newest)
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
					dropped := false
					if !consumed {
						if dropped, err = isDropped(evsEntryNamesSlot(object.Id)); err != nil {
							return err
						}
					}
					if consumed || dropped {
						// the arrival leaves the slot out as it does one an ERASE took
						if err := aclPrefixWriteStoreFile(store.store, evsMigrationErasedName(object.Id), []byte{1}); err != nil {
							return err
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
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 && len(push.GetPathMapSha256()) != 0 {
		whole, err := self.mirrorMap(ctx, head, statement)
		if err != nil {
			return err
		}
		if !whole {
			return self.migrationMissing(statement.Version)
		}
	}
	return store.Put(EvsMirrorStatementKey(log.refId, statement.Version), bytes.NewReader(statement.Statement.Bytes))
}

var errEvsMigrationSegmentNeeded = errors.New("evs: a checked version still needs the segment")
var errEvsMigrationSlotNeeded = errors.New("evs: a checked version still needs the slot")

// A missing segment can be omitted only when every reference is a versionless locator and every path has a later
// checked change. The changes and latest-version lookups stream from sealed state, including pushes in parts.
func evsMigrationReplaced(content *evsPushContent, version uint64, segmentId []byte, newest func(string) (uint64, error)) (bool, error) {
	found := false
	err := content.EachChange(func(change *EvsCheckedChange) error {
		if !change.WritesEntry() {
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		for _, locator := range entry.GetChain() {
			if !bytes.Equal(locator.GetId(), segmentId) {
				continue
			}
			if locator.GetKind() != uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT) {
				return errEvsMigrationSegmentNeeded
			}
			later, err := newest(change.TokenPath.KeyString())
			if err != nil {
				return err
			}
			if later <= version {
				return errEvsMigrationSegmentNeeded
			}
			found = true
		}
		return nil
	})
	if errors.Is(err, errEvsMigrationSegmentNeeded) {
		return false, nil
	}
	return found && err == nil, err
}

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
