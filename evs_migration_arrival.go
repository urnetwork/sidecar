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
	"io"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Replays the migration's sealed mirror in the same erasure-first order as ordinary reseeding. The arrival's
// acknowledged versions and slot names are durable, so a retry can go straight to the first incomplete version.
func (self *EvsRepo) reseedMigration(ctx context.Context, mirror *EvsMirrorStore, migrationId Id, final bool) (*EvsReseedResult, error) {
	return self.replayMigration(ctx, mirror, migrationId, final, false)
}

// A whole move continues the same log and preserves its original per-ref markers.
func (self *EvsRepo) reseedWholeMigration(ctx context.Context, mirror *EvsMirrorStore, migrationId Id, final bool) (*EvsReseedResult, error) {
	return self.replayMigration(ctx, mirror, migrationId, final, true)
}

// Replays the participating refs and sends slot bodies after the final history round.
func (self *EvsRepo) replayMigration(ctx context.Context, mirror *EvsMirrorStore, migrationId Id, final bool, carryPrior bool) (*EvsReseedResult, error) {
	result := &EvsReseedResult{}
	slots, err := openEvsMigrationSlots(mirror.store)
	if err != nil {
		return result, err
	}
	run := &evsReseedRun{repo: self, store: mirror, result: result, format2: self.client.format2Reader() != nil, migrationId: migrationId}
	err = mirror.visitMigrationRefsErasureFirst(ctx, evsMigrationCopiedRefs, func(ref EvsMirrorRef) error {
		walk := &EvsReseedRef{RefId: ref.RefId, MirrorVersion: ref.Version, Chain: EvsChainStart(self.repoId, ref.RefId)}
		err := run.reseedMigrationRef(ctx, slots, walk, ref.Chain, carryPrior)
		result.ArrivedVersionCount += walk.Version
		if err != nil {
			walk.Stopped = err
			result.Refs = append(result.Refs, walk)
			return err
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	if !final {
		// An ERASE can still commit at the source. Migration replay runs its ERASE handler ahead of slot writes.
		return result, nil
	}
	return result, run.reseedMigrationSlots(ctx, slots)
}

// Continues from the acknowledged version and verifies any carried witness over the copied ref.
func (self *evsReseedRun) reseedMigrationRef(ctx context.Context, slots *evsMigrationSlots, ref *EvsReseedRef, throughChain [sha256.Size]byte, carryPrior bool) error {
	log := &evsMigrationLog{store: self.store.store, repoId: self.repo.repoId, refId: ref.RefId}
	var marker *evsMigrationPriorMarker
	if carryPrior {
		var err error
		marker, err = log.priorMarker(ref.MirrorVersion)
		if err != nil {
			return err
		}
		if marker != nil {
			if err := self.postPriorMigrationMarker(ctx, marker, "stage"); err != nil {
				return err
			}
		}
	}
	cursor := log.name("arrived")
	version, err := evsMigrationReadVersion(log.store, cursor)
	if err != nil {
		return err
	}
	if ref.MirrorVersion < version {
		return ErrEvsMirrorHeadLower
	}
	if version != 0 {
		ref.Version = version
		if ref.Chain, err = log.chainAt(version); err != nil {
			return err
		}
	}
	for ref.Version < ref.MirrorVersion {
		if err := ctx.Err(); err != nil {
			return err
		}
		next := ref.Version + 1
		if marker != nil && marker.moved {
			self.priorVersion = next
		}
		err := self.reseedMigrationVersion(ctx, log, slots, ref, next)
		self.priorVersion = 0
		if err != nil {
			return err
		}
		if err := evsMigrationWriteVersion(log.store, cursor, next); err != nil {
			return err
		}
	}
	if ref.Chain != throughChain {
		return fmt.Errorf("%w: the arrival cursor does not reach the source mirror", ErrEvsChainBroken)
	}
	if marker != nil {
		return self.postPriorMigrationMarker(ctx, marker, "verify")
	}
	return nil
}

// A source witness with the version and exact signed bytes the destination must keep.
type evsMigrationPriorMarker struct {
	raw     []byte
	version uint64
	moved   bool
}

// Reads the exact marker whose head was already checked in the source's sealed replay.
func (self *evsMigrationLog) priorMarker(through uint64) (*evsMigrationPriorMarker, error) {
	file, err := self.store.Open(self.name("prior-witness"))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	limit := DefaultEvsFormatSettings().ReseedStatementMaxByteCount
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	if limit < len(raw) {
		return nil, ErrEvsStatementRefused
	}
	marker := &evsMigrationPriorMarker{raw: raw, moved: EvsSignedIsMoved(raw)}
	var chain [sha256.Size]byte
	if marker.moved {
		_, boundary, err := parseEvsMoved(raw)
		if err != nil || boundary.RepoId != self.repoId || boundary.RefId != self.refId || boundary.Auth == nil {
			return nil, ErrEvsStatementRefused
		}
		marker.version, chain = boundary.Version, boundary.Chain
	} else {
		statement, err := ParseEvsReseedStatement(raw, limit)
		if err != nil || statement.RepoId != self.repoId || statement.RefId != self.refId {
			return nil, ErrEvsStatementRefused
		}
		marker.version, chain = statement.Version, statement.Chain
	}
	if through < marker.version {
		return nil, ErrEvsReadStale
	}
	at, err := self.chainAt(marker.version)
	if err != nil {
		return nil, err
	}
	if chain != at {
		return nil, fmt.Errorf("%w: the prior signed marker names another chain", ErrEvsChainBroken)
	}
	return marker, nil
}

// Stages or verifies the unchanged source witness under the named arrival.
func (self *evsReseedRun) postPriorMigrationMarker(ctx context.Context, marker *evsMigrationPriorMarker, phase string) error {
	body := &protocol.EvsMigrateRequest{}
	if marker.moved {
		body.Moved = marker.raw
	} else {
		body.Statement = marker.raw
	}
	call := &evsCall{
		route: "POST /evs/v1/repos/{repo_id}/migrate", method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repo.repoId) + "/migrate?migration=" + evsUrlId(self.migrationId) + "&prior_witness=" + phase,
		repoId: self.repo.repoId, role: evsScopeAdmin, body: body,
	}
	reply := &protocol.EvsPushReply{}
	if err := self.repo.client.retryRefusingNothing(ctx, func() error {
		return self.repo.client.http.callMessage(ctx, call, reply)
	}); err != nil {
		return err
	}
	if reply.GetVersion() != marker.version {
		return ErrEvsReplyInvalid
	}
	return nil
}

// Replays one verified version, streams its map if present and records its slot references.
func (self *evsReseedRun) reseedMigrationVersion(ctx context.Context, log *evsMigrationLog, slots *evsMigrationSlots, ref *EvsReseedRef, next uint64) error {
	checked, err := log.checked(next)
	if err != nil {
		return err
	}
	var spool *evsChangeSpool
	if checked.Statement.Push.GetPartCount() != 0 {
		spool = newEvsChangeSpool(log.store, NewBlobBudget(0))
		defer spool.close()
	}
	held, err := self.heldVersionWithin(ref, next, spool)
	if err != nil {
		return err
	}
	if !bytes.Equal(checked.Statement.Bytes, held.statementBytes) || checked.Chain != EvsChainNext(ref.Chain, held.pushId, held.statement.Sha256) {
		return fmt.Errorf("%w: mirror version %d differs from the verified source", ErrEvsChainBroken, next)
	}
	// A retained legacy record may still carry slot bodies. Only the final slot phase sends them.
	if len(held.payload) != 0 {
		held.payload, err = EvsRecordPayload(held.payload)
		if err != nil {
			return err
		}
	}
	stage, err := self.uploadMigrationPathMap(ctx, held.statement)
	if err != nil {
		return err
	}
	self.mapStage = stage
	defer func() { self.mapStage = Id{} }()
	content := &evsPushContent{Payload: held.checked, spool: spool}
	if err := self.reseedVersion(ctx, ref, next, held, content.EachChange, func(segmentId []byte) (bool, error) {
		return evsMigrationReplaced(content, next, segmentId, log.newest)
	}); err != nil {
		return err
	}
	return slots.noteVersion(ref.RefId, next, content)
}

// A sealed row gives a slot's signed reference; a numbered row enumerates that slot without listing a directory
// or holding any preceding slot. The pending row repairs a process loss between those two durable writes.
type evsMigrationSlots struct {
	store SidecarStore
	count uint64
}

// A slot and the ref and version whose checked statement introduces it.
type evsMigrationSlotRow struct {
	id      Id
	refId   Id
	version uint64
}

const evsMigrationSlotRowSize = 16 + 16 + 8
const evsMigrationSlotCountKey = "replay/slot-count"

// Opens the sealed order and resumes a slot entry an interrupted append left pending.
func openEvsMigrationSlots(store SidecarStore) (*evsMigrationSlots, error) {
	count, err := evsMigrationReadVersion(store, evsMigrationSlotCountKey)
	if err != nil {
		return nil, err
	}
	slots := &evsMigrationSlots{store: store, count: count}
	row, ok, err := slots.numbered(count + 1)
	if err != nil {
		return nil, err
	}
	if ok {
		if err := slots.finishAppend(row); err != nil {
			return nil, err
		}
	}
	return slots, nil
}

// Reads the slot at a position in the durable copy order.
func (self *evsMigrationSlots) numbered(number uint64) (evsMigrationSlotRow, bool, error) {
	return self.read("replay/slot-order/" + evsMirrorNumber(number))
}

// Reads the checked statement associated with one slot id.
func (self *evsMigrationSlots) point(id Id) (evsMigrationSlotRow, bool, error) {
	return self.read(evsMigrationSlotName(id))
}

// The sealed point lookup for a slot's newest checked statement.
func evsMigrationSlotName(id Id) string {
	return "replay/slot-index/" + evsUrlId(id)
}

// Decodes a fixed-width slot row. The boolean tells whether a row was stored.
func (self *evsMigrationSlots) read(key string) (evsMigrationSlotRow, bool, error) {
	var raw [evsMigrationSlotRowSize]byte
	ok, err := evsMigrationReadRow(self.store, key, raw[:])
	return evsMigrationSlotRow{id: Id(raw[:16]), refId: Id(raw[16:32]), version: binary.BigEndian.Uint64(raw[32:])}, ok, err
}

// Stores one slot row with its deterministic fixed-width encoding.
func (self *evsMigrationSlots) write(key string, row evsMigrationSlotRow) error {
	var raw [evsMigrationSlotRowSize]byte
	copy(raw[:16], row.id.Bytes())
	copy(raw[16:32], row.refId.Bytes())
	binary.BigEndian.PutUint64(raw[32:], row.version)
	return aclPrefixWriteStoreFile(self.store, key, raw[:])
}

// Publishes the slot lookup and advances the durable enumeration checkpoint.
func (self *evsMigrationSlots) finishAppend(row evsMigrationSlotRow) error {
	if err := self.write(evsMigrationSlotName(row.id), row); err != nil {
		return err
	}
	if err := evsMigrationWriteVersion(self.store, evsMigrationSlotCountKey, self.count+1); err != nil {
		return err
	}
	self.count++
	return nil
}

// Updates the slot's checked statement and assigns a copy-order position on its first occurrence.
func (self *evsMigrationSlots) note(slotId []byte, refId Id, version uint64) error {
	id, err := IdFromBytes(slotId)
	if err != nil {
		return err
	}
	row := evsMigrationSlotRow{id: id, refId: refId, version: version}
	held, exists, err := self.point(id)
	if err != nil {
		return err
	}
	if exists {
		if held == row {
			return nil
		}
		return self.write(evsMigrationSlotName(id), row)
	}
	if err := self.write("replay/slot-order/"+evsMirrorNumber(self.count+1), row); err != nil {
		return err
	}
	return self.finishAppend(row)
}

// Indexes the new slot references of one replayed version, and marks its staged and versionless segments for the comparison.
func (self *evsMigrationSlots) noteVersion(refId Id, version uint64, content *evsPushContent) error {
	for _, object := range content.Payload.NewObjects {
		switch object.Kind {
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT:
			if err := self.note(object.Id, refId, version); err != nil {
				return err
			}
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT:
			if err := aclPrefixWriteStoreFile(self.store, evsMigrationStagedName(object.Id), []byte{1}); err != nil {
				return err
			}
		}
	}
	return content.EachChange(func(change *EvsCheckedChange) error {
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
			var row [evsMigrationVersionlessRowSize]byte
			pathSha256 := sha256.Sum256([]byte(change.TokenPath.KeyString()))
			copy(row[:16], refId.Bytes())
			binary.BigEndian.PutUint64(row[16:24], version)
			copy(row[24:], pathSha256[:])
			if err := aclPrefixWriteStoreFile(self.store, evsMigrationVersionlessName(locator.GetId()), row[:]); err != nil {
				return err
			}
		}
		return nil
	})
}

// The sealed row of a versionless segment, staged or uploaded: the ref, the last replayed version that names the segment,
// and the SHA-256 of that version's token path.
func evsMigrationVersionlessName(segmentId []byte) string {
	return "replay/versionless/" + hex.EncodeToString(segmentId)
}

// The size of such a row.
const evsMigrationVersionlessRowSize = 16 + 8 + sha256.Size

// Whether the replayed history has replaced the versionless content in segmentId: the path of the last version that names
// it changed again since. Nothing else may name such a segment (§11.8's I-EVS-10), so each store lets go of it by itself, at
// a time of its own (§11.13's purge row; a re-seeded replacement purges as a commit does).
func (self *EvsMirrorStore) migrationReplaced(segmentId []byte) (bool, error) {
	var row [evsMigrationVersionlessRowSize]byte
	found, err := evsMigrationReadRow(self.store, evsMigrationVersionlessName(segmentId), row[:])
	if err != nil || !found {
		return false, err
	}
	log := &evsMigrationLog{store: self.store, repoId: self.repoId, refId: Id(row[:16])}
	newest, err := evsMigrationReadVersion(log.store, log.name(evsMigrationLatestNameOf([sha256.Size]byte(row[24:]))))
	return binary.BigEndian.Uint64(row[16:24]) < newest, err
}

// The sealed mark of a segment that a replayed version introduced as staged.
func evsMigrationStagedName(segmentId []byte) string {
	return "replay/staged/" + hex.EncodeToString(segmentId)
}

// Whether a version that the replay sent introduced segmentId as a staged segment (§11.7's staged row). The source holds
// it in its push's record until evacuation, up to 26 h, and lists nothing of it meanwhile, while the re-seed brought it to
// the destination as an upload (§11.13's re-seed row), which the destination lists.
func (self *EvsMirrorStore) migrationStaged(segmentId []byte) (bool, error) {
	var mark [1]byte
	found, err := evsMigrationReadRow(self.store, evsMigrationStagedName(segmentId), mark[:])
	return found && mark[0] == 1, err
}

// Slots are copied after every participating ref's history has been acknowledged. An ERASE can change a slot during
// a pre-cutover round, so the durable sent mark is keyed by the current slot's SHA-256, rather than its ID alone.
func (self *evsReseedRun) reseedMigrationSlots(ctx context.Context, slots *evsMigrationSlots) error {
	for number := uint64(0); number < slots.count; number++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, ok, err := slots.numbered(number + 1)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: slot index stopped at %d", ErrSidecarStoreFailed, number)
		}
		if err := self.reseedMigrationSlot(ctx, slots, row.id); err != nil {
			return fmt.Errorf("replay slot %s: %w", row.id, err)
		}
	}
	return nil
}

// Sends one surviving slot and records the acknowledged digest for retries.
func (self *evsReseedRun) reseedMigrationSlot(ctx context.Context, slots *evsMigrationSlots, id Id) error {
	key := EvsMirrorSlotKey(id.Bytes())
	body, err := self.held(key)
	if errors.Is(err, ErrSidecarStoreAbsent) || errors.Is(err, ErrEvsReseedMirrorPartial) {
		var erased [1]byte
		known, readErr := evsMigrationReadRow(slots.store, evsMigrationErasedName(id.Bytes()), erased[:])
		if readErr != nil {
			return readErr
		}
		if known && erased[0] == 1 {
			return nil
		}
	}
	if err != nil {
		return err
	}
	sha256Key := "replay/slot-sent/" + evsUrlId(id)
	var sent [sha256.Size]byte
	known, err := evsMigrationReadRow(slots.store, sha256Key, sent[:])
	if err != nil {
		return err
	}
	digest := sha256.Sum256(body)
	if known && sent == digest {
		return nil
	}
	row, ok, err := slots.point(id)
	if err != nil {
		return err
	}
	if !ok || row.id != id || row.version == 0 {
		return fmt.Errorf("%w: a slot without a checked statement", ErrSidecarStoreFailed)
	}
	statement, err := self.held(EvsMirrorStatementKey(row.refId, row.version))
	if err != nil {
		return err
	}
	if _, err := self.post(ctx, &protocol.EvsReseedRequest{Statement: statement, SlotId: id.Bytes(), Slot: body}); err != nil {
		return err
	}
	if err := aclPrefixWriteStoreFile(slots.store, sha256Key, digest[:]); err != nil {
		return err
	}
	self.result.SlotCount++
	return nil
}
