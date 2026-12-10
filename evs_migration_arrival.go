//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// Replays the migration's sealed mirror in the same erasure-first order as ordinary reseeding. The arrival's
// acknowledged versions and slot names are durable, so a retry can go straight to the first incomplete version.
func (self *EvsRepo) reseedMigration(ctx context.Context, mirror *EvsMirrorStore, migrationId Id, final bool) (*EvsReseedResult, error) {
	result := &EvsReseedResult{}
	refs, err := mirror.Refs()
	if err != nil {
		return result, err
	}
	evsReseedSortRefs(self.repoId, refs)
	slots, err := openEvsMigrationSlots(mirror.store)
	if err != nil {
		return result, err
	}
	run := &evsReseedRun{repo: self, store: mirror, result: result, format2: self.client.format2Reader() != nil, migrationId: migrationId}
	for _, ref := range refs {
		walk := &EvsReseedRef{RefId: ref.RefId, MirrorVersion: ref.Version, Chain: EvsChainStart(self.repoId, ref.RefId)}
		result.Refs = append(result.Refs, walk)
		if err := run.reseedMigrationRef(ctx, slots, walk, ref.Chain); err != nil {
			walk.Stopped = err
			return result, err
		}
	}
	if !final {
		// An ERASE can still commit at the source. Migration replay runs its ERASE handler ahead of slot writes.
		return result, nil
	}
	return result, run.reseedMigrationSlots(ctx, slots)
}

func (self *evsReseedRun) reseedMigrationRef(ctx context.Context, slots *evsMigrationSlots, ref *EvsReseedRef, throughChain [sha256.Size]byte) error {
	log := &evsMigrationLog{store: self.store.store, repoId: self.repo.repoId, refId: ref.RefId}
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
		if err := self.reseedMigrationVersion(ctx, log, slots, ref, next); err != nil {
			return err
		}
		if err := evsMigrationWriteVersion(log.store, cursor, next); err != nil {
			return err
		}
	}
	if ref.Chain != throughChain {
		return fmt.Errorf("%w: the arrival cursor does not reach the source mirror", ErrEvsChainBroken)
	}
	return nil
}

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
	if err := self.reseedVersion(ctx, ref, next, held, func(segmentId []byte) (bool, error) {
		return evsMigrationReplaced(content, next, segmentId, log.newest)
	}); err != nil {
		return err
	}
	return slots.noteVersion(ref.RefId, next, held.checked)
}

// A sealed row gives a slot's signed reference; a numbered row enumerates that slot without listing a directory
// or holding any preceding slot. The pending row repairs a process loss between those two durable writes.
type evsMigrationSlots struct {
	store SidecarStore
	count uint64
}

type evsMigrationSlotRow struct {
	id      Id
	refId   Id
	version uint64
}

const evsMigrationSlotRowSize = 16 + 16 + 8
const evsMigrationSlotCountKey = "replay/slot-count"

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

func (self *evsMigrationSlots) numbered(number uint64) (evsMigrationSlotRow, bool, error) {
	return self.read("replay/slot-order/" + evsMirrorNumber(number))
}

func (self *evsMigrationSlots) point(id Id) (evsMigrationSlotRow, bool, error) {
	return self.read(evsMigrationSlotName(id))
}

func evsMigrationSlotName(id Id) string {
	return "replay/slot-index/" + evsUrlId(id)
}

func (self *evsMigrationSlots) read(key string) (evsMigrationSlotRow, bool, error) {
	var raw [evsMigrationSlotRowSize]byte
	ok, err := evsMigrationReadRow(self.store, key, raw[:])
	return evsMigrationSlotRow{id: Id(raw[:16]), refId: Id(raw[16:32]), version: binary.BigEndian.Uint64(raw[32:])}, ok, err
}

func (self *evsMigrationSlots) write(key string, row evsMigrationSlotRow) error {
	var raw [evsMigrationSlotRowSize]byte
	copy(raw[:16], row.id.Bytes())
	copy(raw[16:32], row.refId.Bytes())
	binary.BigEndian.PutUint64(raw[32:], row.version)
	return aclPrefixWriteStoreFile(self.store, key, raw[:])
}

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

func (self *evsMigrationSlots) noteVersion(refId Id, version uint64, checked *EvsCheckedPayload) error {
	for _, object := range checked.NewObjects {
		if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT {
			if err := self.note(object.Id, refId, version); err != nil {
				return err
			}
		}
	}
	return nil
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
