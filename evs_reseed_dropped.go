//go:build !ios_extension

// What a DROP took, as a re-seed and a store's move carry it on (DESIGN §11.13's re-seed row, §11.13.1's copy row,
// §11.9's serve row; EVS2-M10-22). A store an erasure ran in serves the version's inline content as zeros and its
// segments and slots not at all, so the store the history goes to can only have it the same way. It takes that where the
// DROP proves it (evsservice/reseed_dropped.go), so each call names the DROPs that took what its push comes without:
//
//	drops     the DROPs and cancels of the ref in the history the walk itself holds, read once a ref and only when
//	          something is found missing; a drop a later cancel names proves nothing
//	zeros     an entry version held as zeros is listed by such a DROP, or the walk ends, ErrEvsEntryRefused: zeros no
//	          DROP took are a store withholding content
//	absent    a segment or slot the source did not serve, or the mirror no longer holds, is left out where every version
//	          of its push naming it is listed by a DROP whose window passed by this device's clock. One no entry left
//	          names was named by a version held as zeros
//	held      whatever the mirror still holds goes back, whatever DROP lists it. A mirror takes what a DROP listed out of
//	          its own copies once evs reported that DROP done, so what it holds is of a DROP it never learned the end of,
//	          which a cancel this device never saw may have called off. The DROP takes it at the store it goes to
//	withheld  only a DROP that the store the walk goes to reports done, which nothing undoes, holds back what a mirror
//	          still holds: the inline content of a version it lists goes as zeros, and the segments and slots that no
//	          kept version of any ref names stay out, so that store is not given again what its own job deleted. Where the
//	          walk knows how far that store is (EvsReseedArgs.Stored), a DROP in its history counts as done too from its
//	          job's start on, in whatever phase, and once the store lists it no more, as it does 30 d after its end
//	unheard   a mirror of a device that was off may end before a DROP. So a walk that knows how far the store is looks,
//	          before it sends anything, at what that store's history has past the mirror's: a DROP there ends the walk,
//	          ErrEvsReseedDropUnheard, until the mirror's sync brought it. A question that isn't answered ends it as well.
//	          A ref that the store has with another history sends nothing, since no sync brings its DROPs here, and one with
//	          a DROP that the mirror can't read sends only what lies past the store's head. Both are told as not brought
//	deleted   a store lists nothing of a deleted repo, though it takes its history back. There the walk names the mirror's
//	          own heads, from the newest down, as the end of a re-seed does, till the store has one of them
//	source    while a move copies its source (evs_migration_objects.go), a DROP may commit past the head it lists: content
//	          missing that no DROP below it took makes the copy list the source again, ErrEvsReadStale, where the head
//	          has moved
//
// The DROP goes on in its own turn as every other push does, and the destination's job runs it again. Its signer was
// held to the source's log by whoever took it from there, a mirror's sync or a move's copy.
//
// Not safe for concurrent use: an evsReplayDrops is one ref's walk's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The DROPs of one ref through a version, by which a walk goes on past what they took.
type evsReplayDrops struct {
	now     time.Time
	through uint64
	// the ref's verified statement at a version, and a DROP's body as its record holds it
	statementAt func(version uint64) (*EvsStatement, error)
	dropAt      func(ctx context.Context, version uint64, statement *EvsStatement) (*EvsCheckedDrop, error)
	// judges a DROP's signer; nil where whoever kept the history did
	signedBy func(statement *EvsStatement, cancel bool) error

	// nil until read
	held   *evsHeldDrops
	proofs map[uint64]*protocol.EvsReseedDrop
	// the versions that were not held, any of which may be a drop or a cancel
	unread []uint64
	// whether a version that is held and can't be read is one of those too, and no error
	passes bool
}

// Reads the ref's DROPs and cancels, once.
func (self *evsReplayDrops) read(ctx context.Context) error {
	if self.held != nil {
		return nil
	}
	held, proofs := newEvsHeldDrops(), map[uint64]*protocol.EvsReseedDrop{}
	for version := uint64(1); version <= self.through; version += 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		statement, err := self.statementAt(version)
		if self.isUnread(ctx, version, err) {
			continue
		}
		if err != nil {
			return err
		}
		if statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) == 0 {
			continue
		}
		drop, err := self.dropAt(ctx, version, statement)
		if self.isUnread(ctx, version, err) {
			continue
		}
		if err != nil {
			return err
		}
		if drop == nil || drop.History == nil {
			err := fmt.Errorf("%w: a drop's push with no body", ErrEvsMirrorRecordInvalid)
			if self.isUnread(ctx, version, err) {
				continue
			}
			return err
		}
		if self.signedBy != nil {
			if err := self.signedBy(statement, drop.Cancel()); errors.Is(err, ErrEvsStatementRefused) {
				// no reader's to follow
				continue
			} else if err != nil {
				return err
			}
		}
		if err := held.addSigned(version, statement, drop); self.isUnread(ctx, version, err) {
			continue
		} else if err != nil {
			return err
		}
		proofs[version] = &protocol.EvsReseedDrop{Statement: statement.Bytes, Body: drop.Body}
	}
	self.held, self.proofs = held, proofs
	return nil
}

// Whether err leaves the version among those unread.
func (self *evsReplayDrops) isUnread(ctx context.Context, version uint64, err error) bool {
	if err == nil || ctx.Err() != nil || !self.passes && !errors.Is(err, ErrEvsReseedMirrorPartial) {
		return false
	}
	self.unread = append(self.unread, version)
	return true
}

// The DROP listing each change of the push at version that came as zeros, by the DROP's version.
func (self *evsReplayDrops) elided(ctx context.Context, version uint64, statement *EvsStatement, walk evsChangeWalk) (map[uint64]bool, error) {
	took := map[uint64]bool{}
	err := walk(func(change *EvsCheckedChange) error {
		if !change.Elided {
			return nil
		}
		if err := self.read(ctx); err != nil {
			return err
		}
		drop := self.held.dropOf(&EvsVerifiedStatement{Statement: statement, Version: version}, change)
		if drop == nil {
			return fmt.Errorf("%w: an entry version held as zeros that no DROP took", ErrEvsEntryRefused)
		}
		took[drop.version] = true
		return nil
	})
	return took, err
}

// Whether executed DROPs took every version of the push at version that names an object, as names finds it in an entry,
// and those DROPs, by version.
func (self *evsReplayDrops) absent(ctx context.Context, version uint64, statement *EvsStatement, walk evsChangeWalk, names func(entry *protocol.EvsEntryVersion) bool) (map[uint64]bool, bool, error) {
	if err := self.read(ctx); err != nil {
		return nil, false, err
	}
	epoch := max(1, statement.Push.GetPathEpoch())
	took, tookElided := map[uint64]bool{}, map[uint64]bool{}
	named, kept := false, false
	err := walk(func(change *EvsCheckedChange) error {
		if kept || !change.WritesEntry() {
			return nil
		}
		if change.Elided {
			if drop := self.held.dropOf(&EvsVerifiedStatement{Statement: statement, Version: version}, change); drop != nil {
				tookElided[drop.version] = true
			}
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		if !names(entry) {
			return nil
		}
		drop := self.executed(version, epoch, change.TokenPath, entry.GetVersion())
		if drop == nil {
			kept = true
			return nil
		}
		took[drop.version] = true
		named = true
		return nil
	})
	switch {
	case err != nil || kept:
		return nil, false, err
	case named:
		return took, true, nil
	}
	return tookElided, 0 < len(tookElided), nil
}

// The DROP past commitVersion listing a path's version whose window passed by this device's clock, nil for none. The
// DROPs are read.
func (self *evsReplayDrops) executed(commitVersion uint64, epoch uint64, tokenPath EvsTokenPath, version uint64) *evsHeldDrop {
	drop := self.held.listing(commitVersion, epoch, tokenPath, version)
	if drop == nil || self.now.Before(evsTime(drop.lists.History().GetNotBeforeMs())) {
		return nil
	}
	return drop
}

// The proofs of the DROPs at versions, in the order they committed.
func (self *evsReplayDrops) proofsOf(versions map[uint64]bool) []*protocol.EvsReseedDrop {
	proofs := []*protocol.EvsReseedDrop{}
	for _, version := range slices.Sorted(maps.Keys(versions)) {
		proofs = append(proofs, self.proofs[version])
	}
	return proofs
}

// Whether an entry names a segment.
func evsEntryNamesSegment(segmentId []byte) func(entry *protocol.EvsEntryVersion) bool {
	return func(entry *protocol.EvsEntryVersion) bool {
		return slices.ContainsFunc(entry.GetChain(), func(locator *protocol.EvsLocator) bool { return bytes.Equal(locator.GetId(), segmentId) })
	}
}

// Whether an entry names a slot.
func evsEntryNamesSlot(slotId []byte) func(entry *protocol.EvsEntryVersion) bool {
	return func(entry *protocol.EvsEntryVersion) bool {
		return slices.ContainsFunc(entry.GetSlotIds(), func(id []byte) bool { return bytes.Equal(id, slotId) })
	}
}

// The DROPs among what the mirror holds of ref, for the ref the walk is at.
func (self *evsReseedRun) refDrops(ref *EvsReseedRef) *evsReplayDrops {
	if self.drops == nil || self.dropsRefId != ref.RefId {
		self.drops, self.dropsRefId = self.newRefDrops(ref), ref.RefId
	}
	return self.drops
}

// The DROPs of ref up to the version the mirror holds, read from its statements as they are asked for.
func (self *evsReseedRun) newRefDrops(ref *EvsReseedRef) *evsReplayDrops {
	return &evsReplayDrops{
		now: self.repo.client.clock.Now(), through: ref.MirrorVersion, passes: self.stored != nil,
		statementAt: func(version uint64) (*EvsStatement, error) { return self.heldStatement(ref, version) },
		dropAt: func(ctx context.Context, version uint64, statement *EvsStatement) (*EvsCheckedDrop, error) {
			held, err := self.heldVersion(ref, version)
			if err != nil {
				return nil, err
			}
			return held.checked.Drop, nil
		},
	}
}

// The DROPs of the source's log a move copies, through the head it listed.
func (self *evsMirrorRun) migrationDrops(log *evsMigrationLog, head *EvsVerifiedHead) *evsReplayDrops {
	if self.replayDrops == nil {
		self.replayDrops = self.mirror.client.Repo(self.mirror.repoId).replayDrops(head, func(version uint64) (*EvsStatement, error) {
			statement, err := log.checked(version)
			if err != nil {
				return nil, err
			}
			return statement.Statement, nil
		})
	}
	return self.replayDrops
}

// The DROPs evs serves of head's ref, statementAt giving the ref's verified statement at a version, each signer judged
// here.
func (self *EvsRepo) replayDrops(head *EvsVerifiedHead, statementAt func(version uint64) (*EvsStatement, error)) *evsReplayDrops {
	return &evsReplayDrops{
		now: self.client.clock.Now(), through: head.Version, statementAt: statementAt,
		dropAt: func(ctx context.Context, version uint64, statement *EvsStatement) (*EvsCheckedDrop, error) {
			// a later drop may have taken what this push itself wrote
			content, err := self.pushContentElided(ctx, head, &EvsVerifiedStatement{Statement: statement, Version: version})
			if err != nil {
				return nil, err
			}
			defer content.Close()
			return content.Payload.Drop, nil
		},
		signedBy: func(statement *EvsStatement, cancel bool) error {
			return evsDropSignedBy(self.client.verifier, statement, self.repoId, cancel)
		},
	}
}

// What a move's copy answers for content its source did not serve, err unless the ref moved past the listed head: a DROP
// that committed since may have taken it, so the copy lists the source again, ErrEvsReadStale.
func (self *evsMirrorRun) migrationListAgain(ctx context.Context, head *EvsVerifiedHead, err error) error {
	heads, _, _, listErr := self.mirror.listHeadsFrom(ctx)
	if listErr != nil {
		return listErr
	}
	for _, summary := range heads {
		if bytes.Equal(summary.GetRefId(), head.RefId.Bytes()) && head.Version < summary.GetVersion() {
			return fmt.Errorf("%w: %w", ErrEvsReadStale, err)
		}
	}
	return err
}

// Holds what a version comes without to the DROPs that took it, answered by version: an entry version held as zeros, and
// one the mirror still holds whose inline content a DROP done there took, which the calls then carry as zeros too.
func (self *evsReseedRun) holdDropped(ctx context.Context, ref *EvsReseedRef, version uint64, held *evsReseedHeld, walk evsChangeWalk) (map[uint64]bool, error) {
	drops := self.refDrops(ref)
	took, err := drops.elided(ctx, version, held.statement, walk)
	if err != nil || self.withheld == nil {
		return took, err
	}
	if err := drops.read(ctx); err != nil {
		return nil, err
	}
	held.zeroed = map[int]bool{}
	epoch := max(1, held.statement.Push.GetPathEpoch())
	writes := 0
	err = walk(func(change *EvsCheckedChange) error {
		if !change.WritesEntry() {
			return nil
		}
		index := writes
		writes += 1
		if change.Elided {
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		if !slices.ContainsFunc(entry.GetChain(), func(locator *protocol.EvsLocator) bool {
			return locator.GetKind() == uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE)
		}) {
			return nil
		}
		if drop := self.doneThere(drops, version, epoch, change.TokenPath, entry.GetVersion()); drop != nil {
			held.zeroed[index] = true
			took[drop.version] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(held.zeroed) != 0 && held.payload != nil {
		held.payload, _, err = held.zeroEntries(held.payload, false, 0)
	}
	return took, err
}

// payload, a one-part push's or a part's, with the entry versions held.zeroed names as zeros, writes the count of the
// push's writes before it, and the count through it.
func (self *evsReseedHeld) zeroEntries(payload []byte, part bool, writes int) ([]byte, int, error) {
	if len(self.zeroed) == 0 {
		return payload, writes, nil
	}
	payload = bytes.Clone(payload)
	entries, err := EvsEntryVersionItems(payload, part)
	if err != nil {
		return nil, 0, err
	}
	for index, entry := range entries {
		if self.zeroed[writes+index] {
			clear(entry)
		}
	}
	return payload, writes + len(entries), nil
}

// The DROP past commitVersion listing a path's version that the store the walk goes to reports done, nil for none. The
// DROPs are read.
func (self *evsReseedRun) doneThere(drops *evsReplayDrops, commitVersion uint64, epoch uint64, tokenPath EvsTokenPath, version uint64) *evsHeldDrop {
	drop := drops.held.listing(commitVersion, epoch, tokenPath, version)
	if drop == nil || !self.doneDropIds[string(drop.lists.History().GetDropId())] {
		return nil
	}
	return drop
}

// How many of the mirror's heads of a ref a walk names to a store that lists none.
const evsReseedAskStoredMaxCount = 1024

// Finds how far a store that lists nothing of the repo has each ref: see the file header's deleted row. A ref it has as no
// head named here, further on or with another history, stands apart.
func (self *evsReseedRun) askStored(ctx context.Context, refs []*EvsMirrorRef) error {
	self.stored = map[Id]*EvsReseedStored{}
	for _, ref := range refs {
		if ref.Version == 0 {
			continue
		}
		// the chain at each version, as far as the mirror holds the statements up to it
		chains := map[uint64][sha256.Size]byte{}
		chain := EvsChainStart(self.repo.repoId, ref.RefId)
		for version := uint64(1); version <= ref.Version; version += 1 {
			if err := ctx.Err(); err != nil {
				return err
			}
			statement, err := self.heldStatement(&EvsReseedRef{RefId: ref.RefId}, version)
			if err != nil {
				break
			}
			pushId, err := IdFromBytes(statement.Push.GetPushId())
			if err != nil {
				break
			}
			chain = EvsChainNext(chain, pushId, statement.Sha256)
			chains[version] = chain
		}
		chains[ref.Version] = ref.Chain
		self.apart[ref.RefId] = true
		for version := ref.Version; 0 < version && ref.Version-version < evsReseedAskStoredMaxCount; version -= 1 {
			chain, ok := chains[version]
			if !ok {
				continue
			}
			_, err := self.post(ctx, &protocol.EvsReseedRequest{End: &protocol.EvsReseedEnd{RefId: ref.RefId.Bytes(), Version: version, Chain: chain[:]}})
			if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE) {
				continue
			}
			if err != nil && !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
				return err
			}
			if err == nil {
				self.stored[ref.RefId] = &EvsReseedStored{Version: version, Chain: chain}
			}
			delete(self.apart, ref.RefId)
			break
		}
	}
	return nil
}

// Holds the mirror to how far the store has each ref, before anything is sent: see the file header's unheard row.
func (self *evsReseedRun) holdToStored(ctx context.Context, refs []*EvsMirrorRef) error {
	for _, ref := range refs {
		stored := self.stored[ref.RefId]
		if stored == nil || ref.Version == 0 {
			continue
		}
		if stored.Version == ref.Version {
			self.apart[ref.RefId] = stored.Chain != ref.Chain
			continue
		}
		// what both have the statement of, the same one where one goes on from the other
		own, err := self.held(EvsMirrorStatementKey(ref.RefId, min(ref.Version, stored.Version)))
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			// no telling whether a DROP came between either
			self.unsure[ref.RefId] = stored.Version
			continue
		}
		there, err := self.statementsThere(ctx, ref.RefId, min(ref.Version, stored.Version), stored.Version, ref.Version < stored.Version)
		if err != nil {
			return err
		}
		if !bytes.Equal(there[0].Bytes, own) {
			self.apart[ref.RefId] = true
			continue
		}
		if slices.ContainsFunc(there[1:], evsStatementDrops) {
			return fmt.Errorf("%w: ref %s", ErrEvsReseedDropUnheard, ref.RefId)
		}
	}
	return nil
}

// Whether a statement's push is a DROP or a cancel.
func evsStatementDrops(statement *EvsStatement) bool {
	return statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) != 0
}

// The statements the store the walk goes to has of a ref, from version on: that one alone, or through the version given.
func (self *evsReseedRun) statementsThere(ctx context.Context, refId Id, version uint64, through uint64, all bool) ([]*EvsStatement, error) {
	client := self.repo.client
	replyByteLimit := int64(0)
	if !all {
		through, replyByteLimit = version, client.verifier.movedFoldReplyByteCount()
	}
	read, err := client.readLogWithin(ctx, self.repo.repoId, refId, version, through, replyByteLimit)
	if err != nil {
		return nil, err
	}
	statements := []*EvsStatement{}
	for i, each := range read {
		if each.GetVersion() != version+uint64(i) {
			return nil, fmt.Errorf("%w: a log that skips version %d", ErrEvsChainBroken, version+uint64(i))
		}
		statement, err := ParseEvsStatement(each.GetStatement())
		if errors.Is(err, ErrEvsFormatUnsupported) {
			statement, err = ParseEvsStatementFormat2(each.GetStatement())
		}
		if err != nil {
			return nil, err
		}
		statements = append(statements, statement)
	}
	if uint64(len(statements)) != through-version+1 {
		return nil, fmt.Errorf("%w: a log with no version %d below its head", ErrEvsChainBroken, version+uint64(len(statements)))
	}
	return statements, nil
}

// Whether the store the walk goes to deleted what a DROP of ref lists, for good. Of one that its table doesn't have, its
// history alone says so (stored, nil where that isn't known). An executing one counts in every phase: its job deletes in
// rounds, what is young last, and never looks again at what it took. No later cancel stops it, and one that came before is in
// the store's history, which the mirror has.
func (self *evsReseedRun) ranThere(table *evsDropTable, drop *evsHeldDrop, stored *EvsReseedStored) bool {
	for _, status := range table.statuses {
		if !bytes.Equal(status.GetDropId(), drop.dropId.Bytes()) {
			continue
		}
		return status.GetState() == protocol.EvsDropState_EVS_DROP_DONE ||
			self.stored != nil && status.GetState() == protocol.EvsDropState_EVS_DROP_EXECUTING
	}
	at := table.at
	if at.IsZero() {
		at = self.repo.client.clock.Now()
	}
	return stored != nil && drop.version <= stored.Version && !at.Before(evsTime(drop.lists.History().GetNotBeforeMs()))
}

// Holds what the mirror can't read of ref to the store's history: a DROP there leaves everything the store has of the ref
// unsure.
func (self *evsReseedRun) holdUnread(ctx context.Context, ref *EvsMirrorRef, drops *evsReplayDrops) error {
	stored := self.stored[ref.RefId]
	if stored == nil || self.unsure[ref.RefId] != 0 {
		return nil
	}
	for _, version := range drops.unread {
		if stored.Version < version {
			break
		}
		if self.unlisted {
			// nothing tells
			self.unsure[ref.RefId] = stored.Version
			break
		}
		there, err := self.statementsThere(ctx, ref.RefId, version, version, false)
		if err != nil {
			return err
		}
		if evsStatementDrops(there[0]) {
			self.unsure[ref.RefId] = stored.Version
			break
		}
	}
	return nil
}

// Reads which segments and slots the mirror still holds that a DROP done at the store the walk goes to took: those a
// version such a DROP lists names and no other version of any ref the mirror holds. A walk that doesn't know how far the
// store is asks for its DROPs where the mirror holds one, sends everything where it gets no answer, and, since a mirror held
// only in part tells nothing of what a missing version names, there too. One that knows always asks, unlisted aside, for a
// store that lists nothing of the repo, and what it can't read it doesn't count: a store that ran a DROP has what another
// version names.
func (self *evsReseedRun) readWithheld(ctx context.Context, refs []*EvsMirrorRef) error {
	table := &evsDropTable{}
	if self.stored != nil && !self.unlisted {
		var err error
		if table, err = self.repo.dropTable(ctx); err != nil {
			return err
		}
	}
	if !self.format2 {
		return nil
	}
	dropping := false
	refDrops := make([]*evsReplayDrops, len(refs))
	for i, ref := range refs {
		drops := self.newRefDrops(&EvsReseedRef{RefId: ref.RefId, MirrorVersion: ref.Version})
		if err := drops.read(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// the walk stops where it meets what cannot be read
			return nil
		}
		if self.stored == nil && len(drops.unread) != 0 {
			return nil
		}
		if err := self.holdUnread(ctx, ref, drops); err != nil {
			return err
		}
		dropping = dropping || 0 < len(drops.held.drops)
		refDrops[i] = drops
	}
	if self.stored == nil && dropping {
		// one that does not say has none done: what the mirror holds is then sent, and nothing is lost by it
		answered, err := self.repo.dropTable(ctx)
		if err != nil {
			return ctx.Err()
		}
		table = answered
	}
	self.doneDropIds = map[string]bool{}
	for i, ref := range refs {
		if self.apart[ref.RefId] {
			continue
		}
		for _, drop := range refDrops[i].held.drops {
			if self.ranThere(table, drop, self.stored[ref.RefId]) {
				self.doneDropIds[string(drop.dropId.Bytes())] = true
			}
		}
		// one done there that the mirror has nothing of, though the heads say nothing of it
		if self.stored != nil && self.unsure[ref.RefId] == 0 && slices.ContainsFunc(table.statuses, func(status *protocol.EvsDropStatus) bool {
			return status.GetState() == protocol.EvsDropState_EVS_DROP_DONE && bytes.Equal(status.GetRefId(), ref.RefId.Bytes()) &&
				!slices.ContainsFunc(refDrops[i].held.drops, func(drop *evsHeldDrop) bool { return bytes.Equal(drop.dropId.Bytes(), status.GetDropId()) })
		}) {
			return fmt.Errorf("%w: ref %s", ErrEvsReseedDropUnheard, ref.RefId)
		}
	}
	if len(self.doneDropIds) == 0 {
		return nil
	}
	// each version's names to visit, whether a DROP done there lists it told; false where one could not be read
	names := func(i int, visit func(id []byte, taken bool)) (bool, error) {
		walk := &EvsReseedRef{RefId: refs[i].RefId, MirrorVersion: refs[i].Version}
		if self.apart[walk.RefId] {
			// nothing of it goes
			return true, nil
		}
		for version := self.unsure[walk.RefId] + 1; version <= walk.MirrorVersion; version += 1 {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			held, err := self.heldVersion(walk, version)
			if err != nil && self.stored != nil && ctx.Err() == nil {
				continue
			}
			if err != nil {
				return false, ctx.Err()
			}
			epoch := max(1, held.statement.Push.GetPathEpoch())
			if protocol.EvsRefMode(held.statement.Push.GetRefMode()) != protocol.EvsRefMode_EVS_REF_FILE {
				// a git push's history segments, which no entry version names
				for _, object := range held.checked.NewObjects {
					visit(object.Id, false)
				}
			}
			for _, change := range held.checked.Changes {
				if !change.WritesEntry() || change.Elided {
					continue
				}
				entry := &protocol.EvsEntryVersion{}
				if err := proto.Unmarshal(change.EntryVersion, entry); err != nil && self.stored != nil {
					continue
				} else if err != nil {
					return false, nil
				}
				taken := self.doneThere(refDrops[i], version, epoch, change.TokenPath, entry.GetVersion()) != nil
				for _, locator := range entry.GetChain() {
					if locator.GetKind() != uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE) {
						visit(locator.GetId(), taken)
					}
				}
				for _, slotId := range entry.GetSlotIds() {
					visit(slotId, taken)
				}
			}
		}
		return true, nil
	}
	withheld := map[string]bool{}
	for i := range refs {
		if len(refDrops[i].held.drops) == 0 {
			continue
		}
		if whole, err := names(i, func(id []byte, taken bool) {
			if taken {
				withheld[string(id)] = true
			}
		}); err != nil || !whole {
			return err
		}
	}
	for i := range refs {
		if whole, err := names(i, func(id []byte, taken bool) {
			if !taken {
				delete(withheld, string(id))
			}
		}); err != nil || !whole {
			return err
		}
	}
	self.withheld = withheld
	return nil
}
