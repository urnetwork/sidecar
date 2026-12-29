//go:build !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The arrival can't take a version, whichever is sent next: another ref went past what the version names. A copy that
// was made by an earlier program can stand so. Only a new copy goes on.
var errEvsReplayOrderPassed = errors.New("evs: the copy is past what a version was written on")

// A move's git-mode refs in their order (evs_replay_order.go). Its rows are sealed beside each ref's log, so a round
// goes on from the one before, and so does one that a stop cut off.
type evsMigrationOrderWalk struct {
	run        *evsReseedRun
	slots      *evsMigrationSlots
	carryPrior bool
	refs       map[Id]*evsMigrationOrderRef
	// the ref whose version ended the walk
	failed *Id
}

// One of them: its result, the chain it must end at, and whether its carried witness says that it moved before.
type evsMigrationOrderRef struct {
	log          *evsMigrationLog
	result       *EvsReseedRef
	throughChain [sha256.Size]byte
	marker       bool
	moved        bool
}

const (
	// how far the ref's versions were read for what they name, and how many rows that gave
	evsMigrationOrderReadName = "order/read"
	// that the entry versions at the ref's paths are kept from its first version on
	evsMigrationOrderKeptName = "order/kept"
	// as far as the round before listed the ref
	evsMigrationOrderListedName = "order/listed"
	evsMigrationOrderLinkSize   = 8 + 16 + 1 + 8

	evsMigrationOrderIsBase  byte = 1
	evsMigrationOrderIsReuse byte = 2
)

// The row of one thing that a ref's version names.
func evsMigrationOrderLinkName(number uint64) string {
	return "order/link/" + evsMirrorNumber(number)
}

// The row of the newest entry version that arrived at a token path.
func evsMigrationOrderPathName(pathSha256 [sha256.Size]byte) string {
	return "order/path/" + hex.EncodeToString(pathSha256[:])
}

// Whether a copied ref is in git mode, by its first statement.
func (self *evsReseedRun) isGitRef(refId Id) (bool, error) {
	statement, err := self.heldStatement(&EvsReseedRef{RefId: refId}, 1)
	if err != nil {
		return false, err
	}
	return statement.Push.GetRefMode() == uint32(protocol.EvsRefMode_EVS_REF_GIT), nil
}

// Replays git-mode refs, each version after what it names of the others. One alone names no other.
func (self *evsReseedRun) reseedMigrationGitRefs(ctx context.Context, slots *evsMigrationSlots, refs []EvsMirrorRef, isFinal bool, carryPrior bool) error {
	walk := &evsMigrationOrderWalk{run: self, slots: slots, carryPrior: carryPrior, refs: map[Id]*evsMigrationOrderRef{}}
	order := newEvsReplayOrder(walk, isFinal, self.repo.client.settings.ReplayOrderMaxPathCount)
	defer func() {
		self.order = nil
		for _, ref := range walk.refs {
			self.result.ArrivedVersionCount += ref.result.Version
		}
	}()
	stopped := func(refId Id, err error) error {
		if err != nil {
			result := walk.refs[refId].result
			result.Stopped = err
			self.result.Refs = append(self.result.Refs, result)
		}
		return err
	}
	for _, ref := range refs {
		if err := stopped(ref.RefId, walk.begin(ctx, order, ref)); err != nil {
			return err
		}
	}
	for _, ref := range order.refs {
		if err := stopped(ref.refId, walk.link(ctx, order, ref)); err != nil {
			return err
		}
	}
	for _, ref := range order.refs {
		if err := stopped(ref.refId, walk.keep(ctx, order, ref)); err != nil {
			return err
		}
	}
	self.order = order
	if err := order.run(ctx); err != nil {
		if walk.failed != nil {
			return stopped(*walk.failed, err)
		}
		return err
	}
	for _, ref := range order.refs {
		if err := stopped(ref.refId, walk.end(ctx, ref)); err != nil {
			return err
		}
	}
	return nil
}

// Adds a ref at the version that arrived.
func (self *evsMigrationOrderWalk) begin(ctx context.Context, order *evsReplayOrder, copied EvsMirrorRef) error {
	ref := &evsMigrationOrderRef{
		log: &evsMigrationLog{store: self.run.store.store, repoId: self.run.repo.repoId, refId: copied.RefId},
		result: &EvsReseedRef{
			RefId: copied.RefId, MirrorVersion: copied.Version, Chain: EvsChainStart(self.run.repo.repoId, copied.RefId),
		},
		throughChain: copied.Chain,
	}
	self.refs[copied.RefId] = ref
	if err := self.run.beginMigrationRef(ctx, ref.log, ref.result, self.carryPrior, func(marker *evsMigrationPriorMarker) {
		ref.marker, ref.moved = marker != nil, marker != nil && marker.moved
	}); err != nil {
		return err
	}
	ordered := order.add(copied.RefId, copied.Version, ref.result.Version)
	listed, err := evsMigrationReadVersion(ref.log.store, ref.log.name(evsMigrationOrderListedName))
	ordered.epochThrough = listed
	return err
}

// Reads what the ref's versions name, those that no round read yet from their records.
func (self *evsMigrationOrderWalk) link(ctx context.Context, order *evsReplayOrder, ordered *evsReplayOrderRef) error {
	ref := self.refs[ordered.refId]
	var read [8 + 8]byte
	if _, err := evsMigrationReadRow(ref.log.store, ref.log.name(evsMigrationOrderReadName), read[:]); err != nil {
		return err
	}
	through, count := binary.BigEndian.Uint64(read[:8]), binary.BigEndian.Uint64(read[8:])
	links := make([]evsReplayOrderLink, 0, count)
	for number := range count {
		var row [evsMigrationOrderLinkSize]byte
		found, err := evsMigrationReadRow(ref.log.store, ref.log.name(evsMigrationOrderLinkName(number+1)), row[:])
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("%w: the order of ref %s stopped at row %d of %d", ErrSidecarStoreFailed, ordered.refId, number, count)
		}
		links = append(links, evsReplayOrderLink{
			version: binary.BigEndian.Uint64(row[:8]), refId: Id(row[8:24]), isBase: row[24]&evsMigrationOrderIsBase != 0,
			isReuse: row[24]&evsMigrationOrderIsReuse != 0, epoch: binary.BigEndian.Uint64(row[25:]),
		})
	}
	for version := through + 1; version <= ordered.through; version += 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		statement, content, err := self.orderPush(ordered, version)
		if err != nil {
			return err
		}
		named, err := evsReplayOrderLinks(version, statement, content.Payload)
		content.Close()
		if err != nil {
			return err
		}
		if len(named) == 0 && version < ordered.through {
			continue
		}
		for _, link := range named {
			var row [evsMigrationOrderLinkSize]byte
			binary.BigEndian.PutUint64(row[:8], link.version)
			copy(row[8:24], link.refId[:])
			if link.isBase {
				row[24] |= evsMigrationOrderIsBase
			}
			if link.isReuse {
				row[24] |= evsMigrationOrderIsReuse
			}
			binary.BigEndian.PutUint64(row[25:], link.epoch)
			count += 1
			if err := aclPrefixWriteStoreFile(ref.log.store, ref.log.name(evsMigrationOrderLinkName(count)), row[:]); err != nil {
				return err
			}
			links = append(links, link)
		}
		binary.BigEndian.PutUint64(read[:8], version)
		binary.BigEndian.PutUint64(read[8:], count)
		if err := aclPrefixWriteStoreFile(ref.log.store, ref.log.name(evsMigrationOrderReadName), read[:]); err != nil {
			return err
		}
	}
	return order.link(ordered, links, func(refId Id) (bool, error) {
		// one that this copy has in another mode
		_, held, err := self.run.store.Ref(refId)
		return held, err
	})
}

// Keeps the entry versions of what arrived of a cited ref before any version cited it, or by an earlier program.
func (self *evsMigrationOrderWalk) keep(ctx context.Context, order *evsReplayOrder, ordered *evsReplayOrderRef) error {
	if !ordered.isKept {
		return nil
	}
	log := self.refs[ordered.refId].log
	kept, err := evsMigrationReadVersion(log.store, log.name(evsMigrationOrderKeptName))
	if err != nil || kept != 0 {
		return err
	}
	for version := uint64(1); version <= ordered.sent; version += 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		statement, content, err := self.orderPush(ordered, version)
		if err != nil {
			return err
		}
		err = order.note(ordered, self.run.store, statement, content)
		content.Close()
		if err != nil {
			return err
		}
	}
	return evsMigrationWriteVersion(log.store, log.name(evsMigrationOrderKeptName), 1)
}

// Notes how far this round listed the ref, and has a whole one's witness checked.
func (self *evsMigrationOrderWalk) end(ctx context.Context, ordered *evsReplayOrderRef) error {
	ref := self.refs[ordered.refId]
	if err := evsMigrationWriteVersion(ref.log.store, ref.log.name(evsMigrationOrderListedName), ordered.through); err != nil {
		return err
	}
	if ordered.isWaiting {
		return nil
	}
	return self.run.endMigrationRef(ctx, ref.log, ref.result, ref.throughChain, ref.marker)
}

// See evsReplayOrderWalk.
func (self *evsMigrationOrderWalk) orderPush(ref *evsReplayOrderRef, version uint64) (*EvsStatement, *evsPushContent, error) {
	return self.run.orderPush(ref.refId, version)
}

// The push at a held ref's version, checked, the changes of one in parts on disk.
func (self *evsReseedRun) orderPush(refId Id, version uint64) (*EvsStatement, *evsPushContent, error) {
	ref := &EvsReseedRef{RefId: refId}
	statement, err := self.heldStatement(ref, version)
	if err != nil {
		return nil, nil, err
	}
	var spool *evsChangeSpool
	if statement.Push.GetPartCount() != 0 {
		spool = newEvsChangeSpool(self.store.store, NewBlobBudget(0))
	}
	held, err := self.heldVersionWithin(ref, version, spool)
	if err != nil {
		if spool != nil {
			spool.close()
		}
		return nil, nil, err
	}
	return held.statement, &evsPushContent{Payload: held.checked, spool: spool}, nil
}

// See evsReplayOrderWalk: a version that doesn't go stops the move.
func (self *evsMigrationOrderWalk) orderSend(ctx context.Context, ordered *evsReplayOrderRef, version uint64) (bool, error) {
	ref := self.refs[ordered.refId]
	err := self.run.sendMigrationVersion(ctx, ref.log, self.slots, ref.result, version, ref.moved)
	if err != nil {
		self.failed = &ordered.refId
		isGone := IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH) ||
			IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE)
		if isGone && ordered.namesNext() {
			err = fmt.Errorf("%w: %w", errEvsReplayOrderPassed, err)
		}
	}
	return false, err
}

// See evsReplayOrderWalk.
func (self *evsMigrationOrderWalk) orderEntryVersion(refId Id, pathSha256 [sha256.Size]byte) (uint64, error) {
	log := self.refs[refId].log
	return evsMigrationReadVersion(log.store, log.name(evsMigrationOrderPathName(pathSha256)))
}

// See evsReplayOrderWalk.
func (self *evsMigrationOrderWalk) keepOrderEntryVersion(refId Id, pathSha256 [sha256.Size]byte, entryVersion uint64) error {
	log := self.refs[refId].log
	return evsMigrationWriteVersion(log.store, log.name(evsMigrationOrderPathName(pathSha256)), entryVersion)
}
