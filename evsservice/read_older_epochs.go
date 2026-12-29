// A read by number across a cut-over (§11.9's reply and epochs rows; §11.6's read row): which token path the path had in an epoch
// that the request doesn't name.
//
// A reader names a path in the epochs its floor lets it, so once the copy has dropped the sources, one that holds no
// evidence of an older epoch names the current one alone. The entry keeps the newest four versions, whatever epoch wrote
// them. An older version stands only in a statement under its own epoch's tokens, so the scan below the entry and the
// window (scanBelow) needs the path's token path there. evs holds it already and asks no reader for it:
//
//	entry   the oldest version or removal that the entry holds: the leaf place that its fold recorded is the path's own
//	        change in a statement of that version's epoch
//	map     where the scan comes to a statement of an older epoch, the one above it is the PATH_EPOCH that ended that
//	        epoch. Its committed map, which stays with the ref's history (§11.8's pmap/ row), or its tail names the
//	        path's token path in each epoch before it. The parts are runs ascending by new token path, so a search reads
//	        few of them, each through a spool. A tail in parts is read one part at a time too, and both together at
//	        most EvsSettings.ReadPathMapMaxByteCount a request, in one of the few searches that a network's reads make
//	        at once (read_older_epochs_slots.go)
//	end     the scan ends at the cut-over right below a creation, a path created again after it reading on its new life
//	        alone (owner decision 568), and at one whose map and tail move no such path, which didn't stand there. It
//	        answers 503, the read unfinished, at one whose map evs lacks or can't read: what stands below isn't known
//
// Nothing here decides what a reader takes: it derives its own token path in the served statement's epoch and refuses a
// change of another (evs_proof.go), so a map that names a wrong path hides a version and never passes another file's for it.
// The reply carries no token but the current epoch's and what the statement holds.

package evsservice

import (
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A cut-over's committed map that the store lacks or that doesn't read, or parts of maps and tails past
// ReadPathMapMaxByteCount: the read is unfinished (see the file header).
var errReadPathMap = errors.New("evs: a cut-over's map that a read by number needs")

// Notes the token path of the oldest version or removal that the entry and the window hold in that one's own epoch, from
// its leaf place, where the request names none there, and tells whether it is a creation. A place that its fold didn't
// record, and a prefix's change, which names the prefix, note nothing.
func (self *readAttempt) nameOldest(path *readPath, oldest *EvsNewest) (bool, error) {
	current := EvsHeadCurrentEpoch(self.head.Head)
	if oldest == nil || current == 1 || path.tokens.Root {
		return false, nil
	}
	push, err := self.pushes.at(oldest.CommitVersion)
	if err != nil {
		return false, err
	}
	place := evsLeafPlace{}
	switch {
	case oldest.IndexVersion != nil:
		place = evsLeafPlaceOfVersion(oldest.IndexVersion)
	case oldest.Marker != nil:
		place = evsLeafPlaceOfMarker(oldest.Marker)
	}
	epoch := max(1, push.statement.Push.GetPathEpoch())
	var change *sidecar.EvsCheckedChange
	if tokenPath := path.tokens.In(epoch, current); tokenPath != nil {
		change, _, _, err = self.pushes.changeOf(push, tokenPath)
	} else if place.index != 0 {
		change, _, _, err = self.pushes.changeAt(push, place)
	}
	if err != nil || change == nil {
		return false, err
	}
	if oldest.Marker != nil && len(change.TokenPath) != len(path.tokens.Current) {
		// a path has as many tokens in every epoch, and a prefix fewer
		return false, nil
	}
	path.tokens.note(epoch, change.TokenPath)
	return change.WritesEntry() && change.Change.GetBaseEntryVersion() == 0, nil
}

// The path's token path in epoch, whose newest statement stands at version, from the PATH_EPOCH right above it: nil where
// that one's map and tail don't move the path. Every older epoch that its move names is noted with it.
func (self *readAttempt) tokenPathBefore(path *readPath, version uint64, epoch uint64) (sidecar.EvsTokenPath, error) {
	head := self.head.Head
	if version == head.GetVersion() {
		return nil, nil
	}
	cutOver, err := self.pushes.at(version + 1)
	if err != nil {
		return nil, err
	}
	push := cutOver.statement.Push
	newer := path.tokens.In(push.GetPathEpoch(), EvsHeadCurrentEpoch(head))
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) == 0 || newer == nil {
		return nil, nil
	}
	found := map[uint64]sidecar.EvsTokenPath{}
	take := func(move *sidecar.EvsScannedPathMove) error {
		if !move.Path.Equal(newer) {
			return nil
		}
		return move.Sources(func(source uint64, tokenPath sidecar.EvsTokenPath) error {
			found[source] = tokenPath
			return nil
		})
	}
	give, err := self.engine.pathMapSlots.take(self.ctx, self.repoNetworkId(), self.settings.ReadPathMapConcurrency)
	if err != nil {
		return nil, err
	}
	defer give()
	if err := self.searchPathMap(push, newer, take); err != nil {
		return nil, err
	}
	if len(found) == 0 && len(push.GetPathTailSha256()) != 0 {
		if err := self.tailMoves(cutOver, take); err != nil {
			return nil, err
		}
	}
	for source, tokenPath := range found {
		path.tokens.note(source, tokenPath)
	}
	return path.tokens.ByEpoch[epoch], nil
}

// Visits the moves of the one part of push's committed map whose run can hold newer, by a binary search over the parts.
func (self *readAttempt) searchPathMap(push *protocol.EvsPush, newer sidecar.EvsTokenPath, take func(move *sidecar.EvsScannedPathMove) error) error {
	low, high := uint32(1), uint32(1)
	for part := uint32(1); low <= high; part = low + (high-low)/2 {
		var first, last sidecar.EvsTokenPath
		pathMap, err := self.scanPathMapPart(push, part, func(move *sidecar.EvsScannedPathMove) error {
			if first == nil {
				first = move.Path
			}
			last = move.Path
			return take(move)
		})
		if err != nil {
			return err
		}
		if part == 1 {
			// the first read tells how many there are
			high = pathMap.GetParts()
		}
		switch {
		case first == nil:
			return fmt.Errorf("%w: part %d moves nothing", errReadPathMap, part)
		case newer.Compare(first) < 0:
			high = part - 1
		case 0 < newer.Compare(last):
			low = part + 1
		default:
			return nil
		}
	}
	return nil
}

// Reads one part of push's committed map, its moves visited in order. The commit checked the parts against the map's hash
// and their keys never change, so the part is held to its own names alone.
func (self *readAttempt) scanPathMapPart(push *protocol.EvsPush, part uint32, visit func(move *sidecar.EvsScannedPathMove) error) (*protocol.EvsPathMap, error) {
	object, err := self.cluster.Get(self.ctx, PathMapKey(self.repoId, self.refId, push.GetPathEpoch(), push.GetPathMapSha256(), part))
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		return nil, fmt.Errorf("%w: no part %d", errReadPathMap, part)
	}
	if err != nil {
		return nil, err
	}
	defer object.Body.Close()
	if err := self.countPathMapBytes(object.ByteCount); err != nil {
		return nil, err
	}
	pathMap, err := scanCopyMapPart(hostSpoolPlace(self.engine.host), object, sidecar.NewEvsPathMapHasher(), visit)
	if errors.Is(err, sidecar.ErrEvsPushInvalid) || errors.Is(err, sidecar.ErrEvsTokenInvalid) {
		return nil, fmt.Errorf("%w: part %d: %w", errReadPathMap, part, err)
	}
	if err != nil {
		return nil, err
	}
	if sidecar.Id(pathMap.GetRepoId()) != self.repoId || sidecar.Id(pathMap.GetRefId()) != self.refId ||
		pathMap.GetPathEpoch() != push.GetPathEpoch() || pathMap.GetPart() != part {
		return nil, fmt.Errorf("%w: part %d is another map's", errReadPathMap, part)
	}
	return pathMap, nil
}

// Counts a part that is about to be read: see ReadPathMapMaxByteCount.
func (self *readAttempt) countPathMapBytes(byteCount int64) error {
	self.pathMapByteCount += byteCount
	if self.settings.ReadPathMapMaxByteCount < self.pathMapByteCount {
		return fmt.Errorf("%w: past %d bytes of parts", errReadPathMap, self.settings.ReadPathMapMaxByteCount)
	}
	return nil
}

// Visits the tail moves of a PATH_EPOCH push, from its record or, for one in parts, from the parts its seal names, one part
// held at a time: a tail may take each of a push's 1,024 parts of 1 MiB. The moves stand once it returns without an error.
func (self *readAttempt) tailMoves(push *readPush, visit func(move *sidecar.EvsScannedPathMove) error) error {
	if err := self.pushes.readRecord(push); err != nil {
		return err
	}
	if push.sealParts != nil {
		tail := sidecar.NewEvsPathTailParts(push.statement.Push)
		for part, sealPart := range push.sealParts {
			if err := self.countPathMapBytes(int64(sealPart.Place.GetLength())); err != nil {
				return err
			}
			checked, err := self.pushes.readPart(push, part)
			if err != nil {
				return err
			}
			if err := tail.Add(checked, visit); err != nil {
				return err
			}
		}
		return tail.Finish()
	}
	for _, item := range push.payload.TailMoves {
		move, err := sidecar.ScanEvsTailMove(item, push.statement.Push.GetPathEpoch())
		if err != nil {
			return err
		}
		if err := visit(move); err != nil {
			return err
		}
	}
	return nil
}
