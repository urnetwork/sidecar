//go:build !ios_extension

package sidecar

import (
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// A path map's part that is held and doesn't read, as a file that rotted on its disk.
var errEvsMapPartUnread = errors.New("evs: a held part of a path map does not read")

// Visits the token paths that a PATH_EPOCH push gives anew, each as it was in an older epoch and as it is in the push's
// (§11.6's map and tail rows): the map's moves from the parts that the mirror holds, then the tail's from the push's own
// checked records. Nothing for any other push, and nothing for the root, whose path is empty in every epoch. A part that
// the mirror lacks is ErrSidecarStoreAbsent, one that doesn't read errEvsMapPartUnread, and one out of shape ErrEvsPushInvalid.
func (self *EvsMirrorStore) eachPathMove(refId Id, statement *EvsStatement, checked *EvsCheckedPayload, visit func(from EvsTokenPath, to EvsTokenPath) error) error {
	push := statement.Push
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) == 0 {
		return nil
	}
	each := func(move *EvsScannedPathMove) error {
		return move.Sources(func(epoch uint64, from EvsTokenPath) error {
			if len(from) == 0 {
				return nil
			}
			return visit(from, move.Path)
		})
	}
	if 0 < len(push.GetPathMapSha256()) {
		for part, partCount := uint32(1), uint32(1); part <= partCount; part += 1 {
			var err error
			if partCount, err = self.eachMapPartMove(refId, push, part, each); err != nil {
				return err
			}
		}
	}
	return checked.eachTailMove(push.GetPathEpoch(), each)
}

// Visits one held map part's moves. The answer is how many parts its map has.
func (self *EvsMirrorStore) eachMapPartMove(refId Id, push *protocol.EvsPush, part uint32, visit func(*EvsScannedPathMove) error) (uint32, error) {
	reader, err := self.Open(EvsMirrorMapPartKey(refId, push.GetPathEpoch(), push.GetPathMapSha256(), part))
	if err != nil {
		return 0, evsMapPartReadError(err)
	}
	defer reader.Close()
	// a part of up to 8 MiB is read at any offset, so what passes the budget lies sealed beside the mirror
	staging := NewBlobWriter(self.store, nil)
	defer staging.Abort()
	if _, err := staging.ReadFrom(reader); err != nil {
		if staging.err == nil {
			// the part's own bytes, and not the copy of them
			err = evsMapPartReadError(err)
		}
		return 0, err
	}
	blob, err := staging.Blob()
	if err != nil {
		return 0, err
	}
	defer blob.Close()
	scan, err := ScanEvsPathMapEnvelope(blob)
	if err != nil {
		return 0, err
	}
	pathMap, err := scan.Walk(visit)
	if err != nil {
		return 0, err
	}
	if pathMap.GetPart() != part || pathMap.GetPathEpoch() != push.GetPathEpoch() {
		return 0, fmt.Errorf("%w: part %d of a path map in the place of part %d", ErrEvsPushInvalid, pathMap.GetPart(), part)
	}
	return pathMap.GetParts(), nil
}

// Visits the tail's moves of a PATH_EPOCH push into epoch, whichever way its records were checked.
func (self *EvsCheckedPayload) eachTailMove(epoch uint64, visit func(*EvsScannedPathMove) error) error {
	if self.tailSection != nil {
		return (&EvsCheckedPathTail{epoch: epoch, section: self.tailSection}).Walk(visit)
	}
	for _, item := range self.TailMoves {
		move, err := ScanEvsTailMove(item, epoch)
		if err != nil {
			return err
		}
		if err := visit(move); err != nil {
			return err
		}
	}
	return nil
}

// What reading a map's part ended with. A store that is locked, and a part that it lacks, keep their own errors.
func evsMapPartReadError(err error) error {
	if errors.Is(err, ErrSidecarStoreFailed) {
		return fmt.Errorf("%w: %w", errEvsMapPartUnread, err)
	}
	return err
}
