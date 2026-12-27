// What a write asks for along with its read of a path: the records of the version that this device wrote there last. The
// next version's plan opens the one before it, for the slot key it goes on under or for the difference it keeps, and
// asking for its records with the path saves the second request that the plan sends otherwise
// (EvsRepo.fetchVersionMissing). A session's claim is written this way again and again.
//
// Only ids and places are kept, no content and no key, in memory: evs sends the bytes anew each time, and they are checked as
// a second request's are. Where somebody else wrote the path since, what comes along is of no use, and the plan asks as before.

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol"
)

const (
	// The paths a client remembers at most. Past it all are forgotten, which costs each one request more.
	evsAlongPathCount = 1024
	// The most that a write asks for before it knows that it needs it. A longer chain is asked for as before.
	evsAlongMaxByteCount  = 64 * 1024
	evsAlongMaxRangeCount = 32
)

// Whose records are remembered: one path of one ref.
type evsAlongKey struct {
	repoId Id
	refId  Id
	path   string
}

// Where a version's records lie, and its slots.
type evsAlong struct {
	ranges  []*protocol.EvsReadRange
	slotIds [][]byte
}

// Notes what this device's push wrote at path. A version whose records are many or large forgets the path, and so does a
// removal, or a version that its entry holds whole.
func (self *evsClientEpochs) noteAlong(repoId Id, refId Id, path string, chain []*protocol.EvsLocator, slotIds []Id) {
	along := &evsAlong{}
	byteCount := uint64(0)
	for _, locator := range chain {
		ranges, err := evsLocatorRanges(locator)
		for _, readRange := range ranges {
			byteCount += uint64(readRange.GetLength())
		}
		along.ranges = append(along.ranges, ranges...)
		if err != nil || evsAlongMaxByteCount < byteCount || evsAlongMaxRangeCount < len(along.ranges) {
			along.ranges = nil
			break
		}
	}
	for _, slotId := range slotIds {
		along.slotIds = append(along.slotIds, slotId.Bytes())
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := evsAlongKey{repoId: repoId, refId: refId, path: path}
	delete(self.along, key)
	if len(along.ranges) == 0 {
		return
	}
	if evsAlongPathCount <= len(self.along) {
		clear(self.along)
	}
	self.along[key] = along
}

// The read of paths' newest versions for a write, each with what this device wrote there last.
func (self *EvsRepo) alongPaths(refId Id, paths []string) []*evsReadPath {
	epochs := self.client.epochs
	epochs.stateLock.Lock()
	defer epochs.stateLock.Unlock()
	readPaths := make([]*evsReadPath, 0, len(paths))
	for _, path := range paths {
		readPaths = append(readPaths, &evsReadPath{path: path, along: epochs.along[evsAlongKey{repoId: self.repoId, refId: refId, path: path}]})
	}
	return readPaths
}
