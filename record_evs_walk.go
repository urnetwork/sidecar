//go:build !ios_extension

// Where a reader of a record stream reads on from. A stream's log grows by every entry its writer files, and its readers
// look at it after each push, so a walk from its first statement each time costs evs and the device the whole log a push.
// The walk of a stream therefore leaves what the statements after it are judged by, and the next reads only those:
//
//	start     the version reached and C there, which commit to every statement before them; C at each version a later push
//	          may still be based on; the last push's fields that the next one's are held to (evsCheckWalkStep); the
//	          EvsMoved boundary the history was held to; and the ref's count of reseeds as its pin was asked. All of it is
//	          this device's own, made by a walk from C_0 or by one that went on from such a walk, and held in memory
//	          alone: a restart walks from C_0 again
//	on        a walk goes on from a start only under the same boundary and count of reseeds, at or above its version, with
//	          the ref's pin at or above it, and where the statements read chain from C there to the fresh head's: then the
//	          statements before it are the ones walked, whatever evs served, and each one after it takes every check a
//	          walk from C_0 gives it (EvsVerifier.walkInput). The head is raised against the pin with that walk
//	else      the walk is made from C_0, whose answer and alarms stand: a head on another history is judged by nothing here
//	kept      two for each stream, the replay's (recordStreamReplay.walk), which a read of the pushes after it goes on from,
//	          and the newest, which a look at the head alone does. StreamReplayCount bounds each
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// What a walk of a stream's signed history leaves at the last version it reached (see the file header). Not changed once
// made, but for readCount, which the binding's lock guards.
type recordStreamWalk struct {
	version  uint64
	before   *evsWalkBefore
	boundary *EvsMovedBoundary
	reseeds  uint64
	// the binding's read count when a read last kept it, which orders the kept walks for eviction
	readCount uint64
}

// C at the version the walk reached.
func (self *recordStreamWalk) chain() [sha256.Size]byte {
	return self.before.chains[len(self.before.chains)-1]
}

// Whether a walk to head may go on from this one, its statements still to be held to the head's chain. False of nil.
func (self *recordStreamWalk) leadsTo(head *EvsVerifiedHead, boundary *EvsMovedBoundary) bool {
	if self == nil || head.ask == nil || head.ask.pin == nil {
		return false
	}
	return self.reseeds == head.ask.reseeds && self.version <= head.ask.pin.Version && self.version <= head.Version &&
		recordSameBoundary(self.boundary, boundary)
}

// Whether two reads of a ref's boundary name the same signed one, or none.
func recordSameBoundary(a *EvsMovedBoundary, b *EvsMovedBoundary) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Version == b.Version && a.Chain == b.Chain && a.SignerId == b.SignerId && bytes.Equal(a.Signed, b.Signed)
}

// The walk that head's verified statements after start's make, nil start for those from the first.
func newRecordStreamWalk(head *EvsVerifiedHead, start *recordStreamWalk, boundary *EvsMovedBoundary) *recordStreamWalk {
	before := &evsWalkBefore{chains: [][sha256.Size]byte{EvsChainStart(head.RepoId, head.RefId)}}
	if start != nil {
		before.push, before.chains = start.before.push, slices.Clone(start.before.chains)
	}
	for _, statement := range head.Statements {
		before.chains = append(before.chains, statement.Chain)
	}
	if 0 < len(head.Statements) {
		before.push = evsWalkPushOf(head.Statements[len(head.Statements)-1].Statement.Push)
	}
	before.trim()
	return &recordStreamWalk{version: head.Version, before: before, boundary: boundary, reseeds: head.ask.reseeds}
}

// The newest walk kept of the stream key names, nil for none.
func (self *RecordEvsStreams) savedWalk(key recordStreamKey) *recordStreamWalk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.streamKeyWalks[key]
}

// The walk that ends at through, a version of head's statements, where walk is the one that reached head on from the
// saved replay's or from C_0.
func recordStreamWalkThrough(head *EvsVerifiedHead, saved *recordStreamReplay, walk *recordStreamWalk, through uint64) *recordStreamWalk {
	var start *recordStreamWalk
	if 0 < head.FromVersion && saved != nil {
		start = saved.walk
	}
	part := &EvsVerifiedHead{RepoId: head.RepoId, RefId: head.RefId, Version: through, ask: head.ask}
	for _, statement := range head.Statements {
		if statement.Version <= through {
			part.Statements = append(part.Statements, statement)
		}
	}
	return newRecordStreamWalk(part, start, walk.boundary)
}

// Keeps walk as the stream key's newest, dropping the stream walked least recently past StreamReplayCount. One of a
// head another read passed meanwhile is not kept over that read's.
func (self *RecordEvsStreams) keepStreamWalk(key recordStreamKey, walk *recordStreamWalk) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.StreamReplayCount <= 0 {
		return
	}
	self.replayReadCount += 1
	if held := self.streamKeyWalks[key]; held != nil && held.reseeds == walk.reseeds && walk.version < held.version {
		held.readCount = self.replayReadCount
		return
	}
	walk.readCount = self.replayReadCount
	self.streamKeyWalks[key] = walk
	for self.settings.StreamReplayCount < len(self.streamKeyWalks) {
		var oldestKey recordStreamKey
		var oldest *recordStreamWalk
		for heldKey, held := range self.streamKeyWalks {
			if oldest == nil || held.readCount < oldest.readCount {
				oldestKey, oldest = heldKey, held
			}
		}
		delete(self.streamKeyWalks, oldestKey)
	}
}

// The verified statements after start through head, false where what evs serves after start does not chain from it to
// the head, which judges nothing: the history is then to be walked from its first statement.
func (self *RecordEvsStreams) walkOn(ctx context.Context, head *EvsVerifiedHead, start *recordStreamWalk) ([]*EvsVerifiedStatement, bool, error) {
	if start.version == head.Version {
		// another chain at the version walked: the whole walk judges it
		return nil, false, nil
	}
	statements, err := self.client.readLog(ctx, head.RepoId, head.RefId, start.version+1, head.Version)
	if err != nil {
		return nil, false, err
	}
	// before any check that alarms: past this, the history is the one walked, so an alarm is one the whole walk raises
	if !recordChainsTo(statements, start, head) {
		return nil, false, nil
	}
	input := &evsWalkInput{memory: statements, before: start.before}
	walked, err := self.client.verifier.walkInput(ctx, head.RepoId, head.RefId, start.version, start.chain(), input, head.Version)
	if err != nil {
		return nil, false, err
	}
	return walked, true, nil
}

// Whether statements, as evs served them, are every one after start through head and reach the head's C from start's.
func recordChainsTo(statements []*protocol.EvsReadStatement, start *recordStreamWalk, head *EvsVerifiedHead) bool {
	version, chain := start.version, start.chain()
	for _, read := range statements {
		if read.GetVersion() <= start.version {
			// a page that overlaps the start, which the walk passes by as well
			continue
		}
		if read.GetVersion() != version+1 {
			return false
		}
		statement, err := ParseEvsStatementFormat2(read.GetStatement())
		if err != nil {
			return false
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			return false
		}
		version, chain = version+1, EvsChainNext(chain, pushId, statement.Sha256)
	}
	return version == head.Version && chain == head.Chain
}
