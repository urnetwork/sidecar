// A version a re-seed brought back without its content, on the read route (§11.9's reply row, §11.13's re-seed row; owner
// decision 1612): nothing is quiet about it. A version whose window entry carries bit 6 (reseed_absent.go), that no later
// version collected (read_collected.go) and no DROP takes (read_drop.go), and whose content seg/ still does not hold,
// answers its entry version, its statement and its proof as any version, with
//
//	provisional  while the ref's re-seed is not over: the DROP that proved it, or the version that replaced it, is still
//	             to come, and so may the content be, from a device that holds it
//	lost         once it is: the repo arrives from no other store, and the ref's Signed EvsReseed names this version or
//	             a later one, or re-seeding is off (§19.10's close)
//
// for the path's newest version as for one by number, so a reader never takes missing content for a fault it should ask
// for again, nor for a drop. An entry version that came as zeros is never served: the state and the statement alone.
//
// Not safe for concurrent use: it lives on its attempt.

package evsservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Marks reply provisional or lost where the version it serves stands without its content: see the file header.
func (self *readAttempt) answerAbsent(reply *protocol.EvsReadPathReply) error {
	version := reply.GetVersion()
	if version == nil || len(version.GetEntryVersion()) == 0 || reply.GetState() != protocol.EvsReadPathState_EVS_READ_PATH_STATE_UNSPECIFIED {
		return nil
	}
	entry, err := parseEvsEntryVersion(version.GetEntryVersion())
	if err != nil {
		// bytes that do not parse are served as stored, for the reader to refuse
		return nil
	}
	_, standIn := sidecar.EvsElidedEntrySha256(entry)
	absentFrom := self.head.Head.GetAbsentFrom()
	if absentFrom == 0 || version.GetCommitVersion() < absentFrom {
		if standIn {
			return fmt.Errorf("%w: an entry version of zeros in a version not marked so", ErrEvsStatementMismatch)
		}
		return nil
	}
	push, err := self.pushes.at(version.GetCommitVersion())
	if err != nil {
		return err
	}
	if !standIn {
		if !push.entry.ContentAbsent() {
			return nil
		}
		absent, err := self.pushes.absentOf(push)
		if err != nil {
			return err
		}
		segmentIds := evsAbsentSegmentsOf(entry, absent)
		if len(segmentIds) == 0 {
			return nil
		}
		segmentCluster, err := self.engine.blobs.SegmentCluster()
		if err != nil {
			return err
		}
		held, err := segmentsHeld(self.ctx, segmentCluster, self.repoId, segmentIds)
		if err != nil {
			return err
		}
		lacks := false
		for _, one := range held {
			lacks = lacks || !one
		}
		if !lacks {
			// a device that held it sent it since
			return nil
		}
	}
	over, err := self.reseedOver(version.GetCommitVersion())
	if err != nil {
		return err
	}
	reply.State = protocol.EvsReadPathState_EVS_READ_PATH_PROVISIONAL
	if over {
		reply.State = protocol.EvsReadPathState_EVS_READ_PATH_LOST
	}
	if standIn {
		version.EntryVersion = nil
	}
	return nil
}

// The segments of entry that its push's record says it came back without: every one it names for a record that lists
// none.
func evsAbsentSegmentsOf(entry *protocol.EvsEntryVersion, absent *protocol.EvsReseedAbsent) [][sha256.Size]byte {
	named := map[string]bool{}
	for _, segment := range absent.GetSegments() {
		named[string(segment.GetSegmentId())] = true
	}
	segmentIds := [][sha256.Size]byte{}
	for _, locator := range entry.GetChain() {
		if evsLocatorNamesSegment(locator) && len(locator.GetId()) == sha256.Size && (absent.GetUnlisted() || named[string(locator.GetId())]) {
			segmentIds = append(segmentIds, [sha256.Size]byte(locator.GetId()))
		}
	}
	return segmentIds
}

// What the push's record says it came back without, read once.
func (self *readPushes) absentOf(push *readPush) (*protocol.EvsReseedAbsent, error) {
	if push.absentRead {
		return push.absent, nil
	}
	record, err := self.engine.readRecordAt(self.ctx, self.cluster, self.repoId, self.refId, push.entry.Place)
	if err != nil {
		return nil, err
	}
	if record.PushId != push.entry.PushId || len(record.Absent) == 0 {
		return nil, fmt.Errorf("%w: a version marked without content whose record names none", ErrEvsStatementMismatch)
	}
	absent, err := sidecar.DecodeEvsReseedAbsent(record.Absent)
	if err != nil {
		return nil, err
	}
	push.absent, push.absentRead = absent, true
	return absent, nil
}

// Whether the re-seed that brought version back is over: see the file header's lost row.
func (self *readAttempt) reseedOver(version uint64) (bool, error) {
	repo, err := self.engine.repos.Read(self.ctx, self.cluster, self.repoId)
	if err != nil {
		return false, err
	}
	if sidecar.EvsRepoOpenArrival(repo.Object) {
		return false, nil
	}
	if !self.engine.host.GatesOrClosed().Reseed() {
		return true, nil
	}
	signed, err := self.engine.reseedStatementAt(self.ctx, self.cluster, self.repoId, self.refId)
	if err != nil || len(signed) == 0 || sidecar.EvsSignedIsMoved(signed) {
		// a moved ref's witness ends with its arrival, which has closed
		return len(signed) != 0, err
	}
	statement, err := sidecar.ParseEvsReseedStatement(signed, self.settings.ReseedStatementMaxByteCount)
	if err != nil {
		return false, fmt.Errorf("%w: a stored re-seed statement: %v", ErrEvsStatementMismatch, err)
	}
	return version <= statement.Version, nil
}

// The bytes reseed/<repo>/<ref> holds, nil when it holds none.
func (self *EvsEngine) reseedStatementAt(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, refId sidecar.Id) ([]byte, error) {
	object, err := cluster.Get(ctx, ReseedKey(repoId, refId))
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer object.Body.Close()
	return readAllLimited(object, int64(self.settings.ReseedStatementMaxByteCount))
}
