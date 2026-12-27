//go:build !ios_extension

// What a re-seed cannot bring back, on the device that runs it (DESIGN §11.13's re-seed row; D-EVS-17; owner decision
// 1612): evs takes a version whose content no one holds any more and marks it (evsservice/reseed_absent.go), and nothing
// of that is quiet:
//
//	lacking   versionless content of a path's newest version that the mirror does not hold and no DROP took: the
//	          version goes without it, counted, so that the rest of the ref returns and another device that holds the
//	          content can still send it. Content of a kept version that the mirror lacks stops the ref, as ever. A
//	          move, whose source stands and is read again, goes without versionless content only where the source's
//	          own record says that it came back without it, and stops at any other
//	cited     a version that names a segment an earlier version brought, which evs answers 409 SEGMENT_GONE when seg/
//	          no longer holds it: the call goes again with the segment sent from the mirror first, and where the mirror
//	          lacks it or its DROP is done there, with the DROPs that list the version. That happens where the DROP's own
//	          job ran again at evs before a version of another ref that still names its segment came. One the mirror
//	          lacks and no DROP lists stops the ref there
//	end       once a ref has gone as far as the mirror holds it, evs says what of it stands without its content with
//	          nothing in its history to explain it: with the Signed EvsReseed's answer, or with an end of its own that
//	          signs nothing (EvsReseedEnd). Each is a version lost, never one dropped, and a re-seed with one is not
//	          whole. This device names their paths where its keys and the returned head let it, nothing of a name
//	          going to evs, and raises missing_segment for each file
//
// Not safe for concurrent use: it lives on its walk.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether kind-5 locators alone name the segment among the version's entries, so it is versionless content.
func evsVersionlessAlone(walk evsChangeWalk, segmentId []byte) (bool, error) {
	versionless, kept := false, false
	err := walk(func(change *EvsCheckedChange) error {
		if !change.WritesEntry() || change.Elided {
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		for _, locator := range entry.GetChain() {
			if string(locator.GetId()) != string(segmentId) {
				continue
			}
			if protocol.EvsLocatorKind(locator.GetKind()) == protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT {
				versionless = true
			} else {
				kept = true
			}
		}
		return nil
	})
	return versionless && !kept, err
}

// Whether the version goes on without a segment the mirror lacks: see the file header's lacking row.
func (self *evsReseedRun) goesWithout(statement *EvsStatement, walk evsChangeWalk, segmentId []byte) (bool, error) {
	versionless, err := evsVersionlessAlone(walk, segmentId)
	if err != nil || !versionless {
		return false, err
	}
	if self.migrationId != (Id{}) {
		if without, err := self.store.cameWithout(statement, segmentId, true); err != nil || !without {
			return false, err
		}
	}
	self.result.LackingCount++
	return true, nil
}

// Whether the held record of the statement's push, as evs keeps it, says that the push came back to evs without the
// segment. A record past its bound lists none of them, which versionless, a segment kind-5 locators alone name, takes
// as said of it.
func (self *EvsMirrorStore) cameWithout(statement *EvsStatement, segmentId []byte, versionless bool) (bool, error) {
	pushId, err := IdFromBytes(statement.Push.GetPushId())
	if err != nil {
		return false, nil
	}
	// a push in parts says it in its seal's record
	reader, err := self.Open(EvsMirrorRecordKey(pushId, 0))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	recordBytes, err := io.ReadAll(reader)
	if err != nil {
		return false, err
	}
	record, _, err := ParseEvsBatchRecordFormat2(recordBytes)
	if err != nil || len(record.Absent) == 0 {
		return false, nil
	}
	absent, err := DecodeEvsReseedAbsent(record.Absent)
	if err != nil {
		return false, nil
	}
	if versionless && absent.GetUnlisted() {
		return true, nil
	}
	return slices.ContainsFunc(absent.GetSegments(), func(segment *protocol.EvsAbsentSegment) bool {
		return bytes.Equal(segment.GetSegmentId(), segmentId)
	}), nil
}

// Mends a version evs refused for a segment it cites and seg/ no longer holds: see the file header's cited row. The
// segments the mirror holds go from it, but for a version that a DROP done there lists; took gains the DROPs that list a
// version naming one of the others. Whether anything changed, so that the call is worth sending again.
func (self *evsReseedRun) mendCited(ctx context.Context, ref *EvsReseedRef, version uint64, held *evsReseedHeld, walk evsChangeWalk, took map[uint64]bool) (bool, error) {
	drops := self.refDrops(ref)
	if err := drops.read(ctx); err != nil {
		return false, err
	}
	introduced := map[string]bool{}
	for _, object := range held.checked.NewObjects {
		introduced[string(object.Id)] = true
	}
	epoch := max(1, held.statement.Push.GetPathEpoch())
	// the versions of the DROPs that list what names each segment, 0 for a version that none lists
	cited, proven := map[string]map[uint64]bool{}, map[uint64]bool{}
	err := walk(func(change *EvsCheckedChange) error {
		if !change.WritesEntry() || change.Elided {
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		drop := drops.executed(version, epoch, change.TokenPath, entry.GetVersion())
		done := self.doneThere(drops, version, epoch, change.TokenPath, entry.GetVersion())
		for _, locator := range entry.GetChain() {
			segmentId := string(locator.GetId())
			if protocol.EvsLocatorKind(locator.GetKind()) != protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT || introduced[segmentId] {
				continue
			}
			if done != nil {
				proven[done.version] = true
				continue
			}
			if cited[segmentId] == nil {
				cited[segmentId] = map[uint64]bool{}
			}
			if drop != nil {
				cited[segmentId][drop.version] = true
			} else {
				cited[segmentId][0] = true
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	sent := false
	for segmentId, listedBy := range cited {
		byteCount, err := self.heldByteCount(EvsMirrorSegmentKey([]byte(segmentId)))
		if errors.Is(err, ErrEvsReseedMirrorPartial) && !listedBy[0] {
			maps.Copy(proven, listedBy)
			continue
		}
		if err != nil {
			return false, err
		}
		if err := self.sendSegment(ctx, &EvsNewObject{Id: []byte(segmentId), PaddedSize: byteCount}, held.pushId); err != nil {
			return false, err
		}
		sent = true
	}
	added := false
	for dropVersion := range proven {
		added = added || !took[dropVersion]
	}
	maps.Copy(took, proven)
	return added || sent, nil
}

// The byte count of what the mirror holds under key, ErrEvsReseedMirrorPartial when it holds nothing there.
func (self *evsReseedRun) heldByteCount(key EvsMirrorKey) (uint64, error) {
	reader, err := self.open(key)
	if err != nil {
		return 0, err
	}
	defer reader.Close()
	byteCount, err := io.Copy(io.Discard, reader)
	return uint64(byteCount), err
}

// Ends each returned ref's re-seed with evs, asking what of it is lost, where no signed statement asked already: see
// the file header's end row.
func (self *evsReseedRun) endRefs(ctx context.Context) error {
	for _, ref := range self.result.Refs {
		if ref.Version == 0 || ref.Filed {
			continue
		}
		reply, err := self.post(ctx, &protocol.EvsReseedRequest{End: &protocol.EvsReseedEnd{RefId: ref.RefId.Bytes(), Version: ref.Version, Chain: ref.Chain[:]}})
		if err := ctx.Err(); err != nil {
			return err
		}
		if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE) {
			// another device took the ref further, and its own end says what is lost there
			continue
		}
		if err == nil {
			ref.Lost, ref.LostCount, err = evsReseedLossesOf(reply)
		}
		ref.EndError = err
	}
	return nil
}

// What evs answered is lost of a ref, the first EvsReseedLossesMaxCount and how many there are.
func evsReseedLossesOf(reply *protocol.EvsPushReply) ([]*EvsReseedLost, uint64, error) {
	losses := reply.GetLosses()
	if losses.GetCount() < uint64(len(losses.GetLosses())) || (losses != nil && losses.GetCount() == 0) || EvsReseedLossesMaxCount < len(losses.GetLosses()) {
		return nil, 0, fmt.Errorf("%w: a re-seed's losses that do not count", ErrEvsReplyInvalid)
	}
	lost := []*EvsReseedLost{}
	for _, loss := range losses.GetLosses() {
		tokenPath, err := ParseEvsTokenPath(loss.GetTokenPath())
		if err != nil {
			return nil, 0, fmt.Errorf("%w: a lost version's path", ErrEvsReplyInvalid)
		}
		lost = append(lost, &EvsReseedLost{
			Version: loss.GetVersion(), PathVersion: loss.GetPathVersion(), PathEpoch: loss.GetPathEpoch(), TokenPath: tokenPath, Reason: loss.GetReason(),
		})
	}
	return lost, losses.GetCount(), nil
}

// Names the lost versions' files, as far as this device can: from the listings of the head evs now serves, which it
// reads once the ref's Signed EvsReseed stands or where its pin lies no higher. A file it cannot name keeps its token
// path alone.
func (self *evsReseedRun) nameLost(ctx context.Context) {
	for _, ref := range self.result.Refs {
		if len(ref.Lost) == 0 {
			continue
		}
		if err := self.repo.nameLost(ctx, ref.RefId, ref.Lost); err != nil && self.repo.client.log.V(1).Enabled() {
			self.repo.client.log.Infof("[evs] repo %s: a re-seed's lost files go unnamed: %v", self.repo.repoId, err)
		}
		self.repo.alarmLost(ref.RefId, ref.Lost, ref.LostCount)
	}
}

// Raises missing_segment for each file that lost a version, once a file, and one with no path where files go unnamed:
// whichever flow sent the history back, its person hears of it.
func (self *EvsRepo) alarmLost(refId Id, lost []*EvsReseedLost, lostCount uint64) {
	paths := map[string]bool{}
	for _, version := range lost {
		if !paths[version.Path] {
			paths[version.Path] = true
			self.client.alarm(self.repoId, refId, SidecarEvsAlarmMissingSegment, version.Path, nil)
		}
	}
	self.client.log.Warningf("[evs]repo %s ref %s: %d versions came back without their content", self.repoId, refId, lostCount)
}

// Names a ref's lost versions from the paths this device knows on its head.
func (self *EvsRepo) nameLost(ctx context.Context, refId Id, losses []*EvsReseedLost) error {
	refName, err := self.prefixRefName(ctx, refId)
	if err != nil {
		return err
	}
	known, err := self.KnownPaths(ctx, refName)
	if err != nil {
		return err
	}
	type epochPath struct {
		epoch     uint64
		tokenPath string
	}
	unnamed := map[epochPath][]*EvsReseedLost{}
	epochs := map[uint64]bool{}
	for _, lost := range losses {
		key := epochPath{epoch: lost.PathEpoch, tokenPath: lost.TokenPath.KeyString()}
		unnamed[key] = append(unnamed[key], lost)
		epochs[lost.PathEpoch] = true
	}
	keys := newEvsReadKeys(self)
	for _, path := range known {
		names, err := evsPathNames(path)
		if err != nil {
			continue
		}
		for epoch := range epochs {
			tokenPath, err := keys.tokenPathIn(ctx, names, epoch)
			if err != nil {
				return err
			}
			for _, lost := range unnamed[epochPath{epoch: epoch, tokenPath: tokenPath.KeyString()}] {
				lost.Path = path
			}
		}
	}
	return nil
}

// Takes what the destination says a moved ref stands without: its source had lost it before, and the move takes that
// over, named and alarmed as a re-seed's are.
func (self *EvsRepo) takeMovedLosses(ctx context.Context, entry *EvsMovedFiled, reply *protocol.EvsPushReply) error {
	var err error
	if entry.Lost, entry.LostCount, err = evsReseedLossesOf(reply); err != nil || entry.LostCount == 0 {
		return err
	}
	if err := self.nameLost(ctx, entry.RefId, entry.Lost); err != nil && self.client.log.V(1).Enabled() {
		self.client.log.Infof("[evs]repo %s: a move's lost files go unnamed: %v", self.repoId, err)
	}
	self.alarmLost(entry.RefId, entry.Lost, entry.LostCount)
	return nil
}
