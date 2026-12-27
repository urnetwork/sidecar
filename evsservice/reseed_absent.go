// What a re-seeded version comes back without, and what of it is lost (§11.13's re-seed row; D-EVS-17, D-EVS-63,
// I-EVS-1; owner decision 1612). A mirror that applied the ref's DROPs, or that never held a replaced versionless
// version, sends a history some of whose content nobody holds any more. evs takes such a version and says so with it:
//
//	mark    step 6's record names each segment the push's versions name that seg/ did not hold, with the DROP the call
//	        showed for it, and the DROPs that took the entry versions that came as zeros (evs_reseed_absent.go). The
//	        version's window entry carries bit 6, and the ref's head the first version that does (EvsHead.absent_from),
//	        so a ref that lacks nothing pays no look
//	cites   a version may name a segment an earlier one introduced. Where that earlier version came back without
//	        content, or evs cannot tell since it is another ref's or an entry a DROP took, seg/ is asked for each such
//	        segment. An absent one that a kind-1 locator names needs a DROP in the call that lists the version naming
//	        it, else the push is refused 409 SEGMENT_GONE with its path: the device sends the segment, or its ref stops
//	        there. One that kind-5 locators name is marked, as one the push introduces is
//	pushes  a push of a writer's own may cite no segment of such a version that seg/ still lacks: 409 SEGMENT_GONE with
//	        its path, on which its device writes the file whole. So what is lost is never carried on into a version that
//	        would not say so
//	losses  what is marked is provisional until the ref's own history explains it: a DROP after the version that lists
//	        it, committed, not cancelled and not refused by its job; or, for versionless content, a later version that
//	        writes or removes the path, which reads `collected`; or the segment itself, sent since by a device that
//	        held it. What none of these explains when a device has sent all it holds of the ref is lost, never dropped:
//	        the end of the ref's re-seed, signed or not, answers each such version with its path and why, and §19.10's
//	        close step lists it for the network's admins
//
// ReadReseedLosses is that judgement, over one ref's log pages and records, for the route and for the close step. It
// reads the DROPs first and then every version from absent_from that lacks content or replaces some, once each, in
// order, so what it holds is what stands unexplained so far. The route runs one look at a time per ref and head, apart
// from the call that asked (reseedLosses): a call that ends before it answers 503, and the device's next joins it.
//
// Safe for concurrent use but for the attempt's own functions, which live on their attempt.

package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

const (
	// the store reads in flight for one push's cited segments, and for one ref's losses
	reseedAbsentReadConcurrency = 16
	reseedLossReadConcurrency   = 32
	// how long one look for a ref's losses may run, and how long its answer is kept for the call that asks again
	reseedLossesTimeout = 30 * time.Minute
	reseedLossesKeep    = 10 * time.Minute
)

// What 5h found a re-seeded push to come back without, in the order its versions name it.
type reseedAbsentContent struct {
	segments    []*protocol.EvsAbsentSegment
	elidedDrops [][]byte
}

// Notes one absent segment, once, with the DROP that came as its proof, nil for none.
func (self *reseedAbsentContent) segment(segmentId [sha256.Size]byte, proof *reseedDrop) {
	if slices.ContainsFunc(self.segments, func(segment *protocol.EvsAbsentSegment) bool {
		return bytes.Equal(segment.GetSegmentId(), segmentId[:])
	}) {
		return
	}
	segment := &protocol.EvsAbsentSegment{SegmentId: segmentId[:]}
	if proof != nil {
		segment.DropPushId = proof.statement.Push.GetPushId()
	}
	self.segments = append(self.segments, segment)
}

// Notes the DROP that took an entry version that came as zeros, once.
func (self *reseedAbsentContent) elided(proof *reseedDrop) {
	if proof == nil {
		return
	}
	pushId := proof.statement.Push.GetPushId()
	if !slices.ContainsFunc(self.elidedDrops, func(noted []byte) bool { return bytes.Equal(noted, pushId) }) {
		self.elidedDrops = append(self.elidedDrops, pushId)
	}
}

// The first proof of the call that lists the version a push in epoch wrote at tokenPath, nil for none.
func (self *reseedAttempt) proofOf(epoch uint64, tokenPath sidecar.EvsTokenPath, version uint64) *reseedDrop {
	for _, drop := range self.drops {
		if _, listed := drop.lists.Lists(epoch, tokenPath, version, false); listed {
			return drop
		}
	}
	return nil
}

// The segments among cited that seg/ does not hold, each asked for once per attempt.
func (self *pushAttempt) readReseedCited(cited [][sha256.Size]byte) (map[[sha256.Size]byte]bool, *EvsCheckRefusal) {
	reseed := self.reseed
	if reseed.citedHeld == nil {
		reseed.citedHeld = map[[sha256.Size]byte]bool{}
	}
	unread := [][sha256.Size]byte{}
	for _, segmentId := range cited {
		if _, read := reseed.citedHeld[segmentId]; !read && !slices.Contains(unread, segmentId) {
			unread = append(unread, segmentId)
		}
	}
	if 0 < len(unread) {
		segmentCluster, err := self.engine.blobs.SegmentCluster()
		if err != nil {
			return nil, newEvsCheckRefusal(EvsCheckReasonUnchecked, "no segment cluster")
		}
		held, err := segmentsHeld(self.ctx, segmentCluster, self.repoId, unread)
		if err != nil {
			return nil, newEvsCheckRefusal(EvsCheckReasonUnchecked, "a cited segment's HEAD that did not answer")
		}
		for i, segmentId := range unread {
			reseed.citedHeld[segmentId] = held[i]
		}
	}
	absent := map[[sha256.Size]byte]bool{}
	for _, segmentId := range cited {
		if !reseed.citedHeld[segmentId] {
			absent[segmentId] = true
		}
	}
	return absent, nil
}

// Whether seg/ holds each of segmentIds, reseedAbsentReadConcurrency HEADs at a time.
func segmentsHeld(ctx context.Context, segmentCluster sidecar.BlobCluster, repoId sidecar.Id, segmentIds [][sha256.Size]byte) ([]bool, error) {
	held := make([]bool, len(segmentIds))
	err := inParallel(len(segmentIds), reseedAbsentReadConcurrency, func(i int) error {
		_, err := segmentCluster.Head(ctx, SegmentKey(repoId, segmentIds[i]))
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			return nil
		}
		held[i] = err == nil
		return err
	})
	return held, err
}

// Runs one call for each of count indexes, at most concurrency at a time, and gives the first error in index order.
func inParallel(count int, concurrency int, run func(i int) error) error {
	errs := make([]error, count)
	slots := make(chan struct{}, concurrency)
	var waitGroup sync.WaitGroup
	for i := range count {
		slots <- struct{}{}
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			defer func() { <-slots }()
			errs[i] = run(i)
		}()
	}
	waitGroup.Wait()
	return errors.Join(errs...)
}

// Whether a segment that a version the push writes at tokenPath cites may be absent though a version evs read names it:
// the path's newest version came back without content, or is an entry a DROP took, or the push reads versions of other
// refs, whose marks this ref's head does not show.
func (self *pushAttempt) reseedCitesMayLack(view *PushView, tokenPath sidecar.EvsTokenPath) (bool, *EvsCheckRefusal) {
	if 0 < len(view.Reuses) || view.Head.GetBase() != nil || evsCitesElided(view, tokenPath) {
		return true, nil
	}
	return self.pathNewestAbsent(view, tokenPath)
}

// Whether the path's newest version, on this ref's head, came back without content.
func (self *pushAttempt) pathNewestAbsent(view *PushView, tokenPath sidecar.EvsTokenPath) (bool, *EvsCheckRefusal) {
	absentFrom := view.Head.GetAbsentFrom()
	read := view.Paths[tokenPath.KeyString()]
	if absentFrom == 0 || read == nil || read.Newest == nil || read.Newest.CommitVersion < absentFrom {
		return false, nil
	}
	version := read.Newest.CommitVersion
	entry := windowEntryAt(view.Head, version)
	if entry == nil {
		page, err := self.engine.readLogPage(self.ctx, self.cluster, self.repoId, self.refId, EvsLogPageOf(version))
		if err != nil {
			return false, newEvsCheckRefusal(EvsCheckReasonUnchecked, "a log page that did not read")
		}
		paged, _, ok := page.At(version)
		if !ok {
			return false, newEvsCheckRefusal(EvsCheckReasonUnchecked, "a log page that lacks the version it names")
		}
		entry = paged
	}
	return entry.ContentAbsent(), nil
}

// 5h's pushes row for a writer's own push: see the file header. A ref whose head names no absent content costs nothing.
func (self *pushAttempt) checkCitesHeld(view *PushView) *EvsCheckRefusal {
	if view.Head.GetAbsentFrom() == 0 || view.Payload == nil {
		return nil
	}
	introduced := map[string]bool{}
	for _, object := range view.Payload.NewObjects {
		introduced[string(object.Id)] = true
	}
	for _, change := range view.Payload.Changes {
		if !change.WritesEntry() {
			continue
		}
		entry, err := parseEvsEntryVersion(change.EntryVersion)
		if err != nil {
			return newEvsCheckRefusal(EvsCheckReasonInvalid, "an entry version that does not parse")
		}
		cited := [][sha256.Size]byte{}
		for _, locator := range entry.GetChain() {
			if evsLocatorNamesSegment(locator) && len(locator.GetId()) == sha256.Size && !introduced[string(locator.GetId())] {
				cited = append(cited, [sha256.Size]byte(locator.GetId()))
			}
		}
		if len(cited) == 0 {
			continue
		}
		absent, refusal := self.pathNewestAbsent(view, change.TokenPath)
		if refusal != nil {
			return refusal
		}
		if !absent {
			continue
		}
		segmentCluster, err := self.engine.blobs.SegmentCluster()
		if err != nil {
			return newEvsCheckRefusal(EvsCheckReasonUnchecked, "no segment cluster")
		}
		held, err := segmentsHeld(self.ctx, segmentCluster, self.repoId, cited)
		if err != nil {
			return newEvsCheckRefusal(EvsCheckReasonUnchecked, "a cited segment's HEAD that did not answer")
		}
		if slices.Contains(held, false) {
			refusal := newEvsCheckRefusal(EvsCheckReasonSegmentGone, "a cited segment that came back with no re-seed")
			refusal.Paths = []sidecar.EvsTokenPath{change.TokenPath}
			return refusal
		}
	}
	return nil
}

// The record's EvsReseedAbsent, made once per attempt before its record is appended: a rerun of step 7 on a reread head
// keeps the record, and so what it says.
func (self *pushAttempt) encodeReseedAbsent() error {
	reseed := self.reseed
	if reseed == nil || reseed.absentEncoded {
		return nil
	}
	reseed.absentEncoded = true
	absent := reseed.absent
	if absent == nil || (len(absent.segments) == 0 && len(absent.elidedDrops) == 0) {
		return nil
	}
	// what the record holds beside it: its own item's length, and a tail's two with the least purge list
	room := sidecar.EvsBatchMaxRecordByteCount - self.batchRecord().ByteCount() - 4 - (2*4 + 4)
	encoded, err := sidecar.EncodeEvsReseedAbsent(&protocol.EvsReseedAbsent{Segments: absent.segments, ElidedDrops: absent.elidedDrops}, room)
	if err != nil {
		return err
	}
	reseed.absentBytes = encoded
	return nil
}

// One version of a path whose content came back absent and that nothing in its ref's history explains.
type ReseedLoss struct {
	// The ref version that wrote it, its statement's path epoch, and the path's token path and version in it.
	Version     uint64
	PathEpoch   uint64
	TokenPath   sidecar.EvsTokenPath
	PathVersion uint64
	Reason      protocol.EvsLossReason
	// the absent segments, none for an entry that came as zeros
	segmentIds [][sha256.Size]byte
}

// What ReadReseedLosses reads a ref with, each safe for concurrent use.
type ReseedLossReads struct {
	LogPage func(ctx context.Context, page uint64) (*LogPage, error)
	// The record at a version's place, or at one of its seal's parts', with its tail.
	Record func(ctx context.Context, place *protocol.EvsPlace) (*sidecar.EvsBatchRecord, *sidecar.EvsBatchRecordTail, error)
	// Whether seg/ holds the segment now.
	Held func(ctx context.Context, segmentId [sha256.Size]byte) (bool, error)
	// Whether the repo's drop table holds a void record of the drop: cancelled, or refused by its job.
	Void func(dropId sidecar.Id) bool
}

// One version with absent content, on its way through the history after it.
type openLoss struct {
	loss *ReseedLoss
	// versionless content, which a later version of the path replaces
	versionless bool
	// a DROP came as its proof
	proven bool
}

// A version the look reads: its entry, and what its record holds.
type lossVersion struct {
	version uint64
	entry   *sidecar.EvsWindowEntry
	epoch   uint64
	changes []*sidecar.EvsCheckedChange
	absent  *protocol.EvsReseedAbsent
	purge   *protocol.EvsPurgeList
}

// The versions of the ref at head whose content came back absent and that nothing explains, in version order: see the
// file header.
func ReadReseedLosses(ctx context.Context, reads *ReseedLossReads, repoId sidecar.Id, refId sidecar.Id, head *protocol.EvsHead) ([]*ReseedLoss, error) {
	if head.GetAbsentFrom() == 0 {
		return nil, nil
	}
	versions, err := lossVersionsOf(ctx, reads, head)
	if err != nil {
		return nil, err
	}

	// the DROPs first, since each explains versions before it
	dropVersions := slices.DeleteFunc(slices.Clone(versions), func(version *lossVersion) bool { return !version.entry.Drop() })
	bodies := make([]*DropBody, len(dropVersions))
	if err := inParallel(len(dropVersions), reseedLossReadConcurrency, func(i int) error {
		body, err := readDropBody(repoId, refId, dropVersions[i].version, dropVersions[i].entry, func(place *protocol.EvsPlace) (*sidecar.EvsBatchRecord, error) {
			record, _, err := reads.Record(ctx, place)
			return record, err
		})
		bodies[i] = body
		return err
	}); err != nil {
		return nil, err
	}
	drops := []*DropBody{}
	void := map[sidecar.Id]bool{}
	for _, body := range bodies {
		if !body.Drop() {
			void[body.DropId()] = true
			continue
		}
		drops = append(drops, body)
		if reads.Void != nil && reads.Void(body.DropId()) {
			void[body.DropId()] = true
		}
	}

	// then each version that lacks content or replaces some, in order
	open := []*openLoss{}
	versions = slices.DeleteFunc(versions, func(version *lossVersion) bool {
		return !version.entry.ContentAbsent() && !version.entry.ReplacesVersionless()
	})
	for chunk := range slices.Chunk(versions, reseedLossReadConcurrency) {
		if err := inParallel(len(chunk), reseedLossReadConcurrency, func(i int) error {
			return readLossVersion(ctx, reads, repoId, refId, chunk[i])
		}); err != nil {
			return nil, err
		}
		for _, version := range chunk {
			if version.entry.ReplacesVersionless() {
				open = slices.DeleteFunc(open, func(loss *openLoss) bool { return version.replaces(loss) })
			}
			lacking, err := version.lacks()
			if err != nil {
				return nil, err
			}
			for _, loss := range lacking {
				if explained := loss.judge(drops, void); !explained {
					open = append(open, loss)
				}
			}
			version.changes, version.absent, version.purge = nil, nil, nil
		}
	}

	losses := []*ReseedLoss{}
	for _, loss := range open {
		losses = append(losses, loss.loss)
	}
	return stillLost(ctx, reads.Held, losses)
}

// The losses but those whose every segment a device has sent since, which leaves the head as it was.
func stillLost(ctx context.Context, segmentHeld func(ctx context.Context, segmentId [sha256.Size]byte) (bool, error), losses []*ReseedLoss) ([]*ReseedLoss, error) {
	healed := make([]bool, len(losses))
	if err := inParallel(len(losses), reseedLossReadConcurrency, func(i int) error {
		for _, segmentId := range losses[i].segmentIds {
			held, err := segmentHeld(ctx, segmentId)
			if err != nil || !held {
				return err
			}
		}
		healed[i] = 0 < len(losses[i].segmentIds)
		return nil
	}); err != nil {
		return nil, err
	}
	lost := []*ReseedLoss{}
	for i, loss := range losses {
		if !healed[i] {
			lost = append(lost, loss)
		}
	}
	return lost, nil
}

// The ref's versions from absent_from to its head, each with its window entry.
func lossVersionsOf(ctx context.Context, reads *ReseedLossReads, head *protocol.EvsHead) ([]*lossVersion, error) {
	window, err := EvsHeadWindow(head)
	if err != nil {
		return nil, err
	}
	windowFirst := EvsHeadWindowFirstVersion(head)
	versions := make([]*lossVersion, 0, head.GetVersion()+1-head.GetAbsentFrom())
	for version := head.GetAbsentFrom(); version <= head.GetVersion(); version += 1 {
		one := &lossVersion{version: version}
		if windowFirst <= version {
			one.entry = window[version-windowFirst]
		}
		versions = append(versions, one)
	}
	if windowFirst <= head.GetAbsentFrom() {
		return versions, nil
	}
	firstPage := EvsLogPageOf(head.GetAbsentFrom())
	return versions, inParallel(int(EvsLogPageOf(windowFirst-1)-firstPage)+1, reseedLossReadConcurrency, func(i int) error {
		page, err := reads.LogPage(ctx, firstPage+uint64(i))
		if err != nil {
			return err
		}
		first, last := EvsLogPageVersions(firstPage + uint64(i))
		for version := max(first, head.GetAbsentFrom()); version <= min(last, windowFirst-1); version += 1 {
			entry, _, ok := page.At(version)
			if !ok {
				return fmt.Errorf("%w: log page %d lacks version %d", ErrEvsStatementMismatch, page.Page, version)
			}
			versions[version-head.GetAbsentFrom()].entry = entry
		}
		return nil
	})
}

// Reads the version's changes, the content its record says is absent, and its purge list.
func readLossVersion(ctx context.Context, reads *ReseedLossReads, repoId sidecar.Id, refId sidecar.Id, version *lossVersion) error {
	record, tail, err := reads.Record(ctx, version.entry.Place)
	if err != nil {
		return err
	}
	if record.PushId != version.entry.PushId || record.RepoId != repoId || record.RefId != refId {
		return fmt.Errorf("%w: another push's record", ErrEvsStatementMismatch)
	}
	statement, err := EvsBatchRecordStatement(record)
	if err != nil {
		return err
	}
	version.epoch = max(1, statement.Push.GetPathEpoch())
	if len(record.Absent) != 0 {
		if version.absent, err = sidecar.DecodeEvsReseedAbsent(record.Absent); err != nil {
			return err
		}
	} else if version.entry.ContentAbsent() {
		return fmt.Errorf("%w: a version marked without content whose record names none", ErrEvsStatementMismatch)
	}
	if tail != nil && len(tail.PurgeList) != 0 {
		if version.purge, err = sidecar.DecodeEvsPurgeList(tail.PurgeList); err != nil {
			return err
		}
	}
	if record.Type != protocol.EvsBatchRecordType_EVS_BATCH_SEAL {
		_, payloadBytes, err := sidecar.ParseEvsPushRecordBody(record.Body)
		if err != nil {
			return err
		}
		payload, err := sidecar.EvsCheckStoredPayload(statement, payloadBytes)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrEvsStatementMismatch, err)
		}
		version.changes = payload.Changes
		return nil
	}
	_, parts, err := sidecar.ParseEvsSealRecordBody(record.Body)
	if err != nil {
		return err
	}
	for _, part := range parts {
		partRecord, _, err := reads.Record(ctx, part.Place)
		if err != nil {
			return err
		}
		statementBytes, partBytes, _, _, err := sidecar.ParseEvsSealPartRecord(partRecord)
		if err != nil {
			return err
		}
		if partRecord.PushId != record.PushId || !bytes.Equal(statementBytes, statement.Bytes) {
			return fmt.Errorf("%w: a part of another statement", ErrEvsStatementMismatch)
		}
		checked, err := sidecar.EvsCheckStoredPart(statement, partBytes)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrEvsStatementMismatch, err)
		}
		if checked.Root != part.ChangesRoot {
			return fmt.Errorf("%w: a part whose changes_root the seal does not name", ErrEvsStatementMismatch)
		}
		version.changes = append(version.changes, checked.Changes...)
	}
	return nil
}

// The versions this one wrote without all their content.
func (self *lossVersion) lacks() ([]*openLoss, error) {
	if self.absent == nil {
		return nil, nil
	}
	proven := map[string]bool{}
	absent := map[string]bool{}
	for _, segment := range self.absent.GetSegments() {
		absent[string(segment.GetSegmentId())] = true
		proven[string(segment.GetSegmentId())] = len(segment.GetDropPushId()) != 0
	}
	losses := []*openLoss{}
	for _, change := range self.changes {
		if !change.WritesEntry() {
			continue
		}
		entry, err := parseEvsEntryVersion(change.EntryVersion)
		if err != nil {
			return nil, err
		}
		loss := &openLoss{loss: &ReseedLoss{
			Version: self.version, PathEpoch: self.epoch, TokenPath: change.TokenPath, PathVersion: entry.GetVersion(),
		}}
		if _, elided := sidecar.EvsElidedEntrySha256(entry); elided {
			loss.proven = true
			losses = append(losses, loss)
			continue
		}
		loss.versionless = entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT)
		for _, locator := range entry.GetChain() {
			if len(locator.GetId()) != sha256.Size || !evsLocatorNamesSegment(locator) ||
				(!self.absent.GetUnlisted() && !absent[string(locator.GetId())]) {
				continue
			}
			loss.loss.segmentIds = append(loss.loss.segmentIds, [sha256.Size]byte(locator.GetId()))
			loss.proven = loss.proven || proven[string(locator.GetId())]
		}
		if 0 < len(loss.loss.segmentIds) {
			losses = append(losses, loss)
		}
	}
	return losses, nil
}

// Whether this later version replaced the versionless content: it writes or removes the path in the content's own path
// epoch, or its record's purge list names a segment of it, whatever epoch either is in.
func (self *lossVersion) replaces(loss *openLoss) bool {
	if !loss.versionless {
		return false
	}
	if self.epoch == loss.loss.PathEpoch && slices.ContainsFunc(self.changes, func(change *sidecar.EvsCheckedChange) bool {
		return change.TokenPath.Equal(loss.loss.TokenPath) || (!change.WritesEntry() && loss.loss.TokenPath.HasPrefix(change.TokenPath))
	}) {
		return true
	}
	for _, candidate := range self.purge.GetCandidates() {
		for _, segmentId := range loss.loss.segmentIds {
			names := func(named []byte) bool { return bytes.Equal(named, segmentId[:]) }
			if slices.ContainsFunc(candidate.GetSegmentIds(), names) || slices.ContainsFunc(candidate.GetStagedSegmentIds(), names) {
				return true
			}
		}
	}
	return false
}

// Whether a DROP after the version took it, and stands; else why it is lost, so far as the DROPs say.
func (self *openLoss) judge(drops []*DropBody, void map[sidecar.Id]bool) bool {
	loss := self.loss
	loss.Reason = protocol.EvsLossReason_EVS_LOSS_NOT_REPLACED
	if self.proven {
		loss.Reason = protocol.EvsLossReason_EVS_LOSS_DROP_MISSING
	}
	for _, drop := range drops {
		if drop.Version <= loss.Version {
			continue
		}
		if _, listed := drop.Lists.Lists(loss.PathEpoch, loss.TokenPath, loss.PathVersion, false); !listed {
			continue
		}
		if !void[drop.DropId()] {
			return true
		}
		loss.Reason = protocol.EvsLossReason_EVS_LOSS_DROP_CANCELLED
	}
	return false
}

// Whether the locator names a segment of seg/, kept or versionless.
func evsLocatorNamesSegment(locator *protocol.EvsLocator) bool {
	switch protocol.EvsLocatorKind(locator.GetKind()) {
	case protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT, protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT:
		return true
	}
	return false
}

// The losses as an answer carries them, nil for none: the first EvsReseedLossesMaxCount and how many there are.
func evsReseedLossesReply(losses []*ReseedLoss) *protocol.EvsReseedLosses {
	if len(losses) == 0 {
		return nil
	}
	reply := &protocol.EvsReseedLosses{Count: uint64(len(losses))}
	for _, loss := range losses[:min(len(losses), sidecar.EvsReseedLossesMaxCount)] {
		reply.Losses = append(reply.Losses, &protocol.EvsReseedLoss{
			Version: loss.Version, PathEpoch: loss.PathEpoch, TokenPath: loss.TokenPath.Components(), PathVersion: loss.PathVersion, Reason: loss.Reason,
		})
	}
	return reply
}

// One look for a ref's losses at a head, which every call that asks for them there waits for.
type reseedLossLook struct {
	done   chan struct{}
	losses []*ReseedLoss
	err    error
}

// What the engine's looks are kept by.
type reseedLossKey struct {
	repoId sidecar.Id
	refId  sidecar.Id
	chain  [sha256.Size]byte
}

// The engine's looks for losses, running or kept for the call that asks again.
type reseedLossLooks struct {
	stateLock sync.Mutex
	looks     map[reseedLossKey]*reseedLossLook
}

// The losses of the ref at head, from the look that runs for it or a new one: see the file header. ctx bounds the wait,
// never the look. A look that failed is not kept, and one already begun is held to what seg/ holds now.
func (self *EvsEngine) reseedLosses(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, refId sidecar.Id, head *protocol.EvsHead) ([]*ReseedLoss, error) {
	if head.GetAbsentFrom() == 0 {
		return nil, nil
	}
	chain, err := sidecar.EvsChainFromBytes(head.GetChain())
	if err != nil {
		return nil, fmt.Errorf("%w: a head chain of %d bytes", ErrEvsHeadInvalid, len(head.GetChain()))
	}
	key := reseedLossKey{repoId: repoId, refId: refId, chain: chain}
	looks := &self.reseedLossLooks
	look, started := func() (*reseedLossLook, bool) {
		looks.stateLock.Lock()
		defer looks.stateLock.Unlock()
		if look, ok := looks.looks[key]; ok {
			return look, false
		}
		look := &reseedLossLook{done: make(chan struct{})}
		if looks.looks == nil {
			looks.looks = map[reseedLossKey]*reseedLossLook{}
		}
		looks.looks[key] = look
		return look, true
	}()
	if started {
		forget := func() {
			looks.stateLock.Lock()
			defer looks.stateLock.Unlock()
			if looks.looks[key] == look {
				delete(looks.looks, key)
			}
		}
		go func() {
			lookCtx, cancel := context.WithTimeout(self.ctx, reseedLossesTimeout)
			defer cancel()
			look.losses, look.err = self.readReseedLosses(lookCtx, cluster, repoId, refId, head)
			if look.err != nil {
				forget()
			}
			close(look.done)
			if look.err == nil {
				select {
				case <-sidecar.ClockAfterAt(self.clock, self.clock.Now().Add(reseedLossesKeep)):
				case <-self.ctx.Done():
				}
				forget()
			}
		}()
	}
	select {
	case <-look.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if started || look.err != nil || len(look.losses) == 0 {
		return look.losses, look.err
	}
	segmentCluster, err := self.blobs.SegmentCluster()
	if err != nil {
		return nil, err
	}
	return stillLost(ctx, func(ctx context.Context, segmentId [sha256.Size]byte) (bool, error) {
		held, err := segmentsHeld(ctx, segmentCluster, repoId, [][sha256.Size]byte{segmentId})
		return held[0], err
	}, look.losses)
}

// ReadReseedLosses over the engine's own reads, the drop table read from the cluster.
func (self *EvsEngine) readReseedLosses(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, refId sidecar.Id, head *protocol.EvsHead) ([]*ReseedLoss, error) {
	segmentCluster, err := self.blobs.SegmentCluster()
	if err != nil {
		return nil, err
	}
	table, err := self.drops.Read(ctx, cluster, repoId)
	if err != nil {
		return nil, err
	}
	reads := &ReseedLossReads{
		LogPage: func(ctx context.Context, page uint64) (*LogPage, error) {
			return self.readLogPage(ctx, cluster, repoId, refId, page)
		},
		Record: func(ctx context.Context, place *protocol.EvsPlace) (*sidecar.EvsBatchRecord, *sidecar.EvsBatchRecordTail, error) {
			recordBytes, err := self.readRecordBytesAt(ctx, cluster, repoId, refId, place)
			if err != nil {
				return nil, nil, err
			}
			return sidecar.ParseEvsBatchRecordFormat2(recordBytes)
		},
		Held: func(ctx context.Context, segmentId [sha256.Size]byte) (bool, error) {
			held, err := segmentsHeld(ctx, segmentCluster, repoId, [][sha256.Size]byte{segmentId})
			return held[0], err
		},
		Void: func(dropId sidecar.Id) bool {
			return table.Etag != "" && table.State.Void(dropId) != nil
		},
	}
	return ReadReseedLosses(ctx, reads, repoId, refId, head)
}
