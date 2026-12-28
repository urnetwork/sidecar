// Evacuation's resolve step (§11.13's resolve and skip rows; §11.8's Resolve row; I-EVS-2, I-EVS-4): what one batch
// record becomes.
//
//	repo/      read first, cached at most 5 s, with the holds covering it: an unheld repo in shredding or shredded
//	           loses its records here with nothing else read; a repo this run cannot judge (no repo/, a keying
//	           repo, a format past this instance's, a place/ naming another cluster) keeps its records in their
//	           batch. A moved repo loses its records as a shredding one does once its frees have begun to delete its
//	           history: before that a repo that moves back up goes on with the versions its heads name, so the
//	           records wait for the frees. Where a hold covers a repo whose removal has taken its history or may
//	           have, nothing tells whether a record committed. A moved one's with its frees begun goes to the hold's
//	           folder as it stands (held.go), and its batch waits for no hold. A shredded one's, or a shredding one's
//	           whose ref has no head any more, stays in its batch as long as the hold stands, until
//	           EvacuatorSettings.SetAsideDeletedRepos sends it the same way. hold/ is read last and held to its bound
//	           as it returns (HoldCache.CoveringRepoAtDelete; owner decision 629), since the same read is each delete's
//	           recheck as it issues: a read that came back past the bound is unread, and the minute waits
//	committed  at this record's place: kept, to be moved. A part follows its seal: it is kept when the committed
//	           seal's record names its place. At another place, a second copy of its push: dropped, nothing else
//	           deleted
//	dead       dropped; each slot its record lists is a candidate that deleteMinute decides on its object, and
//	           deletes only when the object's origin is the record's own statement and the settle age has passed,
//	           by a DELETE naming its LastModified (DESIGN-DETAILS 14.2.5, QD-765). A slot id a dead record lists may
//	           name an object a committed push holds: an honest retoken's, which took over its refused statement's
//	           object under its own origin, or a committed version's that a refused push listed again (14.1's A and
//	           B), and neither is the dead record's own. While the run may delete none (deletesSlots) none is queued
//	           and every one stays, counted: a leak of objects of at most 8 KiB that loses no key
//	raw        while a store is raw with no end (sidecar.BlobsRawUntil), as one of a device's own is until its devices have
//	           brought what it lacks, a dead record whose push stands on the ref's head or past it waits in its batch as
//	           under a hold: the head may be an earlier one than the batches beside it came with, which a full copy
//	           keeps where the holder's disk didn't give a newer one, and such a record is all that this store has of
//	           the versions after it. Once the mark has its end no device brings more, and it is dropped as any other
//	pending    the ref's fence is raised, one head CAS with fence_ms, and the record resolved again on the fenced
//	           head. While this process's clock is unsure no fence is raised and the record stays. A ref with no
//	           head is fenced by a placeholder head created with its fence raised (DESIGN-DETAILS 2.2.3)
//	fence      a re-seed's record, a one-part push's or a part's, and every seal resolve by their statement as a
//	           push's does, with the fence in place of the time clause (the owner's answers QD-872 and QD-974;
//	           resolve.go): committed at its place it is kept at its version, a part where its committed seal names it
//	           (QD-818); committed at another place it is a second copy, dropped; otherwise it is pending, its ref's
//	           fence is raised, and still not committed on a head fenced since this run held it, it is dead, never by
//	           its statement's time. A dead reseed record goes with nothing else: the reseed mode's step 6 writes no
//	           slot, and no part call does, so none it lists is its own; a seal lists none
//
// A kept record's bytes go to the run's spool (evacuate_spool.go), so a run holds no batch in memory past its parse, and
// its segments and a dead record's slots are read from the new-objects list of its payload or part.

package evsservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A write for a repo whose repo/ no longer lets it issue (§11.13's skip row): nothing was written, and the
	// repo's records wait for the next run.
	errEvacuateRepoWaits = errors.New("evs evacuation: the repo's state lets no write issue")
	// A delete a hold covering the repo keeps from issuing: nothing was deleted.
	errEvacuateHeld = errors.New("evs evacuation: a hold keeps the object")
	// The brake closed, or the store's build lost its proof, after a slot was judged: nothing was deleted.
	errEvacuateSlotsStay = errors.New("evs evacuation: no slot is deleted now")
	// A record under a hold whose ref's head the repo's removal had deleted before the hold came: whether it committed
	// cannot be told any more, so it is neither moved nor dropped.
	errEvacuateHeadRemoved = errors.New("evs evacuation: the ref's head went before the hold")
)

// What a run does with a repo's records.
type evacuateRepoAction int

const (
	// Resolve each record, and move the kept ones.
	evacuateRepoMove evacuateRepoAction = iota + 1
	// An unheld repo in shredding or shredded, or moved with its frees begun: its records are dropped. moved is a
	// source's tombstone for the store's life: every route answers for the destination, which holds each object, so
	// its records keep no other repo's minute.
	evacuateRepoDrop
	// A held repo whose removal has taken its history: its records go to the hold's folder.
	evacuateRepoSetAside
	// The run cannot judge it: its records stay in their batches.
	evacuateRepoWait
)

// A repo as one read of repo/ and hold/ found it, each at most 5 s old.
type evacuateRepoState struct {
	action evacuateRepoAction
	// a hold covers the repo, or may: nothing of it is deleted
	held bool
	// a hold keeps a repo that is being shredded: a head may be gone whose versions committed
	removing bool
	// the hold's folder a record goes to: for evacuateRepoSetAside, and where removing, empty there while such a
	// record stays in its batch
	heldFolder string
	// why, for evacuateRepoWait and evacuateRepoSetAside
	why string
	// for evacuateRepoWait: a hold alone is what it waits for
	holdOnly bool
}

// A repo's part of one run.
type evacuateRepo struct {
	repoId sidecar.Id
	// the oldest minute holding one of its records, which its move is due by
	firstMinute uint32
	kept        []*evacuateKept
	// the kept records' bytes in the spool
	keptByteCount int64
	moved         bool
	moveErr       error
}

// One kept record: where it committed, where it sat and where the spool holds its bytes. A format-2 record is spooled
// without its staged bytes, so its spooled length is less than its place's, and only spoolByteCount reads it back.
type evacuateKept struct {
	refId          sidecar.Id
	version        uint64
	place          *protocol.EvsPlace
	spoolOffset    int64
	spoolByteCount int
	segmentIds     [][32]byte
}

// A place as a map key.
func placeKey(place *protocol.EvsPlace) string {
	return fmt.Sprintf("%08x-%08x-%08x-%08x-%08x", place.GetMinute(), place.GetInstance(), place.GetSeq(), place.GetOffset(), place.GetLength())
}

// Whether two places name the same bytes.
func placesEqual(a *protocol.EvsPlace, b *protocol.EvsPlace) bool {
	return a != nil && b != nil && comparePlaces(a, b) == 0 && a.GetLength() == b.GetLength()
}

// The repo as repo/ and hold/ show it now, each cached at most 5 s (§11.13's skip row), hold/ read last and held to
// its bound as it returns, so a delete whose recheck this is acts on no older read (owner decision 629). An error
// comes with a waiting state, so a caller that reads only the state still deletes nothing.
func (self *evacuateRun) repoState(repoId sidecar.Id) (*evacuateRepoState, error) {
	evacuator := self.evacuator
	read, err := evacuator.repos.Read(self.ctx, self.cluster, repoId)
	switch {
	case errors.Is(err, sidecar.ErrEvsRepoNotFound):
		return &evacuateRepoState{action: evacuateRepoWait, held: true, why: "no repo/"}, nil
	case err != nil:
		return &evacuateRepoState{action: evacuateRepoWait, held: true, why: "repo/ unread"}, err
	}
	cover, err := evacuator.holds.CoveringRepoAtDelete(self.ctx, nil, repoId, read.Object)
	// a hold/ that cannot be read, or whose read came back past its bound, covers, with the error (hold_cache.go)
	held := cover.Covered()
	if err != nil {
		return &evacuateRepoState{action: evacuateRepoWait, held: true, why: "hold/ unread"}, err
	}
	if !read.FormatWithin(evacuator.evsSettings.InstanceFormat) {
		return &evacuateRepoState{action: evacuateRepoWait, held: held, why: "repo/ format"}, nil
	}
	state := read.Object.GetState()
	folder := ""
	if held && (state == protocol.EvsRepoState_EVS_REPO_MOVED || evacuator.settings.SetAsideDeletedRepos) {
		if removalId, ok := evsRepoRemovalId(read.Object); ok {
			folder = heldFolder(repoId, removalId)
		}
	}
	switch {
	case evacuateStateMoves(state, held):
		return &evacuateRepoState{action: evacuateRepoMove, held: held, removing: state == protocol.EvsRepoState_EVS_REPO_SHREDDING, heldFolder: folder}, nil
	case state == protocol.EvsRepoState_EVS_REPO_MOVED && read.Object.GetMovedFrees() == protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED:
		// the frees are queued as the move completes, and no hold keeps them from beginning
		return &evacuateRepoState{action: evacuateRepoWait, held: held, why: "moved repo not freed yet"}, nil
	case state == protocol.EvsRepoState_EVS_REPO_MOVED, state == protocol.EvsRepoState_EVS_REPO_SHREDDING, state == protocol.EvsRepoState_EVS_REPO_SHREDDED:
		switch {
		case !held:
			return &evacuateRepoState{action: evacuateRepoDrop}, nil
		case folder != "":
			return &evacuateRepoState{action: evacuateRepoSetAside, held: true, heldFolder: folder, why: "removed repo held"}, nil
		}
		// the hold keeps what stands where it stands
		return &evacuateRepoState{action: evacuateRepoWait, held: true, why: "removed repo held", holdOnly: true}, nil
	}
	return &evacuateRepoState{action: evacuateRepoWait, held: held, why: "repo/ state"}, nil
}

// Copies a record a hold keeps into the hold's folder, as it stands in its batch: "", or why it stays, with the error.
func (self *evacuateRun) setAsideRecord(folder string, place *protocol.EvsPlace, recordBytes []byte) (string, error) {
	segmentCluster, err := self.evacuator.blobs.SegmentCluster()
	if err != nil {
		return "set aside", err
	}
	key := folder + heldRecordKeyPart + placeKey(place)
	if err := setAsideBytes(self.ctx, self.evacuator.clock, segmentCluster, key, recordBytes, nil); err != nil {
		return "set aside", err
	}
	self.result.SetAsideCount += 1
	return "", nil
}

// The skip row for a write that creates or fences: the repo's state must still move.
func (self *evacuateRun) recheckMove(ctx context.Context, repoId sidecar.Id) error {
	state, err := self.repoState(repoId)
	if err != nil {
		return err
	}
	if state.action != evacuateRepoMove {
		return fmt.Errorf("%w: %s", errEvacuateRepoWaits, state.why)
	}
	return nil
}

// The skip row for a delete of something a repo no longer needs: nothing a hold covers goes (§21.9), and nothing
// of a repo the run cannot judge.
func (self *evacuateRun) recheckDelete(ctx context.Context, repoId sidecar.Id) error {
	state, err := self.repoState(repoId)
	switch {
	case err != nil:
		return err
	case state.held:
		return errEvacuateHeld
	case state.action == evacuateRepoWait:
		return fmt.Errorf("%w: %s", errEvacuateRepoWaits, state.why)
	}
	return nil
}

// The skip row for a minute's batches as each DELETE issues, on hold/ read and held to its bound then (owner decision
// 629): every repo whose records the minute dropped as an unheld shred's still drops them, and no hold now keeps a
// staged segment a record of the minute dropped, its batch from before the hold's placement. errEvacuateHeld, or
// errEvacuateRepoWaits, when either changed: the batches stay, and the next run moves what a hold keeps.
func (self *evacuateRun) recheckBatchDelete(ctx context.Context, minute *evacuateMinute) error {
	for repoId := range minute.shredRepoIds {
		state, err := self.repoState(repoId)
		switch {
		case err != nil:
			return err
		case state.held:
			return fmt.Errorf("%w: a shred's dropped records", errEvacuateHeld)
		case state.action != evacuateRepoDrop:
			return fmt.Errorf("%w: %s", errEvacuateRepoWaits, state.why)
		}
	}
	minuteTime := batchMinuteTime(minute.minute)
	for repoId := range minute.stagedDropRepoIds {
		read, err := self.evacuator.repos.Read(ctx, self.cluster, repoId)
		if err != nil {
			return err
		}
		cover, err := self.evacuator.holds.CoveringRepoAtDelete(ctx, nil, repoId, read.Object)
		if err != nil {
			return err
		}
		if cover.Keeps(minuteTime) {
			return fmt.Errorf("%w: a staged segment its record dropped", errEvacuateHeld)
		}
	}
	return nil
}

// The repo's part of the run, made at its first record: place/ must name this cluster, since a batch holds only
// records of repos placed where it is. nil when it does not, which leaves the record waiting.
func (self *evacuateRun) repoOf(repoId sidecar.Id, minute uint32) (*evacuateRepo, error) {
	if repo, ok := self.repos[repoId]; ok {
		return repo, nil
	}
	place, err := self.evacuator.places.Resolve(self.ctx, repoId)
	if err != nil {
		return nil, err
	}
	if place.ClusterId != self.clusterId {
		return nil, nil
	}
	repo := &evacuateRepo{repoId: repoId, firstMinute: minute}
	self.repos[repoId] = repo
	return repo, nil
}

// Settles one record of a batch: see the file header. A record it cannot settle leaves its minute waiting. tail is a
// format-2 record's, nil for format 1's form.
func (self *evacuateRun) resolveRecord(minute *evacuateMinute, place *protocol.EvsPlace, record *sidecar.EvsBatchRecord, tail *sidecar.EvsBatchRecordTail, recordBytes []byte) {
	wait := func(why string, err error) {
		self.result.WaitingCount += 1
		minute.wait(why)
		if err != nil && !errors.Is(err, errEvacuateRepoWaits) {
			self.fail(err)
		}
	}
	// no line of the log says that a repo is held (owner decision 184)
	waitUnderHold := func(why string) {
		self.result.WaitingCount += 1
		minute.waitUnderHold(why)
	}
	state, err := self.repoState(record.RepoId)
	if err != nil {
		wait(state.why, err)
		return
	}
	switch state.action {
	case evacuateRepoWait:
		if state.holdOnly {
			waitUnderHold(state.why)
			return
		}
		self.alarm("evacuate_repo_waits", sidecar.EvsKeyId(record.RepoId), "a record of batch minute %d on cluster %s stays: %s", minute.minute, self.clusterId, state.why)
		wait(state.why, nil)
		return
	case evacuateRepoSetAside:
		if why, err := self.setAsideRecord(state.heldFolder, place, recordBytes); why != "" {
			wait(why, err)
		}
		return
	case evacuateRepoDrop:
		self.result.ShreddedCount += 1
		minute.shredRepoIds[record.RepoId] = true
		return
	}
	repo, err := self.repoOf(record.RepoId, minute.minute)
	if err != nil || repo == nil {
		// alarmed only on what place/ says: a read of it that the store did not answer says nothing of the repo, and
		// fails the run as any unanswered read does
		if err == nil || errors.Is(err, sidecar.ErrEvsRepoNotPlaced) || errors.Is(err, sidecar.ErrEvsRepoPlaceInvalid) {
			self.alarm("evacuate_repo_place", sidecar.EvsKeyId(record.RepoId), "a record of batch minute %d on cluster %s is of a repo place/ does not name here: it stays", minute.minute, self.clusterId)
		}
		wait("place/", err)
		return
	}

	resolution, why, err := self.resolve(minute, record, state.removing)
	if errors.Is(err, errEvacuateHeadRemoved) {
		if state.heldFolder == "" {
			waitUnderHold(why)
			return
		}
		if why, err := self.setAsideRecord(state.heldFolder, place, recordBytes); why != "" {
			wait(why, err)
		}
		return
	}
	if err != nil || resolution == nil {
		wait(why, err)
		return
	}
	switch resolution.State {
	case EvsResolveDead:
		waits, err := self.rawPastHead(record)
		if err != nil {
			wait("until when the store is raw", err)
			return
		}
		if waits {
			waitUnderHold("past its ref's head in a raw store")
			return
		}
		if record.Type == protocol.EvsBatchRecordType_EVS_BATCH_RESEED {
			// nothing else goes with a reseed record, and nothing of it is counted as left: the reseed mode writes
			// no slot at step 6 or in a part call, so no slot its record lists is one its attempt made (QD-872,
			// QD-974)
			self.result.DeadCount += 1
			return
		}
		// each slot it lists is decided on its object in deleteMinute, by the record's statement (14.2.5); while the
		// run may delete none, or a statement does not parse, each stays, counted
		_, slotIds, err := evacuateRecordObjects(record)
		if err != nil {
			// its slots cannot be read from it, so none is counted: the record goes, as a dead one does
			self.alarm("evacuate_dead_record", placeKey(place), "a dead record of batch minute %d on cluster %s lists objects that do not parse: its slots stay", minute.minute, self.clusterId)
		}
		var statement *sidecar.EvsStatement
		if 0 < len(slotIds) && self.deletesSlots() {
			statement, err = EvsBatchRecordStatement(record)
			if err != nil {
				// whose its slots are cannot be said, so none is this record's to delete
				statement = nil
				self.alarm("evacuate_dead_record", placeKey(place), "a dead record of batch minute %d on cluster %s holds a statement that does not parse: its slots stay", minute.minute, self.clusterId)
			}
		}
		if statement == nil {
			self.result.SlotKeptCount += len(slotIds)
		} else {
			for _, slotId := range slotIds {
				minute.deadSlots = append(minute.deadSlots, &evacuateSlot{
					repoId:          record.RepoId,
					slotId:          slotId,
					pushId:          sidecar.Id(statement.Push.GetPushId()),
					statementPrefix: [16]byte(statement.Sha256[:16]),
				})
			}
		}
		self.result.DeadCount += 1
	case EvsResolveCommitted:
		keep, version, err := self.committedHere(record, place, resolution)
		if err != nil {
			wait("committed record unread", err)
			return
		}
		if !keep {
			// committed at another place: this copy is dead weight, and nothing else goes with it (I-EVS-2)
			self.result.DuplicateCount += 1
			return
		}
		if why, err := self.appendDrop(minute.minute, place, record, version); why != "" {
			wait(why, err)
			return
		}
		segmentIds, _, err := evacuateRecordObjects(record)
		if err != nil {
			// GC reads what a committed push introduced from its pidx/ entry, so a list that does not parse
			// must not be indexed as empty
			self.alarm("evacuate_kept_record", placeKey(place), "a committed record of batch minute %d on cluster %s lists objects that do not parse: it stays", minute.minute, self.clusterId)
			wait("record objects", nil)
			return
		}
		if !tail.Empty() {
			// format 2: each staged segment written or dropped, the record's own list swept, both before its batch
			// goes, and the record kept without its staged bytes
			if why, err := self.settleFormat2(minute, place, record, tail, version); why != "" {
				wait(why, err)
				return
			}
			recordBytes = sidecar.EvsBatchRecordBytesWithoutStaged(record, tail)
		}
		spoolOffset, err := self.spool.append(recordBytes)
		if err != nil {
			wait("spool", err)
			return
		}
		repo.kept = append(repo.kept, &evacuateKept{
			refId: record.RefId, version: version, place: place, spoolOffset: spoolOffset, spoolByteCount: len(recordBytes), segmentIds: segmentIds,
		})
		repo.keptByteCount += int64(len(recordBytes))
		minute.moveRepoIds[record.RepoId] = true
		self.result.KeptCount += 1
	default:
		wait(why, nil)
	}
}

// The ref's head as the run holds it: read from the cluster once a run, and replaced by a fence's write. A cached
// head settles a record for good when it shows the push committed or dead, and a pending one is fenced and read
// again, so a head read earlier in the run decides nothing a later read would not.
func (self *evacuateRun) refHead(repoId sidecar.Id, refId sidecar.Id) (*EvsStoredHead, error) {
	refKey := barrierRefKey(repoId, refId)
	if head, ok := self.refHeads[refKey]; ok {
		return head, nil
	}
	head, err := self.evacuator.heads.ReadCluster(self.ctx, self.cluster, repoId, refId)
	if err != nil {
		return nil, err
	}
	self.refHeads[refKey] = head
	return head, nil
}

// Whether a dead record stays: see the file header's raw row. One whose statement doesn't parse is of no push that a head
// could come before.
func (self *evacuateRun) rawPastHead(record *sidecar.EvsBatchRecord) (bool, error) {
	if self.takesBack == nil {
		rawUntil, err := sidecar.BlobsRawUntil(self.ctx, self.evacuator.host.Blobs)
		if err != nil {
			return false, err
		}
		takesBack := rawUntil.After(self.now)
		self.takesBack = &takesBack
	}
	if !*self.takesBack {
		return false, nil
	}
	statement, err := EvsBatchRecordStatement(record)
	if err != nil {
		return false, nil
	}
	head, err := self.refHead(record.RepoId, record.RefId)
	if err != nil {
		return false, err
	}
	return head.Version() <= statement.Push.GetBaseVersion(), nil
}

// One log page of a ref for Resolve: this process's cache, log/, or, once packed, its pack through pidx/.
func (self *Evacuator) readLogPage(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, refId sidecar.Id, page uint64) (*LogPage, error) {
	logPage, err := ReadLogPage(ctx, self.logPages, cluster, repoId, refId, page)
	if !errors.Is(err, ErrEvsRecordEvacuated) {
		return logPage, err
	}
	logPage, err = self.logPages.readPackedLogPage(ctx, self.locator, cluster, repoId, refId, page)
	if err != nil {
		return nil, err
	}
	self.logPages.Put(cluster.ClusterId(), repoId, refId, logPage)
	return logPage, nil
}

// Resolve's answer for record, a pending one fenced and resolved again. A nil resolution, or one still pending,
// leaves the record where it is, for why. removing: the repo's removal had begun when a hold came, so a ref with no
// head, or with a fence's placeholder in its place, is not one that never committed: errEvacuateHeadRemoved.
func (self *evacuateRun) resolve(minute *evacuateMinute, record *sidecar.EvsBatchRecord, removing bool) (*EvsResolution, string, error) {
	readPage := func(ctx context.Context, page uint64) (*LogPage, error) {
		return self.evacuator.readLogPage(ctx, self.cluster, record.RepoId, record.RefId, page)
	}
	head, err := self.refHead(record.RepoId, record.RefId)
	if err != nil {
		return nil, "head unread", err
	}
	if removing && head.Version() == 0 {
		return nil, "removed repo held", errEvacuateHeadRemoved
	}
	statementLife := self.evacuator.evsSettings.ResolveStatementLife
	// The run holds the record now, read from its batch, whose minute is over 25 h old (takeMinutes): a fence_ms at or
	// past this reading ends every attempt that can still commit it, which is what makes a re-seed's record or a seal
	// dead (resolve.go; QD-872, QD-974), a re-seeded part's included, since its seal takes it only within
	// EvsSettings.ReseedPartMaxAge of its minute. Read only while this process's clock is sure, since an unsure one
	// could set it below a fence older than the record; with none, such a record stays pending, as every pending
	// record does on an unsure clock.
	sure := false
	heldTime := time.Time{}
	if clockCheck := self.evacuator.host.ClockCheck; clockCheck != nil && clockCheck.Sure() {
		sure = true
		heldTime = self.evacuator.clock.Now()
	}
	resolution, err := ResolveBatchRecord(self.ctx, record, head.Head, statementLife, heldTime, readPage)
	if err != nil {
		return nil, "resolve", err
	}
	if resolution.State != EvsResolvePending {
		return resolution, "", nil
	}

	// A ref with no head is fenced like any other: RaiseFence creates the placeholder head with its fence raised
	// (DESIGN-DETAILS 2.2.3), so a pending record always has a head to be resolved again on.
	refKey := barrierRefKey(record.RepoId, record.RefId)
	if !sure {
		return resolution, "pending while the clock is unsure", nil
	}
	fenced, err := self.fence(minute, record.RepoId, record.RefId, head)
	switch {
	case errors.Is(err, ErrEvsClockUnsure):
		return resolution, "pending while the clock is unsure", nil
	case errors.Is(err, ErrEvsHeadBusy), errors.Is(err, errEvacuateRepoWaits):
		return resolution, "pending, its fence not raised", nil
	case err != nil:
		return nil, "fence", err
	}
	self.refHeads[refKey] = fenced
	self.result.FenceCount += 1
	if removing && fenced.Version() == 0 {
		return nil, "removed repo held", errEvacuateHeadRemoved
	}
	resolution, err = ResolveBatchRecord(self.ctx, record, fenced.Head, statementLife, heldTime, readPage)
	if err != nil {
		return nil, "resolve", err
	}
	return resolution, "pending past its ref's fence", nil
}

// Raises the ref's fence for a pending record: one head CAS that sets fence_ms, paid as the minute's work (§11.13's
// order row: a fence goes with the work that raises it). A ref with no head pays for a create, of the placeholder
// head the fence makes (DESIGN-DETAILS 2.4), and any other for an overwrite of the head it has.
func (self *evacuateRun) fence(minute *evacuateMinute, repoId sidecar.Id, refId sidecar.Id, head *EvsStoredHead) (*EvsStoredHead, error) {
	operation := WriteOperation{Kind: WriteOperationOverwrite, ObjectByteCount: int64(len(head.Bytes)), Count: 1}
	if head.Absent() {
		operation = WriteOperation{Kind: WriteOperationCreate, ObjectByteCount: evsFencePlaceholderByteCount, Count: 1}
	}
	grant, err := self.acquire(minute.minute, operation,
		func(ctx context.Context) error { return self.recheckMove(ctx, repoId) })
	if err != nil {
		return nil, err
	}
	defer grant.Close()
	refKey := barrierRefKey(repoId, refId)
	testHookBarrier(BarrierEvacuateFenceBefore, refKey)
	if err := self.stop(BarrierEvacuateFenceBefore, refKey); err != nil {
		return nil, err
	}
	fenced, err := self.evacuator.heads.RaiseFence(grant.Context(), self.cluster, repoId, refId)
	if err != nil {
		return nil, err
	}
	testHookBarrier(BarrierEvacuateFenceAfter, refKey)
	if err := self.stop(BarrierEvacuateFenceAfter, refKey); err != nil {
		return nil, err
	}
	return fenced, nil
}

// Whether a committed record is the copy its ref's history names, and the version it committed at: a push, a seal or
// a one-part re-seeded push's record (QD-872) at the place its version's entry names; a part, a re-seeded one
// included (QD-818), when its committed seal's record names its place.
func (self *evacuateRun) committedHere(record *sidecar.EvsBatchRecord, place *protocol.EvsPlace, resolution *EvsResolution) (bool, uint64, error) {
	recordType := record.Type
	if sidecar.EvsReseedRecordHoldsPart(record) {
		recordType = protocol.EvsBatchRecordType_EVS_BATCH_PART
	}
	switch recordType {
	case protocol.EvsBatchRecordType_EVS_BATCH_PART:
		named, err := self.sealNamesPart(record, place, resolution.Place)
		return named, resolution.Version, err
	}
	return placesEqual(resolution.Place, place), resolution.Version, nil
}

// Whether the committed seal at sealPlace names the part at place: parts follow their seal, and a part posted
// twice leaves one copy the seal does not name.
func (self *evacuateRun) sealNamesPart(record *sidecar.EvsBatchRecord, place *protocol.EvsPlace, sealPlace *protocol.EvsPlace) (bool, error) {
	if sealPlace == nil {
		return false, fmt.Errorf("%w: a committed part with no seal place", sidecar.ErrEvsPushInvalid)
	}
	sealKey := placeKey(sealPlace)
	partKeys, ok := self.sealParts[sealKey]
	if !ok {
		sealBytes, err := self.evacuator.locator.ReadRecord(self.ctx, self.cluster, record.RepoId, record.RefId, sealPlace)
		if err != nil {
			return false, err
		}
		// a format-2 seal may carry a purge list in its tail, which an instance at format 2 reads past
		var seal *sidecar.EvsBatchRecord
		if sidecar.EvsRepoFormat2 <= self.evacuator.evsSettings.InstanceFormat {
			seal, _, err = sidecar.ParseEvsBatchRecordFormat2(sealBytes)
		} else {
			seal, err = sidecar.ParseEvsBatchRecord(sealBytes)
		}
		if err != nil {
			return false, err
		}
		if seal.Type != protocol.EvsBatchRecordType_EVS_BATCH_SEAL || seal.PushId != record.PushId {
			return false, fmt.Errorf("%w: a part whose push committed by a record that is not its seal", sidecar.ErrEvsPushInvalid)
		}
		_, parts, err := sidecar.ParseEvsSealRecordBody(seal.Body)
		if err != nil {
			return false, err
		}
		partKeys = map[string]bool{}
		for _, part := range parts {
			partKeys[placeKey(part.Place)] = true
		}
		self.sealParts[sealKey] = partKeys
	}
	return partKeys[placeKey(place)], nil
}

// The segments a record introduces and the slots it lists as new, from its payload's or part's new-objects list
// and, for a part, its receipts, of which a re-seeded part holds none (§11.8's record row; QD-818). A seal lists
// none: its parts do.
func evacuateRecordObjects(record *sidecar.EvsBatchRecord) (segmentIds [][32]byte, slotIds []sidecar.Id, err error) {
	addNewObjects := func(payloadBytes []byte) error {
		if len(payloadBytes) == 0 {
			return nil
		}
		// either format: a format-2 DROP's body and lists ride beside its new objects (EVSB-M10-03)
		payload, err := sidecar.ParseEvsPayloadFormat2(payloadBytes)
		if err != nil {
			return err
		}
		objects, err := sidecar.EvsDecodeNewObjects(payload.Section(protocol.EvsPayloadSection_EVS_PAYLOAD_NEW_OBJECTS))
		if err != nil {
			return err
		}
		for _, object := range objects {
			switch object.Kind {
			case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT, protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT:
				// a staged segment the record introduced is listed as introduced too, written to seg/ or not, so
				// orphan GC never takes one evacuation wrote (DESIGN-DETAILS 2.2.4)
				segmentIds = append(segmentIds, [32]byte(object.Id))
			case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT:
				slotIds = append(slotIds, sidecar.Id(object.Id))
			}
		}
		return nil
	}
	recordType := record.Type
	if sidecar.EvsReseedRecordHoldsPart(record) {
		recordType = protocol.EvsBatchRecordType_EVS_BATCH_PART
	}
	switch recordType {
	case protocol.EvsBatchRecordType_EVS_BATCH_PUSH, protocol.EvsBatchRecordType_EVS_BATCH_RESEED:
		_, payloadBytes, err := sidecar.ParseEvsPushRecordBody(record.Body)
		if err != nil {
			return nil, nil, err
		}
		if err := addNewObjects(payloadBytes); err != nil {
			return nil, nil, err
		}
	case protocol.EvsBatchRecordType_EVS_BATCH_PART:
		_, partBytes, receipts, _, err := sidecar.ParseEvsSealPartRecord(record)
		if err != nil {
			return nil, nil, err
		}
		part := &protocol.EvsPushPart{}
		if err := proto.Unmarshal(partBytes, part); err != nil {
			return nil, nil, fmt.Errorf("%w: a part that does not parse", sidecar.ErrEvsPushInvalid)
		}
		if err := addNewObjects(part.GetSections()); err != nil {
			return nil, nil, err
		}
		for _, receiptBytes := range receipts {
			receipt := &protocol.EvsUploadReceipt{}
			if err := proto.Unmarshal(receiptBytes, receipt); err != nil || len(receipt.GetSegmentId()) != 32 {
				return nil, nil, fmt.Errorf("%w: a part's receipt that does not parse", sidecar.ErrEvsPushInvalid)
			}
			segmentId := [32]byte(receipt.GetSegmentId())
			known := false
			for _, id := range segmentIds {
				known = known || id == segmentId
			}
			if !known {
				segmentIds = append(segmentIds, segmentId)
			}
		}
	case protocol.EvsBatchRecordType_EVS_BATCH_SEAL:
	default:
		return nil, nil, sidecar.ErrEvsPushInvalid
	}
	return segmentIds, slotIds, nil
}
