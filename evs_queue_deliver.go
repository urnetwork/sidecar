//go:build !sidecar_http && !ios_extension

// The write queue's delivery (evs_queue.go; §11.11's queue and settle rows, §7.10's queued revocation; D-EVS-76,
// D-SDK-37, D-MCP-36; FS-130, FI-32): once the store's holder answers, the device's pending revocations go first,
// then each queued change in the order made, one at a time, each sealed to the generation then current.
//
//	first     EvsClientArgs.QueueFirst: the pending statements posted again, removals at api first; while a revocation
//	          this device signed is still pending, no change is delivered (§7.10)
//	resolve   a change with an attempt sent, by an online try or by a delivery that a kill or the holder's going cut
//	          short, is resolved from the history before anything is sent again, as the git journal resolves one
//	          (evs_local_journal.go): its push id looked for among the verified statements after its base, a file-mode
//	          push committing at any version past it; found, the change committed there, its statement checked against
//	          the hash kept (another under the same push id alarms tamper); not found by a head read once the
//	          statement's own bound and JournalResolveMargin passed, dead, and the change is planned again under a new
//	          push id. A proven uncommitted attempt, as one whose push never reached the holder, can resume the exact
//	          same request at the original store. An ambiguous attempt waits for verified history, so a lost answer
//	          does not send the statement again; one whose push id evs refused at any send is not ambiguous (I-EVS-3),
//	          and is closed, the change planned again. One whose base a verified EvsReseed took (§11.13) is dead at once: evs
//	          takes no statement whose base its history does not hold
//	file      planned, sealed and sent as an online write is (WritePaths), on the generation then current, each attempt
//	          kept SENT before its statement's first POST; held to its base: its IfVersion or IfBaseVersion, or for a
//	          change based on a queued one the version that one landed at, 0 where it removed the path (D-MCP-36's
//	          IfVersion), and a conflict where that one did not land (EVS_QUEUE_BASE)
//	clears    a change made for a store that left this device, and that this device's own island did not take, can follow a
//	          removal that it did (evs_queue_leave.go): a file that became a directory, say. Should that store take the device
//	          back, it still has what was removed, and takes no file below a file or over a directory. Only once it refuses
//	          the change for that do the removals go there, each a push of its own ahead of it, held to what it was held to
//	          as it was made
//	deposit   sealed under the drop key then current, its request kept before its first POST and replayed until evs
//	          settles it (evs_deposit.go's pending), so a kill never makes a second entry; no failure of a replay counts
//	          while evs may still take the statement by its time
//	outcomes  committed: the push, its version and the path versions kept, the content out of the cache; PATH_CONFLICT,
//	          evs's or the planner's on a base a newer version passed, and a removal of a path gone: conflict, kept
//	          against the queue_id and raising evs_conflict {RepoId, RefId, Path: the written path, RequestId: the
//	          queue_id}, never rebased; other writers moving an index file or a parent directory under each plan and
//	          none of the change's own paths, or overtaking a plan's read (evsQueueOvertaken): the change stays,
//	          uncounted, the round stops and the next plans it again, a path it has no base of held to what the round's
//	          first plan found there, a version or its absence; the store
//	          full, at its cap or its disk's reserve: the change stays with its content until the holder has room,
//	          uncounted, and the round goes on with the removals behind it that touch no path a change before them
//	          names, since a full store takes those; an answer evs gave for good: refused with its code; the
//	          holder away, the log not read since this device started or held (evsQueueLogHeld), or the generation's
//	          end: the change stays and the round stops; any other failure the same, counted, and once past QueueFailureCount with no attempt
//	          open, refused (EVS_QUEUE_FAILED)
//	pick      a round delivers each change from the copy evsQueue.pick read, the change picked until the round lets it
//	          go, so no join (evs_queue_join.go) rewrites it meanwhile and none of a join's writes is lost to the copy
//	loop      a round at each change queued, the holder link's change of state, an endpoint swap and every
//	          QueueRetryInterval while a change waits, until the generation's ctx ends (EvsComponent.Attach);
//	          DeliverQueue runs one round now
//
// The legs that reach a store another device holds: every leg but the forwarding role's and the extension Worker's, as
// storage_current_remote.go. Safe for concurrent use: one round at a time.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Installs the queue's delivery loop and its single round.
func init() {
	evsQueueRunLoop = runEvsQueueDelivery
	evsQueueDeliverOnce = func(ctx context.Context, client *EvsClient) error {
		return client.writeQueue().deliverRound(ctx)
	}
}

// A statement's own time bounds, §11.8's, as the git journal holds them (evs_local_journal.go, whose legs are the
// desktop's alone): a push posts within 10 minutes of its time_ms, and one in parts seals within 30.
const (
	evsQueueStatementPostBound = 10 * time.Minute
	evsQueueStatementSealBound = 30 * time.Minute
)

// The code a change ends refused with past QueueFailureCount failures that gave no final answer.
const EvsQueueCodeFailed = "EVS_QUEUE_FAILED"

// A change's delivery begins (§22.4), keyed by its queue_id.
const evsQueueBarrierDeliver = "evs.queue.deliver"

var (
	// A round stopped at an attempt whose outcome the history does not yet show.
	errEvsQueuePending = errors.New("evs: a queued change's attempt is not yet resolved")
	// A round stopped at a change still being kept.
	errEvsQueueFilling = errors.New("evs: a queued change is still being kept")
	// The store refuses a change for the kind of what stands at its path, or above or below it, and never had the removals that
	// made way for it.
	errEvsQueueClears = errors.New("evs: a queued change needs the removals before it first")
)

// What the history shows of an attempt.
type evsQueueOutcome int

const (
	evsQueueOutcomePending evsQueueOutcome = iota
	evsQueueOutcomeCommitted
	evsQueueOutcomeDead
)

// Runs delivery rounds until ctx ends: see the file header's loop row.
func runEvsQueueDelivery(ctx context.Context, client *EvsClient) {
	queue := client.writeQueue()
	for ctx.Err() == nil {
		// before the round, so a change of state meanwhile is not missed
		changed, swapped := client.holderChanged(), client.http.endpointSwapped()
		err := queue.deliverRound(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && client.log.V(1).Enabled() {
			client.log.Infof("[evs]the write queue's round: %v", err)
		}
		var retry <-chan time.Time
		if err != nil || 0 < queue.waitingCount.Load()-queue.keptCount.Load() {
			retry = client.clock.After(client.settings.QueueRetryInterval)
		}
		select {
		case <-ctx.Done():
		case <-queue.wake:
		case <-changed:
		case <-swapped:
		case <-retry:
		}
	}
}

// One round (the file header): each waiting change in the order made, checking QueueFirst before each delivery.
func (self *evsQueue) deliverRound(ctx context.Context) error {
	self.deliverLock.Lock()
	defer self.deliverLock.Unlock()
	dispatch, endpoint := self.client.http.withQueueEndpoint(ctx)
	source, sourceErr := self.client.queueSource(endpoint)
	if sourceErr != nil {
		if record, err := self.oldest(nil); err != nil || record == nil {
			return err
		}
		return sourceErr
	}
	delivered := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		record, err := self.pick(&source)
		if delivered && errors.Is(err, errEvsQueueStoreChanged) {
			return nil
		}
		if err != nil || record == nil {
			return err
		}
		err = self.deliverPicked(dispatch, record)
		self.noteRoom(err)
		if err != nil {
			if self.waitsForRoom.Load() {
				return errors.Join(err, self.deliverRemovals(dispatch, &source))
			}
			return err
		}
		delivered = true
	}
}

// Delivers the removals that need no change before them, while the store takes nothing that adds to it: what the person
// deletes on this device makes room for what waits.
func (self *evsQueue) deliverRemovals(ctx context.Context, source *evsCacheStoreRef) error {
	for {
		record, err := self.pickRemoval(source)
		if errors.Is(err, errEvsQueueStoreChanged) {
			return nil
		}
		if err != nil || record == nil {
			return err
		}
		if err := self.deliverPicked(ctx, record); err != nil {
			return err
		}
	}
}

// Delivers the change pick answered, unless it is still filling or a revocation goes first, and lets it go however
// it ends.
func (self *evsQueue) deliverPicked(ctx context.Context, record *evsQueueRecord) error {
	defer self.release()
	if record.Filling {
		// its enqueue wakes the loop once its content is kept
		return errEvsQueueFilling
	}
	if err := self.client.checkQueuedSend(ctx); err != nil {
		return err
	}
	return self.deliver(ctx, record)
}

// Delivers one change, ending it, or answers why it stays.
func (self *evsQueue) deliver(ctx context.Context, record *evsQueueRecord) error {
	testHookBarrier(evsQueueBarrierDeliver, record.QueueId.String())
	if err := self.killed("deliver"); err != nil {
		return err
	}
	switch record.Kind {
	case EvsQueueKindGit:
		self.client.stateLock.Lock()
		tier, _ := self.client.localTier.(interface {
			deliverGit(context.Context, *evsQueueRecord) (bool, error)
		})
		self.client.stateLock.Unlock()
		if tier == nil {
			return errEvsQueuePending
		}
		done, err := tier.deliverGit(ctx, record)
		if err != nil {
			return err
		}
		if !done {
			return errEvsQueuePending
		}
		return nil
	case EvsQueueKindFile:
		return self.deliverFile(ctx, record)
	case EvsQueueKindDeposit:
		return self.deliverDeposit(ctx, record)
	case EvsQueueKindRecord:
		return self.deliverRecord(ctx, record)
	}
	// Other kinds deliver through their own builds.
	record.State, record.Code = EvsQueueRefused, EvsQueueCodeKind
	return self.end(record)
}

// A file change's delivery: see the file header's clears row.
func (self *evsQueue) deliverFile(ctx context.Context, record *evsQueueRecord) error {
	repo := self.client.Repo(record.RepoId)
	if !record.Clearing {
		if err := self.deliverWrites(ctx, repo, record); !errors.Is(err, errEvsQueueClears) {
			return err
		}
		record.Clearing = true
		if err := self.keep(record); err != nil {
			return err
		}
	}
	if err := self.deliverClears(ctx, repo, record); err != nil || record.State != EvsQueueWaiting {
		return err
	}
	return self.deliverWrites(ctx, repo, record)
}

// Sends the store the removals that record needs there first, each a push of its own, since none removes a file and makes a
// path below it. One met by a newer version ends record in a conflict, as it would have ended itself; one whose path is in
// the way no more has nothing left to do, whether this device removed it before a stop or another did.
func (self *evsQueue) deliverClears(ctx context.Context, repo *EvsRepo, record *evsQueueRecord) error {
	for 0 < len(record.Clears) {
		removal := record.Clears[0]
		stands, err := repo.kindAt(ctx, evsQueueRefName(record.RefName), removal.Path)
		if err != nil {
			return self.failed(ctx, record, err)
		}
		if removal.inTheWay(record, stands) {
			pathWrite := &EvsPathWrite{Path: removal.Path, Remove: true}
			landed, err := self.holdToBase(record, removal, pathWrite)
			if err != nil {
				return err
			}
			if !landed {
				return self.conflict(ctx, repo, record, EvsQueueCodeBase)
			}
			_, err = repo.writePaths(ctx, &EvsWritePathsArgs{
				RefName: record.RefName, Writes: []*EvsPathWrite{pathWrite}, AgentId: record.AgentId, Tainted: record.Tainted,
				LimitedUse: record.LimitedUse,
				sent:       func(*EvsWritePlan, *evsPushAttempt) error { return self.killed("clear.sent") },
			}, nil)
			if errors.Is(err, errEvsQueueKilled) {
				return err
			}
			if evsQueueConflictOf(err) {
				// another device may have removed it just now
				if stands, err = repo.kindAt(ctx, evsQueueRefName(record.RefName), removal.Path); err == nil && removal.inTheWay(record, stands) {
					return self.conflict(ctx, repo, record, strings.TrimPrefix(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT.String(), "EVS_REFUSAL_"))
				}
			}
			if err != nil {
				return self.failed(ctx, record, err)
			}
			if err := self.killed("clear.pushed"); err != nil {
				return err
			}
			stands = protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED
		}
		for _, write := range record.Writes {
			if write.Path == removal.Path && stands == protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED {
				// as after a queued removal that landed
				absent := uint64(0)
				write.IfVersion, write.IfBaseVersion, write.After, write.IfPushId = &absent, nil, nil, nil
			}
		}
		record.Clears = record.Clears[1:]
		if err := self.keep(record); err != nil {
			return err
		}
	}
	record.Clearing = false
	return self.keep(record)
}

// Whether what stands at the path of a removal made before record keeps the store from taking record: a file above a path it
// writes, a directory at one, or anything below one. A directory above is what record needs, and may hold what others wrote.
func (self *evsQueueWrite) inTheWay(record *evsQueueRecord, stands protocol.EvsEntryKind) bool {
	return stands != protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED && slices.ContainsFunc(record.Writes, func(write *evsQueueWrite) bool {
		switch {
		case write.Remove || !evsQueuePathsMeet(self.Path, write.Path):
			return false
		case write.Path == self.Path:
			return stands == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
		case len(self.Path) < len(write.Path):
			return stands != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
		}
		return true
	})
}

// The kind of what stands at path on the ref refName as the store holds it now, unspecified for nothing.
func (self *EvsRepo) kindAt(ctx context.Context, refName []byte, path string) (protocol.EvsEntryKind, error) {
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED, err
	}
	result, err := self.read(ctx, refId, []string{path}, 0, true)
	if err != nil {
		return protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED, err
	}
	defer result.objects.close()
	if entry := result.replies[0].Entry; entry != nil {
		return protocol.EvsEntryKind(entry.GetKind()), nil
	}
	return protocol.EvsEntryKind_EVS_ENTRY_KIND_UNSPECIFIED, nil
}

// Holds pathWrite to what write, one of record's, was held to as it was made: false where that is a queued change that did not
// land.
func (self *evsQueue) holdToBase(record *evsQueueRecord, write *evsQueueWrite, pathWrite *EvsPathWrite) (bool, error) {
	switch {
	case write.After != nil:
		version, landed, err := self.landedVersion(record, *write.After, write.Path)
		if err != nil || !landed {
			return false, err
		}
		pathWrite.IfVersion = &version
	case write.IfVersion != nil:
		version := *write.IfVersion
		pathWrite.IfVersion = &version
	case write.IfBaseVersion != nil:
		version := *write.IfBaseVersion
		pathWrite.IfBaseVersion, pathWrite.IfPushId = &version, write.IfPushId
	}
	return true, nil
}

// Delivers a file change's own writes: see the file header's resolve, file and outcomes rows.
func (self *evsQueue) deliverWrites(ctx context.Context, repo *EvsRepo, record *evsQueueRecord) error {
	if 0 < len(record.Attempts) {
		attempt, version, outcome, err := self.resolve(ctx, repo, record.Attempts)
		if err != nil {
			return err
		}
		switch outcome {
		case evsQueueOutcomeCommitted:
			return self.commitFileAttempt(record, attempt, version)
		case evsQueueOutcomePending:
			if len(record.Attempts) != 1 {
				return errEvsQueuePending
			}
			attempt = record.Attempts[0]
			reply, err := self.replayFileAttempt(ctx, repo, record, attempt)
			if err == nil {
				outcome, version, err := self.judgeAttempt(ctx, repo, attempt)
				if err != nil {
					return err
				}
				if outcome != evsQueueOutcomeCommitted || version != reply.GetVersion() {
					return errEvsQueuePending
				}
				return self.commitFileAttempt(record, attempt, version)
			}
			if !evsQueueReplayRebuild(attempt, err) {
				return self.fileReplayFailure(ctx, repo, record, attempt, err)
			}
		}
		// The verified bound elapsed, or the source recorded a terminal refusal for the exact push.
		record.Attempts = nil
		if err := self.keep(record); err != nil {
			return err
		}
	}
	budget := self.client.newBlobBudget()
	writes := make([]*EvsPathWrite, 0, len(record.Writes))
	blobs := []*Blob{}
	defer func() {
		for _, blob := range blobs {
			blob.Close()
		}
	}()
	for _, write := range record.Writes {
		pathWrite := &EvsPathWrite{Path: write.Path, Mode: write.Mode, Remove: write.Remove, ForceCheckpoint: write.ForceCheckpoint}
		if !write.Remove {
			pathWrite.Options = &EvsWriteOptions{Versioning: write.Versioning}
			if write.Content == nil {
				record.State, record.Code = EvsQueueRefused, EvsQueueCodeContent
				return self.end(record)
			}
			blob, err := self.contentBlob(record.RepoId, record.QueueId, write.Content, budget)
			if errors.Is(err, ErrEvsQueueContent) {
				record.State, record.Code = EvsQueueRefused, EvsQueueCodeContent
				return self.end(record)
			}
			if err != nil {
				return err
			}
			blobs = append(blobs, blob)
			pathWrite.Content = blob
		}
		landed, err := self.holdToBase(record, write, pathWrite)
		if err != nil {
			return err
		}
		if !landed {
			return self.conflict(ctx, repo, record, EvsQueueCodeBase)
		}
		writes = append(writes, pathWrite)
	}
	// what the round's first plan finds at the paths the change has no base of, as an online Write is held to it
	found := map[string]evsFoundVersion{}
	var firstPlan *EvsWritePlan
	result, err := repo.writePaths(ctx, &EvsWritePathsArgs{
		RefName: record.RefName, Writes: writes, AgentId: record.AgentId, Tainted: record.Tainted,
		LimitedUse: record.LimitedUse, budget: budget, heldVersions: found,
		sent: func(plan *EvsWritePlan, attempt *evsPushAttempt) error {
			if firstPlan == nil {
				firstPlan = plan
			}
			// every earlier attempt of this write evs answered, which is why it was built again: this one alone is open
			if err := self.keepFileAttempt(record, plan, attempt, writes); err != nil {
				return err
			}
			return self.noteSent(record)
		},
	}, nil)
	switch {
	case err == nil:
		pushId := result.PushId
		record.State, record.PushId, record.CommitVersion, record.PathVersions = EvsQueueCommitted, &pushId, result.Version, result.PathVersions
		return self.end(record)
	case errors.Is(err, errEvsQueueKilled):
		return err
	}
	if evsQueueConflictOf(err) {
		return self.conflict(ctx, repo, record, strings.TrimPrefix(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT.String(), "EVS_REFUSAL_"))
	}
	if 0 < len(record.Clears) && errors.Is(err, ErrEvsPathKind) {
		return errEvsQueueClears
	}
	if evsQueueOvertaken(err) {
		record.holdFound(found, firstPlan)
	}
	return self.failed(ctx, record, err)
}

// Holds each write with no base to what the round's first plan found at its path, the version or the path's absence, and one
// that firstPlan, the first pushed, creates to the absence: planned again at a later round, the change is a conflict where
// another writer wrote or removed the path meanwhile, as it is within one write, and never goes over theirs.
func (self *evsQueueRecord) holdFound(found map[string]evsFoundVersion, firstPlan *EvsWritePlan) {
	held := map[string]uint64{}
	for path, version := range found {
		held[path] = version.read
	}
	if firstPlan != nil {
		for _, planned := range firstPlan.Paths {
			if planned.creates() {
				held[planned.Path] = firstPlan.readVersionOf(planned)
			}
		}
	}
	for _, write := range self.Writes {
		if version, ok := held[write.Path]; ok && write.IfVersion == nil && write.IfBaseVersion == nil && write.After == nil {
			write.IfVersion = &version
		}
	}
}

// Ends record committed by attempt at version, with the path versions the attempt wrote.
func (self *evsQueue) commitFileAttempt(record *evsQueueRecord, attempt *evsQueueAttempt, version uint64) error {
	pushId := attempt.PushId
	record.State, record.PushId, record.CommitVersion, record.PathVersions = EvsQueueCommitted, &pushId, version, attempt.PathVersions
	return self.end(record)
}

// Whether err is a refusal evs recorded for attempt's push, its outcome known.
func evsQueueRecordedRefusal(attempt *evsQueueAttempt, err error) bool {
	refusal, ok := EvsErrorOf(err)
	return ok && refusal.Recorded && !refusal.OutcomeUnknown && (refusal.PushId == nil || *refusal.PushId == attempt.PushId)
}

// Whether evs's refusal of attempt's push asks for the change to be planned again rather than replayed.
func evsQueueReplayRebuild(attempt *evsQueueAttempt, err error) bool {
	return (evsQueueRecordedRefusal(attempt, err) || evsRefusalEndsSends(err, attempt.PushId)) &&
		(evsNeedsRebuild(err) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH))
}

// What a failed replay of record's attempt leaves: still pending, kept for another round, in conflict or refused.
func (self *evsQueue) fileReplayFailure(ctx context.Context, repo *EvsRepo, record *evsQueueRecord, attempt *evsQueueAttempt, err error) error {
	if errors.Is(err, errEvsQueueNoReplay) {
		return errEvsQueuePending
	}
	if evsQueueFileUnapplied(record, err) {
		return errors.Join(err, self.keep(record))
	}
	if evsQueueRecordedRefusal(attempt, err) && !evsQueueStoreCutover(err) {
		if evsQueueConflictOf(err) {
			return self.conflict(ctx, repo, record, strings.TrimPrefix(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT.String(), "EVS_REFUSAL_"))
		}
		return self.failed(ctx, record, err)
	}
	if evsRefusalEndsSends(err, attempt.PushId) {
		// the push can no longer land, and says nothing of the change planned afresh: another round plans it at once
		record.Attempts = nil
		if keepErr := self.keep(record); keepErr != nil {
			return errors.Join(err, keepErr)
		}
		self.wakeDelivery()
	}
	return err
}

// The errors a write refuses for good on its own inputs, whatever the holder holds.
var evsQueueInvalidErrors = []error{
	ErrEvsWriteInvalid, ErrEvsPathKind, ErrEvsReservedPath, ErrEvsGitRef, ErrEvsFormatUnsupported, ErrEvsRekeyChanged,
}

// Whether err says this device seals nothing in any repo for now: its log is held at a feature its release lacks or
// derives itself again, or it is between two stores. It resumes by itself, once updated in the first case (§7.9), however
// long that takes. A stop of one group's sealing is none of these: its change is counted, or those behind it would wait
// on that group for good.
func evsQueueLogHeld(err error) bool {
	return errors.Is(err, ErrConfigUpgradeRequired) || errors.Is(err, ErrConfigRederiving) || errors.Is(err, errHeadCheckStoreSeal)
}

// A change that met err with no conflict: it ends refused where evs answered for good or the write is refused on its
// inputs; else it stays, the round stopping, counted where nothing says the failure is the holder's absence, that other
// writers overtook it, or that this device has yet to read its log or is held at it. The
// attempts this delivery kept SENT stay open only where err leaves their outcome unknown: the holder or the link gone
// mid-request, evs's unknown outcome, the round's ctx ending. An answer evs gave closes them (I-EVS-3: no push id a
// refusal answered commits), and an error of the write's own inputs comes before anything is sent or after evs
// answered the attempt before it, which is why the write was planned again.
func (self *evsQueue) failed(ctx context.Context, record *evsQueueRecord, err error) error {
	var unsettled *evsUnsettledPushError
	if errors.As(err, &unsettled) {
		return err
	}
	if record.closeRefused() {
		// the write failed as it was built again after evs refused its push, whatever that failure is
		if keepErr := self.keep(record); keepErr != nil {
			return errors.Join(err, keepErr)
		}
	}
	if evsQueueOvertaken(err) {
		// evs answered each push of it, and nothing refused the change
		record.Attempts = nil
		return errors.Join(err, self.keep(record))
	}
	if _, offline := EvsHolderOfflineOf(err); offline || ctx.Err() != nil || evsQueueLogUnread(err) ||
		evsQueueLogHeld(err) || errors.Is(err, errEvsQueueStoreChanged) || errors.Is(err, errEvsQueueFirst) {
		if evsQueueFileUnapplied(record, err) {
			return errors.Join(err, self.keep(record))
		}
		return err
	}
	if evsQueueFileUnapplied(record, err) {
		return errors.Join(err, self.keep(record))
	}
	if evsQueueStoreCutover(err) {
		// Keep the staged content and attempt until the original store can answer.
		return err
	}
	if evsError, ok := EvsErrorOf(err); ok && evsError.storeFull() {
		record.Attempts = nil
		return errors.Join(err, self.keep(record))
	}
	if evsError, ok := EvsErrorOf(err); ok && !evsError.OutcomeUnknown {
		record.Attempts = nil
		if !evsError.RefusesNothing() && evsError.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
			// evs's answer for good, its code kept
			record.State, record.Code = EvsQueueRefused, strings.TrimPrefix(evsError.Code.String(), "EVS_REFUSAL_")
			return self.end(record)
		}
	}
	for _, invalid := range evsQueueInvalidErrors {
		if errors.Is(err, invalid) {
			record.Attempts = nil
			record.State, record.Code = EvsQueueRefused, EvsQueueCodeInvalid
			return self.end(record)
		}
	}
	record.Failures += 1
	if self.client.settings.QueueFailureCount <= record.Failures && len(record.Attempts) == 0 {
		record.State, record.Code = EvsQueueRefused, EvsQueueCodeFailed
		return self.end(record)
	}
	if keepErr := self.keep(record); keepErr != nil {
		return keepErr
	}
	return err
}

// Ends a change in a conflict with code, raising evs_conflict for each written path (the file header's outcomes row).
func (self *evsQueue) conflict(ctx context.Context, repo *EvsRepo, record *evsQueueRecord, code string) error {
	record.State, record.Code = EvsQueueConflict, code
	if err := self.end(record); err != nil {
		return err
	}
	var refId *Id
	if id, err := repo.resolveRefId(ctx, record.RefName, nil); err == nil {
		refId = &id
	}
	repoId, queueId := record.RepoId, record.QueueId
	for _, write := range record.Writes {
		self.client.emit(SidecarEvent{Kind: SidecarEventEvsConflict, RepoId: &repoId, RefId: refId, Path: write.Path, RequestId: &queueId})
	}
	return nil
}

// The version a queued change landed path at, for a change based on it: 0 where it removed the path, as a read
// shows it absent; false where it did not land, or its outcome is no longer kept.
func (self *evsQueue) landedVersion(successor *evsQueueRecord, queueId Id, path string) (uint64, bool, error) {
	record, err := self.endedRecord(queueId)
	if err != nil || record == nil || record.State != EvsQueueCommitted || record.Source == nil || successor.Source == nil ||
		!record.Source.sameStore(*successor.Source) || record.RepoId != successor.RepoId ||
		!bytes.Equal(evsQueueRefName(record.RefName), evsQueueRefName(successor.RefName)) || successor.Seq <= record.Seq {
		return 0, false, err
	}
	for i, write := range record.Writes {
		if write.Path != path || len(record.PathVersions) <= i {
			continue
		}
		if write.Remove {
			return 0, true, nil
		}
		return record.PathVersions[i], true, nil
	}
	return 0, false, nil
}

// Resolves attempts from the history (the file header's resolve row): the attempt found committed and the version it
// committed at; else dead once every attempt is; else pending.
func (self *evsQueue) resolve(ctx context.Context, repo *EvsRepo, attempts []*evsQueueAttempt) (*evsQueueAttempt, uint64, evsQueueOutcome, error) {
	outcome := evsQueueOutcomeDead
	for _, attempt := range attempts {
		judged, version, err := self.judgeAttempt(ctx, repo, attempt)
		if err != nil {
			return nil, 0, evsQueueOutcomePending, err
		}
		switch judged {
		case evsQueueOutcomeCommitted:
			return attempt, version, judged, nil
		case evsQueueOutcomePending:
			outcome = evsQueueOutcomePending
		}
	}
	return nil, 0, outcome, nil
}

// One attempt against the ref's head as read now: committed at the version whose statement carries its push id,
// dead where none does and the head was read past the statement's bound, else pending.
func (self *evsQueue) judgeAttempt(ctx context.Context, repo *EvsRepo, attempt *evsQueueAttempt) (evsQueueOutcome, uint64, error) {
	if len(attempt.Statement) != 0 {
		digest := sha256.Sum256(attempt.Statement)
		if !bytes.Equal(digest[:], attempt.StatementSha256) {
			return evsQueueOutcomePending, 0, fmt.Errorf("%w: a journaled statement changed", ErrEvsQueueInvalid)
		}
	}
	// before the read, so a head read past the bound shows every version the push could have committed at
	now := self.client.clock.Now()
	head, err := repo.pinnedHead(ctx, attempt.RefId)
	if err != nil {
		return evsQueueOutcomePending, 0, err
	}
	if len(attempt.BaseChain) != 32 {
		return evsQueueOutcomePending, 0, fmt.Errorf("%w: an attempt's base chain", ErrEvsQueueInvalid)
	}
	if lost, err := self.lostBase(repo.repoId, attempt, head.Version); err != nil {
		return evsQueueOutcomePending, 0, err
	} else if lost {
		return evsQueueOutcomeDead, 0, nil
	}
	from, chain := attempt.BaseVersion, [32]byte(attempt.BaseChain)
	if head.Version < from || head.Version == from && head.Chain != chain {
		return evsQueueOutcomePending, 0, fmt.Errorf("%w: the head does not include the attempt's base", ErrEvsChainBroken)
	}
	if attempt.BaseVersion < head.Version {
		var committed uint64
		walkCount := uint64(max(self.client.settings.QueueResolveWalkCount, 1))
		for from < head.Version {
			// a page at a time, so a long wait's history is never held whole
			walked, err := self.client.verifier.Walk(ctx, repo.repoId, attempt.RefId, from, chain, min(head.Version, from+walkCount))
			if err != nil {
				return evsQueueOutcomePending, 0, err
			}
			if len(walked) == 0 {
				return evsQueueOutcomePending, 0, fmt.Errorf("%w: the history stops at %d below the head at %d", ErrEvsChainBroken, from, head.Version)
			}
			for _, statement := range walked {
				pushId, err := IdFromBytes(statement.Statement.Push.GetPushId())
				if err != nil || pushId != attempt.PushId {
					continue
				}
				if !bytes.Equal(statement.Statement.Sha256[:], attempt.StatementSha256) {
					// a statement under this device's push id that is not the one it kept: one push id signed twice
					self.client.alarm(repo.repoId, attempt.RefId, SidecarEvsAlarmTamper, "", nil)
					return evsQueueOutcomePending, 0, fmt.Errorf("%w: the statement for a queued attempt has changed", ErrEvsChainBroken)
				}
				committed = statement.Version
			}
			last := walked[len(walked)-1]
			from, chain = last.Version, last.Chain
		}
		if chain != head.Chain {
			// as walkToHead answers one: nothing is judged on it
			return evsQueueOutcomePending, 0, fmt.Errorf("%w: the history does not chain to the head", ErrEvsChainBroken)
		}
		if committed != 0 {
			return evsQueueOutcomeCommitted, committed, nil
		}
	}
	bound := evsQueueStatementPostBound
	if attempt.Parts {
		bound = evsQueueStatementSealBound
	}
	if now.After(time.UnixMilli(attempt.TimeMs).Add(bound + self.client.settings.JournalResolveMargin)) {
		return evsQueueOutcomeDead, 0, nil
	}
	return evsQueueOutcomePending, 0, nil
}

// Whether a site loss took the attempt's base: a verified EvsReseed, taken since the attempt was made, lowered the ref
// below it. headVersion is the ref's head now, which alone tells it where the loss was stored without its new head.
func (self *evsQueue) lostBase(repoId Id, attempt *evsQueueAttempt, headVersion uint64) (bool, error) {
	pin, pinned, err := self.client.pins.Pin(repoId, attempt.RefId)
	if err != nil || !pinned || pin.Loss == nil || pin.Loss.At.UnixMilli() < attempt.TimeMs {
		return false, err
	}
	stands := pin.Loss.ToVersion
	if stands == 0 {
		stands = headVersion
	}
	return stands < attempt.BaseVersion, nil
}

// Whether evs may still take the request's statement at now, by this device's clock: evs judges its time within the post
// bound either way (§11.8's 5b), and its clock may be behind this one's by as much again. False for a request that does not
// read, and for a statement that this device's clock, set back since, has yet to come near.
func (self *evsDepositRequest) timely(now time.Time) bool {
	message := &protocol.EvsPushRequest{}
	if err := proto.Unmarshal(self.Request, message); err != nil {
		return false
	}
	statement, err := ParseEvsStatement(message.GetStatement())
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(message.GetStatement())
	}
	if err != nil {
		return false
	}
	age := now.Sub(time.UnixMilli(statement.Push.GetTimeMs()))
	return -evsQueueStatementPostBound <= age && age <= 2*evsQueueStatementPostBound
}

// A deposit's delivery: see the file header's deposit row.
func (self *evsQueue) deliverDeposit(ctx context.Context, record *evsQueueRecord) error {
	if record.Body == nil {
		record.State, record.Code = EvsQueueRefused, EvsQueueCodeContent
		return self.end(record)
	}
	repo := self.client.Repo(record.RepoId)
	body, err := self.openContent(record.RepoId, record.QueueId, record.Body)
	if err != nil {
		return err
	}
	defer body.Close()
	result, err := repo.Deposit(ctx, &EvsDepositArgs{
		Body: body, Size: record.Body.Size, pending: record.Deposit,
		prepare: func(request *evsDepositRequest) error {
			record.Deposit = request
			if err := self.keep(record); err != nil {
				return err
			}
			if request == nil {
				return nil
			}
			return self.noteSent(record)
		},
		queued: true,
	})
	switch {
	case errors.Is(err, errEvsQueueKilled):
		return err
	case err == nil:
		record.State, record.EntryId, record.CommitVersion = EvsQueueCommitted, result.EntryId, result.Version
		if record.Deposit != nil {
			pushId := record.Deposit.PushId
			record.PushId = &pushId
		}
		return self.end(record)
	case errors.Is(err, ErrEvsQueueContent):
		record.State, record.Code = EvsQueueRefused, EvsQueueCodeContent
		return self.end(record)
	case evsQueueStoreCutover(err):
		return err
	}
	if record.Deposit != nil {
		// its request is kept: replayed at the next round, and sealed again only once evs settled it (evs_deposit.go). A
		// depositor reads nothing of its ref (FS-23), so after any other refusal of a replay it stays open whether the
		// original was accepted. evs settles each at the latest once the statement's time has passed, so no failure counts
		// before that; past QueueFailureCount after it the deposit ends uncertain, so the queue goes on
		if _, offline := EvsHolderOfflineOf(err); offline || ctx.Err() != nil ||
			errors.Is(err, errEvsQueueStoreChanged) || errors.Is(err, errEvsQueueFirst) {
			return err
		}
		if evsError, ok := EvsErrorOf(err); ok && evsError.storeFull() {
			// the holder has no room yet: the kept request goes again until it has
			return err
		}
		if record.Deposit.timely(self.client.clock.Now()) {
			return err
		}
		record.Failures += 1
		if self.client.settings.QueueFailureCount <= record.Failures {
			record.State, record.Code = EvsQueueRefused, EvsQueueCodeUncertain
			return self.end(record)
		}
		if keepErr := self.keep(record); keepErr != nil {
			return keepErr
		}
		return err
	}
	return self.failed(ctx, record, err)
}
