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
//	          push id. A proven uncommitted attempt can resume the exact same request at the original store. An
//	          ambiguous attempt waits for verified history, so a lost answer does not send the statement again.
//	file      planned, sealed and sent as an online write is (WritePaths), on the generation then current, each attempt
//	          kept SENT before its statement's first POST; held to its base: its IfVersion or IfBaseVersion, or for a
//	          change based on a queued one the version that one landed at, 0 where it removed the path (D-MCP-36's
//	          IfVersion), and a conflict where that one did not land (EVS_QUEUE_BASE)
//	deposit   sealed under the drop key then current, its request kept before its first POST and replayed until evs
//	          answers it (evs_deposit.go's pending), so a kill never makes a second entry
//	outcomes  committed: the push, its version and the path versions kept, the content out of the cache; PATH_CONFLICT,
//	          evs's or the planner's on a base a newer version passed, and a removal of a path gone: conflict, kept
//	          against the queue_id and raising evs_conflict {RepoId, RefId, Path: the written path, RequestId: the
//	          queue_id}, never rebased; an answer evs gave for good: refused with its code; the holder away, sealing
//	          stopped (ErrHeadStop) until another device confirms the log, or the generation's end: the change stays and
//	          the round stops, and so while the holder has no room for it, its store at its cap or its disk full; any
//	          other failure the same, counted, and once past QueueFailureCount with no attempt open, refused
//	          (EVS_QUEUE_FAILED). What a person wrote in a conflict or a refused change stays until the person has decided
//	          (evs_queue_conflict.go; owner decision 1466)
//	full      that answer alone, never a holder away or an answer lost, shows the holder full on this device too
//	          (SidecarStorageState.Full), until a change gets through or none waits; in memory, so a restart shows it
//	          again only once the holder says it again
//	pick      a round delivers each change from the copy evsQueue.pick read, the change picked until the round lets it
//	          go, so no join (evs_queue_join.go) rewrites it meanwhile and none of a join's writes is lost to the copy
//	loop      a round at each change queued, the holder link's change of state, an endpoint swap and every
//	          QueueRetryInterval while a change waits, until the generation's ctx ends (EvsComponent.Attach);
//	          DeliverQueue runs one round now
//	drops     beside each round, what a person's deletion of a file's old versions takes from this queue, unless the
//	          holder is away (evs_queue_drop.go)
//
// The legs that reach a store another device holds: every leg but the forwarding role's and the page's, as
// storage_current_remote.go. Safe for concurrent use: one round at a time.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Installs the queue's delivery loop and its single round.
func init() {
	evsQueueRunLoop = runEvsQueueDelivery
	evsQueueDeliverOnce = func(ctx context.Context, client *EvsClient) error {
		_, err := client.writeQueue().roundAndDrops(ctx)
		return err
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
		look, err := queue.roundAndDrops(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && client.log.V(1).Enabled() {
			client.log.Infof("[evs]the write queue's round: %v", err)
		}
		var retry, drops <-chan time.Time
		if err != nil || 0 < queue.waitingCount.Load() {
			retry = client.clock.After(client.settings.QueueRetryInterval)
		}
		if !look.IsZero() {
			drops = client.clock.After(max(0, look.Sub(client.clock.Now())))
		}
		select {
		case <-ctx.Done():
		case <-queue.wake:
		case <-changed:
		case <-swapped:
		case <-retry:
		case <-drops:
		}
	}
}

// One round, and a look at the drops this device made, which a round that failed doesn't stop unless the holder is away.
// Answers when to look at them again, zero where none waits.
func (self *evsQueue) roundAndDrops(ctx context.Context) (time.Time, error) {
	err := self.deliverRound(ctx)
	if _, offline := EvsHolderOfflineOf(err); offline || ctx.Err() != nil {
		return time.Time{}, err
	}
	look, dropErr := self.applyDrops(ctx)
	if err == nil {
		err = dropErr
	}
	return look, err
}

// One round (the file header): each waiting change in the order made, checking QueueFirst before each delivery.
func (self *evsQueue) deliverRound(ctx context.Context) error {
	self.deliverLock.Lock()
	defer self.deliverLock.Unlock()
	dispatch, endpoint := self.client.http.withQueueEndpoint(ctx)
	source, sourceErr := self.client.queueSource(endpoint)
	if sourceErr != nil {
		if record, err := self.oldest(nil); err != nil || record == nil {
			self.clearFullUnlessWaiting()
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
			self.clearFullUnlessWaiting()
			return err
		}
		if err := self.deliverPicked(dispatch, record); err != nil {
			if evsQueueHolderFullOf(err) && !errors.Is(err, errEvsQueueFirst) {
				self.noteFullHolder(&source.HolderId)
			}
			return err
		}
		self.noteFullHolder(nil)
		delivered = true
	}
}

// Notes the holder that refused a waiting change for want of room, nil for none (the file header's full row), and
// raises what that changes in the storage status.
func (self *evsQueue) noteFullHolder(holderId *Id) {
	before := self.fullHolderId.Swap(holderId)
	if (before == nil) != (holderId == nil) || before != nil && *before != *holderId {
		self.changed()
	}
}

// With nothing waiting, no change of this device is refused.
func (self *evsQueue) clearFullUnlessWaiting() {
	if self.waitingCount.Load() == 0 {
		self.noteFullHolder(nil)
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

// A file change's delivery: see the file header's resolve, file and outcomes rows.
func (self *evsQueue) deliverFile(ctx context.Context, record *evsQueueRecord) error {
	repo := self.client.Repo(record.RepoId)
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
		switch {
		case write.After != nil:
			version, landed, err := self.landedVersion(record, *write.After, write.Path)
			if err != nil {
				return err
			}
			if !landed {
				if record.BaseRefused, err = self.refusalOf(*write.After); err != nil {
					return err
				}
				return self.conflict(ctx, repo, record, EvsQueueCodeBase)
			}
			pathWrite.IfVersion = &version
		case write.IfVersion != nil:
			version := *write.IfVersion
			pathWrite.IfVersion = &version
		case write.IfBaseVersion != nil:
			version := *write.IfBaseVersion
			pathWrite.IfBaseVersion = &version
		}
		writes = append(writes, pathWrite)
	}
	result, err := repo.writePaths(ctx, &EvsWritePathsArgs{
		RefName: record.RefName, Writes: writes, AgentId: record.AgentId, Tainted: record.Tainted,
		LimitedUse: record.LimitedUse, budget: budget,
		sent: func(plan *EvsWritePlan, attempt *evsPushAttempt) error {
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
	return self.failed(ctx, record, err)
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

// Whether attempt's recorded refusal asks for the change to be planned again rather than replayed.
func evsQueueReplayRebuild(attempt *evsQueueAttempt, err error) bool {
	return evsQueueRecordedRefusal(attempt, err) &&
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
	return err
}

// The errors a write refuses for good on its own inputs, whatever the holder holds.
var evsQueueInvalidErrors = []error{
	ErrEvsWriteInvalid, ErrEvsPathKind, ErrEvsReservedPath, ErrEvsGitRef, ErrEvsFormatUnsupported, ErrEvsRekeyChanged,
}

// Whether err is the holder's answer that it has no room (EvsError.holderFull), as a record's push hears it too.
func evsQueueHolderFullOf(err error) bool {
	var record *RecordStreamRefusal
	if errors.As(err, &record) {
		return record.holderFull
	}
	refusal, ok := EvsErrorOf(err)
	return ok && refusal.holderFull()
}

// A change that met err with no conflict: it ends refused where evs answered for good or the write is refused on its
// inputs; else it stays, the round stopping, counted where nothing says the failure is the holder's absence. The
// attempts this delivery kept SENT stay open only where err leaves their outcome unknown: the holder or the link gone
// mid-request, evs's unknown outcome, the round's ctx ending. An answer evs gave closes them (I-EVS-3: no push id a
// refusal answered commits), and an error of the write's own inputs comes before anything is sent or after evs
// answered the attempt before it, which is why the write was planned again.
func (self *evsQueue) failed(ctx context.Context, record *evsQueueRecord, err error) error {
	var unsettled *evsUnsettledPushError
	if errors.As(err, &unsettled) {
		return err
	}
	if _, offline := EvsHolderOfflineOf(err); offline || ctx.Err() != nil ||
		errors.Is(err, errEvsQueueStoreChanged) || errors.Is(err, errEvsQueueFirst) || errors.Is(err, ErrHeadStop) {
		return err
	}
	if evsQueueFileUnapplied(record, err) {
		return errors.Join(err, self.keep(record))
	}
	if evsQueueStoreCutover(err) {
		// Keep the staged content and attempt until the original store can answer.
		return err
	}
	if evsQueueHolderFullOf(err) {
		// the refused push never commits, so the next round makes another
		record.Attempts = nil
		return errors.Join(err, self.keep(record))
	}
	if evsError, ok := EvsErrorOf(err); ok && !evsError.OutcomeUnknown {
		record.Attempts = nil
		if !evsError.RefusesNothing() && evsError.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
			// evs's answer for good, its code kept
			return self.refuse(record, strings.TrimPrefix(evsError.Code.String(), "EVS_REFUSAL_"))
		}
	}
	for _, invalid := range evsQueueInvalidErrors {
		if errors.Is(err, invalid) {
			record.Attempts = nil
			return self.refuse(record, EvsQueueCodeInvalid)
		}
	}
	record.Failures += 1
	if self.client.settings.QueueFailureCount <= record.Failures && len(record.Attempts) == 0 {
		return self.refuse(record, EvsQueueCodeFailed)
	}
	if keepErr := self.keep(record); keepErr != nil {
		return keepErr
	}
	return err
}

// Ends a change refused for good with code, what a person wrote kept (the file header's outcomes row).
func (self *evsQueue) refuse(record *evsQueueRecord, code string) error {
	record.State, record.Code = EvsQueueRefused, code
	record.Kept = evsQueueKeepsFile(self.client.Repo(record.RepoId), record)
	return self.end(record)
}

// Ends a change in a conflict with code, raising evs_conflict for each written path (the file header's outcomes row).
func (self *evsQueue) conflict(ctx context.Context, repo *EvsRepo, record *evsQueueRecord, code string) error {
	record.State, record.Code = EvsQueueConflict, code
	record.Kept = evsQueueKeepsFile(repo, record)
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
		*record.Source != *successor.Source || record.RepoId != successor.RepoId ||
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

// Why the change a queued one was based on was refused for good, its own base's reason where it had one; "" where it wasn't,
// or where only its content here was lost or a deletion took it, which says nothing of the later one's.
func (self *evsQueue) refusalOf(queueId Id) (string, error) {
	record, err := self.endedRecord(queueId)
	switch {
	case err != nil || record == nil:
		return "", err
	case record.State == EvsQueueRefused && record.Code != EvsQueueCodeContent && record.Code != EvsQueueCodeDropped:
		return record.Code, nil
	}
	return record.BaseRefused, nil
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
	replayed := record.Deposit != nil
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
	if refusal, ok := EvsErrorOf(err); ok && evsQueueHolderFullOf(err) && (!replayed || !refusal.Recorded) {
		if refusal.Recorded {
			// of its one send: that request never commits, so the next round seals another
			record.Deposit = nil
		}
		return errors.Join(err, self.keep(record))
	}
	if record.Deposit != nil {
		// its request is kept: replayed at the next round, never sealed again, until evs answers it. A refusal of a
		// replay proves nothing, the original perhaps accepted and consumed past evs's memory of it, and a depositor
		// reads nothing of its ref (FS-23): past QueueFailureCount it ends uncertain, so the queue goes on
		if _, offline := EvsHolderOfflineOf(err); offline || ctx.Err() != nil ||
			errors.Is(err, errEvsQueueStoreChanged) || errors.Is(err, errEvsQueueFirst) {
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
