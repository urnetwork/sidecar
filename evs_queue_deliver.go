//go:build !sidecar_http && !ios_extension

// The write queue's delivery (evs_queue.go; §11.11's queue and settle rows, §7.10's queued revocation; D-EVS-76,
// D-SDK-37, D-MCP-36; FS-130, FI-32): once the store's holder answers, the device's pending revocations go first,
// then each queued change in the order made, one at a time, each sealed to the generation then current. A change that
// gets nowhere holds up those of its own repo made after it, and no other repo's.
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
//	          against the queue_id, never rebased; an answer evs gave for good: refused with its code. Both raise
//	          evs_conflict {RepoId, RefId, Path: the written path, RequestId: the queue_id, Outcome: why, an
//	          EvsUnsettledReason}, and what a person wrote stays until the person has decided (evs_queue_conflict.go;
//	          owner decisions 1458 and 1466)
//	gone      a file or a deposit for a repo that this device's settings show deleted, with nothing of it sent yet, is
//	          refused as evs would refuse it (REPO_DELETED), before anything is asked of the holder: a holder shows a
//	          deleted repo to its admins alone, so a depositor would hear only that it may not read the drop key, counted
//	          to the end, and the person nothing until then. A RepoRestore first, and it goes as any other. The settings
//	          may be behind and not show a RepoRestore yet, so they alone refuse only what then stays for the person, who
//	          can send it again (keeps); what a refusal would lose, a mailbox's drafts and marks among it, the holder
//	          answers
//	unread    a content that doesn't read here is counted as a failure of which nothing says either (the counts row):
//	          one failed read ends nothing, and past QueueFailureCount the change ends refused (EVS_QUEUE_CONTENT), kept
//	          with what there is of its content
//	passes    what can pass never ends a change, however long it lasts (evsQueuePasses): the holder away, its disk or the
//	          network's storage full, evs too busy, a rotation that waits, a key or a token missing for the moment, this
//	          device locked, sealing stopped (ErrHeadStop) until another device confirms the log, the generation's end
//	stops     what every change would meet (evsQueue.stops) ends the round: the holder away, no room, evs too busy or
//	          failing, this device locked, its disk full, no token, another store in use, a revocation first. The next
//	          round comes after a pause that doubles up to QueueRetryMaxInterval. QueueWaits names the cause where a
//	          person can do something about it
//	full      that answer alone, never a holder away or an answer lost, shows the holder full on this device too
//	          (SidecarStorageState.Full), until a change gets through or none waits; in memory, so a restart shows it
//	          again only once the holder says it again
//	held      anything else is of the change's repo alone: a key that is missing, a rotation, a closed gate, a fork, a
//	          move, an attempt not yet resolved, an answer that didn't come. It holds that repo's lane, the repo's
//	          changes for the store, and the round goes on with the others (owner decision 1464). Each held lane is
//	          tried again after a pause of its own, which grows the same way, so a round for a new change elsewhere reads
//	          none of its content again. The order within a repo is the order made; between repos nothing relies on one:
//	          a message and its copy, and a message's outcomes, are one push (mail_send_copy_queue.go), and a record's
//	          log is a repo of its own
//	counts    a failure of which nothing says either: the change stays and holds its lane as well, but past
//	          QueueFailureCount of them with no attempt open it ends refused (EVS_QUEUE_FAILED), so that it holds up no
//	          later one of its repo for good
//	pick      a round delivers each change from the copy evsQueue.pick read, the change picked until the round lets it
//	          go, so no join (evs_queue_join.go) rewrites it meanwhile and none of a join's writes is lost to the copy
//	loop      a round at each change queued, the holder link's change of state, an endpoint swap, room made at a full
//	          holder, which is asked every QueueRetryInterval, and after the pause while a change waits, until the
//	          generation's ctx ends (EvsComponent.Attach), which an unlock begins anew. A round at a change queued or
//	          after a pause leaves the held lanes whose pause isn't over; any other, the first one, and DeliverQueue,
//	          which runs one now, try every lane
//	drops     beside each round, what a person's deletion of a file's old versions takes from this queue, unless the
//	          holder is away (evs_queue_drop.go)
//
// The legs that reach a store another device holds: every leg but the forwarding role's and the page's, as
// storage_current_remote.go. Safe for concurrent use: one round at a time.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Installs the queue's delivery loop and its single round.
func init() {
	evsQueueRunLoop = runEvsQueueDelivery
	evsQueueDeliverOnce = func(ctx context.Context, client *EvsClient) error {
		_, stopped, held := client.writeQueue().roundAndDrops(ctx, true)
		return cmp.Or(stopped, held)
	}
}

// A statement's own time bounds, §11.8's, as the git journal holds them (evs_local_journal.go, whose legs are the
// desktop's alone): a push posts within 10 minutes of its time_ms, and one in parts seals within 30.
const (
	evsQueueStatementPostBound = 10 * time.Minute
	evsQueueStatementSealBound = 30 * time.Minute
)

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
	stalls, all := 0, true
	for ctx.Err() == nil {
		// before the round, so a change of state meanwhile is not missed
		changed, swapped := client.holderChanged(), client.http.endpointSwapped()
		ended := queue.endedCount.Load()
		look, stopped, held := queue.roundAndDrops(ctx, all)
		if ctx.Err() != nil {
			return
		}
		if err := cmp.Or(stopped, held); err != nil && client.log.V(1).Enabled() {
			client.log.Infof("[evs]the write queue's round: %v", err)
		}
		all = false
		switch _, away := EvsHolderOfflineOf(stopped); {
		case stopped == nil, away, ended != queue.endedCount.Load():
			stalls = 0
		default:
			stalls += 1
		}
		waitCtx, stop := context.WithCancel(ctx)
		var retry, drops <-chan time.Time
		if stopped != nil || 0 < queue.waitingCount.Load() {
			pause := evsQueuePause(client.settings, queue.waitsNow(), stalls)
			if next, ok := queue.nextHeld(); ok && stopped == nil && 0 < next {
				pause = next
			}
			retry = client.clock.After(pause)
		}
		var room <-chan struct{}
		if queue.waitsNow() == EvsQueueWaitsFull {
			room = queue.watchRoom(waitCtx)
		}
		if !look.IsZero() {
			drops = client.clock.After(max(0, look.Sub(client.clock.Now())))
		}
		select {
		case <-ctx.Done():
		case <-queue.wake:
		case <-changed:
			stalls, all = 0, true
		case <-swapped:
			stalls, all = 0, true
		case <-room:
			stalls, all = 0, true
		case <-retry:
		case <-drops:
		}
		stop()
	}
}

// How long the queue, or a held lane, waits after its stalls-th round in a row that got nothing on: QueueRetryInterval,
// twice as long each time, at most QueueRetryMaxInterval. A locked device is asked at the first pace, which costs
// nothing.
func evsQueuePause(settings *EvsSettings, waits EvsQueueWaits, stalls int) time.Duration {
	pause := settings.QueueRetryInterval
	if waits == EvsQueueWaitsLocked {
		return pause
	}
	for ; 1 < stalls && pause < settings.QueueRetryMaxInterval; stalls -= 1 {
		pause *= 2
	}
	return max(settings.QueueRetryInterval, min(pause, settings.QueueRetryMaxInterval))
}

// Closed once the holder has more room than at the call, as when its limit is raised or its disk cleared: its status,
// a few bytes, asked every QueueRetryInterval until ctx ends. A holder that doesn't say how much it has closes nothing,
// and the pause alone goes on.
func (self *evsQueue) watchRoom(ctx context.Context) <-chan struct{} {
	room := make(chan struct{})
	go func() {
		first, known := self.holderRoom(ctx)
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-self.client.clock.After(self.client.settings.QueueRetryInterval):
			}
			now, ok := self.holderRoom(ctx)
			if ok && known && first < now {
				close(room)
				return
			}
			if ok && !known {
				first, known = now, true
			}
		}
	}()
	return room
}

// The bytes the holder still takes, as its status says: under its cap and on its disk; false where it doesn't say.
func (self *evsQueue) holderRoom(ctx context.Context) (int64, bool) {
	endpoint := self.client.http.currentEndpoint()
	if _, remote := self.client.cacheHolderOf(endpoint); !remote {
		return 0, false
	}
	status, err := SessionStoreStatusOf(ctx, StorageEndpoint{
		Url: endpoint.baseUrl, Transport: endpoint.transport, PeerAuthenticated: endpoint.peerAuthenticated,
	}, self.client.settings, self.client.clock, self.client.args.Store)
	if err != nil {
		return 0, false
	}
	room, known := int64(0), false
	if 0 < status.CapBytes {
		room, known = max(0, status.CapBytes-status.StoreBytes), true
	}
	if 0 < status.DiskBytes && (!known || status.FreeBytes < room) {
		room, known = status.FreeBytes, true
	}
	return room, known
}

// Notes why the changes wait after a round that ended with err, and says so where it changed.
func (self *evsQueue) noteWaits(err error) {
	waits := evsQueueWaitsOf(err)
	if waits != self.waitsNow() {
		self.waits.Store(&waits)
		self.changed()
	}
}

// One round, and a look at the drops this device made, which a round that failed doesn't stop unless the holder is away.
// Answers when to look at them again, zero where none waits, and beside it what deliverRound does.
func (self *evsQueue) roundAndDrops(ctx context.Context, all bool) (look time.Time, stopped error, held error) {
	stopped, held = self.deliverRound(ctx, all)
	if _, offline := EvsHolderOfflineOf(stopped); offline || ctx.Err() != nil {
		return time.Time{}, stopped, held
	}
	look, err := self.applyDrops(ctx)
	return look, stopped, cmp.Or(held, err)
}

// One round (the file header): each waiting change in the order made, checking QueueFirst before each delivery, past the
// lanes that are held and not yet to be tried again, none with all. Answers what stopped the round, and the first error
// that held a lane.
func (self *evsQueue) deliverRound(ctx context.Context, all bool) (stopped error, held error) {
	self.deliverLock.Lock()
	defer self.deliverLock.Unlock()
	defer func() {
		if ctx.Err() == nil {
			self.noteWaits(stopped)
		}
	}()
	dispatch, endpoint := self.client.http.withQueueEndpoint(context.WithValue(ctx, evsQueueRoundKey{}, true))
	source, sourceErr := self.client.queueSource(endpoint)
	if sourceErr != nil {
		if record, err := self.oldest(nil); err != nil || record == nil {
			self.clearFullUnlessWaiting()
			return err, nil
		}
		return sourceErr, nil
	}
	self.beginRound(source, all)
	delivered := false
	for {
		if err := ctx.Err(); err != nil {
			return err, held
		}
		record, err := self.pick(&source)
		if delivered && errors.Is(err, errEvsQueueStoreChanged) {
			return nil, held
		}
		if err != nil || record == nil {
			self.clearFullUnlessWaiting()
			return err, held
		}
		err = self.deliverPicked(dispatch, record)
		if evsQueueHolderFullOf(err) && !errors.Is(err, errEvsQueueFirst) {
			self.noteFullHolder(&source.HolderId)
		}
		if err != nil && (ctx.Err() != nil || self.stops(err)) {
			return err, held
		}
		if err != nil {
			self.holdLane(record, func(stalls int) time.Duration {
				return evsQueuePause(self.client.settings, EvsQueueWaitsNone, stalls)
			})
			held = cmp.Or(held, err)
			continue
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
	return self.refuse(ctx, record, EvsQueueCodeKind)
}

// evs's answer for a repo that is deleted, as a refused change keeps it.
var evsQueueCodeRepoDeleted = strings.TrimPrefix(protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED.String(), "EVS_REFUSAL_")

// Whether this device's settings show the repo deleted, and not restored since (the file header's gone row).
func (self *EvsClient) repoDeleted(repoId Id) bool {
	state, err := self.verifier.config()
	if err != nil {
		return false
	}
	repo := state.Repo(repoId)
	return repo != nil && !aclRepoRowStands(repo)
}

// Whether this device's settings alone refuse record as one for a deleted repo (the file header's gone row): only where
// the refusal keeps it for the person.
func (self *evsQueue) refusedAsDeleted(record *evsQueueRecord) bool {
	if !self.client.repoDeleted(record.RepoId) {
		return false
	}
	refused := *record
	refused.State = EvsQueueRefused
	self.lock.Lock()
	defer self.lock.Unlock()
	return !self.foreground[record.QueueId] && self.keeps(&refused)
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
	if self.refusedAsDeleted(record) {
		return self.refuse(ctx, record, evsQueueCodeRepoDeleted)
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
				return self.refuse(ctx, record, EvsQueueCodeContent)
			}
			blob, err := self.contentBlob(record.RepoId, record.QueueId, write.Content, budget)
			if err != nil {
				return self.unread(ctx, record, err)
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
				return self.conflict(ctx, record, EvsQueueCodeBase)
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
		return self.conflict(ctx, record, evsQueueCodePathConflict)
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
			return self.conflict(ctx, record, evsQueueCodePathConflict)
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

// The errors of this device's own state that pass (the file header's passes row): sealing stopped, a revocation first,
// another store in use for now, the device locked, no config yet, and a key or a token missing for the moment.
var evsQueuePassingErrors = []error{
	ErrHeadStop, errEvsQueueFirst, errEvsQueueStoreChanged, ErrSidecarStoreLocked, ErrEvsNoConfig, ErrSidecarNoIdentity,
	ErrEvsUnauthorized, errEvsNoServiceToken, ErrGkmTokenRefused, ErrGkmNoScope, ErrGkmUnavailable, ErrGkmNoAnswer,
	ErrGkmWait, ErrGkmKeyMissing, ErrGkmGateClosed, ErrGkmResyncNeeded, ErrGkmForked,
	syscall.ENOSPC, io.ErrUnexpectedEOF,
}

// evs's refusals that say no room.
var evsQueueFullCodes = map[protocol.EvsRefusalCode]bool{
	protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT: true,
	protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT:   true,
	protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL:  true,
}

// evs's refusals that pass once a rotation, an epoch or a folded log catches up, beside those of no room, of too much at
// once (429) and of a store that can't answer (503).
var evsQueuePassingCodes = map[protocol.EvsRefusalCode]bool{
	protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING:     true,
	protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED:     true,
	protocol.EvsRefusalCode_EVS_REFUSAL_INDEX_EPOCH:     true,
	protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH_DUE:  true,
	protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY: true,
	protocol.EvsRefusalCode_EVS_REFUSAL_BUSY:            true,
	protocol.EvsRefusalCode_EVS_REFUSAL_WAIT:            true,
	protocol.EvsRefusalCode_EVS_REFUSAL_FOLD_BEHIND:     true,
	protocol.EvsRefusalCode_EVS_REFUSAL_TIME_AHEAD:      true,
	protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE:     true,
	protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED: true,
	protocol.EvsRefusalCode_EVS_REFUSAL_MOVING:          true,
	protocol.EvsRefusalCode_EVS_REFUSAL_MOVED:           true,
}

// evs's refusals that a push planned again may get past, though the rounds within one delivery didn't: counted.
var evsQueueCountedCodes = map[protocol.EvsRefusalCode]bool{
	protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE:         true,
	protocol.EvsRefusalCode_EVS_REFUSAL_MAP_PARTS:          true,
	protocol.EvsRefusalCode_EVS_REFUSAL_EPOCH_SOURCES_FULL: true,
	protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE:       true,
	protocol.EvsRefusalCode_EVS_REFUSAL_SLOT_UNKNOWN:       true,
	protocol.EvsRefusalCode_EVS_REFUSAL_SLOT_STALE:         true,
	protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED:     true,
	protocol.EvsRefusalCode_EVS_REFUSAL_NON_FAST_FORWARD:   true,
	protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE:         true,
	protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH:         true,
	protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_STALE:      true,
	protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING:  true,
	protocol.EvsRefusalCode_EVS_REFUSAL_MAP_SOURCE:         true,
	protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND:          true,
	protocol.EvsRefusalCode_EVS_REFUSAL_PARTS_MISSING:      true,
}

// Whether err can pass by itself, so that a change that met it waits, however long: see the file header's passes row.
func evsQueuePasses(err error) bool {
	if _, offline := EvsHolderOfflineOf(err); offline || evsQueueHolderFullOf(err) {
		return true
	}
	if evsError, ok := EvsErrorOf(err); ok {
		return evsError.OutcomeUnknown || evsError.RefusesNothing() || evsQueueFullCodes[evsError.Code] || evsQueuePassingCodes[evsError.Code]
	}
	if gkmError, ok := GkmErrorOf(err); ok && gkmError.RefusesNothing() {
		return true
	}
	for _, passing := range evsQueuePassingErrors {
		if errors.Is(err, passing) {
			return true
		}
	}
	// the holder's answer cut short, or its link gone in the middle
	var cut storeTransportFailure
	var network net.Error
	return errors.As(err, &cut) || errors.As(err, &network)
}

// The errors that every change would meet: this device's, and those of the store in use (the file header's stops row).
var evsQueueStoppingErrors = []error{
	errEvsQueueKilled, errEvsQueueFilling, errEvsQueueFirst, errEvsQueueStoreChanged, ErrSidecarStoreLocked,
	ErrSidecarNoIdentity, ErrEvsUnauthorized, errEvsNoServiceToken, syscall.ENOSPC,
}

// evs's refusals that are the whole store's or this device's, beside those of no room. The others that pass, BUSY and
// WAIT among them, are of one repo or ref.
var evsQueueStoreCodes = map[protocol.EvsRefusalCode]bool{
	protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED: true,
	protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE:        true,
	protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED:    true,
	protocol.EvsRefusalCode_EVS_REFUSAL_TIME_AHEAD:         true,
}

// Whether every change would meet err, so that the round stops: see the file header's stops row. Three are of one repo
// for all their name: sealing stopped for a group (HeadStopError) is of that group's repos, so a person's own go on
// while a shared one waits for a witness; a token names its repo, so one refused for its scope leaves the others'; and
// no config is the device's only where it has none at all, not where its state lacks the repo or is behind the repo's
// head.
func (self *evsQueue) stops(err error) bool {
	if _, offline := EvsHolderOfflineOf(err); offline {
		return true
	}
	if sidecarServiceTokenRefusalOf(err).scopeRefused {
		return false
	}
	if errors.Is(err, ErrEvsNoConfig) {
		if _, none := self.client.verifier.config(); none != nil {
			return true
		}
	}
	for _, stopping := range evsQueueStoppingErrors {
		if errors.Is(err, stopping) {
			return true
		}
	}
	var stop *HeadStopError
	if errors.Is(err, ErrHeadStop) && !errors.As(err, &stop) {
		return true
	}
	evsError, answered := EvsErrorOf(err)
	return evsQueueHolderFullOf(err) || answered && !evsError.OutcomeUnknown && (evsQueueFullCodes[evsError.Code] || evsQueueStoreCodes[evsError.Code] ||
		evsError.Code == protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED && evsError.RefusesNothing())
}

// The one cause that every change waits for, where err names one a person can do something about.
func evsQueueWaitsOf(err error) EvsQueueWaits {
	if err == nil {
		return EvsQueueWaitsNone
	}
	if errors.Is(err, ErrSidecarStoreLocked) {
		return EvsQueueWaitsLocked
	}
	if evsError, ok := EvsErrorOf(err); evsQueueHolderFullOf(err) || ok && (evsQueueFullCodes[evsError.Code] || evsError.noWindowLocalCapacity()) {
		return EvsQueueWaitsFull
	}
	return EvsQueueWaitsNone
}

// A change that met err with no conflict: it stays where err can pass, ends refused where evs answered for good or the
// write is refused on its inputs, and else stays, counted, until QueueFailureCount.
// The attempts this delivery kept SENT stay open only where err leaves their outcome unknown: the holder or the link
// gone mid-request, evs's unknown outcome, the round's ctx ending. An answer evs gave closes them (I-EVS-3: no push id
// a refusal answered commits), and an error of the write's own inputs comes before anything is sent or after evs
// answered the attempt before it, which is why the write was planned again.
func (self *evsQueue) failed(ctx context.Context, record *evsQueueRecord, err error) error {
	var unsettled *evsUnsettledPushError
	if errors.As(err, &unsettled) {
		return err
	}
	if _, offline := EvsHolderOfflineOf(err); offline || ctx.Err() != nil {
		return err
	}
	if evsQueueFileUnapplied(record, err) {
		return errors.Join(err, self.keep(record))
	}
	if evsQueueStoreCutover(err) {
		// Keep the staged content and attempt until the original store can answer.
		return err
	}
	evsError, answered := EvsErrorOf(err)
	settled := answered && !evsError.OutcomeUnknown && 0 < len(record.Attempts)
	if settled {
		record.Attempts = nil
	}
	if evsQueuePasses(err) {
		if settled {
			if keepErr := errors.Join(self.keep(record), self.dropOtherRequests(record.QueueId, nil)); keepErr != nil {
				return keepErr
			}
		}
		return err
	}
	if answered && evsError.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED && !evsQueueCountedCodes[evsError.Code] {
		// evs's answer for good, its code kept
		return self.refuse(ctx, record, strings.TrimPrefix(evsError.Code.String(), "EVS_REFUSAL_"))
	}
	for _, invalid := range evsQueueInvalidErrors {
		if errors.Is(err, invalid) {
			record.Attempts = nil
			return self.refuse(ctx, record, EvsQueueCodeInvalid)
		}
	}
	record.Failures += 1
	if self.client.settings.QueueFailureCount <= record.Failures && len(record.Attempts) == 0 {
		code := EvsQueueCodeFailed
		if errors.Is(err, ErrGkmNotWriter) {
			// this device's own state agrees by now that nobody here writes there any more
			code = strings.TrimPrefix(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE.String(), "EVS_REFUSAL_")
		}
		return self.refuse(ctx, record, code)
	}
	if keepErr := self.keep(record); keepErr != nil {
		return keepErr
	}
	return err
}

// A change whose content didn't read here stays, counted as the file header's unread row says.
func (self *evsQueue) unread(ctx context.Context, record *evsQueueRecord, err error) error {
	if ctx.Err() != nil || evsQueuePasses(err) {
		return err
	}
	record.Failures += 1
	if self.client.settings.QueueFailureCount <= record.Failures {
		return self.refuse(ctx, record, EvsQueueCodeContent)
	}
	return errors.Join(err, self.keep(record))
}

// Ends a change refused with code. What it was made on is named by its version first, where that landed: the outcome of
// the change it waited behind is forgotten before the person may decide.
func (self *evsQueue) refuse(ctx context.Context, record *evsQueueRecord, code string) error {
	for _, write := range record.Writes {
		if write.After == nil {
			continue
		}
		version, landed, err := self.landedVersion(record, *write.After, write.Path)
		if err != nil {
			return err
		}
		if landed {
			write.After, write.IfVersion = nil, &version
		}
	}
	record.State, record.Code = EvsQueueRefused, code
	return self.endUnsaved(ctx, record)
}

// Ends a change in a conflict with code, never rebased (the file header's outcomes row).
func (self *evsQueue) conflict(ctx context.Context, record *evsQueueRecord, code string) error {
	record.State, record.Code = EvsQueueConflict, code
	return self.endUnsaved(ctx, record)
}

// Ends a change the store didn't take, raising evs_conflict for each written path, or once for a deposit.
func (self *evsQueue) endUnsaved(ctx context.Context, record *evsQueueRecord) error {
	if err := self.end(record); err != nil {
		return err
	}
	repoId, queueId := record.RepoId, record.QueueId
	event := SidecarEvent{
		Kind: SidecarEventEvsConflict, RepoId: &repoId, RequestId: &queueId,
		Outcome: self.client.unsettledReason(record),
	}
	if record.Kind == EvsQueueKindDeposit {
		self.client.emit(event)
		return nil
	}
	if id, err := self.client.Repo(repoId).resolveRefId(ctx, record.RefName, nil); err == nil {
		event.RefId = &id
	}
	for _, write := range record.Writes {
		event.Path = write.Path
		self.client.emit(event)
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
		return self.refuse(ctx, record, EvsQueueCodeContent)
	}
	if record.Deposit == nil && self.refusedAsDeleted(record) {
		return self.refuse(ctx, record, evsQueueCodeRepoDeleted)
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
	case errors.Is(err, ErrEvsQueueContent), errors.Is(err, ErrSidecarStoreFailed):
		return self.unread(ctx, record, err)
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
		return self.depositFailed(ctx, record, err)
	}
	return self.failed(ctx, record, err)
}

// A deposit whose request is kept met err: the request is replayed at the next round, never sealed again, until evs
// answers it. A refusal of a replay proves nothing, the original perhaps accepted and consumed past evs's memory of it,
// and a depositor reads nothing of its ref (FS-23): past QueueFailureCount it ends uncertain, so the queue goes on. What
// passes is no such refusal, unless evs recorded it against this very request and answers it so from now on.
func (self *evsQueue) depositFailed(ctx context.Context, record *evsQueueRecord, err error) error {
	evsError, answered := EvsErrorOf(err)
	if ctx.Err() != nil || evsQueuePasses(err) && !(answered && evsError.Recorded) {
		return err
	}
	record.Failures += 1
	if self.client.settings.QueueFailureCount <= record.Failures {
		return self.refuse(ctx, record, EvsQueueCodeUncertain)
	}
	if keepErr := self.keep(record); keepErr != nil {
		return keepErr
	}
	return err
}
