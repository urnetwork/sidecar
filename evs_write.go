//go:build !ios_extension

// EvsRepo.Write and WritePaths (§11.20, §18.5; EVS1-M2-25, EVS1-M2-26): files written or removed on a file-mode ref
// in one push. Head mode cannot build a git tree, which needs every sibling's oid, so a git-mode ref answers
// EVS_GIT_REF and is written through the local tier (§11.7). Write takes a versioning setting, "", "on" or "off"
// (§18.5), which each plan decides the version's versioning from, and a removal of a directory lists the versionless
// files below it (evs_write_versionless.go; EVS2-M10-16); a build that writes format 1 gives every version versioning
// 0 and answers "off" ErrEvsFormatUnsupported. A write's content, its plans' reads of the paths' previous versions and its
// diffs share the write's one blob budget, EvsSettings.DeltaBaseMemoryByteCount, past which each goes to the sealed
// local store, so a write holds about 1 MiB of blobs beside the delta encoder (owner decision 815).
//
// Each attempt: GkmClient.EnsureWritable first, so nothing is sealed to a generation a non-reader holds (§8.12); a
// plan on a verified read (evs_plan.go), the first attempt's through evs's head cache, read again fresh when the
// cache has not reached this device's own last push, so back-to-back writes of one path each land (evs_plan.go's own
// push paragraph); its records sealed (evs_upload.go); a new push id; its segments uploaded with
// ?push=P; the statement built on the head the plan read and sent, retried under that one push id until evs answers
// (evs_push.go), and re-tokenized on 412 PATH_EPOCH with what it sealed kept (DESIGN-DETAILS 9.2.5). A refusal asking
// for a rebuild runs the attempt again under a new push id from a fresh read; rebuilds and retokens together at most
// PushRebuildCount times; a creation a mapper's block holds, 412 PATH_EPOCH_DUE (§11.6's block row), is planned again
// after its wait or at the ref's next verified head, at most PushRetryCount times, then ErrEvsPathEpochDue
// (DESIGN-DETAILS 9.2.5); no due holds a creation, every due being batched (QD-1046); every other refusal, a
// file-mode 409 with paths among them, goes back to the caller, but for a creation's.
//
// A creation refused 409 (§11.7's versions row: a client refused creating reads the removal and retries) is planned
// once more from a fresh read, which shows the removal the first read did not, and the parent directories other
// writers created meanwhile: a directory's creation is a CAS like a file's (§11.8's 5g), so of N writers creating
// their own files under one new directory one creates it and the others' pushes are refused, and each one's plan
// made again takes a delta on it, which merges with no path-level CAS (§11.7's directory row), every file landing in
// its own path. The 409 goes back only when a path the write itself created now stands, another writer's creation of
// the same path, whose content the write would replace: never a directory the plan created for those paths, the
// root's among them, nor a file the index writer's hook added, which the hook rebases at every plan (§11.14's
// conflict row). That plan, and every one after it, is an attempt like the first, rebuilt, retokened or waited out
// alike and held to the same check; a second creation's 409 goes back.
//
// The ref's other writers can overtake every plan of a write: the index writer's files or a parent directory moved
// under each, and none of the write's own paths. A write whose caller would end there (EvsWritePathsArgs.insists, which
// Write's are) starts over PushOvertakenCount times, held to what its first plan found. That holds where it names no
// version too, for each path and for each versionless file its removal of a directory lists: one with a newer version
// than the first plan found is a conflict naming it, as evs answers where the version lands between a plan and its push.
//
// A write held to the version its caller read (EvsPathWrite.IfVersion; QD-721) is checked by every plan, the first
// and each made again, so a rebuild or a creation's second plan never puts a caller's older bytes over a version
// that landed meanwhile: the planner answers 409 PATH_CONFLICT itself, nothing sent. A 409 PATH_CONFLICT evs gives
// the push goes back as an *EvsPathConflictError too, naming the written paths its token paths are, none when evs
// named only a parent directory's delta. One naming a versionless path is ErrEvsVersionlessConflict as well: a caller
// surfaces it and never writes its content again over the winner's, which no history would keep (§11.7's writers
// row). A 409 VERSIONING is a caller error and goes back as it is, never retried.
//
// A write whose new slots' bodies pass what one push carries, EvsSettings.PushSlotBodiesByteCount, the seal's bound
// (QD-819), is the one write that is not one push: sealed and found past it before anything is uploaded, it goes as
// its halves, each its own write, splitting again in turn (evs_write_split.go). A journaled write or a writer
// requiring one push refuses the oversized write instead, including a mailbox's sent copy with its envelope.
//
// A write made in a run names the run's tainted bit, and one made for an agent names it (EvsWritePathsArgs.Tainted,
// AgentId): every push of the write seals both in its provenance, on format 1 too (§11.6's Records, from M3; QD-042,
// QD-851), where a reader's EvsFileInfo.Provenance finds them. A write bound to no run seals tainted false and no
// agent. A run carrying DESIGN-COMPUTE §25.10's limited_use mark names it the same way (EvsWritePathsArgs.LimitedUse),
// sealed beside the tainted bit (Appendix D's §11.6 row; CONN-M13-07). None is anything evs reads (§11.5, I-18).
//
// On Community, Write is the write queue's (evs_queue.go; §11.11's queue row, D-SDK-37, D-MCP-36): a write made while
// a change waits in the queue, or one naming a queued change (`queued:<id>`, EvsWriteArgs.IfQueued), is queued behind
// it at once, so none overtakes a change made before it, but for one that another repo alone holds up; one whose try
// meets the store's holder away
// (EVS_HOLDER_OFFLINE) is queued with the attempt the try may have sent, which delivery resolves from the history
// before anything is sent again. Its answer names its queue_id (EvsWriteResult.Queued), and the version each committed
// write landed at is noted, a later queued write of the path being held to it. WritePaths queues nothing: its callers,
// the record, mail, lfs and directory stores among them, answer EVS_HOLDER_OFFLINE as before.
//
// On every leg. Safe for concurrent use, each call its own push.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The local checks of one confirmed file write at signing and on each attempt to send it.
type evsFileWriteGuard struct {
	sign       func(plan *EvsPushPlan, sign func() (*bridge.Signed, error)) (*bridge.Signed, error)
	beforeSend func(statement *EvsStatement) error
	// Hears that evs refused every push sent so far, so that none of them landed or will, nil where nobody asks. The next
	// push goes through beforeSend again.
	refused func()
	// a push was sent that landed, or of which nothing is known
	open bool
}

// Notes how an attempt built under the guard ended.
func (self *evsFileWriteGuard) ended(attempt *evsPushAttempt, err error) {
	if self == nil || attempt.sends.Load() == 0 {
		return
	}
	if !attempt.refusedWhole(err) {
		self.open = true
	}
	if !self.open && self.refused != nil {
		self.refused()
	}
}

// What WritePaths writes.
type EvsWritePathsArgs struct {
	// The ref's name bytes: nil writes main.
	RefName []byte
	Writes  []*EvsPathWrite
	// The agent the push is made for (EvsWriteArgs.AgentId), nil for none.
	AgentId *Id
	// The writing run's tainted bit as the caller read it when the write was asked (Sidecar.RunTainted, §16.6), which
	// each push's sealed provenance carries: a version so marked reads untrusted (§11.6's Records). False for a write
	// bound to no run.
	Tainted bool
	// The writing run's limited_use mark as the caller read it when the write was asked (Sidecar.RunLimitedUse,
	// DESIGN-COMPUTE §25.10), which each push's sealed provenance carries beside the tainted bit, so a reader that takes
	// the version into its run takes the mark. False for a write bound to no run.
	LimitedUse bool

	// the write's one blob budget, which its content, its plans' reads of the previous versions and its diffs share
	// (owner decision 815): Write's, which its content's copy took first; nil for one writePathsPlanned makes
	budget *BlobBudget
	// the pushes the write's first plan found its held writes' versions by, which each later attempt's plan is held to
	// (EvsPlanArgs.heldPushes); nil for ones writePathsPlanned makes
	heldPushes map[string][]byte
	// what the first plan of a write that insists found at the paths it names no version of (EvsPlanArgs.heldVersions);
	// nil for ones writePathsPlanned makes
	heldVersions map[string]evsFoundVersion
	// Keeps the planned change and its base durable before the first segment upload.
	beforeUpload func(plan *EvsWritePlan) error
	// the write queue's (evs_queue.go): called with each attempt built, before its statement's first POST, so the
	// attempt is kept SENT before anything of it may commit; its error ends the write there, nothing posted. Nil for
	// none. A journaled write never splits, including one with several paths.
	sent func(plan *EvsWritePlan, attempt *evsPushAttempt) error
	// A writer requiring all paths to become visible together refuses an oversized push before any upload.
	singlePush bool
	// The guard of an explicitly scoped single file write. Ordinary writes leave it unset.
	guard *evsFileWriteGuard
	// a person's or an agent's own change of the paths, which no change in the write queue tells of: the storage status
	// says of them no more that they were not saved (evs_queue.go's noteSaved). Unset for what copies or re-keys content
	saves bool
	// a write whose caller ends where it does not land, as a person's act, an approved action and an agent's tool do:
	// where the ref's other writers overtook every plan of it (evsWriteOvertaken) it starts over, PushOvertakenCount
	// times. Unset for a write a later pass makes again
	insists bool
	// sent again without the index writer's files, which the storage limit refused beside removals (evsIndexAtLimit): the
	// backfill takes them later
	withoutIndex bool
}

// What a committed WritePaths did.
type EvsWritePathsResult struct {
	PushId Id
	// The ref version it committed at.
	Version uint64
	// Each write's path version, in the args' order: a removal's is the one it removed past.
	PathVersions []uint64
}

// Writes or removes one file on a file-mode ref: see the file header.
func (self *EvsRepo) Write(ctx context.Context, args *EvsWriteArgs) (*EvsWriteResult, error) {
	if args != nil {
		if err := self.checkThreadArchive(ctx, args.Path); err != nil {
			return nil, err
		}
		// before the queue takes it, which delivers for no call
		tainted, limitedUse, err := self.admitWrites(ctx, args.Path)
		if err != nil {
			return nil, err
		}
		if tainted || limitedUse {
			ofRuns := *args
			ofRuns.Tainted, ofRuns.LimitedUse = args.Tainted || tainted, args.LimitedUse || limitedUse
			args = &ofRuns
		}
	}
	switch args.Versioning {
	case EvsVersioningKeepSetting, EvsVersioningOn:
	case EvsVersioningOff:
		if !self.client.WritesFormat2() {
			return nil, fmt.Errorf("%w: versioning off is format 2's, which this build does not write", ErrEvsFormatUnsupported)
		}
	default:
		return nil, fmt.Errorf("%w: versioning %q", ErrEvsWriteInvalid, args.Versioning)
	}
	write := &EvsPathWrite{Path: args.Path, Mode: args.Mode, Remove: args.Remove, ForceCheckpoint: args.ForceCheckpoint}
	if !args.Remove {
		// each plan decides the version's versioning from the setting, on its own read of the path
		write.Options = &EvsWriteOptions{Versioning: args.Versioning}
	}
	// the write's one blob budget: its content, its previous version's read and its diff share it, so a write holds
	// about 1 MiB of blobs beside the delta encoder (owner decision 815)
	budget := self.client.newBlobBudget()
	var content *Blob
	if !args.Remove {
		if args.Content == nil || args.Size < 0 || EvsFileMaxByteCount < args.Size {
			return nil, fmt.Errorf("%w: content of %d bytes", ErrEvsWriteInvalid, args.Size)
		}
		// the content in a blob, held to its size, which a byte past it ends
		var err error
		content, err = CopyToBlob(self.client.args.Store, budget, args.Content, args.Size)
		if errors.Is(err, ErrBlobTooLarge) {
			return nil, fmt.Errorf("%w: content past its %d bytes", ErrEvsWriteInvalid, args.Size)
		}
		if err != nil {
			return nil, err
		}
		defer content.Close()
		if content.Size() != args.Size {
			return nil, fmt.Errorf("%w: content of %d bytes, not %d", ErrEvsWriteInvalid, content.Size(), args.Size)
		}
		write.Content = content
	}
	if args.IfQueued != nil && args.IfBaseVersion != nil {
		return nil, fmt.Errorf("%w: a write on both a queued change and a version", ErrEvsWriteInvalid)
	}
	// on Community, away from the store's holder or behind a change already waiting: the write queue (the file
	// header's queue paragraph)
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	endpoint, err := self.client.http.endpointFor(ctx)
	if err != nil {
		return nil, err
	}
	var queue *evsQueue
	var source evsCacheStoreRef
	_, remote := self.client.cacheHolderOf(endpoint)
	approvedRun := ctx.Value(evsExecutionCheckKey{}) != nil
	if remote || !approvedRun && self.client.queuesAt(endpoint) {
		// A delayed write could outlive the import's single approved run.
		if approvedRun {
			return nil, ErrEvsWriteInvalid
		}
		queue = self.client.writeQueue()
		var err error
		source, err = self.client.queueSource(endpoint)
		if err != nil {
			return nil, err
		}
		queued, err := queue.enqueueWrite(ctx, self, &evsQueueWriteInput{
			args: args, content: content, onlyBehind: true, source: source,
		})
		if err != nil || queued != nil {
			return queued, err
		}
	} else if args.IfQueued != nil {
		// no queue holds anything here, so no queued change is the path's newest
		return nil, newEvsPlannedConflict([]string{args.Path}, nil)
	}
	if args.IfBaseVersion != nil {
		baseVersion := *args.IfBaseVersion
		write.IfBaseVersion, write.IfPushId = &baseVersion, args.IfPushId
	}
	writePathsArgs := &EvsWritePathsArgs{
		RefName: args.RefName, Writes: []*EvsPathWrite{write}, AgentId: args.AgentId, Tainted: args.Tainted,
		LimitedUse: args.LimitedUse, budget: budget, saves: queue == nil, insists: true,
	}
	var online evsQueueOnline
	var joined *EvsWriteResult
	if queue != nil {
		writePathsArgs.beforeUpload = func(plan *EvsWritePlan) error {
			if online.record != nil {
				return nil
			}
			var base *uint64
			for _, path := range plan.Paths {
				if path.Path == args.Path {
					baseVersion := plan.readVersionOf(path)
					base = &baseVersion
					break
				}
			}
			var err error
			joined, err = queue.enqueueWrite(ctx, self, &evsQueueWriteInput{
				args: args, content: content, source: source, online: &online, base: base,
			})
			if err != nil {
				return err
			}
			if online.record == nil {
				return errEvsQueueEnqueued
			}
			return nil
		}
		writePathsArgs.sent = func(plan *EvsWritePlan, attempt *evsPushAttempt) error {
			if err := queue.keepFileAttempt(online.record, plan, attempt, writePathsArgs.Writes); err != nil {
				return err
			}
			return queue.noteSent(online.record)
		}
	}
	result, err := self.WritePaths(ctx, writePathsArgs)
	if errors.Is(err, errEvsQueueEnqueued) {
		return joined, nil
	}
	if record := online.record; record != nil {
		if err != nil {
			queued, finishErr := queue.finishOnlineFailure(record, err)
			if finishErr != nil || ctx.Err() != nil {
				return nil, errors.Join(finishErr, ctx.Err())
			}
			return &EvsWriteResult{Queued: queued}, nil
		}
		if err := queue.killed("online.after-post"); err != nil {
			return nil, err
		}
		pushId := result.PushId
		record.State, record.PushId = EvsQueueCommitted, &pushId
		record.CommitVersion, record.PathVersions = result.Version, result.PathVersions
		if err := queue.end(record); err != nil {
			return nil, err
		}
	}
	offline, away := EvsHolderOfflineOf(err)
	if queue != nil && ctx.Err() == nil && (away || evsQueueStoreCutover(err) || errors.Is(err, errEvsQueueFirst) || evsQueueLogUnread(err)) {
		return queue.enqueueWrite(ctx, self, &evsQueueWriteInput{
			args: args, content: content, offline: offline, source: source,
		})
	}
	if err != nil {
		return nil, err
	}
	return &EvsWriteResult{PushId: result.PushId, Version: result.Version, PathVersion: result.PathVersions[0]}, nil
}

// Writes and removes paths on a file-mode ref in one push: see the file header. What KEYS-M2-26's ur evs rekey
// writes through, each path's ForceCheckpoint set.
func (self *EvsRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	paths := make([]string, len(args.Writes))
	for i, write := range args.Writes {
		paths[i] = write.Path
	}
	tainted, limitedUse, err := self.admitWrites(ctx, paths...)
	if err != nil {
		return nil, err
	}
	if tainted || limitedUse {
		ofRuns := *args
		ofRuns.Tainted, ofRuns.LimitedUse = args.Tainted || tainted, args.LimitedUse || limitedUse
		args = &ofRuns
	}
	if !args.saves {
		return self.writePaths(ctx, args, nil)
	}
	queue := self.client.writeQueue()
	from := queue.savedFrom()
	result, err := self.writePaths(ctx, args, nil)
	if err == nil {
		queue.noteSaved(from, self.repoId, args.RefName, args.Writes, result.PushId)
	}
	return result, err
}

var errEvsExactHeadMoved = errors.New("evs: the head an index push must follow moved")
var errEvsIndexExactUnsupported = errors.New("evs: exact-head index pushes are not supported")
var errEvsSecretExactHeadUnsupported = errors.New("evs: signed exact-head secret writes are not supported")

// Whether err is evs's refusal of a push held to an exact head for a head that has moved. evs judges a push's path epoch
// before its base (§11.8's 5e and 5f), so where the version that came between is a mapper's cut-over it answers 412
// PATH_EPOCH, and 409 BASE_STALE for any other.
func evsExactHeadRefused(err error) bool {
	return IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE) || IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH)
}

// Commits the keeper's updates at the verified head of an owner-bound secret repo, which is never indexed.
// There is no exact-head variant for a general repo or a different ref.
func (self *EvsRepo) writeSealPathsAtHead(ctx context.Context, writes []*EvsPathWrite, head evsSecretWriteHead) (*EvsWritePathsResult, error) {
	repo, err := self.repoRow()
	if err != nil {
		return nil, err
	}
	if head.version == 0 || !evsIsOwnerSecretRepo(repo) {
		return nil, fmt.Errorf("%w: an exact-head seal update requires an existing owner-bound secret repo", ErrEvsWriteInvalid)
	}
	return self.writePaths(ctx, &EvsWritePathsArgs{Writes: writes}, &evsPushExtras{
		flags:      uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD),
		secretHead: &head,
	})
}

// WritePaths with what the push carries beside its changes, nil for none: a CLOSURE's flag, erased list, scope and
// note.
func (self *EvsRepo) writePaths(ctx context.Context, args *EvsWritePathsArgs, extras *evsPushExtras) (*EvsWritePathsResult, error) {
	result, plan, err := self.writePathsPlanned(ctx, args, extras)
	if errors.Is(err, ErrEvsGitRef) && ctx.Value(evsExecutionCheckKey{}) != nil {
		// A file approval never covers an implicit commit to the default
		// branch. Only the container git pipe reviews a named branch.
		return nil, ErrEvsWriteInvalid
	}
	if err != nil {
		return nil, evsWrittenConflict(err, args.Writes, plan)
	}
	return result, nil
}

// Report contention on a shared directory or index, excluding changes
// to a path in the write. Before repeating a split write, callers must
// also check that none of its earlier pushes committed.
func IsEvsWriteOvertaken(err error) bool {
	return evsWriteOvertaken(err)
}

// Whether err ended a write that the ref's other writers overtook each time it was planned: an index file or a parent
// directory moved under every plan, and none of the paths the write names. Nothing of it was taken and nothing refused,
// so a caller that can't go on without the write makes it once more.
func evsWriteOvertaken(err error) bool {
	var conflict *EvsPathConflictError
	return errors.Is(err, errEvsIndexMoved) || errors.As(err, &conflict) && len(conflict.Paths) == 0
}

// evs's 409 PATH_CONFLICT to a push of plan, as an *EvsPathConflictError naming the writes whose token paths it
// names, in the writes' order; any other error, and the planner's own conflict, as it is.
func evsWrittenConflict(err error, writes []*EvsPathWrite, plan *EvsWritePlan) error {
	var conflict *EvsPathConflictError
	if !evsCreationConflict(err) || errors.As(err, &conflict) || plan == nil {
		return err
	}
	refusal, _ := EvsErrorOf(err)
	tokenPaths := map[string]EvsTokenPath{}
	for _, planned := range plan.Paths {
		tokenPaths[planned.Path] = planned.TokenPath
	}
	conflict = &EvsPathConflictError{Refusal: refusal, Paths: []string{}, causes: []error{err}}
	for _, write := range writes {
		tokenPath, ok := tokenPaths[write.Path]
		if ok && slices.ContainsFunc(refusal.Paths, tokenPath.Equal) {
			conflict.Paths = append(conflict.Paths, write.Path)
		}
	}
	evsVersionlessConflict(conflict, plan)
	return conflict
}

// writePaths' attempts, with the plan whose push an error answers, nil when none was made.
func (self *EvsRepo) writePathsPlanned(ctx context.Context, args *EvsWritePathsArgs, extras *evsPushExtras) (*EvsWritePathsResult, *EvsWritePlan, error) {
	if args != nil {
		for _, write := range args.Writes {
			if write != nil {
				if err := self.checkThreadArchive(ctx, write.Path); err != nil {
					return nil, nil, err
				}
			}
		}
	}
	ctx = evsStorageWriteContext(ctx)
	if args.budget == nil {
		// the write's one blob budget, which every attempt's plan, its reads and its diffs share (owner decision 815)
		budgeted := *args
		budgeted.budget = self.client.newBlobBudget()
		args = &budgeted
	}
	if args.heldPushes == nil {
		held := *args
		held.heldPushes = map[string][]byte{}
		args = &held
	}
	if args.insists && args.heldVersions == nil {
		held := *args
		held.heldVersions = map[string]evsFoundVersion{}
		args = &held
	}
	refName := args.RefName
	if refName == nil {
		refName = EvsMainRefName
	}
	view, err := self.listenersRepoState()
	if err != nil {
		return nil, nil, err
	}
	if view != nil {
		identity, err := self.client.writeIdentity(ctx, nil)
		if err != nil {
			return nil, nil, err
		}
		var flags uint32
		if extras != nil {
			flags = extras.flags
		}
		if err := checkListenersRepoWrite(view, self.repoId, identity.SidecarId, refName, args.Writes, flags, self.client.clock.Now()); err != nil {
			return nil, nil, err
		}
		if !self.client.WritesFormat2() {
			return nil, nil, fmt.Errorf("%w: the listeners repo requires versionless storage", ErrEvsFormatUnsupported)
		}
		write := *args.Writes[0]
		if !write.Remove && write.Options == nil {
			write.Options = &EvsWriteOptions{}
		}
		copyArgs := *args
		copyArgs.Writes = []*EvsPathWrite{&write}
		args = &copyArgs
	}
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, nil, err
	}
	exact := extras != nil && extras.secretHead != nil
	if exact {
		// A path read can spend Fresh on an epoch bootstrap or a lookup. The capability belongs to this
		// separately verified fresh head read, not to the final path round. Each planned path still has to agree.
		head, err := self.readHeadAlone(ctx, refId, true)
		if err != nil {
			return nil, nil, err
		}
		if !extras.secretHead.matches(head) {
			return nil, nil, errEvsSecretHeadMoved
		}
		if head.Head.GetRefMode() != protocol.EvsRefMode_EVS_REF_FILE || !head.Head.GetSupportsExactHead() {
			return nil, nil, errEvsSecretExactHeadUnsupported
		}
	}
	// after a creation's 409: the paths the write itself created, which no later plan may find standing, and the 409
	// that goes back if one does, with the plan its push was made of
	var creations map[string]bool
	var creationErr error
	var creationPlan *EvsWritePlan
	rebuilds := 0
	dueWaits := 0
	// whether the write, overtaken at each plan so far or at a read that one is made of (no plan, so nothing sent), starts
	// over. It stays held to what its first plan found (heldPushes, heldVersions, creations), so it is never written over
	// another's version that came meanwhile
	overtaken := 0
	startsOver := func(err error, plan *EvsWritePlan) bool {
		if !args.insists || ctx.Err() != nil || self.client.settings.PushOvertakenCount <= overtaken ||
			!(plan == nil && evsReadOvertaken(err)) && !evsWriteOvertaken(evsWrittenConflict(err, args.Writes, plan)) {
			return false
		}
		overtaken += 1
		rebuilds = 0
		vaultSupport{log: self.client.args.SupportLog}.evsRetried()
		return true
	}
	for attempt := 0; ; attempt += 1 {
		result, plan, err := self.writeOnce(ctx, args, refName, refId, exact || 0 < attempt, &rebuilds, extras, creations)
		switch {
		case err == nil:
			return result, plan, nil
		case exact && (evsExactHeadRefused(err) || !evsNeedsRebuild(err) || self.client.settings.PushRebuildCount <= rebuilds):
			// a refusal that asks for a rebuild and says nothing of the head builds the push again below, held to the
			// same head at every plan
			if evsExactHeadRefused(err) {
				err = fmt.Errorf("%w: %w", errEvsSecretHeadMoved, err)
			}
			return nil, plan, err
		case errors.Is(err, errEvsCreationStands):
			// another writer created a path this write created: the write's content would replace theirs
			return nil, creationPlan, creationErr
		case errors.Is(err, errEvsWriteSplits):
			if args.singlePush {
				return nil, plan, ErrEvsSlotBodiesTooLarge
			}
			if args.sent != nil {
				return nil, plan, fmt.Errorf("%w: a journaled write cannot split into separate pushes", ErrEvsWriteInvalid)
			}
			// its new slots' bodies pass one push's (QD-819): its halves, each its own write (evs_write_split.go)
			return self.writeSplit(ctx, args)
		case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH_DUE):
			if self.client.settings.PushRetryCount <= dueWaits {
				return nil, plan, fmt.Errorf("%w: %w", ErrEvsPathEpochDue, err)
			}
			dueWaits += 1
			if err := self.waitPathEpoch(ctx, refId, err); err != nil {
				return nil, plan, err
			}
		case (evsNeedsRebuild(err) || errors.Is(err, errEvsPlanEpochMoved) || errors.Is(err, errEvsRetokenSealsAgain)) &&
			rebuilds < self.client.settings.PushRebuildCount:
			rebuilds += 1
			vaultSupport{log: self.client.args.SupportLog}.evsRetried()
			continue
		case evsIndexRebuilds(err, plan) && rebuilds < self.client.settings.PushRebuildCount:
			// the index writer's own files moved, or a CUT moved the epoch: the push is planned again from a fresh
			// read, its index entries rebuilt against the new head and erasure set (§11.14's conflict and epoch rows)
			rebuilds += 1
			vaultSupport{log: self.client.args.SupportLog}.evsRetried()
			continue
		case evsIndexAtLimit(err, plan, args.Writes):
			// a full store takes a removal, which is how its person makes room, and not the index files beside it
			unindexed := *args
			unindexed.withoutIndex = true
			args = &unindexed
			vaultSupport{log: self.client.args.SupportLog}.evsRetried()
			continue
		case evsCreationConflict(err) && creations == nil && plan != nil:
			// the write's own creations: the paths its writes name that the plan created, never a parent directory
			// the plan created for them, nor an index file the hook added (the file header)
			written := map[string]bool{}
			for _, write := range args.Writes {
				if !write.Remove {
					written[write.Path] = true
				}
			}
			creations = map[string]bool{}
			for _, planned := range plan.Paths {
				if written[planned.Path] && planned.creates() {
					creations[planned.Path] = true
					// held as a creation from here on, whose own 409 goes back
					delete(args.heldVersions, planned.Path)
				}
			}
			if len(creations) == 0 {
				if startsOver(err, plan) {
					continue
				}
				return nil, plan, err
			}
			// planned once more from a fresh read: the removal the first read did not show sets a creation's version,
			// and a parent another writer created takes this push's delta
			creationErr, creationPlan = err, plan
			vaultSupport{log: self.client.args.SupportLog}.evsRetried()
		case startsOver(err, plan):
			continue
		default:
			return nil, plan, err
		}
	}
}

// A path the write created, which a creation's 409 refused, now stands: that 409 goes back to the caller.
var errEvsCreationStands = errors.New("evs: a path created concurrently")

// One attempt: see the file header. creations, nil before a creation's 409, are the paths the write itself created,
// refused with errEvsCreationStands if this plan finds one standing. rebuilds counts the write's rebuilds and
// retokens.
func (self *EvsRepo) writeOnce(ctx context.Context, args *EvsWritePathsArgs, refName []byte, refId Id, fresh bool, rebuilds *int, extras *evsPushExtras, creations map[string]bool) (*EvsWritePathsResult, *EvsWritePlan, error) {
	writes := args.Writes
	repoKey, err := self.client.args.Gkm.EnsureWritable(ctx, self.repoId)
	if err != nil {
		return nil, nil, err
	}
	if self.client.epochs.noteWritable(self.repoId, repoKey.Generation()) {
		// a newer generation, which may be a removal this device rotated to: its refs' mappers tick
		self.client.NoteGeneration(self.repoId)
	}
	// An unavailable service can interrupt the reads that prepare a write before
	// the push sender's own retry loop has started.
	planningCtx := context.WithValue(ctx, evsWritePlanningKey{}, struct{}{})
	view, err := self.listenersRepoState()
	if err != nil {
		return nil, nil, err
	}
	planWrites := writes
	if view == nil {
		// A removed directory's versionless files each need a removal (§11.7). A listener slot can only be a file.
		planWrites, err = self.withRemovalLists(planningCtx, refName, writes)
		if err != nil {
			return nil, nil, err
		}
	}
	planArgs := &EvsPlanArgs{
		RefName: refName, RefId: refId, Writes: planWrites, Generation: repoKey.Generation(), Fresh: fresh,
		Tainted: args.Tainted, LimitedUse: args.LimitedUse, AgentId: args.AgentId, budget: args.budget,
		heldPushes: args.heldPushes, heldVersions: args.heldVersions, withoutIndex: args.withoutIndex,
	}
	if extras != nil {
		// the prefix rules leave a CLOSURE's, an ERASE's and a CUT's push outside them (DESIGN-DETAILS 16.2.4's line 1)
		planArgs.Flags = extras.flags
		planArgs.secretHead = extras.secretHead
	}
	plan, err := self.PlanWrite(planningCtx, planArgs)
	if err != nil {
		return nil, nil, err
	}
	// its diffs' blobs, which nothing reads once it is sealed
	defer plan.closeContents()
	for _, planned := range plan.Paths {
		if creations[planned.Path] && planned.BaseEntryVersion != 0 {
			return nil, plan, errEvsCreationStands
		}
	}
	if extras != nil {
		if extras.exactVersion != 0 && plan.BaseVersion != extras.exactVersion {
			return nil, plan, errEvsExactHeadMoved
		}
		if extras.flags&uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE) != 0 {
			for _, planned := range plan.Paths {
				if planned.creates() || planned.Remove || planned.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE {
					// a CLOSURE replaces committed file versions alone, which a directory's delta is not
					return nil, plan, fmt.Errorf("%w: a CLOSURE creating, removing or listing a path", ErrEvsWriteInvalid)
				}
			}
		}
		plan.Flags, plan.Erased, plan.scope, plan.erasureNote = extras.flags, extras.erased, extras.scope, extras.erasureNote
		if extras.drop != nil {
			// never a typed nil in the plan's interface
			plan.drop = extras.drop
		}
		if extras.indexEpoch != 0 {
			plan.IndexEpoch = extras.indexEpoch
		}
		if extras.signedTimeMs != 0 {
			plan.SignedTimeMs = extras.signedTimeMs
		}
	}
	if plan.repoKind == protocol.RepoKind_REPO_KIND_LISTENERS && writes[0].Remove {
		// PlanWrite has already limited this to a config writer cleaning up a revoked slot.
		plan.scope = evsScopeAdmin
	}
	sealed, err := self.client.sealWrite(ctx, plan, repoKey)
	if err != nil {
		return nil, plan, err
	}
	sealed.scope = plan.scope
	defer sealed.Close()
	if err := self.checkSlotBodies(sealed, writes, extras); err != nil {
		// before any upload: a write past one push's slot bodies splits, or fails closed (evs_write_split.go)
		return nil, plan, err
	}
	if args.beforeUpload != nil {
		if err := args.beforeUpload(plan); err != nil {
			return nil, plan, err
		}
	}
	var beforePost func(attempt *evsPushAttempt) error
	if args.sent != nil {
		beforePost = func(attempt *evsPushAttempt) error {
			return args.sent(plan, attempt)
		}
	}
	pushId, reply, err := self.sendSealedChecked(ctx, sealed, rebuilds, nil, beforePost, args.guard)
	if err != nil {
		return nil, plan, err
	}
	for _, path := range sealed.Paths {
		self.client.epochs.noteAlong(self.repoId, refId, path.Planned.Path, path.Chain, path.SlotIds)
	}
	result := &EvsWritePathsResult{PushId: pushId, Version: reply.GetVersion()}
	pathVersions := map[string]uint64{}
	for _, planned := range plan.Paths {
		version := planned.Version
		if planned.Remove {
			version = planned.BaseEntryVersion + 1
		}
		pathVersions[planned.Path] = version
	}
	for _, write := range writes {
		result.PathVersions = append(result.PathVersions, pathVersions[write.Path])
	}
	return result, plan, nil
}

// Waits out a creation a mapper's block holds: its retry_after_ms, else PathEpochDueWait, at most PushRetryMaxWait, or
// the ref's next verified head, whichever comes first (DESIGN-DETAILS 9.2.5's 412 PATH_EPOCH_DUE row). A mapper on
// this device maps meanwhile on its own ticks (evs_epoch_map.go). ctx's error once it has ended, a move or the wait
// taken as it ended included, so the caller plans no push again on the dead context, and an ended ctx asks the clock
// for nothing.
func (self *EvsRepo) waitPathEpoch(ctx context.Context, refId Id, refusal error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	wait := self.client.settings.PathEpochDueWait
	if evsError, ok := EvsErrorOf(refusal); ok && 0 < evsError.RetryAfter {
		wait = evsError.RetryAfter
	}
	moved := self.client.epochs.moved(self.repoId, refId)
	select {
	case <-ctx.Done():
	case <-moved:
	case <-self.client.clock.After(min(wait, self.client.settings.PushRetryMaxWait)):
	}
	// select takes any of its ready cases at random: a move or the wait taken as ctx ended answers the end
	return ctx.Err()
}
