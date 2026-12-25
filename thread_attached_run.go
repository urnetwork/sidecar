//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// One owner-approved reservation. The signed version is claimed before a run
// can start, and no message or RPC can supply that local claim.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"sync"
)

// Retain immutable copies across the pause for the person's decision.
type threadAttachedTask struct {
	reviewed                                       EvsGitOid
	before, pushed                                 threadAttachedHeads
	currentClaim                                   func(context.Context) error
	host                                           *attachedFinishReservation
	receipt                                        *threadAttachedReceipt
	version                                        *ThreadVersion
	step                                           ThreadFinishStep
	canonical                                      []byte
	claimed, ordinary, started, checked, published bool
}

// The unexported worker key is issued only after the version is claimed.
type threadAttachedKey struct{}

// Detach the approved command sources before each outside call.
func copyThreadAttachedStep(step ThreadFinishStep) ThreadFinishStep {
	step.Commit = slices.Clone(step.Commit)
	step.Checks = slices.Clone(step.Checks)
	return step
}

// Select the original authenticated session or its registered folder.
// A user-edited path cannot choose another target on this device.
// What a run of the person's filed for a folder of this device is that folder's work, whichever run it was: the one
// session open in the repository takes it (§36.12), as for a folder's own finding.
func threadAttachedTarget(v *ThreadVersion) (attachedFinishTarget, error) {
	none := attachedFinishTarget{}
	if v == nil || v.Thread == nil || v.Forked || v.Pending || v.WriterSidecarId == (Id{}) || v.EntryId == (Id{}) ||
		!threadFinishable(v.Thread) || v.Thread.Id == (Id{}) {
		return none, ErrThreadInvalid
	}
	row := v.Thread
	source := row.Source
	if source.Kind == ThreadSourceRun {
		folder, err := threadMonitorFolder(row.Where.Repository)
		if err != nil || folder != row.Where.Repository {
			return none, ErrThreadNoSession
		}
		source = ThreadSource{Kind: ThreadSourceFolder, SidecarId: source.SidecarId, Folder: folder}
	}
	if row.Where.Oid == nil || row.What == ThreadWhatStash || row.What == ThreadWhatWorkspace || source.RunId != nil || source.AgentId != nil || source.Kind != ThreadSourceSession && source.Kind != ThreadSourceFolder || source.SidecarId != nil && *source.SidecarId != v.WriterSidecarId ||
		source.Kind == ThreadSourceSession && (source.Session == "" || source.Harness == "") ||
		source.Kind == ThreadSourceFolder && (source.Session != "" || source.Harness != "") {
		return none, ErrThreadNoSession
	}
	folder, err := threadMonitorFolder(source.Folder)
	if err != nil || folder != source.Folder {
		return none, ErrThreadFolderRefused
	}
	repo := row.Where.Repository
	if row.Where.Worktree != "" && row.Where.Worktree != repo {
		// a session saves what is in the repository's own folder, and not what a linked worktree holds
		return none, errThreadContainerBranch
	}
	relative, err := filepath.Rel(folder, repo)
	if err != nil || !filepath.IsLocal(relative) || !filepath.IsAbs(repo) || filepath.Clean(repo) != repo {
		return none, ErrThreadFolderRefused
	}
	return attachedFinishTarget{Thread: row.Id, Version: v.EntryId, Device: v.WriterSidecarId, Harness: source.Harness, Session: source.Session, Repository: repo}, nil
}

// Only the bundled read-only reader may inspect the checkout.
func (self *threadAttachedTask) preview(ctx context.Context, practice string, settings *ThreadSettings) (*ThreadFinishStep, error) {
	if err := self.host.current(ctx); err != nil {
		return nil, err
	}
	site := self.receipt.site
	location := &ThreadFinishLocation{Run: self.host.Run, Session: self.host.Session, Checkout: self.host.Directory, Where: self.host.Where,
		Remote: site.Remote, Destination: site.Destination, Target: site.Branch, CanOpenPull: site.CanOpenPull, Pulls: site.Pulls, Checks: site.Checks}
	step, err := ThreadInspectFinish(ctx, self.version, location, practice, settings)
	if err != nil {
		return nil, err
	}
	if step.Practice == ThreadFinishPull && !site.CanOpenPull {
		return nil, ErrThreadNeedsOwner
	}
	if err := self.host.current(ctx); err != nil {
		return nil, err
	}
	return step, nil
}

// Reserves the repository's session, and waits up to SessionReleaseWait for a Finish that holds it. A run's row closes on
// its evidence while the run still checks the merge, so the person's next Finish in the repository often comes before the
// session is free.
func (self *threadAttachedRunner) reserve(ctx context.Context, target attachedFinishTarget) (*attachedFinishReservation, error) {
	var expired chan struct{}
	for {
		reservation, err := self.host.reserveFinish(ctx, target)
		var busy *attachedFinishBusy
		if !errors.As(err, &busy) {
			return reservation, err
		}
		if expired == nil {
			expired = make(chan struct{})
			stop := self.clock.AfterFunc(self.settings.SessionReleaseWait, func() { close(expired) })
			defer stop()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-expired:
			return nil, ErrThreadSessionBusy
		case <-busy.ended:
		}
	}
}

// Repeated inspection refreshes the same reservation without starting work.
func (self *threadAttachedRunner) Inspect(ctx context.Context, version *ThreadVersion, practice string) (*ThreadFinishStep, error) {
	target, err := threadAttachedTarget(version)
	if err != nil {
		return nil, err
	}
	reservation, err := self.reserve(ctx, target)
	if errors.Is(err, ErrThreadSessionBusy) {
		return nil, err
	}
	if err != nil || reservation == nil {
		return nil, ErrThreadNoSession
	}
	defer reservation.close()
	self.stateLock.Lock()
	row := self.receipts[reservation.Run]
	self.stateLock.Unlock()
	if row == nil || row.proof.Target != target || reservation.Device != target.Device || reservation.Session != row.proof.Session ||
		reservation.Directory != row.proof.Directory || reservation.Where != row.proof.Where {
		return nil, ErrThreadReviewChanged
	}
	task := &threadAttachedTask{before: row.site.Heads, host: reservation, receipt: row, version: version.clone()}
	step, err := task.preview(ctx, practice, self.settings)
	if err != nil {
		return nil, err
	}
	if task.before.Target.Commit.String() != step.Base {
		return nil, ErrThreadReviewChanged
	}
	if step.Practice == "" {
		return step, nil
	}
	task.step = copyThreadAttachedStep(*step)
	task.canonical, err = json.Marshal(task.step)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	old := self.tasks[reservation.Run]
	if row != self.receipts[reservation.Run] || row.begun || old != nil && old.claimed || ctx.Err() != nil {
		return nil, ErrThreadReviewChanged
	}
	self.tasks[reservation.Run] = task
	return step, nil
}

// Only the local spend worker can enter this stage after claiming the thread.
func (self *threadAttachedRunner) claimThreadFinish(ctx context.Context, step ThreadFinishStep, ordinary bool, currentClaim func(context.Context) error, prior *threadFinishPredecessor) (context.Context, func(), error) {
	id, err := threadReviewParseId(step.Run)
	if err != nil {
		return nil, nil, err
	}
	data, err := json.Marshal(step)
	if err != nil {
		return nil, nil, err
	}
	self.stateLock.Lock()
	task := self.tasks[id]
	if task == nil || currentClaim == nil || task.claimed || (prior == nil) != (step.After == "") || ctx.Err() != nil {
		self.stateLock.Unlock()
		return nil, nil, ErrThreadReviewChanged
	}
	expected := task.step
	if prior != nil {
		if ordinary || !step.follows(prior.step) || prior.commit == (EvsGitOid{}) || prior.publication == (Id{}) {
			self.stateLock.Unlock()
			return nil, nil, ErrThreadReviewChanged
		}
		expected.After = prior.step.Thread
		expected.Update = true
	}
	authorized, err := json.Marshal(expected)
	if err != nil || !bytes.Equal(authorized, data) {
		self.stateLock.Unlock()
		return nil, nil, ErrThreadReviewChanged
	}
	if prior != nil {
		task.before.Target = threadAttachedHead{Commit: prior.commit, Revision: prior.publication}
	}
	task.step = expected
	task.canonical = data
	task.claimed = true
	task.ordinary = ordinary
	task.currentClaim = currentClaim
	self.stateLock.Unlock()
	release := func() {
		self.stateLock.Lock()
		if self.tasks[id] == task {
			delete(self.tasks, id)
		}
		self.stateLock.Unlock()
		task.host.close()
		if task.started {
			self.adapter.stop(task.receipt.proof)
		}
	}
	reservation, err := self.host.reserveFinish(ctx, task.receipt.proof.Target)
	if err != nil || reservation == nil || reservation.proof != task.receipt.proof {
		if reservation != nil {
			reservation.close()
		}
		release()
		return nil, nil, ErrThreadReviewChanged
	}
	task.host = reservation
	return context.WithValue(ctx, threadAttachedKey{}, task), release, nil
}

// Refuse entry from a different controller, stale proposal or another worker.
func (self *threadAttachedRunner) task(ctx context.Context, step ThreadFinishStep) (*threadAttachedTask, error) {
	task, ok := ctx.Value(threadAttachedKey{}).(*threadAttachedTask)
	if !ok || task == nil {
		return nil, ErrThreadReviewChanged
	}
	data, err := json.Marshal(step)
	if err != nil || !bytes.Equal(data, task.canonical) {
		return nil, ErrThreadReviewChanged
	}
	self.stateLock.Lock()
	live := self.tasks[task.host.Run] == task
	self.stateLock.Unlock()
	if !live {
		return nil, ErrThreadReviewChanged
	}
	if err := task.host.current(ctx); err != nil {
		return nil, err
	}
	return task, nil
}

// The hook must report its actual process, run, session, checkout and exact
// arguments synchronously. False with no error means an ordinary prompt.
func (self *threadAttachedRunner) command(ctx context.Context, task *threadAttachedTask, argv []string, permit *ThreadFinishPermit, push EvsGitOid) error {
	if permit == nil || len(argv) < 2 {
		return ErrThreadReviewChanged
	}
	proof := task.receipt.proof
	var stateLock sync.Mutex
	var called, refused, closed bool
	authorize := func(process ProcessIdentity, run Id, session, root string, args []string) (bool, error) {
		stateLock.Lock()
		defer stateLock.Unlock()
		if closed || called || refused || process != task.receipt.site.Process || run != proof.Run || session != proof.Session || root != proof.Directory ||
			!slices.Equal(args, argv) || task.host.current(ctx) != nil || task.currentClaim(ctx) != nil || self.requireHeads(ctx, task, task.before) != nil ||
			self.commandHead(ctx, task, argv, push) != nil || !permit.Allow(run, session, root, args) {
			refused = true
			return false, ErrThreadReviewChanged
		}
		called = true
		return !task.ordinary || argv[1] != "push", nil
	}
	if err := task.host.current(ctx); err != nil {
		return err
	}
	err := self.adapter.command(ctx, proof, copyThreadAttachedStep(task.step), threadAttachedCommand{Args: slices.Clone(argv), Before: task.before, Push: push}, authorize)
	stateLock.Lock()
	closed = true
	ok := called && !refused
	stateLock.Unlock()
	if err != nil {
		return err
	}
	if !ok {
		return ErrThreadReviewChanged
	}
	return task.host.current(ctx)
}

// Re-inspect both tips and all reviewed changes before consuming the run.
// Conflict resolution remains subject to the session's ordinary prompts.
func (self *threadAttachedRunner) Prepare(ctx context.Context, step ThreadFinishStep, permit *ThreadFinishPermit) error {
	task, err := self.task(ctx, step)
	if err != nil {
		return err
	}
	if task.started || step.Update != (permit != nil) {
		return ErrThreadReviewChanged
	}
	next, err := task.preview(ctx, step.Practice, self.settings)
	if err != nil {
		return err
	}
	if step.After != "" {
		if next.Base != task.before.Target.Commit.String() || !next.Update || next.Conflict != step.Conflict {
			return ErrThreadReviewChanged
		}
		next.Base = step.Base
		next.After = step.After
	}
	data, err := json.Marshal(next)
	if err != nil || !bytes.Equal(data, task.canonical) {
		return ErrThreadReviewChanged
	}
	if err := task.currentClaim(ctx); err != nil {
		return err
	}
	if err := self.requireHeads(ctx, task, task.before); err != nil {
		return err
	}
	task.reviewed, err = self.reviewedTree(ctx, task)
	if err != nil {
		return err
	}
	if err := task.host.begin(ctx); err != nil {
		return err
	}
	task.started = true
	site := task.receipt.site
	site.Heads = task.before
	site.Pulls = slices.Clone(site.Pulls)
	site.Checks = slices.Clone(site.Checks)
	if err := self.adapter.start(ctx, task.receipt.proof, site, copyThreadAttachedStep(step)); err != nil {
		return err
	}
	if step.Update {
		return self.command(ctx, task, step.Commands()[0], permit, EvsGitOid{})
	}
	return task.host.current(ctx)
}

// A missing or failed check never authorizes the next command.
func (self *threadAttachedRunner) Check(ctx context.Context, step ThreadFinishStep) (int, error) {
	task, err := self.task(ctx, step)
	if err != nil {
		return 0, err
	}
	if !task.started {
		return 0, ErrThreadReviewChanged
	}
	task.checked = false
	if step.Conflict && !task.published {
		task.reviewed, err = self.resolution(ctx, task)
		if err != nil {
			return 0, err
		}
	}
	failed, err := self.adapter.checks(ctx, task.receipt.proof, copyThreadAttachedStep(step))
	if err != nil {
		return 0, err
	}
	if err := task.host.current(ctx); err != nil {
		return 0, err
	}
	if failed < 0 {
		return 0, ErrThreadReviewChanged
	}
	task.checked = failed == 0
	return failed, nil
}

// Only the remaining ordered commands are eligible. A pull still needs its
// own scoped approval. An uncertain receipt can never repeat an operation.
func (self *threadAttachedRunner) Publish(ctx context.Context, step ThreadFinishStep, permit *ThreadFinishPermit) (*ThreadFinishEvidence, error) {
	task, err := self.task(ctx, step)
	if err != nil {
		return nil, err
	}
	if !task.started || !task.checked || task.published || permit == nil {
		return nil, ErrThreadReviewChanged
	}
	task.published = true
	commands := step.Commands()
	if step.Update {
		commands = commands[1:]
	}
	var head EvsGitOid
	for i, command := range commands {
		if i == len(commands)-1 {
			if err := task.host.current(ctx); err != nil {
				return nil, err
			}
			head, err = self.mergeEvidence(ctx, task)
			if err != nil {
				return nil, err
			}
		}
		if err := self.command(ctx, task, command, permit, head); err != nil {
			return nil, err
		}
	}
	if err := task.currentClaim(ctx); err != nil {
		return nil, err
	}
	afterHeads, err := self.heads(ctx, task)
	if err != nil || !task.confirmed(afterHeads, head) {
		return nil, ErrThreadReviewChanged
	}
	task.pushed = afterHeads
	evidence, err := self.adapter.publish(ctx, task.receipt.proof, copyThreadAttachedStep(step))
	if err != nil {
		return nil, err
	}
	if err := task.host.current(ctx); err != nil {
		return nil, err
	}
	if self.requireHeads(ctx, task, task.pushed) != nil || evidence == nil || step.Practice == ThreadFinishPull && (!threadFinishText(evidence.PullRequest) || evidence.Merged || evidence.Commit != nil) ||
		step.Practice == ThreadFinishMerge && (!evidence.Merged || evidence.PullRequest != "") ||
		evidence.Merged && (evidence.Commit == nil || *evidence.Commit == (EvsGitOid{})) {
		return nil, ErrThreadReviewChanged
	}
	after, err := self.mergeEvidence(ctx, task)
	if err != nil || after != head || step.Practice == ThreadFinishMerge && *evidence.Commit != head {
		return nil, ErrThreadReviewChanged
	}
	return evidence, nil
}

// A positive tool report cannot close a local merge. Check the actual graph
// before the push and compare it to the independent scoped host read-back.
func (self *threadAttachedRunner) mergeEvidence(ctx context.Context, task *threadAttachedTask) (EvsGitOid, error) {
	step := task.effectiveStep()
	none := EvsGitOid{}
	source, err := openThreadGitFileSystem(step.Repository, self.settings.Scan)
	if err != nil {
		return none, err
	}
	defer source.Close()
	repo := newThreadMergeRepository(source, self.settings.ArchiveByteCount)
	target, err := repo.refs.Read(GitBranchPrefix + step.Target)
	if err != nil || target == nil {
		return none, ErrThreadReviewChanged
	}
	branch, err := repo.refs.Read(GitBranchPrefix + step.Branch)
	if err != nil || branch == nil {
		return none, ErrThreadReviewChanged
	}
	head, err := repo.refs.Head()
	if err != nil || head == nil || head.Oid != nil {
		return none, ErrThreadReviewChanged
	}
	node, err := repo.objects.ReadCommit(ctx, *branch)
	if err != nil || node.TreeOid != task.reviewed || task.reviewed == (EvsGitOid{}) {
		return none, ErrThreadReviewChanged
	}
	published := *branch
	if step.Practice == ThreadFinishMerge {
		merge, err := repo.objects.ReadCommit(ctx, *target)
		if err != nil || head.Symbolic != GitBranchPrefix+step.Target || len(merge.ParentOids) != 2 ||
			merge.ParentOids[0].String() != step.Base || merge.ParentOids[1] != *branch {
			return none, ErrThreadReviewChanged
		}
		_, conflict, tree, err := threadMergeResult(ctx, repo, *branch, merge.ParentOids[0])
		if err != nil || conflict || tree != merge.TreeOid {
			return none, ErrThreadReviewChanged
		}
		published = *target
	} else if head.Symbolic != GitBranchPrefix+step.Branch || target.String() != step.Base {
		return none, ErrThreadReviewChanged
	}
	tip := *branch
	if len(step.Commit) != 0 {
		saved, err := repo.objects.ReadCommit(ctx, tip)
		if err != nil || len(saved.ParentOids) != 1 {
			return none, ErrThreadReviewChanged
		}
		tip = saved.ParentOids[0]
	}
	if step.Update {
		update, err := repo.objects.ReadCommit(ctx, tip)
		if err != nil || len(update.ParentOids) != 2 || update.ParentOids[1].String() != step.Base {
			return none, ErrThreadReviewChanged
		}
		if !step.Conflict {
			_, conflict, tree, err := threadMergeResult(ctx, repo, update.ParentOids[1], update.ParentOids[0])
			if err != nil || conflict || tree != update.TreeOid {
				return none, ErrThreadReviewChanged
			}
		}
		tip = update.ParentOids[0]
	}
	if tip.String() != step.Tip {
		return none, ErrThreadReviewChanged
	}
	return published, nil
}
