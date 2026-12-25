//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Git pushes a left device holds waiting for the store that left it, on the desktop legs (evs_queue_leave.go's git
// row): their objects lie in the bare repository their mount kept, whole, so each branch goes into the island's repo as
// `ur evs import` brings any repository in (evs_local_import.go), with every commit under its own oid.
//
//	fetch    the branches' objects first, beside the pass, which waits for them a moment (GitLeftPassTimeout) and else
//	         goes on with what other repos wait for: the pass that finds them there imports the branches
//	branch   main first, then each other branch with a push waiting, at the tip its mount has: one import a branch,
//	         which a stop resumes. A branch the island's repo has at that tip is done, one the last push deleted has
//	         nothing to bring
//	stays    a branch the import refuses for good (ErrEvsImportRefused, a step past a push's bounds, git-lfs objects
//	         neither this device nor the island holds) and one whose history this mount no longer holds whole: the
//	         pushes of its repo wait on, and are written out for the person (storage_left.go)
//	later    a full disk, a git command its time bound or the system ended, and any other failure of git while the
//	         branch's history is whole here, say nothing of the branch, nor does a mount its record names that this
//	         start has not opened: the next pass goes on from there
//	end      once every branch is there, each push ends committed, its journal entry and its pin gone first, so no
//	         later start sends it anywhere. One that a stop cut off before it was accepted changed nothing, and goes

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Brings the branches records push, all of one repo, into islandRepoId and ends them. errEvsQueueGitStays where one
// cannot go.
func (self *EvsMounts) carryGit(ctx context.Context, islandRepoId Id, records []*evsQueueRecord) error {
	from, ok := self.Get(records[0].RepoId)
	if !ok {
		recorded, err := self.client.repoMounted(records[0].RepoId)
		if err != nil {
			return err
		}
		if recorded {
			// not opened yet, or Load failed at this start: its commits are there
			return errEvsQueuePending
		}
	}
	if !ok || from.receiver == nil {
		return fmt.Errorf("%w: no mount holds its commits", errEvsQueueGitStays)
	}
	repo := self.client.Repo(islandRepoId)
	if _, ok := self.Get(islandRepoId); !ok {
		if _, err := repo.Mount(ctx, &EvsMountArgs{AgentLabel: from.AgentLabel}); err != nil {
			return err
		}
	}
	return from.carryGit(ctx, repo, records)
}

// EvsMounts.carryGit from this mount.
func (self *EvsLocalRepo) carryGit(ctx context.Context, to *EvsRepo, records []*evsQueueRecord) error {
	branches := [][]byte{}
	for _, record := range records {
		if err := self.receiver.settleReserved(ctx, record); err != nil {
			return err
		}
		if !slices.ContainsFunc(branches, func(branch []byte) bool { return bytes.Equal(branch, record.RefName) }) {
			branches = append(branches, record.RefName)
		}
	}
	// main first: what the others share with it is then there
	if i := slices.IndexFunc(branches, func(branch []byte) bool { return bytes.Equal(branch, EvsMainRefName) }); 0 < i {
		branches = slices.Insert(slices.Delete(branches, i, i+1), 0, EvsMainRefName)
	}
	comes := [][]byte{}
	for _, branch := range branches {
		tip, err := self.localRef(ctx, EvsGitRefOfName(branch))
		if err != nil {
			return err
		}
		if tip == nil {
			continue
		}
		has, err := to.gitTipStands(ctx, branch, *tip)
		if err != nil {
			return err
		}
		if !has {
			comes = append(comes, branch)
		}
	}
	if 0 < len(comes) {
		fetch, err := to.fetchLeft(ctx, self.BareDir, comes)
		if err != nil {
			return err
		}
		for _, branch := range comes {
			var fetchErr error
			if bytes.Equal(fetch.failed, branch) {
				fetchErr = fetch.err
			}
			if err := self.carryBranch(ctx, to, branch, fetchErr); err != nil {
				if errors.Is(err, errEvsQueueGitStays) {
					fetch.forget(ctx)
				}
				return err
			}
		}
		fetch.forget(ctx)
	}
	for _, record := range records {
		if err := self.receiver.endCarried(ctx, record); err != nil {
			return err
		}
	}
	return nil
}

// Where a mount's bare repository keeps the branches of a store left from their fetch until their import, so no gc
// between the two takes them.
const evsLocalLeftRefPrefix = evsLocalDaemonRefPrefix + "/left/"

// The branches of one repo of a store left on their way into its island mount. A large repository takes as long as it
// takes, and one that says a word now and then as good as for ever, so its fetch runs beside the pass that asked for it:
// the other repos, and whatever else the store join does, go on.
type evsLeftFetch struct {
	mount *EvsLocalRepo
	// told once done
	wake func()
	done chan struct{}
	// once done, the branch whose fetch failed, nil for none, and how: those before it came
	failed []byte
	err    error
}

// Fetches branches of the bare repository at dir into this repo's mount, one after the other, and waits for them
// GitLeftPassTimeout long: errEvsQueueLeftMoves while they are still coming, and the next call waits on.
func (self *EvsRepo) fetchLeft(ctx context.Context, dir string, branches [][]byte) (*evsLeftFetch, error) {
	mounts, mount := self.localMount()
	if mount == nil {
		return nil, ErrEvsNotBuilt
	}
	mount.leftLock.Lock()
	fetch := mount.left
	if fetch == nil {
		fetch = &evsLeftFetch{mount: mount, wake: self.client.writeQueue().leftFetched, done: make(chan struct{})}
		if !mounts.goWorker(func(ctx context.Context) { fetch.run(ctx, dir, branches) }) {
			mount.leftLock.Unlock()
			return nil, errEvsQueuePending
		}
		mount.left = fetch
	}
	mount.leftLock.Unlock()
	select {
	case <-fetch.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-mount.git.clock.After(self.client.settings.GitLeftPassTimeout):
		return nil, errEvsQueueLeftMoves
	}
	mount.leftLock.Lock()
	defer mount.leftLock.Unlock()
	if mount.left == fetch {
		mount.left = nil
	}
	return fetch, nil
}

func (self *evsLeftFetch) run(ctx context.Context, dir string, branches [][]byte) {
	for _, branch := range branches {
		name := EvsGitRefOfName(branch)
		if err := self.mount.fetchPack(ctx, dir, "+"+name+":"+evsLocalLeftRefPrefix+strings.TrimPrefix(name, "refs/")); err != nil {
			self.failed, self.err = branch, err
			break
		}
	}
	close(self.done)
	self.wake()
}

// Drops the refs that kept the branches, which stand as what they were imported as.
func (self *evsLeftFetch) forget(ctx context.Context) {
	output, err := self.mount.Git(ctx, "for-each-ref", "--format=delete %(refname)", evsLocalLeftRefPrefix)
	if err != nil || len(output) == 0 {
		return
	}
	self.mount.git.RunWith(ctx, &EvsGitRunArgs{Dir: self.mount.BareDir, Args: []string{"update-ref", "--stdin"}, Input: bytes.NewReader(output)})
}

// Imports one branch at its local tip, once its fetch brought it over or failed with fetchErr.
func (self *EvsLocalRepo) carryBranch(ctx context.Context, to *EvsRepo, branch []byte, fetchErr error) error {
	name, err := EvsGitRefOfName(branch), fetchErr
	if err == nil {
		_, err = to.Import(ctx, &EvsImportArgs{Dir: self.BareDir, Ref: name, Target: branch})
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	stays := errors.Is(err, ErrEvsImportRefused) || errors.Is(err, ErrEvsImportStepBound) || errors.Is(err, ErrEvsLfsObjectsMissing)
	if !stays && evsGitRefused(err) {
		damaged, checkErr := self.damaged(ctx)
		if checkErr != nil {
			return errors.Join(err, checkErr)
		}
		stays = damaged
	}
	if stays {
		// what the import had begun goes, and what it brought stays as the branch it is
		if _, abandonErr := to.Import(ctx, &EvsImportArgs{Dir: self.BareDir, Ref: name, Target: branch, Abandon: true}); abandonErr != nil &&
			!errors.Is(abandonErr, ErrEvsImportRefused) {
			return errors.Join(err, abandonErr)
		}
		return fmt.Errorf("%w: %w", errEvsQueueGitStays, err)
	}
	return err
}

// Whether git finds an object of the bare repository missing or broken. git ends with the same code where the system
// ended a program of its own, or a file may not be opened just now, as where it cannot read a history, so its refusal
// is the branch's only where this holds.
func (self *EvsLocalRepo) damaged(ctx context.Context) (bool, error) {
	_, err := self.git.RunWith(ctx, &EvsGitRunArgs{
		Dir: self.BareDir, Args: []string{"fsck", "--no-dangling", "--progress"}, SilentTimeout: self.git.settings.GitFetchSilentMaxTimeout,
	})
	if evsGitRefused(err) {
		return true, nil
	}
	return false, err
}

// The mounts of this repo's client and its own among them, nil where there are none.
func (self *EvsRepo) localMount() (*EvsMounts, *EvsLocalRepo) {
	self.client.stateLock.Lock()
	mounts, _ := self.client.localTier.(*EvsMounts)
	self.client.stateLock.Unlock()
	if mounts == nil {
		return nil, nil
	}
	mount, _ := mounts.Get(self.repoId)
	return mounts, mount
}

// Whether this repo's mount has replayed branch to tip.
func (self *EvsRepo) gitTipStands(ctx context.Context, branch []byte, tip EvsGitOid) (bool, error) {
	mounts, mount := self.localMount()
	if mounts == nil {
		return false, ErrEvsNotBuilt
	}
	sync := mounts.gitSync()
	if sync == nil && mount != nil && mount.sync != nil {
		sync = mount.sync
	}
	if sync == nil {
		return false, ErrEvsNotBuilt
	}
	refId, err := self.resolveRefId(ctx, branch, nil)
	if err != nil {
		return false, err
	}
	state, err := sync.Ref(ctx, refId)
	if err != nil || state.Tip == nil {
		return false, err
	}
	return *state.Tip == tip, nil
}

// Finishes a push that a stop cut off between its reservation and its acceptance, as delivery does.
func (self *EvsGitReceiver) settleReserved(ctx context.Context, record *evsQueueRecord) error {
	if record.Git.Accepted {
		return nil
	}
	return self.withApply(ctx, record.Git.RefId, func() error {
		journal, err := self.engine.state.journal(record.Git.RefId)
		if err != nil {
			return err
		}
		update := journal.linked(record)
		if update == nil {
			return nil
		}
		if err := self.recoverGit(ctx, record.Git.RefId, journal, update); err != nil {
			return err
		}
		if journal.linked(record) != nil {
			kept, err := self.client.writeQueue().gitRecord(self.mount.RepoId, record.Git.RefId, journal, update)
			if err != nil {
				return err
			}
			record.Git.Accepted = kept.Git.Accepted
		}
		return nil
	})
}

// Ends a push whose branch the island has: its journal entry, its pin, then its place in the queue.
func (self *EvsGitReceiver) endCarried(ctx context.Context, record *evsQueueRecord) error {
	queue := self.client.writeQueue()
	if err := self.withApply(ctx, record.Git.RefId, func() error {
		journal, err := self.engine.state.journal(record.Git.RefId)
		if err != nil {
			return err
		}
		update := journal.linked(record)
		if update == nil {
			return nil
		}
		record.Git.Covered = true
		if err := queue.keep(record); err != nil {
			return err
		}
		journal.deleteUpdate(update.Seq)
		return self.engine.state.writeJournal(record.Git.RefId, journal)
	}); err != nil {
		return err
	}
	if err := self.unpinGit(ctx, record); err != nil {
		return err
	}
	record.State = EvsQueueCommitted
	return queue.end(record)
}

// The update record reserved, nil once the journal holds it no more.
func (self *EvsJournalRef) linked(record *evsQueueRecord) *EvsJournalUpdate {
	update := self.update(record.Git.LocalSeq)
	if update == nil || update.Queue == nil || update.Queue.Id != record.QueueId {
		return nil
	}
	return update
}

// Writes the branches records push into a git bundle at path, which any git clones or fetches from; false where no
// mount holds them.
func (self *EvsMounts) bundleGit(ctx context.Context, path string, records []*evsQueueRecord) (bool, error) {
	mount, ok := self.Get(records[0].RepoId)
	if !ok {
		return false, nil
	}
	args := []string{"bundle", "create", "--progress", path}
	for _, record := range records {
		name := EvsGitRefOfName(record.RefName)
		tip, err := mount.localRef(ctx, name)
		if err != nil {
			return false, err
		}
		if tip != nil && !slices.Contains(args, name) {
			args = append(args, name)
		}
	}
	if len(args) == 4 {
		// each push deleted what it named
		return false, nil
	}
	// a large repository takes as long as it takes, while git says that it moves
	_, err := mount.git.RunWith(ctx, &EvsGitRunArgs{Dir: mount.BareDir, Args: args, SilentTimeout: mount.git.settings.GitFetchSilentMaxTimeout})
	return err == nil, err
}
