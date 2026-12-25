//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Git pushes a left device holds waiting for the store that left it, on the desktop legs (evs_queue_leave.go's git
// row): their objects lie in the bare repository their mount kept, whole, so each branch goes into the island's repo as
// `ur evs import` brings any repository in (evs_local_import.go), with every commit under its own oid.
//
//	branch   main first, then each other branch with a push waiting, at the tip its mount has: one import a branch,
//	         which a stop resumes. A branch the island's repo has at that tip, or that went on from there while another
//	         branch waited, is done, one the last push deleted has nothing to bring. git makes no ref durable, so after a
//	         power failure the branch may be gone or stand before its last push: that push's own commit goes then
//	stays    a branch the import refuses for good (ErrEvsImportRefused, as where the island's branch went another way or
//	         keeps files, a step past a push's bounds, git-lfs objects past the store's bound or that neither this device,
//	         the checkout its mount names included, nor the island holds) and one whose history this mount no longer holds
//	         whole: the pushes of its repo wait on, and are written out for the person (storage_left.go)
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
	"io/fs"
	"os"
	"path/filepath"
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
	// each branch's last push that was accepted
	last := map[string]*evsQueueRecord{}
	for _, record := range records {
		if err := self.receiver.settleReserved(ctx, record); err != nil {
			return err
		}
		if !slices.ContainsFunc(branches, func(branch []byte) bool { return bytes.Equal(branch, record.RefName) }) {
			branches = append(branches, record.RefName)
		}
		if record.Git.Accepted {
			last[string(record.RefName)] = record
		}
	}
	// main first: what the others share with it is then there
	if i := slices.IndexFunc(branches, func(branch []byte) bool { return bytes.Equal(branch, EvsMainRefName) }); 0 < i {
		branches = slices.Insert(slices.Delete(branches, i, i+1), 0, EvsMainRefName)
	}
	for _, branch := range branches {
		if err := self.carryBranch(ctx, to, branch, last[string(branch)]); err != nil {
			return err
		}
	}
	for _, record := range records {
		if err := self.receiver.endCarried(ctx, record); err != nil {
			return err
		}
	}
	return nil
}

// Imports one branch as its last push, nil for none accepted, left it.
func (self *EvsLocalRepo) carryBranch(ctx context.Context, to *EvsRepo, branch []byte, last *evsQueueRecord) error {
	name := EvsGitRefOfName(branch)
	source, tip, err := self.pushedTip(ctx, name, last)
	if err != nil || tip == nil {
		return err
	}
	// what the import had begun goes, and what it brought stays as the branch it is
	abandon := func() error {
		_, err := to.Import(ctx, &EvsImportArgs{Dir: self.BareDir, Ref: source, Target: branch, Abandon: true})
		if errors.Is(err, ErrEvsImportRefused) {
			// none is begun
			return nil
		}
		return err
	}
	has, err := to.gitTipStands(ctx, branch, *tip)
	if err != nil {
		return err
	}
	if has {
		return abandon()
	}
	args := &EvsImportArgs{Dir: self.BareDir, Ref: source, Target: branch}
	if self.Dir != "" {
		args.LfsDirs = []string{self.Dir}
	}
	_, err = to.Import(ctx, args)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	stays := errors.Is(err, ErrEvsImportRefused) || errors.Is(err, ErrEvsImportStepBound) || errors.Is(err, ErrEvsLfsObjectsMissing) ||
		errors.Is(err, ErrEvsFileTooLarge)
	if !stays && evsGitRefused(err) {
		damaged, checkErr := self.damaged(ctx, name, *tip)
		if checkErr != nil {
			return errors.Join(err, checkErr)
		}
		stays = damaged
	}
	if stays {
		if abandonErr := abandon(); abandonErr != nil {
			return errors.Join(err, abandonErr)
		}
		return fmt.Errorf("%w: %w", errEvsQueueGitStays, err)
	}
	return err
}

// Where the branch name stands by its last push, nil for none accepted: what to fetch it by, its ref or the push's own
// commit, and its tip, nil for a branch that is no more. The queue's record of a push is durable and git's ref is not, so
// a power failure can leave the branch gone, or where it stood before.
func (self *EvsLocalRepo) pushedTip(ctx context.Context, name string, last *evsQueueRecord) (string, *EvsGitOid, error) {
	tip, err := self.localRef(ctx, name)
	if err != nil || last == nil {
		return name, tip, err
	}
	pushed, err := evsOidOfText(last.Git.New)
	if err != nil || pushed == nil || evsOidEqual(tip, pushed) {
		return name, tip, err
	}
	if tip != nil {
		// a history that does not read is judged once its fetch failed
		if on, err := self.wentOnFrom(ctx, *pushed, *tip); on || err != nil && !evsGitRefused(err) {
			return name, tip, err
		}
		behind, err := self.reachedBy(ctx, *tip, []EvsGitOid{*pushed})
		if err != nil && !evsGitRefused(err) {
			return name, nil, err
		}
		if err == nil && !behind {
			return name, nil, fmt.Errorf("%w: the branch went another way than its last push", errEvsQueueGitStays)
		}
	}
	return pushed.String(), pushed, nil
}

// git fsck ends with a set of what it found, by bit. This one is an object that is missing or does not read, though what
// it was asked about needs it. The others name an odd commit of a time before git checked them, a pack, a ref or an index
// of git's own, and not every git gives them the same bits. A pack's is no word on any branch: it stands for whatever
// object in it is broken.
const evsGitFsckUnreadable = 2

// The first exit code that is no such set: git gave up, or something else answered in its place.
const evsGitFsckEnd = 64

// Whether the history of tip, the branch name's, is not whole in the bare repository: git finds an object it needs
// missing or broken. git ends a fetch with the same code where the system ended a program of its own, or a file may not
// be opened just now, so its refusal is the branch's only where this holds.
func (self *EvsLocalRepo) damaged(ctx context.Context, name string, tip EvsGitOid) (bool, error) {
	// a gc takes packs away while git reads them
	release, err := self.locks.LockUpkeepShared(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	return self.damagedWithLock(ctx, name, tip)
}

// damaged, with no gc of the mount meanwhile.
func (self *EvsLocalRepo) damagedWithLock(ctx context.Context, name string, tip EvsGitOid) (bool, error) {
	found, err := self.fsck(ctx, tip)
	if err != nil || found == 0 {
		return false, err
	}
	// as where the repository itself does not answer
	if _, err := self.localRef(ctx, name); err != nil {
		return false, err
	}
	whole, err := self.readsWhole(ctx, tip)
	if err != nil {
		return false, err
	}
	unreadable := func() bool { return found < evsGitFsckEnd && found&evsGitFsckUnreadable != 0 }
	if whole && unreadable() {
		// a disk that failed a read for a moment, or a loose object that is another than its name says, which fsck alone
		// compares and finds again
		if found, err = self.fsck(ctx, tip); err != nil {
			return false, err
		}
	}
	if whole && !unreadable() {
		return false, nil
	}
	if err := self.openObjectFiles(); err != nil {
		return false, err
	}
	return true, nil
}

// What git fsck finds amiss in the bare repository as it is asked about tips, 0 for nothing.
func (self *EvsLocalRepo) fsck(ctx context.Context, tips ...EvsGitOid) (int, error) {
	_, err := self.git.RunWith(ctx, &EvsGitRunArgs{
		Dir: self.BareDir, SilentTimeout: self.git.settings.GitFetchSilentMaxTimeout,
		Args: append([]string{"-c", "core.commitGraph=false", "-c", "core.multiPackIndex=false", "fsck", "--no-dangling", "--progress"},
			evsGitOidHexes(tips)...),
	})
	if !evsGitRefused(err) {
		return 0, err
	}
	code, _ := EvsGitExitCode(err)
	return code, nil
}

// Whether git reads every object that tip reaches, a pack's against its checksum too.
func (self *EvsLocalRepo) readsWhole(ctx context.Context, tip EvsGitOid) (bool, error) {
	_, err := self.git.RunWith(ctx, &EvsGitRunArgs{
		Dir: self.BareDir, SilentTimeout: self.git.settings.GitFetchSilentMaxTimeout,
		Args: []string{"-c", "core.commitGraph=false", "-c", "core.multiPackIndex=false", "rev-list", "--quiet", "--verify-objects", "--progress=Reading", tip.String()},
	})
	if evsGitRefused(err) {
		return false, nil
	}
	return err == nil, err
}

// Opens each file of the bare repository's objects. git calls an object missing whose file it may not open, one that
// another user's git wrote, say.
func (self *EvsLocalRepo) openObjectFiles() error {
	err := filepath.WalkDir(filepath.Join(self.BareDir, "objects"), func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		return file.Close()
	})
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		// no path in an error (I-13)
		return fmt.Errorf("%w: a file of its objects does not open: %w", ErrEvsGitFailed, pathError.Err)
	}
	return err
}

// Whether this repo's mount has replayed branch to tip or past it.
func (self *EvsRepo) gitTipStands(ctx context.Context, branch []byte, tip EvsGitOid) (bool, error) {
	mounts := func() *EvsMounts {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		mounts, _ := self.client.localTier.(*EvsMounts)
		return mounts
	}()
	if mounts == nil {
		return false, ErrEvsNotBuilt
	}
	sync := mounts.gitSync()
	if mount, ok := mounts.Get(self.repoId); sync == nil && ok && mount.sync != nil {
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
	if *state.Tip == tip {
		return true, nil
	}
	mount, ok := mounts.Get(self.repoId)
	if !ok {
		return false, nil
	}
	return mount.wentOnFrom(ctx, tip, *state.Tip)
}

// Whether the bare repository holds commit and tip reaches it.
func (self *EvsLocalRepo) wentOnFrom(ctx context.Context, commit EvsGitOid, tip EvsGitOid) (bool, error) {
	out, err := self.git.RunWith(ctx, &EvsGitRunArgs{Dir: self.BareDir, Args: []string{"cat-file", "--batch-check"}, Input: strings.NewReader(commit.String() + "\n")})
	if err != nil || !bytes.HasPrefix(out, []byte(commit.String()+" "+evsGitCommitKind+" ")) {
		return false, err
	}
	return self.reachedBy(ctx, commit, []EvsGitOid{tip})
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
		if record.Kept != nil && record.Git != nil {
			// what an import took, at the ref that keeps it (evs_local_imported.go)
			name = evsLocalKeptRef(record.Kept.MigrationId, record.Git.RefId)
		}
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
