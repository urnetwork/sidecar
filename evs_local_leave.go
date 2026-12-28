//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Git pushes a left device holds waiting for the store that left it, on the desktop legs (evs_queue_leave.go's git
// row): their objects lie in the bare repository their mount kept, whole, so each branch goes into the island's repo as
// `ur evs import` brings any repository in (evs_local_import.go), with every commit under its own oid.
//
//	fetch    the branches' objects first, beside the pass, which waits for them a moment (GitLeftPassTimeout) and else
//	         goes on with what other repos wait for: the pass that finds them there imports the branches
//	branch   main first, then each other branch with a push waiting, at the tip its mount has: one import a branch,
//	         which a stop resumes. A branch the island's repo has at that tip, or that went on from there while another
//	         branch waited, is done, one the last push deleted has nothing to bring. An older git or build synced no ref,
//	         so after a power failure the branch may be gone or stand before its last push, which may have amended or
//	         deleted it: that push's own commit goes then, or nothing
//	stays    a branch the import refuses for good (ErrEvsImportRefused, as where the island's branch went another way or
//	         keeps files, a step past a push's bounds, git-lfs objects past the store's bound or that neither this device,
//	         the checkout its mount names included, nor the island holds) and one whose history this mount no longer holds
//	         whole: the pushes of its repo wait on, and are written out for the person (storage_left.go)
//	later    a full disk, a system short of memory or open files, a git command its time bound or the system ended, and
//	         any other failure of git while the branch's history is whole here, say nothing of the branch, nor does a
//	         mount its record names that this start has not opened: the next pass goes on from there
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
	// each branch's pushes that were accepted, in their order
	accepted := map[string][]*evsQueueGit{}
	for _, record := range records {
		if err := self.receiver.settleReserved(ctx, record); err != nil {
			return err
		}
		if !slices.ContainsFunc(branches, func(branch []byte) bool { return bytes.Equal(branch, record.RefName) }) {
			branches = append(branches, record.RefName)
		}
		if record.Git.Accepted {
			accepted[string(record.RefName)] = append(accepted[string(record.RefName)], record.Git)
		}
	}
	// main first: what the others share with it is then there
	if i := slices.IndexFunc(branches, func(branch []byte) bool { return bytes.Equal(branch, EvsMainRefName) }); 0 < i {
		branches = slices.Insert(slices.Delete(branches, i, i+1), 0, EvsMainRefName)
	}
	comes := []*evsLeftBranch{}
	for _, branch := range branches {
		left, err := self.leftBranch(ctx, branch, accepted[string(branch)])
		if errors.Is(err, errEvsQueueGitStays) {
			if abandonErr := self.abandonImport(ctx, to, left); abandonErr != nil {
				return errors.Join(err, abandonErr)
			}
		}
		if err != nil {
			return err
		}
		if left.tip == nil {
			continue
		}
		has, err := to.gitTipStands(ctx, branch, *left.tip)
		if err != nil {
			return err
		}
		if !has {
			comes = append(comes, left)
		} else if err := self.abandonImport(ctx, to, left); err != nil {
			return err
		}
	}
	if 0 < len(comes) {
		fetch, err := to.fetchLeft(ctx, self.BareDir, comes)
		if err != nil {
			return err
		}
		for _, branch := range comes {
			var fetchErr error
			if bytes.Equal(fetch.failed, branch.refName) {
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
func (self *EvsRepo) fetchLeft(ctx context.Context, dir string, branches []*evsLeftBranch) (*evsLeftFetch, error) {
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

// Fetches branches one after the other until one fails, and tells its waiters and wake that it is done.
func (self *evsLeftFetch) run(ctx context.Context, dir string, branches []*evsLeftBranch) {
	for _, branch := range branches {
		name := EvsGitRefOfName(branch.refName)
		if err := self.mount.fetchPack(ctx, dir, "+"+branch.source+":"+evsLocalLeftRefPrefix+strings.TrimPrefix(name, "refs/")); err != nil {
			self.failed, self.err = branch.refName, err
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

// Imports one branch, once its fetch brought it over or failed with fetchErr.
func (self *EvsLocalRepo) carryBranch(ctx context.Context, to *EvsRepo, branch *evsLeftBranch, fetchErr error) error {
	err := fetchErr
	if err == nil {
		args := &EvsImportArgs{Dir: self.BareDir, Ref: branch.source, Target: branch.refName}
		if self.Dir != "" {
			args.LfsDirs = []string{self.Dir}
		}
		_, err = to.Import(ctx, args)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	stays := errors.Is(err, ErrEvsImportRefused) || errors.Is(err, ErrEvsImportStepBound) || errors.Is(err, ErrEvsLfsObjectsMissing) ||
		errors.Is(err, ErrEvsFileTooLarge)
	if !stays && evsGitRefused(err) {
		damaged, checkErr := self.damaged(ctx, EvsGitRefOfName(branch.refName), *branch.tip)
		if checkErr != nil {
			return errors.Join(err, checkErr)
		}
		stays = damaged
	}
	if stays {
		if abandonErr := self.abandonImport(ctx, to, branch); abandonErr != nil {
			return errors.Join(err, abandonErr)
		}
		return fmt.Errorf("%w: %w", errEvsQueueGitStays, err)
	}
	return err
}

// One branch of a store left on its way.
type evsLeftBranch struct {
	refName []byte
	// what to fetch it by, its ref or the last push's own commit, and its tip, nil for a branch that is no more
	source string
	tip    *EvsGitOid
}

// The branch refName as pushes, those of it that were accepted in their order, left it. The queue's record of a push is
// durable and git's ref may not be (hardenGit), so a power failure can leave the branch gone, or where it stood before.
// The branch is answered beside errEvsQueueGitStays too.
func (self *EvsLocalRepo) leftBranch(ctx context.Context, refName []byte, pushes []*evsQueueGit) (*evsLeftBranch, error) {
	name := EvsGitRefOfName(refName)
	branch := &evsLeftBranch{refName: refName, source: name}
	tip, err := self.localRef(ctx, name)
	if err != nil {
		return nil, err
	}
	if branch.tip = tip; len(pushes) == 0 {
		return branch, nil
	}
	pushed, err := evsOidOfText(pushes[len(pushes)-1].New)
	if err != nil {
		return nil, err
	}
	if evsOidEqual(tip, pushed) {
		return branch, nil
	}
	// one of them took the branch on from here, to a commit that need not descend from this one, or deleted it
	before := slices.ContainsFunc(pushes, func(push *evsQueueGit) bool { return push.Old == evsOidText(tip) })
	if pushed == nil {
		if before {
			branch.tip = nil
		}
		return branch, nil
	}
	if tip != nil && !before {
		// a history that does not read is judged once its fetch failed
		on, err := self.wentOnFrom(ctx, *pushed, *tip)
		if err != nil && !evsGitRefused(err) {
			return nil, err
		}
		if on {
			return branch, nil
		}
		behind, err := self.reachedBy(ctx, *tip, []EvsGitOid{*pushed})
		if err != nil && !evsGitRefused(err) {
			return nil, err
		}
		if err == nil && !behind {
			return branch, fmt.Errorf("%w: the branch went another way than its last push", errEvsQueueGitStays)
		}
	}
	branch.source, branch.tip = pushed.String(), pushed
	return branch, nil
}

// Ends the import of branch where one is begun: what it had begun goes, and what it brought stays as the branch it is.
func (self *EvsLocalRepo) abandonImport(ctx context.Context, to *EvsRepo, branch *evsLeftBranch) error {
	_, err := to.Import(ctx, &EvsImportArgs{Dir: self.BareDir, Ref: branch.source, Target: branch.refName, Abandon: true})
	if errors.Is(err, ErrEvsImportRefused) {
		// none is begun
		return nil
	}
	return err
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
		// a disk that failed a read for a moment, or what fsck alone finds, and finds again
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
		// git 2.54 crashes past a broken file of a pack that it streams for its size
		FailsOn: []string{"error: "},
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
		// of a file so large that git streams it (core.bigFileThreshold) git says no more, and goes on as if it read, or
		// crashes, as 2.54 does
		FailsOn: []string{"hash mismatch"},
	})
	if evsGitRefused(err) {
		return false, nil
	}
	return err == nil, err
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
	state, err := evsGitRefNow(ctx, sync, refId)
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

// Beside a push's pin, the ref that a bundle is made by where its own are gone.
const evsLocalBundledRefSuffix = "-bundled"

// One branch's or kept push's place in a bundle.
type evsBundledRef struct {
	refName []byte
	// the ref git bundles it by, and its tip
	name string
	tip  EvsGitOid
	// it was made for the bundle, and goes with it
	made bool
	// why it is not in the bundle, nil where it is
	unread error
}

// Writes what records push into a git bundle at path, which any git clones or fetches from; nil where no mount holds it.
// git bundles a broken object as it lies, and nobody could clone that, so a branch that does not read whole stays out,
// and the others go in, with each push to it that reads whole itself.
func (self *EvsMounts) bundleGit(ctx context.Context, path string, records []*evsQueueRecord) (*storageLeftBundle, error) {
	mount, ok := self.Get(records[0].RepoId)
	if !ok {
		return nil, nil
	}
	// a gc takes packs away while git reads them
	release, err := mount.locks.LockUpkeepShared(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	made := []string{}
	defer func() {
		if 0 < len(made) {
			_ = mount.updateRefs(context.WithoutCancel(ctx), made)
		}
	}()
	find := func(record *evsQueueRecord, names ...string) (*evsBundledRef, error) {
		ref, err := mount.bundledRef(ctx, record, names)
		if ref != nil && ref.made && !slices.Contains(made, "delete "+ref.name) {
			made = append(made, "delete "+ref.name)
		}
		return ref, err
	}
	judge := func(ref *evsBundledRef) error {
		damaged, err := mount.damagedWithLock(ctx, ref.name, ref.tip)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if ref.unread = err; damaged {
			ref.unread = errors.New("its history does not read whole on this device")
		}
		return nil
	}
	refs, ofRecord, tips := []*evsBundledRef{}, make([]*evsBundledRef, len(records)), []EvsGitOid{}
	for i, record := range records {
		if record.Git.New == "" {
			// it deleted what it named
			continue
		}
		names := []string{EvsGitRefOfName(record.RefName), evsGitQueuePin(record.QueueId)}
		if record.Aside != nil {
			// what an import took, at the ref that keeps it (evs_local_imported.go)
			names = []string{evsLocalKeptRef(record.Aside.MigrationId, record.Git.RefId)}
		}
		ref, err := find(record, names...)
		if err != nil {
			return nil, err
		}
		if at := slices.IndexFunc(refs, func(each *evsBundledRef) bool { return ref.unread == nil && each.name == ref.name }); 0 <= at {
			ref = refs[at]
		} else if ref.unread == nil {
			refs, tips = append(refs, ref), append(tips, ref.tip)
		}
		ofRecord[i] = ref
	}
	if 0 < len(refs) {
		found, err := mount.fsck(ctx, tips...)
		if err != nil {
			return nil, err
		}
		if found != 0 {
			for _, ref := range refs {
				if err := judge(ref); err != nil {
					return nil, err
				}
			}
		}
	}
	for _, ref := range slices.Clone(refs) {
		if ref.unread == nil {
			continue
		}
		// what broke may have come with a later push
		open, own := []int{}, map[int]*evsBundledRef{}
		for i, record := range records {
			if ofRecord[i] != ref || record.Aside != nil {
				continue
			}
			pin, err := find(record, evsGitQueuePin(record.QueueId))
			if err != nil {
				return nil, err
			}
			if pin.unread == nil && pin.tip != ref.tip {
				open, own[i] = append(open, i), pin
			}
		}
		for 0 < len(open) {
			// each judgment reads a whole history, so the middle push is asked for: one that reads whole answers for all it
			// went on from, and one that does not for all that went on from it
			judged := own[open[len(open)/2]]
			if err := judge(judged); err != nil {
				return nil, err
			}
			if judged.unread == nil {
				refs = append(refs, judged)
			}
			rest := []int{}
			for _, i := range open {
				from, to := own[i].tip, judged.tip
				if judged.unread != nil {
					from, to = to, from
				}
				answered := own[i] == judged
				if !answered {
					// a history that git cannot walk is judged by itself
					if answered, err = mount.wentOnFrom(ctx, from, to); err != nil && !evsGitRefused(err) {
						return nil, err
					}
				}
				if !answered {
					rest = append(rest, i)
				} else if judged.unread == nil {
					ofRecord[i] = judged
				}
			}
			open = rest
		}
	}
	args := []string{"bundle", "create", "--progress", path}
	for _, ref := range refs {
		if ref.unread == nil {
			args = append(args, ref.name)
		}
	}
	bundle := &storageLeftBundle{Unread: make([]error, len(records)), Refs: make([]string, len(records))}
	for i, ref := range ofRecord {
		if ref == nil {
			continue
		}
		if bundle.Unread[i] = ref.unread; ref.unread == nil {
			bundle.Refs[i] = ref.name
		}
	}
	if len(args) == 4 {
		return bundle, nil
	}
	// a large repository takes as long as it takes, while git says that it moves
	if _, err := mount.git.RunWith(ctx, &EvsGitRunArgs{Dir: mount.BareDir, Args: args, SilentTimeout: mount.git.settings.GitFetchSilentMaxTimeout}); err != nil {
		return nil, err
	}
	named := map[string]bool{}
	for _, ref := range refs {
		if ref.unread != nil {
			continue
		}
		for _, file := range mount.bundledLfs(ctx, self.client.settings, ref) {
			// a push that a later one took off its branch mostly has the same files
			if key := string(file.RefName) + "\x00" + file.Path + "\x00" + file.Err.Error(); !named[key] {
				named[key] = true
				bundle.Lfs = append(bundle.Lfs, file)
			}
		}
	}
	return bundle, ctx.Err()
}

// What git bundles the push of record by: the first of the refs names that stands at the push or past it. The branch does
// mostly, and the push's pin where a later push took it off the branch. A power failure can have taken both back and left
// the commit, which a ref made for the bundle holds then: git writes over no ref that it finds emptied.
func (self *EvsLocalRepo) bundledRef(ctx context.Context, record *evsQueueRecord, names []string) (*evsBundledRef, error) {
	pushed, err := evsOidOfText(record.Git.New)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		tip, err := self.localRef(ctx, name)
		if err != nil {
			return nil, err
		}
		if tip == nil {
			continue
		}
		on := *tip == *pushed
		if !on {
			// a history that does not read is judged with its tip
			if on, err = self.wentOnFrom(ctx, *pushed, *tip); err != nil && !evsGitRefused(err) {
				return nil, err
			}
		}
		if on {
			return &evsBundledRef{refName: record.RefName, name: name, tip: *tip}, nil
		}
	}
	out, err := self.git.RunWith(ctx, &EvsGitRunArgs{Dir: self.BareDir, Args: []string{"cat-file", "--batch-check"}, Input: strings.NewReader(pushed.String() + "\n")})
	if err != nil && !evsGitRefused(err) {
		return nil, err
	}
	// a commit, or the object of a tag that has words of its own
	if !bytes.HasPrefix(out, []byte(pushed.String()+" "+evsGitCommitKind+" ")) && !bytes.HasPrefix(out, []byte(pushed.String()+" "+evsGitTagKind+" ")) {
		return &evsBundledRef{refName: record.RefName, unread: errors.New("no branch of this device's mount holds its commits")}, nil
	}
	name := evsGitQueuePin(record.QueueId) + evsLocalBundledRefSuffix
	if err := self.updateRefs(ctx, []string{"update " + name + " " + pushed.String()}); err != nil {
		return &evsBundledRef{refName: record.RefName, unread: err}, nil
	}
	return &evsBundledRef{refName: record.RefName, name: name, tip: *pushed, made: true}, nil
}

// The files of ref's tip that a bundle has the pointers of alone, each with where its content is.
func (self *EvsLocalRepo) bundledLfs(ctx context.Context, settings *EvsSettings, ref *evsBundledRef) []*storageLeftBundleLfs {
	required, err := EvsLfsRequired(ctx, &EvsLfsGitRepo{Git: self.git, Dir: self.BareDir, Settings: settings}, ref.tip)
	if err != nil {
		return []*storageLeftBundleLfs{{RefName: ref.refName, Err: fmt.Errorf("which of its files are git-lfs objects, of which the bundle has the pointers alone, is not known: %w", err)}}
	}
	objectsDirs, elsewhere := []string{}, "this device does not hold its content"
	if 0 < len(required) && self.Dir != "" {
		if objectsDirs, err = evsLfsObjectsDirs(ctx, self.git, self.Dir); err != nil {
			elsewhere = "whether this device holds its content is not known"
		}
	}
	files := []*storageLeftBundleLfs{}
	for _, requirement := range required {
		text := requirement.Oid.String()
		where := elsewhere
		if slices.ContainsFunc(objectsDirs, func(objectsDir string) bool {
			stat, err := os.Stat(filepath.Join(objectsDir, text[0:2], text[2:4], text))
			return err == nil && stat.Size() == requirement.Size
		}) {
			where = "git-lfs keeps its content with the checkout at " + self.Dir
		}
		files = append(files, &storageLeftBundleLfs{RefName: ref.refName, Path: requirement.Path, Err: errors.New("the bundle has its git-lfs pointer alone: " + where)})
	}
	return files
}
