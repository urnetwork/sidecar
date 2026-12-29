//go:build !ios_extension && !sidecar_http

// Finish, Drop and Restore of work that an agent of this device left in its own folder (DESIGN-COMPUTE §36.12's work,
// §36.13's who). No session of another harness ever opens there, and it is no folder the person adds, so the device's own
// Harness does all three, in every app. A Finish merges as one of an enclave's branch does (thread_finish_container.go):
//
//	where      the folder by its name, in the place this device keeps its agents' folders in now, which iOS moves
//	reads      the clone itself, by the reader a Drop has (thread_drop_snapshot.go)
//	commits    what the person saw uncommitted, on the branch, by the bundled Git under this device's client
//	publishes  the merge alone, with the branch's own commits: the branch is not pushed
//	untrusted  as the run's own push would be: where the run that left the work is tainted, or untrusted data came into
//	           the clone or into the branch it is merged into. No standing approval covers it
//	refused    as there. So is a clone of an outside host and a repository that has no origin at all, where a merge would
//	           publish nothing: the agent that left the branch merges it there, at a word of the person's
package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The bundled Git did not commit the work in an agent's folder.
var errThreadAgentFolderGit = errors.New("the work in the agent's folder could not be committed")

// The folder of one of this device's own agents, as a thread's repository lies in it.
type threadAgentFolder struct {
	threads  *harnessThreads
	settings *ThreadSettings
	// The folder as the thread names it, as this device keeps it now, and with every link on its way resolved.
	filed string
	host  string
	root  string
	// The repository's place in the folder, which is all of it that a person reads.
	place string
}

// Whether name is one the Harness gives an agent's folder.
func threadAgentFolderName(name string) bool {
	random, ok := strings.CutPrefix(name, harnessWorkspacePrefix)
	if !ok || random != strings.ToLower(random) {
		return false
	}
	decoded, err := hex.DecodeString(random)
	return err == nil && len(decoded) == harnessWorkspaceNameByteCount
}

// The folder of one of this device's agents that holds t's work, nil where t is any other work or the folder is gone.
func (self *harnessThreads) agentFolder(t *Thread) *threadAgentFolder {
	if t == nil || !threadLocalWork(t) || t.Source.Kind != ThreadSourceRun || t.Source.RunId == nil {
		return nil
	}
	parent := self.harness.workspacesFolder()
	if parent == "" {
		return nil
	}
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil
	}
	repository := filepath.Clean(t.Where.Repository)
	above := []string{repository}
	for next := filepath.Dir(repository); next != above[len(above)-1]; next = filepath.Dir(next) {
		above = append(above, next)
	}
	// the outermost first, since an agent names the folders in its own
	for _, filed := range slices.Backward(above) {
		name := filepath.Base(filed)
		if !threadAgentFolderName(name) {
			continue
		}
		root := filepath.Join(resolved, name)
		if info, err := os.Lstat(root); err != nil || !info.IsDir() {
			continue
		}
		within, err := filepath.Rel(filed, repository)
		if err != nil {
			return nil
		}
		return &threadAgentFolder{threads: self, settings: self.store.Settings(), filed: filed, host: filepath.Join(parent, name), root: root, place: filepath.ToSlash(within)}
	}
	return nil
}

// name, a place in the folder from, by the same place in the folder to.
func threadFolderMoved(name string, from string, to string) (string, error) {
	within, err := filepath.Rel(from, name)
	if err != nil || !filepath.IsLocal(within) {
		return "", ErrThreadFolderRefused
	}
	return filepath.Join(to, within), nil
}

// t with its repository and its worktree where they are on the disk.
func (self *threadAgentFolder) thread(t *Thread) (*Thread, error) {
	held := (&ThreadVersion{Thread: t}).clone().Thread
	for _, name := range []*string{&held.Where.Repository, &held.Where.Worktree} {
		if *name == "" {
			continue
		}
		moved, err := threadFolderMoved(filepath.Clean(*name), self.filed, self.root)
		if err != nil {
			return nil, err
		}
		*name = moved
	}
	return held, nil
}

// snapshot with its places in to's folder and not in from's. Its reader has held them to the folder.
func threadSnapshotMoved(snapshot *threadDropSnapshot, from string, to string) (*threadDropSnapshot, error) {
	var outside error
	moved := snapshot.at(func(name string) string {
		held, err := threadFolderMoved(name, from, to)
		outside = errors.Join(outside, err)
		return held
	})
	return moved, outside
}

// The reader and writer of the folder's repositories, which leaves the folder by no path or link.
func (self *threadAgentFolder) local(reads bool) *threadDropLocal {
	return &threadDropLocal{settings: self.settings, container: filepath.Dir(self.root), reads: reads}
}

// The inventory of t's work as the thread names its places, for a Drop, or for a Finish where reads.
func (self *threadAgentFolder) snapshot(ctx context.Context, t *Thread, reads bool) (*threadDropSnapshot, error) {
	held, err := self.thread(t)
	if err != nil {
		return nil, err
	}
	snapshot, err := self.local(reads).inspect(ctx, held)
	if err != nil {
		return nil, err
	}
	return threadSnapshotMoved(snapshot, self.root, self.filed)
}

// Calls act with t and snapshot where they are on the disk.
func (self *threadAgentFolder) onDisk(t *Thread, snapshot *threadDropSnapshot, act func(held *Thread, snapshot *threadDropSnapshot) error) error {
	held, err := self.thread(t)
	if err != nil {
		return err
	}
	moved, err := threadSnapshotMoved(snapshot, self.filed, self.root)
	if err != nil {
		return err
	}
	return act(held, moved)
}

// See threadDropFiles.
func (self *threadAgentFolder) inspect(ctx context.Context, t *Thread) (*threadDropSnapshot, error) {
	return self.snapshot(ctx, t, false)
}

// See threadDropFiles.
func (self *threadAgentFolder) remove(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error {
	return self.onDisk(t, snapshot, func(held *Thread, snapshot *threadDropSnapshot) error {
		return self.local(false).remove(ctx, held, snapshot)
	})
}

// See threadDropFiles.
func (self *threadAgentFolder) restorable(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error {
	return self.onDisk(t, snapshot, func(held *Thread, snapshot *threadDropSnapshot) error {
		return self.local(false).restorable(ctx, held, snapshot)
	})
}

// See threadDropFiles.
func (self *threadAgentFolder) restore(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error {
	return self.onDisk(t, snapshot, func(held *Thread, snapshot *threadDropSnapshot) error {
		return self.local(false).restore(ctx, held, snapshot)
	})
}

// See threadDropFiles.
func (self *threadAgentFolder) settle(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) (bool, error) {
	whole := false
	err := self.onDisk(t, snapshot, func(held *Thread, snapshot *threadDropSnapshot) (err error) {
		whole, err = self.local(false).settle(ctx, held, snapshot)
		return err
	})
	return whole, err
}

// This device's own files for a Drop: an agent's folder where the work is in one, else what the person added or opened a
// session in, or EVS.
type threadDropFolders struct {
	threadDropFiles
	agent func(t *Thread) *threadAgentFolder
}

// The files t's work is among.
func (self *threadDropFolders) of(t *Thread) threadDropFiles {
	if t.What != ThreadWhatWorkspace {
		if folder := self.agent(t); folder != nil {
			return folder
		}
	}
	return self.threadDropFiles
}

// See threadDropFiles.
func (self *threadDropFolders) inspect(ctx context.Context, t *Thread) (*threadDropSnapshot, error) {
	return self.of(t).inspect(ctx, t)
}

// See threadDropFiles.
func (self *threadDropFolders) remove(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error {
	return self.of(t).remove(ctx, t, snapshot)
}

// See threadDropFiles.
func (self *threadDropFolders) restorable(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error {
	return self.of(t).restorable(ctx, t, snapshot)
}

// See threadDropFiles.
func (self *threadDropFolders) restore(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) error {
	return self.of(t).restore(ctx, t, snapshot)
}

// See threadDropFiles.
func (self *threadDropFolders) settle(ctx context.Context, t *Thread, snapshot *threadDropSnapshot) (bool, error) {
	return self.of(t).settle(ctx, t, snapshot)
}

// Resolves the origin a clone in an agent's folder names: the live client of this member's device.
type threadFolderAccess func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, Id, error)

// One branch of a clone in an agent's folder.
type threadFolderBranch struct {
	threadBranchFound
	folder *threadAgentFolder
	access threadFolderAccess
}

// A runner for one approved item.
func newThreadFolderFinish(folder *threadAgentFolder, access threadFolderAccess) *threadMemberFinish {
	branch := &threadFolderBranch{folder: folder, access: access}
	return &threadMemberFinish{settings: folder.settings, held: branch, access: func(ctx context.Context, _ *ThreadVersion) (*GitEvsArgs, Id, error) {
		remote, err := ParseGitRemoteUrl(branch.remote)
		if err != nil {
			return nil, Id{}, err
		}
		return access(ctx, remote)
	}}
}

// The work of t as the folder has it, with the digest that names it.
func (self *threadFolderBranch) found(ctx context.Context, t *Thread) (*threadDropSnapshot, string, error) {
	snapshot, err := self.folder.snapshot(ctx, t, true)
	if err != nil {
		return nil, "", err
	}
	content, err := json.Marshal(snapshot)
	if err != nil {
		return nil, "", err
	}
	return snapshot, threadContainerDigest(content), nil
}

// See threadHeldBranch.
func (self *threadFolderBranch) read(ctx context.Context, v *ThreadVersion, settings *ThreadSettings) (*threadMemberMerge, error) {
	t := v.Thread
	if err := threadBranchMergeable(t); err != nil {
		return nil, err
	}
	held, err := self.folder.thread(t)
	if err != nil {
		return nil, err
	}
	snapshot, digest, err := self.found(ctx, t)
	if err != nil {
		return nil, err
	}
	origin, err := threadContainerOrigin(held.Where.Repository, settings.Scan)
	if err != nil {
		return nil, err
	}
	address, err := ParseGitRemoteUrl(origin)
	if err != nil {
		return nil, errThreadContainerRemote
	}
	args, client, err := self.access(ctx, address)
	if err != nil || args == nil || args.Evs == nil || client == (Id{}) {
		return nil, errThreadContainerRemote
	}
	untrusted, err := self.folder.untrusted(held.Where.Repository)
	if err != nil {
		return nil, err
	}
	reading := *args
	reading.Taint = func(context.Context) error {
		untrusted = true
		return nil
	}
	self.remote, self.inventory = origin, digest
	merge, err := self.merge(ctx, t, settings, snapshot, &reading, address, client)
	if err != nil {
		return nil, err
	}
	merge.untrusted = untrusted || v.Flagged
	return merge, nil
}

// Whether untrusted data came into the clone at repository, as the agent's own Git marks it.
func (self *threadAgentFolder) untrusted(repository string) (bool, error) {
	files, closeFiles, err := NewGitOsFileSystem(repository, nil)
	if err != nil {
		return false, err
	}
	return gitWorktreeUntrusted(files), closeFiles()
}

// See threadHeldBranch.
func (self *threadFolderBranch) describe(step *ThreadFinishStep) {
	self.threadBranchFound.describe(step)
	step.Checks = []string{"Hold the branch to its commit id and the default branch to its signed tip, and parse each changed file supported by the local Harness. No test is run"}
}

// Commits what the person saw, and holds the branch to what they approved: the tip, or one commit of the approved tree on
// it. The merge takes the branch's commits along.
func (self *threadFolderBranch) publish(ctx context.Context, v *ThreadVersion, merge *threadMemberMerge) error {
	t := v.Thread
	if len(self.commit) != 0 {
		// a file that changes from here on can reach this branch, as anything the agent commits can, and nothing past it
		if _, digest, err := self.found(ctx, t); err != nil || digest != self.inventory {
			return errors.Join(err, ErrThreadReviewChanged)
		}
		for _, args := range [][]string{{"add", "-A"}, {"commit", "-m", "Finish " + t.Where.Branch}} {
			if err := self.git(ctx, t, merge, args); err != nil {
				return err
			}
		}
	}
	held, err := self.folder.thread(t)
	if err != nil {
		return err
	}
	view, err := openThreadGitFileSystem(held.Where.Repository, self.folder.settings.Scan)
	if err != nil {
		return err
	}
	defer view.Close()
	clone := newThreadMergeRepository(view, self.folder.settings.ArchiveByteCount)
	tip, err := clone.refs.Read(GitBranchPrefix + t.Where.Branch)
	if err != nil || tip == nil {
		return errors.Join(err, ErrThreadReviewChanged)
	}
	if len(self.commit) == 0 {
		if *tip != *t.Where.Oid {
			return ErrThreadReviewChanged
		}
		return nil
	}
	kind, content, err := clone.objects.ReadGitObject(ctx, *tip)
	if err != nil {
		return err
	}
	if copied, err := merge.git.objects.WriteGitObject(kind, content); err != nil || copied != *tip {
		return errors.Join(err, ErrThreadReviewChanged)
	}
	commit, err := merge.git.objects.ReadCommit(ctx, *tip)
	if err != nil || commit.TreeOid != self.working || !slices.Equal(commit.ParentOids, []EvsGitOid{*t.Where.Oid}) {
		return errors.Join(err, ErrThreadReviewChanged)
	}
	merge.branch = &EvsGitReplayState{Name: []byte(t.Where.Branch), Tip: tip}
	return nil
}

// Runs one command of the bundled Git over t's clone, which may borrow this device's store of its repository.
func (self *threadFolderBranch) git(ctx context.Context, t *Thread, merge *threadMemberMerge, args []string) error {
	// the clone knows itself by the place its agent opened it at
	directory, err := threadFolderMoved(filepath.Clean(t.Where.Repository), self.folder.filed, self.folder.host)
	if err != nil {
		return err
	}
	files, closeFiles, err := NewGitOsFileSystem(directory, nil)
	if err != nil {
		return err
	}
	defer closeFiles()
	result := GitRun(ctx, &GitRunArgs{FileSystem: files, Dir: self.folder.place, Settings: self.folder.settings.Scan.Git, Args: args,
		Committer: &GitCommitter{ClientId: merge.client, Name: "Harness"}, RunTainted: merge.untrusted,
		Connect: func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
			args, _, err := self.access(ctx, remote)
			if err != nil {
				return nil, err
			}
			connected := *args
			connected.Directory, connected.Temporary = directory, true
			connected.Taint = func(context.Context) error { return gitMarkUntrusted(files) }
			return &connected, nil
		}})
	if result.ExitCode != 0 {
		return fmt.Errorf("%w: %s", errThreadAgentFolderGit, threadTextCut(result.Stderr, self.folder.settings.WhyMaxCharCount))
	}
	return nil
}

// Looks at the clone again, so the threads of other work the merge holds are as they stand now and not as the run left
// them. It may fail: the merge is published, and the agent's next end check looks too.
func (self *threadFolderBranch) settle(ctx context.Context, v *ThreadVersion, settings *ThreadSettings) {
	ctx, cancel := context.WithTimeout(ctx, settings.ContainerSettleTimeout)
	defer cancel()
	self.folder.lookWith(ctx, v.Thread, self.access)
}

// Files how t's repository stands, as the run's end check would.
func (self *threadAgentFolder) look(ctx context.Context, t *Thread) error {
	return self.lookWith(ctx, t, self.threads.folderAccess)
}

// See look. access reads what the default branch holds in EVS.
func (self *threadAgentFolder) lookWith(ctx context.Context, t *Thread, access threadFolderAccess) error {
	if self.filed != self.host {
		// the next end check files the work where it is now
		return ErrThreadFolderRefused
	}
	return self.threads.harness.lookThreadWork(ctx, t, func(store *ThreadStore, versions []*ThreadVersion, device Id) (*ThreadScanResult, error) {
		tips := []EvsGitOid{}
		for _, version := range versions {
			known := version.Thread
			if known.State.Counted() && known.Where.Oid != nil && !threadElsewhere(version, device) &&
				threadRepositoryKey(known.Where.Repository) == threadRepositoryKey(t.Where.Repository) {
				tips = append(tips, *known.Where.Oid)
			}
		}
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: t.Where.Repository, Tips: tips, Settings: self.settings,
			Reader: threadRepositoryReader(self.threads.store), Words: threadScanWords(self.threads.store, t.Source.RunId),
			Evs: func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
				args, _, err := access(ctx, remote)
				if err != nil {
					return nil, err
				}
				reading := *args
				// what it reads is compared by its commits' ids alone
				reading.Taint = func(context.Context) error { return nil }
				return &reading, nil
			}})
		if err == nil && scan.Unverified != nil {
			err = scan.Unverified
		}
		return scan, err
	})
}

// Why a Finish of work in this folder can't start now, in the person's words, with what an app says and what it asks for;
// "" where err is another's to say.
func (self *threadAgentFolder) finishBlocked(err error) (need string, by ThreadBlock, why string) {
	place := HarnessSanitizeLine(self.place)
	switch {
	case errors.Is(err, errThreadContainerBranch):
		return "", ThreadBlock{Id: ThreadBlockedNeedsBranch, Text: place}, threadNeedsBranch(place)
	case errors.Is(err, errThreadContainerPull):
		return "practice", ThreadBlock{Id: ThreadBlockedPractice}, fmt.Sprintf("A repository in EVS takes no pull request. Merge this into %s instead", EvsMainRefName)
	case errors.Is(err, errThreadContainerRemote):
		return "", ThreadBlock{Id: ThreadBlockedAgentFolder, Text: place}, fmt.Sprintf("%s isn't in your network's storage. Ask the agent that left this to merge it there", place)
	}
	return "", ThreadBlock{}, ""
}
