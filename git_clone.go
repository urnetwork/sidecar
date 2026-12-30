//go:build !ios_extension && !sidecar_http

// Clone (DESIGN-COMPUTE §13.4's clone row, §13.5's `clone ur://<net>/<repo> [dir] [--branch b] [--sparse <prefix>]`;
// GIT-M13-02): a new repository in an empty worktree, its one remote the URL, its branch's history fetched from evs
// through the replayer, the branch made locally with origin's as its upstream, and its tree checked out, every path or
// only those under the sparse prefix.
//
//	refusals  a remote that is not ur:// (Q-GIT-2), a worktree that holds anything, and a bad branch name are refused
//	          before anything is written
//	taint     the fetch taints the run before its first object where a push it takes is untrusted (git_fetch.go), so
//	          the checkout's first byte always follows the taint
//	sparse    with a prefix, every blob is deferred to the promisor and only the prefix's are fetched, by the checkout;
//	          the worktree is lazy from then on (git_sparse.go)
//	lazy      so is a clone of every path where GitSettings.CloneLazy says so, as on a phone: the checkout fetches what
//	          it writes, and history's contents are fetched when first read. A repo the person keeps offline is
//	          fetched whole (DESIGN-COMPUTE §52.2, Q-JJ-8)
//	empty     a branch evs does not hold yet leaves HEAD on it, unborn, as stock git clones an empty repository
//	failure   a clone that fails removes what it made, as stock git's does, but never a taint it took. A full disk is
//	          said in the same words on every system (gitNothingAdded)
//	at once   agents that share a workspace can ask for one directory at the same time: the first clone has it to itself
//	          until it ends, and any other is refused as by a directory that holds something (gitClaimClone)

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sync"
)

// A clone's target that holds something already.
var ErrGitCloneTargetNotEmpty = errors.New("git: the clone's directory is not empty")

// One that another clone is at work in.
var errGitCloneBusy = fmt.Errorf("%w: another clone is at work in it", ErrGitCloneTargetNotEmpty)

// What a clone made, or what it found in its place, for whoever tells of it beside git's own words (git_clone_note.go).
type gitCloned struct {
	// The remote's address.
	url    string
	branch string
	// The files that it checked out.
	names []string
	// The branch has a commit.
	isBorn bool
	// Nothing was cloned, since the folder holds something.
	isTaken bool
	// It holds what another clone is at work on.
	isBusy bool
}

// What a clone made, with the files of its checkout.
func gitClonedOf(repository *GitRepository, clone *GitCloneResult) *gitCloned {
	cloned := &gitCloned{url: repository.Remote(), branch: clone.Branch, isBorn: clone.Tip != nil}
	if clone.Checkout != nil && clone.Checkout.Index != nil {
		for _, entry := range clone.Checkout.Index.Entries {
			if !entry.Unwritten {
				cloned.names = append(cloned.names, entry.Path)
			}
		}
	}
	return cloned
}

// The directories that clones of this process are at work in, by their absolute paths. No other process works in an
// agent's workspace (harness_workspace_folder.go).
var gitCloneDirectories = struct {
	stateLock sync.Mutex
	held      map[string]bool
}{held: map[string]bool{}}

// Takes directory for one clone, until the answered function is called: false while another is at work there. A worktree
// with no directory on this host, "", is nobody else's.
func gitClaimClone(directory string) (func(), bool) {
	if directory == "" {
		return func() {}, true
	}
	gitCloneDirectories.stateLock.Lock()
	defer gitCloneDirectories.stateLock.Unlock()
	if gitCloneDirectories.held[directory] {
		return nil, false
	}
	gitCloneDirectories.held[directory] = true
	return func() {
		gitCloneDirectories.stateLock.Lock()
		defer gitCloneDirectories.stateLock.Unlock()
		delete(gitCloneDirectories.held, directory)
	}, true
}

// What a clone is asked to do.
type GitCloneArgs struct {
	// The remote, ur://<net>/<repo>.
	Url string
	// The new worktree's file system, its root empty.
	FileSystem GitFileSystem
	Settings   *GitSettings
	// The branch to clone, main when empty.
	Branch string
	// The sparse prefix, "" for every path.
	Sparse string
	// The remote's network's evs client, the run's taint and the provenance judge.
	Evs *GitEvsArgs
	// How the remote is reached where it is a repository on an outside host (git_host_remote.go); Url is then its
	// address, and Evs is not used.
	Host *GitHostRemoteArgs
}

// What a clone did.
type GitCloneResult struct {
	Branch string
	// The branch's tip, nil for a branch evs does not hold yet.
	Tip      *EvsGitOid
	Fetch    *GitFetchResult
	Checkout *GitCheckoutResult
}

// Clones args.Url into args.FileSystem: see the file header.
func GitClone(ctx context.Context, args *GitCloneArgs) (*GitRepository, *GitCloneResult, error) {
	url, directory := args.Url, ""
	if args.Host == nil {
		remote, err := ParseGitRemoteUrl(args.Url)
		if err != nil {
			return nil, nil, err
		}
		if args.Evs == nil || args.Evs.Evs == nil {
			return nil, nil, ErrGitNotConnected
		}
		url, directory = remote.String(), args.Evs.Directory
	} else if !gitHostRemote(url) {
		return nil, nil, ErrGitNotConnected
	} else {
		directory = args.Host.directory
	}
	branch := args.Branch
	if branch == "" {
		branch = string(EvsMainRefName)
	}
	if err := GitCheckRefName(GitBranchPrefix + branch); err != nil {
		return nil, nil, err
	}
	release, claimed := gitClaimClone(directory)
	if !claimed {
		return nil, nil, errGitCloneBusy
	}
	defer release()
	entries, err := args.FileSystem.ReadDir(".")
	if err != nil {
		return nil, nil, err
	}
	if 0 < len(entries) {
		if args.Host == nil || len(entries) != 1 || entries[0].Name() != ".git" || !gitCloneCut(args.FileSystem, args.Settings, url) {
			return nil, nil, ErrGitCloneTargetNotEmpty
		}
		gitRemoveAll(args.FileSystem, ".")
	}
	repository, err := InitGitRepository(ctx, &GitInitArgs{
		FileSystem: args.FileSystem, Settings: args.Settings, Remote: url, Branch: branch, Sparse: args.Sparse,
	})
	if err != nil {
		gitRemoveAll(args.FileSystem, ".")
		return nil, nil, gitNothingAdded(err)
	}
	var result *GitCloneResult
	if args.Host != nil {
		result, err = repository.cloneHostInto(ctx, args.Branch, args.Host)
	} else {
		result, err = repository.cloneInto(ctx, branch, args.Evs)
	}
	if err != nil {
		repository.Close()
		gitRemoveAll(args.FileSystem, ".")
		return nil, nil, gitNothingAdded(err)
	}
	return repository, result, nil
}

// Whether a directory with a .git and nothing else is what a clone of url left when the app ended under it: no branch,
// no index, and no other remote, so nothing of anyone's is in it. What was fetched stands in the device's store.
func gitCloneCut(fileSystem GitFileSystem, settings *GitSettings, url string) bool {
	if settings == nil {
		settings = DefaultGitSettings()
	}
	if _, err := fileSystem.Lstat(gitIndexName); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if branches, err := newGitRefs(fileSystem, settings).List(GitBranchPrefix); err != nil || 0 < len(branches) {
		return false
	}
	content, err := gitReadFile(fileSystem, gitStateName, settings.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		// cut as it was made, before its config: any repository of stock git's has one
		_, err := fileSystem.Lstat(gitConfigName)
		return errors.Is(err, fs.ErrNotExist)
	}
	state := &gitRepositoryState{}
	return err == nil && json.Unmarshal(content, state) == nil && state.Remote == url
}

// The clone's steps once the repository stands.
func (self *GitRepository) cloneInto(ctx context.Context, branch string, evsArgs *GitEvsArgs) (*GitCloneResult, error) {
	if err := self.Connect(evsArgs); err != nil {
		return nil, err
	}
	if self.settings.CloneLazy && !self.state.Lazy {
		remote, err := ParseGitRemoteUrl(self.state.Remote)
		if err != nil {
			return nil, err
		}
		kept, err := evsArgs.Evs.CacheKeptOffline(remote.RepoId)
		if err != nil {
			return nil, err
		}
		if !kept {
			self.state.Lazy = true
			if err := self.saveState(); err != nil {
				return nil, err
			}
		}
	}
	fetched, err := self.Fetch(ctx, []string{branch})
	if err != nil {
		return nil, err
	}
	return self.cloneFetched(ctx, branch, fetched)
}

// The clone of a repository on an outside host: its own first branch where branch is "".
func (self *GitRepository) cloneHostInto(ctx context.Context, branch string, hostArgs *GitHostRemoteArgs) (*GitCloneResult, error) {
	if err := self.ConnectHost(hostArgs); err != nil {
		return nil, err
	}
	if self.settings.CloneLazy && !self.state.Lazy {
		self.state.Lazy = true
		if err := self.saveState(); err != nil {
			return nil, err
		}
	}
	branches := []string{}
	if branch != "" {
		branches = append(branches, branch)
	}
	fetched, err := self.Fetch(ctx, branches)
	if err != nil {
		return nil, err
	}
	if len(fetched.Refs) == 0 {
		// an empty repository whose host names no branch either: the one the worktree was made on
		branch = string(EvsMainRefName)
		return &GitCloneResult{Branch: branch, Fetch: fetched}, self.SetUpstream(branch, GitBranchPrefix+branch)
	}
	branch = fetched.Refs[0].Branch
	if err := self.refs.SetHead(&GitHead{Symbolic: GitBranchPrefix + branch}); err != nil {
		return nil, err
	}
	return self.cloneFetched(ctx, branch, fetched)
}

// The branch a clone fetched, made here with the remote's as its upstream, and checked out.
func (self *GitRepository) cloneFetched(ctx context.Context, branch string, fetched *GitFetchResult) (*GitCloneResult, error) {
	result := &GitCloneResult{Branch: branch, Fetch: fetched, Tip: fetched.Refs[0].Tip}
	if err := self.SetUpstream(branch, GitBranchPrefix+branch); err != nil {
		return nil, err
	}
	if result.Tip == nil {
		return result, nil
	}
	if err := self.refs.Update(GitBranchPrefix+branch, *result.Tip, nil); err != nil {
		return nil, err
	}
	commit, err := self.objects.ReadCommit(ctx, *result.Tip)
	if err != nil {
		return nil, err
	}
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return nil, err
	}
	checkout, err := self.worktree.Checkout(ctx, &GitCheckoutArgs{Tree: commit.TreeOid, SparsePrefix: self.state.Sparse}, &GitIndex{})
	if err != nil {
		lock.Abandon()
		return nil, err
	}
	if err := lock.Commit(checkout.Index); err != nil {
		return nil, err
	}
	result.Checkout = checkout
	return result, nil
}

// Removes name and everything under it, best effort: what a failed clone made.
func gitRemoveAll(fileSystem GitFileSystem, name string) {
	info, err := fileSystem.Lstat(name)
	if err != nil {
		return
	}
	if info.IsDir() {
		entries, err := fileSystem.ReadDir(name)
		if err == nil {
			for _, entry := range entries {
				gitRemoveAll(fileSystem, path.Join(name, entry.Name()))
			}
		}
	}
	if name != "." {
		if err := fileSystem.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return
		}
	}
}
