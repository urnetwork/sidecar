//go:build !ios_extension && !sidecar_http

// Setting back a branch that a push against the folder rules stopped (owner decision 1595; DESIGN-DETAILS 8.5, 16.2.6).
//
// Every reader stops the branch at the refused version, and a stopped branch takes nothing but its deletion. A repo admin
// had to delete it and push it again from a computer. Here one act does both, from every app:
//
//	good     the branch's tip before the refused version, as this device's own replay of it says: never a tip that somebody
//	         names. What was pushed after it is gone from the branch, whoever pushed it, and stays with who has the commits
//	delete   evs takes a DELETE from a repo admin alone
//	again    the branch is made again at the good tip. The push writes or removes every path that the refused versions
//	         changed (EvsGitPublishArgs.Tainted), so evs's newest word on each is an allowed one again
//	between  the good tip is noted before the deletion (evs_prefix_stopped.go), so an act that ended between the two is
//	         finished by the next one
//	none     a branch whose first push was refused has no good tip: it is deleted
//
// A computer with a mount of the repo uses its receive path (evs_local_reset.go); every other device, and one without a
// mount, the bundled git in a store made for the act, where a file's content is read only if the act writes it.
//
// The same store sends a git branch's pin push where no mount does (16.2.9), so an admin's phone binds the branches to
// the rules that it files.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// Nothing is refused on the branch as this device reads it: somebody set it back already, or it never stopped.
var ErrEvsGitNotStopped = errors.New("evs: the branch is not stopped")

// What setting a branch back did.
type EvsGitResetResult struct {
	// The tip that it has again; nil for a branch that had none before the refused push, which is gone now.
	Tip *EvsGitOid
}

// The files of a scratch repository, removed by close: a directory of its own within parent, the system's temporary one
// where parent is "", or a page's memory, where directory is "" and a browser has no other place.
func gitScratchFiles(parent string, pattern string) (fileSystem GitFileSystem, directory string, close func() error, err error) {
	if gitScratchInMemory {
		workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: DefaultHarnessSettings().WorkspaceBrowserByteCount})
		tree, err := newGitMemoryWorkspace(workspace, "branch")
		if err != nil {
			return nil, "", nil, err
		}
		return tree, "", func() error { return nil }, nil
	}
	directory, err = os.MkdirTemp(parent, pattern)
	if err != nil {
		return nil, "", nil, err
	}
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(directory, nil)
	if err != nil {
		return nil, "", nil, errors.Join(err, os.RemoveAll(directory))
	}
	return fileSystem, directory, func() error { return errors.Join(closeFileSystem(), os.RemoveAll(directory)) }, nil
}

// A repository of the bundled git for one act on one branch, removed by close: in the client's temporary directory, or in
// a page's memory.
func (self *EvsRepo) scratchGit(ctx context.Context, branch string) (repository *GitRepository, close func(), err error) {
	fileSystem, _, closeFiles, err := gitScratchFiles(self.client.args.TemporaryDirectory, "ur-branch-")
	if err != nil {
		return nil, nil, err
	}
	close = func() { closeFiles() }
	defer func() {
		if err != nil {
			close()
		}
	}()
	url := (&GitRemoteUrl{Network: self.client.args.NetworkId.String(), RepoId: self.repoId}).String()
	if repository, err = InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Remote: url, Branch: branch}); err != nil {
		return nil, nil, err
	}
	// every blob deferred, and nothing judged: no byte of what the fetch rebuilds reaches a run
	repository.state.Lazy = true
	trust := func(ctx context.Context, signerSidecarId Id, provenance *EvsPushProvenance) bool { return true }
	if err = repository.Connect(&GitEvsArgs{Evs: self.client, Trust: trust}); err != nil {
		return nil, nil, err
	}
	return repository, close, nil
}

// The branch's name as git and evs name it, refused for a ref that is no branch or that this device names itself.
func evsGitResetBranch(refName []byte) (string, error) {
	if len(refName) == 0 {
		refName = EvsMainRefName
	}
	if !evsPrefixBranchName(refName) || GitCheckRefName(GitBranchPrefix+string(refName)) != nil {
		return "", fmt.Errorf("%w: a ref that is no shared branch", ErrEvsWriteInvalid)
	}
	return string(refName), nil
}

// Sets a stopped branch back to what it was before the push that the rules refuse: see the file header. The person's own
// act. ErrEvsGitNotStopped where nothing is refused, ErrEvsGitOutcomePending where no answer came.
func (self *EvsRepo) ResetStoppedBranch(ctx context.Context, refName []byte) (*EvsGitResetResult, error) {
	branch, err := evsGitResetBranch(refName)
	if err != nil {
		return nil, err
	}
	if done, result, err := self.resetOnMount(ctx, []byte(branch)); done {
		return result, err
	}
	refId, err := self.resolveRefId(ctx, []byte(branch), nil)
	if err != nil {
		return nil, err
	}
	repository, close, err := self.scratchGit(ctx, branch)
	if err != nil {
		return nil, err
	}
	defer close()
	kept, err := repository.replayed(ctx, branch, refId)
	if err != nil {
		return nil, err
	}
	judge := self.client.prefixJudge()
	if kept.StoppedAt != 0 {
		if kept.Tip != nil && judge != nil {
			if err := judge.noteAgain(self.repoId, refId, *kept.Tip); err != nil {
				return nil, err
			}
		}
		if err := repository.publishKept(ctx, refId, branch, kept, true); err != nil {
			return nil, fmt.Errorf("the stopped branch was not deleted: %w", err)
		}
		if kept, err = repository.replayed(ctx, branch, refId); err != nil {
			return nil, err
		}
	}
	if kept.Exists {
		if judge != nil {
			judge.dropStop(self.repoId, refId, true)
		}
		return nil, ErrEvsGitNotStopped
	}
	if kept.LastTip == nil {
		if judge != nil {
			judge.dropStop(self.repoId, refId, true)
		}
		return &EvsGitResetResult{}, nil
	}
	if len(kept.Tainted) == 0 {
		// deleted, and not to set it back
		if judge != nil {
			judge.dropStop(self.repoId, refId, true)
		}
		return nil, ErrEvsGitNotStopped
	}
	tip := *kept.LastTip
	if err := repository.refs.Update(GitBranchPrefix+branch, tip, nil); err != nil {
		return nil, err
	}
	if _, err := repository.push(ctx, &GitPushArgs{Branch: branch, RemoteBranch: branch}, false); err != nil {
		return nil, fmt.Errorf("the branch was not made again: %w", err)
	}
	if judge != nil {
		judge.dropStop(self.repoId, refId, true)
	}
	return &EvsGitResetResult{Tip: &tip}, nil
}

// Fetches the branch and answers its replay state.
func (self *GitRepository) replayed(ctx context.Context, branch string, refId Id) (*EvsGitReplayState, error) {
	if _, err := self.Fetch(ctx, []string{branch}); err != nil {
		return nil, err
	}
	states, err := self.readReplayStates()
	if err != nil {
		return nil, err
	}
	kept := states[refId]
	if kept == nil {
		return nil, ErrEvsGitNotStopped
	}
	return kept, nil
}

// Publishes a push of the branch that moves nothing on, on the version its fetch passed: its deletion, or the tip that it
// has, which binds it to this device's newest pin.
func (self *GitRepository) publishKept(ctx context.Context, refId Id, branch string, kept *EvsGitReplayState, remove bool) error {
	_, repo, err := self.connected()
	if err != nil {
		return err
	}
	states, err := self.readReplayStates()
	if err != nil {
		return err
	}
	args := &EvsGitPublishArgs{Repo: repo, RefName: []byte(branch), BaseVersion: kept.Passed, BaseChain: kept.Chain, Old: kept.Tip, New: kept.Tip}
	if remove {
		// a stopped branch's deletion is built on the head's version with no old tip (8.5)
		args.Old, args.New = nil, nil
	}
	head, err := repo.readHeadAlone(ctx, refId, true)
	if err != nil {
		return err
	}
	if head.Head != nil {
		args.Base = head.Head.GetBase()
	}
	source := newGitPushSource(self.objects)
	args.Source, args.State = source, newGitReplaySourceState(source, states)
	_, err = EvsGitPublish(ctx, args)
	return err
}

// A git branch's pin push from a device without a mount of its repo.
func (self *EvsRepo) pinPushBundled(ctx context.Context, refId Id, refName []byte) (*EvsPinPushResult, error) {
	branch, err := evsGitResetBranch(refName)
	if err != nil {
		return &EvsPinPushResult{Skipped: EvsPinPushSkipTag}, nil
	}
	repository, close, err := self.scratchGit(ctx, branch)
	if err != nil {
		return nil, err
	}
	defer close()
	kept, err := repository.replayed(ctx, branch, refId)
	switch {
	case errors.Is(err, ErrEvsGitNotStopped):
		return &EvsPinPushResult{Skipped: EvsPinPushSkipNoHead}, nil
	case err != nil:
		return nil, err
	case kept.StoppedAt != 0:
		return &EvsPinPushResult{Skipped: EvsPinPushSkipStopped}, nil
	case !kept.Exists || kept.Tip == nil:
		return &EvsPinPushResult{Skipped: EvsPinPushSkipDeleted}, nil
	}
	if err := repository.publishKept(ctx, refId, branch, kept, false); err != nil {
		return nil, err
	}
	head, err := self.readHeadAlone(ctx, refId, true)
	if err != nil {
		return nil, err
	}
	return &EvsPinPushResult{Version: head.Version}, nil
}
