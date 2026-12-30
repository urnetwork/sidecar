//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Setting back a branch that a push against the folder rules stopped (evs_git_reset.go) on a computer that mounts its
// repo: the two updates go through the mount's own receive path (evs_local_receive.go), as a git client's would, so they
// are journalled, resolved after a kill and applied to the bare repository.

package sidecar

import (
	"context"
	"fmt"
	"strings"
)

// Sets the branch back through this device's mount; false where it has none.
func (self *EvsRepo) resetOnMount(ctx context.Context, refName []byte) (bool, *EvsGitResetResult, error) {
	mounts := func() *EvsMounts {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		mounts, _ := self.client.localTier.(*EvsMounts)
		return mounts
	}()
	if mounts == nil {
		return false, nil, nil
	}
	mount, ok := mounts.Get(self.repoId)
	if !ok || mount.sync == nil || mount.receiver == nil {
		return false, nil, nil
	}
	result, err := mount.resetStopped(ctx, refName)
	return true, result, err
}

// Sets a stopped branch back on a mounted repo, through the same receive path that a git client's push takes.
func (self *EvsLocalRepo) resetStopped(ctx context.Context, refName []byte) (*EvsGitResetResult, error) {
	refId, err := self.sync.repo.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	judge := self.sync.client.prefixJudge()
	state := func() (*EvsGitRef, error) {
		if err := self.sync.Replay(ctx, refId); err != nil {
			return nil, err
		}
		return self.sync.GitRef(ctx, refId)
	}
	ref, err := state()
	if err != nil {
		return nil, err
	}
	if ref.StuckAt != 0 {
		if ref.Tip != nil && judge != nil {
			if err := judge.noteAgain(self.RepoId, refId, *ref.Tip); err != nil {
				return nil, err
			}
		}
		if err := self.resetUpdate(ctx, refName, nil); err != nil {
			return nil, fmt.Errorf("the stopped branch was not deleted: %w", err)
		}
		if ref, err = state(); err != nil {
			return nil, err
		}
	}
	dropped := func() {
		if judge != nil {
			judge.dropStop(self.RepoId, refId, true)
		}
	}
	switch {
	case ref.Deleted && ref.LastTip == nil:
		dropped()
		return &EvsGitResetResult{}, nil
	case !ref.Deleted, len(ref.Tainted) == 0:
		// it goes on, or somebody deleted it for good
		dropped()
		return nil, ErrEvsGitNotStopped
	}
	tip := *ref.LastTip
	if err := self.resetUpdate(ctx, refName, &tip); err != nil {
		return nil, fmt.Errorf("the branch was not made again: %w", err)
	}
	dropped()
	return &EvsGitResetResult{Tip: &tip}, nil
}

// One update of the branch from what the bare repository has to next, nil for its deletion.
func (self *EvsLocalRepo) resetUpdate(ctx context.Context, refName []byte, next *EvsGitOid) error {
	gitRef := EvsGitRefOfName(refName)
	local, err := self.localRef(ctx, gitRef)
	if err != nil {
		return err
	}
	command := &evsGitReceiveCommand{gitRef: gitRef, old: local, new: next}
	status := self.receiver.receive(ctx, nil, command)
	switch reason := strings.TrimPrefix(status, "ng "+gitRef+" "); {
	case status == "ok "+gitRef && !command.queued, reason == "committed remotely, local update pending":
		return nil
	case command.queued, reason == "remote outcome pending":
		return ErrEvsGitOutcomePending
	default:
		return fmt.Errorf("%w: %s", ErrEvsGitWriteRefused, evsOneLine(reason))
	}
}
