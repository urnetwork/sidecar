//go:build !ios_extension && !sidecar_http

// A repository's mode for what has to know it (evs_signed_mode.go): a change goes into a working copy where git writes the
// repository, and to evs where it is one of files. What isn't known is asked for, and never taken for files.

package sidecar

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
)

// A change that isn't made, since nobody can say now whether it is for git or for evs.
var errHarnessModeUnknown = errors.New("nothing was changed: whether this is a Git repository can't be known now, since the server that has it can't be reached. Try it again later")

// A network that asks evs for a repository's mode where this device doesn't hold it, "" for one without a commit, and an error
// where it can't be known now.
type harnessRepoModeNetwork interface {
	repoMode(ctx context.Context, repoId Id) (string, error)
}

// See harnessRepoModeNetwork.
func (self *harnessSidecarNetwork) repoMode(ctx context.Context, repoId Id) (string, error) {
	client := self.sidecar.EvsClient()
	if client == nil {
		return "", errHarnessEvsUnavailable
	}
	mode, err := client.MainRefMode(ctx, repoId)
	return evsRefModeName(mode), err
}

// A repository's mode for a change: what this device holds, else what evs says. "" is one without a commit, and one whose mode
// can't be known now is an error.
func harnessKnownRepoMode(ctx context.Context, network harnessDesignNetwork, repoId Id) (string, error) {
	kind := network.RepoKind(repoId)
	if !EvsRepoKindHasRemote(kind) {
		return scriptRefModeFile, nil
	}
	if held := network.EvsRepoRemotes(map[Id]protocol.RepoKind{repoId: kind})[repoId].RefMode; held != "" {
		return held, nil
	}
	asked, ok := network.(harnessRepoModeNetwork)
	if !ok {
		return "", nil
	}
	mode, err := asked.repoMode(ctx, repoId)
	if _, isOffline := harnessHolderOfflineOf(err); err != nil && !isOffline && harnessStoreAway(err) {
		return "", errHarnessModeUnknown
	}
	if err != nil {
		return "", harnessEvsError(err)
	}
	return mode, nil
}

// isGit for a change, by harnessKnownRepoMode.
func (self *scriptFiles) isGitAsked(ctx context.Context, repoId Id) (bool, error) {
	if self.isGit(repoId) {
		return true, nil
	}
	mode, err := harnessKnownRepoMode(ctx, self.network, repoId)
	return mode == scriptRefModeGit, err
}
