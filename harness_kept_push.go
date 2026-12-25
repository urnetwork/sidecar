//go:build !ios_extension && !sidecar_http && !js

// The push of a kept folder's commits to their outside host, by the person (harness_kept.go; DESIGN-THIRD-PASS.md entry 6,
// §57; owner decision 1169).

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// How much of a kept folder's name tells its branches on a host from others.
const harnessKeptBranchByteCount = 8

// The person themselves, for whom a repository is opened: they see what is sent, no agent reads what the host says, and
// a repository that isn't on their list is refused rather than asked about.
type harnessKeptPerson struct{}

// Nothing a person opens is tainted.
func (self *harnessKeptPerson) Tainted() bool {
	return false
}

// A person's own act is no scheduled run.
func (self *harnessKeptPerson) Scheduled() bool {
	return false
}

// Every repository counts as opened for the person.
func (self *harnessKeptPerson) GitHostOpened(name string) (bool, error) {
	return true, nil
}

// Opening needs nothing more for the person.
func (self *harnessKeptPerson) OpenGitHost(ctx context.Context, name string) error {
	return nil
}

// A push made ready.
type harnessKeptMade struct {
	repository *GitRepository
	ask        *gitHostPushAsk
	// Nil where the host has it all.
	push   *GitHostPush
	action *StoredCanonicalAction
	digest string
	close  func()
}

// What a push of a kept repository's commits would do, for the person to say yes to.
func (self *Harness) PrepareKeptPush(ctx context.Context, name string, directory string, origin SidecarActOrigin) (*HarnessKeptPush, error) {
	return self.keptPush(ctx, name, directory, origin, func(ctx context.Context, made *harnessKeptMade, session *harnessFolderSession) (*HarnessKeptPush, error) {
		request := &protocol.ApprovalRequest{Uses: 1, Risk: uint32(SidecarRiskHigh), Tainted: session.Tainted, RunId: session.RunId[:], AgentId: session.AgentId[:]}
		render := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: &StoredApprovalRequest{Request: request, Action: made.action}})
		if !render.Whole() {
			return nil, ErrGitHostPushInvalid
		}
		return &HarnessKeptPush{Digest: made.digest, Page: render.Page()}, nil
	})
}

// Sends the push the person said yes to, and removes the folder once nothing in it stands there alone.
func (self *Harness) SendKeptPush(ctx context.Context, name string, directory string, digest string, origin SidecarActOrigin) (*HarnessKeptPush, error) {
	return self.keptPush(ctx, name, directory, origin, func(ctx context.Context, made *harnessKeptMade, session *harnessFolderSession) (*HarnessKeptPush, error) {
		if digest == "" || made.digest != digest {
			return nil, ErrHarnessKeptChanged
		}
		open := &made.repository.host.open
		err := gitHostSendPush(ctx, open, made.push, func(ctx context.Context, listed *gitHostRefs) (gitHostPackWriter, error) {
			return made.repository.prepareHostPush(ctx, made.push, made.ask, listed)
		})
		if errors.Is(err, ErrGitHostPushUncertain) {
			if state, standsErr := gitHostPushStands(ctx, open, made.push); standsErr == nil && state == GitHostPushDone {
				err = nil
			}
		}
		if errors.Is(err, ErrGitHostRefMoved) || errors.Is(err, ErrGitHostPushDiffers) {
			return nil, fmt.Errorf("%w: %w", ErrHarnessKeptChanged, err)
		}
		if err != nil {
			return nil, err
		}
		return &HarnessKeptPush{}, made.repository.hostPushed(ctx, made.ask.Refs, false)
	})
}

// Opens a kept folder's repository, makes its push and hands it to act. Where the host has every commit already nobody
// is asked. After a push, or where there was none to make, the folder goes if nothing in it stands there alone.
func (self *Harness) keptPush(ctx context.Context, name string, directory string, origin SidecarActOrigin, act func(ctx context.Context, made *harnessKeptMade, session *harnessFolderSession) (*HarnessKeptPush, error)) (*HarnessKeptPush, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	sweep := self.folderSweep(false)
	if sweep == nil {
		return nil, ErrHarnessKeptNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, harnessKeptSettingsOr(self.settings.Kept).ActTimeout)
	defer cancel()
	ctx, workspace, leave, err := self.openKept(ctx, sweep, name)
	if err != nil {
		return nil, err
	}
	defer leave()
	session := workspace.lock.mark.Session
	if session == nil || sweep.fate(&workspace.lock.mark) != harnessFolderMayBeOpen {
		return nil, ErrHarnessKeptNothing
	}
	result, err := func() (*HarnessKeptPush, error) {
		made, err := self.makeKeptPush(ctx, workspace, session, directory)
		if err != nil {
			return nil, err
		}
		defer made.close()
		if made.push == nil {
			return &HarnessKeptPush{}, made.repository.hostPushed(ctx, made.ask.Refs, false)
		}
		return act(ctx, made, session)
	}()
	if err != nil || result.Page != nil {
		return result, err
	}
	if result.Removed, err = self.removeSaved(ctx, workspace); err != nil {
		return nil, err
	}
	if result.Removed {
		self.foldersRemoved(ctx)
	}
	return result, nil
}

// The push of the commits that the repository in directory has alone, against what its host lists now.
func (self *Harness) makeKeptPush(ctx context.Context, workspace *harnessWorkspace, session *harnessFolderSession, directory string) (*harnessKeptMade, error) {
	found, err := threadFindFolderRepositories(ctx, workspace.HostPath())
	if err != nil {
		return nil, err
	}
	path := filepath.Join(workspace.HostPath(), filepath.FromSlash(directory))
	if !slices.Contains(found.worktrees, path) {
		return nil, ErrHarnessKeptNotFound
	}
	registered, _, ok := self.tools.Tool(HarnessToolGit, HarnessProfileLocal)
	tool, git := registered.(*GitTool)
	if !ok || !git || tool == nil {
		return nil, ErrGitHostNone
	}
	opened, _, err := openGitWorkspaceWorktree(workspace, directory)
	if err != nil {
		return nil, err
	}
	made := &harnessKeptMade{close: func() { opened.close() }}
	keep := false
	defer func() {
		if !keep {
			made.close()
		}
	}()
	repository, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: opened.GitFileSystem, Settings: tool.settings})
	if err != nil {
		return nil, err
	}
	made.repository, made.close = repository, func() {
		repository.Close()
		opened.close()
	}
	if !gitHostRemote(repository.Remote()) {
		return nil, ErrHarnessKeptNothing
	}
	source, _ := tool.outside()
	if source == nil {
		return nil, ErrGitHostNone
	}
	if err := connectKeptHost(repository, source, session, opened); err != nil {
		return nil, err
	}
	listed, err := repository.listHostRefs(ctx)
	if err != nil {
		return nil, err
	}
	refs, err := keptPushRefs(ctx, path, threadSettingsOr(self.settings.Threads), strings.TrimPrefix(filepath.Base(workspace.HostPath()), harnessWorkspacePrefix))
	if err != nil {
		return nil, err
	}
	made.ask = &gitHostPushAsk{DefaultRef: listed.Head}
	for _, ref := range refs {
		// what the host has under that name now may be ahead, or elsewhere: nothing of it is replaced
		_, err := repository.makeHostPush(ctx, repository.host.name, &gitHostPushAsk{Refs: []gitHostPushRef{ref.gitHostPushRef}, DefaultRef: listed.Head}, listed, session.Read)
		if errors.Is(err, ErrGitHostFetchFirst) || errors.Is(err, ErrGitHostNotForward) {
			ref.Ref = GitBranchPrefix + ref.aside
		} else if err != nil {
			return nil, err
		}
		made.ask.Refs = append(made.ask.Refs, ref.gitHostPushRef)
	}
	if made.push, err = repository.makeHostPush(ctx, repository.host.name, made.ask, listed, session.Read); err != nil {
		return nil, err
	}
	if made.push != nil {
		if made.action, err = NewGitPushAction(made.push); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(made.action.Bytes)
		made.digest = hex.EncodeToString(sum[:])
	}
	keep = true
	return made, nil
}

// Connects a kept worktree to its outside host for the person: only a repository on their list, by the key they chose.
func connectKeptHost(repository *GitRepository, source gitHostSource, session *harnessFolderSession, opened *gitOpenedWorktree) error {
	open, err := source.Open(&harnessKeptPerson{})
	if err != nil {
		return err
	}
	address, err := ParseGitHostAddress(repository.Remote(), open.Hosts, open.Settings)
	if err != nil {
		return err
	}
	mark := func() error { return gitMarkUntrusted(opened.GitFileSystem) }
	args := &GitHostRemoteArgs{
		open: *open, name: address.Name(), read: func() ([]string, error) { return session.Read, nil }, place: source.Place(address),
		directory: opened.mainDirectory, temporary: true, mark: mark, taint: func(ctx context.Context) error { return mark() },
	}
	args.open.Address = address.Url()
	args.permit = func(ctx context.Context) error {
		_, _, err := gitHostPermitted(ctx, &args.open)
		if errors.Is(err, ErrGitHostAsk) {
			return ErrHarnessKeptNotListed
		}
		return err
	}
	return repository.ConnectHost(args)
}

// One branch to push, and the name it goes by where the host has another commit under its own.
type harnessKeptRef struct {
	gitHostPushRef
	aside string
}

// The branches of the repository at path with commits that no remote has, as far as was read here, and its HEAD where it
// is on none. id tells the names this gives on the host from others.
func keptPushRefs(ctx context.Context, path string, settings *ThreadSettings, id string) ([]*harnessKeptRef, error) {
	fileSystem, err := openThreadRepository(path, nil, settings.Scan)
	if err != nil {
		return nil, err
	}
	defer fileSystem.Close()
	scan := newThreadScan(ctx, settings, fileSystem)
	branches, err := scan.refs.List(GitBranchPrefix)
	if err != nil {
		return nil, err
	}
	tracked, err := scan.refs.List("refs/remotes/")
	if err != nil {
		return nil, err
	}
	head, err := scan.refs.Head()
	if err != nil {
		return nil, err
	}
	remotes := threadRefOids(tracked)
	alone := func(tip EvsGitOid, others []EvsGitOid) (bool, error) {
		commits, _, err := scan.revList([]EvsGitOid{tip}, others)
		return 0 < len(commits), err
	}
	id = id[:min(len(id), harnessKeptBranchByteCount)]
	refs := []*harnessKeptRef{}
	for _, branch := range branches {
		if held, err := alone(branch.Oid, remotes); err != nil {
			return nil, err
		} else if !held {
			continue
		}
		short := strings.TrimPrefix(branch.Name, GitBranchPrefix)
		refs = append(refs, &harnessKeptRef{
			gitHostPushRef: gitHostPushRef{Ref: branch.Name, Source: &branch.Oid, Branch: short, Local: branch.Name}, aside: short + "-" + id,
		})
	}
	if head.Oid != nil {
		if held, err := alone(*head.Oid, append(remotes, threadRefOids(branches)...)); err != nil {
			return nil, err
		} else if held {
			refs = append(refs, &harnessKeptRef{gitHostPushRef: gitHostPushRef{Ref: GitBranchPrefix + "ur-" + id, Source: head.Oid}, aside: "ur-" + id + "-2"})
		}
	}
	if len(refs) == 0 {
		return nil, ErrHarnessKeptNothing
	}
	return refs, nil
}
