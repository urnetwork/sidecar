//go:build !ios_extension && !sidecar_http && !js

// Before removing a local workspace, preserve outstanding work on its run's own EVS branch (§36.7).
// Only worktrees of the bundled git qualify. Any refusal or incomplete save retains the directory.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The run's identity and the store that must take the saved branch before cleanup proceeds.
type ThreadWorkspaceArgs struct {
	Source     ThreadSource
	Store      HarnessThreads
	Committer  *GitCommitter
	RunTainted bool
}

// Saves the current worktree, leaving the original branch tip untouched. A committed push whose
// filing failed can be retried on the same branch without another commit or a force push.
func (self *GitRepository) PreserveThreadWorkspace(ctx context.Context, args *ThreadWorkspaceArgs) (*ThreadFiling, error) {
	if args == nil || args.Store == nil || args.Source.RunId == nil || args.Source.AgentId == nil || args.Committer == nil {
		return nil, ErrThreadInvalid
	}
	if _, _, err := self.connected(); err != nil {
		return nil, err
	}
	if gitMergeInProgress(self.fileSystem) {
		return nil, ErrGitSwitchMerging
	}
	// EVS reserves ur/<canonical sidecar UUID>/... for device-owned refs. Run ids keep all
	// sixteen bytes in compact hex so they cannot be mistaken for a device's namespace.
	branch := "ur/" + hex.EncodeToString(args.Source.RunId[:]) + "/open"
	target := GitBranchPrefix + branch
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	if head.Symbolic != target {
		if err := self.takeThreadBranch(ctx, branch, args.Committer); err != nil {
			return nil, err
		}
		if err := self.refs.SetHead(&GitHead{Symbolic: target}); err != nil {
			return nil, err
		}
	}
	status, err := self.Status(ctx)
	if err != nil {
		return nil, err
	}
	if len(status.Files)+len(status.Untracked) > 0 {
		if err := self.Add(ctx, &GitAddArgs{All: true}); err != nil {
			return nil, err
		}
		if _, err := self.Commit(ctx, &GitCommitArgs{Messages: []string{"Save the work left in the run workspace"}, Committer: args.Committer}); err != nil && !errors.Is(err, ErrGitCommitNothing) {
			return nil, err
		}
	}
	pushed, err := self.Push(ctx, &GitPushArgs{Branch: branch, RemoteBranch: branch, RunTainted: args.RunTainted, AgentId: args.Source.AgentId})
	if err != nil {
		return nil, err
	}
	if pushed.NewTip == nil {
		return nil, ErrThreadInvalid
	}
	thread := &Thread{
		Kind: ThreadKindWork, What: ThreadWhatWorkspace, Source: args.Source, Title: threadTextCut("Work saved on "+branch, args.Store.Settings().TitleMaxCharCount),
		Next: "review the saved work", Where: ThreadWhere{Repository: self.Remote(), Branch: branch, Oid: pushed.NewTip}, Found: true,
	}
	return args.Store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
}

// Brings the run's own branch to HEAD's commit, before HEAD names it. A run that was taken up again after its work was
// saved, and went on from another branch or in a new clone, has a commit of each: the branch goes on from the saved one,
// which its next push has to follow, with the files of HEAD's, and both stay in its history.
func (self *GitRepository) takeThreadBranch(ctx context.Context, branch string, committer *GitCommitter) error {
	target := GitBranchPrefix + branch
	tip, err := self.refs.ResolveHead()
	if err != nil {
		return err
	}
	held, err := self.refs.Read(target)
	if err != nil {
		return err
	}
	saved := held
	if saved == nil {
		fetched, err := self.Fetch(ctx, []string{branch})
		if err != nil {
			return err
		}
		saved = fetched.Refs[0].Tip
	}
	next := tip
	switch {
	case tip == nil:
		// a branch with no commit yet: its files are all still to add, on what was saved
		next = saved
	case saved != nil && *saved != *tip:
		tree, err := self.treeOfCommit(ctx, *tip)
		if err != nil {
			return err
		}
		ident, err := committer.ident(clockOrReal(self.settings.Clock).Now().Unix())
		if err != nil {
			return fmt.Errorf("%w: an agent name git takes as no committer name", ErrGitCommitNoCommitter)
		}
		joined, err := self.objects.WriteCommit(&EvsGitCommit{TreeOid: *tree, ParentOids: []EvsGitOid{*saved, *tip},
			Author: ident, Committer: ident, Message: []byte("Go on from the work this run saved before\n")})
		if err != nil {
			return err
		}
		next = &joined
	}
	if next == nil || held != nil && *held == *next {
		return nil
	}
	return self.refs.Update(target, *next, held)
}

// The run is idle. A failure leaves the original workspace in place for recovery, including when a
// repository has independent branches or stashes that a snapshot of the checked-out files cannot carry.
// Where EVS could not be reached, the Harness saves the work and removes the workspace later. A run that only its host's
// stop cut off keeps its files too, its work saved or not, since it is taken up again with them.
func (self *harnessAgent) closeThreadWorkspace() error {
	stays := self.workspaceStays.Load()
	done := self.workspace.Remove
	if stays {
		done = self.workspace.leave
	}
	if self.harness.threads == nil || self.profile != HarnessProfileLocal {
		return done()
	}
	again, err := self.saveThreadWorkspace(context.Background())
	if err == nil {
		self.workspaceSaved.Store(!stays)
		return done()
	}
	err = fmt.Errorf("work retained locally: %w", err)
	if again && !stays && self.harness.threads.keepWorkspace(self) {
		return err
	}
	return errors.Join(err, self.workspace.closeWorkspace(false))
}

// Saves what every repository of the workspace holds and EVS does not. again tells whether a later attempt can do
// better: the files no longer change, so one that refused the work itself refuses it always.
func (self *harnessAgent) saveThreadWorkspace(ctx context.Context) (again bool, err error) {
	store := self.harness.threads.store
	settings := store.Settings()
	ctx, cancel := context.WithTimeout(ctx, settings.EndCheckTimeout)
	defer cancel()
	repos, held := ThreadFindRepositories(ctx, self.workspace.HostPath(), settings.FolderDepth, settings.Scan)
	again = held != nil
	for _, repo := range repos {
		if err := self.saveThreadWorktree(ctx, repo, store); err != nil {
			held = errors.Join(held, err)
			again = again || !errors.Is(err, ErrThreadInvalid)
		}
	}
	return again, held
}

// Tries a closed run's workspace again every WorkspaceRetry until its work is on EVS, then removes it. The Harness's end
// leaves the files where they are. False where the Harness has ended or tries once.
func (self *harnessThreads) keepWorkspace(agent *harnessAgent) bool {
	retry := self.store.Settings().WorkspaceRetry
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || retry <= 0 {
		return false
	}
	if self.keptCtx == nil {
		self.keptCtx, self.keptCancel = context.WithCancel(context.Background())
	}
	ctx := self.keptCtx
	due := self.harness.clock.After(retry)
	self.kept.Go(func() {
		for {
			select {
			case <-ctx.Done():
				agent.workspace.closeWorkspace(false)
				return
			case <-due:
			}
			again, err := agent.saveThreadWorkspace(ctx)
			if err == nil {
				agent.workspaceSaved.Store(true)
				err = agent.workspace.Remove()
			} else if again {
				due = self.harness.clock.After(retry)
				continue
			} else {
				err = errors.Join(err, agent.workspace.closeWorkspace(false))
			}
			if err != nil {
				self.harness.log.Warningf("[harness]a closed run's workspace did not remove: %v", err)
			}
			return
		}
	})
	return true
}

// Recheck at cleanup, independently of the model. Only the registered git tool's client,
// its ordinary listing rules, and an explicit write grant allow the run's open branch.
func (self *harnessAgent) saveThreadWorktree(ctx context.Context, path string, store HarnessThreads) error {
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: path, Settings: store.Settings(), Evs: self.threadScanEvs(), Words: threadScanWords(store, nil)})
	if err != nil {
		return err
	}
	if scan.Unverified != nil {
		return scan.Unverified
	}
	if len(scan.Findings) == 0 {
		return nil
	}
	for _, finding := range scan.Findings {
		if finding.Unverified || finding.What == ThreadWhatStash || finding.What == ThreadWhatWorktree {
			return ErrThreadInvalid
		}
	}
	if self.harness.network == nil {
		return ErrGitNotConnected
	}
	registered, _, ok := self.harness.tools.Tool(HarnessToolGit, HarnessProfileLocal)
	tool, git := registered.(*GitTool)
	if !ok || !git || tool == nil {
		return ErrGitNotConnected
	}
	clientId := tool.clientOf()
	if clientId == nil {
		return ErrGitCommitNoCommitter
	}
	relative, err := filepath.Rel(self.workspace.HostPath(), path)
	if err != nil || !filepath.IsLocal(relative) {
		return ErrThreadInvalid
	}
	fileSystem, release, err := newGitWorkspaceFileSystem(self.workspace, filepath.ToSlash(relative))
	if err != nil {
		return err
	}
	defer release()
	if _, err := fileSystem.Lstat(gitStateName); err != nil {
		return err
	}
	repo, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: fileSystem, Settings: tool.settings})
	if err != nil {
		return err
	}
	head, err := repo.refs.Head()
	if err != nil {
		return err
	}
	current := strings.TrimPrefix(head.Symbolic, GitBranchPrefix)
	save := false
	for _, finding := range scan.Findings {
		if finding.What == ThreadWhatUnpushed && finding.Where.Branch != current {
			return ErrThreadInvalid
		}
		if finding.What == ThreadWhatUncommitted || finding.What == ThreadWhatUnpushed {
			save = true
		}
	}
	if !save {
		return nil
	}
	remote, err := ParseGitRemoteUrl(repo.Remote())
	if err != nil {
		return err
	}
	if err := harnessDesignAllow(self.harness.network, self.harness.clock.Now(), harnessDesignRepoAccess(remote.RepoId, protocol.AclAction_ACL_ACTION_WRITE)); err != nil {
		return err
	}
	call := NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: self.name, Profile: self.profile, ToolName: HarnessToolGit, Workspace: self.workspace})
	client, err := tool.evsOf(ctx, call, remote)
	if err != nil {
		return err
	}
	if err := repo.Connect(&GitEvsArgs{Evs: client, Taint: func(ctx context.Context) error { return self.run.Taint(ctx, RunTaintUntrustedData) }}); err != nil {
		return err
	}
	source := harnessThreadSourceOf(self.run.Id(), self.id, self)
	saved, err := repo.PreserveThreadWorkspace(ctx, &ThreadWorkspaceArgs{Source: source, Store: store, Committer: &GitCommitter{ClientId: *clientId, Name: self.name}, RunTainted: self.run.Tainted() || gitWorktreeUntrusted(fileSystem)})
	if err != nil {
		return err
	}
	if err := threadsCloseSaved(ctx, store, scan.Findings, saved.Version.Thread.Where.Branch); err != nil {
		// the work itself is safe: an earlier thread of it that stays open only names a folder that is gone
		self.harness.log.Warningf("[harness]the threads of a saved workspace did not close: %v", err)
	}
	return nil
}

// Closes the threads the run's end filed for the state that is now on the saved branch, whose own thread keeps the work:
// one leftover is one thread, and the folder the earlier ones name is about to go.
func threadsCloseSaved(ctx context.Context, store HarnessThreads, findings []*Thread, branch string) error {
	keys := map[string]bool{}
	for _, finding := range findings {
		if finding.What == ThreadWhatUncommitted || finding.What == ThreadWhatUnpushed {
			keys[finding.Key()] = true
		}
	}
	versions, err := store.List(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, version := range versions {
		thread := version.Thread
		if !thread.State.Counted() || !keys[thread.Key()] {
			continue
		}
		close := &ThreadClose{By: ThreadCloserEvidence, AtMillis: store.Now().UnixMilli(), Evidence: ThreadEvidenceCleared, Text: "saved on " + branch}
		if _, err := store.Close(ctx, thread.Id, ThreadStateFinished, close, RecordSourceObserved); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// Connect a bundled worktree only if this agent's registered git tool permits a read.
func (self *harnessAgent) threadScanEvs() ThreadScanEvs {
	return func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
		registered, _, ok := self.harness.tools.Tool(HarnessToolGit, self.profile)
		tool, git := registered.(*GitTool)
		if !ok || !git || tool == nil || self.harness.network == nil {
			return nil, ErrGitNotConnected
		}
		call := NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: self.name, Profile: self.profile, ToolName: HarnessToolGit, Workspace: self.workspace})
		client, err := tool.evsOf(ctx, call, remote)
		if err != nil {
			return nil, err
		}
		return &GitEvsArgs{Evs: client, Taint: func(ctx context.Context) error { return self.run.Taint(ctx, RunTaintUntrustedData) }}, nil
	}
}

// The original member's verified writer, the exact listed URL and current read and write grants
// are all required. The ordinary git provenance gate refuses untrusted data with no taint receiver.
func (self *harnessThreads) memberAccess(ctx context.Context, v *ThreadVersion) (*GitEvsArgs, Id, error) {
	refused := func() (*GitEvsArgs, Id, error) { return nil, Id{}, ErrSidecarApprovalAuthority }
	host, ok := self.store.(*harnessSidecarThreads)
	if !ok || self.harness.network == nil || v == nil || v.Pending || v.Forked || v.Flagged {
		return refused()
	}
	place, _, err := host.archivePlace()
	if err != nil || !host.practiceWriter(place, v.WriterSidecarId) {
		return refused()
	}
	remote, err := ParseGitRemoteUrl(v.Thread.Where.Repository)
	if err != nil {
		return refused()
	}
	return self.memberRemote(ctx, place, remote, func(listed string) bool { return listed == v.Thread.Where.Repository })
}

// The origin a container names, for work the enclave holder holds. It is that container's word, so it is taken only
// where the enclave itself may read and write that repository now, and this device's own guards still decide. What its
// agents pushed is untrusted, which the merge carries on, so the reader refuses none of it.
func (self *harnessThreads) containerAccess(ctx context.Context, holder Id, address string) (*GitEvsArgs, Id, error) {
	host, ok := self.store.(*harnessSidecarThreads)
	if !ok || self.harness.network == nil {
		return nil, Id{}, ErrSidecarApprovalAuthority
	}
	place, _, err := host.archivePlace()
	if err != nil {
		return nil, Id{}, err
	}
	remote, err := ParseGitRemoteUrl(address)
	if err != nil {
		return nil, Id{}, err
	}
	if !threadContainerHolderReaches(host.sidecar.ConfigFollower().Client().State(), holder, remote.RepoId, self.harness.clock.Now()) {
		return nil, Id{}, ErrSidecarApprovalAuthority
	}
	identity := self.harness.network.Identity()
	if identity == nil {
		return nil, Id{}, ErrSidecarApprovalAuthority
	}
	args, client, err := self.memberRemote(ctx, place, remote, func(listed string) bool {
		return threadContainerOriginListed(remote, listed, identity.NetworkId)
	})
	if err != nil {
		return nil, Id{}, err
	}
	args.Taint = func(context.Context) error { return nil }
	return args, client, nil
}

// Whether the enclave holder may read and write the general repository repoId at now, by the rules EVS itself holds it to:
// what its sponsor is granted there, inside its own admission (DESIGN-COMPUTE §11.4). The record's view of the rules
// (NewRecordAuthView) answers for logs alone and gives nobody a right to such a repository.
func threadContainerHolderReaches(state *ConfigState, holder Id, repoId Id, now time.Time) bool {
	if state == nil {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl != nil &&
		acl.EvsAccess(AclSidecarSubject(holder), repoId, AclTokenAudienceEvs, now).Rights.Has(AclEvsRead|AclEvsWrite)
}

// Whether remote, the origin a container names, is the repository this device lists at the address listed. A container's
// Git takes the network by its id alone (gitContainerTool.remote), and a device lists it by its label where it has one.
func threadContainerOriginListed(remote *GitRemoteUrl, listed string, networkId Id) bool {
	held, err := ParseGitRemoteUrl(listed)
	return err == nil && networkId != (Id{}) && held.RepoId == remote.RepoId &&
		(remote.Network == held.Network || remote.Network == networkId.String())
}

// This member device's verified writer for the general repository remote names, which it may read and write now. named says
// whether the address the device lists it at is the one asked for.
func (self *harnessThreads) memberRemote(ctx context.Context, place threadArchivePlace, remote *GitRemoteUrl, named func(listed string) bool) (*GitEvsArgs, Id, error) {
	refused := func() (*GitEvsArgs, Id, error) { return nil, Id{}, ErrSidecarApprovalAuthority }
	network := self.harness.network
	id := remote.RepoId
	kind := network.RepoKind(id)
	if kind != protocol.RepoKind_REPO_KIND_GENERAL || network.AgentsInboxRepo(id) {
		return refused()
	}
	for _, permission := range []protocol.AclAction{protocol.AclAction_ACL_ACTION_READ, protocol.AclAction_ACL_ACTION_WRITE} {
		if err := harnessDesignAllow(network, self.harness.clock.Now(), harnessDesignRepoAccess(id, permission)); err != nil {
			return refused()
		}
	}
	info, ok := network.EvsRepoRemotes(map[Id]protocol.RepoKind{id: kind})[id]
	if !ok || !named(info.Url) {
		return refused()
	}
	registered, _, ok := self.harness.tools.Tool(HarnessToolGit, HarnessProfileLocal)
	tool, git := registered.(*GitTool)
	if !ok || !git || tool == nil {
		return refused()
	}
	client, err := tool.evsOf(ctx, nil, remote)
	if err != nil || client == nil {
		return refused()
	}
	identity := network.Identity()
	if identity == nil || identity.SidecarId != place.Holder {
		return refused()
	}
	return &GitEvsArgs{Evs: client}, identity.ClientId, nil
}
