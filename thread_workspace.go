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

// Commits that stand in the workspace alone after its checked-out branch was saved.
var errThreadWorkAlone = errors.New("threads: this workspace has commits that aren't saved")

// The run's identity and the store that must take the saved branch before cleanup proceeds.
type ThreadWorkspaceArgs struct {
	Source     ThreadSource
	Store      HarnessThreads
	Committer  *GitCommitter
	RunTainted bool
}

// The branch a run's unsaved work is kept on. EVS reserves ur/<canonical sidecar UUID>/... for device-owned refs. Run ids
// keep all sixteen bytes in compact hex so they cannot be mistaken for a device's namespace.
func threadRunBranch(runId Id) string {
	return "ur/" + hex.EncodeToString(runId[:]) + "/open"
}

// Saves the current worktree, leaving the original branch tip untouched. A save that stopped anywhere, as in its push, in
// the fetch that follows it or in its filing, can be tried again on the same branch without another commit or a force push.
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
	branch := threadRunBranch(*args.Source.RunId)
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
	push := &GitPushArgs{Branch: branch, RemoteBranch: branch, RunTainted: args.RunTainted, AgentId: args.Source.AgentId}
	pushed, err := self.Push(ctx, push)
	if errors.Is(err, ErrGitPushRejected) {
		// the server has the branch and this worktree didn't know: an earlier try's push arrived, and the fetch after it didn't
		if _, err := self.Fetch(ctx, []string{branch}); err != nil {
			return nil, err
		}
		pushed, err = self.Push(ctx, push)
	}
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
	// a thread of this commit that is finished stays so: the save goes on for what else the folder holds
	if versions, _ := args.Store.List(ctx); versions != nil {
		key := thread.Key()
		for _, version := range versions {
			if held := version.Thread; held.State == ThreadStateFinished && gitOidEqual(held.Where.Oid, pushed.NewTip) && held.Key() == key {
				return &ThreadFiling{Version: version}, nil
			}
		}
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
func (self *harnessAgent) closeThreadWorkspace(outcome harnessCloseOutcome) error {
	if self.profile == HarnessProfileLocal && (outcome == harnessRunCut || self.harness.threads == nil) {
		// there is nowhere to save it, so its own files say whether it is saved already
		if self.harness.workspaceUnsaved(context.Background(), self.workspace.HostPath(), self.workspace.lock.madeSeconds()) {
			return self.workspace.keep(self.folderSession())
		}
		return self.workspace.Remove()
	}
	if self.profile != HarnessProfileLocal {
		return self.workspace.Remove()
	}
	store := self.harness.threads.store
	settings := store.Settings()
	ctx, cancel := context.WithTimeout(context.Background(), settings.EndCheckTimeout)
	defer cancel()
	root := self.workspace.HostPath()
	repos, held := threadFindFolderRepositories(ctx, root)
	if held != nil {
		return errors.Join(fmt.Errorf("work retained locally: %w", held), self.workspace.keep(self.folderSession()))
	}
	for _, directory := range repos.gitDirectories {
		if count, err := threadGitDirectoryAlone(ctx, directory, self.workspace.lock.madeSeconds(), settings); err != nil || 0 < count {
			held = errors.Join(held, err, errThreadWorkAlone)
		}
	}
	saver := &harnessWorkspaceSaver{
		harness: self.harness, workspace: self.workspace, store: store, source: harnessThreadSourceOf(self.run.Id(), self.id, self),
		name: self.name, run: self.run, profile: self.profile,
	}
	for _, repo := range repos.worktrees {
		if err := saver.save(ctx, repo); err != nil {
			held = errors.Join(held, err)
		}
	}
	if held != nil {
		return errors.Join(fmt.Errorf("work retained locally: %w", held), self.workspace.keep(self.folderSession()))
	}
	// the threads its end filed for these files go with them (harness_thread_children.go)
	self.workspaceSaved.Store(true)
	return self.workspace.Remove()
}

// What a kept folder's lock file says of the session that leaves it. A run whose outside repositories can't be read
// left one that counts as having read some.
func (self *harnessAgent) folderSession() *harnessFolderSession {
	read, err := self.run.gitHostsRead()
	return &harnessFolderSession{RunId: self.run.Id(), AgentId: self.id, Name: self.name, Tainted: self.run.Tainted() || err != nil, Read: read}
}

// What saves the worktrees of a session's folder in URnetwork: its agent as the run ends, or the device later, once what
// was in the way is gone (harness_kept.go).
type harnessWorkspaceSaver struct {
	harness   *Harness
	workspace *harnessWorkspace
	store     HarnessThreads
	source    ThreadSource
	name      string
	// Nil once the run is over: what is read then reaches no agent.
	run     *HarnessRun
	profile HarnessProfile
	// Whether a run that is over had read anything untrusted.
	tainted bool
}

// The call a client is asked for, nil where no run is.
func (self *harnessWorkspaceSaver) call() *HarnessCall {
	if self.run == nil {
		return nil
	}
	return NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: self.name, Profile: self.profile, ToolName: HarnessToolGit, Workspace: self.workspace})
}

// Taints the run with what was read, where there is one.
func (self *harnessWorkspaceSaver) taint(ctx context.Context) error {
	if self.run == nil {
		return nil
	}
	return self.run.Taint(ctx, RunTaintUntrustedData)
}

// Recheck at cleanup, independently of the model. Only the registered git tool's client,
// its ordinary listing rules, and an explicit write grant allow the run's open branch.
func (self *harnessWorkspaceSaver) save(ctx context.Context, path string) error {
	store := self.store
	since := self.workspace.lock.madeSeconds()
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: path, Settings: store.Settings(), Evs: self.scanEvs(), AloneSince: &since, Words: threadScanWords(store, nil)})
	if err != nil {
		return err
	}
	if scan.Unverified != nil {
		return scan.Unverified
	}
	// the run's own branch is there once a save has begun: it isn't over before a thread names the branch
	_, began := scan.Branches[threadRunBranch(*self.source.RunId)]
	if !began && len(scan.Findings) == 0 && scan.AloneCount == 0 {
		return nil
	}
	for _, finding := range scan.Findings {
		if finding.Unverified || finding.What == ThreadWhatStash || finding.What == ThreadWhatWorktree || finding.What == ThreadWhatChange {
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
	opened, _, err := openGitWorkspaceWorktree(self.workspace, filepath.ToSlash(relative))
	if err != nil {
		return err
	}
	defer opened.close()
	fileSystem := opened.GitFileSystem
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
	save := began || 0 < scan.AloneCount
	for _, finding := range scan.Findings {
		if finding.What == ThreadWhatUnpushed && finding.Where.Branch != current {
			// the branch that a save left for the run's own goes with it, and any other's commits don't
			tip, err := repo.refs.ResolveHead()
			if err != nil {
				return err
			}
			if !began || tip == nil {
				return ErrThreadInvalid
			}
			if reached, err := newGitPushSource(repo.objects).reachedBy(ctx, *finding.Where.Oid, []EvsGitOid{*tip}); err != nil {
				return err
			} else if !reached {
				return ErrThreadInvalid
			}
		}
		if finding.What == ThreadWhatUncommitted || finding.What == ThreadWhatUnpushed {
			save = true
		}
	}
	if !save {
		return nil
	}
	if gitHostRemote(repo.Remote()) {
		return ErrGitHostUnpushed
	}
	remote, err := ParseGitRemoteUrl(repo.Remote())
	if err != nil {
		return err
	}
	if err := harnessDesignAllow(self.harness.network, self.harness.clock.Now(), harnessDesignRepoAccess(remote.RepoId, protocol.AclAction_ACL_ACTION_WRITE)); err != nil {
		return err
	}
	client, err := tool.evsOf(ctx, self.call(), remote)
	if err != nil {
		return err
	}
	defer repo.Close()
	evsArgs := &GitEvsArgs{Evs: client, Directory: opened.mainDirectory, Temporary: true, Taint: func(ctx context.Context) error {
		if err := self.taint(ctx); err != nil {
			return err
		}
		return gitMarkUntrusted(fileSystem)
	}}
	if err := repo.Connect(evsArgs); err != nil {
		return err
	}
	tainted := self.tainted || self.run != nil && self.run.Tainted() || gitWorktreeUntrusted(fileSystem)
	saved, err := repo.PreserveThreadWorkspace(ctx, &ThreadWorkspaceArgs{Source: self.source, Store: store, Committer: &GitCommitter{ClientId: *clientId, Name: self.name}, RunTainted: tainted})
	if err != nil {
		return err
	}
	if err := threadsCloseSaved(ctx, store, scan.Findings, saved.Version.Thread.Where.Branch); err != nil {
		// the work itself is safe: an earlier thread of it that stays open only names a folder that is gone
		self.harness.log.Warningf("[harness]the threads of a saved workspace did not close: %v", err)
	}
	// what the saved branch doesn't reach, as another branch with a history of its own, is still here alone
	if scan, err = ThreadScanRepository(ctx, &ThreadScanArgs{Path: path, Settings: store.Settings(), AloneSince: &since}); err != nil {
		return err
	}
	if scan.Unverified != nil || 0 < scan.AloneCount {
		return errThreadWorkAlone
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

// Reads a worktree's remote for the agent's own checks as a save at its end does.
func (self *harnessAgent) threadScanEvs() ThreadScanEvs {
	return (&harnessWorkspaceSaver{harness: self.harness, workspace: self.workspace, name: self.name, run: self.run, profile: self.profile}).scanEvs()
}

// Connect a bundled worktree only if this agent's registered git tool permits a read.
func (self *harnessWorkspaceSaver) scanEvs() ThreadScanEvs {
	return func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
		registered, _, ok := self.harness.tools.Tool(HarnessToolGit, self.profile)
		tool, git := registered.(*GitTool)
		if !ok || !git || tool == nil || self.harness.network == nil {
			return nil, ErrGitNotConnected
		}
		client, err := tool.evsOf(ctx, self.call(), remote)
		if err != nil {
			return nil, err
		}
		return &GitEvsArgs{Evs: client, Taint: self.taint}, nil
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

// The origin that a clone in the folder of an agent of this device names, by the rules the agent's own Git is held to here.
func (self *harnessThreads) folderAccess(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, Id, error) {
	host, ok := self.store.(*harnessSidecarThreads)
	if !ok || self.harness.network == nil {
		return nil, Id{}, ErrSidecarApprovalAuthority
	}
	place, _, err := host.archivePlace()
	if err != nil {
		return nil, Id{}, err
	}
	identity := self.harness.network.Identity()
	if identity == nil {
		return nil, Id{}, ErrSidecarApprovalAuthority
	}
	return self.memberRemote(ctx, place, remote, func(listed string) bool {
		return threadContainerOriginListed(remote, listed, identity.NetworkId)
	})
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
		(ToolIdSame(remote.Network, held.Network) || ToolIdNames(remote.Network, networkId))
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
