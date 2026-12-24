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
		if existing, err := self.refs.Read(target); err != nil {
			return nil, err
		} else if existing != nil {
			return nil, ErrGitBranchExists
		}
		tip, err := self.refs.ResolveHead()
		if err != nil {
			return nil, err
		}
		if tip != nil {
			if err := self.refs.Update(target, *tip, nil); err != nil {
				return nil, err
			}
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

// The run is idle. A failure leaves the original workspace in place for recovery, including when a
// repository has independent branches or stashes that a snapshot of the checked-out files cannot carry.
func (self *harnessAgent) closeThreadWorkspace(outcome harnessCloseOutcome) error {
	if outcome == harnessRunCut && self.profile == HarnessProfileLocal {
		// there is no network to save it in, so its own files say whether it is saved already
		if self.harness.workspaceUnsaved(context.Background(), self.workspace.HostPath(), self.workspace.lock.madeSeconds()) {
			return self.workspace.keep()
		}
		return self.workspace.Remove()
	}
	if self.harness.threads == nil || self.profile != HarnessProfileLocal {
		return self.workspace.Remove()
	}
	store := self.harness.threads.store
	settings := store.Settings()
	ctx, cancel := context.WithTimeout(context.Background(), settings.EndCheckTimeout)
	defer cancel()
	root := self.workspace.HostPath()
	repos, held := threadFindFolderRepositories(ctx, root)
	if held != nil {
		return errors.Join(fmt.Errorf("work retained locally: %w", held), self.workspace.keep())
	}
	for _, directory := range repos.gitDirectories {
		if count, err := threadGitDirectoryAlone(ctx, directory, self.workspace.lock.madeSeconds(), settings); err != nil || 0 < count {
			held = errors.Join(held, err, errThreadWorkAlone)
		}
	}
	for _, repo := range repos.worktrees {
		if err := self.saveThreadWorktree(ctx, repo, store); err != nil {
			held = errors.Join(held, err)
		}
	}
	if held != nil {
		return errors.Join(fmt.Errorf("work retained locally: %w", held), self.workspace.keep())
	}
	return self.workspace.Remove()
}

// Recheck at cleanup, independently of the model. Only the registered git tool's client,
// its ordinary listing rules, and an explicit write grant allow the run's open branch.
func (self *harnessAgent) saveThreadWorktree(ctx context.Context, path string, store HarnessThreads) error {
	since := self.workspace.lock.madeSeconds()
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: path, Settings: store.Settings(), Evs: self.threadScanEvs(), AloneSince: &since})
	if err != nil {
		return err
	}
	if scan.Unverified != nil {
		return scan.Unverified
	}
	if len(scan.Findings) == 0 && scan.AloneCount == 0 {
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
	save := 0 < scan.AloneCount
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
	call := NewHarnessCall(&HarnessCallArgs{Run: self.run, AgentName: self.name, Profile: self.profile, ToolName: HarnessToolGit, Workspace: self.workspace})
	client, err := tool.evsOf(ctx, call, remote)
	if err != nil {
		return err
	}
	defer repo.Close()
	evsArgs := &GitEvsArgs{Evs: client, Directory: opened.mainDirectory, Temporary: true, Taint: func(ctx context.Context) error {
		if err := self.run.Taint(ctx, RunTaintUntrustedData); err != nil {
			return err
		}
		return gitMarkUntrusted(fileSystem)
	}}
	if err := repo.Connect(evsArgs); err != nil {
		return err
	}
	source := harnessThreadSourceOf(self.run.Id(), self.id, self)
	if _, err = repo.PreserveThreadWorkspace(ctx, &ThreadWorkspaceArgs{Source: source, Store: store, Committer: &GitCommitter{ClientId: *clientId, Name: self.name}, RunTainted: self.run.Tainted() || gitWorktreeUntrusted(fileSystem)}); err != nil {
		return err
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
	t := v.Thread
	remote, err := ParseGitRemoteUrl(t.Where.Repository)
	if err != nil {
		return refused()
	}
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
	if !ok || info.Url != t.Where.Repository {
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
