//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// One authority for a native tool or an authenticated socket call.
// No part of the worktree is resolved on the daemon's filesystem.
type gitContainerTool struct {
	*GitTool
	// The connected harness's run whose shell calls, nil for a call of this Harness's own and for no run.
	shell *gitContainerRun
}

// Only the measured pipe can defer write review until it has verified
// the actual destination branch and predecessor in the signed store.
func (self *gitContainerTool) reviewsImportPush() {}

// Even a nominal read can update local Git state in the container.
func (self *gitContainerTool) RunTier(*HarnessCall, []byte) string { return HarnessToolTierWrite }

// A guest absolute directory and relative porcelain arguments. Only
// the measured worker may open this path or create a clone directory.
func gitContainerDir(dir string, parsed *GitParsedArgs) (string, error) {
	if !path.IsAbs(dir) || path.Clean(dir) != dir || strings.ContainsAny(dir, "\\\x00") || parsed == nil {
		return "", errGitDaemonParams
	}
	if parsed.Dir != "" && !gitPipePath(parsed.Dir) {
		return "", errGitDaemonParams
	}
	dir = path.Join(dir, parsed.Dir)
	if parsed.Command == "clone" {
		target := gitCloneDirectory(parsed.Args)
		if target == "." || !gitPipePath(target) {
			return "", errGitDaemonParams
		}
		dir = path.Join(dir, target)
	}
	if !gitPipePath(strings.TrimPrefix(dir, "/")) && dir != "/" {
		return "", errGitDaemonParams
	}
	return dir, nil
}

// This path is usable only by the registered socket handler. A caller
// cannot put its own PID, a host cwd, a project or an approval in play.
func gitContainerCaller(call *DaemonCall) bool {
	return call != nil && !call.Confirmed && call.Hello != nil && call.Hello.fromContainer && !call.Hello.Confirmed &&
		call.Hello.Mode == DaemonModeControl && call.Hello.PeerPid > 0 && call.Hello.PeerPid == call.Hello.Pid && call.Hello.Cwd == ""
}

// The same exact remote, read grant and ordinary-repo guard apply to
// both entry points. The caller cannot choose an inbox, service repo,
// another network or an unlisted repo by editing its local Git state.
func (self *gitContainerTool) remote(ctx context.Context, call *HarnessCall, owner *Sidecar, hold *HarnessHold, dir string, remote *GitRemoteUrl) (*GitEvsArgs, error) {
	if remote == nil || owner == nil || remote.RepoId == (Id{}) {
		return nil, errGitToolRepoUnlisted
	}
	network := self.harness.network
	identity := network.Identity()
	if identity == nil || remote.Network != identity.NetworkId.String() {
		return nil, errGitToolRepoUnlisted
	}
	client, err := self.networkEvs(ctx, call, remote)
	if err != nil {
		return nil, err
	}
	authorize := func(ctx context.Context, write bool) error {
		current := network.Identity()
		if current == nil || current.NetworkId != identity.NetworkId || current.SidecarId != identity.SidecarId ||
			network.RepoKind(remote.RepoId) != protocol.RepoKind_REPO_KIND_GENERAL || owner.EvsClient() != client {
			return errGitToolRepoUnlisted
		}
		live, err := self.networkEvs(ctx, call, remote)
		if err != nil || live != client {
			return errGitToolRepoUnlisted
		}
		if write {
			return harnessDesignAllow(network, self.harness.clock.Now(), harnessDesignRepoAccess(remote.RepoId, protocol.AclAction_ACL_ACTION_WRITE))
		}
		return ctx.Err()
	}
	guard := &gitContainerGuard{repo: client.Repo(remote.RepoId), hold: hold, authorize: authorize, log: owner.log}
	if scope := owner.ProgramImportWrites(); scope != nil {
		execution, ok := ctx.Value(gitImportExecutionKey{}).(ProgramImportExecution)
		if !ok || execution.NetworkId != identity.NetworkId {
			return nil, ErrProgramImportHeld
		}
		guard.importWrites, guard.execution = scope, execution
	}
	if err := guard.prepare(ctx); err != nil || guard.importWrites != nil && guard.view.DeviceId != identity.SidecarId {
		return nil, ErrHarnessHoldUnavailable
	}
	return &GitEvsArgs{Evs: client, container: guard, Directory: dir, Temporary: true, Taint: func(ctx context.Context) error {
		// Both entrances persisted the caller's taint before starting the
		// worker. Every lazy read still needs a current authorization.
		return guard.current(ctx, false)
	}}, nil
}

// The worker has just two pipes. Close both on cancellation and kill
// the entire exec leaf before releasing a failed exchange.
func gitContainerExchange(ctx context.Context, role HarnessContainer, spec *EnclaveContainerExec, settings *GitSettings, run func(GitFileSystem) *GitResult) (*GitResult, error) {
	requests, send, err := os.Pipe()
	if err != nil {
		return nil, errGitPipe
	}
	defer send.Close()
	replies, answer, err := os.Pipe()
	if err != nil {
		requests.Close()
		return nil, errGitPipe
	}
	defer replies.Close()
	spec.Stdin, spec.Stdout = requests, answer
	process, err := role.Exec(ctx, spec)
	requests.Close()
	answer.Close()
	if err != nil {
		return nil, errGitPipe
	}
	stop := context.AfterFunc(ctx, func() {
		send.Close()
		replies.Close()
		process.Kill()
	})
	defer stop()
	files := &gitPipeFS{ctx: ctx, in: replies, out: send, fileCount: settings.FileCount, storeRoot: gitContainerStoreRoot}
	result := run(files)
	finish := files.send(&gitPipeFrame{Op: "finish"})
	send.Close()
	replies.Close()
	if finish != nil {
		process.Kill()
	}
	code, err := process.Wait()
	if err != nil || code != 0 || finish != nil || result == nil || ctx.Err() != nil {
		return nil, errGitPipe
	}
	return result, nil
}

// A sealed worker entry in the agents' namespace. A shell and an edit
// container have no path to this call's pipes. No PATH search, git
// front, inherited environment or host cwd is involved.
func (self *enclaveHarnessRole) gitWorker(ctx context.Context, dir string, create bool) (*enclaveHarnessService, *EnclaveContainerExec, error) {
	self.stateLock.Lock()
	service := self.active
	self.stateLock.Unlock()
	if service == nil || service.ctx.Err() != nil || service.check(ctx) != nil {
		return nil, nil, errGitPipe
	}
	container, ok := service.container.(*EnclaveContainer)
	if !ok || container == nil || container.plan == nil {
		return nil, nil, errGitPipe
	}
	spec, err := gitContainerWorkerSpec(container.plan, dir, create)
	return service, spec, err
}

// Private execution protocol for the packaged, read-only ur binary.
const gitContainerWorkerArg = "--ur-enclave-worktree-pipe"

// Refuse a missing or mutable worker mount. The mount plan, including
// the uid layout, comes from measured boot, never a caller parameter.
func gitContainerWorkerSpec(plan *EnclaveContainerPlan, dir string, create bool) (*EnclaveContainerExec, error) {
	if plan == nil || plan.Role != EnclaveContainerRoleAgents || plan.UidBase == 0 || plan.UidCount == 0 || !path.IsAbs(plan.UrPath) || len(plan.InitArgv) == 0 {
		return nil, errGitPipe
	}
	for _, mount := range plan.Mounts {
		if mount != nil && mount.Source == plan.UrPath && mount.ReadOnly && path.IsAbs(mount.Target) && mount.Target != plan.InitArgv[0] {
			return &EnclaveContainerExec{User: "root", Argv: []string{mount.Target, gitContainerWorkerArg, dir, fmt.Sprint(create), fmt.Sprint(plan.UidBase), fmt.Sprint(plan.UidCount)}, Env: []string{"HOME=/root"}}, nil
		}
	}
	return nil, errGitPipe
}

// Captured by the authenticated handler before invoking the worktree.
type gitImportExecutionKey struct{}

// A typed Git command. The credential-bearing half stays with the
// daemon. System Git remains available to the shell in the container.
func (self *gitContainerTool) run(ctx context.Context, call *HarnessCall, params *DaemonGitRunParams) (*DaemonGitRunResult, error) {
	parsed, err := gitParseFront(params.Jj, params.Args)
	var unsupported *GitUnsupportedError
	if errors.As(err, &unsupported) {
		return &DaemonGitRunResult{Stderr: unsupported.Error() + "\n", ExitCode: unsupported.ExitCode(), Details: &GitToolDetails{Command: unsupported.Command, ExitCode: unsupported.ExitCode(), Unsupported: unsupported.Error()}}, nil
	}
	if err != nil {
		return nil, err
	}
	dir, err := gitContainerDir(params.Dir, parsed)
	if err != nil {
		return nil, err
	}
	role, ok := self.harness.container.(*enclaveHarnessRole)
	if !ok || role == nil {
		return nil, ErrHarnessContainerUnavailable
	}
	network, ok := self.harness.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil {
		return nil, errHarnessEvsUnavailable
	}
	identity := network.Identity()
	if identity == nil || params.Network != "" && params.Network != identity.NetworkId.String() {
		return nil, errGitToolRepoUnlisted
	}
	service, spec, err := role.gitWorker(ctx, dir, parsed.Command == "clone" || parsed.Command == "init")
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(service.ctx, cancel)
	defer stop()
	hold := harnessLiveHold(role, network.sidecar)
	name := gitDaemonCommitterName
	var agent *Id
	if call != nil {
		id := call.AgentId()
		agent = &id
		name = call.AgentName()
	}
	if scope := network.sidecar.ProgramImportWrites(); scope != nil {
		active, err := scope.current(life)
		if err != nil || active.NetworkId != identity.NetworkId ||
			call != nil && (call.Run() == nil || !call.Run().Tainted() || call.Run().Id() != active.RunId || call.AgentId() != active.AgentId) {
			return nil, ErrProgramImportHeld
		}
		agent = &active.AgentId
		life = context.WithValue(life, gitImportExecutionKey{}, active)
	}
	hosts, personOf := self.outside()
	if network.sidecar.ProgramImportWrites() != nil {
		// an import writes where its program says and nowhere else
		hosts, personOf = nil, nil
	}
	var outside *gitHostCall
	personWanted := false
	var fetch string
	result, err := gitContainerExchange(life, role, spec, self.settings, func(files GitFileSystem) *GitResult {
		args := &GitRunArgs{FileSystem: files, Dir: dir, Settings: self.settings, Args: parsed.Args, Quiet: parsed.Quiet, Jj: parsed.jj,
			Committer: &GitCommitter{ClientId: identity.ClientId, Name: name}, AgentId: agent, RunTainted: true,
			Connect: func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
				return self.remote(ctx, call, network.sidecar, hold, dir, remote)
			}}
		if outside = self.hostCall(life, call, hosts, files, dir); outside != nil {
			args.connectHost, args.pushHost = outside.connect, outside.push
		}
		if hosts != nil && personOf != nil {
			// asked of the person's devices, so for a commit that needs it alone
			args.Committer.readPerson = func() (*GitPerson, error) { return personOf(life) }
			args.Committer.wantPerson = func() {
				personWanted = true
				hosts.WantPerson()
			}
		}
		args.observedBranch = func(repository *GitRepository, _ *GitCommitResult, push *GitPushResult) {
			call.wrotePushed(life, repository, push)
			// one that moves nothing too: the device may have missed the push that moved it
			if repository == nil || push == nil || !push.UpToDate && push.PushId == (Id{}) || push.NewTip == nil {
				return
			}
			evs, repo, err := repository.connected()
			if err != nil || evs.container == nil || evs.container.importWrites == nil {
				return
			}
			host, ok := evs.container.importWrites.host.(ProgramImportBranchHost)
			if ok {
				fetch = host.ImportBranchPushed(life, evs.container.execution, repo.repoId, push.RemoteBranch, *push.NewTip)
			}
		}
		return GitRun(life, args)
	})
	if err != nil || life.Err() != nil || service.check(ctx) != nil {
		return nil, errGitPipe
	}
	if fetch != "" {
		result.Stderr += fetch + "\n"
	}
	if personWanted {
		result.Stderr += gitHostPersonWantedText
	}
	stdout, stderr, cut := gitCapOutput(result.Stdout, result.Stderr+parsed.Note(), self.settings.OutputByteCount, self.harness.checkedText)
	details := gitToolDetailsOf(parsed.Command, result, cut)
	if outside != nil {
		details.Outside = outside.outside
	}
	return &DaemonGitRunResult{Stdout: stdout, Stderr: stderr, ExitCode: result.ExitCode, Details: details}, nil
}

// See harnessContainerTool.
func (self *gitContainerTool) entersContainer([]byte) bool { return true }

// Native calls always persist the crossing and taint first, including
// commands that normally read only. Refresh names after failed writes.
func (self *gitContainerTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil || call.Run().harness != self.harness || call.Profile() != HarnessProfileEnclave ||
		call.Workspace() == nil || call.Workspace().container == nil || !call.Workspace().container.belongsTo(self.harness.container) {
		return nil, ErrHarnessContainerUnavailable
	}
	if err := call.Run().Taint(ctx, harnessContainerTaint); err != nil {
		return nil, err
	}
	argv, err := self.argv(call, args)
	if err != nil {
		return nil, err
	}
	result, err := self.run(ctx, call, &DaemonGitRunParams{Args: argv, Dir: "/"})
	if scan := call.rescanContainerFiles(self.harness.container); scan != nil {
		return nil, scan
	}
	if err != nil {
		return nil, err
	}
	text := result.Stdout + result.Stderr
	if result.ExitCode != 0 {
		text += fmt.Sprintf("exit status %d\n", result.ExitCode)
	}
	details, err := json.Marshal(result.Details)
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: text, Details: details, Trust: HarnessToolUntrusted}, nil
}

// Never install the desktop daemon's Git methods on this dispatcher. As there, a command is as long as the history it
// moves, and an import's push asks its person's device at each step besides (§43.10).
func (self *Sidecar) gitContainerMethod() *DaemonMethod {
	return &DaemonMethod{Name: DaemonMethodGitRun, Long: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		if !gitContainerCaller(call) {
			return nil, ErrEnclaveContainerCaller
		}
		params := &DaemonGitRunParams{}
		if json.Unmarshal(call.Params, params) != nil || len(params.Args) == 0 {
			return nil, errGitDaemonParams
		}
		harness, err := self.Harness()
		if err != nil || harness == nil || harness.profile() != HarnessProfileEnclave {
			return nil, ErrHarnessContainerUnavailable
		}
		tool := &gitContainerTool{GitTool: NewGitTool(harness, nil)}
		if runId := call.Hello.containerRunId; runId != nil {
			tool.shell = &gitContainerRun{sidecar: self, runId: *runId}
		}
		return tool.run(ctx, nil, params)
	}}
}
