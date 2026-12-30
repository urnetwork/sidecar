//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// ur git's daemon side (DESIGN-COMPUTE §13.8, §13.6; GIT-M13-07): the bundled git's porcelain for people and for the
// processes they run, on a host with no system git, an image being built or a locked-down machine. The CLI sends argv
// and its absolute working directory to git.run, which answers git's text and exit status:
//
//	whitelist  gitParseArgs as the git tool reads it; an unsupported command answers "not supported by ur git;
//	           supported: …", writes nothing, and is counted by name in the network's local state (git.status, which
//	           `ur status`'s git line shows; nothing sends the counts anywhere)
//	worktree   the directory the command runs in, -C's within it, which must be a worktree's top: one below it is
//	           named and refused, since git reads a path argument from where it runs and the porcelain from the top
//	           (incomplete: paths are not rebased); clone makes <dir> (the repo's id where none is named) there, and
//	           init takes it
//	network    a remote's <net> resolved to the daemon's hosted network, through that network's evs client; a command
//	           no remote names (a commit with no remote, the counts) takes §5.8's network: params' network, else the
//	           working directory's .ur, else the only network hosted
//	guard      a harness run's command reaches the remotes its evs tools may (evs_content_guard.go), and no other
//	taint      a fetch that meets an untrusted push taints, fsynced, each run of the network whose harness process is
//	           an ancestor of the caller (Sidecar.TaintAncestorRuns, by the peer pid the system reports, never one the
//	           caller writes) before the worktree's first byte, and marks the worktree, so a later command on it taints
//	           the caller's ancestors first; a caller whose process cannot be read gets no untrusted content
//	init       a new repository is the person's to make: `init ur://<net>` in their own shell makes one named like the
//	           folder (git_repositories.go), and is refused below a harness process, to an agent's call and to a caller
//	           whose process can't be read. A folder that is a repository already makes none
//	commits    this sidecar's client as committer (owner decision 81), the session's agent's label as its name, else
//	           "ur"; a push's provenance tainted where a harness process is the caller's ancestor or the caller cannot
//	           be read, its agent the session's
//	answers    stdout and stderr apart, together at most GitSettings.OutputByteCount bytes with the cut said, the exit
//	           status, and the details the git tool gives
//	support    each settled fetch or push command writes its enumerated outcome once to the support log (§28.7)
//
// The call is held to the daemon's request bound (SidecarLocalSettings.RequestTimeout), so a clone or fetch of a long
// history can pass it (incomplete: no longer bound for a git call). In an enclave the agents' container reaches git.run
// through a separate, restricted handler on its container socket (git_container_linux.go).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The daemon's git methods.
const (
	DaemonMethodGitRun    = "git.run"
	DaemonMethodGitStatus = "git.status"
	DaemonMethodGitFront  = "git.front"
)

// The committer name a call with no agent commits under.
const gitDaemonCommitterName = "ur"

var (
	// git.run's params that do not read.
	errGitDaemonParams = errors.New("git.run takes args, git's argv, and dir, the absolute directory it runs in")
	// A worktree holding what an untrusted push brought, with no caller's runs to taint first.
	errGitDaemonUntrusted = errors.New("this worktree holds what an untrusted push brought, and the caller's runs cannot be tainted before it is read")
)

// What git.run reaches of a hosted network: *Sidecar's own, or a test's.
type DaemonGitNetwork interface {
	// The network's evs client, nil while it holds none.
	EvsClient() *EvsClient
	// Who the network's calls act as, nil before enrollment.
	Identity() *SidecarIdentity
	// The network's sealed local state, where the unsupported counts are kept.
	LocalStore() SidecarStore
	// Taints, fsynced, each run of the network whose harness process is an ancestor of pid.
	TaintAncestorRuns(ctx context.Context, pid int) error
	// Whether a harness process of the network's runs is an ancestor of pid.
	HarnessAncestor(ctx context.Context, pid int) bool
}

var _ DaemonGitNetwork = (*Sidecar)(nil)

// A hosted network where a person makes a repository from their shell: *Sidecar, or a test's.
type daemonGitRepositoryMaker interface {
	makeGitRepository(ctx context.Context, name string) (*GitRepositoryView, error)
}

var _ daemonGitRepositoryMaker = (*Sidecar)(nil)

// Makes the repository of init in worktree, named like its folder. What refuses it is a sentence for the terminal.
func gitDaemonInitNew(ctx context.Context, maker daemonGitRepositoryMaker, worktree string, fileSystem GitFileSystem) (Id, error) {
	if _, err := fileSystem.Lstat(".git"); err == nil {
		return Id{}, errors.New("this folder is a git repository already. Make one with `ur repo create <name>`, and add its address here as the remote")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Id{}, err
	}
	made, err := maker.makeGitRepository(ctx, filepath.Base(worktree))
	if err == nil {
		return made.RepoId, nil
	}
	refusal := GitRepositoryRefusalOf(err)
	if refusal == nil {
		return Id{}, err
	}
	if made != nil && made.Address != "" && !made.Unfinished {
		return Id{}, fmt.Errorf("%s Its address: %s", refusal.Message, made.Address)
	}
	return Id{}, errors.New(refusal.Message)
}

// What git.run and git.status act through. A nil Network takes the call's own network; a nil FileSystem takes
// NewGitOsFileSystem; a nil Settings takes DefaultGitSettings.
type DaemonGitBackends struct {
	// The hosted network name names, "" for §5.8's rule on the call: the daemon's ResolveNetwork and
	// SidecarForNetwork.
	Network func(call *DaemonCall, name string) (DaemonGitNetwork, error)
	// A worktree directory's file system.
	FileSystem func(dir string) (GitFileSystem, func() error, error)
	Settings   *GitSettings
	// The daemon's instance provides the process ring when no resolved Sidecar has a writer.
	Instance *SidecarInstance
	// The fallback ring for a custom backend. Nil takes the instance's ring.
	SupportLog SupportLogWriter
}

// The settings the backends' git runs with.
func (self *DaemonGitBackends) gitSettings() *GitSettings {
	if self.Settings == nil {
		return DefaultGitSettings()
	}
	return self.Settings
}

// The hosted network name names on call, "" for §5.8's.
func (self *DaemonGitBackends) networkFor(call *DaemonCall, name string) (DaemonGitNetwork, error) {
	if self.Network != nil {
		return self.Network(call, name)
	}
	if call.Sidecar == nil {
		return nil, errors.New("no network is hosted for the call")
	}
	return call.Sidecar, nil
}

// A worktree directory's file system, and what closes it.
func (self *DaemonGitBackends) openDirectory(dir string) (GitFileSystem, func() error, error) {
	if self.FileSystem != nil {
		return self.FileSystem(dir)
	}
	return NewGitOsFileSystem(dir, nil)
}

// Taints the runs a call comes from, by its process's id, before what an untrusted push brought is read.
func gitDaemonTaint(ctx context.Context, network DaemonGitNetwork, pid int) error {
	if network == nil || pid <= 0 {
		return errors.New("the caller's process cannot be read, so nothing untrusted is fetched")
	}
	return network.TaintAncestorRuns(ctx, pid)
}

// How a call's worktree reaches remote's repo on network: its evs client, once the guard admits a harness run's call to
// the whole repo; the caller's runs tainted, then the worktree marked, before what an untrusted push brought lands.
// directory is GitEvsArgs.Directory.
func gitDaemonConnection(ctx context.Context, call *DaemonCall, network DaemonGitNetwork, remote *GitRemoteUrl, directory string, fileSystem GitFileSystem) (*GitEvsArgs, error) {
	client := network.EvsClient()
	if client == nil {
		return nil, ErrGitNotConnected
	}
	if err := call.admitRepo(ctx, client.Repo(remote.RepoId)); err != nil {
		return nil, err
	}
	pid := 0
	if call.Hello != nil {
		pid = int(call.Hello.PeerPid)
	}
	return &GitEvsArgs{Evs: client, Directory: directory, Taint: func(ctx context.Context) error {
		if err := gitDaemonTaint(ctx, network, pid); err != nil {
			return err
		}
		return gitMarkUntrusted(fileSystem)
	}}, nil
}

// git.run's params.
type DaemonGitRunParams struct {
	// git's argv after git.
	Args []string `json:"args"`
	// Args are ur jj's, over the same repository.
	Jj bool `json:"jj,omitempty"`
	// The absolute directory the command runs in: the caller's working directory.
	Dir string `json:"dir"`
	// The network a command no remote names takes, "" for §5.8's rule.
	Network string `json:"network,omitempty"`
}

// git.run's answer.
type DaemonGitRunResult struct {
	Stdout   string          `json:"stdout"`
	Stderr   string          `json:"stderr"`
	ExitCode int             `json:"exit_code"`
	Details  *GitToolDetails `json:"details,omitempty"`
}

// git.status's params.
type DaemonGitStatusParams struct {
	Network string `json:"network,omitempty"`
}

// git.status's answer: the unsupported commands' counts, the most counted first.
type DaemonGitStatusResult struct {
	Unsupported []*GitUnsupportedCount `json:"unsupported"`
}

// git.front's params: which front end the person's agents get next, jj or git, nil to ask alone (git_front.go).
type DaemonGitFrontParams struct {
	Network string `json:"network,omitempty"`
	Jj      *bool  `json:"jj,omitempty"`
}

// git.front's answer: whether the agents get jj.
type DaemonGitFrontResult struct {
	Jj bool `json:"jj"`
}

// The worktree a command in dir runs in: dir or the nearest directory above it holding a .git, "" for none.
func gitFindWorktree(dir string) string {
	for at := filepath.Clean(dir); ; {
		if _, err := os.Lstat(filepath.Join(at, ".git")); err == nil {
			return at
		}
		parent := filepath.Dir(at)
		if parent == at {
			return ""
		}
		at = parent
	}
}

// The directory a clone run in dir makes, as git reads its argument: an absolute one is itself, any other lies under dir.
func gitDaemonCloneDirectory(dir string, name string) string {
	name = filepath.FromSlash(name)
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	return filepath.Join(dir, name)
}

// The network remote's <net> names, where args name a remote: clone's and init's, else the worktree's own.
func gitDaemonRemoteNetwork(ctx context.Context, parsed *GitParsedArgs, fileSystem GitFileSystem, settings *GitSettings) string {
	switch parsed.Command {
	case "clone", "init":
		for _, arg := range parsed.Args[1:] {
			if rest, found := strings.CutPrefix(arg, gitRemoteScheme); found {
				network, _, _ := strings.Cut(rest, "/")
				return network
			}
		}
		return ""
	}
	repository, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: fileSystem, Settings: settings})
	if err != nil {
		return ""
	}
	remote, err := ParseGitRemoteUrl(repository.Remote())
	if err != nil {
		return ""
	}
	return remote.Network
}

// Where worktree add, list and remove reach for a caller on this host: anywhere the daemon's user does, a path read
// from the worktree the command runs in.
func gitDaemonWorktrees(opened *gitOpenedWorktree, worktree string, fileSystemOf func(dir string) (GitFileSystem, func() error, error)) *GitWorktreeDirectories {
	return &GitWorktreeDirectories{
		Main: opened.mainDirectory, Own: worktree,
		Resolve: func(name string) (string, error) {
			if !filepath.IsAbs(name) {
				name = filepath.Join(worktree, filepath.FromSlash(name))
			}
			return filepath.Clean(name), nil
		},
		Show: func(directory string) string { return directory },
		Open: func(directory string, create bool) (GitFileSystem, func() error, error) {
			if create {
				if err := os.MkdirAll(directory, 0o755); err != nil {
					return nil, nil, err
				}
			}
			return fileSystemOf(directory)
		},
		Remove: os.Remove,
	}
}

// Records one explicit transfer's final outcome. GitRun assigns exit 1 to a rejected push, including a rejected
// tag push. Other failures share a class because the command's printed error is not a support-log field.
func recordGitDaemonTransfer(network DaemonGitNetwork, fallback SupportLogWriter, command string, exitCode int) {
	var operation SupportLogGitOperation
	switch command {
	case "fetch":
		operation = SupportLogGitOperationFetch
	case "push":
		operation = SupportLogGitOperationPush
	default:
		return
	}
	writer := fallback
	if hosted, ok := network.(*Sidecar); ok && hosted != nil && hosted.settings != nil && hosted.settings.SupportLog != nil {
		writer = hosted.settings.SupportLog
	}
	if writer == nil {
		return
	}
	if exitCode == 0 {
		writer.Event(SupportLogCodeGitTransferCompleted, SupportLogFieldGitOperation(operation))
		return
	}
	reason := SupportLogGitFailureOther
	if operation == SupportLogGitOperationPush && exitCode == 1 {
		reason = SupportLogGitFailureRejected
	}
	writer.Event(SupportLogCodeGitTransferFailed, SupportLogFieldGitOperation(operation), SupportLogFieldGitFailure(reason))
}

// The daemon's git methods over backends: git.run, git.status and git.front, none a Confirm one (they sign nothing a person
// alone may) and none bound to one network, since a worktree's remote names its own. The daemon's composition
// registers them with RegisterMethod.
func DaemonGitMethods(backends *DaemonGitBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonGitBackends{}
	}
	settings := backends.gitSettings()
	fallbackSupportLog := backends.SupportLog
	if fallbackSupportLog == nil && backends.Instance != nil {
		fallbackSupportLog = backends.Instance.supportLog
	}
	decode := func(call *DaemonCall, params any) error {
		if len(call.Params) == 0 {
			return nil
		}
		decoder := json.NewDecoder(strings.NewReader(string(call.Params)))
		decoder.DisallowUnknownFields()
		return decoder.Decode(params)
	}
	countsOf := func(call *DaemonCall, network string) (*GitUnsupportedCounts, error) {
		held, err := backends.networkFor(call, network)
		if err != nil {
			return nil, err
		}
		return NewGitUnsupportedCounts(held.LocalStore(), settings)
	}
	run := func(ctx context.Context, call *DaemonCall) (any, error) {
		params := &DaemonGitRunParams{}
		if err := decode(call, params); err != nil || params.Args == nil || !filepath.IsAbs(params.Dir) {
			return nil, errGitDaemonParams
		}
		parsed, err := gitParseFront(params.Jj, params.Args)
		unsupported := (*GitUnsupportedError)(nil)
		if errors.As(err, &unsupported) {
			if unsupported.Flag == "" && unsupported.Command != "" && !params.Jj {
				if counts, err := countsOf(call, params.Network); err == nil {
					// counted by name alone; a count that fails to keep fails nothing of the answer
					counts.Count(unsupported.Command)
				}
			}
			return &DaemonGitRunResult{
				Stderr: unsupported.Error() + "\n", ExitCode: unsupported.ExitCode(),
				Details: &GitToolDetails{Command: unsupported.Command, ExitCode: unsupported.ExitCode(), Unsupported: unsupported.Error()},
			}, nil
		}
		if err != nil {
			return nil, err
		}
		dir := filepath.Join(params.Dir, filepath.FromSlash(parsed.Dir))
		worktree, prefix := dir, ""
		switch parsed.Command {
		case "clone":
			worktree = gitDaemonCloneDirectory(dir, gitCloneDirectory(parsed.Args))
			fallthrough
		case "init":
			if err := os.MkdirAll(worktree, 0o755); err != nil {
				return nil, err
			}
		default:
			if worktree = gitFindWorktree(dir); worktree == "" {
				return &DaemonGitRunResult{Stderr: "fatal: not a git repository (or any of the parent directories): .git\n", ExitCode: 128}, nil
			}
			if below, err := filepath.Rel(worktree, dir); err != nil || below != "." {
				prefix = filepath.ToSlash(below)
				if info, statErr := os.Stat(dir); statErr != nil || !info.IsDir() {
					return &DaemonGitRunResult{Stderr: "fatal: cannot change to " + gitQuotedName(dir) + ": No such file or directory\n", ExitCode: 128}, nil
				}
				if err != nil || harnessInGit(prefix) {
					return &DaemonGitRunResult{Stderr: "fatal: this operation must be run in a work tree\n", ExitCode: 128}, nil
				}
				if params.Jj {
					return &DaemonGitRunResult{Stderr: "fatal: ur jj runs at a worktree's top directory: run it in " + harnessNoteWord(worktree) + "\n", ExitCode: 128}, nil
				}
			}
		}
		opened, err := openGitWorktree(worktree, backends.openDirectory)
		if err != nil {
			return nil, err
		}
		defer opened.close()
		fileSystem := opened.GitFileSystem
		pid := 0
		if call.Hello != nil {
			pid = int(call.Hello.PeerPid)
		}
		// the network a command's commits and fetches take: the worktree's remote's, else §5.8's
		var network DaemonGitNetwork
		if name := gitDaemonRemoteNetwork(ctx, parsed, fileSystem, settings); name != "" {
			network, _ = backends.networkFor(call, name)
		} else {
			network, _ = backends.networkFor(call, params.Network)
		}
		if gitWorktreeUntrusted(fileSystem) {
			if err := gitDaemonTaint(ctx, network, pid); err != nil {
				return nil, fmt.Errorf("%w: %w", errGitDaemonUntrusted, err)
			}
		}
		transferNetwork := network
		connect := func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
			held, err := backends.networkFor(call, remote.Network)
			if err != nil {
				return nil, err
			}
			transferNetwork = held
			return gitDaemonConnection(ctx, call, held, remote, opened.mainDirectory, fileSystem)
		}
		runArgs := &GitRunArgs{
			FileSystem: fileSystem, Dir: worktree, Prefix: prefix, Root: filepath.ToSlash(worktree), Settings: settings, Args: parsed.Args, Quiet: parsed.Quiet, Jj: parsed.jj, Connect: connect,
			Worktrees: gitDaemonWorktrees(opened, worktree, backends.openDirectory),
		}
		if network != nil {
			if identity := network.Identity(); identity != nil {
				name := gitDaemonCommitterName
				if call.Agent != nil && call.Agent.Label != "" {
					name = call.Agent.Label
				}
				runArgs.Committer = &GitCommitter{ClientId: identity.ClientId, Name: name}
			}
			// a push from under a harness, or from a caller the daemon cannot name, carries a tainted run's bit
			runArgs.RunTainted = pid <= 0 || network.HarnessAncestor(ctx, pid)
			if maker, ok := network.(daemonGitRepositoryMaker); ok && !runArgs.RunTainted && call.Agent == nil && call.Hello.Agent == "" && !call.Hello.fromContainer {
				runArgs.CreateRepo = func(ctx context.Context, name string) (Id, error) {
					if call.UnderHarness(ctx) {
						return Id{}, ErrDaemonMethodPersonOnly
					}
					// the command in the person's own shell is their yes (§11.11, "A new repository")
					ctx, end := withStatementCall(ctx, SidecarActConfirmed)
					defer end()
					return gitDaemonInitNew(ctx, maker, worktree, fileSystem)
				}
			}
		}
		if call.Agent != nil {
			runArgs.AgentId = call.Agent.Id
		}
		result := GitRun(ctx, runArgs)
		recordGitDaemonTransfer(transferNetwork, fallbackSupportLog, strings.TrimPrefix(parsed.Command, "git "), result.ExitCode)
		stdout, stderr, cut := gitCapOutput(result.Stdout, result.Stderr+parsed.Note(), settings.OutputByteCount, nil)
		return &DaemonGitRunResult{Stdout: stdout, Stderr: stderr, ExitCode: result.ExitCode, Details: gitToolDetailsOf(parsed.Command, result, cut)}, nil
	}
	status := func(ctx context.Context, call *DaemonCall) (any, error) {
		params := &DaemonGitStatusParams{}
		if err := decode(call, params); err != nil {
			return nil, errors.New("git.status takes network alone")
		}
		counts, err := countsOf(call, params.Network)
		if err != nil {
			return nil, err
		}
		held, err := counts.Read()
		if err != nil {
			return nil, err
		}
		return &DaemonGitStatusResult{Unsupported: held}, nil
	}
	front := func(ctx context.Context, call *DaemonCall) (any, error) {
		params := &DaemonGitFrontParams{}
		if err := decode(call, params); err != nil {
			return nil, errors.New("git.front takes network and jj alone")
		}
		held, err := backends.networkFor(call, params.Network)
		if err != nil {
			return nil, err
		}
		if params.Jj != nil {
			if err := setGitFrontJj(held.LocalStore(), *params.Jj); err != nil {
				return nil, err
			}
		}
		jj, err := gitFrontJj(held.LocalStore())
		return &DaemonGitFrontResult{Jj: jj}, err
	}
	return []*DaemonMethod{
		// a clone, a fetch and a push are as long as the history they move
		{Name: DaemonMethodGitRun, Long: true, Handler: run},
		{Name: DaemonMethodGitStatus, Handler: status},
		{Name: DaemonMethodGitFront, Handler: front},
	}
}
