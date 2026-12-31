//go:build !ios_extension && !sidecar_http

// One porcelain command on a worktree (DESIGN-COMPUTE §13.5; R-GIT-3; GIT-M13-05): GitRun takes argv as an agent or a
// person types it after `git`, runs the command and answers what stock git would print, its exit status, and for the
// UI the details §13.6 names (a file list for status, a structured diff for diff and show).
//
//	commands  init, clone, status, add, rm, mv, commit, log, show, branch, switch, checkout, restore and reset
//	          (GIT-M13-05), diff (GIT-M13-04), fetch and push (GIT-M13-02, GIT-M13-03), merge and pull (GIT-M13-06),
//	          stash, tag and grep (GIT-M14-01), and worktree (§52.8's Q-JJ-7); each takes §13.5's flags alone
//	parsing   each command reads its own flags, `--` ending them; a flag it does not take answers git's
//	          `error: unknown option` and exit 129 before anything is read or written, never passing through to a
//	          default. The git tool's whitelist and its `not supported by ur git` answers are GIT-M13-07's, over this
//	          (gitParseArgs)
//	answers   stdout and stderr as stock git splits them, no color and no pager ever; a refusal is git's `fatal:` (exit
//	          128) or `error:` (exit 1) line, naming paths and refs the worktree holds and never content (I-13)
//	evs       a repository with a remote is connected through the caller's Connect, which resolves the remote's
//	          <net> to its network's evs client and the run's taint, before the command runs, so a lazily fetched
//	          blob taints as GIT-M13-02 says; a command with no Connect reaches no EVS
//
// Safe for concurrent use as its file systems are: each call opens its own repository.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// What one command runs with.
type GitRunArgs struct {
	// Told of each repository the command opens or makes, GitRun's own, which settles and closes it.
	opened func(repository *GitRepository)
	// What the command changes: its repository before it, as soon as it is open, and once more after it. Installed only by
	// the local Harness.
	changed *gitChanged
	// Installed only by the local Harness, never by the command parser.
	observedBranch func(*GitRepository, *GitCommitResult, *GitPushResult)
	// Why files may not be removed now, asked by rm before it removes any. nil asks nobody.
	removes func(repository *GitRepository, paths []string) error
	// Told what a clone made, and what it wasn't made for. Installed only by the local Harness.
	cloned func(cloned *gitCloned)
	// Told of an add that ended well, with its paths from the worktree's top, none for the whole of it. Installed only by the
	// local Harness.
	added func(repository *GitRepository, paths []string)
	// Told of a commit that found nothing to commit. Installed only by the local Harness.
	idle func(repository *GitRepository, status *GitStatus)
	// The worktree's file system, its root the worktree: an empty one for clone and init, which make one there.
	FileSystem GitFileSystem
	// The worktree's directory as messages name it.
	Dir string
	// The folder that the command runs in, from the worktree's top, "" for the top itself (git_run_folder.go).
	Prefix string
	// The worktree's whole path as the caller names it, "" for none: a path given below it is one of the worktree's.
	Root string
	// What each path was given as, for messages. GitRun's own.
	givenPaths map[string]string
	Settings   *GitSettings
	// argv after `git`: the command and its arguments.
	Args []string
	// Prints nothing where the command ends well, as git does for -q. Warnings stay.
	Quiet bool
	// Args are ur jj's (jj_run.go), over the same repository.
	Jj bool
	// Resolves a remote's <net> to its network's evs client and the run's taint, refusing a repo the agent may not
	// reach (the git tool's refuses one evs_repos does not list, GIT-M13-07); nil reaches no EVS.
	Connect func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error)
	// What reaches a repository on an outside host by the address given (git_host_remote.go); nil reaches none.
	connectHost func(address string) (*GitHostRemoteArgs, error)
	// Sends a push to an outside host once the person approved it; its error says what became of it.
	pushHost func(ctx context.Context, repository *GitRepository, push *GitHostPush, ask *gitHostPushAsk) error
	// The directories worktree add, list and remove may reach; nil refuses them.
	Worktrees *GitWorktreeDirectories
	// Makes a new repo for init where the policy lets this agent; nil refuses.
	CreateRepo GitCreateRepo
	// This sidecar's client and the agent's name, which every commit carries (owner decision 81).
	Committer *GitCommitter
	// The writing run's tainted bit and agent, which a push's provenance carries.
	RunTainted bool
	AgentId    *Id
}

// What one command answered: git's text, split as git splits it, its exit status, and the UI's details (a
// *GitStatusDetails for status, a *GitDiffDetails for diff and show, nil for the rest).
type GitResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Details  any
}

// One command's output as it is built.
type gitRunOutput struct {
	stdout   strings.Builder
	stderr   strings.Builder
	exitCode int
	details  any
}

// Adds lines to standard output, each ended by a newline.
func (self *gitRunOutput) out(lines ...string) {
	for _, line := range lines {
		self.stdout.WriteString(line)
		self.stdout.WriteByte('\n')
	}
}

// Adds lines to standard error, each ended by a newline.
func (self *gitRunOutput) err(lines ...string) {
	for _, line := range lines {
		self.stderr.WriteString(line)
		self.stderr.WriteByte('\n')
	}
}

// A refusal as git prints it: `fatal:` and 128, or `error:` and 1.
func (self *gitRunOutput) fail(code int, err error) {
	prefix := "fatal: "
	if code != 128 {
		prefix = "error: "
	}
	text := strings.TrimPrefix(err.Error(), "git: ")
	conflict := (*GitCheckoutConflictError)(nil)
	if errors.As(err, &conflict) {
		prefix = ""
	}
	self.err(prefix + text)
	self.exitCode = code
}

// An unknown flag, as git's parse-options answers it.
type gitUnknownOptionError struct {
	option string
}

// The refusal as git's option parser words it: `unknown option` for a long flag, `unknown switch` for a short one.
func (self *gitUnknownOptionError) Error() string {
	if strings.HasPrefix(self.option, "--") {
		return fmt.Sprintf("unknown option `%s'", strings.TrimPrefix(self.option, "--"))
	}
	return fmt.Sprintf("unknown switch `%s'", strings.TrimPrefix(self.option, "-"))
}

// One command's arguments as it reads them.
type gitArgs struct {
	args []string
	at   int
	// past `--`: paths alone
	paths bool
}

// The next argument, false at the end.
func (self *gitArgs) next() (string, bool) {
	if self.at == len(self.args) {
		return "", false
	}
	arg := self.args[self.at]
	self.at += 1
	return arg, true
}

// A flag's value: what follows = or the flag's letters, else the next argument.
func (self *gitArgs) value(arg string, long string, short string) (string, bool, error) {
	switch {
	case long != "" && arg == long, short != "" && arg == short:
		value, ok := self.next()
		if !ok {
			return "", true, fmt.Errorf("switch `%s' requires a value", strings.TrimLeft(arg, "-"))
		}
		return value, true, nil
	case long != "" && strings.HasPrefix(arg, long+"="):
		return strings.TrimPrefix(arg, long+"="), true, nil
	case short != "" && strings.HasPrefix(arg, short) && len(arg) > len(short):
		return strings.TrimPrefix(arg, short), true, nil
	}
	return "", false, nil
}

// Runs one command: see the file header.
func GitRun(ctx context.Context, args *GitRunArgs) *GitResult {
	out := &gitRunOutput{}
	settings := args.Settings
	if settings == nil {
		settings = DefaultGitSettings()
	}
	if len(args.Args) == 0 {
		out.err("usage: git <command> [<args>]")
		return &GitResult{Stderr: out.stderr.String(), ExitCode: 1}
	}
	command, rest := args.Args[0], &gitArgs{args: args.Args[1:]}
	run := map[string]func(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error{
		"init": gitRunInit, "clone": gitRunClone, "status": gitRunStatus, "add": gitRunAdd, "rm": gitRunRm,
		"mv": gitRunMv, "commit": gitRunCommit, "log": gitRunLog, "show": gitRunShow, "branch": gitRunBranch,
		"switch": gitRunSwitch, "checkout": gitRunCheckout, "restore": gitRunRestore, "reset": gitRunReset,
		"diff": gitRunDiff, "fetch": gitRunFetch, "push": gitRunPush, "merge": gitRunMerge, "pull": gitRunPull,
		"stash": gitRunStash, "tag": gitRunTag, "grep": gitRunGrep,
		"worktree": gitRunWorktree,
	}[command]
	reads := gitRunReads[command]
	if args.Jj {
		run, reads = jjRun, false
	}
	if run == nil {
		out.err(fmt.Sprintf("git: '%s' is not a git command. See 'git --help'.", command))
		return &GitResult{Stderr: out.stderr.String(), ExitCode: 1}
	}
	opened := []*GitRepository{}
	held := *args
	held.givenPaths = map[string]string{}
	held.opened = func(repository *GitRepository) {
		opened = append(opened, repository)
		if args.changed != nil {
			args.changed.opened(ctx, repository)
		}
	}
	err := run(ctx, &held, settings, rest, out)
	if args.changed != nil {
		for _, repository := range opened {
			args.changed.ended(ctx, repository)
		}
	}
	if args.Quiet && err == nil && out.exitCode == 0 {
		out.stdout.Reset()
		warnings := []string{}
		for line := range strings.Lines(out.stderr.String()) {
			if strings.HasPrefix(line, "warning: ") {
				warnings = append(warnings, line)
			}
		}
		out.stderr.Reset()
		out.stderr.WriteString(strings.Join(warnings, ""))
	}
	for _, repository := range opened {
		// a command a full disk stopped has said so, and what comes here would only meet the same disk
		if !reads && !gitDiskFull(err) {
			if settleErr := repository.settle(ctx); settleErr != nil {
				if gitDiskFull(settleErr) {
					settleErr = ErrGitDiskFull
				}
				// the history stays whole in the worktree, and the next command that writes moves it
				out.err("warning: this worktree's history was not moved to the device's store: " + strings.TrimPrefix(settleErr.Error(), "git: "))
			}
			if packErr := repository.packContainerStore(ctx); packErr != nil {
				out.err("warning: this container's git store was not packed: " + strings.TrimPrefix(packErr.Error(), "git: "))
			}
		}
		if closeErr := repository.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		unknown := (*gitUnknownOptionError)(nil)
		switch {
		case errors.As(err, &unknown):
			out.err("error: " + unknown.Error())
			out.exitCode = 129
		case out.exitCode == 0:
			out.fail(128, err)
		}
	}
	stderr := out.stderr.String()
	if out.exitCode != 0 {
		stderr = held.asGiven(stderr)
	}
	return &GitResult{Stdout: out.stdout.String(), Stderr: stderr, ExitCode: out.exitCode, Details: out.details}
}

// The commands that make no object, after which nothing of the worktree is moved to the device's store (git_borrow.go).
var gitRunReads = map[string]bool{"init": true, "status": true, "log": true, "show": true, "diff": true, "grep": true, "worktree": true}

// The worktree's repository, connected to its remote's evs where the caller resolves one.
func gitRunOpen(ctx context.Context, args *GitRunArgs, settings *GitSettings) (*GitRepository, error) {
	repository, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: args.FileSystem, Settings: settings})
	if err != nil {
		return nil, err
	}
	if args.opened != nil {
		args.opened(repository)
	}
	if remote := repository.Remote(); gitHostRemote(remote) {
		if args.connectHost == nil {
			return nil, ErrGitHostNone
		}
		hostArgs, err := args.connectHost(remote)
		if err != nil {
			return nil, err
		}
		if err := repository.ConnectHost(hostArgs); err != nil {
			return nil, err
		}
	} else if remote != "" && args.Connect != nil {
		parsed, err := ParseGitRemoteUrl(remote)
		if err != nil {
			return nil, err
		}
		evsArgs, err := args.Connect(ctx, parsed)
		if err != nil {
			return nil, err
		}
		if err := repository.Connect(evsArgs); err != nil {
			return nil, err
		}
	}
	return repository, nil
}

// init [<remote>]: see git_init.go.
func gitRunInit(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	remote := ""
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		switch {
		case strings.HasPrefix(arg, "-"):
			return &gitUnknownOptionError{option: arg}
		case remote != "":
			return fmt.Errorf("%w: init takes one remote", ErrGitRemoteInvalid)
		default:
			remote = arg
		}
	}
	if _, err := args.FileSystem.Lstat(".git"); err == nil && remote == "" {
		out.out("Reinitialized existing Git repository in " + strings.TrimSuffix(args.Dir, "/") + "/.git/")
		return nil
	}
	if _, _, err := GitInit(ctx, &GitInitCommandArgs{FileSystem: args.FileSystem, Settings: settings, Remote: remote, CreateRepo: args.CreateRepo, Connect: args.Connect}); err != nil {
		return err
	}
	out.out("Initialized empty Git repository in " + strings.TrimSuffix(args.Dir, "/") + "/.git/")
	return nil
}

// clone <remote> [<dir>] [--branch <b>] [--sparse <prefix>]: GIT-M13-02's clone, its remote resolved first.
func gitRunClone(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	url, dir, branch, sparse := "", "", "", ""
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		if value, matched, err := rest.value(arg, "--branch", "-b"); err != nil || matched {
			if err != nil {
				return err
			}
			branch = value
			continue
		}
		if value, matched, err := rest.value(arg, "--sparse", ""); err != nil || matched {
			if err != nil {
				return err
			}
			sparse = value
			continue
		}
		switch {
		case strings.HasPrefix(arg, "-"):
			return &gitUnknownOptionError{option: arg}
		case url == "":
			url = arg
		case dir == "":
			dir = arg
		default:
			return &gitUnknownOptionError{option: arg}
		}
	}
	cloneArgs := &GitCloneArgs{Url: url, FileSystem: args.FileSystem, Settings: settings, Branch: branch, Sparse: sparse}
	if gitHostRemote(url) && args.connectHost != nil {
		hostArgs, err := args.connectHost(url)
		if err != nil {
			return err
		}
		cloneArgs.Url, cloneArgs.Host = hostArgs.open.Address, hostArgs
	} else {
		remote, err := ParseGitRemoteUrl(url)
		if err != nil {
			return err
		}
		if args.Connect == nil {
			return ErrGitNotConnected
		}
		if cloneArgs.Evs, err = args.Connect(ctx, remote); err != nil {
			return err
		}
	}
	if dir == "" {
		dir = args.Dir
	}
	repository, result, err := GitClone(ctx, cloneArgs)
	if errors.Is(err, ErrGitCloneTargetNotEmpty) {
		// as git, which looks at the folder before it says that it clones
		out.err("fatal: destination path " + gitQuotedName(dir) + " already exists and is not an empty directory.")
		out.exitCode = 128
		if args.cloned != nil {
			args.cloned(&gitCloned{url: url, isTaken: true, isBusy: errors.Is(err, errGitCloneBusy)})
		}
		return nil
	}
	out.err("Cloning into " + gitQuotedName(dir) + "...")
	if err != nil {
		return err
	}
	if args.opened != nil {
		args.opened(repository)
	}
	if args.cloned != nil {
		args.cloned(gitClonedOf(repository, result))
	}
	if result.Tip == nil {
		out.err("warning: You appear to have cloned an empty repository.")
	}
	return nil
}

// status [-s] [-b] [--porcelain[=v1]] [--long]: the long form, or the short one for -s and --porcelain, with the
// file list in the details.
func gitRunStatus(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	short, branch, porcelain := false, false, false
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		switch arg {
		case "-s", "--short":
			short = true
		case "-b", "--branch":
			branch = true
		case "--porcelain", "--porcelain=v1":
			porcelain = true
		case "--long":
			short, porcelain = false, false
		case "-sb", "-bs":
			short, branch = true, true
		default:
			return &gitUnknownOptionError{option: arg}
		}
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	status, err := repository.Status(ctx)
	if err != nil {
		return err
	}
	out.details = status.Details()
	if !porcelain {
		status = args.statusFromFolder(status)
	}
	if short || porcelain {
		out.out(status.ShortLines(branch)...)
		return nil
	}
	out.out(status.LongLines(repository.objects, settings)...)
	return nil
}

// The paths after a command's flags: every argument not a flag, and every one past `--`.
func gitRunPaths(rest *gitArgs, flag func(arg string) (bool, error)) ([]string, error) {
	paths := []string{}
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		if !rest.paths && arg == "--" {
			rest.paths = true
			continue
		}
		if !rest.paths && strings.HasPrefix(arg, "-") && arg != "-" {
			taken, err := flag(arg)
			if err != nil {
				return nil, err
			}
			if !taken {
				return nil, &gitUnknownOptionError{option: arg}
			}
			continue
		}
		paths = append(paths, arg)
	}
	return paths, nil
}

// add [-A | -u] [--] [<path>...], or git's hint where nothing is named.
func gitRunAdd(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	addArgs := &GitAddArgs{}
	paths, err := gitRunPaths(rest, func(arg string) (bool, error) {
		switch arg {
		case "-A", "--all":
			addArgs.All = true
		case "-u", "--update":
			addArgs.Update = true
		default:
			return false, nil
		}
		return true, nil
	})
	if paths, err = args.allFromTop(paths, err); err != nil {
		return err
	}
	addArgs.Paths = paths
	if len(paths) == 0 && !addArgs.All && !addArgs.Update {
		out.err("Nothing specified, nothing added.", "hint: Maybe you wanted to say 'git add .'?")
		return nil
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if err := repository.Add(ctx, addArgs); err != nil {
		if errors.Is(err, ErrGitPathIgnored) {
			out.err("The following paths are ignored by one of your .gitignore files:", strings.TrimPrefix(err.Error(), ErrGitPathIgnored.Error()+": "),
				"hint: Use -f if you really want to add them.")
			out.exitCode = 1
			return nil
		}
		if errors.Is(err, ErrGitPathspecUnmatched) {
			out.fail(128, fmt.Errorf("pathspec %s did not match any files", strings.TrimPrefix(err.Error(), ErrGitPathspecUnmatched.Error()+": ")))
			return nil
		}
		return err
	}
	if args.added != nil {
		args.added(repository, paths)
	}
	return nil
}

// rm [--cached] [-r] [-f] [--] <path>..., each path removed named as git names it.
func gitRunRm(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	rmArgs := &GitRmArgs{}
	paths, err := gitRunPaths(rest, func(arg string) (bool, error) {
		switch arg {
		case "--cached":
			rmArgs.Cached = true
		case "-r":
			rmArgs.Recursive = true
		case "-f", "--force":
			rmArgs.Force = true
		case "-rf", "-fr":
			rmArgs.Recursive, rmArgs.Force = true, true
		default:
			return false, nil
		}
		return true, nil
	})
	if paths, err = args.allFromTop(paths, err); err != nil {
		return err
	}
	if len(paths) == 0 {
		out.fail(128, errors.New("No pathspec was given. Which files should I remove?"))
		return nil
	}
	rmArgs.Paths = paths
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if args.removes != nil {
		rmArgs.allows = func(paths []string) error { return args.removes(repository, paths) }
	}
	removed, err := repository.Rm(ctx, rmArgs)
	if err != nil {
		if errors.Is(err, ErrGitRmChanged) {
			out.fail(1, err)
			return nil
		}
		return err
	}
	for _, path := range removed {
		out.out("rm '" + path + "'")
	}
	return nil
}

// mv <source>... <destination>.
func gitRunMv(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	paths, err := args.allFromTop(gitRunPaths(rest, func(arg string) (bool, error) { return false, nil }))
	if err != nil {
		return err
	}
	if len(paths) < 2 {
		out.err("usage: git mv [<options>] <source>... <destination>")
		out.exitCode = 129
		return nil
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	return repository.Mv(ctx, paths[:len(paths)-1], paths[len(paths)-1])
}

// commit [-m <message>]... [-a] [--amend] [--allow-empty]: no editor runs, so the message is -m's alone, or an
// amend's own.
func gitRunCommit(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	commitArgs := &GitCommitArgs{Committer: args.Committer}
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		if value, matched, err := rest.value(arg, "--message", "-m"); err != nil || matched {
			if err != nil {
				return err
			}
			commitArgs.Messages = append(commitArgs.Messages, value)
			continue
		}
		switch arg {
		case "-a", "--all":
			commitArgs.All = true
		case "--amend":
			commitArgs.Amend = true
		case "--allow-empty":
			commitArgs.AllowEmpty = true
		case "-am":
			commitArgs.All = true
			value, ok := rest.next()
			if !ok {
				return errors.New("switch `m' requires a value")
			}
			commitArgs.Messages = append(commitArgs.Messages, value)
		default:
			return &gitUnknownOptionError{option: arg}
		}
	}
	if len(commitArgs.Messages) == 0 && !commitArgs.Amend && !gitMergeInProgress(args.FileSystem) {
		// no editor runs here: a message is -m's alone, or a merge's own (MERGE_MSG), as git's --no-edit takes it
		out.fail(1, errors.New("no commit message given: ur git runs no editor, so pass -m"))
		return nil
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	result, err := repository.Commit(ctx, commitArgs)
	switch {
	case errors.Is(err, ErrGitCommitNothing):
		status, err := repository.Status(ctx)
		if err != nil {
			return err
		}
		out.out(args.statusFromFolder(status).LongLines(repository.objects, settings)...)
		out.exitCode = 1
		if args.idle != nil {
			args.idle(repository, status)
		}
		return nil
	case errors.Is(err, ErrGitCommitEmptyMessage):
		out.err("Aborting commit due to empty commit message.")
		out.exitCode = 1
		return nil
	case errors.Is(err, ErrGitAmendPushed), errors.Is(err, ErrGitCommitUnmerged), errors.Is(err, ErrGitAmendMerging):
		out.fail(128, err)
		return nil
	case err != nil:
		return err
	}
	if args.observedBranch != nil {
		args.observedBranch(repository, result, nil)
	}
	out.out(result.Lines(repository.objects, settings)...)
	return nil
}

// log [-n <count> | -<count>] [--oneline] [--stat] [--format=<format>] [<rev>] [-- <path>...].
func gitRunLog(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	logArgs := &GitLogArgs{}
	revs := []string{}
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		if rest.paths {
			logArgs.Paths = append(logArgs.Paths, arg)
			continue
		}
		if arg == "--" {
			rest.paths = true
			continue
		}
		if value, matched, err := rest.value(arg, "--max-count", "-n"); err != nil || matched {
			if err != nil {
				return err
			}
			count, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("'%s': not an integer", value)
			}
			logArgs.MaxCount = count
			continue
		}
		if value, matched, err := rest.value(arg, "--format", ""); err != nil || matched {
			if err != nil {
				return err
			}
			logArgs.Format = value
			continue
		}
		if value, found := strings.CutPrefix(arg, "--pretty=format:"); found {
			logArgs.Format = value
			continue
		}
		if value, found := strings.CutPrefix(arg, "--pretty=tformat:"); found {
			logArgs.Format = value
			continue
		}
		switch {
		case arg == "--oneline":
			logArgs.OneLine = true
		case arg == "--stat":
			logArgs.Stat = true
		case 1 < len(arg) && arg[0] == '-' && strings.Trim(arg[1:], "0123456789") == "":
			count, _ := strconv.Atoi(arg[1:])
			logArgs.MaxCount = count
		case strings.HasPrefix(arg, "-"):
			return &gitUnknownOptionError{option: arg}
		default:
			revs = append(revs, arg)
		}
	}
	if 1 < len(revs) {
		return fmt.Errorf("%w: log takes one revision", ErrGitRevUnknown)
	}
	if len(revs) == 1 {
		logArgs.Rev = revs[0]
	}
	var err error
	if logArgs.Paths, err = args.allFromTop(logArgs.Paths, nil); err != nil {
		return err
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if logArgs.Rev == "" {
		if tip, err := repository.refs.ResolveHead(); err != nil {
			return err
		} else if tip == nil {
			head, _ := repository.refs.Head()
			out.fail(128, fmt.Errorf("your current branch '%s' does not have any commits yet", strings.TrimPrefix(head.Symbolic, GitBranchPrefix)))
			return nil
		}
	}
	entries, err := repository.Log(ctx, logArgs)
	if err != nil {
		return err
	}
	lines, err := repository.LogLines(entries, logArgs)
	if err != nil {
		return err
	}
	out.out(lines...)
	return nil
}

// show [<object>...]: each commit's header and patch, or a blob's bytes, in the order named.
func gitRunShow(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	objects, err := gitRunPaths(rest, func(arg string) (bool, error) { return false, nil })
	if err != nil {
		return err
	}
	if len(objects) == 0 {
		objects = []string{GitHeadRef}
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	// a commit or a tree after one shown before it opens with a blank line, as git separates its entries; a blob's
	// bytes go out as they are
	shownOne := false
	for _, object := range objects {
		if object, err = args.objectFromTop(object); err != nil {
			return err
		}
		shown, err := repository.Show(ctx, object)
		if err != nil {
			return err
		}
		if shown.Blob != nil {
			out.stdout.Write(shown.Blob)
			continue
		}
		if shownOne {
			out.out("")
		}
		shownOne = true
		out.out(shown.Lines...)
		if shown.Diff != nil {
			out.details = shown.Diff.Details()
		}
	}
	return nil
}

// branch [--list], branch <name> [<start>], or branch -d | -D <name>....
func gitRunBranch(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	deleting, force := false, false
	names, err := gitRunPaths(rest, func(arg string) (bool, error) {
		switch arg {
		case "-d", "--delete":
			deleting = true
		case "-D":
			deleting, force = true, true
		case "--list":
		default:
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	switch {
	case deleting:
		for _, name := range names {
			oid, err := repository.BranchDelete(ctx, name, force)
			if errors.Is(err, ErrGitBranchNotMerged) {
				out.err(fmt.Sprintf("error: the branch '%s' is not fully merged", name),
					fmt.Sprintf("hint: If you are sure you want to delete it, run 'git branch -D %s'", name))
				out.exitCode = 1
				return nil
			}
			if err != nil {
				out.fail(1, err)
				return nil
			}
			out.out(fmt.Sprintf("Deleted branch %s (was %s).", name, gitDiffAbbrev(repository.objects, &oid, settings)))
		}
	case len(names) == 0:
		lines, err := repository.BranchLines()
		if err != nil {
			return err
		}
		out.out(lines...)
	case len(names) <= 2:
		start := ""
		if len(names) == 2 {
			start = names[1]
		}
		if err := repository.BranchCreate(ctx, names[0], start); err != nil {
			return err
		}
	default:
		return &gitUnknownOptionError{option: names[2]}
	}
	return nil
}

// A switch's lines, and the upstream's line after them where the branch tracks one.
func gitRunSwitchTo(ctx context.Context, repository *GitRepository, settings *GitSettings, branch string, create bool, start string, out *gitRunOutput) error {
	head, err := repository.refs.Head()
	if err != nil {
		return err
	}
	if !create && head.Symbolic == GitBranchPrefix+branch {
		out.err("Already on '" + branch + "'")
		return nil
	}
	result, err := repository.Switch(ctx, branch, create, start)
	conflict := (*GitCheckoutConflictError)(nil)
	if errors.As(err, &conflict) {
		out.err(conflict.Error())
		out.exitCode = 1
		return nil
	}
	if err != nil {
		return err
	}
	stdout, stderr := result.Lines()
	out.out(stdout...)
	out.err(stderr...)
	status, err := repository.Status(ctx)
	if err != nil {
		return err
	}
	if status.Upstream != "" && status.Head != nil {
		lines := status.LongLines(repository.objects, settings)
		// the upstream's line and its hint, as git prints them after a switch
		for _, line := range lines[1:] {
			if line == "" {
				break
			}
			out.out(line)
		}
	}
	return nil
}

// switch [-c] <branch> [<start>].
func gitRunSwitch(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	create := false
	names, err := gitRunPaths(rest, func(arg string) (bool, error) {
		switch arg {
		case "-c", "--create":
			create = true
		default:
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	if len(names) == 0 || 2 < len(names) || (len(names) == 2 && !create) {
		out.fail(128, errors.New("missing branch or commit argument"))
		return nil
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	start := ""
	if len(names) == 2 {
		start = names[1]
	}
	err = gitRunSwitchTo(ctx, repository, settings, names[0], create, start, out)
	if errors.Is(err, ErrGitBranchMissing) {
		out.fail(128, fmt.Errorf("invalid reference: %s", names[0]))
		return nil
	}
	return err
}

// checkout [-b] <branch> [<start>], checkout -- <path>..., or checkout <path>, a name no branch takes.
func gitRunCheckout(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	create := false
	names, err := gitRunPaths(rest, func(arg string) (bool, error) {
		create = create || arg == "-b"
		return arg == "-b", nil
	})
	if err != nil {
		return err
	}
	if create && !rest.paths {
		// what switch -c does, and as git says it
		return gitRunSwitch(ctx, args, settings, &gitArgs{args: append([]string{"-c"}, names...)}, out)
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if rest.paths {
		if len(names) == 0 {
			out.fail(128, errors.New("you must specify path(s) to restore"))
			return nil
		}
		if names, err = args.allFromTop(names, nil); err != nil {
			return err
		}
		_, err := repository.Restore(ctx, names, false)
		if errors.Is(err, ErrGitPathspecUnmatched) {
			out.fail(1, fmt.Errorf("pathspec %s did not match any file(s) known to git", strings.TrimPrefix(err.Error(), ErrGitPathspecUnmatched.Error()+": ")))
			return nil
		}
		return err
	}
	if len(names) != 1 {
		out.fail(128, errors.New("checkout takes one branch, or -- and paths"))
		return nil
	}
	name := names[0]
	branch, err := gitRunIsBranch(repository, name)
	if err != nil {
		return err
	}
	if branch {
		return gitRunSwitchTo(ctx, repository, settings, name, false, "", out)
	}
	// a name no branch takes is a path, as git reads it, and with no -- before it git says what it wrote back
	if names, err = args.allFromTop(names, nil); err != nil {
		return err
	}
	updated, err := repository.Restore(ctx, names, false)
	if errors.Is(err, ErrGitPathspecUnmatched) {
		if _, err := repository.ResolveRev(ctx, name); err == nil {
			out.fail(128, fmt.Errorf("ur git checks out branches, not a detached commit: switch -c <branch> %s makes a branch there", name))
			return nil
		}
		out.fail(1, fmt.Errorf("pathspec '%s' did not match any file(s) known to git", name))
		return nil
	}
	if err != nil {
		return err
	}
	if updated == 1 {
		out.err("Updated 1 path from the index")
	} else {
		out.err(fmt.Sprintf("Updated %d paths from the index", updated))
	}
	return nil
}

// Whether checkout takes name as a branch: a local one, or one only origin's remote-tracking ref holds, which the
// switch makes.
func gitRunIsBranch(repository *GitRepository, name string) (bool, error) {
	if GitCheckRefName(GitBranchPrefix+name) != nil {
		return false, nil
	}
	for _, ref := range []string{GitBranchPrefix + name, GitRemotePrefix + name} {
		held, err := repository.refs.Read(ref)
		if err != nil {
			return false, err
		}
		if held != nil {
			return true, nil
		}
	}
	return false, nil
}

// restore [--staged | -S] [--worktree | -W] [--] <path>....
func gitRunRestore(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	staged, worktree := false, false
	paths, err := gitRunPaths(rest, func(arg string) (bool, error) {
		switch arg {
		case "--staged", "-S":
			staged = true
		case "--worktree", "-W":
			worktree = true
		default:
			return false, nil
		}
		return true, nil
	})
	if paths, err = args.allFromTop(paths, err); err != nil {
		return err
	}
	if len(paths) == 0 {
		out.fail(128, errors.New("you must specify path(s) to restore"))
		return nil
	}
	if staged && worktree {
		// git takes both from the commit, and files that aren't in it away
		out.fail(129, errors.New("ur git restores the index or the files, not both at once: run it with --staged, and then without"))
		return nil
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	_, err = repository.Restore(ctx, paths, staged)
	if errors.Is(err, ErrGitPathspecUnmatched) {
		out.fail(1, fmt.Errorf("pathspec %s did not match any file(s) known to git", strings.TrimPrefix(err.Error(), ErrGitPathspecUnmatched.Error()+": ")))
		return nil
	}
	return err
}

// reset [--soft | --mixed | --hard] [<rev>], --hard's warning said before anything changes.
func gitRunReset(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	mode := GitResetMixed
	revs, err := gitRunPaths(rest, func(arg string) (bool, error) {
		switch arg {
		case "--soft":
			mode = GitResetSoft
		case "--mixed":
			mode = GitResetMixed
		case "--hard":
			mode = GitResetHard
		default:
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	if rest.paths || 1 < len(revs) {
		out.fail(128, errors.New("ur git resets the branch alone; use restore --staged <path> to unstage paths"))
		return nil
	}
	rev := ""
	if len(revs) == 1 {
		rev = revs[0]
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if mode == GitResetHard {
		// said first: it loses only work not yet pushed (§13.5)
		out.err(GitResetHardWarning)
	}
	result, err := repository.Reset(ctx, mode, rev)
	if err != nil {
		return err
	}
	out.out(result.Lines(mode, repository.objects, settings)...)
	return nil
}

// diff [--staged | --cached] [--stat | --name-only | --name-status] [-U<n>] [--no-renames] [<rev> [<rev>] |
// <rev>..<rev>] [--] [<path>...]: GIT-M13-04's diff, with its details.
func gitRunDiff(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	diffArgs := &GitDiffArgs{Context: -1}
	form := "patch"
	revs := []string{}
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		if rest.paths {
			diffArgs.Paths = append(diffArgs.Paths, arg)
			continue
		}
		if value, matched, err := rest.value(arg, "--unified", "-U"); err != nil || matched {
			if err != nil {
				return err
			}
			context, err := strconv.Atoi(value)
			if err != nil || context < 0 {
				return fmt.Errorf("-U requires a count of lines, not '%s'", value)
			}
			diffArgs.Context = context
			continue
		}
		switch arg {
		case "--":
			rest.paths = true
		case "--staged", "--cached":
			diffArgs.Staged = true
		case "--stat":
			form = "stat"
		case "--name-only":
			form = "name-only"
		case "--name-status":
			form = "name-status"
		case "--no-renames":
			diffArgs.NoRenames = true
		default:
			if strings.HasPrefix(arg, "-") {
				return &gitUnknownOptionError{option: arg}
			}
			revs = append(revs, arg)
		}
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	// a revision or a range; past them, a path the worktree holds, as git reads a bare argument it cannot resolve
	for index, rev := range revs {
		if from, to, found := strings.Cut(rev, ".."); found && index == 0 && len(revs) == 1 {
			if from == "" {
				from = GitHeadRef
			}
			if to == "" {
				to = GitHeadRef
			}
			diffArgs.From, diffArgs.To = from, to
			continue
		}
		if _, err := repository.ResolveRev(ctx, rev); err != nil {
			if !errors.Is(err, ErrGitRevUnknown) {
				return err
			}
			diffArgs.Paths = append(diffArgs.Paths, revs[index:]...)
			break
		}
		if diffArgs.From == "" {
			diffArgs.From = rev
		} else {
			diffArgs.To = rev
		}
	}
	if diffArgs.Paths, err = args.allFromTop(diffArgs.Paths, nil); err != nil {
		return err
	}
	diff, err := repository.Diff(ctx, diffArgs)
	if err != nil {
		return err
	}
	switch form {
	case "stat":
		out.out(diff.Stat()...)
	case "name-only":
		out.out(diff.NameOnly()...)
	case "name-status":
		out.out(diff.NameStatus()...)
	default:
		out.out(diff.Patch()...)
	}
	out.err(diff.Warnings...)
	out.details = diff.Details()
	return nil
}

// fetch [origin] [<branch>...]: GIT-M13-02's fetch, each ref it moved named as git names it.
func gitRunFetch(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	branches, err := gitRunPaths(rest, func(arg string) (bool, error) { return false, nil })
	if err != nil {
		return err
	}
	if 0 < len(branches) && branches[0] == GitRemoteName {
		branches = branches[1:]
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	var named []string
	if 0 < len(branches) {
		named = branches
	}
	fetched, err := repository.Fetch(ctx, named)
	if err != nil {
		return err
	}
	lines := []string{}
	for _, ref := range fetched.Refs {
		switch {
		case ref.Missing || gitOidEqual(ref.OldTip, ref.Tip):
		case ref.OldTip == nil:
			lines = append(lines, fmt.Sprintf(" * [new branch]      %s -> origin/%s", ref.Branch, ref.Branch))
		case ref.Tip != nil:
			lines = append(lines, fmt.Sprintf("   %s..%s  %s -> origin/%s", gitShortHex(*ref.OldTip), gitShortHex(*ref.Tip), ref.Branch, ref.Branch))
		}
	}
	if 0 < len(lines) {
		out.err(append([]string{"From " + repository.Remote()}, lines...)...)
	}
	return nil
}

// push [-u] [origin] [<branch>[:<remote branch>]]: GIT-M13-03's push, a refusal at a stale tip as git's `rejected
// (fetch first)`; or push [origin] <tag>, a tag's push as its tag ref's creation (GIT-M14-01).
func gitRunPush(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	pushArgs := &GitPushArgs{RunTainted: args.RunTainted, AgentId: args.AgentId}
	forced, deletes := false, false
	names, err := gitRunPaths(rest, func(arg string) (bool, error) {
		switch arg {
		case "-u", "--set-upstream":
			pushArgs.SetUpstream = true
		case "-f", "--force":
			forced = true
		case "-d", "--delete":
			deletes = true
		default:
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	if 0 < len(names) && names[0] == GitRemoteName {
		names = names[1:]
	}
	if len(names) == 1 {
		local, remote, found := strings.Cut(names[0], ":")
		if found && (local == "" || remote == "") {
			// stock git deletes the remote branch of ":<branch>", where an empty name here would be the current branch
			out.fail(128, fmt.Errorf("ur git pushes a branch to a name and deletes none: %s", names[0]))
			return nil
		}
		pushArgs.Branch = strings.TrimPrefix(local, GitBranchPrefix)
		if found {
			pushArgs.RemoteBranch = strings.TrimPrefix(remote, GitBranchPrefix)
		} else {
			// as git does: a branch that is named goes to its own name, whatever it tracks
			pushArgs.RemoteBranch = pushArgs.Branch
		}
	}
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if repository.host != nil {
		return gitRunHostPush(ctx, args, repository, pushArgs, forced, deletes, names, out)
	}
	if forced || deletes {
		out.fail(129, errors.New("ur git pushes to EVS by adding commits alone: it neither forces nor deletes"))
		return nil
	}
	if 1 < len(names) {
		out.fail(128, errors.New("ur git pushes one branch at a time"))
		return nil
	}
	if pushArgs.Branch == gitHostHead {
		// the branch that is checked out, which goes to its own name where no other is given, as git does
		head, err := repository.refs.Head()
		if err != nil {
			return err
		}
		name, found := strings.CutPrefix(head.Symbolic, GitBranchPrefix)
		if !found {
			return ErrGitPushDetached
		}
		pushArgs.Branch = name
		if pushArgs.RemoteBranch == gitHostHead {
			pushArgs.RemoteBranch = name
		}
	}
	if len(names) == 1 && !pushArgs.SetUpstream && !strings.Contains(names[0], ":") {
		// a tag: refs/tags/<name> named outright, or a name only a tag holds
		tag, outright := strings.CutPrefix(names[0], GitTagPrefix)
		if outright || (repository.refExists(GitTagPrefix+tag) && !repository.refExists(GitBranchPrefix+tag)) {
			result, err := repository.PushTag(ctx, tag, args.RunTainted, args.AgentId)
			rejected := (*GitPushRejectedError)(nil)
			switch {
			case errors.As(err, &rejected):
				out.err(gitPushTagLines(repository.Remote(), nil, err)...)
				out.exitCode = 1
				return nil
			case err != nil:
				return err
			}
			out.err(gitPushTagLines(repository.Remote(), result, nil)...)
			return nil
		}
	}
	if len(names) == 1 && !strings.Contains(names[0], ":") {
		// a branch named outright goes to its own name, whatever upstream it has, as stock git sends it
		pushArgs.RemoteBranch = pushArgs.Branch
	}
	result, err := repository.Push(ctx, pushArgs)
	rejected := (*GitPushRejectedError)(nil)
	switch {
	case errors.As(err, &rejected):
		out.err(GitPushLines(repository.Remote(), nil, err)...)
		out.exitCode = 1
		return nil
	case err != nil:
		return err
	}
	if args.observedBranch != nil {
		args.observedBranch(repository, nil, result)
	}
	out.err(GitPushLines(repository.Remote(), result, nil)...)
	if pushArgs.SetUpstream && !result.UpToDate {
		out.out(fmt.Sprintf("branch '%s' set up to track 'origin/%s'.", result.Branch, result.RemoteBranch))
	}
	return nil
}
