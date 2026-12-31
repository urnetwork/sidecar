//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The git tool (DESIGN-COMPUTE §13.6, §7.5's local column, D-GIT-3, R-GIT-3; GIT-M13-07): one tool, git(args:
// string[]), argv as models know it, running the bundled git's porcelain (GitRun) in the agent's workspace:
//
//	whitelist  gitParseArgs before anything is opened: §13.5's commands and flags alone; anything else answers "not
//	           supported by ur git; supported: …", writes nothing, and counts the command by name
//	           (GitUnsupportedCounts) in the network's local state
//	worktrees  in the agent's workspace (§7.5), counted against its cap (newGitWorkspaceFileSystem): -C names one or a
//	           folder in one, and /evs/<repository> is the run's own copy of that repository (git_tool_folder.go). With
//	           none, the workspace's root where it is a worktree, else the one worktree that the run has, clone or copy, or
//	           of several the one with changes that aren't pushed, or where there is none yet the only Git repository that the
//	           agent reaches, which the answer names; else the answer names the folders that there are, with the whole call.
//	           clone makes one and init takes -C's directory
//	evs        a remote's repo must be one evs_repos lists for this sidecar (held by the network's state, readable by
//	           §8's local allow, never a repo the guard keeps from agents), through the network's evs client; a push
//	           the agent's grants do not cover is refused by evs as any write is
//	taint      reads taint as evs_read's do (§13.6, §7.8): a fetch, clone, pull or lazy read that meets an untrusted
//	           push taints the run, fsynced, before the worktree's first byte (GIT-M13-02's gate), and marks the
//	           worktree (.git/ur/untrusted), so a later command on it taints the run before it answers
//	tier       R for the commands that write nothing (status, diff, log, show, grep, and branch, tag and stash's
//	           lists), W for the rest (DESIGN §16.5); a push is W, its provenance the run's tainted bit and agent
//	answers    git's text, stdout then stderr, no pager and no color, at most GitSettings.OutputByteCount bytes with the
//	           cut said, and its exit status where it is not 0; details for the UI: a file list for status, a
//	           structured diff for diff and show, and merge's and pull's files and conflicts
//
// Commits are this sidecar's client's, the agent's registered name the committer's name (owner decision 81). init of a
// new repo is refused with where the person makes one (owner decision 1176), so only an existing repo's init passes,
// through the same guard. The remote's <net> is not checked against the Harness's network's names (the
// repo's id is, and ids are unique across networks). Safe for concurrent use: each call opens its own repository.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The tool's description and schema, fixed by the build.
const (
	harnessGitDescription = "Runs git with the arguments you give, as argv. A Git repository of the network is a folder that " +
		"it works in as it stands: -C /evs/<repository>. What you change there is yours alone until you commit and push it. " +
		"clone <repository> makes another copy in your workspace. " + harnessGitCommandWords
	// Where the tools don't reach the network's files by /evs.
	harnessGitEnclaveDescription = "Runs git in your workspace with the arguments you give, as argv. clone <repository> brings a " +
		"repository of the network there, and -C <folder> names its folder. " + harnessGitCommandWords
	harnessGitCommandWords = "It takes init, clone, status, diff, add, rm, " +
		"mv, commit, log, show, branch, switch, checkout, restore, reset, merge, fetch, pull, push, stash, tag, grep " +
		"and worktree (add, list, remove) with their usual flags; anything else answers what is supported. " +
		"No pager and no color; output past 256 KiB is cut."
	harnessGitSchema = `{"type":"object","properties":{"args":{"type":"array","items":{"type":"string"},` +
		`"description":"git's arguments after git, as argv: [\"status\", \"-s\"]"}},"required":["args"],"additionalProperties":false}`
)

var (
	// A remote whose repo evs_repos does not list for this sidecar. An agent may have git without evs_repos.
	errGitToolRepoUnlisted = errors.New("this session can't reach that repository: it isn't there, or it isn't open to agents")
	// A call with no workspace to hold its worktree.
	errGitToolNoWorkspace = errors.New("the git tool runs in the agent's workspace, and this call has none")
	// A command naming no worktree where the workspace holds several or none. What an agent reads names them, or what it can
	// clone (gitWhichWorktreeError).
	errGitToolWhichWorktree = errors.New("fatal: not a git repository: name the worktree with -C <dir>")
)

// errGitToolWhichWorktree with the folders that git works in, as the call writes them.
type gitWhichWorktreeError struct {
	// A folder that git can't go to, "" where there is only no repository in the one that it runs in.
	folder string
	// The clones in the workspace, the Git repositories of the network, and, where there is none of either, all its folders.
	clones  []string
	repos   []string
	folders []string
	// The call that works, without its folder: "git" and "status".
	program string
	command string
	// The folder that is meant most likely, "" for the first of all.
	first string
}

// Git's own words, then the folders where it works.
func (self *gitWhichWorktreeError) Error() string {
	text := "fatal: not a git repository"
	if self.folder != "" {
		text = "fatal: cannot change to " + gitQuotedName(self.folder) + ": No such file or directory"
	}
	said := func(one string, many string, names []string) string {
		if len(names) == 1 {
			return one + harnessPlainNames(names)
		}
		return many + harnessPlainNames(names)
	}
	held := []string{}
	if len(self.clones) != 0 {
		held = append(held, said("your clone is ", "your clones are ", self.clones))
	}
	if len(self.repos) != 0 {
		held = append(held, said("your person's Git repository is ", "your person's Git repositories are ", self.repos))
	}
	switch {
	case len(held) != 0:
		listed := strings.Join(held, ", and ")
		return text + ". " + strings.ToUpper(listed[:1]) + listed[1:] + ": " + self.program + " -C " + harnessNoteWord(cmp.Or(self.first, slices.Concat(self.clones, self.repos)[0])) + " " + self.command
	case len(self.folders) != 0:
		return text + ". Your person's files are in no Git repository: read and write them in " + harnessPlainNames(self.folders)
	case self.folder != "":
		return text
	}
	return errGitToolWhichWorktree.Error()
}

// Counts as errGitToolWhichWorktree.
func (self *gitWhichWorktreeError) Is(target error) bool { return target == errGitToolWhichWorktree }

// The measured Linux profile supplies its private per-call transport.
var gitGuestTool func(*GitTool) HarnessTool

// Local workspaces and the measured guest have distinct backends.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     HarnessToolGit,
		Profiles: harnessFileProfiles(),
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil || harness.network == nil {
				return nil, ErrHarnessToolOff
			}
			tool := NewGitTool(harness, nil)
			if harness.profile() == HarnessProfileEnclave {
				if gitGuestTool == nil {
					return nil, ErrHarnessToolOff
				}
				return gitGuestTool(tool), nil
			}
			return tool, nil
		},
	})
}

// The git tool: see the file header.
type GitTool struct {
	harness  *Harness
	settings *GitSettings
	// The evs client a call's remote is reached through, the repo's listing checked first; a test's in place of the
	// network's.
	evsOf func(ctx context.Context, call *HarnessCall, remote *GitRemoteUrl) (*EvsClient, error)
	// The person's outside hosts (git_host_tool.go), nil where this device has none set up: the tool then takes ur://
	// remotes alone.
	hosts gitHostSource
	// The person whose agents these are, as their commits name them, nil where they set no name; nil where this device
	// can't know it.
	personOf func(ctx context.Context) (*GitPerson, error)
	// Where hosts and personOf are nil, this device's own, looked up at each use; nil for a Harness with no Sidecar.
	deviceOf func() gitHostPersonSource
	// The client a call's commits are committed by, nil while the network has no identity.
	clientOf func() *Id
	// Where unsupported commands are counted, nil for nowhere.
	counts *GitUnsupportedCounts
	// The tool is ur jj, on the same worktrees and under the same rules (jj_run.go).
	jj bool
}

// The tool over the Harness's network, with settings (DefaultGitSettings where nil).
func NewGitTool(harness *Harness, settings *GitSettings) *GitTool {
	if settings == nil {
		settings = DefaultGitSettings()
	}
	tool := &GitTool{harness: harness, settings: settings}
	tool.evsOf = tool.networkEvs
	tool.clientOf = func() *Id {
		if harness == nil || harness.network == nil {
			return nil
		}
		identity := harness.network.Identity()
		if identity == nil {
			return nil
		}
		clientId := identity.ClientId
		return &clientId
	}
	if network, ok := harness.network.(*harnessSidecarNetwork); ok {
		if counts, err := NewGitUnsupportedCounts(network.sidecar.LocalStore(), settings); err == nil {
			tool.counts = counts
		}
		tool.deviceOf = network.sidecar.gitHostDevice
	}
	return tool
}

// See HarnessTool.
func (self *GitTool) Name() string {
	return gitFrontName(self.jj)
}

// The outside hosts of a call, and the person whose agents these are, each nil for none.
func (self *GitTool) outside() (gitHostSource, func(ctx context.Context) (*GitPerson, error)) {
	if self.hosts != nil || self.personOf != nil || self.deviceOf == nil {
		return self.hosts, self.personOf
	}
	if device := self.deviceOf(); device != nil {
		return device, device.Person
	}
	return nil, nil
}

// See HarnessTool.
func (self *GitTool) Description() string {
	if self.jj {
		return harnessJjDescription
	}
	description := harnessGitDescription
	if self.harness != nil && self.harness.profile() == HarnessProfileEnclave {
		description = harnessGitEnclaveDescription
	}
	if hosts, _ := self.outside(); hosts != nil {
		return description + gitHostToolDescription
	}
	return description
}

// See HarnessTool.
func (self *GitTool) Schema() []byte {
	if self.jj {
		return []byte(harnessJjSchema)
	}
	return []byte(harnessGitSchema)
}

// Sequential: a command takes the worktree's index lock, so two at once would refuse each other.
func (self *GitTool) Mode() string {
	return HarnessToolSequential
}

// W, the tier of its writes; RunTier reads each call's.
func (self *GitTool) Tier() string {
	return HarnessToolTierWrite
}

// R for a command that writes nothing, W for the rest and for arguments that do not read (see the file header).
func (self *GitTool) RunTier(call *HarnessCall, args []byte) string {
	argv, err := self.argv(call, args)
	if err != nil {
		return HarnessToolTierWrite
	}
	parsed, err := gitParseFront(self.jj, argv)
	if err != nil || !parsed.Reads {
		return HarnessToolTierWrite
	}
	return HarnessToolTierRead
}

// See harnessFetchingTool: a clone or a fetch only brings the agent a project to read.
func (self *GitTool) fetches(args []byte) bool {
	argv, err := gitToolArgv(args)
	if err != nil {
		return false
	}
	if 2 < len(argv) && argv[0] == "-C" {
		// a folder that isn't the workspace's may be read as one that is (git_tool_folder.go)
		argv = argv[2:]
	}
	parsed, err := gitParseFront(self.jj, argv)
	if unsupported := (*GitUnsupportedError)(nil); errors.As(err, &unsupported) {
		// it opens nothing, and its answer is the commands or flags there are
		return true
	}
	return err == nil && (parsed.Command == "clone" || parsed.Command == "fetch")
}

// The details GitResult carries for the UI, as the tool and git.run give them (DESIGN-COMPUTE §13.6).
type GitToolDetails struct {
	Command  string `json:"command,omitempty"`
	ExitCode int    `json:"exit_code"`
	// The output passed OutputByteCount and was cut.
	Cut bool `json:"cut,omitempty"`
	// status's file list.
	Status *GitStatusDetails `json:"status,omitempty"`
	// diff's and show's structured diff.
	Diff *GitDiffDetails `json:"diff,omitempty"`
	// merge's and pull's files and conflicts.
	Merge *GitMergeDetails `json:"merge,omitempty"`
	// The repository on an outside git host the command opened, and what it pushed there.
	Outside *GitToolOutside `json:"outside,omitempty"`
	// What an unsupported command or flag was answered with.
	Unsupported string `json:"unsupported,omitempty"`
}

// The details of a result.
func gitToolDetailsOf(command string, result *GitResult, cut bool) *GitToolDetails {
	details := &GitToolDetails{Command: command, ExitCode: result.ExitCode, Cut: cut}
	switch held := result.Details.(type) {
	case *GitStatusDetails:
		details.Status = held
	case *GitDiffDetails:
		details.Diff = held
	case *GitMergeDetails:
		details.Merge = held
	}
	return details
}

// stdout and stderr held together to limit bytes, stdout first: what each keeps, and whether anything was cut. A cut
// falls on a line's start where one is near, and says how much was shown. check, nil for none, reads what is to be cut
// whole first, since a value the person hid shows in a part of it as none.
func gitCapOutput(stdout string, stderr string, limit int, check func(text string) string) (string, string, bool) {
	if len(stdout)+len(stderr) <= limit {
		return stdout, stderr, false
	}
	if check != nil {
		stdout, stderr = check(stdout), check(stderr)
	}
	total := len(stdout) + len(stderr)
	if total <= limit {
		return stdout, stderr, false
	}
	cut := func(text string, keep int) string {
		if keep <= 0 {
			return ""
		}
		if keep < len(text) {
			if at := strings.LastIndexByte(text[:keep], '\n'); 0 <= at {
				keep = at + 1
			}
			text = text[:keep]
		}
		return text
	}
	stdoutKept := cut(stdout, limit)
	stderrKept := cut(stderr, limit-len(stdoutKept))
	note := fmt.Sprintf("[output cut: %d of %d bytes shown]\n", len(stdoutKept)+len(stderrKept), total)
	if stderrKept != "" || stdoutKept == "" {
		return stdoutKept, stderrKept + note, true
	}
	return stdoutKept + note, stderrKept, true
}

// The directory clone makes from its arguments: the one named after the remote, else the repo's id.
func gitCloneDirectory(args []string) string {
	positionals := []string{}
	for _, at := range gitPositionals(args) {
		positionals = append(positionals, args[at])
	}
	if 2 <= len(positionals) {
		return positionals[1]
	}
	if 1 == len(positionals) {
		if remote, err := ParseGitRemoteUrl(positionals[0]); err == nil {
			return remote.RepoId.String()
		}
		if gitHostRemote(positionals[0]) {
			return gitHostDirectory(positionals[0])
		}
	}
	return ""
}

// The worktree a command runs in, a workspace path ("." for its root), and the folder of it that the command runs in: see
// the file header's worktrees row.
func (self *GitTool) worktreeOf(workspace *harnessWorkspace, parsed *GitParsedArgs) (worktree string, prefix string, err error) {
	if place, ok := harnessCopyPlace(parsed.Dir); ok && parsed.Command != "clone" {
		return harnessCopyFolder(place.RepoId), place.Path, nil
	}
	target := parsed.Dir
	if parsed.Command == "clone" {
		target = path.Join(target, gitCloneDirectory(parsed.Args))
	}
	held, err := harnessWorkspacePath(target)
	if err != nil {
		return "", "", err
	}
	if parsed.Command == "clone" || parsed.Command == "init" {
		return held, "", nil
	}
	for above := held; ; above = path.Dir(above) {
		if gitWorkspaceHasMetadata(workspace, above) {
			if above == held {
				return above, "", nil
			}
			return above, strings.TrimPrefix(held, strings.TrimPrefix(above+"/", "./")), nil
		}
		if above == "." {
			break
		}
	}
	if parsed.Dir != "" {
		return held, "", nil
	}
	entries, _, err := workspace.ReadDir(held)
	if err != nil {
		return "", "", errGitToolWhichWorktree
	}
	worktrees := []string{}
	for _, entry := range entries {
		if entry.IsDir() && gitWorkspaceHasMetadata(workspace, entry.Name()) {
			worktrees = append(worktrees, entry.Name())
		}
	}
	if len(worktrees) != 1 || len(harnessCopiesOf(workspace)) != 0 {
		return "", "", &gitWhichWorktreeError{}
	}
	return worktrees[0], "", nil
}

// Where this device keeps the store of a remote's repo (git_store.go), for what the Harness itself reads of a worktree:
// "" for a remote on another network, one that is no address, or a harness with no sidecar or no disk.
func (self *Harness) gitStoreDirectory(url string) string {
	if self == nil {
		return ""
	}
	if self.gitStoreOf != nil {
		return self.gitStoreOf(url)
	}
	network, ok := self.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil {
		return ""
	}
	client := network.sidecar.EvsClient()
	if gitHostRemote(url) {
		if client == nil {
			return ""
		}
		return client.gitHostStoreDirectory(url)
	}
	remote, err := ParseGitRemoteUrl(url)
	if err != nil {
		return ""
	}
	if identity := network.Identity(); client == nil || identity == nil || remote.Network != identity.NetworkId.String() {
		return ""
	}
	return client.gitStoreDirectory(remote.RepoId)
}

// The network's evs client for a call's remote, its repo's listing for this sidecar checked first, as evs_repos lists
// it: held by the network's state, never one the guard keeps from agents, and readable by §8's local allow.
func (self *GitTool) networkEvs(ctx context.Context, call *HarnessCall, remote *GitRemoteUrl) (*EvsClient, error) {
	network := self.harness.network
	readable, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: remote.RepoId}, self.harness.clock.Now())
	if !installed {
		// nothing is listed either before a policy stands, which says nothing of this repository
		return nil, errHarnessDesignNoPolicy
	}
	listed := harnessGuardOmit(network.RepoIds(), func(held Id) harnessGuardTarget {
		return harnessEvsTarget(ctx, network, held, harnessRepoName, "")
	})
	if !readable.Allowed || !slices.Contains(listed, remote.RepoId) {
		return nil, errGitToolRepoUnlisted
	}
	sidecarNetwork, ok := network.(*harnessSidecarNetwork)
	if !ok {
		return nil, errHarnessEvsUnavailable
	}
	client := sidecarNetwork.sidecar.EvsClient()
	if client == nil {
		return nil, errHarnessEvsUnavailable
	}
	return client, nil
}

// How a call's worktree reaches its remote: the network's evs client, the repo's listing checked first, and the run
// tainted, then the worktree marked, before what an untrusted push brought lands.
func (self *GitTool) connection(call *HarnessCall, fileSystem GitFileSystem) func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
	run := call.Run()
	return func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
		if expected, ok := ctx.Value(harnessBranchRemote{}).(string); ok && expected != remote.String() {
			return nil, errGitToolRepoUnlisted
		}
		client, err := self.evsOf(ctx, call, remote)
		if err != nil {
			return nil, err
		}
		return &GitEvsArgs{Evs: client, Taint: func(ctx context.Context) error {
			if err := run.Taint(ctx, RunTaintUntrustedData); err != nil {
				return err
			}
			return gitMarkUntrusted(fileSystem)
		}}, nil
	}
}

// Runs one call: see the file header.
func (self *GitTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, errHarnessDesignNoRun
	}
	argv, err := self.argv(call, args)
	if err != nil {
		if self.harness != nil && self.harness.network != nil {
			err = harnessDesignCheckedError(self.harness.network, self.whichWorktree(ctx, call, args, err))
		}
		return nil, err
	}
	parsed, err := gitParseFront(self.jj, argv)
	unsupported := (*GitUnsupportedError)(nil)
	if errors.As(err, &unsupported) {
		if unsupported.Flag == "" && unsupported.Command != "" && self.counts != nil && !self.jj {
			// counted by name alone; a count that fails to keep fails nothing of the answer
			self.counts.Count(unsupported.Command)
		}
		details, err := json.Marshal(&GitToolDetails{Command: unsupported.Command, ExitCode: unsupported.ExitCode(), Unsupported: unsupported.Error()})
		if err != nil {
			return nil, err
		}
		return &HarnessToolResult{Text: unsupported.Error() + "\n", Details: details, Trust: HarnessToolTrusted}, nil
	}
	if err != nil {
		return nil, err
	}
	workspace := call.Workspace()
	if workspace == nil {
		return nil, errGitToolNoWorkspace
	}
	worktree, prefix, err := self.worktreeOf(workspace, parsed)
	isTaken, isOnly := false, false
	if errors.Is(err, errGitToolWhichWorktree) && parsed.Dir == "" {
		if worktree = self.oneWorktree(ctx, workspace); worktree != "" {
			prefix, err, isTaken = "", nil, true
		} else if worktree = self.onlyRepository(ctx, call, args); worktree != "" {
			prefix, err, isOnly = "", nil, true
		}
	}
	if err != nil {
		return nil, self.whichWorktree(ctx, call, args, err)
	}
	dir, root := worktree, ""
	copied, isCopy := harnessCopyPlace(worktree)
	if isCopy {
		workspace = harnessCopiesWorkspace(call)
		dir = harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now()).Path(copied.RepoId, "")
		root = dir
		if harnessRepoMode(ctx, self.harness.network, copied.RepoId) == scriptRefModeFile {
			return self.filesAnswer(ctx, call, copied.RepoId, prefix, parsed)
		}
		if err := self.makeCopy(ctx, call, copied.RepoId); err != nil {
			return nil, fmt.Errorf("%s couldn't be copied for your changes: %w", dir, err)
		}
	} else if harnessShellHolds(workspace) {
		root = harnessScriptPath(worktree)
	}
	opened, worktrees, err := openGitWorkspaceWorktree(workspace, worktree)
	if err != nil {
		return nil, err
	}
	fileSystem, closeFileSystem := opened.GitFileSystem, opened.close
	var activity *gitFileActivity
	var succeeded bool
	defer func() {
		if err := closeFileSystem(); err == nil && succeeded && activity != nil {
			activity.publish(call)
		}
	}()
	if prefix != "" {
		if info, err := fileSystem.Lstat(prefix); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("fatal: cannot change to %s: No such file or directory", gitQuotedName(path.Join(dir, prefix)))
		}
		if parsed.jj {
			return nil, refusalSaying(errGitToolFolder, "ur jj takes its paths from the top of "+harnessShownName(dir)+": ur jj -C "+harnessNoteWord(dir))
		}
	}
	run := call.Run()
	if gitWorktreeUntrusted(fileSystem) && (!isCopy || parsed.Command != "status" && parsed.Command != "remote") {
		// what an untrusted push brought into this worktree is read in a tainted run alone
		if err := run.Taint(ctx, RunTaintUntrustedData); err != nil {
			return nil, fmt.Errorf("%w: %w", errHarnessDesignTaint, err)
		}
	}
	connection := self.connection(call, fileSystem)
	connect := func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error) {
		connected, err := connection(ctx, remote)
		if err != nil {
			return nil, err
		}
		connected.Directory, connected.Temporary = opened.mainDirectory, true
		return connected, nil
	}
	var committer *GitCommitter
	if clientId := self.clientOf(); clientId != nil {
		name := call.AgentName()
		if name == "" {
			name = "agent"
		}
		committer = &GitCommitter{ClientId: *clientId, Name: name}
	}
	outside, connectHost, pushHost := (*gitHostCall)(nil), (func(string) (*GitHostRemoteArgs, error))(nil), (func(context.Context, *GitRepository, *GitHostPush, *gitHostPushAsk) error)(nil)
	hosts, personOf := self.outside()
	personWanted := false
	if hosts != nil {
		// what a child's run publishes by itself goes to its parent's remote alone, never to an outside host
		_, publishes := ctx.Value(harnessBranchRemote{}).(string)
		outside = &gitHostCall{gitHostAgentRun: run, source: hosts, place: gitOwnHostStore(opened.GitFileSystem), directory: opened.mainDirectory, mark: func() error { return gitMarkUntrusted(fileSystem) }, away: publishes}
		connectHost, pushHost = outside.connect, outside.push
	}
	if personOf != nil && (parsed.jj || gitCommandCommits(parsed.Command)) {
		if committer == nil {
			committer = &GitCommitter{}
		}
		committer.Person, committer.personErr = personOf(ctx)
		if hosts != nil {
			committer.wantPerson = func() {
				personWanted = true
				hosts.WantPerson()
			}
		}
	}
	agentId := call.AgentId()
	if (parsed.Command == "mv" || parsed.Command == "rm") && callId != "" && call.ToolCallId() == callId {
		activity = &gitFileActivity{GitFileSystem: fileSystem, workspace: workspace, dir: worktree, agentId: agentId}
		fileSystem = activity
	}
	cloned, unsaid := (*gitCloned)(nil), &gitUnsaid{folder: harnessNoteWord(cmp.Or(root, dir)), unmade: func(repository *GitRepository) string { return call.unmadeIn(ctx, repository) }}
	changed := (*gitChanged)(nil)
	if !parsed.Reads && !parsed.jj {
		changed = &gitChanged{command: parsed.Command, folder: cmp.Or(root, dir), check: run.checkedText}
	}
	result := GitRun(ctx, &GitRunArgs{
		changed: changed,
		cloned:  func(made *gitCloned) { cloned = made },
		added:   func(repository *GitRepository, paths []string) { unsaid.added(ctx, repository, paths) },
		idle:    unsaid.idle,
		removes: func(repository *GitRepository, paths []string) error {
			return call.heldGitDeletion(ctx, repository, paths)
		},
		observedBranch: func(repository *GitRepository, commit *GitCommitResult, push *GitPushResult) {
			call.run.noteProgramGit(repository, commit, push)
			call.wrotePushed(ctx, repository, push)
			unsaid.published(ctx, repository, commit, push)
			if changed != nil {
				changed.commit, changed.push = cmp.Or(commit, changed.commit), cmp.Or(push, changed.push)
			}
		},
		FileSystem: fileSystem, Dir: dir, Prefix: prefix, Root: root, Settings: self.settings, Args: parsed.Args, Quiet: parsed.Quiet, Jj: parsed.jj, Connect: connect, Worktrees: worktrees,
		connectHost: connectHost, pushHost: pushHost,
		Committer: committer, RunTainted: run.Tainted(), AgentId: &agentId,
	})
	if self.harness != nil && result.ExitCode == 0 && (parsed.jj && !parsed.Reads || parsed.Command == "merge" || parsed.Command == "pull" || parsed.Command == "commit") {
		if active, ok := self.harness.Agent(agentId); ok {
			if agent, ok := active.(*harnessAgent); ok && agent.run == run {
				details, _ := result.Details.(*GitMergeDetails)
				agent.checkChildMerge(ctx, callId, worktree, fileSystem, self.settings, details)
			}
		}
	}
	if result.ExitCode == 0 && (parsed.jj && !parsed.Reads || harnessGitBringsFiles[parsed.Command]) {
		call.wroteUnnamed()
	}
	stdout, stderr, cut := gitCapOutput(result.Stdout, result.Stderr+parsed.Note(), self.settings.OutputByteCount, run.checkedText)
	// ours, after all that is git's
	notes := ""
	if isTaken {
		notes = "[sidecar] in " + harnessNoteWord(cmp.Or(root, dir)) + "\n"
	}
	cloneNote := self.cloneNote(ctx, workspace, worktree, cloned)
	if changed != nil && cloneNote == "" {
		notes += changed.text(result, unsaid.line)
	}
	notes += cloneNote
	if !parsed.jj {
		notes += unsaid.line
	}
	if result.ExitCode == 0 && !parsed.jj {
		if !isCopy {
			notes += self.placeNote(call, parsed, worktree)
		}
		if parsed.Command == "status" || parsed.Command == "clone" && worktree != "." {
			notes += self.besideNote(ctx, workspace, worktree)
		}
	}
	if personWanted {
		notes += gitHostPersonWantedText
	}
	// what the clone's own files say, which is not ours
	guidance := ""
	held := gitToolDetailsOf(parsed.Command, result, cut)
	trust := HarnessToolTrusted
	if outside != nil && outside.outside != nil {
		// the answer may hold the host's own words
		held.Outside, trust = outside.outside, HarnessToolUntrusted
	}
	details, err := json.Marshal(held)
	if err != nil {
		return nil, err
	}
	if result.ExitCode == 0 && call.guidance != nil && call.guidanceBytes > 0 && call.guidance.first("git:"+worktree) {
		for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
			info, err := fileSystem.Lstat(name)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil || !info.Mode().IsRegular() {
				break
			}
			data, err := gitReadFile(fileSystem, name, call.guidanceBytes)
			if err != nil || !utf8.Valid(data) {
				break
			}
			// A local worktree alone cannot prove the provenance of
			// every version. Keep its instructions inside the fence.
			if err := run.Taint(ctx, RunTaintUntrustedData); err != nil {
				return nil, fmt.Errorf("%w: %w", errHarnessDesignTaint, err)
			}
			trust = HarnessToolUntrusted
			guidance = "\n" + name + "\n" + string(data)
			break
		}
	}
	succeeded = result.ExitCode == 0
	answer := gitToolAnswer(ctx, result.ExitCode, stdout, stderr, notes, guidance, details, trust)
	if isOnly {
		// before git's own words, since they are of a folder that the call didn't name
		first := "[sidecar] in " + harnessShownName(dir) + ", the only Git repository here\n"
		answer.Text, answer.own = first+answer.Text, append([]string{first}, answer.own...)
	}
	return answer, nil
}

// A command's answer, notes being what is ours and guidance what the repository's own files say. A script reads git's output
// as a program's: its errors and what is ours apart, and its end as its status.
func gitToolAnswer(ctx context.Context, exitCode int, stdout string, stderr string, notes string, guidance string, details []byte, trust string) *HarnessToolResult {
	if HarnessScriptFolder(ctx) != "" {
		return &HarnessToolResult{Text: stdout, diagnostics: stderr + guidance, said: notes, Details: details, Trust: trust}
	}
	if exitCode != 0 {
		stderr += fmt.Sprintf("exit status %d\n", exitCode)
	}
	if printed := stdout + stderr; notes != "" && printed != "" && !strings.HasSuffix(printed, "\n") {
		// a file's last line has none where git shows the file, and ours begin a line
		stderr += "\n"
	}
	return &HarnessToolResult{Text: stdout + stderr + notes + guidance, own: []string{notes}, Details: details, Trust: trust}
}
