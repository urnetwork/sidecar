//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The folder that a call or a script has git run in (DESIGN-COMPUTE §61.2): one of the workspace, which scripts call /tmp, or
// one of /evs. A Git repository of the network is a folder that git works in as it stands: its worktree there is the run's
// own working copy (harness_copies.go), made by the first command. A clone in the workspace is another one.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// A folder that is none of the workspace's.
var errGitToolFolder = errors.New("git works in the clones of your workspace")

// A folder of /evs that names a version of its repository, where git has a branch.
var errGitToolRef = errors.New("git's folder is /evs/<repository>, and git switch goes to another branch there")

// The folder that argv's -C options come to together, "" for none, and argv without them. An option that isn't git's own
// global one ends them.
func gitFolderOf(argv []string) (folder string, rest []string) {
	kept, at := []string{}, 0
	for ; at < len(argv) && strings.HasPrefix(argv[at], "-"); at += 1 {
		dir, isFolder := strings.CutPrefix(argv[at], "-C")
		if !isFolder {
			if argv[at] != "--no-pager" && argv[at] != "-P" {
				break
			}
			kept = append(kept, argv[at])
			continue
		}
		if dir == "" {
			if len(argv) <= at+1 {
				break
			}
			at += 1
			dir = argv[at]
		}
		dir = strings.ReplaceAll(dir, "\\", "/")
		if folder != "" && !path.IsAbs(dir) && !isEvsPlaceText(dir) {
			dir = path.Join(folder, dir)
		}
		folder = dir
	}
	return folder, append(kept, argv[at:]...)
}

// argv with its folder as the workspace's own path: one of /tmp as the workspace has it, and one of /evs as the run's
// working copy of that repository. Any other folder that isn't the workspace's is refused with those that git works in.
func (self *GitTool) inFolder(call *HarnessCall, argv []string) ([]string, error) {
	if call == nil || call.Workspace() == nil || call.Workspace().inContainer() {
		return argv, nil
	}
	workspace := call.Workspace()
	if self.jj && 1 < len(argv) && (argv[0] == "-R" || argv[0] == "--repository") {
		argv = append([]string{"-C"}, argv[1:]...)
	}
	folder, rest := gitFolderOf(argv)
	command, at := gitRemoteWord(rest)
	if command == "init" && 0 <= at {
		word, isRooted := rest[at], isEvsPlaceText(evsPlaceRooted(folder))
		if harnessInCopies(path.Clean(strings.ReplaceAll(word, "\\", "/"))) {
			return nil, &gitWhichWorktreeError{folder: word}
		}
		// a folder that is to have a history, and no address
		if strings.HasPrefix(word, evsPlaceRoot+"/") || isRooted && !gitPlaceText(word) {
			if !strings.HasPrefix(word, "/") {
				word = path.Join(folder, word)
			}
			folder, rest = word, slices.Delete(slices.Clone(rest), at, at+1)
		}
	}
	if folder != "" {
		rest = append([]string{"-C", folder}, rest...)
	}
	argv = harnessCloneDirectory(workspace, rest)
	if len(argv) < 2 || argv[0] != "-C" {
		return argv, nil
	}
	if held, ok := harnessShellPath(workspace, folder); ok {
		if held == "." {
			return argv[2:], nil
		}
		folder = held
	}
	rooted := folder
	if held, err := harnessWorkspacePath(folder); err != nil {
		rooted = evsPlaceRooted(folder)
	} else if _, _, err := workspace.Stat(held); err != nil {
		rooted = evsPlaceRooted(folder)
	}
	if !isEvsPlaceText(rooted) {
		if path.IsAbs(folder) || harnessInCopies(path.Clean(folder)) {
			return nil, &gitWhichWorktreeError{folder: folder}
		}
		return append([]string{"-C", folder}, argv[2:]...), nil
	}
	if command == "clone" {
		// into the workspace, as every clone that names no folder of its own
		return argv[2:], nil
	}
	places := harnessPlacesOf(context.Background(), self.harness.network, self.harness.clock.Now())
	place, err := places.Place("", rooted)
	switch {
	case command == "init" && errors.Is(err, ErrRepoNameUnknown):
		return nil, gitInitAbsent(call, places, rooted)
	case err != nil:
		return nil, err
	case place.RepoId == Id{}:
		return nil, &gitWhichWorktreeError{}
	case place.Ref != "" && place.Ref != harnessEvsMainRef:
		return nil, errGitToolRef
	}
	if _, readable := places.kinds()[place.RepoId]; !readable {
		return nil, errGitToolRepoUnlisted
	}
	return append([]string{"-C", path.Join(harnessCopyFolder(place.RepoId), place.Path)}, argv[2:]...), nil
}

// argv of a clone whose directory is written as one of /tmp, with the workspace's. Such a path is whole, so no -C stands
// before it.
func harnessCloneDirectory(workspace *harnessWorkspace, argv []string) []string {
	command, at := gitRemoteWord(argv)
	if command != "clone" || at < 0 {
		return argv
	}
	for _, one := range gitPositionals(argv[at:]) {
		held, ok := harnessShellPath(workspace, argv[at+one])
		if !ok {
			continue
		}
		argv = slices.Clone(argv)
		argv[at+one] = held
		if argv[0] == "-C" {
			return argv[2:]
		}
		return argv
	}
	return argv
}

// The refusal of a call that names no folder with a repository, with the folders that have one. Any other error stays.
func (self *GitTool) whichWorktree(ctx context.Context, call *HarnessCall, args []byte, err error) error {
	which := (*gitWhichWorktreeError)(nil)
	if self.harness == nil || self.harness.network == nil || !errors.As(err, &which) {
		return err
	}
	which.program, which.command = strings.TrimPrefix("ur "+gitFrontName(self.jj), "ur "+HarnessToolGit), "status"
	if which.program == "" {
		which.program = HarnessToolGit
	}
	if argv, err := gitToolArgv(args); err == nil {
		if _, rest := gitFolderOf(argv); len(rest) != 0 && gitArgsCommands[rest[0]] != nil && rest[0] != "clone" && rest[0] != "init" {
			// the whole call, so that it can be made as it stands
			which.command = rest[0]
			words := []string{}
			for _, word := range rest {
				words = append(words, harnessNoteWord(word))
			}
			if whole := strings.Join(words, " "); len(whole) <= gitWhichCallLength && !strings.Contains(whole, "\n") {
				which.command = whole
			}
		}
	}
	workspace, from := call.Workspace(), HarnessScriptFolder(ctx)
	for _, name := range self.clones(workspace, nil) {
		if from != "" && from != harnessShellFolder && harnessShellHolds(workspace) {
			name = harnessScriptPath(name)
		}
		which.clones = append(which.clones, name)
	}
	for _, repoId := range harnessCopiesOf(workspace) {
		if held, err := gitUnpushedOf(ctx, workspace, harnessCopyFolder(repoId), self.settings); err == nil && !held.isNone() {
			which.first = harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now()).Path(repoId, "")
			break
		}
	}
	if which.repos = harnessGitFolders(ctx, self.harness.network, self.harness.clock.Now()); len(which.repos) == 0 && len(which.clones) == 0 {
		which.folders = harnessEvsFolders(ctx, self.harness)
	}
	return which
}

// How long a call may be that a refusal repeats.
const gitWhichCallLength = 200

// The worktree that a call without a folder means: the only one of the run, clone or working copy of a repository of the
// network, or of several the only one with changes that nobody else has. "" where that doesn't tell.
func (self *GitTool) oneWorktree(ctx context.Context, workspace *harnessWorkspace) string {
	worktrees := self.clones(workspace, nil)
	for _, repoId := range harnessCopiesOf(workspace) {
		worktrees = append(worktrees, harnessCopyFolder(repoId))
	}
	if len(worktrees) == 1 {
		return worktrees[0]
	}
	changed := []string{}
	for _, worktree := range worktrees {
		if held, err := gitUnpushedOf(ctx, workspace, worktree, self.settings); err != nil || !held.isNone() {
			changed = append(changed, worktree)
		}
	}
	if len(changed) != 1 {
		return ""
	}
	return changed[0]
}

// The working copy of the only Git repository that the agent reaches, for a call of its own that names no folder: where the run
// has no worktree yet, the call means that one. "" for none and for more than one, for one that isn't known to be git's, and for
// a script's git, whose folder is known.
func (self *GitTool) onlyRepository(ctx context.Context, call *HarnessCall, args []byte) string {
	workspace := call.Workspace()
	if self.jj || self.harness == nil || self.harness.network == nil || workspace.inContainer() || HarnessScriptFolder(ctx) != "" {
		return ""
	}
	if len(self.clones(workspace, nil))+len(harnessCopiesOf(workspace)) != 0 {
		return ""
	}
	if argv, err := gitToolArgv(args); err != nil {
		return ""
	} else if folder, _ := gitFolderOf(argv); folder != "" {
		return ""
	}
	_, repoIds := harnessGitRepoIds(ctx, self.harness.network, self.harness.clock.Now())
	if len(repoIds) != 1 || harnessRepoMode(ctx, self.harness.network, repoIds[0]) != scriptRefModeGit {
		return ""
	}
	return harnessCopyFolder(repoIds[0])
}

// What the run tried to change in a repository of the network and couldn't (harness_open_facts.go), " Your change of a.md at
// turn 3 wasn't made", "" for nothing: git finds no change there, and doesn't know why.
func (self *HarnessCall) unmadeIn(ctx context.Context, repository *GitRepository) string {
	if self == nil || self.agent == nil || self.agent.harness.network == nil {
		return ""
	}
	remote, err := ParseGitRemoteUrl(repository.Remote())
	if err != nil {
		return ""
	}
	folder := harnessPlacesOf(ctx, self.agent.harness.network, self.agent.harness.clock.Now()).Path(remote.RepoId, "")
	changes := self.agent.runMemory(self.run.runId).openIn(folder)
	if len(changes) == 0 {
		return ""
	}
	last := changes[len(changes)-1]
	name := strings.TrimPrefix(last.file, folder+"/")
	if len(changes) == 1 && self.run.plainName(name) {
		return fmt.Sprintf(" Your change of %s at turn %d wasn't made", name, last.turn)
	}
	return fmt.Sprintf(" %s that you tried there %s made, the last at turn %d", harnessCounted(len(changes), "change", "changes"),
		map[bool]string{true: "wasn't", false: "weren't"}[len(changes) == 1], last.turn)
}

// The folders at the workspace's root that hold a clone, of any repository where isOne is nil.
func (self *GitTool) clones(workspace *harnessWorkspace, isOne func(remote *GitRemoteUrl) bool) []string {
	entries, _, err := workspace.ReadDir(".")
	if err != nil {
		return nil
	}
	clones := []string{}
	for _, entry := range entries {
		if !entry.IsDir() || !gitWorkspaceHasMetadata(workspace, entry.Name()) {
			continue
		}
		if isOne != nil {
			remote := self.remoteOf(workspace, entry.Name())
			if remote == nil || !isOne(remote) {
				continue
			}
		}
		clones = append(clones, entry.Name())
	}
	return clones
}

// The network's repository that a folder of the workspace is a clone of, nil for none.
func (self *GitTool) remoteOf(workspace *harnessWorkspace, name string) *GitRemoteUrl {
	opened, _, err := openGitWorkspaceWorktree(workspace, name)
	if err != nil {
		return nil
	}
	defer opened.close()
	config, err := gitReadConfig(opened.GitFileSystem, self.settings)
	if err != nil {
		return nil
	}
	remote, err := ParseGitRemoteUrl(config.remoteUrls[GitRemoteName])
	if err != nil {
		return nil
	}
	return remote
}

// What an init is answered with beside git's own words: that a history begun in the workspace is no repository of the
// person's. A clone's is git_clone_note.go's.
func (self *GitTool) placeNote(call *HarnessCall, parsed *GitParsedArgs, folder string) string {
	if self.harness == nil || self.harness.network == nil || parsed.Command != "init" || len(gitPositionals(parsed.Args)) != 0 {
		return ""
	}
	name, err := ConfigRepoNameOf(path.Base(folder), nil)
	if err != nil || name == "." {
		name = ""
	}
	text := "[sidecar] This is in your workspace alone: your person has no new repository. "
	if call != nil && call.agent != nil && call.agent.repoMaker(context.Background()) == RepoMakerAsked {
		return text + repoCreateText(name, true) + " asks them for one\n"
	}
	return text + "Only they make one, with " + repoCreateText(name, true) + ". Tell them in your last message\n"
}

// The refusal of an init whose repository isn't there: git makes none for the person.
func gitInitAbsent(call *HarnessCall, places *EvsPlaces, given string) error {
	name, maker := evsRepoGiven("", given), RepoMakerPerson
	if call != nil && call.agent != nil {
		maker = call.agent.repoMaker(context.Background())
	}
	return repoAbsentRefusal(ErrGitInitNeedsPerson, "made", name, places.readable(), RepoAbsentNote(name, maker, true))
}
