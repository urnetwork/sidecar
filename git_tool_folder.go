//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The folder that a call or a script has git run in, where it is a place of the network or is written as scripts name the
// workspace, /tmp (DESIGN-COMPUTE §31.5, harness_shell_workspace.go). Git works in the clones of the agent's workspace, so
// it never works in a folder of the network. Run all the same, it would commit, or begin a history, in another place than
// the one that was named.

package sidecar

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A folder that is none of the workspace's.
var errGitToolFolder = errors.New("git works in the clones of your workspace")

// argv with its folders as the workspace's: one of /tmp as the workspace's own, and a -C that names a repository of the
// network as the workspace's one clone of it. With no such clone, or more than one, it is refused with the call that works,
// and so is any other folder that isn't the workspace's.
func (self *GitTool) inClone(call *HarnessCall, argv []string) ([]string, error) {
	if call == nil || call.Workspace() == nil || call.Workspace().inContainer() {
		return argv, nil
	}
	workspace := call.Workspace()
	argv = harnessCloneDirectory(workspace, argv)
	if len(argv) < 2 || argv[0] != "-C" {
		return argv, nil
	}
	if held, ok := harnessShellPath(workspace, argv[1]); ok {
		if held == "." {
			return argv[2:], nil
		}
		argv = append([]string{"-C", held}, argv[2:]...)
	}
	folder := argv[1]
	rooted := folder
	if held, err := harnessWorkspacePath(folder); err != nil {
		rooted = evsPlaceRooted(folder)
	} else if _, _, err := workspace.Stat(held); err != nil {
		rooted = evsPlaceRooted(folder)
	}
	if !isEvsPlaceText(rooted) {
		if !path.IsAbs(folder) {
			return argv, self.aboveFolder(workspace, argv)
		}
		return nil, self.noClone(workspace, folder)
	}
	network := self.harness.network
	places := harnessPlacesOf(context.Background(), network, self.harness.clock.Now())
	place, err := places.Place("", rooted)
	if err != nil {
		return nil, err
	}
	kind, readable := places.kinds()[place.RepoId]
	switch {
	case place.RepoId == Id{}:
		return nil, self.noClone(workspace, evsPlaceRoot)
	case !readable:
		return nil, errGitToolRepoUnlisted
	}
	repo := places.Path(place.RepoId, "")
	if EvsRepoKindHasRemote(kind) && network.EvsRepoRemotes(map[Id]protocol.RepoKind{place.RepoId: kind})[place.RepoId].RefMode == scriptRefModeFile {
		text := repo + " is a repository of files, and git doesn't run on it here: read and write its files there"
		if harnessCallHasTool(call, self.harness, HarnessToolUrBash) {
			text += ". ur evs history <path> has a file's versions"
		}
		return nil, refusalSaying(errGitToolFiles, text)
	}
	clones := self.clones(workspace, func(remote *GitRemoteUrl) bool { return remote.RepoId == place.RepoId })
	switch {
	case len(clones) == 0:
		name := places.Repo(place.RepoId)
		return nil, refusalSaying(errGitToolFolder, "git works on "+repo+" in a clone of your workspace, which has none: git clone "+name+", then git -C with the clone's folder")
	case 1 < len(clones) || place.Path != "" || place.Ref != "":
		return nil, refusalSaying(errGitToolFolder, "git works on "+repo+" in a clone of your workspace: git -C "+strings.Join(clones, " or -C ")+", with paths from there")
	}
	return append([]string{"-C", clones[0]}, argv[2:]...), nil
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

// The refusal of a folder within a clone, where git's own paths begin at the clone's folder. Nil for any other.
func (self *GitTool) aboveFolder(workspace *harnessWorkspace, argv []string) error {
	held, err := harnessWorkspacePath(argv[1])
	if command, _ := gitRemoteWord(argv); err != nil || command != "" || gitWorkspaceHasMetadata(workspace, held) {
		return nil
	}
	for above := path.Dir(held); above != "."; above = path.Dir(above) {
		if gitWorkspaceHasMetadata(workspace, above) {
			return refusalSaying(errGitToolFolder, argv[1]+" is a folder of the clone "+above+": git -C "+above+", with paths from there")
		}
	}
	return nil
}

// The refusal of a folder that no clone can stand in, with the clones that there are.
func (self *GitTool) noClone(workspace *harnessWorkspace, folder string) error {
	text := errGitToolFolder.Error() + ", and " + folder + " isn't in it: "
	if clones := self.clones(workspace, nil); len(clones) != 0 {
		return refusalSaying(errGitToolFolder, text+"git -C "+strings.Join(clones, " or -C "))
	}
	return refusalSaying(errGitToolFolder, text+"git clone <repository>, then git -C with the clone's folder")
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

// What a clone or an init is answered with beside git's own words: where a clone is for a script that ran it from another
// folder, and that a history begun in the workspace is no repository of the person's.
func (self *GitTool) placeNote(ctx context.Context, workspace *harnessWorkspace, parsed *GitParsedArgs, worktree string) string {
	if self.harness == nil || self.harness.network == nil || parsed.jj {
		return ""
	}
	folder := HarnessScriptFolder(ctx)
	switch {
	case parsed.Command == "clone" && folder != "" && !harnessShellHolds(workspace):
		return worktree + " is in your workspace, which a script sees through git alone: git -C " + worktree + " <command>\n"
	case parsed.Command == "clone" && folder != "" && !harnessInShellFolder(folder):
		return "The clone is at " + harnessScriptPath(worktree) + "\n"
	case parsed.Command == "init" && len(gitPositionals(parsed.Args)) == 0:
		return gitInitNote
	}
	return ""
}

// A history begun in the workspace isn't what a person means by a new repository.
const gitInitNote = "This is in your workspace alone: your person has no new repository. Only they make one, in the app under Storage, " +
	"New repository, or with ur repo create <name>. Ask them for it\n"
