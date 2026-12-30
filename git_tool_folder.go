//go:build !ios_extension && !sidecar_http

// The folder that a call or a script has git run in, where it is a place of the network or of ur_bash's own (DESIGN-COMPUTE
// §31.5). Git works in the clones of the agent's workspace, so it never works in such a folder. Run all the same, it would
// commit, or begin a history, in another place than the one that was named.

package sidecar

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A folder that is none of the workspace's.
var errGitToolFolder = errors.New("git works in the clones of your workspace")

// The folder that a script runs a command from.
type harnessScriptFolder struct{}

// ctx for a command that a script runs from folder, as the shell names it.
func WithHarnessScriptFolder(ctx context.Context, folder string) context.Context {
	return context.WithValue(ctx, harnessScriptFolder{}, folder)
}

// The folder that ctx's command is run from, "" for a command that no script runs.
func HarnessScriptFolder(ctx context.Context) string {
	folder, _ := ctx.Value(harnessScriptFolder{}).(string)
	return folder
}

// The words of a git or a jj that a script runs, with the folder that the script went to as their -C. One that names its
// folder itself stays, and so does a clone, whose words say what it is of.
func harnessScriptGitWords(ctx context.Context, words []string) []string {
	folder := HarnessScriptFolder(ctx)
	if len(words) < 2 || words[0] != HarnessToolGit && words[0] != HarnessToolJj || folder == "" || folder == harnessShellFolder {
		return words
	}
	at := 1
	for ; at < len(words) && strings.HasPrefix(words[at], "-"); at += 1 {
		if words[at] != "--no-pager" && words[at] != "-P" {
			return words
		}
	}
	if words[0] == HarnessToolJj && at+1 < len(words) && words[at] == "git" {
		at += 1
	}
	if len(words) <= at || words[at] == "clone" {
		return words
	}
	return append([]string{words[0], "-C", folder}, words[1:]...)
}

// argv with a -C that names a repository of the network as the workspace's one clone of it. With no such clone, or more
// than one, it is refused with the call that works, and so is any other folder that isn't the workspace's.
func (self *GitTool) inClone(call *HarnessCall, argv []string) ([]string, error) {
	if call == nil || call.Workspace() == nil || call.Workspace().inContainer() || len(argv) < 2 || argv[0] != "-C" {
		return argv, nil
	}
	folder, workspace := argv[1], call.Workspace()
	rooted := folder
	if held, err := harnessWorkspacePath(folder); err != nil {
		rooted = evsPlaceRooted(folder)
	} else if _, _, err := workspace.Stat(held); err != nil {
		rooted = evsPlaceRooted(folder)
	}
	if !isEvsPlaceText(rooted) {
		if !path.IsAbs(folder) {
			return argv, nil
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

// What a clone or an init is answered with beside git's own words: where it is for a script, which doesn't see the
// workspace, and that a history begun there is no repository of the person's.
func (self *GitTool) placeNote(ctx context.Context, parsed *GitParsedArgs, worktree string) string {
	if self.harness == nil || self.harness.network == nil || parsed.jj {
		return ""
	}
	switch {
	case parsed.Command == "clone" && HarnessScriptFolder(ctx) != "":
		return worktree + " is in your workspace, which a script sees through git alone: git -C " + worktree + " <command>\n"
	case parsed.Command == "init" && len(gitPositionals(parsed.Args)) == 0:
		return "It is in your workspace alone, and no repository of your person's. A new one of theirs is made by them, with ur repo create.\n"
	}
	return ""
}
