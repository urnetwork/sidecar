//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a worktree holds that its remote doesn't, so that nobody but the agent has it: what the final check of a run says of
// its working copies of /evs, what git status says of another copy of the same repository, and what git itself is silent
// about, such as an add that found nothing.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// What a clone or a working copy holds that its remote doesn't.
type gitUnpushed struct {
	// Changed and new files that no commit holds.
	files int
	// Commits that the branch's remote lacks, -1 for a branch that the remote doesn't have at all.
	commits int
}

// The Harness asks for the working copies' part where git is built in.
func init() {
	harnessUnpushedCopies = unpushedCopies
}

// Whether the remote has everything.
func (self *gitUnpushed) isNone() bool { return self.files == 0 && self.commits == 0 }

// "2 changed files that aren't committed and 1 commit that isn't pushed"
func (self *gitUnpushed) words() string {
	held := []string{}
	switch {
	case self.files == 1:
		held = append(held, "1 changed file that isn't committed")
	case 1 < self.files:
		held = append(held, fmt.Sprintf("%d changed files that aren't committed", self.files))
	}
	switch {
	case self.commits == 1:
		held = append(held, "1 commit that isn't pushed")
	case 1 < self.commits:
		held = append(held, fmt.Sprintf("%d commits that aren't pushed", self.commits))
	case self.commits < 0:
		held = append(held, "a branch that isn't pushed")
	}
	return strings.Join(held, " and ")
}

// What git leaves unsaid of a command that ended well, as a line of ours.
type gitUnsaid struct {
	line string
	// The worktree as the call names it.
	folder string
	// The run's own changes there that weren't made, " Your change of a.md at turn 3 wasn't made", "" for none.
	unmade func(repository *GitRepository) string
}

func (self *gitUnsaid) say(repository *GitRepository, text string) {
	if self.unmade != nil {
		text += self.unmade(repository)
	}
	self.line = "[sidecar] " + text + "\n"
}

// An add that staged nothing. git ends it like any other.
func (self *gitUnsaid) added(ctx context.Context, repository *GitRepository, paths []string) {
	status, err := repository.Status(ctx)
	if err != nil {
		return
	}
	named := []string{}
	for _, name := range paths {
		spec, err := gitCleanPathspec(name)
		if err != nil {
			return
		}
		if spec == "" {
			named = nil
			break
		}
		named = append(named, spec)
	}
	isChanged := func(name string) bool {
		return len(named) == 0 || slices.ContainsFunc(named, func(spec string) bool {
			return name == spec || strings.HasPrefix(name, spec+"/") || strings.HasSuffix(name, "/") && strings.HasPrefix(spec, name)
		})
	}
	if slices.ContainsFunc(status.Files, func(file *GitStatusFile) bool { return isChanged(file.Path) }) || slices.ContainsFunc(status.Untracked, isChanged) {
		return
	}
	switch len(named) {
	case 0:
		self.say(repository, "Nothing was added: no file in "+self.folder+" has changed.")
	case 1:
		self.say(repository, "Nothing was added: "+harnessNoteWord(named[0])+" is as it was.")
	default:
		self.say(repository, "Nothing was added: "+harnessPlainNames(named)+" are as they were.")
	}
}

// A commit that found nothing. Where files have changed and none was added, git says so itself.
func (self *gitUnsaid) idle(repository *GitRepository, status *GitStatus) {
	if len(status.Files) == 0 && len(status.Untracked) == 0 {
		self.say(repository, "Nothing was committed: no file in "+self.folder+" has changed.")
	}
}

// A commit that no push takes anywhere, and a push that left changes behind.
func (self *gitUnsaid) published(ctx context.Context, repository *GitRepository, commit *GitCommitResult, push *GitPushResult) {
	if commit != nil && repository.Remote() == "" && repository.host == nil {
		self.line = "[sidecar] This commit is in your workspace alone: it has no remote, and your person doesn't get it\n"
	}
	if push == nil {
		return
	}
	status, err := repository.Status(ctx)
	if err != nil {
		return
	}
	left := &gitUnpushed{files: len(status.Files) + len(status.Untracked)}
	switch {
	case left.files == 0 && push.UpToDate:
		self.say(repository, "Nothing was pushed: "+self.folder+" has no commit that isn't there already, and no file in it has changed.")
	case left.files == 0:
	case push.UpToDate:
		self.line = "[sidecar] Nothing was pushed: no new commit, and " + left.words() + "\n"
	default:
		self.line = "[sidecar] Not in this push: " + left.words() + "\n"
	}
}

// What a worktree of the workspace holds that its remote doesn't, as its last fetch and push left it.
func gitUnpushedOf(ctx context.Context, workspace *harnessWorkspace, worktree string, settings *GitSettings) (held *gitUnpushed, err error) {
	opened, _, err := openGitWorkspaceWorktree(workspace, worktree)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, opened.close()) }()
	repository, err := OpenGitRepository(ctx, &GitOpenArgs{FileSystem: opened.GitFileSystem, Settings: settings})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, repository.Close()) }()
	status, err := repository.Status(ctx)
	if err != nil {
		return nil, err
	}
	held = &gitUnpushed{files: len(status.Files) + len(status.Untracked), commits: status.Ahead}
	if status.Head == nil || status.Upstream != "" && !status.UpstreamGone {
		return held, nil
	}
	main, err := repository.refs.Read(GitRemotePrefix + harnessEvsMainRef)
	if err != nil {
		return nil, err
	}
	held.commits = -1
	if main != nil {
		if held.commits, _, err = repository.aheadBehind(ctx, *status.Head, *main); err != nil {
			return nil, err
		}
	}
	return held, nil
}

// See harnessUnpushedCopies.
func unpushedCopies(ctx context.Context, harness *Harness, workspace *harnessWorkspace) []string {
	lines := []string{}
	repoIds := harnessCopiesOf(workspace)
	if len(repoIds) == 0 {
		// each run's end comes here, and most have no copy to name
		return lines
	}
	places := harnessPlacesOf(ctx, harness.network, harness.clock.Now())
	for _, repoId := range repoIds {
		folder := places.Path(repoId, "")
		held, err := gitUnpushedOf(ctx, workspace, harnessCopyFolder(repoId), DefaultGitSettings())
		if err != nil || held.isNone() {
			// one that can't be read now is kept, and shown with the folders that hold unsaved work
			continue
		}
		missing := "git -C " + harnessNoteWord(folder) + " push"
		if held.files != 0 {
			missing = "git -C " + harnessNoteWord(folder) + " add -A, then git commit and git push there"
		}
		lines = append(lines, fmt.Sprintf("%s holds %s, and nobody else has them: %s", harnessShownName(folder), held.words(), missing))
	}
	return lines
}

// What another clone of the same repository holds, for a git status, a line of ours for each.
func (self *GitTool) besideNote(ctx context.Context, workspace *harnessWorkspace, worktree string) string {
	remote := self.remoteOf(workspace, worktree)
	if remote == nil {
		return ""
	}
	others := self.clones(workspace, func(other *GitRemoteUrl) bool { return other.RepoId == remote.RepoId })
	if folder := harnessCopyFolder(remote.RepoId); gitWorkspaceHasMetadata(workspace, folder) {
		others = append(others, folder)
	}
	note := ""
	for _, other := range others {
		if other == worktree {
			continue
		}
		held, err := gitUnpushedOf(ctx, workspace, other, self.settings)
		if err != nil || held.isNone() {
			continue
		}
		if harnessInCopies(other) {
			other = harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now()).Path(remote.RepoId, "")
		} else if from := HarnessScriptFolder(ctx); from != "" && from != harnessShellFolder && harnessShellHolds(workspace) {
			other = harnessScriptPath(other)
		}
		note += fmt.Sprintf("[sidecar] %s, another copy of the same repository, holds %s\n", harnessNoteWord(other), held.words())
	}
	return note
}
