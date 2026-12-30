//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a clone did, beside git's own words (CO-261): which folder of the workspace is now a clone of what and holds which
// files, or what already stands in the folder that it was asked for, and that nothing was cloned. An agent that reads only
// that a directory isn't empty clones into the next one, and the next.
//
//	made      <folder> is your clone of <repository>, branch <branch>, <count> files: <names>
//	there     <folder> is already your clone of <repository>, and nothing in it was changed. Nothing was cloned: work there
//	other     Nothing was cloned: the folder <folder> of your workspace holds <names>. Another folder: <the call>

package sidecar

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// How many names a note of ours shows of a folder.
const gitNoteNameCount = 6

// "3 files: README.md, notes.md, src/", and with more files than names to show how many each folder has, the largest first.
func gitNoteFiles(names []string) string {
	counts := map[string]int{}
	for _, name := range names {
		top, _, isWithin := strings.Cut(name, "/")
		if isWithin {
			top += "/"
		}
		counts[top] += 1
	}
	tops, isMany := slices.Sorted(maps.Keys(counts)), gitNoteNameCount < len(names)
	if isMany {
		slices.SortStableFunc(tops, func(a string, b string) int { return cmp.Compare(counts[b], counts[a]) })
	}
	shown := []string{}
	for _, top := range tops[:min(len(tops), gitNoteNameCount)] {
		text := gitNoteName(top)
		if isMany && strings.HasSuffix(top, "/") {
			text += fmt.Sprintf(" %d", counts[top])
		}
		shown = append(shown, text)
	}
	text := fmt.Sprintf("%d files: ", len(names))
	if len(names) == 1 {
		text = "1 file: "
	}
	text += strings.Join(shown, ", ")
	if more := len(tops) - len(shown); 0 < more {
		text += fmt.Sprintf(" and %d more", more)
	}
	return text
}

// A file's name in a line of ours, in quotation marks where it could be read as more than a name.
func gitNoteName(name string) string {
	if strings.ContainsFunc(name, func(one rune) bool {
		return !unicode.IsLetter(one) && !unicode.IsDigit(one) && !strings.ContainsRune("._-+@~/", one)
	}) {
		return fmt.Sprintf("%q", name)
	}
	return name
}

// The note of a clone, "" where there is nothing to say. worktree is its folder in the workspace.
func (self *GitTool) cloneNote(ctx context.Context, workspace *harnessWorkspace, worktree string, cloned *gitCloned) string {
	if cloned == nil || worktree == "." {
		return ""
	}
	folder, from := worktree, HarnessScriptFolder(ctx)
	if from != "" && !harnessShellHolds(workspace) {
		folder += ", which a script sees through git alone,"
	} else if from != "" && from != harnessShellFolder {
		folder = harnessScriptPath(worktree)
	}
	repo, word := self.clonedRepo(cloned.url)
	if !cloned.isTaken {
		what := "which has no commit yet"
		if cloned.isBorn && len(cloned.names) == 0 {
			what = "with no files"
		} else if cloned.isBorn {
			what = gitNoteFiles(cloned.names)
		}
		return fmt.Sprintf("[sidecar] %s is your clone of %s, branch %s, %s\n", folder, repo, cloned.branch, what)
	}
	if cloned.isBusy {
		return fmt.Sprintf("[sidecar] Nothing was cloned: another call of yours is cloning into %s now. Work there when it is through\n", folder)
	}
	another := "Another folder: git clone " + word + " " + self.freeFolder(ctx, workspace, worktree)
	if held := self.clonedUrl(workspace, worktree); held != "" {
		other, _ := self.clonedRepo(held)
		if other == repo {
			return fmt.Sprintf("[sidecar] %s is already your clone of %s, and nothing in it was changed. Nothing was cloned: work there\n", folder, repo)
		}
		return fmt.Sprintf("[sidecar] Nothing was cloned: %s is your clone of %s. %s\n", folder, other, another)
	}
	names := []string{}
	if entries, _, err := workspace.ReadDir(worktree); err == nil {
		for _, entry := range entries {
			name := gitNoteName(entry.Name())
			if entry.IsDir() {
				name += "/"
			}
			names = append(names, name)
		}
	}
	more := ""
	if gitNoteNameCount < len(names) {
		more, names = fmt.Sprintf(" and %d more", len(names)-gitNoteNameCount), names[:gitNoteNameCount]
	}
	return fmt.Sprintf("[sidecar] Nothing was cloned: the folder %s of your workspace holds %s. %s\n", folder, strings.Join(names, ", ")+more, another)
}

// The repository at a clone's address as a line of ours names it, and as git clone takes it: one of the network as its
// folder and its name, any other as its address.
func (self *GitTool) clonedRepo(url string) (repo string, word string) {
	remote, err := ParseGitRemoteUrl(url)
	if err != nil || self.harness == nil || self.harness.network == nil {
		return url, url
	}
	places := harnessPlacesOf(context.Background(), self.harness.network, self.harness.clock.Now())
	return places.Path(remote.RepoId, ""), places.Repo(remote.RepoId)
}

// The address that the clone in a folder of the workspace is of, "" for a folder that is none.
func (self *GitTool) clonedUrl(workspace *harnessWorkspace, worktree string) string {
	if !gitWorkspaceHasMetadata(workspace, worktree) {
		return ""
	}
	opened, _, err := openGitWorkspaceWorktree(workspace, worktree)
	if err != nil {
		return ""
	}
	defer opened.close()
	config, err := gitReadConfig(opened.GitFileSystem, self.settings)
	if err != nil {
		return ""
	}
	return config.remoteUrls[GitRemoteName]
}

// The first of <folder>-2, <folder>-3 and so on that isn't there, as a call from the same folder writes it.
func (self *GitTool) freeFolder(ctx context.Context, workspace *harnessWorkspace, worktree string) string {
	free := worktree
	for i := 2; ; i += 1 {
		free = fmt.Sprintf("%s-%d", worktree, i)
		if _, _, err := workspace.Stat(free); err != nil {
			break
		}
	}
	if from := HarnessScriptFolder(ctx); from != "" && from != harnessShellFolder {
		return harnessScriptPath(free)
	}
	return free
}
