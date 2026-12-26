//go:build !ios_extension && !sidecar_http

// git status (DESIGN-COMPUTE §13.5's status row; R-GIT-3; GIT-M13-05): what is staged, what is changed and what is
// untracked, as stock git's status prints them:
//
//	staged     HEAD's tree against the index, renames found as diff finds them (status.renames, RenameDiffLimit)
//	unstaged   the index against the worktree; a stat-dirty file whose content stands is clean, and the unwritten
//	           side of a folding collision, or a path outside the sparse prefix, is never deleted (GIT-M13-01)
//	untracked  the worktree's files the index does not track and the ignore rules do not exclude; a directory that
//	           holds no tracked file is shown once as `dir/` where it holds any such file, never where it holds none
//	branch     the branch HEAD names, or `HEAD detached at <abbrev>`; its upstream, ahead and behind by the commits
//	           each side reaches that the other does not, or gone where the remote-tracking ref stands no more
//	forms      long (the default), short (-s) and --porcelain (v1), each with -b's `## branch...upstream [ahead N,
//	           behind M]` line, the long form's hints and closing line as git words them
//	this git   the long form adds two things stock git cannot know: that a sparse or lazily fetched worktree does
//	           not open in stock git, which would read its unwritten paths as deleted (D-GIT-1), and each push whose
//	           outcome the journal holds pending (git_journal.go); the short and porcelain forms add nothing
//
// Unmerged paths (GIT-M13-06's conflicts) are listed as git lists them, by the stages the index holds: UU both modified,
// AA both added, DU deleted by us, UD deleted by them, AU added by us, UA added by them, DD both deleted; while a merge
// waits on its commit the long form says so, with git's hints.
//
// A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
)

// One path status shows, as the short form's two columns name it: X the index against HEAD, Y the worktree against
// the index; ' ' unchanged, 'M', 'T', 'A', 'D', 'R' and 'C' as diff's, 'U' unmerged, '?' untracked.
type GitStatusFile struct {
	Path string `json:"path"`
	// A rename's or copy's source.
	OrigPath string `json:"orig_path,omitempty"`
	Index    string `json:"index"`
	Worktree string `json:"worktree"`
}

// What status found: see the file header.
type GitStatus struct {
	// The branch HEAD names, "" when detached; the commit it is at, nil for none yet.
	Branch string
	Head   *EvsGitOid
	// The branch's upstream as git names it (origin/main), "" for none; whether its remote-tracking ref stands no
	// more; and the commits each side holds that the other does not.
	Upstream     string
	UpstreamGone bool
	Ahead        int
	Behind       int
	// Every changed path, staged or not, in path order; then the untracked, in path order, a directory with a
	// trailing slash.
	Files     []*GitStatusFile
	Untracked []string
	// The sparse prefix and whether blobs wait on the promisor (GIT-M13-02).
	Sparse string
	Lazy   bool
	// The pushes whose outcome the journal holds pending.
	PendingPushes []*GitJournalAttempt
	// A merge waits on its commit (MERGE_HEAD stands).
	Merging bool
}

// The short form's two letters for an unmerged path, by the stages the index holds of it (1 base, 2 ours, 3 theirs),
// as git's status names them.
func gitUnmergedCode(stages []*GitIndexEntry) string {
	mask := 0
	for _, entry := range stages {
		if 0 < entry.Stage {
			mask |= 1 << (entry.Stage - 1)
		}
	}
	switch mask {
	case 1:
		return "DD"
	case 2:
		return "AU"
	case 3:
		return "UD"
	case 4:
		return "UA"
	case 5:
		return "DU"
	case 6:
		return "AA"
	}
	return "UU"
}

// The file list GitResult.Details carries for status (DESIGN-COMPUTE §13.6).
type GitStatusDetails struct {
	Branch    string           `json:"branch,omitempty"`
	Upstream  string           `json:"upstream,omitempty"`
	Ahead     int              `json:"ahead,omitempty"`
	Behind    int              `json:"behind,omitempty"`
	Files     []*GitStatusFile `json:"files"`
	Untracked []string         `json:"untracked,omitempty"`
}

// The status's details.
func (self *GitStatus) Details() *GitStatusDetails {
	return &GitStatusDetails{
		Branch: self.Branch, Upstream: self.Upstream, Ahead: self.Ahead, Behind: self.Behind, Files: self.Files,
		Untracked: self.Untracked,
	}
}

// Reads the worktree's status: see the file header.
func (self *GitRepository) Status(ctx context.Context) (*GitStatus, error) {
	status := &GitStatus{Sparse: self.state.Sparse, Lazy: self.state.Lazy}
	head, err := self.refs.Head()
	if err != nil {
		return nil, err
	}
	if name, found := strings.CutPrefix(head.Symbolic, GitBranchPrefix); found {
		status.Branch = name
	}
	if status.Head, err = self.refs.ResolveHead(); err != nil {
		return nil, err
	}
	if err := self.statusUpstream(ctx, status); err != nil {
		return nil, err
	}
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return nil, err
	}
	byPath := map[string]*GitStatusFile{}
	fileOf := func(path string) *GitStatusFile {
		file := byPath[path]
		if file == nil {
			file = &GitStatusFile{Path: path, Index: " ", Worktree: " "}
			byPath[path] = file
		}
		return file
	}
	// staged: HEAD against the index
	var headTree *EvsGitOid
	if status.Head != nil {
		view, err := self.objects.ReadCommit(ctx, *status.Head)
		if err != nil {
			return nil, err
		}
		headTree = &view.TreeOid
	}
	oldSides, err := self.diffTreeSides(ctx, headTree)
	if err != nil {
		return nil, err
	}
	// an unmerged path is listed by its stages alone, never as a staged deletion or a rename's source
	for _, entry := range index.Entries {
		if entry.Stage != 0 {
			delete(oldSides, entry.Path)
		}
	}
	indexSides := self.diffIndexSides(index)
	staged := gitDiffPairs(oldSides, indexSides, nil, 0)
	staged, _, err = GitRenames(ctx, staged, self.diffLoader(oldSides, indexSides), self.settings.RenameDiffLimit, self.settings)
	if err != nil {
		return nil, err
	}
	for _, change := range staged {
		path := change.sortPath()
		file := fileOf(path)
		file.Index = string(change.Status)
		if change.Status == GitDiffRenamed || change.Status == GitDiffCopied {
			file.OrigPath = change.OldPath
		}
	}
	// unstaged: the index against the worktree; unmerged paths as git's short form names them
	worktreeSides, err := self.diffWorktreeSides(ctx, index)
	if err != nil {
		return nil, err
	}
	for _, change := range gitDiffPairs(indexSides, worktreeSides, nil, 0) {
		file := fileOf(change.sortPath())
		file.Worktree = string(change.Status)
	}
	for _, entry := range index.Entries {
		if entry.Stage != 0 {
			file := fileOf(entry.Path)
			code := gitUnmergedCode(index.Stages(entry.Path))
			file.Index, file.Worktree = code[:1], code[1:]
		}
	}
	status.Merging = gitMergeInProgress(self.fileSystem)
	for _, file := range byPath {
		status.Files = append(status.Files, file)
	}
	slices.SortFunc(status.Files, func(a *GitStatusFile, b *GitStatusFile) int { return strings.Compare(a.Path, b.Path) })
	if status.Untracked, err = self.untracked(index); err != nil {
		return nil, err
	}
	if status.PendingPushes, err = self.PendingPushes(); err != nil {
		return nil, err
	}
	return status, nil
}

// The branch's upstream as status shows it: the state's upstream on origin, its remote-tracking ref's tip, and how
// far each side is from the other.
func (self *GitRepository) statusUpstream(ctx context.Context, status *GitStatus) error {
	if status.Branch == "" {
		return nil
	}
	merge := ""
	for _, upstream := range self.state.Branches {
		if upstream.Name == status.Branch {
			merge = upstream.Merge
		}
	}
	remoteBranch, found := strings.CutPrefix(merge, GitBranchPrefix)
	if !found {
		return nil
	}
	status.Upstream = GitRemoteName + "/" + remoteBranch
	tracked, err := self.refs.Read(GitRemotePrefix + remoteBranch)
	if err != nil {
		return err
	}
	if tracked == nil {
		status.UpstreamGone = true
		return nil
	}
	if status.Head == nil {
		return nil
	}
	status.Ahead, status.Behind, err = self.aheadBehind(ctx, *status.Head, *tracked)
	return err
}

// The commits a reaches that b does not, and b's that a does not.
func (self *GitRepository) aheadBehind(ctx context.Context, a EvsGitOid, b EvsGitOid) (int, int, error) {
	ahead, behind, err := gitHistoryApart(ctx, newGitPushSource(self.objects), []EvsGitOid{a}, []EvsGitOid{b}, true, self.settings.HistorySlopCount)
	return len(ahead), len(behind), err
}

// The untracked files, in path order: a directory holding no tracked path shown once, `dir/`, where it holds any
// file the ignore rules leave in.
func (self *GitRepository) untracked(index *GitIndex) ([]string, error) {
	// each tracked path, true where a directory there is no change: a gitlink's, or one that isn't written here
	tracked, trackedDirectories := map[string]bool{}, map[string]bool{}
	for _, entry := range index.Entries {
		tracked[entry.Path] = entry.Mode == EvsGitModeGitlink || entry.Unwritten
		for directory := entry.Path; ; {
			slash := strings.LastIndexByte(directory, '/')
			if slash < 0 {
				break
			}
			directory = directory[:slash]
			trackedDirectories[directory] = true
		}
	}
	ignore, err := NewGitIgnore(self.fileSystem, self.settings, self.worktree.habits.CaseFold)
	if err != nil {
		return nil, err
	}
	found := []string{}
	var holdsAny func(directory string) (bool, error)
	holdsAny = func(directory string) (bool, error) {
		entries, err := self.fileSystem.ReadDir(directory)
		if err != nil {
			return false, err
		}
		for _, entry := range entries {
			child := directory + "/" + entry.Name()
			info, err := self.fileSystem.Lstat(child)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return false, err
			}
			ignored, err := ignore.Ignored(child, info.IsDir())
			if err != nil {
				return false, err
			}
			if ignored {
				continue
			}
			if !info.IsDir() {
				return true, nil
			}
			if holds, err := holdsAny(child); err != nil || holds {
				return holds, err
			}
		}
		return false, nil
	}
	var walk func(directory string) error
	walk = func(directory string) error {
		name := directory
		if name == "" {
			name = "."
		}
		entries, err := self.fileSystem.ReadDir(name)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if gitDotGitName(entry.Name()) {
				continue
			}
			child := entry.Name()
			if directory != "" {
				child = directory + "/" + entry.Name()
			}
			if keeps, ok := tracked[child]; ok && (keeps || !entry.IsDir()) {
				// a directory in a tracked file's place is untracked (changeState)
				continue
			}
			info, err := self.fileSystem.Lstat(child)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			ignored, err := ignore.Ignored(child, info.IsDir())
			if err != nil {
				return err
			}
			if ignored {
				continue
			}
			switch {
			case info.IsDir() && trackedDirectories[child]:
				if err := walk(child); err != nil {
					return err
				}
			case info.IsDir():
				holds, err := holdsAny(child)
				if err != nil {
					return err
				}
				if holds {
					found = append(found, child+"/")
				}
			default:
				found = append(found, child)
			}
		}
		return nil
	}
	if err := walk(""); err != nil {
		return nil, err
	}
	slices.Sort(found)
	return found, nil
}

// Whether a status file is an unmerged path: its two letters are one of the unmerged codes.
func gitStatusUnmerged(file *GitStatusFile) bool {
	switch file.Index + file.Worktree {
	case "DD", "AU", "UD", "UA", "DU", "AA", "UU":
		return true
	}
	return false
}

// The short form's lines (-s, and --porcelain v1), with -b's branch line where branch is set.
func (self *GitStatus) ShortLines(branch bool) []string {
	lines := []string{}
	if branch {
		lines = append(lines, "## "+self.branchSummary())
	}
	for _, file := range self.Files {
		if file.OrigPath != "" {
			lines = append(lines, file.Index+file.Worktree+" "+gitQuotePath(file.OrigPath)+" -> "+gitQuotePath(file.Path))
			continue
		}
		lines = append(lines, file.Index+file.Worktree+" "+gitQuotePath(file.Path))
	}
	for _, path := range self.Untracked {
		lines = append(lines, "?? "+gitQuotePath(path))
	}
	return lines
}

// -b's line: the branch, its upstream and how far apart they are.
func (self *GitStatus) branchSummary() string {
	switch {
	case self.Branch == "":
		return "HEAD (no branch)"
	case self.Head == nil:
		return "No commits yet on " + self.Branch
	case self.Upstream == "":
		return self.Branch
	}
	summary := self.Branch + "..." + self.Upstream
	switch {
	case self.UpstreamGone:
		summary += " [gone]"
	case self.Ahead != 0 && self.Behind != 0:
		summary += fmt.Sprintf(" [ahead %d, behind %d]", self.Ahead, self.Behind)
	case self.Ahead != 0:
		summary += fmt.Sprintf(" [ahead %d]", self.Ahead)
	case self.Behind != 0:
		summary += fmt.Sprintf(" [behind %d]", self.Behind)
	}
	return summary
}

// The long form's lines, as git words them: see the file header's forms and this git rows.
func (self *GitStatus) LongLines(store *GitObjectStore, settings *GitSettings) []string {
	lines := []string{}
	plural := func(count int) string {
		if count == 1 {
			return "commit"
		}
		return "commits"
	}
	if self.Branch == "" {
		lines = append(lines, "HEAD detached at "+gitDiffAbbrev(store, self.Head, settings))
	} else {
		lines = append(lines, "On branch "+self.Branch)
	}
	switch {
	case self.Upstream == "" || self.Head == nil:
	case self.UpstreamGone:
		lines = append(lines, fmt.Sprintf("Your branch is based on '%s', but the upstream is gone.", self.Upstream),
			`  (use "git branch --unset-upstream" to fixup)`, "")
	case self.Ahead == 0 && self.Behind == 0:
		lines = append(lines, fmt.Sprintf("Your branch is up to date with '%s'.", self.Upstream), "")
	case self.Behind == 0:
		lines = append(lines, fmt.Sprintf("Your branch is ahead of '%s' by %d %s.", self.Upstream, self.Ahead, plural(self.Ahead)),
			`  (use "git push" to publish your local commits)`, "")
	case self.Ahead == 0:
		lines = append(lines, fmt.Sprintf("Your branch is behind '%s' by %d %s, and can be fast-forwarded.", self.Upstream, self.Behind, plural(self.Behind)),
			`  (use "git pull" to update your local branch)`, "")
	default:
		lines = append(lines, fmt.Sprintf("Your branch and '%s' have diverged,", self.Upstream),
			fmt.Sprintf("and have %d and %d different commits each, respectively.", self.Ahead, self.Behind),
			`  (use "git pull" if you want to integrate the remote branch with yours)`, "")
	}
	unmergedCount := 0
	for _, file := range self.Files {
		if gitStatusUnmerged(file) {
			unmergedCount += 1
		}
	}
	switch {
	case self.Merging && 0 < unmergedCount:
		lines = append(lines, "You have unmerged paths.", `  (fix conflicts and run "git commit")`, `  (use "git merge --abort" to abort the merge)`, "")
	case self.Merging:
		lines = append(lines, "All conflicts fixed but you are still merging.", `  (use "git commit" to conclude merge)`, "")
	}
	if self.Sparse != "" || self.Lazy {
		lines = append(lines, "This worktree is sparse or lazily fetched: stock git would read its unwritten paths as deleted.", "")
	}
	for _, pending := range self.PendingPushes {
		lines = append(lines, fmt.Sprintf("A push of '%s' is pending: its outcome is not known yet, and the next fetch or push resolves it.", pending.RefName), "")
	}
	if self.Head == nil {
		lines = append(lines, "", "No commits yet", "")
	}
	labels := map[string]string{
		"A": "new file:", "C": "copied:", "D": "deleted:", "M": "modified:", "R": "renamed:", "T": "typechange:", "U": "both modified:",
	}
	label := func(status string) string {
		return fmt.Sprintf("%-12s", labels[status])
	}
	unmergedLabels := map[string]string{
		"DD": "both deleted:", "AU": "added by us:", "UD": "deleted by them:", "UA": "added by them:", "DU": "deleted by us:",
		"AA": "both added:", "UU": "both modified:",
	}
	staged, unstaged, unmerged := []string{}, []string{}, []string{}
	deletions, unmergedDeletions, bothDeleted := false, false, false
	for _, file := range self.Files {
		if gitStatusUnmerged(file) {
			code := file.Index + file.Worktree
			unmerged = append(unmerged, "\t"+fmt.Sprintf("%-17s", unmergedLabels[code])+gitQuotePath(file.Path))
			switch code {
			case "DD":
				bothDeleted = true
			case "UD", "DU":
				unmergedDeletions = true
			}
			continue
		}
		if file.Index != " " {
			name := gitQuotePath(file.Path)
			if file.OrigPath != "" {
				name = gitQuotePath(file.OrigPath) + " -> " + name
			}
			staged = append(staged, "\t"+label(file.Index)+name)
		}
		if file.Worktree != " " {
			unstaged = append(unstaged, "\t"+label(file.Worktree)+gitQuotePath(file.Path))
			deletions = deletions || file.Worktree == "D"
		}
	}
	if 0 < len(staged) {
		hint := `  (use "git restore --staged <file>..." to unstage)`
		if self.Head == nil {
			hint = `  (use "git rm --cached <file>..." to unstage)`
		}
		lines = append(append(lines, "Changes to be committed:", hint), staged...)
		lines = append(lines, "")
	}
	if 0 < len(unmerged) {
		hint := `  (use "git add <file>..." to mark resolution)`
		switch {
		case unmergedDeletions:
			hint = `  (use "git add/rm <file>..." as appropriate to mark resolution)`
		case bothDeleted:
			hint = `  (use "git rm <file>..." to mark resolution)`
		}
		lines = append(lines, "Unmerged paths:")
		if !self.Merging && self.Head != nil {
			// outside a merge, a stash's pop among them, git names the unstaging too
			lines = append(lines, `  (use "git restore --staged <file>..." to unstage)`)
		}
		lines = append(append(lines, hint), unmerged...)
		lines = append(lines, "")
	}
	if 0 < len(unstaged) {
		add := `  (use "git add <file>..." to update what will be committed)`
		if deletions {
			add = `  (use "git add/rm <file>..." to update what will be committed)`
		}
		lines = append(append(lines, "Changes not staged for commit:", add,
			`  (use "git restore <file>..." to discard changes in working directory)`), unstaged...)
		lines = append(lines, "")
	}
	if 0 < len(self.Untracked) {
		lines = append(lines, "Untracked files:", `  (use "git add <file>..." to include in what will be committed)`)
		for _, path := range self.Untracked {
			lines = append(lines, "\t"+gitQuotePath(path))
		}
		lines = append(lines, "")
	}
	switch {
	case 0 < len(staged):
	case 0 < len(unstaged), 0 < len(unmerged):
		// an unmerged path is a change of the worktree's to git's closing line
		lines = append(lines, `no changes added to commit (use "git add" and/or "git commit -a")`)
	case 0 < len(self.Untracked):
		lines = append(lines, `nothing added to commit but untracked files present (use "git add" to track)`)
	case self.Head == nil:
		lines = append(lines, `nothing to commit (create/copy files and use "git add" to track)`)
	default:
		lines = append(lines, "nothing to commit, working tree clean")
	}
	return lines
}
