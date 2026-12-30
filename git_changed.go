//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a git command changed, as lines of ours behind git's own, which stand to the byte (CO-280):
//
//	add       staged 2 files, 3 lines: README.md (1 line), config.json (2 lines)
//	commit    committed 2 files, 3 lines: README.md (1 line), config.json (2 lines). Not pushed yet
//	push      pushed 1 commit to main: 2 files, 3 lines: README.md (1 line), config.json (2 lines)
//	restore   changed /evs/lantern/README.md: 1 line changed
//	            3 - "one lamp"
//	              + "two lamps"
//	reset     main is back at 1f2e3d4, 1 commit before 5a6b7c8
//	branch    made the branch oak at 1f2e3d4
//	any       Nothing was changed
//
// It compares the worktree before the command with the one after it: its head, its refs, its index and its files. So it is
// true of a command that failed on its way too, and of one that this file doesn't know. Commands that only read have none.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// The largest index that is compared, before and after a command each.
const gitMarkEntryCount = 20_000

// The commands that never write a file of the worktree, whose files aren't compared.
var gitKeepsFiles = map[string]bool{"add": true, "commit": true, "push": true, "fetch": true, "branch": true, "tag": true}

// What a command may change of a worktree, at one time.
type gitMark struct {
	// The branch that HEAD names, "" for none, and the commit it is at, nil for none yet.
	branch string
	head   *EvsGitOid
	refs   map[string]EvsGitOid
	// The index's entries by path, those of a conflict together.
	index map[string]string
	blobs map[string]EvsGitOid
	// The files that git keeps as they stand in the worktree, nil where a command writes none.
	files map[string]*gitDiffSide
	// The directories in .git of its linked worktrees.
	worktrees []string
	// The index was too large to compare, or didn't read.
	isUnread bool
}

func gitMarkOf(ctx context.Context, repository *GitRepository, hasFiles bool) *gitMark {
	mark := &gitMark{refs: map[string]EvsGitOid{}, index: map[string]string{}, blobs: map[string]EvsGitOid{}}
	if head, err := repository.refs.Head(); err == nil {
		mark.branch, _ = strings.CutPrefix(head.Symbolic, GitBranchPrefix)
	}
	mark.head, _ = repository.refs.ResolveHead()
	if refs, err := repository.refs.List("refs/"); err == nil {
		for _, ref := range refs {
			mark.refs[ref.Name] = ref.Oid
		}
	}
	mark.worktrees, _ = gitWorktreeDirectories(repository.fileSystem)
	index, err := repository.worktree.ReadIndex()
	if err != nil || gitMarkEntryCount < len(index.Entries) {
		mark.isUnread = true
		return mark
	}
	for _, entry := range index.Entries {
		mark.index[entry.Path] += fmt.Sprintf("%o %s %d,", entry.Mode, entry.Oid, entry.Stage)
		if entry.Stage == 0 {
			mark.blobs[entry.Path] = entry.Oid
		}
	}
	if hasFiles {
		if mark.files, err = repository.diffWorktreeSides(ctx, index); err != nil {
			mark.isUnread = true
		}
	}
	return mark
}

// One command's changes, from its repository's marks. It is told of each repository that the command opens, and of its end.
type gitChanged struct {
	command string
	// The worktree as the call names it.
	folder string
	check  func(text string) string

	before map[*GitRepository]*gitMark
	// What the command itself said of a commit and a push.
	commit *GitCommitResult
	push   *GitPushResult
	lines  []string
}

func (self *gitChanged) opened(ctx context.Context, repository *GitRepository) {
	if self.before == nil {
		self.before = map[*GitRepository]*gitMark{}
	}
	self.before[repository] = gitMarkOf(ctx, repository, !gitKeepsFiles[self.command])
}

func (self *gitChanged) ended(ctx context.Context, repository *GitRepository) {
	before := self.before[repository]
	if before == nil {
		return
	}
	settings := DefaultHarnessShellNoteSettings()
	ctx, cancel := context.WithTimeout(ctx, settings.Time)
	defer cancel()
	after := gitMarkOf(ctx, repository, before.files != nil)
	say := func(line string) {
		if line != "" {
			self.lines = append(self.lines, line)
		}
	}
	say(self.filesText(ctx, repository, before, after, settings.HarnessNoteSettings))
	switch {
	case self.commit != nil:
		say(self.commitText(settings.HarnessNoteSettings))
	case before.branch != after.branch && after.branch != "":
		say("on the branch " + gitNoteName(after.branch) + " now" + gitAtText(after.head))
	case !gitOidEqual(before.head, after.head):
		say(self.headText(ctx, repository, before, after))
	}
	if self.commit == nil && len(self.lines) == 0 {
		say(self.stagedText(ctx, repository, before, after, settings.HarnessNoteSettings))
	}
	if self.push != nil && !self.push.UpToDate {
		say(self.pushText(ctx, repository, settings.HarnessNoteSettings))
	}
	for _, line := range self.refsText(before, after, settings.HarnessNoteSettings) {
		say(line)
	}
	for _, one := range []struct {
		how       string
		has, than []string
	}{{"made", after.worktrees, before.worktrees}, {"removed", before.worktrees, after.worktrees}} {
		for _, name := range one.has {
			if !slices.Contains(one.than, name) {
				say(one.how + " the worktree " + gitNoteName(path.Base(name)))
			}
		}
	}
}

// Of a change of what files hold, both as they may be shown.
type gitCountedFile struct {
	name string
	// How many lines differ, -1 where that isn't known.
	lineCount int
}

func newGitCountedFile(name string, before []byte, after []byte, isKnown bool) *gitCountedFile {
	counted := &gitCountedFile{name: name, lineCount: -1}
	one, two := string(before), string(after)
	if change := (&harnessChange{before: &one, after: &two}); isKnown && change.compared() != nil {
		counted.lineCount = change.compared().changedCount + change.compared().addedCount + change.compared().takenCount
	}
	return counted
}

// "2 files, 3 lines: README.md (1 line), config.json (2 lines)"
func gitCountedText(files []*gitCountedFile, settings *HarnessNoteSettings) string {
	lineCount, isCounted, shown := 0, true, []string{}
	for _, file := range files {
		if file.lineCount < 0 {
			isCounted = false
		}
		lineCount += max(0, file.lineCount)
		if len(shown) < settings.NameCount {
			text := gitNoteName(file.name)
			if 0 <= file.lineCount && 1 < len(files) {
				text += " (" + harnessCounted(file.lineCount, "line", "lines") + ")"
			}
			shown = append(shown, text)
		}
	}
	text := harnessCounted(len(files), "file", "files")
	if isCounted {
		text += ", " + harnessCounted(lineCount, "line", "lines")
	}
	if text += ": " + strings.Join(shown, ", "); len(shown) < len(files) {
		text += " and " + strconv.Itoa(len(files)-len(shown)) + " more"
	}
	return text
}

func gitDiffCounted(diff *GitDiff) []*gitCountedFile {
	files := []*gitCountedFile{}
	for _, file := range diff.Files {
		files = append(files, newGitCountedFile(cmp.Or(file.NewPath, file.OldPath), file.oldContent, file.newContent, !file.Binary))
	}
	return files
}

func gitAtText(oid *EvsGitOid) string {
	if oid == nil {
		return ", which has no commit yet"
	}
	return ", at " + gitShortOid(*oid)
}

func gitShortOid(oid EvsGitOid) string {
	text := oid.String()
	return text[:min(len(text), 7)]
}

func (self *gitChanged) commitText(settings *HarnessNoteSettings) string {
	if self.commit.Diff == nil {
		return "committed the merge, " + gitShortOid(self.commit.Oid) + ". Not pushed yet"
	}
	if len(self.commit.Diff.Files) == 0 {
		return "committed " + gitShortOid(self.commit.Oid) + ", which changes no file. Not pushed yet"
	}
	return "committed " + gitCountedText(gitDiffCounted(self.commit.Diff), settings) + ". Not pushed yet"
}

func (self *gitChanged) pushText(ctx context.Context, repository *GitRepository, settings *HarnessNoteSettings) string {
	text := "pushed " + harnessCounted(len(self.push.Commits), "commit", "commits") + " to " + gitNoteName(cmp.Or(self.push.RemoteBranch, self.push.Branch))
	if self.push.NewTip == nil {
		return text
	}
	trees := []*EvsGitOid{nil, nil}
	for i, tip := range []*EvsGitOid{self.push.OldTip, self.push.NewTip} {
		if tip == nil {
			continue
		}
		tree, err := repository.treeOfCommit(ctx, *tip)
		if err != nil {
			return text
		}
		trees[i] = tree
	}
	diff, err := repository.DiffTrees(ctx, trees[0], trees[1], nil, 0, 0)
	if err != nil || len(diff.Files) == 0 {
		return text
	}
	return text + ": " + gitCountedText(gitDiffCounted(diff), settings)
}

// Where the branch went that isn't a new commit's: a reset, or what a merge and a pull brought.
func (self *gitChanged) headText(ctx context.Context, repository *GitRepository, before *gitMark, after *gitMark) string {
	name := "HEAD"
	if after.branch != "" {
		name = gitNoteName(after.branch)
	}
	if before.head == nil || after.head == nil {
		return name + " is" + strings.TrimPrefix(gitAtText(after.head), ",") + " now"
	}
	ahead, behind, err := repository.aheadBehind(ctx, *after.head, *before.head)
	switch {
	case err != nil || ahead != 0 && behind != 0:
		return fmt.Sprintf("%s is at %s now, which was at %s", name, gitShortOid(*after.head), gitShortOid(*before.head))
	case behind != 0:
		return fmt.Sprintf("%s is back at %s, %s before %s", name, gitShortOid(*after.head), harnessCounted(behind, "commit", "commits"), gitShortOid(*before.head))
	}
	return fmt.Sprintf("%s has %s more, and is at %s", name, harnessCounted(ahead, "commit", "commits"), gitShortOid(*after.head))
}

// What is in the index that wasn't, or not any more. A path that is as HEAD has it is unstaged.
func (self *gitChanged) stagedText(ctx context.Context, repository *GitRepository, before *gitMark, after *gitMark, settings *HarnessNoteSettings) string {
	if before.isUnread || after.isUnread {
		return ""
	}
	committed := map[string]EvsGitOid{}
	if after.head != nil {
		if tree, err := repository.treeOfCommit(ctx, *after.head); err == nil && tree != nil {
			if sides, err := repository.diffTreeSides(ctx, tree); err == nil {
				for name, side := range sides {
					committed[name] = side.oid
				}
			}
		}
	}
	staged, unstaged := []*gitCountedFile{}, []string{}
	for _, name := range gitMarkedNames(before.index, after.index) {
		if before.index[name] == after.index[name] {
			continue
		}
		blob, isThere := after.blobs[name]
		if was, isCommitted := committed[name]; isThere == isCommitted && (!isThere || blob == was) {
			unstaged = append(unstaged, name)
			continue
		}
		one, isOneKnown := self.blob(ctx, repository, before.blobs, name)
		two, isTwoKnown := self.blob(ctx, repository, after.blobs, name)
		staged = append(staged, newGitCountedFile(name, one, two, isOneKnown && isTwoKnown))
	}
	lines := []string{}
	if len(staged) != 0 {
		lines = append(lines, "staged "+gitCountedText(staged, settings))
	}
	if len(unstaged) != 0 {
		names := []string{}
		for _, name := range unstaged {
			names = append(names, gitNoteName(name))
		}
		lines = append(lines, "unstaged "+harnessCounted(len(unstaged), "file", "files")+": "+harnessNoteNames(names, settings)+". What the worktree holds is as it was")
	}
	return strings.Join(lines, "\n")
}

// A blob that a mark names, empty for a path that it doesn't hold, false where that isn't known here.
func (self *gitChanged) blob(ctx context.Context, repository *GitRepository, blobs map[string]EvsGitOid, name string) ([]byte, bool) {
	oid, ok := blobs[name]
	if !ok {
		return []byte{}, true
	}
	if repository.Lazy() {
		// it would be fetched
		return nil, false
	}
	content, err := repository.diffBlob(ctx, oid)
	return content, err == nil
}

func gitMarkedNames(one map[string]string, other map[string]string) []string {
	names := []string{}
	for _, held := range []map[string]string{one, other} {
		for name := range held {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// The files of the worktree that hold something else now, in the form of every tool that changes files.
func (self *gitChanged) filesText(ctx context.Context, repository *GitRepository, before *gitMark, after *gitMark, settings *HarnessNoteSettings) string {
	if before.files == nil || after.files == nil || before.isUnread || after.isUnread {
		return ""
	}
	names, changes := map[string]string{}, []*harnessChange{}
	for _, files := range []map[string]*gitDiffSide{before.files, after.files} {
		for name := range files {
			names[name] = ""
		}
	}
	keptByteCount := int64(0)
	text := func(side *gitDiffSide) *string {
		if side == nil || side.mode == EvsGitModeGitlink {
			return nil
		}
		content := side.content
		if !side.loaded {
			if repository.Lazy() || settings.KeepByteCount < keptByteCount {
				return nil
			}
			read, err := repository.diffBlob(ctx, side.oid)
			if err != nil {
				return nil
			}
			content = read
		}
		if keptByteCount += int64(len(content)); settings.ContentByteCount < int64(len(content)) || settings.KeepByteCount < keptByteCount {
			return nil
		}
		held := string(content)
		return &held
	}
	gone, made := map[EvsGitOid]*harnessChange{}, []*harnessChange{}
	oids := map[*harnessChange]EvsGitOid{}
	for _, name := range gitMarkedNames(names, nil) {
		one, two := before.files[name], after.files[name]
		change := &harnessChange{path: cmp.Or(self.folder, ".") + "/" + name, stood: one != nil}
		switch {
		case one != nil && two != nil && one.oid == two.oid && one.mode == two.mode:
			continue
		case one != nil && two != nil && one.oid == two.oid:
			change.kind, change.how = harnessAskedMode, map[bool]string{true: "755", false: "644"}[two.mode == 0o100755]
		case two == nil:
			if _, err := repository.fileSystem.Lstat(name); err == nil {
				// git keeps it no more, and it stands
				continue
			} else if !errors.Is(err, fs.ErrNotExist) {
				continue
			}
			change.removed = true
			if gone[one.oid] == nil {
				gone[one.oid] = change
			}
		case one == nil:
			if _, isStaged := before.index[name]; isStaged {
				// it was away from the worktree
				change.stood = false
			}
			change.after = text(two)
			made, oids[change] = append(made, change), two.oid
		default:
			change.before, change.after = text(one), text(two)
		}
		changes = append(changes, change)
	}
	for _, change := range made {
		if from := gone[oids[change]]; from != nil && from.movedTo == "" {
			from.movedTo = change.path
			changes = slices.DeleteFunc(changes, func(one *harnessChange) bool { return one == change })
		}
	}
	return harnessChangedText(changes, 0, settings, self.check)
}

// The refs that are new, gone or elsewhere, without the branch that HEAD is on.
func (self *gitChanged) refsText(before *gitMark, after *gitMark, settings *HarnessNoteSettings) []string {
	names := map[string]string{}
	for _, refs := range []map[string]EvsGitOid{before.refs, after.refs} {
		for name := range refs {
			names[name] = ""
		}
	}
	lines := []string{}
	for _, name := range gitMarkedNames(names, nil) {
		was, stood := before.refs[name]
		is, stands := after.refs[name]
		if stood && stands && was == is || name == GitBranchPrefix+after.branch && self.commit == nil && stood && stands {
			continue
		}
		what, short := "", ""
		if held, ok := strings.CutPrefix(name, GitBranchPrefix); ok {
			what, short = "branch", held
		} else if held, ok := strings.CutPrefix(name, GitTagPrefix); ok {
			what, short = "tag", held
		} else if held, ok := strings.CutPrefix(name, GitRemotePrefix); ok {
			if self.push != nil || held == "HEAD" || strings.HasSuffix(held, "/HEAD") {
				continue
			}
			short = held
		} else if name == "refs/stash" {
			switch {
			case !stands:
				lines = append(lines, "no stash is left")
			case self.command == "stash" && !stood:
				lines = append(lines, "stash@{0} holds what was put away: git stash pop brings it back")
			}
			continue
		} else {
			continue
		}
		short = gitNoteName(short)
		switch {
		case what == "" && stands:
			// what a fetch brought changes no file here
			lines = append(lines, "fetched "+short+", which is at "+gitShortOid(is)+" now. Your files are as they were")
		case what == "":
			lines = append(lines, short+" isn't there any more")
		case !stood && name == GitBranchPrefix+after.branch && self.commit != nil:
			// its first commit
		case !stood:
			lines = append(lines, "made the "+what+" "+short+" at "+gitShortOid(is))
		case !stands:
			lines = append(lines, "deleted the "+what+" "+short+", which was at "+gitShortOid(was))
		case self.commit == nil:
			lines = append(lines, "the "+what+" "+short+" is at "+gitShortOid(is)+" now, which was at "+gitShortOid(was))
		}
	}
	if settings.NameCount < len(lines) {
		more := len(lines) - settings.NameCount
		lines = append(lines[:settings.NameCount], fmt.Sprintf("%d more of its branches and tags changed", more))
	}
	return lines
}

// The lines as a line of ours each, and that nothing was changed where the command was there to change something. unsaid is
// what is said of that already.
func (self *gitChanged) text(result *GitResult, unsaid string) string {
	lines := []string{}
	if self.command == "init" && result.ExitCode == 0 {
		// nothing was open before it
		if folder := gitNoteName(self.folder); strings.HasPrefix(result.Stdout, "Reinitialized ") {
			return "[sidecar] Nothing was changed: " + folder + " is a Git repository already\n"
		} else {
			return "[sidecar] made the Git repository " + folder + ", which has no commit yet\n"
		}
	}
	for _, text := range self.lines {
		lines = append(lines, harnessOwnLines(text)+"\n")
	}
	if len(lines) != 0 || strings.Contains(unsaid, "Nothing was ") {
		return strings.Join(lines, "")
	}
	isUnread := len(self.before) == 0 && result.ExitCode == 0
	for _, mark := range self.before {
		isUnread = isUnread || mark.isUnread
	}
	switch {
	case !isUnread:
		return "[sidecar] Nothing was changed\n"
	case result.ExitCode != 0:
		return ""
	}
	return "[sidecar] What this changed isn't counted here: git status and git log show it\n"
}
