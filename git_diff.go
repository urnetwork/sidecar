//go:build !ios_extension && !sidecar_http

// git diff (DESIGN-COMPUTE §13.5's diff row, §13.4's renames row; R-GIT-3, C§13.4; GIT-M13-04): what changed between
// two of the worktree, the index and a commit's tree, as stock git's diff shows it:
//
//	sides     the worktree against the index (diff); the index against a commit, HEAD by default (--staged and
//	          --cached); the worktree against a commit (diff <rev>), its tracked paths the index's; one commit against
//	          another (<rev> <rev> and <rev>..<rev>); each limited to paths and what lies under them
//	pairs     each path one side holds and the other does not, or holds as another blob or mode, in git's path
//	          order: added, deleted, modified, or a type change where a file and a link (or a gitlink) trade places;
//	          a worktree file whose stat values moved but whose content did not is no change; a path marked unwritten
//	          (a sparse checkout's or a folding collision's losing side) is the index's; a gitlink is its oid alone
//	renames   found as git finds them (git_rename.go), within RenameDiffLimit, and warned past it
//	content   a blob read through the store, a lazily fetched one fetched and its run tainted first (GIT-M13-02); a
//	          worktree file read and hashed as git hashes it; binary where its first BinarySniffByteCount bytes hold a
//	          NUL, which shows as `Binary files ... differ` and counts its sizes in --stat
//	text      every form git prints (git_diff_format.go), and GitDiffDetails, the structured diff the git tool's
//	          details carries for the UI (GIT-M13-07)
//
// Unmerged paths (a merge's conflicts, GIT-M13-06) are left out: git's combined diff of them is not built here
// (incomplete). Every content compared is held in memory for the diff's one run; spilling large ones to the device's
// storage (QD-641) is not built (incomplete).
//
// A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
)

// A pair's status, as --name-status prints it.
type GitDiffStatus string

const (
	GitDiffAdded       GitDiffStatus = "A"
	GitDiffCopied      GitDiffStatus = "C"
	GitDiffDeleted     GitDiffStatus = "D"
	GitDiffModified    GitDiffStatus = "M"
	GitDiffRenamed     GitDiffStatus = "R"
	GitDiffTypeChanged GitDiffStatus = "T"
)

// One path a diff compares: its two sides' paths, modes and blobs (none for a side that does not stand), and what
// changed between them.
type GitDiffFile struct {
	Status  GitDiffStatus
	OldPath string
	NewPath string
	OldMode uint32
	NewMode uint32
	OldOid  *EvsGitOid
	NewOid  *EvsGitOid
	// A rename's or copy's similarity, on git's scale of 60,000.
	Score  int
	Binary bool
	Hunks  []*GitDiffHunk
	// The lines added and removed; a binary pair's new and old sizes in bytes, as --stat counts them.
	Added   int
	Deleted int

	// what each side holds, read once
	oldContent []byte
	newContent []byte
	context    int
}

// The path the pair sorts at: its new path, a deletion's old.
func (self *GitDiffFile) sortPath() string {
	if self.NewPath != "" {
		return self.NewPath
	}
	return self.OldPath
}

// What a diff compares.
type GitDiffArgs struct {
	// The sides: neither and not Staged, the worktree against the index; Staged, the index against From, HEAD where
	// it is empty; From alone, the worktree against From; From and To, one commit against another.
	From   string
	To     string
	Staged bool
	// Limits the diff to these paths and what lies under them; none for every path.
	Paths []string
	// Lines of context (-U<n>); negative for GitDiffSettings.ContextLineCount, git's 3.
	Context int
	// No rename detection (--no-renames).
	NoRenames bool
	// The most sources and destinations rename detection takes, squared; 0 for RenameDiffLimit.
	RenameLimit int
}

// A diff's pairs and what it warned.
type GitDiff struct {
	Files    []*GitDiffFile
	Warnings []string
	store    *GitObjectStore
	settings *GitSettings
}

// The patch, as git diff prints it.
func (self *GitDiff) Patch() []string {
	return GitDiffPatch(self.store, self.Files, self.settings)
}

// --stat.
func (self *GitDiff) Stat() []string {
	return GitDiffStat(self.Files, self.settings)
}

// --name-only.
func (self *GitDiff) NameOnly() []string {
	return GitDiffNameOnly(self.Files)
}

// --name-status.
func (self *GitDiff) NameStatus() []string {
	return GitDiffNameStatus(self.Files)
}

// The structured diff the git tool's details carries for the UI: each file's status, paths, modes, abbreviated oids,
// counts and hunks.
type GitDiffDetails struct {
	Files []*GitDiffDetailsFile `json:"files"`
}

// One file of GitDiffDetails.
type GitDiffDetailsFile struct {
	Status     string         `json:"status"`
	OldPath    string         `json:"old_path,omitempty"`
	NewPath    string         `json:"new_path,omitempty"`
	OldMode    string         `json:"old_mode,omitempty"`
	NewMode    string         `json:"new_mode,omitempty"`
	OldOid     string         `json:"old_oid,omitempty"`
	NewOid     string         `json:"new_oid,omitempty"`
	Similarity int            `json:"similarity,omitempty"`
	Binary     bool           `json:"binary,omitempty"`
	Added      int            `json:"added"`
	Deleted    int            `json:"deleted"`
	Hunks      []*GitDiffHunk `json:"hunks,omitempty"`
}

// The diff's details: see GitDiffDetails.
func (self *GitDiff) Details() *GitDiffDetails {
	return GitDiffDetailsOf(self.Files)
}

// The details of files.
func GitDiffDetailsOf(files []*GitDiffFile) *GitDiffDetails {
	details := &GitDiffDetails{Files: []*GitDiffDetailsFile{}}
	mode := func(mode uint32) string {
		if mode == 0 {
			return ""
		}
		return fmt.Sprintf("%06o", mode)
	}
	for _, file := range files {
		entry := &GitDiffDetailsFile{
			Status: string(file.Status), OldPath: file.OldPath, NewPath: file.NewPath, OldMode: mode(file.OldMode),
			NewMode: mode(file.NewMode), OldOid: gitOidHex(file.OldOid), NewOid: gitOidHex(file.NewOid), Binary: file.Binary,
			Added: file.Added, Deleted: file.Deleted, Hunks: file.Hunks,
		}
		if file.Status == GitDiffRenamed || file.Status == GitDiffCopied {
			entry.Similarity = file.Score * 100 / gitRenameMaxScore
		}
		details.Files = append(details.Files, entry)
	}
	return details
}

// Whether a blob is binary by git's rule: a NUL in its first BinarySniffByteCount bytes.
func gitDiffBinary(content []byte, settings *GitSettings) bool {
	if settings.BinarySniffByteCount < len(content) {
		content = content[:settings.BinarySniffByteCount]
	}
	return bytes.IndexByte(content, 0) != -1
}

// Whether path is one of paths or lies under one; every path where paths is empty or names ".".
func gitPathspecMatch(path string, paths []string) bool {
	if len(paths) == 0 {
		return true
	}
	for _, spec := range paths {
		spec = strings.TrimSuffix(strings.TrimPrefix(spec, "./"), "/")
		if spec == "" || spec == "." || path == spec || strings.HasPrefix(path, spec+"/") {
			return true
		}
	}
	return false
}

// One side's entry at a path: its mode and blob, and for the worktree its content once read.
type gitDiffSide struct {
	mode    uint32
	oid     EvsGitOid
	content []byte
	loaded  bool
}

// Every file a tree holds, by path, as git's index modes keep them; nil for no tree.
func (self *GitRepository) diffTreeSides(ctx context.Context, tree *EvsGitOid) (map[string]*gitDiffSide, error) {
	sides := map[string]*gitDiffSide{}
	if tree == nil {
		return sides, nil
	}
	files, err := self.worktree.treeFiles(ctx, *tree)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		sides[file.path] = &gitDiffSide{mode: file.mode, oid: file.oid}
	}
	return sides, nil
}

// The index's stage-0 entries, by path; unmerged paths are left out.
func (self *GitRepository) diffIndexSides(index *GitIndex) map[string]*gitDiffSide {
	sides := map[string]*gitDiffSide{}
	for _, entry := range index.Entries {
		if entry.Stage == 0 {
			sides[entry.Path] = &gitDiffSide{mode: entry.Mode, oid: entry.Oid}
		}
	}
	return sides
}

// The worktree's side of each tracked path, by path: an unchanged file is its index entry's blob, read from the
// store when compared; a changed one is read and hashed; a missing one is absent.
func (self *GitRepository) diffWorktreeSides(ctx context.Context, index *GitIndex) (map[string]*gitDiffSide, error) {
	indexTime, err := self.indexTime()
	if err != nil {
		return nil, err
	}
	sides := map[string]*gitDiffSide{}
	for _, entry := range index.Entries {
		if entry.Stage != 0 {
			continue
		}
		if entry.Unwritten || entry.Mode == EvsGitModeGitlink {
			sides[entry.Path] = &gitDiffSide{mode: entry.Mode, oid: entry.Oid}
			continue
		}
		state, err := self.worktree.EntryState(ctx, entry, indexTime)
		if err != nil {
			return nil, err
		}
		switch state {
		case GitEntryUnchanged:
			sides[entry.Path] = &gitDiffSide{mode: entry.Mode, oid: entry.Oid}
		case GitEntryDeleted:
		default:
			info, err := self.fileSystem.Lstat(entry.Path)
			if err != nil {
				return nil, err
			}
			side, err := self.worktreeSide(entry.Path, info, entry)
			if err != nil {
				return nil, err
			}
			sides[entry.Path] = side
		}
	}
	return sides, nil
}

// A worktree file as a diff side: its mode by the worktree's habits, its content (a link's target), and its blob oid.
func (self *GitRepository) worktreeSide(name string, info fs.FileInfo, held *GitIndexEntry) (*gitDiffSide, error) {
	mode := self.worktree.FileMode(info, held)
	content := []byte{}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := self.fileSystem.Readlink(name)
		if err != nil {
			return nil, err
		}
		content = []byte(target)
	case info.Mode().IsRegular():
		if self.settings.FileByteCount < info.Size() {
			return nil, fmt.Errorf("%w: a file of %d bytes, past %d", ErrGitFileTooLarge, info.Size(), self.settings.FileByteCount)
		}
		file, err := self.fileSystem.Open(name)
		if err != nil {
			return nil, err
		}
		read, err := io.ReadAll(io.LimitReader(file, self.settings.FileByteCount+1))
		file.Close()
		if err != nil {
			return nil, err
		}
		content = read
	default:
		return nil, fmt.Errorf("%w: neither a file nor a link", ErrGitWorktreeBlocked)
	}
	return &gitDiffSide{mode: mode, oid: gitBlobOid(content), content: content, loaded: true}, nil
}

// The index's own time, the mtime of .git/index, which a racy entry's stat is judged against; nil for none.
func (self *GitRepository) indexTime() (*GitStatData, error) {
	info, err := self.fileSystem.Lstat(gitIndexName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stat := gitStatDataOf(info)
	return &stat, nil
}

// The tree a revision's commit names.
func (self *GitRepository) revTree(ctx context.Context, rev string) (EvsGitOid, error) {
	commit, err := self.ResolveRev(ctx, rev)
	if err != nil {
		return EvsGitOid{}, err
	}
	view, err := self.objects.ReadCommit(ctx, commit)
	if err != nil {
		return EvsGitOid{}, err
	}
	return view.TreeOid, nil
}

// Compares the sides args names: see the file header.
func (self *GitRepository) Diff(ctx context.Context, args *GitDiffArgs) (*GitDiff, error) {
	if args == nil {
		args = &GitDiffArgs{Context: -1}
	}
	var oldSides, newSides map[string]*gitDiffSide
	switch {
	case args.From != "" && args.To != "":
		oldTree, err := self.revTree(ctx, args.From)
		if err != nil {
			return nil, err
		}
		newTree, err := self.revTree(ctx, args.To)
		if err != nil {
			return nil, err
		}
		if oldSides, err = self.diffTreeSides(ctx, &oldTree); err != nil {
			return nil, err
		}
		if newSides, err = self.diffTreeSides(ctx, &newTree); err != nil {
			return nil, err
		}
	case args.Staged:
		from := args.From
		if from == "" {
			from = GitHeadRef
		}
		var oldTree *EvsGitOid
		if tree, err := self.revTree(ctx, from); err == nil {
			oldTree = &tree
		} else if from != GitHeadRef || !errors.Is(err, ErrGitRevUnknown) {
			return nil, err
		}
		index, err := self.worktree.ReadIndex()
		if err != nil {
			return nil, err
		}
		if oldSides, err = self.diffTreeSides(ctx, oldTree); err != nil {
			return nil, err
		}
		newSides = self.diffIndexSides(index)
	default:
		index, err := self.worktree.ReadIndex()
		if err != nil {
			return nil, err
		}
		if args.From != "" {
			oldTree, err := self.revTree(ctx, args.From)
			if err != nil {
				return nil, err
			}
			if oldSides, err = self.diffTreeSides(ctx, &oldTree); err != nil {
				return nil, err
			}
		} else {
			oldSides = self.diffIndexSides(index)
		}
		if newSides, err = self.diffWorktreeSides(ctx, index); err != nil {
			return nil, err
		}
	}
	context := args.Context
	if context < 0 {
		context = self.settings.Diff.ContextLineCount
	}
	files := gitDiffPairs(oldSides, newSides, args.Paths, context)
	diff := &GitDiff{store: self.objects, settings: self.settings}
	if !args.NoRenames {
		limit := args.RenameLimit
		if limit == 0 {
			limit = self.settings.RenameDiffLimit
		}
		renamed, warnings, err := GitRenames(ctx, files, self.diffLoader(oldSides, newSides), limit, self.settings)
		if err != nil {
			return nil, err
		}
		files, diff.Warnings = renamed, warnings
	}
	if err := self.diffFill(ctx, files, oldSides, newSides); err != nil {
		return nil, err
	}
	diff.Files = files
	return diff, nil
}

// The pairs two sides make, in git's path order, each path once.
func gitDiffPairs(oldSides map[string]*gitDiffSide, newSides map[string]*gitDiffSide, paths []string, context int) []*GitDiffFile {
	names := []string{}
	for name := range oldSides {
		names = append(names, name)
	}
	for name := range newSides {
		if _, held := oldSides[name]; !held {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	files := []*GitDiffFile{}
	for _, name := range names {
		if !gitPathspecMatch(name, paths) {
			continue
		}
		old, next := oldSides[name], newSides[name]
		file := &GitDiffFile{context: context}
		switch {
		case old == nil:
			oid := next.oid
			file.Status, file.NewPath, file.NewMode, file.NewOid = GitDiffAdded, name, next.mode, &oid
		case next == nil:
			oid := old.oid
			file.Status, file.OldPath, file.OldMode, file.OldOid = GitDiffDeleted, name, old.mode, &oid
		case old.oid == next.oid && old.mode == next.mode:
			continue
		default:
			oldOid, newOid := old.oid, next.oid
			file.Status = GitDiffModified
			if gitFileKind(old.mode) != gitFileKind(next.mode) {
				file.Status = GitDiffTypeChanged
			}
			file.OldPath, file.NewPath, file.OldMode, file.NewMode, file.OldOid, file.NewOid = name, name, old.mode, next.mode, &oldOid, &newOid
		}
		files = append(files, file)
	}
	return files
}

// What rename detection reads a blob through: a worktree side's own content where it holds it, else the store.
func (self *GitRepository) diffLoader(oldSides map[string]*gitDiffSide, newSides map[string]*gitDiffSide) gitRenameLoader {
	held := map[EvsGitOid][]byte{}
	for _, sides := range []map[string]*gitDiffSide{oldSides, newSides} {
		for _, side := range sides {
			if side.loaded {
				held[side.oid] = side.content
			}
		}
	}
	return func(ctx context.Context, oid EvsGitOid) ([]byte, error) {
		if content, ok := held[oid]; ok {
			return content, nil
		}
		return self.diffBlob(ctx, oid)
	}
}

// A blob's content as a diff compares it: a gitlink's is its `Subproject commit` line.
func (self *GitRepository) diffBlob(ctx context.Context, oid EvsGitOid) ([]byte, error) {
	kind, content, err := self.objects.ReadGitObject(ctx, oid)
	if err != nil {
		return nil, err
	}
	if kind != evsGitBlobKind {
		return nil, fmt.Errorf("%w: a %s where a blob was named", ErrEvsGitObjectInvalid, kind)
	}
	return content, nil
}

// Each pair's contents, whether it is binary, its hunks and its counts.
func (self *GitRepository) diffFill(ctx context.Context, files []*GitDiffFile, oldSides map[string]*gitDiffSide, newSides map[string]*gitDiffSide) error {
	load := self.diffLoader(oldSides, newSides)
	content := func(oid *EvsGitOid, mode uint32) ([]byte, error) {
		if oid == nil {
			return []byte{}, nil
		}
		if mode == EvsGitModeGitlink {
			return []byte("Subproject commit " + oid.String() + "\n"), nil
		}
		return load(ctx, *oid)
	}
	for _, file := range files {
		var err error
		if file.oldContent, err = content(file.OldOid, file.OldMode); err != nil {
			return err
		}
		if file.newContent, err = content(file.NewOid, file.NewMode); err != nil {
			return err
		}
		file.Hunks, file.Binary = gitDiffFileHunks(file, self.settings)
		if file.Binary {
			file.Added, file.Deleted = 0, 0
			if !gitOidEqual(file.OldOid, file.NewOid) {
				file.Added, file.Deleted = len(file.newContent), len(file.oldContent)
			}
			continue
		}
		for _, hunk := range file.Hunks {
			for _, line := range hunk.Lines {
				switch line.Kind {
				case "+":
					file.Added += 1
				case "-":
					file.Deleted += 1
				}
			}
		}
	}
	return nil
}

// A pair's hunks over its contents, and whether either side is binary, which takes none.
func gitDiffFileHunks(file *GitDiffFile, settings *GitSettings) ([]*GitDiffHunk, bool) {
	if gitDiffBinary(file.oldContent, settings) || gitDiffBinary(file.newContent, settings) {
		return nil, true
	}
	if bytes.Equal(file.oldContent, file.newContent) {
		return []*GitDiffHunk{}, false
	}
	return gitDiffHunks(file.oldContent, file.newContent, file.context, settings), false
}

// The changes from one commit's tree to another's, or from nothing where from is nil, renames found within limit: what
// log --stat, show and merge read (GIT-M13-05, GIT-M13-06).
func (self *GitRepository) DiffTrees(ctx context.Context, from *EvsGitOid, to *EvsGitOid, paths []string, context int, limit int) (*GitDiff, error) {
	oldSides, err := self.diffTreeSides(ctx, from)
	if err != nil {
		return nil, err
	}
	newSides, err := self.diffTreeSides(ctx, to)
	if err != nil {
		return nil, err
	}
	if context < 0 {
		context = self.settings.Diff.ContextLineCount
	}
	files := gitDiffPairs(oldSides, newSides, paths, context)
	diff := &GitDiff{store: self.objects, settings: self.settings}
	renamed, warnings, err := GitRenames(ctx, files, self.diffLoader(oldSides, newSides), limit, self.settings)
	if err != nil {
		return nil, err
	}
	if err := self.diffFill(ctx, renamed, oldSides, newSides); err != nil {
		return nil, err
	}
	diff.Files, diff.Warnings = renamed, warnings
	return diff, nil
}
