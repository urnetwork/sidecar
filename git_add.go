//go:build !ios_extension && !sidecar_http

// git add, rm and mv (DESIGN-COMPUTE §13.5's add, rm and mv row; R-GIT-3; GIT-M13-05): the index changed by paths, as
// stock git changes it:
//
//	add      each file the paths name, a directory's files below it, staged: its blob written through the store and
//	         its entry set with the file's stat values and its mode by the worktree's habits (GIT-M13-01's modes row);
//	         a tracked path gone from the worktree is staged as removed; an ignored path the paths name outright is
//	         refused, as git refuses it without -f, which the bundled git does not take; -A stages every change,
//	         untracked files the ignore rules leave in among them, and every removal; -u only tracked paths'
//	rm       each tracked path the paths name removed from the index and, without --cached, from the worktree; a
//	         directory needs -r; a file whose worktree content or staged blob differs from HEAD's is refused unless
//	         -f, as git refuses it
//	mv       one tracked path, or several into a directory, moved in the worktree and the index, the entry's stat
//	         taken again
//
// A path is held to gitCheckPath and must lie inside the worktree; a path outside the sparse prefix, which the
// worktree does not hold, is left as the index holds it. The index lock is held from the first read to the write.
// A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

var (
	// A path that matches no file the worktree or the index holds.
	ErrGitPathspecUnmatched = errors.New("git: pathspec did not match any files")
	// An ignored path named outright to add.
	ErrGitPathIgnored = errors.New("git: the following paths are ignored by one of your .gitignore files")
	// rm of a directory without -r.
	ErrGitRmRecursive = errors.New("git: not removing a directory recursively without -r")
	// rm of a file whose changes it would lose, without -f.
	ErrGitRmChanged = errors.New("git: the following file has changes staged in the index or local modifications")
	// mv onto a path that stands.
	ErrGitMvExists = errors.New("git: destination exists")
)

// A path as the porcelain takes it: relative to the worktree's root, cleaned, "" for the root itself.
func gitCleanPathspec(spec string) (string, error) {
	cleaned := path.Clean(strings.TrimSuffix(spec, "/"))
	if cleaned == "." {
		return "", nil
	}
	if path.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: %s is outside the worktree", ErrGitPathUnsafe, gitQuotePath(spec))
	}
	if err := gitCheckPath(cleaned, 0); err != nil {
		return "", err
	}
	return cleaned, nil
}

// The entry a worktree file is staged as, its blob written: a link's target or a regular file's content.
func (self *GitRepository) stageFile(name string, held *GitIndexEntry) (*GitIndexEntry, error) {
	info, err := self.fileSystem.Lstat(name)
	if err != nil {
		return nil, err
	}
	side, err := self.worktreeSide(name, info, held)
	if err != nil {
		return nil, err
	}
	oid, err := self.objects.WriteBlob(strings.NewReader(string(side.content)), int64(len(side.content)))
	if err != nil {
		return nil, err
	}
	if err := gitCheckPath(name, side.mode); err != nil {
		return nil, err
	}
	return &GitIndexEntry{Path: name, Mode: side.mode, Oid: oid, Stat: gitStatDataOf(info)}, nil
}

// What add is asked to do.
type GitAddArgs struct {
	Paths []string
	// -A: every change in the worktree; -u: every change to tracked paths.
	All    bool
	Update bool
}

// Stages paths: see the file header's add row.
func (self *GitRepository) Add(ctx context.Context, args *GitAddArgs) error {
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return err
	}
	specs := []string{}
	for _, spec := range args.Paths {
		cleaned, err := gitCleanPathspec(spec)
		if err != nil {
			return err
		}
		specs = append(specs, cleaned)
	}
	matched := map[string]bool{}
	matches := func(path string) bool {
		if len(specs) == 0 {
			return args.All || args.Update
		}
		for _, spec := range specs {
			if spec == "" || path == spec || strings.HasPrefix(path, spec+"/") {
				matched[spec] = true
				return true
			}
		}
		return false
	}
	indexTime, err := self.indexTime()
	if err != nil {
		return err
	}
	staged := &GitIndex{Entries: slices.Clone(index.Entries)}
	// tracked paths: each change staged, each removal staged, a conflict's stages resolved to the worktree's file
	seen := map[string]bool{}
	for _, entry := range index.Entries {
		if seen[entry.Path] || !matches(entry.Path) || entry.Unwritten || entry.Mode == EvsGitModeGitlink {
			continue
		}
		seen[entry.Path] = true
		state := GitEntryModified
		if entry.Stage == 0 {
			if state, err = self.worktree.changeState(ctx, entry, indexTime); err != nil {
				return err
			}
		} else if info, err := self.fileSystem.Lstat(entry.Path); gitNothingStands(err) || err == nil && info.IsDir() {
			state = GitEntryDeleted
		}
		switch state {
		case GitEntryUnchanged:
		case GitEntryDeleted:
			staged.Remove(entry.Path)
		default:
			next, err := self.stageFile(entry.Path, entry)
			if err != nil {
				return err
			}
			if err := staged.Set(next); err != nil {
				return err
			}
		}
	}
	ignore, err := NewGitIgnore(self.fileSystem, self.settings, self.worktree.habits.CaseFold)
	if err != nil {
		return err
	}
	if !args.Update {
		untracked, err := self.untracked(index)
		if err != nil {
			return err
		}
		for _, found := range untracked {
			paths := []string{found}
			if directory, ok := strings.CutSuffix(found, "/"); ok {
				if paths, err = self.untrackedFiles(directory, ignore); err != nil {
					return err
				}
			}
			for _, name := range paths {
				if !matches(name) {
					continue
				}
				next, err := self.stageFile(name, nil)
				if err != nil {
					return err
				}
				for directory := path.Dir(name); directory != "."; directory = path.Dir(directory) {
					// a file that the directory took the place of, where no path named it
					staged.Remove(directory)
				}
				if err := staged.Set(next); err != nil {
					return err
				}
			}
		}
	}
	// a path named outright that matched nothing: an ignored one is refused as git refuses it without -f, any other
	// matches no file
	for _, spec := range specs {
		if matched[spec] {
			continue
		}
		info, err := self.fileSystem.Lstat(spec)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrGitPathspecUnmatched, gitQuotedName(spec))
		}
		if ignored, err := ignore.Ignored(spec, info.IsDir()); err != nil {
			return err
		} else if ignored {
			return fmt.Errorf("%w: %s", ErrGitPathIgnored, gitQuotePath(spec))
		}
	}
	return lock.Commit(staged)
}

// Every file below an untracked directory the ignore rules leave in, in path order.
func (self *GitRepository) untrackedFiles(directory string, ignore *GitIgnore) ([]string, error) {
	files := []string{}
	err := self.worktree.Walk(directory, ignore, func(file *GitWorktreeFile) error {
		if !file.Ignored && !file.Info.IsDir() {
			files = append(files, file.Path)
		}
		return nil
	})
	return files, err
}

// What rm is asked to do.
type GitRmArgs struct {
	Paths     []string
	Cached    bool
	Recursive bool
	Force     bool
	// Asked with all that would go, before any does. nil allows it.
	allows func(paths []string) error
}

// Removes paths from the index, and from the worktree unless Cached: see the file header's rm row. Answers the paths
// removed, as git's `rm 'path'` lines name them.
func (self *GitRepository) Rm(ctx context.Context, args *GitRmArgs) ([]string, error) {
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return nil, err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return nil, err
	}
	head, err := self.refs.ResolveHead()
	if err != nil {
		return nil, err
	}
	headSides := map[string]*gitDiffSide{}
	if head != nil {
		tree, err := self.treeOfCommit(ctx, *head)
		if err != nil {
			return nil, err
		}
		if headSides, err = self.diffTreeSides(ctx, tree); err != nil {
			return nil, err
		}
	}
	indexTime, err := self.indexTime()
	if err != nil {
		return nil, err
	}
	removed := []string{}
	for _, spec := range args.Paths {
		cleaned, err := gitCleanPathspec(spec)
		if err != nil {
			return nil, err
		}
		matched := []*GitIndexEntry{}
		for _, entry := range index.Entries {
			if entry.Path == cleaned || cleaned == "" || strings.HasPrefix(entry.Path, cleaned+"/") {
				if entry.Path != cleaned && !args.Recursive {
					return nil, fmt.Errorf("%w: %s", ErrGitRmRecursive, gitQuotedName(spec))
				}
				matched = append(matched, entry)
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrGitPathspecUnmatched, gitQuotedName(spec))
		}
		for _, entry := range matched {
			if !args.Force && entry.Stage == 0 {
				headSide := headSides[entry.Path]
				stagedDiffers := headSide == nil || headSide.oid != entry.Oid || headSide.mode != entry.Mode
				state, err := self.worktree.EntryState(ctx, entry, indexTime)
				if err != nil {
					return nil, err
				}
				worktreeDiffers := state != GitEntryUnchanged && state != GitEntryDeleted
				if (stagedDiffers && worktreeDiffers) || (!args.Cached && worktreeDiffers) || (!args.Cached && stagedDiffers && headSide != nil) {
					return nil, fmt.Errorf("%w: %s", ErrGitRmChanged, gitQuotePath(entry.Path))
				}
			}
			if !slices.Contains(removed, entry.Path) {
				removed = append(removed, entry.Path)
			}
		}
	}
	if args.allows != nil {
		if err := args.allows(removed); err != nil {
			return nil, err
		}
	}
	for _, name := range removed {
		entries := index.Stages(name)
		index.Remove(name)
		if !args.Cached && 0 < len(entries) && !entries[0].Unwritten {
			if err := self.worktree.removeHeld(entries[0]); err != nil {
				return nil, err
			}
		}
	}
	if err := lock.Commit(index); err != nil {
		return nil, err
	}
	return removed, nil
}

// Moves one tracked path to destination, or several into a directory that stands: see the file header's mv row.
func (self *GitRepository) Mv(ctx context.Context, sources []string, destination string) error {
	lock, err := self.worktree.LockIndex()
	if err != nil {
		return err
	}
	defer lock.Abandon()
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return err
	}
	target, err := gitCleanPathspec(destination)
	if err != nil {
		return err
	}
	intoDirectory := false
	if info, err := self.fileSystem.Lstat(target); err == nil && info.IsDir() && target != "" {
		intoDirectory = true
	} else if 1 < len(sources) {
		return fmt.Errorf("%w: destination %s is not a directory", ErrGitMvExists, gitQuotedName(destination))
	}
	for _, source := range sources {
		from, err := gitCleanPathspec(source)
		if err != nil {
			return err
		}
		to := target
		if intoDirectory {
			to = target + "/" + path.Base(from)
		}
		moved := []*GitIndexEntry{}
		for _, entry := range index.Entries {
			if entry.Path == from || strings.HasPrefix(entry.Path, from+"/") {
				moved = append(moved, entry)
			}
		}
		if len(moved) == 0 {
			return fmt.Errorf("%w: not under version control, source=%s, destination=%s", ErrGitPathspecUnmatched, harnessShownName(from), harnessShownName(to))
		}
		if _, err := self.fileSystem.Lstat(to); err == nil {
			return fmt.Errorf("%w: source=%s, destination=%s", ErrGitMvExists, harnessShownName(from), harnessShownName(to))
		}
		if err := gitCheckPath(to, 0); err != nil {
			return err
		}
		if err := self.worktree.ensureDirectories(to); err != nil {
			return err
		}
		if err := self.fileSystem.Rename(from, to); err != nil {
			return err
		}
		for _, entry := range moved {
			index.Remove(entry.Path)
			renamed := *entry
			renamed.Path = to + strings.TrimPrefix(entry.Path, from)
			if info, err := self.fileSystem.Lstat(renamed.Path); err == nil {
				renamed.Stat = gitStatDataOf(info)
			}
			if err := index.Set(&renamed); err != nil {
				return err
			}
		}
		self.worktree.pruneDirectories(path.Dir(from))
	}
	return lock.Commit(index)
}
