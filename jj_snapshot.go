//go:build !ios_extension && !sidecar_http

// A workspace's files and the change they belong to (DESIGN-THIRD-PASS.md 52.4). ur jj has no staging: each command
// first takes the files as they stand into the change, and last writes what the change it leaves the workspace on holds.
//
//	taken      every file that differs from what was last written, and every new one the ignore rules leave in. A file in
//	           conflict is read back for its markers (jj_conflict.go)
//	left out   a file with a secret the change's own version does not have (§37's detector), so no credential enters a
//	           history that is pushed later; a new file past JjSettings.NewFileByteCount, as stock jj leaves it; one past
//	           GitSettings.FileByteCount; an edit of the text that says what stands against what, where a conflict is not
//	           one of files, while any of that text stands. The change keeps what it had of it, and the answer names it.
//	           What is no file and no link is passed over
//	written    git's own checkout (git_worktree.go), with a record beside git's index of what was written. A file that is
//	           in no change is never written over: the command stops before it moves anything, and names it
//
// A jjFiles is one command's: not safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// Files that are in no change and stand where one's would be written.
type jjBlockedError struct {
	paths []string
}

// The refusal, each path on a line.
func (self *jjBlockedError) Error() string {
	return "These files are in no change and would be overwritten:\n  " + strings.Join(self.paths, "\n  ") + "\nMove or remove them first."
}

// A file left out of a snapshot: the detector's rule, its size, or that it still describes its conflict.
type jjLeftOut struct {
	path      string
	rule      string
	byteCount int64
	described bool
}

// Why, as an answer says it.
func (self *jjLeftOut) String() string {
	if self.described {
		return fmt.Sprintf("  %s: still says what is in conflict there; its new content in place of that text settles it", gitQuotePath(self.path))
	}
	if self.rule != "" {
		return fmt.Sprintf("  %s: looks like it holds a secret (%s)", gitQuotePath(self.path), self.rule)
	}
	return fmt.Sprintf("  %s: %.1f MiB, too large", gitQuotePath(self.path), float64(self.byteCount)/(1024*1024))
}

// A workspace's files as a command found them.
type jjSnapshot struct {
	tree jjTree
	// The files as they stand, those left out as the change has them.
	index *GitIndex
	left  []*jjLeftOut
}

// The files of one workspace.
type jjFiles struct {
	repository *GitRepository
	trees      *jjTrees
	// The worktree with the record of what was last written as its index.
	record *GitWorktree
	scan   func(text []byte) []RedactMatch
}

// The files of the workspace called name.
func newJjFiles(repository *GitRepository, trees *jjTrees, name string, scan func(text []byte) []RedactMatch) *jjFiles {
	record := *repository.worktree
	record.indexName = jjWorkspacesDirectory + "/" + name + "/index"
	return &jjFiles{repository: repository, trees: trees, record: &record, scan: scan}
}

// The files against tree, which they were last written from; recorded tells whether ur jj wrote them, else git did.
func (self *jjFiles) snapshot(ctx context.Context, tree jjTree, recorded bool) (*jjSnapshot, error) {
	oid, conflictFiles, err := self.trees.materialize(ctx, tree)
	if err != nil {
		return nil, err
	}
	worktree := self.record
	if !recorded {
		worktree = self.repository.worktree
	}
	held, err := worktree.ReadIndex()
	if err != nil {
		return nil, err
	}
	indexTime, err := worktree.indexTime()
	if err != nil {
		return nil, err
	}
	written, err := self.repository.indexOfTree(ctx, oid, held)
	if err != nil {
		return nil, err
	}
	snapshot := &jjSnapshot{index: &GitIndex{Entries: []*GitIndexEntry{}}}
	pathValues := map[string][]jjValue{}
	set := func(name string, value jjValue) error {
		values := []jjValue{value}
		if file := conflictFiles[name]; file != nil {
			if values, err = self.trees.readConflictFile(ctx, file, value); err != nil {
				return err
			}
		}
		pathValues[name] = values
		return nil
	}
	// takes the file at name, held what the change has there: the entry that stands for it, nil for none
	take := func(name string, held *GitIndexEntry) (*GitIndexEntry, error) {
		info, err := self.repository.fileSystem.Lstat(name)
		if gitNothingStands(err) {
			return held, nil
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
			return held, nil
		}
		if held == nil && self.trees.settings.Jj.NewFileByteCount < info.Size() || self.trees.settings.FileByteCount < info.Size() {
			snapshot.left = append(snapshot.left, &jjLeftOut{path: name, byteCount: info.Size()})
			return held, nil
		}
		side, err := self.repository.worktreeSide(name, info, held)
		if err != nil {
			return nil, err
		}
		if file := conflictFiles[name]; file != nil && info.Mode().IsRegular() && file.describes(string(side.content)) {
			snapshot.left = append(snapshot.left, &jjLeftOut{path: name, described: true})
			return held, nil
		}
		if rule, err := self.flagged(ctx, side.content, held); err != nil {
			return nil, err
		} else if rule != "" {
			snapshot.left = append(snapshot.left, &jjLeftOut{path: name, rule: rule})
			return held, nil
		}
		if err := gitCheckPath(name, side.mode); err != nil {
			return nil, err
		}
		value := jjValue{mode: side.mode}
		if value.oid, err = self.trees.writeText(string(side.content)); err != nil {
			return nil, err
		}
		if err := set(name, value); err != nil {
			return nil, err
		}
		return &GitIndexEntry{Path: name, Mode: value.mode, Oid: value.oid, Stat: gitStatDataOf(info)}, nil
	}
	for _, entry := range written.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry.Mode != EvsGitModeGitlink {
			state, err := self.record.EntryState(ctx, entry, indexTime)
			if err != nil && !errors.Is(err, ErrGitFileTooLarge) {
				return nil, err
			}
			gone := state == GitEntryDeleted
			if state == GitEntryTypeChanged {
				info, err := self.repository.fileSystem.Lstat(entry.Path)
				gone = err == nil && info.IsDir()
			}
			if gone {
				if err := set(entry.Path, jjValue{}); err != nil {
					return nil, err
				}
				continue
			}
			if err != nil || state != GitEntryUnchanged {
				if entry, err = take(entry.Path, entry); err != nil {
					return nil, err
				}
			}
		}
		snapshot.index.Entries = append(snapshot.index.Entries, entry)
	}
	ignore, err := NewGitIgnore(self.repository.fileSystem, self.trees.settings, self.record.habits.CaseFold)
	if err != nil {
		return nil, err
	}
	untracked, err := self.repository.untracked(snapshot.index)
	if err != nil {
		return nil, err
	}
	for _, found := range untracked {
		names := []string{found}
		if directory, ok := strings.CutSuffix(found, "/"); ok {
			if names, err = self.repository.untrackedFiles(directory, ignore); err != nil {
				return nil, err
			}
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			entry, err := take(name, nil)
			if err != nil {
				return nil, err
			}
			if entry != nil {
				snapshot.index.Entries = append(snapshot.index.Entries, entry)
			}
		}
	}
	slices.SortFunc(snapshot.index.Entries, gitIndexEntryCompare)
	snapshot.tree, err = self.trees.with(ctx, tree, pathValues)
	return snapshot, err
}

// The rule of a secret in content that the version held names has not, "" for none.
func (self *jjFiles) flagged(ctx context.Context, content []byte, held *GitIndexEntry) (string, error) {
	matches := self.scan(content)
	if len(matches) == 0 {
		return "", nil
	}
	known := map[string]bool{}
	if held != nil {
		text, err := self.trees.readText(ctx, held.Oid)
		if err != nil {
			return "", err
		}
		for _, match := range self.scan([]byte(text)) {
			known[text[match.Start:match.End]] = true
		}
	}
	for _, match := range matches {
		if !known[string(content[match.Start:match.End])] {
			return match.Rule, nil
		}
	}
	return "", nil
}

// Refuses where writing tree would write over a file that is in no change: see the file header.
func (self *jjFiles) check(ctx context.Context, snapshot *jjSnapshot, tree jjTree) error {
	if tree.reads(snapshot.tree) {
		return nil
	}
	oid, _, err := self.trees.materialize(ctx, tree)
	if err != nil {
		return err
	}
	files, err := self.record.treeFiles(ctx, oid)
	if err != nil {
		return err
	}
	blocked := map[string]bool{}
	wanted := map[string]gitTreeFile{}
	directories := map[string]bool{"": true, ".": true}
	fileSystem := self.repository.fileSystem
	for _, file := range files {
		wanted[file.path] = file
		if self.repository.outsideSparse(file.path) || snapshot.index.Entry(file.path, 0) != nil {
			continue
		}
		for directory := path.Dir(file.path); !directories[directory]; directory = path.Dir(directory) {
			directories[directory] = true
			if info, err := fileSystem.Lstat(directory); err == nil && !info.IsDir() && snapshot.index.Entry(directory, 0) == nil {
				blocked[directory] = true
			}
		}
		info, err := fileSystem.Lstat(file.path)
		if err != nil || self.record.underLink(file.path) {
			continue
		}
		if !info.IsDir() {
			if held, err := self.record.HashFile(file.path, info); err != nil || held != file.oid {
				blocked[file.path] = true
			}
			continue
		}
		if file.mode == EvsGitModeGitlink {
			continue
		}
		if err := self.record.Walk(file.path, nil, func(below *GitWorktreeFile) error {
			if snapshot.index.Entry(below.Path, 0) == nil {
				blocked[below.Path] = true
			}
			return nil
		}); err != nil {
			return err
		}
	}
	for _, left := range snapshot.left {
		if entry := snapshot.index.Entry(left.path, 0); entry != nil && (wanted[left.path].oid != entry.Oid || wanted[left.path].mode != entry.Mode) {
			blocked[left.path] = true
		}
	}
	if len(blocked) == 0 {
		return nil
	}
	paths := []string{}
	for name := range blocked {
		paths = append(paths, gitQuotePath(name))
	}
	slices.Sort(paths)
	return &jjBlockedError{paths: paths}
}

// Writes tree's files over the snapshot's, and the record of them: the index they stand as.
func (self *jjFiles) checkout(ctx context.Context, snapshot *jjSnapshot, tree jjTree) (*GitIndex, error) {
	if err := self.repository.fileSystem.MkdirAll(path.Dir(self.record.indexName), 0o755); err != nil {
		return nil, err
	}
	// ur jj's own lock is held, so a lock on the record is a stopped command's
	self.repository.fileSystem.Remove(self.record.indexLockName())
	lock, err := self.record.LockIndex()
	if err != nil {
		return nil, err
	}
	defer lock.Abandon()
	index := snapshot.index
	if !tree.reads(snapshot.tree) {
		oid, _, err := self.trees.materialize(ctx, tree)
		if err != nil {
			return nil, err
		}
		leave := map[string]bool{}
		for _, left := range snapshot.left {
			leave[left.path] = true
		}
		result, err := self.record.Checkout(ctx, &GitCheckoutArgs{Tree: oid, SparsePrefix: self.repository.state.Sparse, leave: leave}, index)
		if err != nil {
			return nil, err
		}
		index = result.Index
	}
	return index, lock.Commit(index)
}
