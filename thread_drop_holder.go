//go:build !ios_extension && !sidecar_http

// Only the holder's actor enters here after authenticated read-back. Bind each change to a recorded path
// and expected contents, refuse existing destinations, and never invoke a repository's hooks or config.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Open only a registered main repository. Linked metadata is addressed separately under this same root.
func (self *threadDropLocal) writable(ctx context.Context, t *Thread) (*GitRepository, func() error, error) {
	if err := self.registered(ctx, t); err != nil {
		return nil, nil, err
	}
	root := t.Where.Repository
	dir := filepath.Join(root, ".git")
	if resolved, err := filepath.EvalSymlinks(dir); err != nil || resolved != dir {
		return nil, nil, ErrThreadFolderRefused
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, nil, ErrThreadFolderRefused
	}
	fileSystem, close, err := NewGitOsFileSystem(root, nil)
	if err != nil {
		return nil, nil, err
	}
	repo := &GitRepository{fileSystem: fileSystem, settings: self.settings.Scan.Git, state: &gitRepositoryState{Version: gitRepositoryStateVersion}}
	execBit, symlinks := gitLegHabits()
	repo.wire(&GitWorktreeHabits{ExecBit: execBit, Symlinks: symlinks})
	return repo, close, nil
}

// Worktree metadata always belongs to this repository's own worktrees directory. Never use a filesystem
// path supplied only by an archive or a .git file as a destination.
func (self *threadDropSnapshot) registration() (string, error) {
	line, ok := strings.CutPrefix(strings.TrimSpace(string(self.Metadata[".git"])), "gitdir: ")
	if !ok || !filepath.IsAbs(line) || filepath.Clean(line) != line || filepath.Dir(line) != filepath.Join(self.Loss.Repository, ".git", "worktrees") ||
		strings.TrimSpace(string(self.Metadata["gitdir"])) != filepath.Join(self.Loss.Worktree, ".git") ||
		strings.TrimSpace(string(self.Metadata["commondir"])) != "../.." {
		return "", ErrThreadFolderRefused
	}
	for name := range self.Metadata {
		switch name {
		case ".git", "HEAD", "ORIG_HEAD", "COMMIT_EDITMSG", "FETCH_HEAD", "gitdir", "commondir", "logs/HEAD":
		default:
			return "", ErrThreadFolderRefused
		}
	}
	return line, nil
}

// Existing files, directories and dangling links all block a restoration.
func threadDropAbsent(name string) error {
	if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return ErrThreadReviewChanged
	}
	return nil
}

// Refuse any change of branch, target, registration, working state or stash order on a restore.
func (self *threadDropLocal) restorable(ctx context.Context, t *Thread, s *threadDropSnapshot) error {
	if t.What == ThreadWhatWorkspace {
		return self.memberReady(ctx, t, s)
	}
	repo, close, err := self.writable(ctx, t)
	if err != nil {
		return err
	}
	defer close()
	if t.Where.Branch != "" {
		current, err := repo.refs.Read(GitBranchPrefix + t.Where.Branch)
		if err != nil {
			return err
		}
		if t.What == ThreadWhatUnmerged || t.What == ThreadWhatUnpushed {
			if current != nil {
				return ErrThreadReviewChanged
			}
			return nil
		}
		if current == nil || *current != *t.Where.Oid {
			return ErrThreadReviewChanged
		}
	}
	switch t.What {
	case ThreadWhatWorktree:
		metadata, err := s.registration()
		if err != nil {
			return err
		}
		if err := threadDropAbsent(metadata); err != nil {
			return err
		}
		return threadDropAbsent(t.Where.Worktree)
	case ThreadWhatStash:
		_, err := s.stashState(repo, true)
		return err
	case ThreadWhatUncommitted:
		read, err := openThreadGitFileSystem(t.Where.Repository, self.settings.Scan)
		if err != nil {
			return err
		}
		defer read.Close()
		status, err := threadWorktreeStatus(ctx, read, self.settings.Scan.Git)
		if err != nil || status.Head == nil || *status.Head != *t.Where.Oid || status.Branch != t.Where.Branch || status.Merging ||
			len(status.Files)+len(status.Untracked) != 0 {
			return ErrThreadReviewChanged
		}
		return nil
	}
	return ErrThreadInvalid
}

// Re-materialize every object before recreating the ref. Garbage collection while the work was dropped
// cannot strand the restoration.
func (self *threadDropLocal) restore(ctx context.Context, t *Thread, s *threadDropSnapshot) error {
	if t.What == ThreadWhatWorkspace {
		return self.publishMember(ctx, t, s, true)
	}
	if err := self.restorable(ctx, t, s); err != nil {
		return err
	}
	repo, close, err := self.writable(ctx, t)
	if err != nil {
		return err
	}
	defer close()
	for name, obj := range s.Objects {
		if err := ctx.Err(); err != nil {
			return err
		}
		oid, err := repo.objects.WriteGitObject(obj.Kind, obj.Data)
		if err != nil || oid.String() != name {
			return errors.Join(err, ErrThreadReviewChanged)
		}
	}
	switch t.What {
	case ThreadWhatUnmerged, ThreadWhatUnpushed:
		return repo.refs.Update(GitBranchPrefix+t.Where.Branch, *t.Where.Oid, nil)
	case ThreadWhatWorktree:
		return s.restoreWorktree()
	case ThreadWhatStash:
		return s.changeStash(repo, true)
	case ThreadWhatUncommitted:
		return s.changeWorking(ctx, repo, self.settings.Scan, true)
	default:
		return ErrThreadInvalid
	}
}

// A final read checks all inventory, including ignored files and the active checkout of the named branch.
func (self *threadDropLocal) remove(ctx context.Context, t *Thread, s *threadDropSnapshot) error {
	if t.What == ThreadWhatWorkspace {
		return self.publishMember(ctx, t, s, false)
	}
	current, err := self.inspect(ctx, t)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(current)
	if err != nil {
		return err
	}
	expected, err := json.Marshal(s)
	if err != nil || !bytes.Equal(expected, raw) {
		return ErrThreadReviewChanged
	}
	repo, close, err := self.writable(ctx, t)
	if err != nil {
		return err
	}
	defer close()
	switch t.What {
	case ThreadWhatUnmerged, ThreadWhatUnpushed:
		return repo.refs.Delete(GitBranchPrefix+t.Where.Branch, t.Where.Oid)
	case ThreadWhatWorktree:
		return s.removeWorktree()
	case ThreadWhatStash:
		return s.changeStash(repo, false)
	case ThreadWhatUncommitted:
		return s.changeWorking(ctx, repo, self.settings.Scan, false)
	default:
		return ErrThreadInvalid
	}
}

// Create each file exclusively and synchronize it before advertising the restored worktree.
func threadDropCreate(root *os.Root, name string, data []byte, perm fs.FileMode) error {
	name = filepath.FromSlash(name)
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

// Restore the recorded index and work separately and publish the link last.
func (self *threadDropSnapshot) restoreWorktree() error {
	registration, err := self.registration()
	if err != nil {
		return err
	}
	if err := os.Mkdir(registration, 0o700); err != nil {
		return err
	}
	admin, err := os.OpenRoot(registration)
	if err != nil {
		return err
	}
	defer admin.Close()
	if self.HasEmptyRefs {
		if err := admin.Mkdir("refs", 0o700); err != nil {
			return err
		}
	}
	if err := os.Mkdir(self.Loss.Worktree, 0o700); err != nil {
		return err
	}
	tree, err := os.OpenRoot(self.Loss.Worktree)
	if err != nil {
		return err
	}
	defer tree.Close()
	for _, file := range self.Work {
		obj, ok := self.Objects[file.Oid.String()]
		if !ok || !threadDropPathSafe(file.Path) {
			return ErrThreadInvalid
		}
		if err := threadDropCreate(tree, file.Path, obj.Data, file.Mode); err != nil {
			return err
		}
	}
	for name, data := range self.Metadata {
		if name == ".git" {
			continue
		}
		if err := threadDropCreate(admin, name, data, 0o600); err != nil {
			return err
		}
	}
	if err := threadDropCreate(admin, "index", self.Index, 0o600); err != nil {
		return err
	}
	return threadDropCreate(tree, ".git", self.Metadata[".git"], 0o600)
}

// A directory is removed only when empty. A new path aborts removal and the journal keeps the saved work.
func threadDropRemoveFile(root *os.Root, name string, digest [sha256.Size]byte) error {
	name = filepath.FromSlash(name)
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return ErrThreadReviewChanged
	}
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	file.Close()
	if err != nil || !bytes.Equal(hash.Sum(nil), digest[:]) {
		return ErrThreadReviewChanged
	}
	current, err := root.Lstat(name)
	if err != nil || !os.SameFile(info, current) || info.ModTime() != current.ModTime() || info.Size() != current.Size() {
		return ErrThreadReviewChanged
	}
	return root.Remove(name)
}

// Take the worktree lock and remove only the reviewed entries and their own metadata.
func (self *threadDropSnapshot) removeWorktree() error {
	registration, err := self.registration()
	if err != nil {
		return err
	}
	admin, err := os.OpenRoot(registration)
	if err != nil {
		return err
	}
	defer admin.Close()
	lock, err := admin.OpenFile("locked", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	locked := true
	defer func() {
		if locked {
			admin.Remove("locked")
		}
	}()
	tree, err := os.OpenRoot(self.Loss.Worktree)
	if err != nil {
		return err
	}
	defer tree.Close()
	for i := len(self.Inventory) - 1; i >= 0; i-- {
		stat := self.Inventory[i]
		if !threadDropPathSafe(stat.Path) {
			return ErrThreadInvalid
		}
		if stat.Mode.IsDir() {
			if err := tree.Remove(filepath.FromSlash(stat.Path)); err != nil {
				return err
			}
		} else if err := threadDropRemoveFile(tree, stat.Path, stat.Digest); err != nil {
			return err
		}
	}
	if err := threadDropRemoveFile(tree, ".git", sha256.Sum256(self.Metadata[".git"])); err != nil {
		return err
	}
	if err := os.Remove(self.Loss.Worktree); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(self.Metadata)) {
		if name == ".git" {
			continue
		}
		if err := threadDropRemoveFile(admin, name, sha256.Sum256(self.Metadata[name])); err != nil {
			return err
		}
	}
	if self.HasEmptyRefs {
		if err := admin.Remove("refs"); err != nil {
			return err
		}
	}
	if _, ok := self.Metadata["logs/HEAD"]; ok {
		if err := admin.Remove("logs"); err != nil {
			return err
		}
	}
	if err := threadDropRemoveFile(admin, "index", sha256.Sum256(self.Index)); err != nil {
		return err
	}
	if err := admin.Remove("locked"); err != nil {
		return err
	}
	locked = false
	return os.Remove(registration)
}

// One named stash entry. Compare the complete original log, relink only the immediately following
// entry and preserve every other entry. Refuse duplicate tips or a changed stack.
type threadStashChange struct {
	from  []byte
	to    []byte
	prior *EvsGitOid
	next  *EvsGitOid
}

// Build the reversible log change and require the original head and exact log bytes.
func (self *threadDropSnapshot) stashState(repo *GitRepository, restore bool) (*threadStashChange, error) {
	lines := bytes.SplitAfter(self.StashLog, []byte("\n"))
	var kept []byte
	matched := false
	var previous []byte
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		if len(line) < 83 || line[40] != ' ' || line[81] != ' ' || line[len(line)-1] != '\n' {
			return nil, ErrThreadInvalid
		}
		if string(line[41:81]) == self.Loss.Tip {
			if matched {
				return nil, ErrThreadReviewChanged
			}
			matched = true
			previous = line[:40]
			continue
		}
		if previous != nil {
			if string(line[:40]) != self.Loss.Tip {
				return nil, ErrThreadReviewChanged
			}
			kept = append(kept, previous...)
			line = line[40:]
			previous = nil
		}
		kept = append(kept, line...)
	}
	if !matched {
		return nil, ErrThreadReviewChanged
	}
	change := &threadStashChange{from: self.StashLog, to: kept}
	if restore {
		change.from, change.to = change.to, change.from
	}
	top := func(data []byte) (*EvsGitOid, error) {
		if len(data) == 0 {
			return nil, nil
		}
		at := bytes.LastIndexByte(data[:len(data)-1], '\n') + 1
		oid, err := evsGitOidDecodeHex(data[at+41 : at+81])
		return &oid, err
	}
	var err error
	if change.prior, err = top(change.from); err != nil {
		return nil, err
	}
	if change.next, err = top(change.to); err != nil {
		return nil, err
	}
	head, err := repo.refs.Read("refs/stash")
	if err != nil || !gitOidEqual(head, change.prior) {
		return nil, ErrThreadReviewChanged
	}
	current, err := gitReadFile(repo.fileSystem, ".git/logs/refs/stash", repo.settings.ReflogByteCount)
	if errors.Is(err, fs.ErrNotExist) && len(change.from) == 0 {
		err = nil
	}
	if err != nil || !bytes.Equal(current, change.from) {
		return nil, ErrThreadReviewChanged
	}
	return change, nil
}

// Hold the log lock while moving the stash ref and publishing the new log.
func (self *threadDropSnapshot) changeStash(repo *GitRepository, restore bool) error {
	const logName = ".git/logs/refs/stash"
	const lockName = logName + ".lock"
	file, err := repo.fileSystem.Create(lockName, 0o600, true)
	if err != nil {
		return err
	}
	defer repo.fileSystem.Remove(lockName)
	change, err := self.stashState(repo, restore)
	if err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(change.to); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if !gitOidEqual(change.prior, change.next) {
		if change.next == nil {
			if err := repo.refs.Delete("refs/stash", change.prior); err != nil {
				return err
			}
		} else if err := repo.refs.Update("refs/stash", *change.next, change.prior); err != nil {
			return err
		}
	}
	if len(change.to) == 0 {
		return repo.fileSystem.Remove(logName)
	}
	return repo.fileSystem.Rename(lockName, logName)
}

// Drop uncommitted work by reconciling only reviewed paths with the held HEAD. A clean restore applies
// the reverse change and reinstates the saved index. An ignored path is never a candidate for either pass.
func (self *threadDropSnapshot) changeWorking(ctx context.Context, repo *GitRepository, settings *ThreadScanSettings, restore bool) error {
	if self.Loss.Worktree != self.Loss.Repository {
		return ErrThreadNeedsOwner
	}
	lock, err := repo.worktree.LockIndex()
	if err != nil {
		return err
	}
	defer lock.Abandon()
	head, err := repo.refs.ResolveHead()
	if err != nil || head == nil || head.String() != self.Loss.Tip {
		return ErrThreadReviewChanged
	}
	commit, ok := self.Objects[head.String()]
	if !ok {
		return ErrThreadVaultUnavailable
	}
	tree, _, err := EvsGitCommitGraph(commit.Data)
	if err != nil {
		return err
	}
	// Read through the scanner so a packed tree is just as usable as a loose one.
	view, err := openThreadGitFileSystem(self.Loss.Repository, settings)
	if err != nil {
		return err
	}
	defer view.Close()
	read := newThreadMergeRepository(view, repo.settings.FileByteCount)
	next, err := read.indexOfTree(ctx, tree, &GitIndex{})
	if err != nil {
		return err
	}
	clean := map[string]threadDropPath{}
	for _, entry := range next.Entries {
		if !threadDropPathSafe(entry.Path) || entry.Mode != EvsGitModeFile && entry.Mode != EvsGitModeExecutable {
			return ErrThreadNeedsOwner
		}
		mode := fs.FileMode(0o644)
		if entry.Mode == EvsGitModeExecutable {
			mode = 0o755
		}
		clean[entry.Path] = threadDropPath{Path: entry.Path, Mode: mode, Oid: entry.Oid}
	}
	dirty := map[string]threadDropPath{}
	for _, file := range self.Work {
		dirty[file.Path] = file
	}
	from, to := dirty, clean
	if restore {
		from, to = clean, dirty
		if next, err = GitIndexDecode(self.Index, repo.settings); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(self.Loss.Worktree)
	if err != nil {
		return err
	}
	defer root.Close()
	changed := map[string]bool{}
	for name, file := range from {
		if target, ok := to[name]; !ok || file.Oid != target.Oid || (file.Mode&0o111 != 0) != (target.Mode&0o111 != 0) {
			changed[name] = true
		}
	}
	for name := range to {
		if _, ok := from[name]; !ok {
			changed[name] = true
		}
	}
	for name := range changed {
		original, ok := from[name]
		if !ok {
			if err := threadDropAbsent(filepath.Join(self.Loss.Worktree, name)); err != nil {
				return err
			}
			continue
		}
		bytes, err := gitReadFile(view, name, repo.settings.FileByteCount)
		if err != nil || evsGitObjectOid(evsGitBlobKind, bytes) != original.Oid {
			return ErrThreadReviewChanged
		}
	}
	for _, name := range slices.Sorted(maps.Keys(changed)) {
		if original, ok := from[name]; ok {
			if err := threadDropRemoveFile(root, name, sha256.Sum256(self.Objects[original.Oid.String()].Data)); err != nil {
				return err
			}
		}
		if target, ok := to[name]; ok {
			obj, ok := self.Objects[target.Oid.String()]
			if !ok || obj.Kind != evsGitBlobKind {
				return ErrThreadVaultUnavailable
			}
			if err := threadDropCreate(root, name, obj.Data, target.Mode); err != nil {
				return err
			}
		}
	}
	return lock.Commit(next)
}
