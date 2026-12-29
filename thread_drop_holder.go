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
	"fmt"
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
		case ".git", "HEAD", "ORIG_HEAD", "AUTO_MERGE", "COMMIT_EDITMSG", "FETCH_HEAD", "gitdir", "commondir", "logs/HEAD":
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

// Refuses only what stands in the way of the work, in words that say what clears it. A branch that went on, a checkout at
// another commit and newer stashes stay as they are (thread_drop_settle.go).
func (self *threadDropLocal) restorable(ctx context.Context, t *Thread, s *threadDropSnapshot) error {
	if t.What == ThreadWhatWorkspace {
		return self.memberReady(ctx, t, s)
	}
	repo, close, err := self.writable(ctx, t)
	if err != nil {
		return err
	}
	defer close()
	if err := s.stillHeld(ctx, self.settings.Scan); err != nil {
		return err
	}
	switch t.What {
	case ThreadWhatUnmerged, ThreadWhatUnpushed:
		current, err := repo.refs.Read(GitBranchPrefix + t.Where.Branch)
		if err != nil {
			return err
		}
		if current != nil {
			return threadRestoreTakenBy("There is a branch %s again. Rename or delete it, then restore this", t.Where.Branch)
		}
		return nil
	case ThreadWhatWorktree:
		metadata, err := s.registration()
		if err != nil {
			return err
		}
		if threadDropAbsent(t.Where.Worktree) != nil {
			return threadRestoreTakenBy("Something stands at %s now. Move it, then restore this", t.Where.Worktree)
		}
		if threadDropAbsent(metadata) != nil {
			return threadRestoreTakenBy("Git holds another worktree as %s here. Remove it with `git worktree remove`, then restore this", filepath.Base(metadata))
		}
		return nil
	case ThreadWhatStash:
		if err := s.clearLock(repo, threadStashLockName); err != nil {
			return err
		}
		_, err := s.stashState(repo, true)
		return err
	case ThreadWhatUncommitted:
		if err := s.clearLock(repo, gitIndexLockName); err != nil {
			return err
		}
		read, err := openThreadGitFileSystem(t.Where.Repository, self.settings.Scan)
		if err != nil {
			return err
		}
		defer read.Close()
		status, err := threadWorktreeStatus(ctx, read, self.settings.Scan.Git)
		if err != nil {
			return err
		}
		if s.wentOn(status) {
			if back, err := s.stashedAlready(repo); err != nil || !back {
				return err
			}
			return threadRestoreTakenBy("These changes are back already, as a stash. Look at `git stash list`")
		}
		if status.Merging || len(status.Files)+len(status.Untracked) != 0 {
			return threadRestoreTakenBy("There are other changes in %s now. Commit or stash them, then restore this", t.Where.Repository)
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
	if err := s.writeObjects(ctx, repo); err != nil {
		return err
	}
	switch t.What {
	case ThreadWhatUnmerged, ThreadWhatUnpushed:
		return repo.refs.Update(GitBranchPrefix+t.Where.Branch, *t.Where.Oid, nil)
	case ThreadWhatWorktree:
		return s.settleWorktree(ctx, repo, t.Where.Branch, self.settings.Scan)
	case ThreadWhatStash:
		return s.changeStash(repo, true)
	case ThreadWhatUncommitted:
		return s.changeWorking(ctx, repo, self.settings.Scan, true)
	default:
		return ErrThreadInvalid
	}
}

// The work was not the reviewed inventory any more, and all of it stands. It reads as the change it is.
var errThreadDropKept = fmt.Errorf("%w", ErrThreadReviewChanged)

// A final read checks all inventory, including ignored files and the active checkout of the named branch.
func (self *threadDropLocal) remove(ctx context.Context, t *Thread, s *threadDropSnapshot) error {
	if t.What == ThreadWhatWorkspace {
		return self.publishMember(ctx, t, s, false)
	}
	current, err := self.inspect(ctx, t)
	if err != nil {
		return fmt.Errorf("%w: %w", errThreadDropKept, err)
	}
	raw, err := json.Marshal(current)
	if err != nil {
		return err
	}
	expected, err := json.Marshal(s)
	if err != nil || !bytes.Equal(expected, raw) {
		return errThreadDropKept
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

// Makes each file whole under another name and gives it its own only then, over nothing: a write that stops leaves no part
// of a file that reads as the person's own.
func threadDropCreate(root *os.Root, name string, data []byte, perm fs.FileMode) error {
	name = filepath.FromSlash(name)
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	file, err := root.OpenFile(threadDropPart, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	defer root.Remove(threadDropPart)
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	err = root.Link(threadDropPart, name)
	if err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	// a volume that holds no links
	if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
		return ErrThreadReviewChanged
	}
	return root.Rename(threadDropPart, name)
}

// A directory is removed only when empty. A new path aborts removal and the journal keeps the saved work.
func threadDropRemoveFile(root *os.Root, name string, digest [sha256.Size]byte) error {
	name = filepath.FromSlash(name)
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return ErrThreadReviewChanged
	}
	file, err := threadOpen(root, name)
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

// Removes an ignored file whose content no review read, while it is the one the last check found, a moment ago. The time
// of its last change says nothing here: it moves as another name of the same file goes, and build tools give files two.
func threadDropRemoveUnread(root *os.Root, stat threadDropStat) error {
	name := filepath.FromSlash(stat.Path)
	open := func() (io.ReadCloser, error) { return threadOpen(root, name) }
	info, err := threadDropLook(open, func() (fs.FileInfo, error) { return root.Lstat(name) })
	if err != nil || !info.Mode().IsRegular() || info.Size() != stat.Size || info.ModTime().UnixNano() != stat.Changed {
		return ErrThreadReviewChanged
	}
	id, _, known := threadDropChangeOf(info, open)
	if !known || id != stat.FileId {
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
		} else if stat.FileId != 0 && stat.Digest == ([sha256.Size]byte{}) {
			if err := threadDropRemoveUnread(tree, stat); err != nil {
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

// The change of the log and its ref. A removal requires the reviewed log to the byte, and a restoration of that log undoes
// it. Where the person stashed or dropped other work since, theirs stays and this entry goes on top.
func (self *threadDropSnapshot) stashState(repo *GitRepository, restore bool) (*threadStashChange, error) {
	kept, note, err := self.stashParts()
	if err != nil {
		return nil, err
	}
	head, log, err := readThreadStash(repo)
	if err != nil {
		return nil, err
	}
	change := &threadStashChange{from: self.StashLog, to: kept}
	if restore {
		change.from, change.to = change.to, change.from
	}
	if !bytes.Equal(log, change.from) {
		if !restore {
			return nil, ErrThreadReviewChanged
		}
		if threadStashHolds(log, self.Loss.Tip) {
			return nil, threadRestoreTakenBy("This stash is back already. Look at `git stash list`")
		}
		change.from = log
		if change.to, err = threadStashPushed(head, log, self.Loss.Tip, note); err != nil {
			return nil, err
		}
	}
	if change.prior, err = threadStashTop(change.from); err != nil {
		return nil, err
	}
	if change.next, err = threadStashTop(change.to); err != nil {
		return nil, err
	}
	if !gitOidEqual(head, change.prior) {
		return nil, ErrThreadReviewChanged
	}
	return change, nil
}

// Takes the entry out of the stash, or puts it back.
func (self *threadDropSnapshot) changeStash(repo *GitRepository, restore bool) error {
	change, err := self.stashState(repo, restore)
	if err != nil {
		return err
	}
	return self.writeStash(repo, change)
}

// Drop uncommitted work by reconciling only reviewed paths with the held HEAD. A clean restore applies
// the reverse change and reinstates the saved index. An ignored path is never a candidate for either pass.
func (self *threadDropSnapshot) changeWorking(ctx context.Context, repo *GitRepository, settings *ThreadScanSettings, restore bool) error {
	if self.Loss.Worktree != self.Loss.Repository {
		return ErrThreadNeedsOwner
	}
	lock, err := self.takeLock(repo, gitIndexLockName)
	if err != nil {
		return err
	}
	defer lock.release()
	// Read through the scanner so a packed tree is just as usable as a loose one.
	view, err := openThreadGitFileSystem(self.Loss.Repository, settings)
	if err != nil {
		return err
	}
	defer view.Close()
	if restore {
		status, err := threadWorktreeStatus(ctx, view, settings.Git)
		if err != nil {
			return err
		}
		if self.wentOn(status) {
			return self.stashWorking(repo)
		}
	}
	head, err := repo.refs.ResolveHead()
	if err != nil || head == nil || head.String() != self.Loss.Tip {
		return ErrThreadReviewChanged
	}
	clean, next, err := self.committed(ctx, view, repo.settings.FileByteCount)
	if err != nil {
		return err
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
	digests := map[string][sha256.Size]byte{}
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
		digests[name] = sha256.Sum256(bytes)
	}
	objects := newGitObjectStore(view, settings.Git)
	for _, name := range slices.Sorted(maps.Keys(changed)) {
		target, stays := to[name]
		var data []byte
		if stays {
			// read before anything goes
			if data, err = self.blob(ctx, objects, target.Oid); err != nil {
				return err
			}
		}
		if _, ok := from[name]; ok {
			if err := threadDropRemoveFile(root, name, digests[name]); err != nil {
				return err
			}
		}
		if stays {
			if err := threadDropCreate(root, name, data, target.Mode); err != nil {
				return err
			}
		}
	}
	return lock.commit(next)
}
