//go:build !ios_extension && !sidecar_http

// A Drop or a Restore that stopped on its way (DESIGN-COMPUTE §36.13): its process ended, its disk filled, or another
// program wrote into the folder meanwhile. No work may stay half removed, and no archive may be left that neither the
// person nor its deadline reaches. So what is missing of the saved work is put back, over nothing that changed since:
//
//	Drop     the work stands again, but for the ignored files that went. The archive ends, and the person looks again
//	Restore  the rest is put back, and the thread is open again
//	changed  something else stands in place of the saved work by now, so nothing is written. The archive is kept until its
//	         deadline and the thread under Dropped, where Restore says what is in its way
//
// A person's folder goes on in 30 days, and Restore writes over none of it: a worktree whose branch went on, or stands in
// another checkout, stands at its own commit on no branch, changes whose checkout went on come back as a stash, and a stash goes on top of newer ones.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	// The name a file is written under until it is whole.
	threadDropPart = ".ur-restoring"

	threadStashRef      = "refs/stash"
	threadStashLogName  = ".git/logs/refs/stash"
	threadStashLockName = threadStashLogName + ".lock"
)

// Why the saved work can't be put back now, in words that say what clears its place.
type threadRestoreTaken struct {
	what string
}

// What stands there, as the person reads it.
func (self *threadRestoreTaken) Error() string { return self.what }

// The work changed since the person looked at it.
func (self *threadRestoreTaken) Unwrap() error { return ErrThreadReviewChanged }

// Refuses a restoration for what stands at its place.
func threadRestoreTakenBy(format string, args ...any) error {
	return &threadRestoreTaken{what: HarnessSanitizeLine(fmt.Sprintf(format, args...))}
}

// What the sheet of a Restore says of a folder that may have gone on since.
func threadRestoreLines(what ThreadWhat) []string {
	switch what {
	case ThreadWhatWorktree:
		return []string{"If its branch has gone on or is checked out elsewhere by now, the worktree comes back at the commit it was on, on no branch."}
	case ThreadWhatUncommitted:
		return []string{"If the folder has gone on since, the changes come back as a stash."}
	case ThreadWhatStash:
		return []string{"If there are other stashes by now, this one goes on top."}
	}
	return nil
}

// One saved file of a folder. Another may stand in place of an optional one.
type threadDropSaved struct {
	Name     string
	Data     []byte
	Perm     fs.FileMode
	Optional bool
}

// Opens directory, which no link may stand for. nil where nothing stands there.
func threadDropRoot(directory string) (*os.Root, error) {
	info, err := os.Lstat(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrThreadReviewChanged
	}
	return os.OpenRoot(directory)
}

// The file at name under root, nil where none stands. ErrThreadReviewChanged where something other than a file does.
func threadDropRead(root *os.Root, name string, limit int64) ([]byte, fs.FileMode, error) {
	if root == nil {
		return nil, 0, nil
	}
	name = filepath.FromSlash(name)
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if errors.Is(err, syscall.ENOTDIR) || err == nil && (!info.Mode().IsRegular() || limit < info.Size()) {
		return nil, 0, ErrThreadReviewChanged
	}
	if err != nil {
		return nil, 0, err
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if limit < int64(len(data)) {
		return nil, 0, ErrThreadReviewChanged
	}
	if data == nil {
		data = []byte{}
	}
	return data, info.Mode().Perm(), nil
}

// Which of saved are missing under root. ErrThreadReviewChanged where something else stands in place of one.
func threadDropLacking(root *os.Root, saved []threadDropSaved) ([]threadDropSaved, error) {
	missing := []threadDropSaved{}
	for _, file := range saved {
		data, _, err := threadDropRead(root, file.Name, int64(len(file.Data)))
		switch {
		case file.Optional && errors.Is(err, ErrThreadReviewChanged):
		case err != nil:
			return nil, err
		case data == nil:
			missing = append(missing, file)
		case !file.Optional && !bytes.Equal(data, file.Data):
			return nil, ErrThreadReviewChanged
		}
	}
	return missing, nil
}

// Whether two indexes stage the same. A status alone writes the times it read into one.
func threadIndexSame(a *GitIndex, b *GitIndex) bool {
	return slices.EqualFunc(a.Entries, b.Entries, func(a *GitIndexEntry, b *GitIndexEntry) bool {
		return a.Path == b.Path && a.Mode == b.Mode && a.Oid == b.Oid && a.Stage == b.Stage && a.Unwritten == b.Unwritten
	})
}

// See threadDropFiles.
func (self *threadDropLocal) settle(ctx context.Context, t *Thread, s *threadDropSnapshot) (bool, error) {
	if t.What == ThreadWhatWorkspace {
		// a run's branch moves in one step, and its own history says whether it did
		return false, ErrThreadReviewChanged
	}
	repo, close, err := self.writable(ctx, t)
	if err != nil {
		return false, err
	}
	defer close()
	switch t.What {
	case ThreadWhatUnmerged, ThreadWhatUnpushed:
		// a branch moves in one step
		current, err := repo.refs.Read(GitBranchPrefix + t.Where.Branch)
		return current != nil && *current == *t.Where.Oid, err
	case ThreadWhatWorktree, ThreadWhatStash, ThreadWhatUncommitted:
		if err := s.stillHeld(ctx, self.settings.Scan); errors.Is(err, ErrThreadReviewChanged) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		if err := s.writeObjects(ctx, repo); err != nil {
			return false, err
		}
	}
	switch t.What {
	case ThreadWhatWorktree:
		err = s.settleWorktree(ctx, repo, t.Where.Branch, self.settings.Scan)
	case ThreadWhatStash:
		err = s.settleStash(repo)
	case ThreadWhatUncommitted:
		err = s.settleWorking(ctx, repo, self.settings.Scan)
	default:
		return false, ErrThreadInvalid
	}
	if errors.Is(err, ErrThreadReviewChanged) {
		return false, nil
	}
	return err == nil, err
}

// Puts every saved object back, so that a collection of the repository's garbage since strands no restoration.
func (self *threadDropSnapshot) writeObjects(ctx context.Context, repo *GitRepository) error {
	for name, obj := range self.Objects {
		if err := ctx.Err(); err != nil {
			return err
		}
		oid, err := repo.objects.WriteGitObject(obj.Kind, obj.Data)
		if err != nil || oid.String() != name {
			return errors.Join(err, ErrThreadReviewChanged)
		}
	}
	return nil
}

// Makes the saved worktree whole: its files, its registration, its index, and the link that joins them last. All of it is
// looked at before any of it is written.
func (self *threadDropSnapshot) settleWorktree(ctx context.Context, repo *GitRepository, branch string, settings *ThreadScanSettings) error {
	registration, err := self.registration()
	if err != nil {
		return err
	}
	tree, err := threadDropRoot(self.Loss.Worktree)
	if err != nil {
		return err
	}
	defer func() {
		if tree != nil {
			tree.Close()
		}
	}()
	if registered, err := threadDropRoot(filepath.Dir(registration)); err != nil {
		return err
	} else if registered != nil {
		registered.Close()
	}
	admin, err := threadDropRoot(registration)
	if err != nil {
		return err
	}
	defer func() {
		if admin != nil {
			admin.Close()
		}
	}()
	if admin != nil {
		// the lock of the removal that stopped: none stood when the work was looked at, or nothing would have been removed
		if info, err := admin.Lstat("locked"); err == nil && info.Mode().IsRegular() && info.Size() == 0 {
			if err := admin.Remove("locked"); err != nil {
				return err
			}
		}
	}
	files := []threadDropPath{}
	for _, file := range self.Work {
		if !threadDropPathSafe(file.Path) {
			return ErrThreadInvalid
		}
		data, _, err := threadDropRead(tree, file.Path, repo.settings.FileByteCount)
		if err != nil {
			return err
		}
		if data == nil {
			files = append(files, file)
		} else if evsGitObjectOid(evsGitBlobKind, data) != file.Oid {
			return ErrThreadReviewChanged
		}
	}
	link, err := threadDropLacking(tree, []threadDropSaved{{Name: ".git", Data: self.Metadata[".git"], Perm: 0o600}})
	if err != nil {
		return err
	}
	head := self.Metadata["HEAD"]
	var tip *EvsGitOid
	if branch != "" {
		if tip, err = repo.refs.Read(GitBranchPrefix + branch); err != nil {
			return err
		}
	}
	if tip != nil {
		wentOn := tip.String() != self.Loss.Tip
		if !wentOn {
			if wentOn, err = threadBranchElsewhere(repo, branch, filepath.Base(registration)); err != nil {
				return err
			}
		}
		held, _, err := threadDropRead(admin, "HEAD", repo.settings.RefByteCount)
		if err != nil {
			return err
		}
		if wentOn && !bytes.Equal(held, head) {
			// the branch went on, or stands in another checkout by now, so the worktree stands at its own commit
			head = []byte(self.Loss.Tip + "\n")
		}
	}
	saved := []threadDropSaved{}
	for _, name := range slices.Sorted(maps.Keys(self.Metadata)) {
		switch name {
		case ".git":
		case "HEAD":
			saved = append(saved, threadDropSaved{Name: name, Data: head, Perm: 0o600})
		case "gitdir", "commondir":
			saved = append(saved, threadDropSaved{Name: name, Data: self.Metadata[name], Perm: 0o600})
		default:
			saved = append(saved, threadDropSaved{Name: name, Data: self.Metadata[name], Perm: 0o600, Optional: true})
		}
	}
	metadata, err := threadDropLacking(admin, saved)
	if err != nil {
		return err
	}
	index, _, err := threadDropRead(admin, "index", repo.settings.IndexByteCount)
	if err != nil {
		return err
	}
	if index != nil {
		staged, err := GitIndexDecode(self.Index, repo.settings)
		if err != nil {
			return err
		}
		if held, err := GitIndexDecode(index, repo.settings); err != nil || !threadIndexSame(held, staged) {
			return ErrThreadReviewChanged
		}
	} else {
		metadata = append(metadata, threadDropSaved{Name: "index", Data: self.Index, Perm: 0o600})
	}

	if tree == nil {
		if err := os.MkdirAll(filepath.Dir(self.Loss.Worktree), 0o700); err != nil {
			return err
		}
		if err := os.Mkdir(self.Loss.Worktree, 0o700); err != nil {
			return err
		}
		if tree, err = os.OpenRoot(self.Loss.Worktree); err != nil {
			return err
		}
	}
	if admin == nil {
		// git removes the folder of the registrations with the last one it tidies away
		if err := os.MkdirAll(filepath.Dir(registration), 0o755); err != nil {
			return err
		}
		if err := os.Mkdir(registration, 0o700); err != nil {
			return err
		}
		if admin, err = os.OpenRoot(registration); err != nil {
			return err
		}
	}
	if err := errors.Join(threadDropClearPart(tree), threadDropClearPart(admin)); err != nil {
		return err
	}
	if self.HasEmptyRefs {
		if err := admin.Mkdir("refs", 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	// Read through the scanner so a packed object is just as usable as a loose one.
	view, err := openThreadGitFileSystem(self.Loss.Repository, settings)
	if err != nil {
		return err
	}
	defer view.Close()
	objects := newGitObjectStore(view, settings.Git)
	for _, file := range files {
		data, err := self.blob(ctx, objects, file.Oid)
		if err != nil {
			return err
		}
		if err := threadDropCreate(tree, file.Path, data, file.Mode); err != nil {
			return err
		}
	}
	if branch != "" && tip == nil {
		// a branch deleted since comes back with the worktree that stood on it
		oid, err := evsGitOidDecodeHex([]byte(self.Loss.Tip))
		if err != nil {
			return err
		}
		if err := repo.refs.Update(GitBranchPrefix+branch, oid, nil); err != nil {
			return err
		}
	}
	for _, file := range metadata {
		if err := threadDropCreate(admin, file.Name, file.Data, file.Perm); err != nil {
			return err
		}
	}
	for _, file := range link {
		if err := threadDropCreate(tree, file.Name, file.Data, file.Perm); err != nil {
			return err
		}
	}
	return nil
}

// Whether the repository's own checkout, or a worktree other than registration, stands on branch. Two on one branch would
// each show the other's commits as changes.
func threadBranchElsewhere(repo *GitRepository, branch string, registration string) (bool, error) {
	heads := []string{".git/HEAD"}
	registered, err := repo.fileSystem.ReadDir(".git/worktrees")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for _, entry := range registered {
		if entry.IsDir() && entry.Name() != registration {
			heads = append(heads, ".git/worktrees/"+entry.Name()+"/HEAD")
		}
	}
	for _, name := range heads {
		head, err := gitReadFile(repo.fileSystem, name, repo.settings.RefByteCount)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if strings.TrimSpace(string(head)) == "ref: "+GitBranchPrefix+branch {
			return true, nil
		}
	}
	return false, nil
}

// Removes what a write that stopped left under the name no saved file has.
func threadDropClearPart(root *os.Root) error {
	if err := root.Remove(threadDropPart); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// The files of the commit the saved changes were made on, and an index of them.
func (self *threadDropSnapshot) committed(ctx context.Context, view *threadGitFileSystem, limit int64) (map[string]threadDropPath, *GitIndex, error) {
	tip, err := evsGitOidDecodeHex([]byte(self.Loss.Tip))
	if err != nil {
		return nil, nil, err
	}
	read := newThreadMergeRepository(view, limit)
	_, commit, err := read.objects.ReadGitObject(ctx, tip)
	if err != nil {
		return nil, nil, err
	}
	tree, _, err := EvsGitCommitGraph(commit)
	if err != nil {
		return nil, nil, err
	}
	index, err := read.indexOfTree(ctx, tree, &GitIndex{})
	if err != nil {
		return nil, nil, err
	}
	files := map[string]threadDropPath{}
	for _, entry := range index.Entries {
		if !threadDropPathSafe(entry.Path) || entry.Mode != EvsGitModeFile && entry.Mode != EvsGitModeExecutable {
			return nil, nil, ErrThreadNeedsOwner
		}
		mode := fs.FileMode(0o644)
		if entry.Mode == EvsGitModeExecutable {
			mode = 0o755
		}
		files[entry.Path] = threadDropPath{Path: entry.Path, Mode: mode, Oid: entry.Oid}
	}
	return files, index, nil
}

// One of git's own locks while a thread's work moves between the archive and the folder. It says whose it is, because a
// process that ends on the way leaves it, and the person's own Git would stay out until they removed it.
type threadDropLock struct {
	fileSystem GitFileSystem
	name       string
	done       bool
}

// What a lock of this work's move holds. No other move has the same.
func (self *threadDropSnapshot) lockMark() ([]byte, error) {
	named, err := json.Marshal([]any{self.What, self.Loss.Tip, self.Refs})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(named)
	return []byte("ur moves the work of a thread: " + hex.EncodeToString(digest[:]) + "\n"), nil
}

// Removes the lock that an earlier move of this same work left when its process ended, and no other.
func (self *threadDropSnapshot) clearLock(repo *GitRepository, name string) error {
	mark, err := self.lockMark()
	if err != nil {
		return err
	}
	held, err := gitReadFile(repo.fileSystem, name, repo.settings.IndexByteCount)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !bytes.Equal(held, mark) {
		return nil
	}
	if err != nil {
		return err
	}
	return repo.fileSystem.Remove(name)
}

// Takes the lock as git does, which keeps every other change out.
func (self *threadDropSnapshot) takeLock(repo *GitRepository, name string) (*threadDropLock, error) {
	if err := self.clearLock(repo, name); err != nil {
		return nil, err
	}
	mark, err := self.lockMark()
	if err != nil {
		return nil, err
	}
	file, err := repo.fileSystem.Create(name, 0o644, true)
	if errors.Is(err, fs.ErrExist) {
		if name == gitIndexLockName {
			return nil, ErrGitIndexLocked
		}
		return nil, ErrGitRefLocked
	}
	if err != nil {
		return nil, err
	}
	_, err = file.Write(mark)
	if err := errors.Join(err, file.Close()); err != nil {
		repo.fileSystem.Remove(name)
		return nil, err
	}
	return &threadDropLock{fileSystem: repo.fileSystem, name: name}, nil
}

// Puts a file under the lock in place, whole or not at all.
func (self *threadDropLock) write(name string, content []byte, perm fs.FileMode) error {
	part := name + threadDropPart
	file, err := self.fileSystem.Create(part, perm, false)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err == nil {
		err = self.fileSystem.Rename(part, name)
	}
	if err != nil {
		self.fileSystem.Remove(part)
	}
	return err
}

// Puts index in place and gives the lock back.
func (self *threadDropLock) commit(index *GitIndex) error {
	encoded, err := index.Encode()
	if err != nil {
		return err
	}
	if err := self.write(gitIndexName, encoded, 0o644); err != nil {
		return err
	}
	return self.release()
}

// Gives the lock back.
func (self *threadDropLock) release() error {
	if self.done {
		return nil
	}
	self.done = true
	return self.fileSystem.Remove(self.name)
}

// Whether a file holds what git would call the same: its contents and its execute bit.
func (self threadDropPath) same(other threadDropPath) bool {
	return self.Oid == other.Oid && (self.Mode&0o111 != 0) == (other.Mode&0o111 != 0)
}

// Makes the saved changes whole in a checkout that is part of the way between them and its commit. All of it is looked at
// before any of it is written.
func (self *threadDropSnapshot) settleWorking(ctx context.Context, repo *GitRepository, settings *ThreadScanSettings) error {
	if self.Loss.Worktree != self.Loss.Repository {
		return ErrThreadNeedsOwner
	}
	if back, err := self.stashedAlready(repo); err != nil || back {
		return err
	}
	lock, err := self.takeLock(repo, gitIndexLockName)
	if err != nil {
		return err
	}
	defer lock.release()
	head, err := repo.refs.ResolveHead()
	if err != nil {
		return err
	}
	if head == nil || head.String() != self.Loss.Tip {
		return ErrThreadReviewChanged
	}
	view, err := openThreadGitFileSystem(self.Loss.Repository, settings)
	if err != nil {
		return err
	}
	defer view.Close()
	clean, cleanIndex, err := self.committed(ctx, view, repo.settings.FileByteCount)
	if err != nil {
		return err
	}
	root, err := threadDropRoot(self.Loss.Worktree)
	if err != nil {
		return err
	}
	if root == nil {
		return ErrThreadReviewChanged
	}
	defer root.Close()
	dirty := map[string]threadDropPath{}
	names := map[string]bool{}
	for _, file := range self.Work {
		dirty[file.Path], names[file.Path] = file, true
	}
	for name := range clean {
		names[name] = true
	}
	// what stands at each path that is not as it was saved
	pending := map[string][]byte{}
	for name := range names {
		saved, kept := dirty[name]
		committed, tracked := clean[name]
		if kept && tracked && saved.same(committed) {
			continue
		}
		data, mode, err := threadDropRead(root, name, repo.settings.FileByteCount)
		if err != nil {
			return err
		}
		held := threadDropPath{Path: name, Mode: mode, Oid: evsGitObjectOid(evsGitBlobKind, data)}
		switch {
		case data == nil && !kept, data != nil && kept && held.same(saved):
		case data == nil, tracked && held.same(committed):
			pending[name] = data
		default:
			return ErrThreadReviewChanged
		}
	}
	staged, err := GitIndexDecode(self.Index, repo.settings)
	if err != nil {
		return err
	}
	index, err := repo.worktree.ReadIndex()
	if err != nil {
		return err
	}
	stage := !threadIndexSame(index, staged)
	if stage && !threadIndexSame(index, cleanIndex) {
		return ErrThreadReviewChanged
	}
	if err := threadDropClearPart(root); err != nil {
		return err
	}
	objects := newGitObjectStore(view, settings.Git)
	for _, name := range slices.Sorted(maps.Keys(pending)) {
		if data := pending[name]; data != nil {
			if err := threadDropRemoveFile(root, name, sha256.Sum256(data)); err != nil {
				return err
			}
		}
		saved, kept := dirty[name]
		if !kept {
			continue
		}
		data, err := self.blob(ctx, objects, saved.Oid)
		if err != nil {
			return err
		}
		if err := threadDropCreate(root, name, data, saved.Mode); err != nil {
			return err
		}
	}
	if stage {
		return lock.commit(staged)
	}
	return nil
}

// Whether the checkout has gone on from the commit the saved changes were made on, by a commit or to another branch.
func (self *threadDropSnapshot) wentOn(status *GitStatus) bool {
	return status.Head == nil || status.Head.String() != self.Loss.Tip || status.Branch != self.Loss.Branch
}

// The saved changes as git's own stash holds changes: a commit of the files on the commit they were made on, with a second
// parent for what was staged. The same changes always make the same one.
func (self *threadDropSnapshot) stashCommit() (*EvsGitCommit, error) {
	working, ok := self.Objects[self.Refs["refs/archive/working"].String()]
	staged, stagedOk := self.Refs["refs/archive/staged"]
	if !ok || !stagedOk {
		return nil, ErrThreadVaultUnavailable
	}
	tree, _, err := EvsGitCommitGraph(working.Data)
	if err != nil {
		return nil, err
	}
	tip, err := evsGitOidDecodeHex([]byte(self.Loss.Tip))
	if err != nil {
		return nil, err
	}
	edited := int64(0)
	for _, stat := range self.Inventory {
		edited = max(edited, stat.Changed)
	}
	who := []byte(fmt.Sprintf("Archive <archive@localhost> %d +0000", max(time.Unix(0, edited).Unix(), 1)))
	return &EvsGitCommit{TreeOid: tree, ParentOids: []EvsGitOid{tip, staged}, Author: who, Committer: who,
		Message: []byte(self.stashMessage() + "\n")}, nil
}

// The words `git stash list` shows for the saved changes.
func (self *threadDropSnapshot) stashMessage() string {
	branch := self.Loss.Branch
	if branch == "" {
		branch = "(no branch)"
	}
	return "On " + branch + ": changes restored from a dropped thread"
}

// Whether the saved changes are in the stash already. An outline, which holds no contents, says nothing of it.
func (self *threadDropSnapshot) stashedAlready(repo *GitRepository) (bool, error) {
	commit, err := self.stashCommit()
	if err != nil {
		return false, nil
	}
	oid, err := newThreadMergeRepository(nil, repo.settings.FileByteCount).objects.WriteCommit(commit)
	if err != nil {
		return false, err
	}
	_, log, err := readThreadStash(repo)
	return err == nil && threadStashHolds(log, oid.String()), err
}

// Puts the saved changes on the stash of a checkout that has gone on, whose own files stay as they are.
func (self *threadDropSnapshot) stashWorking(repo *GitRepository) error {
	commit, err := self.stashCommit()
	if err != nil {
		return err
	}
	oid, err := repo.objects.WriteCommit(commit)
	if err != nil {
		return err
	}
	head, log, err := readThreadStash(repo)
	if err != nil {
		return err
	}
	if threadStashHolds(log, oid.String()) {
		return nil
	}
	pushed, err := threadStashPushed(head, log, oid.String(), []byte(" "+string(commit.Committer)+"\t"+self.stashMessage()+"\n"))
	if err != nil {
		return err
	}
	return self.writeStash(repo, &threadStashChange{from: log, to: pushed, prior: head, next: &oid})
}

// The stash's ref and its log, which holds an entry a line, the newest last.
func readThreadStash(repo *GitRepository) (*EvsGitOid, []byte, error) {
	head, err := repo.refs.Read(threadStashRef)
	if err != nil {
		return nil, nil, err
	}
	log, err := gitReadFile(repo.fileSystem, threadStashLogName, repo.settings.ReflogByteCount)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, err
	}
	return head, log, nil
}

// Whether the log has an entry for oid.
func threadStashHolds(log []byte, oid string) bool {
	return bytes.Contains(log, []byte(" "+oid+" "))
}

// The newest entry's commit, nil for an empty log.
func threadStashTop(log []byte) (*EvsGitOid, error) {
	if len(log) == 0 {
		return nil, nil
	}
	line := log[bytes.LastIndexByte(log[:len(log)-1], '\n')+1:]
	if len(line) < 83 || line[40] != ' ' || line[81] != ' ' || line[len(line)-1] != '\n' {
		return nil, ErrThreadInvalid
	}
	oid, err := evsGitOidDecodeHex(line[41:81])
	return &oid, err
}

// The log with one entry more. note is what the entry's line says after its commit.
func threadStashPushed(head *EvsGitOid, log []byte, oid string, note []byte) ([]byte, error) {
	top, err := threadStashTop(log)
	if err != nil {
		return nil, err
	}
	if !gitOidEqual(head, top) {
		return nil, threadRestoreTakenBy("The stash here does not read as Git leaves it. Look at `git stash list`, then restore this")
	}
	before := strings.Repeat("0", 40)
	if head != nil {
		before = head.String()
	}
	return slices.Concat(log, []byte(before+" "+oid), note), nil
}

// The saved log without this entry, and what the entry's line says after its commit.
func (self *threadDropSnapshot) stashParts() (kept []byte, note []byte, err error) {
	matched := false
	var previous []byte
	for _, line := range bytes.SplitAfter(self.StashLog, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		if len(line) < 83 || line[40] != ' ' || line[81] != ' ' || line[len(line)-1] != '\n' {
			return nil, nil, ErrThreadInvalid
		}
		if string(line[41:81]) == self.Loss.Tip {
			if matched {
				return nil, nil, ErrThreadReviewChanged
			}
			matched = true
			previous, note = line[:40], line[81:]
			continue
		}
		if previous != nil {
			if string(line[:40]) != self.Loss.Tip {
				return nil, nil, ErrThreadReviewChanged
			}
			kept = append(kept, previous...)
			line = line[40:]
			previous = nil
		}
		kept = append(kept, line...)
	}
	if !matched {
		return nil, nil, ErrThreadReviewChanged
	}
	return kept, note, nil
}

// Makes the saved stash entry whole: git keeps it in a ref and in the ref's log, which move one after the other.
func (self *threadDropSnapshot) settleStash(repo *GitRepository) error {
	kept, note, err := self.stashParts()
	if err != nil {
		return err
	}
	if err := self.clearLock(repo, threadStashLockName); err != nil {
		return err
	}
	head, log, err := readThreadStash(repo)
	if err != nil {
		return err
	}
	top, err := threadStashTop(log)
	if err != nil {
		return err
	}
	if threadStashHolds(log, self.Loss.Tip) {
		if gitOidEqual(head, top) {
			return nil
		}
		// the removal moved the ref and not its log
		if below, err := threadStashTop(kept); err != nil || !gitOidEqual(head, below) {
			return errors.Join(err, ErrThreadReviewChanged)
		}
		return repo.refs.Update(threadStashRef, *top, head)
	}
	if head == nil || head.String() != self.Loss.Tip {
		return ErrThreadReviewChanged
	}
	// the restoration moved the ref and not its log
	whole := self.StashLog
	if !bytes.Equal(log, kept) {
		if whole, err = threadStashPushed(top, log, self.Loss.Tip, note); err != nil {
			return err
		}
	}
	return self.writeStash(repo, &threadStashChange{from: log, to: whole, prior: head, next: head})
}

// Moves the stash's ref and publishes its new log, the log's lock held as git holds it.
func (self *threadDropSnapshot) writeStash(repo *GitRepository, change *threadStashChange) error {
	if err := repo.fileSystem.MkdirAll(path.Dir(threadStashLogName), 0o755); err != nil {
		return err
	}
	lock, err := self.takeLock(repo, threadStashLockName)
	if err != nil {
		return err
	}
	defer lock.release()
	if head, log, err := readThreadStash(repo); err != nil || !gitOidEqual(head, change.prior) || !bytes.Equal(log, change.from) {
		return errors.Join(err, ErrThreadReviewChanged)
	}
	if !gitOidEqual(change.prior, change.next) {
		if change.next == nil {
			err = repo.refs.Delete(threadStashRef, change.prior)
		} else {
			err = repo.refs.Update(threadStashRef, *change.next, change.prior)
		}
		if err != nil {
			return err
		}
	}
	if len(change.to) == 0 {
		err = repo.fileSystem.Remove(threadStashLogName)
	} else {
		err = lock.write(threadStashLogName, change.to, 0o600)
	}
	if err != nil {
		return err
	}
	return lock.release()
}
