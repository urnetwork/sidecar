//go:build !ios_extension && !sidecar_http

// The worktree (DESIGN-COMPUTE §13.4's workspace, modes and collisions rows, §13.7; GIT-M13-01): the files a tree
// checks out, the index that records them, and what the file system they live on does with names, modes and links.
//
//	habits      probed once per worktree when it is made, never assumed from the OS (§13.4's trap), and kept in
//	            .git/ur/habits: whether the file system keeps an executable bit, makes symbolic links, folds case
//	            and folds Unicode normalization. Phones, the browser and Windows keep no executable bit this git reads
//	            and phones and the browser make no links, by leg; a desktop's file system answers for itself
//	modes       100644, 100755 and 120000 as git stores them; the executable bit read from the file system where it
//	            keeps one, else kept from the index, so a checkout never flips a mode; a gitlink (160000) kept in the
//	            index and checked out as an empty directory, never as content
//	links       a symbolic link is checked out as a link only when its target, resolved through the links the same
//	            checkout writes, stays inside the worktree and passes through no .git, within
//	            GitSettings.SymlinkHopCount links; else, and on a file system that makes none, as a small text file
//	            holding the target, which status reads back as the link (git's core.symlinks=false). Where the file
//	            system makes links, a file of any other content stands in the link's place and is a file
//	collisions  where two paths fold to one name on this file system, the first in index order is written, the other
//	            left unwritten with its entry marked (GitIndexEntry.Unwritten) and both named in the result; status
//	            takes the unwritten side's missing file as unchanged, never as deleted
//	safety      every path is held to gitCheckPath before anything is written, the whole checkout refused if one fails;
//	            every leading directory is read with Lstat and a link or a file there refuses the write, so nothing is
//	            ever written through a link; a blob is streamed to .git/ur/tmp, held to its oid, and only then renamed
//	            into place, so a corrupt or lazily fetched blob never lands unchecked
//	unchanged   a file is taken as unchanged by the index's stat values, never read, unless it is racy: its mtime not
//	            before the index's own, git's rule. A racy file is hashed, and one found changed is marked in the index
//	            the next command writes, as git marks it, since that index's time is past the file's
//	limits      GitSettings.FileCount entries and FileByteCount bytes a file, and how deep, how many and how large a
//	            tree's folders are (newGitTreeTally), checked before anything is written; the workspace's cap by the file
//	            system's budget (git_fs.go)
//
// Checkout makes the worktree and index match a tree, removing what the index held that the tree does not; it does
// not ask whether a file held changes first, which the porcelain's commands check before they call it (GIT-M13-05).
// Not safe for concurrent use: the index lock orders this git's commands and stock git's.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// The oid of no content, which a size of nothing in the index goes with.
var gitEmptyBlobOid = gitBlobOid(nil)

// The worktree's own files under .git.
const (
	gitUrDirectory     = ".git/ur"
	gitUrTempDirectory = ".git/ur/tmp"
	gitHabitsName      = ".git/ur/habits"
)

var (
	// The index lock another git holds.
	ErrGitIndexLocked = errors.New("git: .git/index.lock stands: another git is running in this worktree")
	// A write a link, a file or an unknown kind of file stands in the way of.
	ErrGitWorktreeBlocked = errors.New("git: something in the worktree stands where a checkout writes")
)

// What the worktree's file system does with names, modes and links: see the file header's habits row.
type GitWorktreeHabits struct {
	ExecBit           bool `json:"exec_bit"`
	Symlinks          bool `json:"symlinks"`
	CaseFold          bool `json:"case_fold"`
	NormalizationFold bool `json:"normalization_fold"`
}

// Whether this leg reads an executable bit and makes links at all: phones and the browser neither, Windows no
// executable bit (§13.4's modes row, §13.7).
func gitLegHabits() (bool, bool) {
	switch runtime.GOOS {
	case "android", "ios", "js":
		return false, false
	case "windows":
		return false, true
	}
	return true, true
}

// Probes the file system's habits in a scratch directory under .git/ur, removing what it made.
func gitProbeHabits(fileSystem GitFileSystem) (*GitWorktreeHabits, error) {
	probe := gitUrDirectory + "/probe-" + NewId().String()
	if err := fileSystem.MkdirAll(probe, 0o755); err != nil {
		return nil, err
	}
	defer func() {
		entries, _ := fileSystem.ReadDir(probe)
		for _, entry := range entries {
			fileSystem.Remove(probe + "/" + entry.Name())
		}
		fileSystem.Remove(probe)
	}()
	execBit, symlinks := gitLegHabits()
	habits := &GitWorktreeHabits{}
	if execBit {
		if err := gitWriteFile(fileSystem, probe+"/exec", nil, 0o644); err != nil {
			return nil, err
		}
		if fileSystem.Chmod(probe+"/exec", 0o755) == nil {
			if info, err := fileSystem.Lstat(probe + "/exec"); err == nil && info.Mode().Perm()&0o100 != 0 {
				habits.ExecBit = true
			}
		}
	}
	if symlinks && fileSystem.Symlink("target", probe+"/link") == nil {
		if info, err := fileSystem.Lstat(probe + "/link"); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			habits.Symlinks = true
		}
	}
	if err := gitWriteFile(fileSystem, probe+"/case-Ab", nil, 0o644); err != nil {
		return nil, err
	}
	if _, err := fileSystem.Lstat(probe + "/case-aB"); err == nil {
		habits.CaseFold = true
	}
	if err := gitWriteFile(fileSystem, probe+"/norm-é", nil, 0o644); err != nil {
		return nil, err
	}
	if _, err := fileSystem.Lstat(probe + "/norm-é"); err == nil {
		habits.NormalizationFold = true
	}
	return habits, nil
}

// The worktree on a file system.
type GitWorktree struct {
	fileSystem GitFileSystem
	settings   *GitSettings
	objects    *GitObjectStore
	habits     *GitWorktreeHabits
	// The worktrees whose files a checkout clones, nil for none (git_file_clone.go).
	clones *gitCloneSources
	// The index's file: git's own .git/index, or ur jj's record of a workspace's files (jj_snapshot.go).
	indexName string
}

// The worktree on fileSystem with its probed habits.
func newGitWorktree(fileSystem GitFileSystem, settings *GitSettings, objects *GitObjectStore, habits *GitWorktreeHabits) *GitWorktree {
	return &GitWorktree{fileSystem: fileSystem, settings: settings, objects: objects, habits: habits, indexName: gitIndexName}
}

// The name of the index's lock, git's index.lock beside it.
func (self *GitWorktree) indexLockName() string {
	return self.indexName + gitLockSuffix
}

// The habits the worktree was probed with.
func (self *GitWorktree) Habits() GitWorktreeHabits {
	return *self.habits
}

// The name a path takes on this file system, for comparing two paths: Unicode-normalized where it folds
// normalization, case-folded where it folds case.
func (self *GitWorktree) Fold(name string) string {
	if self.habits.NormalizationFold {
		name = norm.NFC.String(name)
	}
	if self.habits.CaseFold {
		name = cases.Fold().String(name)
	}
	return name
}

// The index as its file holds it, empty where none stands.
func (self *GitWorktree) ReadIndex() (*GitIndex, error) {
	content, err := gitReadFile(self.fileSystem, self.indexName, self.settings.IndexByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return &GitIndex{}, nil
	}
	if err != nil {
		return nil, err
	}
	index, err := GitIndexDecode(content, self.settings)
	if err != nil {
		return nil, err
	}
	for _, entry := range index.Entries {
		entry.carried = true
	}
	return index, nil
}

// The index's own time, its file's mtime, which a racy entry's stat is judged against; nil for none.
func (self *GitWorktree) indexTime() (*GitStatData, error) {
	info, err := self.fileSystem.Lstat(self.indexName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stat := gitStatDataOf(info)
	return &stat, nil
}

// Whether a file of stat may have changed since the index of indexTime took its stat values, under the same ones
// (git's is_racy_stat): its mtime is not before the index's. A nil indexTime makes every file so.
func gitRacyStat(stat *GitStatData, indexTime *GitStatData) bool {
	return indexTime == nil || indexTime.MtimeSeconds < stat.MtimeSeconds ||
		(indexTime.MtimeSeconds == stat.MtimeSeconds && indexTime.MtimeNanoseconds <= stat.MtimeNanoseconds)
}

// Keeps a racy change known once the index is written again, which moves the index's time past the file's (git's
// ce_smudge_racily_clean_entry): an entry index carries over whose file reads otherwise under the same stat values
// is given the size of no file, so every later look hashes it. The old index still stands.
func (self *GitWorktree) smudgeRacyEntries(index *GitIndex) error {
	indexTime, err := self.indexTime()
	if err != nil {
		return err
	}
	for i, entry := range index.Entries {
		if !entry.carried || entry.Stage != 0 || entry.Unwritten || entry.Mode == EvsGitModeGitlink || !gitRacyStat(&entry.Stat, indexTime) {
			continue
		}
		info, err := self.fileSystem.Lstat(entry.Path)
		if err != nil || gitStatDataOf(info) != entry.Stat {
			// gone, or its stat values tell of the change by themselves
			continue
		}
		// a file that does not read is not known to be unchanged
		if oid, err := self.HashFile(entry.Path, info); err == nil && oid == entry.Oid {
			continue
		}
		smudged := *entry
		smudged.Stat.Size = 0
		index.Entries[i] = &smudged
	}
	return nil
}

// The index's lock, held from before a command reads what it changes to after it writes the index.
type GitIndexLock struct {
	worktree *GitWorktree
	file     GitFile
	done     bool
}

// Takes the index's lock, made exclusively as git makes it: ErrGitIndexLocked when another git holds it.
func (self *GitWorktree) LockIndex() (*GitIndexLock, error) {
	file, err := self.fileSystem.Create(self.indexLockName(), 0o644, true)
	if errors.Is(err, fs.ErrExist) {
		return nil, ErrGitIndexLocked
	}
	if err != nil {
		return nil, err
	}
	return &GitIndexLock{worktree: self, file: file}, nil
}

// Writes index through the lock and renames it into place, releasing the lock.
func (self *GitIndexLock) Commit(index *GitIndex) error {
	if self.done {
		return fmt.Errorf("%w: a lock already released", ErrGitIndexInvalid)
	}
	self.done = true
	fileSystem := self.worktree.fileSystem
	encoded, err := func() ([]byte, error) {
		if err := self.worktree.smudgeRacyEntries(index); err != nil {
			return nil, err
		}
		return index.Encode()
	}()
	if err != nil {
		self.file.Close()
		fileSystem.Remove(self.worktree.indexLockName())
		return err
	}
	if _, err := self.file.Write(encoded); err != nil {
		self.file.Close()
		fileSystem.Remove(self.worktree.indexLockName())
		return err
	}
	if err := self.file.Close(); err != nil {
		fileSystem.Remove(self.worktree.indexLockName())
		return err
	}
	if err := fileSystem.Rename(self.worktree.indexLockName(), self.worktree.indexName); err != nil {
		fileSystem.Remove(self.worktree.indexLockName())
		return err
	}
	return nil
}

// Releases the lock with the index as it was; nothing after Commit.
func (self *GitIndexLock) Abandon() {
	if self.done {
		return
	}
	self.done = true
	self.file.Close()
	self.worktree.fileSystem.Remove(self.worktree.indexLockName())
}

// One collision a checkout met: the path it wrote and the path it left unwritten, which fold to one name here.
type GitCollision struct {
	Written   string
	Unwritten string
}

// What a checkout is asked to do.
type GitCheckoutArgs struct {
	// The tree to check out.
	Tree EvsGitOid
	// Writes only the paths under this prefix (`docs/`), the rest left unwritten and marked, as GIT-M13-02's sparse
	// checkout asks; "" for every path.
	SparsePrefix string
	// Paths whose files stay as they stand, whatever they hold, where the tree wants what the index holds there: a
	// change ur jj left out of the history on purpose (jj_snapshot.go).
	leave map[string]bool
}

// What a checkout did.
type GitCheckoutResult struct {
	// The index it wrote.
	Index *GitIndex
	// The folding collisions it met, each pair named.
	Collisions []GitCollision
	// The links checked out as text files: their targets leave the worktree or pass through .git, or this file system
	// makes no links.
	LinksAsText []string
	// The paths outside the sparse prefix it left unwritten.
	SparseCount int
	// The files it wrote or rewrote.
	WrittenCount int
}

// The tally of one walk of a tree by its paths, held to the settings: a refusal is ErrGitFileTooLarge.
func newGitTreeTally(settings *GitSettings) *evsGitTreeTally {
	return &evsGitTreeTally{refusal: ErrGitFileTooLarge, settings: &EvsGitTreeSettings{
		DepthCount: settings.TreeDepthCount, FileCount: settings.FileCount, FolderCount: settings.TreeFolderCount,
		PathByteCount: settings.IndexByteCount, OpenByteCount: settings.TreeOpenByteCount, ReadByteCount: settings.TreeReadByteCount,
	}}
}

// newGitTreeTally for a walk that reads each tree once, whatever number of paths lead to it, and may read the trees of a
// whole history: how deep it goes and what it holds open have a limit, and what it meets has none.
func newGitTreeOnceTally(settings *GitSettings) *evsGitTreeTally {
	return &evsGitTreeTally{refusal: ErrGitFileTooLarge, settings: &EvsGitTreeSettings{
		DepthCount: settings.TreeDepthCount, FileCount: math.MaxInt, FolderCount: math.MaxInt,
		PathByteCount: math.MaxInt64, OpenByteCount: settings.TreeOpenByteCount, ReadByteCount: math.MaxInt64,
	}}
}

// One file a tree holds.
type gitTreeFile struct {
	path string
	mode uint32
	oid  EvsGitOid
}

// Every file of a tree, in git's index order, refused past what the settings let a tree hold (newGitTreeTally).
func (self *GitWorktree) treeFiles(ctx context.Context, tree EvsGitOid) ([]gitTreeFile, error) {
	files := []gitTreeFile{}
	tally := newGitTreeTally(self.settings)
	read := func(oid EvsGitOid) ([]EvsGitRawEntry, error) { return self.objects.ReadTree(ctx, oid) }
	var walk func(prefix string, oid EvsGitOid) error
	walk = func(prefix string, oid EvsGitOid) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		sides, err := tally.openTrees(len(prefix), read, &oid)
		if err != nil {
			return err
		}
		defer tally.leave()
		for _, entry := range sides[0] {
			name := prefix + string(entry.Name)
			if entry.CanonMode == EvsGitModeDirectory {
				if err := walk(name+"/", entry.Oid); err != nil {
					return err
				}
				continue
			}
			if err := tally.file(len(name)); err != nil {
				return err
			}
			files = append(files, gitTreeFile{path: name, mode: gitIndexMode(entry.CanonMode), oid: entry.Oid})
		}
		return nil
	}
	if err := walk("", tree); err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a gitTreeFile, b gitTreeFile) int { return strings.Compare(a.path, b.path) })
	return files, nil
}

// Makes the worktree and index match args.Tree: see the file header. The caller holds the index lock and commits
// the result's index through it.
func (self *GitWorktree) Checkout(ctx context.Context, args *GitCheckoutArgs, held *GitIndex) (*GitCheckoutResult, error) {
	files, err := self.treeFiles(ctx, args.Tree)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		if err := gitCheckPath(file.path, file.mode); err != nil {
			return nil, err
		}
	}
	result := &GitCheckoutResult{Index: &GitIndex{}}

	// which paths the worktree writes: the first of each folded name, every path under the sparse prefix
	foldedFiles := map[string]string{}
	foldedDirectories := map[string]string{}
	unwritten := map[string]bool{}
	for _, file := range files {
		if args.SparsePrefix != "" && !strings.HasPrefix(file.path, args.SparsePrefix) {
			unwritten[file.path] = true
			result.SparseCount += 1
			continue
		}
		key := self.Fold(file.path)
		collidesWith := foldedFiles[key]
		if collidesWith == "" {
			collidesWith = foldedDirectories[key]
		}
		// a directory this path needs that folds to a file written already
		for directory := path.Dir(file.path); collidesWith == "" && directory != "."; directory = path.Dir(directory) {
			collidesWith = foldedFiles[self.Fold(directory)]
		}
		if collidesWith != "" {
			unwritten[file.path] = true
			result.Collisions = append(result.Collisions, GitCollision{Written: collidesWith, Unwritten: file.path})
			continue
		}
		foldedFiles[key] = file.path
		for directory := path.Dir(file.path); directory != "."; directory = path.Dir(directory) {
			if _, ok := foldedDirectories[self.Fold(directory)]; !ok {
				foldedDirectories[self.Fold(directory)] = file.path
			}
		}
	}

	// which links are written as links: those resolving inside through the links written, to a fixed point
	links, err := self.linkTargets(ctx, files, unwritten)
	if err != nil {
		return nil, err
	}
	asLinks := map[string]string{}
	if self.habits.Symlinks {
		for linkPath, target := range links {
			asLinks[linkPath] = target
		}
		for {
			escaping := []string{}
			for linkPath, target := range asLinks {
				if !self.linkStaysInside(linkPath, target, asLinks) {
					escaping = append(escaping, linkPath)
				}
			}
			if len(escaping) == 0 {
				break
			}
			for _, linkPath := range escaping {
				delete(asLinks, linkPath)
			}
		}
	}
	for linkPath := range links {
		if _, ok := asLinks[linkPath]; !ok {
			result.LinksAsText = append(result.LinksAsText, linkPath)
		}
	}
	slices.Sort(result.LinksAsText)

	// what is held already, unchanged, need not be written again
	heldByPath := map[string]*GitIndexEntry{}
	if held != nil {
		for _, entry := range held.Entries {
			if entry.Stage == 0 {
				heldByPath[entry.Path] = entry
			}
		}
	}
	wanted := map[string]gitTreeFile{}
	for _, file := range files {
		wanted[file.path] = file
	}
	kept, err := self.keptEntries(ctx, files, unwritten, held, heldByPath)
	if err != nil {
		return nil, err
	}
	for path := range args.leave {
		if entry, file := heldByPath[path], wanted[path]; entry != nil && !unwritten[path] && entry.Oid == file.oid && entry.Mode == file.mode {
			kept[path] = entry
		}
	}

	// the blobs the written files need, fetched at once where they are promised (GIT-M13-02)
	needed := []EvsGitOid{}
	for _, file := range files {
		if !unwritten[file.path] && kept[file.path] == nil && file.mode != EvsGitModeGitlink {
			needed = append(needed, file.oid)
		}
	}
	if err := self.objects.FetchPromised(ctx, needed); err != nil {
		return nil, err
	}
	for _, file := range files {
		if unwritten[file.path] || kept[file.path] != nil || file.mode == EvsGitModeGitlink || file.mode == EvsGitModeSymlink {
			continue
		}
		if err := self.checkBlobSize(ctx, file.oid); err != nil {
			return nil, err
		}
	}

	// the worktree's first byte: the run is tainted already where the fetch asked it (GIT-M13-02's barrier)
	testHookBarrier("git.worktree_write", "")

	// what the index held that the tree does not, holds as another kind or now leaves unwritten is removed first; a
	// link is always written again, since whether it is a link may change; an unwritten entry has no file of its own
	if held != nil {
		for _, entry := range held.Entries {
			if entry.Unwritten {
				continue
			}
			if file, ok := wanted[entry.Path]; ok && !unwritten[entry.Path] && gitStandsFor(entry, file) {
				continue
			}
			if err := self.removeHeld(entry); err != nil {
				return nil, err
			}
		}
	}

	written := map[string]*GitIndexEntry{}
	// files and gitlinks first, in index order; links last, once every directory they might name stands
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if unwritten[file.path] || file.mode == EvsGitModeSymlink {
			continue
		}
		if entry := kept[file.path]; entry != nil {
			written[file.path] = entry
			continue
		}
		entry, err := self.writeFile(ctx, file)
		if err != nil {
			return nil, err
		}
		written[file.path] = entry
		result.WrittenCount += 1
	}
	for _, file := range files {
		if unwritten[file.path] || file.mode != EvsGitModeSymlink {
			continue
		}
		if entry := kept[file.path]; entry != nil {
			written[file.path] = entry
			continue
		}
		target, asLink := asLinks[file.path]
		if !asLink {
			target = links[file.path]
		}
		entry, err := self.writeLink(file, target, asLink)
		if err != nil {
			return nil, err
		}
		written[file.path] = entry
		result.WrittenCount += 1
	}
	for _, file := range files {
		entry := written[file.path]
		if entry == nil {
			entry = &GitIndexEntry{Path: file.path, Mode: file.mode, Oid: file.oid, Unwritten: true}
		}
		result.Index.Entries = append(result.Index.Entries, entry)
	}
	return result, nil
}

// Whether the file entry put in the worktree is written over by the tree's file, never removed first: one of its kind,
// and no link, which is always made anew, since whether it is one may change.
func gitStandsFor(entry *GitIndexEntry, file gitTreeFile) bool {
	return gitFileKind(file.mode) == gitFileKind(entry.Mode) && file.mode != EvsGitModeSymlink
}

// The entries of the files a checkout leaves as they stand, by path: held as the tree holds them and unchanged by the
// index's own time, so they are neither read nor their blobs opened. It is asked before the checkout removes
// anything, so a file that goes with a removed one is not among them: one whose name folds to it here.
func (self *GitWorktree) keptEntries(ctx context.Context, files []gitTreeFile, unwritten map[string]bool, held *GitIndex, heldByPath map[string]*GitIndexEntry) (map[string]*GitIndexEntry, error) {
	kept := map[string]*GitIndexEntry{}
	if held == nil {
		return kept, nil
	}
	indexTime, err := self.indexTime()
	if err != nil {
		return nil, err
	}
	fileOf := map[string]gitTreeFile{}
	for _, file := range files {
		if !unwritten[file.path] {
			fileOf[file.path] = file
		}
	}
	removed := map[string]bool{}
	for _, entry := range held.Entries {
		if file, ok := fileOf[entry.Path]; !entry.Unwritten && (!ok || !gitStandsFor(entry, file)) {
			removed[self.Fold(entry.Path)] = true
		}
	}
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry := heldByPath[file.path]
		if unwritten[file.path] || file.mode == EvsGitModeSymlink || entry == nil || entry.Unwritten ||
			entry.Mode != file.mode || entry.Oid != file.oid || removed[self.Fold(file.path)] {
			continue
		}
		// a file that does not read is written again
		state, hashed, err := self.entryState(entry, indexTime)
		if err != nil || state != GitEntryUnchanged {
			continue
		}
		if hashed != nil {
			// its content was read just now, so its stat values are as good as a written file's
			entry = &GitIndexEntry{Path: entry.Path, Mode: entry.Mode, Oid: entry.Oid, Stat: *hashed}
		}
		kept[file.path] = entry
	}
	return kept, nil
}

// A mode's kind as the worktree holds it: a file, a link or a gitlink's directory.
func gitFileKind(mode uint32) uint32 {
	switch mode {
	case EvsGitModeSymlink, EvsGitModeGitlink:
		return mode
	}
	return EvsGitModeFile
}

// Refuses a blob past FileByteCount before anything is written.
func (self *GitWorktree) checkBlobSize(ctx context.Context, oid EvsGitOid) error {
	kind, size, reader, err := self.objects.OpenGitObject(ctx, oid)
	if err != nil {
		return err
	}
	reader.Close()
	if kind != evsGitBlobKind {
		return fmt.Errorf("%w: a %s where a blob was named", ErrEvsGitObjectInvalid, kind)
	}
	if self.settings.FileByteCount < size {
		return fmt.Errorf("%w: a file of %d bytes, past %d", ErrGitFileTooLarge, size, self.settings.FileByteCount)
	}
	return nil
}

// Each link's target, read from its blob, for the links the checkout writes.
func (self *GitWorktree) linkTargets(ctx context.Context, files []gitTreeFile, unwritten map[string]bool) (map[string]string, error) {
	links := map[string]string{}
	for _, file := range files {
		if unwritten[file.path] || file.mode != EvsGitModeSymlink {
			continue
		}
		if err := self.objects.FetchPromised(ctx, []EvsGitOid{file.oid}); err != nil {
			return nil, err
		}
		kind, content, err := self.objects.ReadGitObject(ctx, file.oid)
		if err != nil {
			return nil, err
		}
		if kind != evsGitBlobKind {
			return nil, fmt.Errorf("%w: a link that is no blob", ErrEvsGitObjectInvalid)
		}
		links[file.path] = string(content)
	}
	return links, nil
}

// Whether a link at linkPath holding target resolves inside the worktree through the links in links, passing through
// no .git and following at most SymlinkHopCount links (see the file header's links row).
func (self *GitWorktree) linkStaysInside(linkPath string, target string, links map[string]string) bool {
	if target == "" || strings.HasPrefix(target, "/") || strings.ContainsAny(target, "\\\x00") || gitDrivePrefix(target) {
		return false
	}
	resolved := []string{}
	if directory := path.Dir(linkPath); directory != "." {
		resolved = strings.Split(directory, "/")
	}
	pending := strings.Split(target, "/")
	hops := 0
	for 0 < len(pending) {
		name := pending[0]
		pending = pending[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			if len(resolved) == 0 {
				return false
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}
		if gitDotGitName(name) {
			return false
		}
		candidate := strings.Join(append(slices.Clone(resolved), name), "/")
		if next, ok := links[candidate]; ok {
			hops += 1
			if self.settings.SymlinkHopCount < hops || next == "" || strings.HasPrefix(next, "/") ||
				strings.ContainsAny(next, "\\\x00") || gitDrivePrefix(next) {
				return false
			}
			pending = append(strings.Split(next, "/"), pending...)
			continue
		}
		resolved = append(resolved, name)
	}
	return true
}

// Makes each leading directory of name, reading each with Lstat: a link or a file there refuses the write.
func (self *GitWorktree) ensureDirectories(name string) error {
	directory := path.Dir(name)
	if directory == "." {
		return nil
	}
	at := ""
	for _, component := range strings.Split(directory, "/") {
		if at == "" {
			at = component
		} else {
			at += "/" + component
		}
		info, err := self.fileSystem.Lstat(at)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := self.fileSystem.MkdirAll(at, 0o755); err != nil {
				return err
			}
		case err != nil:
			return err
		case info.Mode()&fs.ModeSymlink != 0:
			return &GitPathError{Path: name, Rule: "a path through a symbolic link"}
		case !info.IsDir():
			return fmt.Errorf("%w: a file stands where a directory goes", ErrGitWorktreeBlocked)
		}
	}
	return nil
}

// Clears name for a write: a file or link there is removed (never followed); a directory refuses.
func (self *GitWorktree) clear(name string) error {
	info, err := self.fileSystem.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%w: a directory stands where a file goes", ErrGitWorktreeBlocked)
	}
	return self.fileSystem.Remove(name)
}

// Writes one file or gitlink: a blob streamed to .git/ur/tmp, held to its oid, then renamed into place; a gitlink an
// empty directory. Answers its index entry with the stat values written.
func (self *GitWorktree) writeFile(ctx context.Context, file gitTreeFile) (*GitIndexEntry, error) {
	if err := self.ensureDirectories(file.path); err != nil {
		return nil, err
	}
	entry := &GitIndexEntry{Path: file.path, Mode: file.mode, Oid: file.oid}
	if file.mode == EvsGitModeGitlink {
		info, err := self.fileSystem.Lstat(file.path)
		if err == nil && !info.IsDir() {
			if err := self.clear(file.path); err != nil {
				return nil, err
			}
		}
		if err := self.fileSystem.MkdirAll(file.path, 0o755); err != nil {
			return nil, err
		}
		return entry, nil
	}
	kind, size, reader, err := self.objects.OpenGitObject(ctx, file.oid)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	if kind != evsGitBlobKind {
		return nil, fmt.Errorf("%w: a %s where a blob was named", ErrEvsGitObjectInvalid, kind)
	}
	if self.settings.FileByteCount < size {
		return nil, fmt.Errorf("%w: a file of %d bytes, past %d", ErrGitFileTooLarge, size, self.settings.FileByteCount)
	}
	perm := fs.FileMode(0o644)
	if file.mode == EvsGitModeExecutable {
		perm = 0o755
	}
	if err := self.fileSystem.MkdirAll(gitUrTempDirectory, 0o755); err != nil {
		return nil, err
	}
	temp, cloned := gitUrTempDirectory+"/tmp-"+NewId().String(), false
	if self.clones != nil {
		if cloned, err = self.clones.clone(self.fileSystem, temp, file.path, perm, file.oid, size); err != nil {
			return nil, err
		}
	}
	var out GitFile
	if !cloned {
		if temp, out, err = gitCreateTemp(self.fileSystem, gitUrTempDirectory, perm); err != nil {
			return nil, err
		}
	}
	landed := false
	defer func() {
		if !landed {
			self.fileSystem.Remove(temp)
		}
	}()
	if !cloned {
		// the reader holds the content to its oid at its end, before the rename below
		if _, err := io.Copy(out, reader); err != nil {
			out.Close()
			return nil, err
		}
		if err := out.Close(); err != nil {
			return nil, err
		}
	}
	if perm&0o100 != 0 && self.habits.ExecBit {
		if err := self.fileSystem.Chmod(temp, perm); err != nil {
			return nil, err
		}
	}
	if err := self.clear(file.path); err != nil {
		return nil, err
	}
	if err := self.fileSystem.Rename(temp, file.path); err != nil {
		return nil, err
	}
	landed = true
	info, err := self.fileSystem.Lstat(file.path)
	if err != nil {
		return nil, err
	}
	entry.Stat = gitStatDataOf(info)
	return entry, nil
}

// Writes one link: as a link holding target, or as a text file holding it.
func (self *GitWorktree) writeLink(file gitTreeFile, target string, asLink bool) (*GitIndexEntry, error) {
	if err := self.ensureDirectories(file.path); err != nil {
		return nil, err
	}
	if err := self.clear(file.path); err != nil {
		return nil, err
	}
	if asLink {
		if err := self.fileSystem.Symlink(target, file.path); err != nil {
			return nil, err
		}
	} else if err := gitWriteFile(self.fileSystem, file.path, []byte(target), 0o644); err != nil {
		return nil, err
	}
	info, err := self.fileSystem.Lstat(file.path)
	if err != nil {
		return nil, err
	}
	return &GitIndexEntry{Path: file.path, Mode: file.mode, Oid: file.oid, Stat: gitStatDataOf(info)}, nil
}

// Whether a link stands where a leading directory of name goes, so what name reads as is not the worktree's file.
func (self *GitWorktree) underLink(name string) bool {
	for at := path.Dir(name); at != "."; at = path.Dir(at) {
		if info, err := self.fileSystem.Lstat(at); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// Removes what an index entry put in the worktree, a gitlink's directory only when empty, then the directories it
// leaves empty, as git does; nothing through a link.
func (self *GitWorktree) removeHeld(entry *GitIndexEntry) error {
	if self.underLink(entry.Path) {
		return nil
	}
	info, err := self.fileSystem.Lstat(entry.Path)
	if gitNothingStands(err) {
		self.pruneDirectories(path.Dir(entry.Path))
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsDir() && entry.Mode != EvsGitModeGitlink {
		return nil
	}
	if err := self.fileSystem.Remove(entry.Path); err != nil && !info.IsDir() {
		return err
	}
	self.pruneDirectories(path.Dir(entry.Path))
	return nil
}

// Removes directory and its parents while they are empty.
func (self *GitWorktree) pruneDirectories(directory string) {
	for directory != "." && directory != "" {
		entries, err := self.fileSystem.ReadDir(directory)
		if err != nil || 0 < len(entries) {
			return
		}
		if self.fileSystem.Remove(directory) != nil {
			return
		}
		directory = path.Dir(directory)
	}
}

// How a worktree file stands against its index entry.
type GitEntryState int

const (
	GitEntryUnchanged GitEntryState = iota
	GitEntryModified
	GitEntryDeleted
	// A file where a link stood, a link where a file stood, or a directory where either stood.
	GitEntryTypeChanged
)

// The mode the worktree gives a file it holds, by the file header's modes row: a link 120000, a gitlink's directory
// 160000, a regular file 100755 or 100644 by its executable bit where the file system keeps one, else by the held
// entry's; a regular file where the entry holds a link checked out as text stays 120000 (linkAsText).
func (self *GitWorktree) FileMode(info fs.FileInfo, held *GitIndexEntry) uint32 {
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return EvsGitModeSymlink
	case info.IsDir():
		return EvsGitModeGitlink
	case held != nil && held.Mode == EvsGitModeSymlink && self.linkAsText(info, held):
		return EvsGitModeSymlink
	case self.habits.ExecBit:
		if info.Mode().Perm()&0o100 != 0 {
			return EvsGitModeExecutable
		}
		return EvsGitModeFile
	case held != nil && held.Mode == EvsGitModeExecutable:
		return EvsGitModeExecutable
	}
	return EvsGitModeFile
}

// Whether the regular file at held's path is the link held names, as a checkout writes it in text: always on a file
// system that makes no links, else while it holds the target. Any other content is a file put in the link's place.
func (self *GitWorktree) linkAsText(info fs.FileInfo, held *GitIndexEntry) bool {
	if !self.habits.Symlinks {
		return true
	}
	oid, err := self.HashFile(held.Path, info)
	return err == nil && oid == held.Oid
}

// The blob oid of a worktree file: a link's target, a text-file link's or a regular file's content, held to
// FileByteCount.
func (self *GitWorktree) HashFile(name string, info fs.FileInfo) (EvsGitOid, error) {
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := self.fileSystem.Readlink(name)
		if err != nil {
			return EvsGitOid{}, err
		}
		return gitBlobOid([]byte(target)), nil
	}
	if !info.Mode().IsRegular() {
		return EvsGitOid{}, fmt.Errorf("%w: neither a file nor a link", ErrGitWorktreeBlocked)
	}
	if self.settings.FileByteCount < info.Size() {
		return EvsGitOid{}, fmt.Errorf("%w: a file of %d bytes, past %d", ErrGitFileTooLarge, info.Size(), self.settings.FileByteCount)
	}
	file, err := self.fileSystem.Open(name)
	if err != nil {
		return EvsGitOid{}, err
	}
	defer file.Close()
	return EvsGitBlobOid(io.LimitReader(file, info.Size()), info.Size())
}

// How a stage-0 entry's file stands in the worktree: the stat values compared first, the content hashed where they
// differ or the entry is racy (its mtime not before indexTime, nil for every entry racy). An unwritten entry's missing
// file is unchanged, never deleted (§13.4's collisions row, GIT-M13-02's sparse checkout).
func (self *GitWorktree) EntryState(ctx context.Context, entry *GitIndexEntry, indexTime *GitStatData) (GitEntryState, error) {
	state, _, err := self.entryState(entry, indexTime)
	return state, err
}

// EntryState for what takes the worktree's changes in (add, commit -a, diff, status and jj's snapshot): a directory put in
// a tracked file's place is the file's removal, and what it holds is untracked, as stock git has it. A checkout and a merge
// ask EntryState itself, since something stands there that they must not write over.
func (self *GitWorktree) changeState(ctx context.Context, entry *GitIndexEntry, indexTime *GitStatData) (GitEntryState, error) {
	state, err := self.EntryState(ctx, entry, indexTime)
	if err == nil && state == GitEntryTypeChanged && self.directoryStands(entry.Path) {
		return GitEntryDeleted, nil
	}
	return state, err
}

// Whether a directory stands at name.
func (self *GitWorktree) directoryStands(name string) bool {
	info, err := self.fileSystem.Lstat(name)
	return err == nil && info.IsDir()
}

// EntryState with the stat values the file had before its content was hashed, nil where it was not hashed.
func (self *GitWorktree) entryState(entry *GitIndexEntry, indexTime *GitStatData) (GitEntryState, *GitStatData, error) {
	info, err := self.fileSystem.Lstat(entry.Path)
	if gitNothingStands(err) {
		if entry.Unwritten {
			return GitEntryUnchanged, nil, nil
		}
		return GitEntryDeleted, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	if entry.Unwritten {
		// what stands there is another path's file where this one folds to it, so not this entry's
		spelled, err := self.spelledExactly(entry.Path)
		if err != nil {
			return 0, nil, err
		}
		if !spelled {
			return GitEntryUnchanged, nil, nil
		}
	}
	if self.underLink(entry.Path) {
		return GitEntryDeleted, nil, nil
	}
	mode := self.FileMode(info, entry)
	if gitFileKind(mode) != gitFileKind(entry.Mode) {
		return GitEntryTypeChanged, nil, nil
	}
	if entry.Mode == EvsGitModeGitlink {
		return GitEntryUnchanged, nil, nil
	}
	if mode != entry.Mode {
		return GitEntryModified, nil, nil
	}
	// a size of nothing on content that is something is a racy change's mark (smudgeRacyEntries)
	smudged := entry.Stat.Size == 0 && entry.Oid != gitEmptyBlobOid
	stat := gitStatDataOf(info)
	if stat == entry.Stat && !smudged && !gitRacyStat(&stat, indexTime) {
		return GitEntryUnchanged, nil, nil
	}
	oid, err := self.HashFile(entry.Path, info)
	if err != nil {
		return 0, nil, err
	}
	if oid != entry.Oid {
		return GitEntryModified, &stat, nil
	}
	return GitEntryUnchanged, &stat, nil
}

// Whether err, of a look at a tracked path, says that nothing stands there: beneath a file put in its folder's place too,
// for which Unix has an error of its own.
func gitNothingStands(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// Whether every component of name stands in its directory spelled exactly so, byte for byte, as a directory listing
// shows names: false where a folding file system finds it only by another spelling.
func (self *GitWorktree) spelledExactly(name string) (bool, error) {
	directory := "."
	for _, component := range strings.Split(name, "/") {
		entries, err := self.fileSystem.ReadDir(directory)
		if err != nil {
			return false, err
		}
		if !slices.ContainsFunc(entries, func(entry fs.DirEntry) bool { return entry.Name() == component }) {
			return false, nil
		}
		if directory == "." {
			directory = component
		} else {
			directory += "/" + component
		}
	}
	return true, nil
}

// One file or directory a walk of the worktree met.
type GitWorktreeFile struct {
	Path string
	Info fs.FileInfo
	// Excluded by the ignore rules; a directory so excluded is not walked into.
	Ignored bool
}

// Visits every file and link of the worktree below directory ("" for all), sorted by path, with whether the ignore
// rules exclude it; .git, in any spelling, is never entered, and an excluded directory is visited once, not walked.
func (self *GitWorktree) Walk(directory string, ignore *GitIgnore, visit func(*GitWorktreeFile) error) error {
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
		info, err := self.fileSystem.Lstat(child)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		ignored := false
		if ignore != nil {
			if ignored, err = ignore.Ignored(child, info.IsDir()); err != nil {
				return err
			}
		}
		if info.IsDir() && !ignored {
			if err := self.Walk(child, ignore, visit); err != nil {
				return err
			}
			continue
		}
		if err := visit(&GitWorktreeFile{Path: child, Info: info, Ignored: ignored}); err != nil {
			return err
		}
	}
	return nil
}

// Reads the habits .git/ur/habits keeps, nil where none stands.
func gitReadHabits(fileSystem GitFileSystem, settings *GitSettings) (*GitWorktreeHabits, error) {
	content, err := gitReadFile(fileSystem, gitHabitsName, settings.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	habits := &GitWorktreeHabits{}
	if err := json.Unmarshal(content, habits); err != nil {
		return nil, fmt.Errorf("%w: .git/ur/habits does not read", ErrGitIndexInvalid)
	}
	return habits, nil
}

// Keeps habits in .git/ur/habits.
func gitWriteHabits(fileSystem GitFileSystem, habits *GitWorktreeHabits) error {
	content, err := json.Marshal(habits)
	if err != nil {
		return err
	}
	return gitWriteFileAtomic(fileSystem, gitUrDirectory, gitHabitsName, content, 0o644, false)
}

// The marker a worktree carries once a fetch into it met an untrusted push.
const gitUntrustedName = ".git/ur/untrusted"

// Whether a fetch into the worktree met an untrusted push.
func gitWorktreeUntrusted(fileSystem GitFileSystem) bool {
	_, err := fileSystem.Lstat(gitUntrustedName)
	return err == nil
}

// Marks the worktree as holding what an untrusted push brought.
func gitMarkUntrusted(fileSystem GitFileSystem) error {
	if err := fileSystem.MkdirAll(gitUrDirectory, 0o755); err != nil {
		return err
	}
	return gitWriteFileAtomic(fileSystem, gitUrDirectory, gitUntrustedName, []byte("untrusted\n"), 0o644, true)
}
