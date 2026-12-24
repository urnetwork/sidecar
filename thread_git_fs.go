//go:build !ios_extension && !sidecar_http

// The scanner's view of a repository the person keeps (DESIGN-COMPUTE §36.8's scanner): git's own files read with the
// bundled git, read-only, starting no process and running nothing a repository's config names.
//
//	read-only  every write the GitFileSystem interface offers is refused with ErrThreadScanReadOnly, so the bundled
//	           git's code the scan reuses (refs, objects, the index, status) cannot change a byte of the person's
//	           repository, and a reader that would write fails the scan, which files the repository unverified
//	layout     the worktree's files at its root; `.git/<name>` from the worktree's own git directory for HEAD, the
//	           index and the other per-worktree files, and from the common directory for refs, packed-refs, objects,
//	           config, info, logs and worktrees, as git's path.c splits them, so a linked worktree (`.git` a file
//	           naming its gitdir, which names its commondir) reads as a whole repository
//	walls      each of the three is an os.Root: no name escapes it by `..` or a link
//	special    only a regular file opens: a FIFO, socket or device in a worktree is never opened, so the scan never
//	           blocks on one
//	packs      git's packs are read through the reader the device's store uses (git_pack_read.go), within
//	           ThreadScanSettings' bounds, and served as the loose object git would have written, so the object
//	           store checks its oid as it checks any (an object store's read is its check)
//	borrowed   objects/info/alternates is followed as git follows it, for the objects this repository's own refs lead
//	           to: a worktree `ur git` made keeps its pushed history in the device's store (git_borrow.go)
//
// Not safe for concurrent use: one scan reads one repository at a time (§36.8's when).

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

var (
	// The scan never writes to a repository it reads.
	ErrThreadScanReadOnly = fmt.Errorf("%w: the scan reads repositories, never writes them", fs.ErrPermission)
	// A pack or its index the scan cannot read: the repository is filed unverified.
	ErrThreadScanPack = errors.New("git pack unreadable")
)

// git's common directory names (path.c's common_list): every other name under .git is the worktree's own.
var threadGitCommonNames = []string{
	"branches", "common", "config", "hooks", "info", "logs", "lost-found", "objects", "packed-refs", "refs", "remotes",
	"shallow", "worktrees",
}

// Names under a common name that are the worktree's own after all (path.c's exceptions).
var threadGitWorktreeExceptions = []string{"logs/HEAD", "refs/bisect", "refs/worktree", "refs/rewritten", "info/sparse-checkout"}

// A read-only GitFileSystem over a repository the person keeps.
type threadGitFileSystem struct {
	worktreePath string
	gitDirPath   string
	commonPath   string
	worktree     *os.Root
	gitDir       *os.Root
	common       *os.Root
	settings     *ThreadScanSettings

	// Verified objects from an EVS read, discarded with this scan.
	replay map[EvsGitOid]*gitPackedObject
	// The repository's packs and those of the object directories it borrows (objects/info/alternates), read at the
	// first object that is not loose.
	packs      *gitPackSet
	packsRead  bool
	alternates []*os.Root
	// the views of the repository's linked worktrees a scan opened, closed with this one
	linked []*threadGitFileSystem
}

// The files of the worktree at worktreePath with nothing opened yet.
func newThreadGitFileSystem(worktreePath string, settings *ThreadScanSettings) *threadGitFileSystem {
	self := &threadGitFileSystem{worktreePath: worktreePath, settings: settings}
	self.packs = newGitPackSet(gitPackLimits{
		chainCount: settings.DeltaChainCount, cacheByteCount: settings.PackCacheByteCount, indexCacheByteCount: settings.PackCacheByteCount,
		objectByteCount: max(settings.Git.FileByteCount, int64(settings.Git.ObjectByteCount)),
	})
	self.packs.base = self.looseObject
	return self
}

// Opens the repository whose worktree is at worktreePath: its `.git` a directory, or a file naming its gitdir.
func openThreadGitFileSystem(worktreePath string, settings *ThreadScanSettings) (*threadGitFileSystem, error) {
	worktreePath = filepath.Clean(worktreePath)
	worktree, err := os.OpenRoot(worktreePath)
	if err != nil {
		return nil, err
	}
	self := newThreadGitFileSystem(worktreePath, settings)
	self.worktree = worktree
	gitDirPath, err := threadGitDirOf(worktree, worktreePath, settings)
	if err != nil {
		self.Close()
		return nil, err
	}
	self.gitDirPath = gitDirPath
	if self.gitDir, err = threadOpenFolder(gitDirPath); err != nil {
		self.Close()
		return nil, err
	}
	self.commonPath = gitDirPath
	content, err := threadReadSmall(self.gitDir, "commondir", settings.GitDirFileByteCount)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		self.Close()
		return nil, err
	default:
		common := strings.TrimSpace(string(content))
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitDirPath, common)
		}
		self.commonPath = filepath.Clean(common)
	}
	if self.common, err = threadOpenFolder(self.commonPath); err != nil {
		self.Close()
		return nil, err
	}
	return self, nil
}

// Opens the folder at path, which a repository's own files may name. os.OpenRoot alone waits on a pipe there.
func threadOpenFolder(path string) (*os.Root, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: path, Err: syscall.ENOTDIR}
	}
	return os.OpenRoot(path)
}

// Opens a folder of files over the git directory at gitDirPath that holds their commits, as a jj workspace is
// (thread_jj.go). One that names a common directory elsewhere is refused.
func openThreadGitFileSystemOver(worktreePath string, gitDirPath string, settings *ThreadScanSettings) (*threadGitFileSystem, error) {
	self := newThreadGitFileSystem(filepath.Clean(worktreePath), settings)
	self.gitDirPath, self.commonPath = gitDirPath, gitDirPath
	var err error
	for _, opened := range []struct {
		root **os.Root
		path string
	}{{root: &self.worktree, path: self.worktreePath}, {root: &self.gitDir, path: gitDirPath}, {root: &self.common, path: gitDirPath}} {
		if *opened.root, err = threadOpenFolder(opened.path); err != nil {
			self.Close()
			return nil, err
		}
	}
	if _, err := self.gitDir.Lstat("commondir"); !errors.Is(err, fs.ErrNotExist) {
		self.Close()
		return nil, errors.Join(fmt.Errorf("%w: a git directory over another", ErrGitNoRepository), err)
	}
	return self, nil
}

// The git directory of the worktree at worktreePath: `.git` itself, or the directory a `.git` file names.
func threadGitDirOf(worktree *os.Root, worktreePath string, settings *ThreadScanSettings) (string, error) {
	info, err := worktree.Lstat(".git")
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return filepath.Join(worktreePath, ".git"), nil
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: .git is neither a directory nor a file", ErrGitNoRepository)
	}
	content, err := threadReadSmall(worktree, ".git", settings.GitDirFileByteCount)
	if err != nil {
		return "", err
	}
	named, found := strings.CutPrefix(strings.TrimSpace(string(content)), "gitdir:")
	if !found {
		return "", fmt.Errorf("%w: a .git file that names no gitdir", ErrGitNoRepository)
	}
	named = strings.TrimSpace(named)
	if !filepath.IsAbs(named) {
		named = filepath.Join(worktreePath, named)
	}
	return filepath.Clean(named), nil
}

// Opens name of root to read, a file or a directory, without waiting for the other end of a pipe that stands there.
func threadOpen(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, gitCloneOpenFlags, 0)
}

// A small regular file's bytes, refused past limit.
func threadReadSmall(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", fs.ErrInvalid, name)
	}
	if limit < info.Size() {
		return nil, fmt.Errorf("%w: %s of %d bytes, past %d", ErrGitFileTooLarge, name, info.Size(), limit)
	}
	file, err := threadOpen(root, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, limit+1))
}

// Closes what the scan held open.
func (self *threadGitFileSystem) Close() error {
	for _, linked := range self.linked {
		linked.Close()
	}
	self.linked = nil
	self.packs.Close()
	for _, root := range append([]*os.Root{self.worktree, self.gitDir, self.common}, self.alternates...) {
		if root != nil {
			root.Close()
		}
	}
	return nil
}

// The root and the name within it that a GitFileSystem name reads from.
func (self *threadGitFileSystem) resolve(name string) (*os.Root, string, error) {
	name = path.Clean(name)
	if name == "" || strings.HasPrefix(name, "/") || name == ".." || strings.HasPrefix(name, "../") {
		return nil, "", fmt.Errorf("%w: %q", fs.ErrInvalid, name)
	}
	rest, found := strings.CutPrefix(name, ".git/")
	if !found {
		return self.worktree, name, nil
	}
	first, _, _ := strings.Cut(rest, "/")
	if slices.Contains(threadGitCommonNames, first) {
		for _, exception := range threadGitWorktreeExceptions {
			if rest == exception || strings.HasPrefix(rest, exception+"/") {
				return self.gitDir, rest, nil
			}
		}
		return self.common, rest, nil
	}
	return self.gitDir, rest, nil
}

// Stats name without following a final link, inside its wall.
func (self *threadGitFileSystem) Lstat(name string) (fs.FileInfo, error) {
	root, within, err := self.resolve(name)
	if err != nil {
		return nil, err
	}
	return root.Lstat(within)
}

// Opens name for reading; a loose object path the repository holds only packed reads as that object, inflated from its
// pack and deflated again, so the stock reader checks its id as it would a loose one.
func (self *threadGitFileSystem) Open(name string) (io.ReadCloser, error) {
	root, within, err := self.resolve(name)
	if err != nil {
		return nil, err
	}
	info, err := root.Lstat(within)
	if errors.Is(err, fs.ErrNotExist) && root == self.common {
		if oid, ok := threadLooseObjectOid(within); ok {
			return self.openElsewhere(oid)
		}
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", fs.ErrInvalid, name)
	}
	return threadOpen(root, within)
}

// Lists name, inside its wall.
func (self *threadGitFileSystem) ReadDir(name string) ([]fs.DirEntry, error) {
	root, within, err := self.resolve(name)
	if err != nil {
		return nil, err
	}
	directory, err := threadOpen(root, within)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a fs.DirEntry, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

// Reads the link at name, inside its wall.
func (self *threadGitFileSystem) Readlink(name string) (string, error) {
	root, within, err := self.resolve(name)
	if err != nil {
		return "", err
	}
	return root.Readlink(within)
}

// Refuses: the scan never writes.
func (self *threadGitFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	return nil, ErrThreadScanReadOnly
}

// Refuses: the scan never writes.
func (self *threadGitFileSystem) Rename(oldName string, newName string) error {
	return ErrThreadScanReadOnly
}

// Refuses: the scan never writes.
func (self *threadGitFileSystem) Remove(name string) error {
	return ErrThreadScanReadOnly
}

// Refuses: the scan never writes.
func (self *threadGitFileSystem) MkdirAll(name string, perm fs.FileMode) error {
	return ErrThreadScanReadOnly
}

// Refuses: the scan never writes.
func (self *threadGitFileSystem) Symlink(target string, name string) error {
	return ErrThreadScanReadOnly
}

// Refuses: the scan never writes.
func (self *threadGitFileSystem) Chmod(name string, mode fs.FileMode) error {
	return ErrThreadScanReadOnly
}

// The oid a loose object's name under the common directory names: objects/xx/<38 hex>.
func threadLooseObjectOid(within string) (EvsGitOid, bool) {
	rest, found := strings.CutPrefix(within, "objects/")
	if !found || len(rest) != 2+1+38 || rest[2] != '/' {
		return EvsGitOid{}, false
	}
	decoded, err := hex.DecodeString(rest[:2] + rest[3:])
	if err != nil || strings.ToLower(rest) != rest {
		return EvsGitOid{}, false
	}
	return EvsGitOid(decoded), true
}

// An object the repository holds in no loose file of its own: from its packs or what it borrows, served as the loose
// object git would have written, `<kind> <size>\0<content>`, deflated stored.
func (self *threadGitFileSystem) openElsewhere(oid EvsGitOid) (io.ReadCloser, error) {
	object := self.replay[oid]
	if object == nil {
		if err := self.readPacks(); err != nil {
			return nil, err
		}
		if file, err := self.openBorrowed(oid); err != nil || file != nil {
			return file, err
		}
		place, found, err := self.packs.find(oid)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrThreadScanPack, err)
		}
		if !found {
			return nil, fs.ErrNotExist
		}
		if object, err = self.packs.object(context.Background(), place, 0); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrThreadScanPack, err)
		}
	}
	encoded := &bytes.Buffer{}
	writer, err := zlib.NewWriterLevel(encoded, zlib.NoCompression)
	if err != nil {
		return nil, err
	}
	writer.Write([]byte(object.kind + " " + strconv.Itoa(len(object.content)) + "\x00"))
	writer.Write(object.content)
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return io.NopCloser(encoded), nil
}

// The loose file of an object the repository borrows, nil for none.
func (self *threadGitFileSystem) openBorrowed(oid EvsGitOid) (io.ReadCloser, error) {
	name := strings.TrimPrefix(gitObjectName(oid), gitObjectsDirectory+"/")
	for _, alternate := range self.alternates {
		info, err := alternate.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode().IsRegular() {
			return threadOpen(alternate, name)
		}
	}
	return nil, nil
}

// A loose object, the repository's own or borrowed, for a delta's base outside its pack; nil for none.
func (self *threadGitFileSystem) looseObject(ctx context.Context, oid EvsGitOid, depth int) (*gitPackedObject, error) {
	kind, content, err := newGitObjectStore(self, self.settings.Git).ReadGitObject(ctx, oid)
	if errors.Is(err, ErrEvsGitObjectMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &gitPackedObject{kind: kind, content: content}, nil
}

// Opens every pack of the repository and of what it borrows once, up to PackCount: a pack whose index does not read
// fails the scan.
func (self *threadGitFileSystem) readPacks() error {
	if self.packsRead {
		return nil
	}
	self.packsRead = true
	if err := self.openAlternates(self.common, "objects/info/alternates", filepath.Join(self.commonPath, "objects")); err != nil {
		return err
	}
	packs, err := self.openPacks(self.common, "objects/pack", nil)
	if err == nil {
		for _, alternate := range self.alternates {
			if packs, err = self.openPacks(alternate, "pack", packs); err != nil {
				break
			}
		}
	}
	self.packs.replace(packs)
	return err
}

// Opens the object directories the alternates file at name in root names, each absolute or from directory, and those
// they name in turn (gitrepository-layout), up to AlternateCount. The device's store of a repo is one such
// (git_borrow.go). One that is gone is passed over, as git does.
func (self *threadGitFileSystem) openAlternates(root *os.Root, name string, directory string) error {
	content, err := threadReadSmall(root, name, self.settings.GitDirFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "\"") {
			unquoted, err := strconv.Unquote(line)
			if err != nil {
				return fmt.Errorf("%w: an alternates line that does not read", ErrThreadScanPack)
			}
			line = unquoted
		}
		line = filepath.FromSlash(line)
		if !filepath.IsAbs(line) {
			line = filepath.Join(directory, line)
		}
		if self.settings.AlternateCount <= len(self.alternates) {
			return fmt.Errorf("%w: more than %d alternates", ErrThreadScanPack, self.settings.AlternateCount)
		}
		alternate, err := threadOpenFolder(line)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		self.alternates = append(self.alternates, alternate)
		if err := self.openAlternates(alternate, "info/alternates", line); err != nil {
			return err
		}
	}
	return nil
}

// The packs in directory of root, by name, after held.
func (self *threadGitFileSystem) openPacks(root *os.Root, directory string, held []*gitPack) ([]*gitPack, error) {
	opened, err := threadOpen(root, directory)
	if errors.Is(err, fs.ErrNotExist) {
		return held, nil
	}
	if err != nil {
		return held, err
	}
	names, err := opened.Readdirnames(-1)
	opened.Close()
	if err != nil {
		return held, err
	}
	slices.Sort(names)
	for _, name := range names {
		base, found := strings.CutSuffix(name, ".idx")
		if !found || !strings.HasPrefix(base, "pack-") {
			continue
		}
		if self.settings.PackCount <= len(held) {
			return held, fmt.Errorf("%w: more than %d packs", ErrThreadScanPack, self.settings.PackCount)
		}
		pack, err := threadOpenPack(root, directory+"/"+base)
		if errors.Is(err, fs.ErrNotExist) {
			// an index whose pack is gone (git removes the pack first): git skips it too
			continue
		}
		if err != nil {
			return held, err
		}
		held = append(held, pack)
	}
	return held, nil
}

// One pack and its index, each a regular file, by their name with no extension.
func threadOpenPack(root *os.Root, name string) (*gitPack, error) {
	files := []*os.File{}
	closeAll := func() {
		for _, file := range files {
			file.Close()
		}
	}
	for _, extension := range []string{".idx", ".pack"} {
		info, err := root.Lstat(name + extension)
		if err == nil && !info.Mode().IsRegular() {
			err = fmt.Errorf("%w: %s is not a regular file", ErrThreadScanPack, path.Base(name)+extension)
		}
		if err != nil {
			closeAll()
			return nil, err
		}
		file, err := threadOpen(root, name+extension)
		if err != nil {
			closeAll()
			return nil, err
		}
		files = append(files, file)
	}
	pack, err := newGitPack(path.Base(name), files[0], files[1])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrThreadScanPack, err)
	}
	return pack, nil
}
