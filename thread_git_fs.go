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
//	packs      git's packs, which the bundled git never reads (git_objects.go), are read here: each .idx (version 2)
//	           found by binary search, each object inflated and its deltas applied (EvsGitDeltaApply), up to
//	           ThreadScanSettings' bounds, and served as the loose object git would have written, so the object
//	           store checks its oid as it checks any (an object store's read is its check)
//
// Not safe for concurrent use: one scan reads one repository at a time (§36.8's when).

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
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

// pack object types (gitformat-pack)
const (
	threadPackCommit   = 1
	threadPackTree     = 2
	threadPackBlob     = 3
	threadPackTag      = 4
	threadPackOfsDelta = 6
	threadPackRefDelta = 7
)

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
	replay    map[EvsGitOid]*threadPackObject
	packsRead bool
	packs     []*threadGitPack
	// the views of the repository's linked worktrees a scan opened, closed with this one
	linked []*threadGitFileSystem
	// resolved packed objects by pack and offset, held to PackCacheByteCount
	cache          map[threadPackKey]*threadPackObject
	cacheOrder     []threadPackKey
	cacheByteCount int64
}

// One packed object's place: the pack's index in the scan's list and the object's offset in it.
type threadPackKey struct {
	pack   int
	offset int64
}

// One packed object read whole, its deltas applied.
type threadPackObject struct {
	kind    string
	content []byte
}

// One pack and its index, open for the scan.
type threadGitPack struct {
	index     *os.File
	pack      *os.File
	packSize  int64
	count     uint32
	fanout    [256]uint32
	bigOffset int64
}

// Opens the repository whose worktree is at worktreePath: its `.git` a directory, or a file naming its gitdir.
func openThreadGitFileSystem(worktreePath string, settings *ThreadScanSettings) (*threadGitFileSystem, error) {
	worktreePath = filepath.Clean(worktreePath)
	worktree, err := os.OpenRoot(worktreePath)
	if err != nil {
		return nil, err
	}
	self := &threadGitFileSystem{worktreePath: worktreePath, worktree: worktree, settings: settings, cache: map[threadPackKey]*threadPackObject{}}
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
	self := &threadGitFileSystem{
		worktreePath: filepath.Clean(worktreePath), gitDirPath: gitDirPath, commonPath: gitDirPath, settings: settings,
		cache: map[threadPackKey]*threadPackObject{},
	}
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
	file, err := root.Open(name)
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
	for _, pack := range self.packs {
		pack.index.Close()
		pack.pack.Close()
	}
	self.packs = nil
	for _, root := range []*os.Root{self.worktree, self.gitDir, self.common} {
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
			return self.openPacked(oid)
		}
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", fs.ErrInvalid, name)
	}
	return root.Open(within)
}

// Lists name, inside its wall.
func (self *threadGitFileSystem) ReadDir(name string) ([]fs.DirEntry, error) {
	root, within, err := self.resolve(name)
	if err != nil {
		return nil, err
	}
	directory, err := root.Open(within)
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

// A packed object served as the loose object git would have written: `<kind> <size>\0<content>`, deflated stored.
func (self *threadGitFileSystem) openPacked(oid EvsGitOid) (io.ReadCloser, error) {
	object := self.replay[oid]
	if object == nil {
		var err error
		object, err = self.packedObject(oid, 0)
		if err != nil {
			return nil, err
		}
	}
	if object == nil {
		return nil, fs.ErrNotExist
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

// Opens every pack in objects/pack once, up to PackCount: a pack whose index does not read fails the scan.
func (self *threadGitFileSystem) readPacks() error {
	if self.packsRead {
		return nil
	}
	self.packsRead = true
	directory, err := self.common.Open("objects/pack")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	names, err := directory.Readdirnames(-1)
	directory.Close()
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		base, found := strings.CutSuffix(name, ".idx")
		if !found || !strings.HasPrefix(base, "pack-") {
			continue
		}
		if self.settings.PackCount <= len(self.packs) {
			return fmt.Errorf("%w: more than %d packs", ErrThreadScanPack, self.settings.PackCount)
		}
		pack, err := self.openPack("objects/pack/"+name, "objects/pack/"+base+".pack")
		if errors.Is(err, fs.ErrNotExist) {
			// an index whose pack is gone (git removes the pack first): git skips it too
			continue
		}
		if err != nil {
			return err
		}
		self.packs = append(self.packs, pack)
	}
	return nil
}

// Opens one pack and reads its index's header and fanout (gitformat-pack's version 2 index).
func (self *threadGitFileSystem) openPack(indexName string, packName string) (*threadGitPack, error) {
	for _, name := range []string{indexName, packName} {
		info, err := self.common.Lstat(name)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s is not a regular file", ErrThreadScanPack, name)
		}
	}
	index, err := self.common.Open(indexName)
	if err != nil {
		return nil, err
	}
	pack, err := self.common.Open(packName)
	if err != nil {
		index.Close()
		return nil, err
	}
	refused := func(what string) (*threadGitPack, error) {
		index.Close()
		pack.Close()
		return nil, fmt.Errorf("%w: %s: %s", ErrThreadScanPack, indexName, what)
	}
	header := make([]byte, 8+256*4)
	if _, err := index.ReadAt(header, 0); err != nil {
		return refused("no header")
	}
	if !bytes.Equal(header[:4], []byte{0xff, 't', 'O', 'c'}) || binary.BigEndian.Uint32(header[4:8]) != 2 {
		return refused("not a version 2 index")
	}
	opened := &threadGitPack{index: index, pack: pack}
	previous := uint32(0)
	for at := range 256 {
		value := binary.BigEndian.Uint32(header[8+at*4:])
		if value < previous {
			return refused("a fanout that falls")
		}
		opened.fanout[at] = value
		previous = value
	}
	opened.count = opened.fanout[255]
	indexInfo, err := index.Stat()
	if err != nil {
		return refused("no size")
	}
	minimum := int64(8+256*4) + int64(opened.count)*(20+4+4) + 2*20
	if indexInfo.Size() < minimum {
		return refused("shorter than its object count")
	}
	opened.bigOffset = int64(8+256*4) + int64(opened.count)*(20+4+4)
	packInfo, err := pack.Stat()
	if err != nil {
		return refused("no pack size")
	}
	opened.packSize = packInfo.Size()
	packHeader := make([]byte, 12)
	if _, err := pack.ReadAt(packHeader, 0); err != nil || string(packHeader[:4]) != "PACK" {
		return refused("a pack with no header")
	}
	if version := binary.BigEndian.Uint32(packHeader[4:8]); version != 2 && version != 3 {
		return refused("a pack of an unknown version")
	}
	return opened, nil
}

// Where the pack holds oid, or -1.
func (self *threadGitPack) find(oid EvsGitOid) (int64, error) {
	low := uint32(0)
	if oid[0] != 0 {
		low = self.fanout[oid[0]-1]
	}
	high := self.fanout[oid[0]]
	entry := make([]byte, 20)
	for low < high {
		middle := low + (high-low)/2
		if _, err := self.index.ReadAt(entry, int64(8+256*4)+int64(middle)*20); err != nil {
			return -1, fmt.Errorf("%w: %v", ErrThreadScanPack, err)
		}
		switch compared := bytes.Compare(entry, oid[:]); {
		case compared == 0:
			return self.offsetAt(middle)
		case compared < 0:
			low = middle + 1
		default:
			high = middle
		}
	}
	return -1, nil
}

// The pack offset of the index's at'th object.
func (self *threadGitPack) offsetAt(at uint32) (int64, error) {
	value := make([]byte, 8)
	if _, err := self.index.ReadAt(value[:4], int64(8+256*4)+int64(self.count)*24+int64(at)*4); err != nil {
		return -1, fmt.Errorf("%w: %v", ErrThreadScanPack, err)
	}
	offset := binary.BigEndian.Uint32(value[:4])
	if offset&0x80000000 == 0 {
		return int64(offset), nil
	}
	if _, err := self.index.ReadAt(value, self.bigOffset+int64(offset&0x7fffffff)*8); err != nil {
		return -1, fmt.Errorf("%w: %v", ErrThreadScanPack, err)
	}
	big := binary.BigEndian.Uint64(value)
	if big > 1<<62 {
		return -1, fmt.Errorf("%w: an offset past any pack", ErrThreadScanPack)
	}
	return int64(big), nil
}

// The object oid names in any pack, its deltas applied; nil where no pack holds it. depth counts the ref-delta hops
// that led here.
func (self *threadGitFileSystem) packedObject(oid EvsGitOid, depth int) (*threadPackObject, error) {
	if err := self.readPacks(); err != nil {
		return nil, err
	}
	for at, pack := range self.packs {
		offset, err := pack.find(oid)
		if err != nil {
			return nil, err
		}
		if 0 <= offset {
			return self.packObjectAt(at, offset, depth)
		}
	}
	return nil, nil
}

// The object at offset in the at'th pack, resolved through its delta chain.
func (self *threadGitFileSystem) packObjectAt(at int, offset int64, depth int) (*threadPackObject, error) {
	type pending struct {
		key   threadPackKey
		delta []byte
	}
	chain := []pending{}
	var base *threadPackObject
	pack := self.packs[at]
	for base == nil {
		key := threadPackKey{pack: at, offset: offset}
		if cached := self.cache[key]; cached != nil {
			base = cached
			break
		}
		if self.settings.DeltaChainCount < len(chain)+depth {
			return nil, fmt.Errorf("%w: a delta chain past %d", ErrThreadScanPack, self.settings.DeltaChainCount)
		}
		kind, size, dataOffset, err := pack.header(offset)
		if err != nil {
			return nil, err
		}
		limit := max(self.settings.Git.FileByteCount, int64(self.settings.Git.ObjectByteCount))
		if limit < size {
			return nil, fmt.Errorf("%w: an object of %d bytes, past %d", ErrGitFileTooLarge, size, limit)
		}
		switch kind {
		case threadPackCommit, threadPackTree, threadPackBlob, threadPackTag:
			content, err := pack.inflate(dataOffset, size)
			if err != nil {
				return nil, err
			}
			base = &threadPackObject{kind: []string{"", evsGitCommitKind, evsGitTreeKind, evsGitBlobKind, evsGitTagKind}[kind], content: content}
			self.remember(key, base)
		case threadPackOfsDelta:
			distance, read, err := pack.ofsDistance(dataOffset)
			if err != nil {
				return nil, err
			}
			if offset <= distance {
				return nil, fmt.Errorf("%w: a delta before its pack", ErrThreadScanPack)
			}
			delta, err := pack.inflate(dataOffset+read, size)
			if err != nil {
				return nil, err
			}
			chain = append(chain, pending{key: key, delta: delta})
			offset -= distance
		case threadPackRefDelta:
			baseOid := EvsGitOid{}
			if _, err := pack.pack.ReadAt(baseOid[:], dataOffset); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrThreadScanPack, err)
			}
			delta, err := pack.inflate(dataOffset+20, size)
			if err != nil {
				return nil, err
			}
			chain = append(chain, pending{key: key, delta: delta})
			if self.settings.DeltaChainCount < depth+len(chain) {
				return nil, fmt.Errorf("%w: a delta chain past %d", ErrThreadScanPack, self.settings.DeltaChainCount)
			}
			resolved, err := self.anyObject(baseOid, depth+len(chain))
			if err != nil {
				return nil, err
			}
			if resolved == nil {
				return nil, fmt.Errorf("%w: a delta's base %s is nowhere", ErrThreadScanPack, baseOid)
			}
			base = resolved
		default:
			return nil, fmt.Errorf("%w: an object of type %d", ErrThreadScanPack, kind)
		}
	}
	limit := max(self.settings.Git.FileByteCount, int64(self.settings.Git.ObjectByteCount))
	for at := len(chain) - 1; 0 <= at; at-- {
		result := &bytes.Buffer{}
		if _, err := EvsGitDeltaApply(bytes.NewReader(base.content), bytes.NewReader(chain[at].delta), limit, result, DefaultEvsGitDeltaSettings()); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrThreadScanPack, err)
		}
		base = &threadPackObject{kind: base.kind, content: result.Bytes()}
		self.remember(chain[at].key, base)
	}
	return base, nil
}

// An object from a pack or as a loose file, for a ref delta's base.
func (self *threadGitFileSystem) anyObject(oid EvsGitOid, depth int) (*threadPackObject, error) {
	object, err := self.packedObject(oid, depth)
	if err != nil || object != nil {
		return object, err
	}
	store := newGitObjectStore(self, self.settings.Git)
	kind, content, err := store.ReadGitObject(context.Background(), oid)
	if errors.Is(err, ErrEvsGitObjectMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &threadPackObject{kind: kind, content: content}, nil
}

// Keeps a resolved object for the deltas that follow, within PackCacheByteCount, the oldest dropped first.
func (self *threadGitFileSystem) remember(key threadPackKey, object *threadPackObject) {
	size := int64(len(object.content))
	if self.settings.PackCacheByteCount < size {
		return
	}
	if _, held := self.cache[key]; held {
		return
	}
	for self.settings.PackCacheByteCount < self.cacheByteCount+size && 0 < len(self.cacheOrder) {
		oldest := self.cacheOrder[0]
		self.cacheOrder = self.cacheOrder[1:]
		self.cacheByteCount -= int64(len(self.cache[oldest].content))
		delete(self.cache, oldest)
	}
	self.cache[key] = object
	self.cacheOrder = append(self.cacheOrder, key)
	self.cacheByteCount += size
}

// An entry's type and size at offset, and where its data starts.
func (self *threadGitPack) header(offset int64) (int, int64, int64, error) {
	if offset < 12 || self.packSize-20 <= offset {
		return 0, 0, 0, fmt.Errorf("%w: an offset outside the pack", ErrThreadScanPack)
	}
	buffer := make([]byte, 16)
	read, err := self.pack.ReadAt(buffer, offset)
	if read == 0 && err != nil {
		return 0, 0, 0, fmt.Errorf("%w: %v", ErrThreadScanPack, err)
	}
	buffer = buffer[:read]
	c := buffer[0]
	kind := int(c>>4) & 7
	size := int64(c & 15)
	shift := 4
	at := 1
	for c&0x80 != 0 {
		if len(buffer) <= at || 60 < shift {
			return 0, 0, 0, fmt.Errorf("%w: an entry header cut short", ErrThreadScanPack)
		}
		c = buffer[at]
		size |= int64(c&0x7f) << shift
		shift += 7
		at += 1
	}
	return kind, size, offset + int64(at), nil
}

// An offset delta's distance back to its base, and the bytes it took.
func (self *threadGitPack) ofsDistance(offset int64) (int64, int64, error) {
	buffer := make([]byte, 10)
	read, err := self.pack.ReadAt(buffer, offset)
	if read == 0 && err != nil {
		return 0, 0, fmt.Errorf("%w: %v", ErrThreadScanPack, err)
	}
	buffer = buffer[:read]
	c := buffer[0]
	distance := int64(c & 0x7f)
	at := 1
	for c&0x80 != 0 {
		if len(buffer) <= at {
			return 0, 0, fmt.Errorf("%w: a delta offset cut short", ErrThreadScanPack)
		}
		c = buffer[at]
		distance = ((distance + 1) << 7) | int64(c&0x7f)
		at += 1
	}
	return distance, int64(at), nil
}

// Exactly size bytes inflated from the zlib stream at offset.
func (self *threadGitPack) inflate(offset int64, size int64) ([]byte, error) {
	inflater, err := zlib.NewReader(io.NewSectionReader(self.pack, offset, self.packSize-offset))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrThreadScanPack, err)
	}
	defer inflater.Close()
	content := make([]byte, size)
	if _, err := io.ReadFull(inflater, content); err != nil {
		return nil, fmt.Errorf("%w: an entry shorter than its size: %v", ErrThreadScanPack, err)
	}
	return content, nil
}
