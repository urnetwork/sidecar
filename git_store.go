//go:build !ios_extension && !sidecar_http

// The device's store of one repo's objects (DESIGN-COMPUTE §52.2; CO-181, D-JJ-1, R-JJ-1, R-JJ-3): a repo's pushed
// history once, packed, borrowed by every worktree `ur git` makes on this device.
//
//	where     <state>/net/<network_id>/git/<repo>.git, the daemon's bare repository for a mount (evs_local_mount.go), in
//	          its layout: made here with no git where no mount made it, so a later mount adopts it. Refs under refs/heads
//	          and refs/tags are the mount's alone; this file writes refs/ur/worktrees/ and its own files under ur/
//	objects   git's: loose, and version 2 packs with version 2 indexes (git_pack_read.go, git_pack_write.go). What a
//	          fetch brings goes through a gitStoreWriter: loose where it is few objects, else a pack of deltas. Each is
//	          durable, and a pack read back object by object, before it stands under its name
//	trust     nothing. An object's presence says only that someone on this device had it: git_admission.go decides
//	          what a worktree may read of it, and only the porcelain opens a store
//	spool     what a fetch brings, as it is, in one file beside the packs until there is a pack's worth: the owner's
//	          alone and in the clear, as every file of the store is. A command that fails, a full disk's and a
//	          cancelled one's among them, removes it as it ends, with the parts of a pack half made. One that dies
//	          leaves them, and the next command that writes to the store, or its next upkeep, takes them (sweep). What
//	          was packed before stands, reached by no root, and the same fetch again does not write it twice
//	path      from the network and the repo id a command's remote resolved to, never from a worktree's
//	          objects/info/alternates, which is written for stock git and could name any repo's store
//	locks     ur/lock, held shared by a command from its first look for an object to the registration of what it
//	          points refs at, and exclusively by what removes objects (git_store_gc.go); ur/lock.turn is taken first by
//	          both, so a remover waits for the commands that hold it and not for those that come after. A command that
//	          only reads takes neither: what registered roots reach is never removed, and an object packed meanwhile
//	          is found by reading the pack directory again
//	roots     each worktree registers what it reaches in the store: a file in ur/worktrees/ and a ref a tip under
//	          refs/ur/worktrees/<id>/, real refs, so stock git's own gc keeps them too
//
// A GitStore is one command's, as its GitRepository is.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	gitPacksDirectory = gitObjectsDirectory + "/pack"
	// the store's own files, by the names gitBareFileSystem takes
	gitStoreDirectory          = ".git/ur"
	gitStoreLockName           = gitStoreDirectory + "/lock"
	gitStoreTurnName           = gitStoreDirectory + "/lock.turn"
	gitStorePackLockName       = gitStoreDirectory + "/lock.pack"
	gitStoreWorktreesDirectory = gitStoreDirectory + "/worktrees"
	gitStoreWorktreeRefs       = "refs/ur/worktrees/"
	// how what a command of ours writes beside the packs begins before it has a name of its own: git's prune takes a
	// file named tmp_ too, and git names none of its own so
	gitStoreTempPrefix = "tmp_ur_"
)

// A bare repository's config as `git init --bare --shared=0600` writes it, with a mount's settings that matter to one
// no mount configured yet: no gc but the store's own, and its refs/ur hidden.
const gitStoreConfig = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n\tsharedRepository = 0600\n\tlogAllRefUpdates = false\n" +
	"[gc]\n\tauto = 0\n[receive]\n\tautogc = false\n[transfer]\n\thideRefs = refs/ur\n"

var (
	// Another command holds the store against this one, past the wait the settings give.
	ErrGitStoreBusy = errors.New("git: the device's store for this repo is busy; run the command again")
	// A directory where the store should be that is no bare repository.
	ErrGitStoreInvalid = errors.New("git: the device's store for this repo does not read")
	// The disk, or the person's quota on it, has no room for what a command writes.
	ErrGitDiskFull = errors.New("git: the disk is full")
)

// A bare repository as a file system whose .git/ is the repository itself, so the readers of a worktree's .git
// (GitObjectStore, GitRefs) read it as they stand.
type gitBareFileSystem struct {
	GitFileSystem
}

// The bare repository's own name for name, which must be under .git.
func (self *gitBareFileSystem) name(name string) (string, error) {
	name = path.Clean(name)
	if name == ".git" {
		return ".", nil
	}
	bare, found := strings.CutPrefix(name, ".git/")
	if !found {
		return "", fmt.Errorf("%w: a bare repository has no worktree", fs.ErrNotExist)
	}
	return bare, nil
}

// See GitFileSystem.
func (self *gitBareFileSystem) Lstat(name string) (fs.FileInfo, error) {
	bare, err := self.name(name)
	if err != nil {
		return nil, err
	}
	return self.GitFileSystem.Lstat(bare)
}

// See GitFileSystem.
func (self *gitBareFileSystem) Open(name string) (io.ReadCloser, error) {
	bare, err := self.name(name)
	if err != nil {
		return nil, err
	}
	return self.GitFileSystem.Open(bare)
}

// See GitFileSystem: the owner's alone, whatever a worktree's reader or writer asks.
func (self *gitBareFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	bare, err := self.name(name)
	if err != nil {
		return nil, err
	}
	return self.GitFileSystem.Create(bare, perm&0o600, exclusive)
}

// See GitFileSystem.
func (self *gitBareFileSystem) Rename(oldName string, newName string) error {
	oldBare, err := self.name(oldName)
	if err != nil {
		return err
	}
	newBare, err := self.name(newName)
	if err != nil {
		return err
	}
	return self.GitFileSystem.Rename(oldBare, newBare)
}

// See GitFileSystem.
func (self *gitBareFileSystem) Remove(name string) error {
	bare, err := self.name(name)
	if err != nil {
		return err
	}
	return self.GitFileSystem.Remove(bare)
}

// See GitFileSystem: the owner's alone.
func (self *gitBareFileSystem) MkdirAll(name string, perm fs.FileMode) error {
	bare, err := self.name(name)
	if err != nil {
		return err
	}
	return self.GitFileSystem.MkdirAll(bare, perm&0o700)
}

// See GitFileSystem.
func (self *gitBareFileSystem) ReadDir(name string) ([]fs.DirEntry, error) {
	bare, err := self.name(name)
	if err != nil {
		return nil, err
	}
	return self.GitFileSystem.ReadDir(bare)
}

// See the file header.
type GitStore struct {
	// Its absolute path, which borrowing worktrees' alternates name.
	directory  string
	host       gitStoreHost
	fileSystem *gitBareFileSystem
	close      func() error
	settings   *GitSettings
	clock      Clock
	// The host's own time, which other processes' locks and the pack directory's times go by, whatever clock says.
	hostClock Clock
	loose     *GitObjectStore
	refs      *GitRefs
	packs     *gitPackSet
	// What the upkeep and a settle read and write by, for files past FileByteCount that the system git wrote: the loose
	// objects, and the most bytes of a delta's result (GitSettings.StoreObjectByteCount). A borrower reads by loose.
	wide          *GitObjectStore
	wideByteCount int64
	// when the pack directory was last read, by its own modification time and by the clock
	packsModTime time.Time
	packsReadAt  time.Time
	packsRead    bool
	// packs replaced since, closed with the store: a read may still hold one
	replaced []*gitPack
	// the store's commit-graph once a walk asked for it, nil for none
	graph     *gitCommitGraph
	graphRead bool
	// the lock this command holds, nil for none
	held *gitStoreHold
}

// Opens the store at directory, an absolute path, making it where none stands.
func openGitStore(directory string, settings *GitSettings) (*GitStore, error) {
	if !filepath.IsAbs(directory) {
		return nil, fmt.Errorf("%w: a store by a relative path", errInvalidSettings)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, gitPathlessError(err)
	}
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(directory, nil)
	if err != nil {
		return nil, gitPathlessError(err)
	}
	return newGitStore(directory, &gitStoreOsHost{GitFileSystem: fileSystem, directory: directory}, closeFileSystem, settings)
}

// The store on host, laid out where it is new; directory is its name in the worktrees' alternates.
func newGitStore(directory string, host gitStoreHost, closeFileSystem func() error, settings *GitSettings) (*GitStore, error) {
	bare := &gitBareFileSystem{GitFileSystem: host}
	self := &GitStore{
		directory: directory, host: host, fileSystem: bare, close: closeFileSystem, settings: settings, clock: clockOrReal(settings.Clock), hostClock: RealClock{},
		loose: newGitObjectStore(bare, settings), refs: newGitRefs(bare, settings),
		packs: newGitPackSet(gitPackLimits{
			chainCount: settings.PackReadChainCount, cacheByteCount: settings.PackCacheByteCount,
			indexCacheByteCount: settings.PackIndexCacheByteCount, objectByteCount: max(settings.FileByteCount, settings.ObjectByteCount),
		}),
	}
	self.loose.durable = true
	self.wide, self.wideByteCount = self.loose, self.packs.limits.objectByteCount
	if settings.FileByteCount < settings.StoreObjectByteCount {
		self.wide, self.wideByteCount = self.loose.unlimited(), max(self.wideByteCount, settings.StoreObjectByteCount)
	}
	self.packs.base = func(ctx context.Context, oid EvsGitOid, depth int) (*gitPackedObject, error) {
		kind, content, err := self.loose.ReadGitObject(ctx, oid)
		if errors.Is(err, ErrEvsGitObjectMissing) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return &gitPackedObject{kind: kind, content: content}, nil
	}
	if err := self.layOut(); err != nil {
		closeFileSystem()
		return nil, err
	}
	return self, nil
}

// Makes what a bare repository needs and lacks; HEAD last, since a HEAD says the rest stands.
func (self *GitStore) layOut() error {
	if _, err := self.fileSystem.Lstat(gitHeadName); err == nil {
		for _, name := range []string{gitObjectsDirectory, ".git/refs"} {
			info, err := self.fileSystem.Lstat(name)
			if err != nil || !info.IsDir() {
				return ErrGitStoreInvalid
			}
		}
		return self.makeDirectories()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, name := range []string{".git/refs/heads", ".git/refs/tags"} {
		if err := self.fileSystem.MkdirAll(name, 0o700); err != nil {
			return err
		}
	}
	if err := self.makeDirectories(); err != nil {
		return err
	}
	// two commands may make it at once: each writes the same bytes, whole
	if err := gitWriteFileAtomic(self.fileSystem, gitStoreDirectory, gitConfigName, []byte(gitStoreConfig), 0o600, true); err != nil {
		return err
	}
	return gitWriteFileAtomic(self.fileSystem, gitStoreDirectory, gitHeadName, []byte(gitSymbolicPrefix+GitBranchPrefix+string(EvsMainRefName)+"\n"), 0o600, true)
}

// Makes the store's own directories, in a mount's bare repository too.
func (self *GitStore) makeDirectories() error {
	for _, name := range []string{gitObjectsDirectory + "/info", gitPacksDirectory, gitStoreWorktreesDirectory} {
		if err := self.fileSystem.MkdirAll(name, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Closes the store, releasing the lock it holds.
func (self *GitStore) Close() error {
	self.release()
	errs := []error{self.packs.Close()}
	for _, pack := range self.replaced {
		errs = append(errs, pack.Close())
	}
	self.replaced = nil
	if self.graph != nil {
		errs = append(errs, self.graph.Close())
		self.graph = nil
	}
	return errors.Join(append(errs, self.close())...)
}

// A lock on the store: its open files, whose close drops it.
type gitStoreHold struct {
	file      GitFile
	exclusive bool
}

// Opens a lock file of the store.
func (self *GitStore) openLock(name string) (GitFile, error) {
	return self.fileSystem.Create(name, 0o600, false)
}

// Waits for a lock on file, asking again at StoreLockPollInterval, up to StoreLockTimeout.
func (self *GitStore) waitLock(ctx context.Context, file GitFile, exclusive bool) error {
	deadline := self.hostClock.Now().Add(self.settings.StoreLockTimeout)
	for {
		locked, err := self.host.lockFile(file, exclusive)
		if err != nil {
			return err
		}
		if locked {
			return nil
		}
		if deadline.Before(self.hostClock.Now()) {
			return ErrGitStoreBusy
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.hostClock.After(self.settings.StoreLockPollInterval):
		}
	}
}

// Takes the store's lock for this command, shared or exclusive (see the file header); nothing where it holds one that
// serves.
func (self *GitStore) lock(ctx context.Context, exclusive bool) error {
	if self.held != nil {
		if exclusive && !self.held.exclusive {
			return fmt.Errorf("%w: a shared lock held where an exclusive one is asked", ErrGitStoreBusy)
		}
		return nil
	}
	if names, err := self.temporaries(); !exclusive && err == nil && 0 < len(names) {
		if release, locked, err := self.tryPackLock(); err == nil && locked {
			self.sweep()
			release()
		}
	}
	turn, err := self.openLock(gitStoreTurnName)
	if err != nil {
		return err
	}
	defer turn.Close()
	if err := self.waitLock(ctx, turn, true); err != nil {
		return err
	}
	file, err := self.openLock(gitStoreLockName)
	if err != nil {
		return err
	}
	if err := self.waitLock(ctx, file, exclusive); err != nil {
		file.Close()
		return err
	}
	self.held = &gitStoreHold{file: file, exclusive: exclusive}
	// what was removed while this waited may still be open here, and stands no more
	self.packsRead = false
	return nil
}

// Drops the store's lock, if this command holds it.
func (self *GitStore) release() {
	if self.held != nil {
		self.held.file.Close()
		self.held = nil
	}
}

// Reads the pack directory again where it changed: whether the packs are others now.
func (self *GitStore) refresh() (bool, error) {
	info, err := self.fileSystem.Lstat(gitPacksDirectory)
	if err != nil {
		return false, err
	}
	// a directory changed as it was read may change again under the same time, so a fresh time is never trusted
	settled := self.packsReadAt.Sub(self.packsModTime) > self.settings.StoreRefreshMargin
	if self.packsRead && settled && info.ModTime().Equal(self.packsModTime) {
		return false, nil
	}
	held := map[string]*gitPack{}
	for _, pack := range self.packs.list() {
		held[pack.name] = pack
	}
	for {
		packs, whole, changed, err := self.listPacks(held)
		if err != nil {
			return false, err
		}
		if !whole {
			// a pack listed and gone was replaced by one that may have come after the listing
			continue
		}
		dropped := self.packs.replace(packs)
		self.replaced = append(self.replaced, dropped...)
		return changed || 0 < len(dropped), nil
	}
}

// The packs that stand, those in held as they are and the others opened and put there: false where one went between
// the listing and its opening. Whether any was opened now is the third answer.
func (self *GitStore) listPacks(held map[string]*gitPack) ([]*gitPack, bool, bool, error) {
	readAt := self.hostClock.Now()
	info, err := self.fileSystem.Lstat(gitPacksDirectory)
	if err != nil {
		return nil, false, false, err
	}
	entries, err := self.fileSystem.ReadDir(gitPacksDirectory)
	if err != nil {
		return nil, false, false, err
	}
	names := map[string]bool{}
	for _, entry := range entries {
		names[entry.Name()] = true
	}
	packs := []*gitPack{}
	changed := false
	for _, entry := range entries {
		name, found := strings.CutSuffix(entry.Name(), ".idx")
		if !found || !strings.HasPrefix(name, "pack-") || !names[name+".pack"] {
			continue
		}
		pack := held[name]
		if pack == nil {
			if pack, err = self.openPack(name); errors.Is(err, fs.ErrNotExist) {
				return nil, false, false, nil
			} else if err != nil {
				return nil, false, false, err
			}
			held[name] = pack
		}
		changed = changed || !slices.Contains(self.packs.list(), pack)
		pack.kept = names[name+".keep"] || self.settings.PackObjectCount < int64(pack.count)
		packs = append(packs, pack)
	}
	for name, pack := range held {
		// opened for a listing that did not hold, and gone since
		if !slices.Contains(packs, pack) && !slices.Contains(self.packs.list(), pack) {
			self.replaced = append(self.replaced, pack)
			delete(held, name)
		}
	}
	self.packsRead, self.packsModTime, self.packsReadAt = true, info.ModTime(), readAt
	return packs, true, changed, nil
}

// Opens a pack of the store by its name with no extension.
func (self *GitStore) openPack(name string) (*gitPack, error) {
	return self.openPackFiles(name, gitPacksDirectory+"/"+name+".idx", gitPacksDirectory+"/"+name+".pack")
}

// Opens a pack by its two files' names, both closed again where either does not open.
func (self *GitStore) openPackFiles(name string, indexName string, packName string) (*gitPack, error) {
	files := []gitPackFile{}
	for _, name := range []string{indexName, packName} {
		file, err := self.fileSystem.Open(name)
		if err == nil {
			if held, ok := file.(gitPackFile); ok {
				files = append(files, held)
				continue
			}
			file.Close()
			err = errors.ErrUnsupported
		}
		for _, file := range files {
			file.Close()
		}
		return nil, err
	}
	return newGitPack(name, files[0], files[1])
}

// Where a pack of the store holds oid, the pack directory read again where none known does.
func (self *GitStore) find(oid EvsGitOid) (gitPackPlace, bool, error) {
	if !self.packsRead {
		if _, err := self.refresh(); err != nil {
			return gitPackPlace{}, false, err
		}
	}
	place, found, err := self.packs.find(oid)
	if err != nil || found {
		return place, found, err
	}
	changed, err := self.refresh()
	if err != nil || !changed {
		return gitPackPlace{}, false, err
	}
	return self.packs.find(oid)
}

// Whether the store holds oid. It says nothing of who may read it.
func (self *GitStore) has(oid EvsGitOid) (bool, error) {
	if self.loose.Local(oid) {
		return true, nil
	}
	_, found, err := self.find(oid)
	if err != nil || found {
		return found, err
	}
	return self.loose.Local(oid), nil
}

// The kind of an object the store holds, its content not read; ErrEvsGitObjectMissing for one it does not.
func (self *GitStore) kind(ctx context.Context, oid EvsGitOid) (string, error) {
	place, found, err := self.find(oid)
	if err != nil {
		return "", err
	}
	if found {
		kind, _, err := self.packs.info(ctx, place)
		return kind, err
	}
	kind, _, content, err := self.loose.OpenGitObject(ctx, oid)
	if err != nil {
		return "", err
	}
	return kind, content.Close()
}

// The object's kind, size and content, its oid checked as it is read; ErrEvsGitObjectMissing for one it does not hold.
func (self *GitStore) open(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
	return self.openWithin(ctx, oid, self.loose, self.packs.limits.objectByteCount)
}

// As open, for the upkeep: a file of any size (see wide).
func (self *GitStore) openWide(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
	return self.openWithin(ctx, oid, self.wide, self.wideByteCount)
}

// See open: what is loose through loose, whose limits a packed object is held to as well, a delta's result to byteCount.
func (self *GitStore) openWithin(ctx context.Context, oid EvsGitOid, loose *GitObjectStore, byteCount int64) (string, int64, io.ReadCloser, error) {
	kind, size, content, err := loose.OpenGitObject(ctx, oid)
	if !errors.Is(err, ErrEvsGitObjectMissing) {
		return kind, size, content, err
	}
	place, found, err := self.find(oid)
	if err != nil {
		return "", 0, nil, err
	}
	if !found {
		// packed and then unpacked, or written, between the two looks
		return loose.OpenGitObject(ctx, oid)
	}
	entry, err := place.pack.entry(place.offset)
	if err != nil {
		return "", 0, nil, err
	}
	if kind := gitPackKind(entry.packType); kind == evsGitBlobKind && self.settings.PackCacheByteCount/4 < entry.size {
		// a large blob that stands whole is streamed, never whole in memory
		if loose.kindLimit(kind) < entry.size {
			return "", 0, nil, fmt.Errorf("%w: a %s of %d bytes, past %d", ErrGitFileTooLarge, kind, entry.size, loose.kindLimit(kind))
		}
		inflater, err := place.pack.inflater(entry.dataOffset)
		if err != nil {
			return "", 0, nil, err
		}
		return kind, entry.size, &gitObjectReader{
			file: io.NopCloser(nil), inflater: inflater, reader: bufio.NewReader(inflater), remaining: entry.size,
			hash: newEvsGitObjectHash(kind, entry.size), oid: oid,
		}, nil
	}
	object, err := self.packs.objectWithin(ctx, place, 0, byteCount)
	if err != nil {
		return "", 0, nil, err
	}
	size = int64(len(object.content))
	if loose.kindLimit(object.kind) < size {
		return "", 0, nil, fmt.Errorf("%w: a %s of %d bytes, past %d", ErrGitFileTooLarge, object.kind, size, loose.kindLimit(object.kind))
	}
	if evsGitObjectOid(object.kind, object.content) != oid {
		return "", 0, nil, fmt.Errorf("%w: a packed object's content is not its oid", ErrGitObjectCorrupt)
	}
	return object.kind, size, io.NopCloser(bytes.NewReader(object.content)), nil
}

// The object's kind and bytes, its oid checked.
func (self *GitStore) read(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	kind, size, content, err := self.open(ctx, oid)
	if err != nil {
		return "", nil, err
	}
	defer content.Close()
	buffer := bytes.NewBuffer(make([]byte, 0, size))
	if _, err := io.Copy(buffer, content); err != nil {
		return "", nil, err
	}
	return kind, buffer.Bytes(), nil
}

// The oids the store holds that begin with prefix's first digitCount hexadecimal digits, up to limit.
func (self *GitStore) prefixed(prefix EvsGitOid, digitCount int, limit int) ([]EvsGitOid, error) {
	if _, err := self.refresh(); err != nil {
		return nil, err
	}
	oids, err := self.packs.prefixed(prefix, digitCount, limit)
	if err != nil {
		return nil, err
	}
	loose, err := self.loose.prefixed(prefix, digitCount, limit)
	if err != nil {
		return nil, err
	}
	oids = append(oids, loose...)
	slices.SortFunc(oids, func(a EvsGitOid, b EvsGitOid) int { return bytes.Compare(a[:], b[:]) })
	return slices.Compact(oids), nil
}

// What a command writes into the store, under its shared lock: objects spooled as they come, readable at once, and
// standing in the store once Finish answers, or at each StoreSpoolByteCount. Not safe for concurrent use.
type gitStoreWriter struct {
	store *GitStore
	// The store's loose objects, by whose limits it writes.
	loose     *GitObjectStore
	spoolName string
	spool     gitSpoolFile
	reader    gitPackFile
	entries   map[EvsGitOid]*gitSpoolEntry
	order     []EvsGitOid
	byteCount int64
	// the objects written since the writer began, those the store held already left out
	writtenCount int
}

// One spooled object: where its bytes stand, as they are, its kind and its size.
type gitSpoolEntry struct {
	offset   int64
	packType byte
	size     int64
}

// A writer, the store's lock held by the caller.
func (self *GitStore) writer() (*gitStoreWriter, error) {
	if self.held == nil {
		return nil, fmt.Errorf("%w: a write with no lock", ErrGitStoreBusy)
	}
	return &gitStoreWriter{store: self, loose: self.loose, entries: map[EvsGitOid]*gitSpoolEntry{}}, nil
}

// Opens the spool, a file of its own beside the packs, which stock git's prune takes for a pack left half written.
func (self *gitStoreWriter) openSpool() error {
	if self.spool != nil {
		return nil
	}
	name := gitPacksDirectory + "/" + gitStoreTempPrefix + NewId().String()
	file, err := self.store.fileSystem.Create(name, 0o600, true)
	if err != nil {
		return err
	}
	spool, ok := file.(gitSpoolFile)
	if !ok {
		file.Close()
		return errors.ErrUnsupported
	}
	opened, err := self.store.fileSystem.Open(name)
	if err != nil {
		spool.Close()
		return err
	}
	reader, ok := opened.(gitPackFile)
	if !ok {
		opened.Close()
		spool.Close()
		return errors.ErrUnsupported
	}
	self.spoolName, self.spool, self.reader = name, spool, reader
	return nil
}

// Whether the writer spooled oid and has not moved it into the store yet.
func (self *gitStoreWriter) pending(oid EvsGitOid) bool {
	return self.entries[oid] != nil
}

// Writes an object of size bytes from content, answering its oid: nothing more for one the store holds.
func (self *gitStoreWriter) Write(ctx context.Context, kind string, content io.Reader, size int64) (EvsGitOid, error) {
	if err := ctx.Err(); err != nil {
		return EvsGitOid{}, err
	}
	packType, err := evsGitPackType(kind)
	if err != nil {
		return EvsGitOid{}, err
	}
	if limit := self.loose.kindLimit(kind); size < 0 || limit < size {
		return EvsGitOid{}, fmt.Errorf("%w: a %s of %d bytes, past %d", ErrGitFileTooLarge, kind, size, limit)
	}
	if err := self.openSpool(); err != nil {
		return EvsGitOid{}, err
	}
	objectHash := newEvsGitObjectHash(kind, size)
	out := &evsOffsetWriter{spool: self.spool, offset: self.byteCount}
	copied, err := io.Copy(io.MultiWriter(out, objectHash), io.LimitReader(content, size+1))
	if err != nil {
		return EvsGitOid{}, gitPathlessError(err)
	}
	if copied != size {
		return EvsGitOid{}, fmt.Errorf("%w: an object of %d bytes where %d were promised", ErrEvsGitObjectInvalid, copied, size)
	}
	oid := EvsGitOid(objectHash.Sum(nil))
	if self.pending(oid) {
		return oid, nil
	}
	held, err := self.store.has(oid)
	if err != nil || held {
		return oid, err
	}
	// the next object's bytes land after these only now that they are kept
	self.entries[oid] = &gitSpoolEntry{offset: self.byteCount, packType: packType, size: size}
	self.order = append(self.order, oid)
	self.byteCount = out.offset
	self.writtenCount += 1
	if self.store.settings.StoreSpoolByteCount <= self.byteCount {
		return oid, self.flush(ctx)
	}
	return oid, nil
}

// A spooled object's content, its oid checked as it is read.
func (self *gitStoreWriter) openEntry(oid EvsGitOid) (string, int64, io.ReadCloser, error) {
	entry := self.entries[oid]
	if entry == nil {
		return "", 0, nil, ErrEvsGitObjectMissing
	}
	kind, content := gitPackKind(entry.packType), io.NewSectionReader(self.reader, entry.offset, entry.size)
	return kind, entry.size, &gitObjectReader{
		file: io.NopCloser(nil), inflater: io.NopCloser(content), reader: bufio.NewReader(content), remaining: entry.size,
		hash: newEvsGitObjectHash(kind, entry.size), oid: oid,
	}, nil
}

// An object from the spool, else the store.
func (self *gitStoreWriter) open(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
	if self.pending(oid) {
		return self.openEntry(oid)
	}
	return self.store.open(ctx, oid)
}

// Moves what is spooled into the store: loose where it is under StoreLooseObjectCount objects, else a pack.
func (self *gitStoreWriter) flush(ctx context.Context) error {
	if len(self.order) == 0 {
		return nil
	}
	if len(self.order) < self.store.settings.StoreLooseObjectCount {
		for _, oid := range self.order {
			if err := func() error {
				kind, size, content, err := self.openEntry(oid)
				if err != nil {
					return err
				}
				defer content.Close()
				written, err := self.loose.WriteGitObjectFrom(kind, content, size)
				if err == nil && written != oid {
					err = fmt.Errorf("%w: a spooled object that is not its oid", ErrGitObjectCorrupt)
				}
				return err
			}(); err != nil {
				return err
			}
		}
	} else {
		inputs := make([]*gitPackInput, 0, len(self.order))
		oidInputs := map[EvsGitOid]*gitPackInput{}
		for _, oid := range self.order {
			entry := self.entries[oid]
			input := &gitPackInput{oid: oid, packType: entry.packType, size: entry.size}
			inputs, oidInputs[oid] = append(inputs, input), input
		}
		// by several goroutines at once, and not held to the oid, since the whole pack is read back against its oids
		open := func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
			entry := self.entries[oid]
			if entry == nil {
				return "", 0, nil, ErrEvsGitObjectMissing
			}
			return gitPackKind(entry.packType), entry.size, io.NopCloser(io.NewSectionReader(self.reader, entry.offset, entry.size)), nil
		}
		if err := gitPackNames(ctx, inputs, oidInputs, open); err != nil {
			return err
		}
		if _, err := self.store.writePack(ctx, inputs, open, true); err != nil {
			return gitPathlessError(err)
		}
	}
	self.entries, self.order, self.byteCount = map[EvsGitOid]*gitSpoolEntry{}, nil, 0
	return self.spool.Truncate(0)
}

// Moves the rest into the store and drops the spool.
func (self *gitStoreWriter) Finish(ctx context.Context) error {
	err := self.flush(ctx)
	self.Abort()
	return err
}

// Drops the spool and what it still holds.
func (self *gitStoreWriter) Abort() {
	if self.spool == nil {
		return
	}
	self.reader.Close()
	self.spool.Close()
	self.store.fileSystem.Remove(self.spoolName)
	self.spool, self.reader = nil, nil
	self.entries, self.order, self.byteCount = map[EvsGitOid]*gitSpoolEntry{}, nil, 0
}

// Opens an object by its oid.
type gitObjectOpen func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error)

// An object opened and read whole.
func gitReadObject(ctx context.Context, open gitObjectOpen, oid EvsGitOid) (*gitPackedObject, error) {
	kind, size, content, err := open(ctx, oid)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	buffer := bytes.NewBuffer(make([]byte, 0, size))
	if _, err := io.Copy(buffer, content); err != nil {
		return nil, err
	}
	return &gitPackedObject{kind: kind, content: buffer.Bytes()}, nil
}

// Gives each input the hash of a name one of the input trees gives it: the least of them, so equal inputs pack alike.
func gitPackNames(ctx context.Context, inputs []*gitPackInput, oidInputs map[EvsGitOid]*gitPackInput, open gitObjectOpen) error {
	for _, input := range inputs {
		if input.packType != evsGitPackTree {
			continue
		}
		tree, err := gitReadObject(ctx, open, input.oid)
		if err != nil {
			return err
		}
		entries, err := EvsGitTreeRead(tree.content)
		if err != nil {
			// a tree no reader takes packs as it is, naming nothing
			continue
		}
		for _, entry := range entries {
			if named := oidInputs[entry.Oid]; named != nil {
				if hashed := gitPackNameHash(entry.Name); named.nameHash == 0 || hashed < named.nameHash {
					named.nameHash = hashed
				}
			}
		}
	}
	return nil
}

// Packs inputs, read by open, into the store: the pack written beside the others, made durable, read back object by
// object, then given its name, its index after it. Answers its name with no extension. shared says that open may be
// called by several goroutines at once, and so the pack is built in parts.
func (self *GitStore) writePack(ctx context.Context, inputs []*gitPackInput, open gitObjectOpen, shared bool) (string, error) {
	temps := []string{}
	defer func() {
		for _, temp := range temps {
			self.fileSystem.Remove(temp)
		}
	}()
	write := func(content func(out io.Writer) error) (string, error) {
		name := gitPacksDirectory + "/" + gitStoreTempPrefix + NewId().String()
		file, err := self.fileSystem.Create(name, 0o600, true)
		if err != nil {
			return "", err
		}
		temps = append(temps, name)
		if err := content(file); err != nil {
			file.Close()
			return "", err
		}
		if err := file.Sync(); err != nil {
			file.Close()
			return "", err
		}
		return name, file.Close()
	}
	builder := &gitPackBuilder{
		settings: self.settings,
		read: func(ctx context.Context, oid EvsGitOid) (*gitPackedObject, error) {
			return gitReadObject(ctx, open, oid)
		},
		open: func(ctx context.Context, oid EvsGitOid) (*gitPackStream, error) {
			_, _, content, err := open(ctx, oid)
			if err != nil {
				return nil, err
			}
			return &gitPackStream{Reader: content, Closer: content}, nil
		},
	}
	if shared {
		builder.part = self.writePart
	}
	rows, sum := []gitPackIndexRow(nil), [20]byte{}
	packTemp, err := write(func(out io.Writer) (err error) {
		rows, sum, err = builder.build(ctx, inputs, out)
		return err
	})
	if err != nil {
		return "", err
	}
	indexTemp, err := write(func(out io.Writer) error { return gitWritePackIndex(out, rows, sum) })
	if err != nil {
		return "", err
	}
	if err := self.checkPack(ctx, packTemp, indexTemp, len(inputs), builder.partOffsets); err != nil {
		return "", err
	}
	name := "pack-" + hex.EncodeToString(sum[:])
	return name, self.installPack(packTemp, indexTemp, name)
}

// Writes one part of a pack by build into a file beside the packs, answered open to read; it goes once closed.
func (self *GitStore) writePart(build func(out io.Writer) error) (io.ReadCloser, error) {
	name := gitPacksDirectory + "/" + gitStoreTempPrefix + NewId().String()
	file, err := self.fileSystem.Create(name, 0o600, true)
	if err != nil {
		return nil, err
	}
	err = build(file)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	var content io.ReadCloser
	if err == nil {
		content, err = self.fileSystem.Open(name)
	}
	if err != nil {
		self.fileSystem.Remove(name)
		return nil, err
	}
	return &gitPackPart{ReadCloser: content, remove: func() error { return self.fileSystem.Remove(name) }}, nil
}

// One part of a pack, open to read.
type gitPackPart struct {
	io.ReadCloser
	remove func() error
}

// Closes the part's file and removes it.
func (self *gitPackPart) Close() error {
	return errors.Join(self.ReadCloser.Close(), self.remove())
}

// Gives a checked pack and its index their names, the index last: a pack is one of the store's once its index stands.
func (self *GitStore) installPack(packTemp string, indexTemp string, name string) error {
	testHookBarrier("git.store_pack", "")
	if err := self.fileSystem.Rename(packTemp, gitPacksDirectory+"/"+name+".pack"); err != nil {
		return err
	}
	testHookBarrier("git.store_index", "")
	if err := self.fileSystem.Rename(indexTemp, gitPacksDirectory+"/"+name+".idx"); err != nil {
		return err
	}
	self.host.syncDirectory("objects/pack")
	_, err := self.refresh()
	return err
}

// Reads a pack just written back whole (gitCheckPack), by its temporary names.
func (self *GitStore) checkPack(ctx context.Context, packTemp string, indexTemp string, count int, partOffsets []int64) error {
	pack, err := self.openPackFiles(path.Base(packTemp), indexTemp, packTemp)
	if err != nil {
		return err
	}
	defer pack.Close()
	limits := self.packs.limits
	limits.objectByteCount = self.wideByteCount
	return gitCheckPack(ctx, pack, count, limits, partOffsets)
}

// A worktree as the store registers it (ur/worktrees/<id>).
type gitStoreWorktree struct {
	// Its directory on this host.
	Directory string `json:"directory"`
	// Whether it goes with an agent's workspace, so a directory gone means a worktree gone.
	Temporary bool `json:"temporary,omitempty"`
	// Whether stock git or jj made it (evs_local_lend.go): what it reaches can't be told, so nothing is pruned while it
	// stands.
	Stock bool `json:"stock,omitempty"`
	// When a command last registered it, or gc last found it.
	SeenMs int64 `json:"seen_ms"`
}

// Keeps a worktree's registration and the tips it reaches in the store: every tip a ref before any superseded one goes.
func (self *GitStore) register(id Id, worktree *gitStoreWorktree, tips []EvsGitOid) error {
	name, held := gitStoreWorktreesDirectory+"/"+id.String(), &gitStoreWorktree{}
	if content, err := gitReadFile(self.fileSystem, name, self.settings.StateFileByteCount); err == nil && json.Unmarshal(content, held) == nil {
		// a command of ours in a clone that stock git made leaves it one
		worktree.Stock = worktree.Stock || held.Stock
	}
	content, err := json.Marshal(worktree)
	if err != nil {
		return err
	}
	if err := gitWriteFileAtomic(self.fileSystem, gitStoreDirectory, name, content, 0o600, true); err != nil {
		return err
	}
	directory := ".git/" + gitStoreWorktreeRefs + id.String()
	registered, err := self.registeredTips(id)
	if err != nil {
		return err
	}
	stale := map[EvsGitOid]bool{}
	for _, tip := range registered {
		stale[tip] = true
	}
	for _, tip := range tips {
		if stale[tip] {
			delete(stale, tip)
			continue
		}
		// stock git's pack-refs may take the directory between the two steps, once
		for again := true; ; again = false {
			if err := self.fileSystem.MkdirAll(directory, 0o700); err != nil {
				return err
			}
			err := gitWriteFileAtomic(self.fileSystem, gitStoreDirectory, directory+"/"+tip.String(), []byte(tip.String()+"\n"), 0o600, true)
			if again && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			break
		}
	}
	self.host.syncDirectory(gitStoreWorktreeRefs + id.String())
	for tip := range stale {
		if err := self.refs.Delete(gitStoreWorktreeRefs+id.String()+"/"+tip.String(), &tip); err != nil && !errors.Is(err, ErrGitRefMoved) {
			return err
		}
	}
	return nil
}

// Whether the store knows a worktree of id.
func (self *GitStore) registered(id Id) (bool, error) {
	_, err := self.fileSystem.Lstat(gitStoreWorktreesDirectory + "/" + id.String())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Every registered worktree, by id. One whose file does not read is answered with a nil value.
func (self *GitStore) worktrees() (map[Id]*gitStoreWorktree, error) {
	entries, err := self.fileSystem.ReadDir(gitStoreWorktreesDirectory)
	if err != nil {
		return nil, err
	}
	registered := map[Id]*gitStoreWorktree{}
	for _, entry := range entries {
		id, err := ParseId(entry.Name())
		if err != nil {
			continue
		}
		worktree := &gitStoreWorktree{}
		content, err := gitReadFile(self.fileSystem, gitStoreWorktreesDirectory+"/"+entry.Name(), self.settings.StateFileByteCount)
		if errors.Is(err, fs.ErrNotExist) {
			// forgotten since the listing
			continue
		}
		if err != nil || json.Unmarshal(content, worktree) != nil || !filepath.IsAbs(worktree.Directory) {
			worktree = nil
		}
		registered[id] = worktree
	}
	return registered, nil
}

// The tips a registered worktree reaches, as its refs keep them.
func (self *GitStore) registeredTips(id Id) ([]EvsGitOid, error) {
	refs, err := self.refs.List(gitStoreWorktreeRefs + id.String() + "/")
	if err != nil {
		return nil, err
	}
	tips := []EvsGitOid{}
	for _, ref := range refs {
		tips = append(tips, ref.Oid)
	}
	return tips, nil
}

// Drops a worktree's registration and its refs, the exclusive lock held or the worktree's own command running.
func (self *GitStore) forget(id Id) error {
	refs, err := self.refs.List(gitStoreWorktreeRefs + id.String() + "/")
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if err := self.refs.Delete(ref.Name, nil); err != nil {
			return err
		}
	}
	gitRemoveAll(self.fileSystem, ".git/"+gitStoreWorktreeRefs+id.String())
	if err := self.fileSystem.Remove(gitStoreWorktreesDirectory + "/" + id.String()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
