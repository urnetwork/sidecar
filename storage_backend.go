//go:build !sidecar_http && !sidecar_page && !ios_extension

// A local store's backend (§11.13.1's backend row, D-EVS-72; owner decision 816): objects kept as files in one directory,
// behind the same Blobs interface that hosted evs has over the file clusters. A Community holder's storage service runs
// evs's and gkm's own code on it. It keeps every promise host_blobs.go makes, and sidecartest's blobsuite passes on it
// unchanged (D-TEST-19).
//
//	one process    Opening a store takes its lock file, and a second opener is refused (ErrStorageHeld). So this
//	               process's own locks put the requests on a key in order (storage_backend_locks.go).
//	conditions     A create, a replace or a delete is checked against the file on disk, under the key's lock.
//	whole or not   A write goes to a new file in .tmp/ and is synced. A rename then gives it its key's name, and the
//	               directory is synced before the write answers. After a kill or a power cut, the key holds the old
//	               object or the new one, whole. A write that cannot sync, or that the disk has no room for, changes
//	               nothing and answers BlobUnknownError (storage_backend_object.go).
//	settle         A write keeps its key until it has landed or never will. Its deadline is checked as it takes the key
//	               and again just before it lands. So §19.6's rules hold, and SettlePassed answers true.
//	lists          A list waits for the writes under it to finish, holds new ones back, and walks the directories in
//	               key order. It is whole or it fails (storage_backend_list.go).
//	restarts       Opening a store first syncs whatever the last process was in the middle of, and only then serves
//	               anything (storage_backend_intents.go).
//
// If a directory sync fails after a rename, nobody can know whether a power cut would keep the new name. So the store has
// failed: every later call answers ErrStorageFailed until the store is opened again (storage-plan-store-layout-files,
// QD-1574).
//
// Two clusters share the one directory: "local", the metadata cluster that place/ names, and "local-segments", the segment
// cluster. Both ids freeze with store format 1, whose layout storage_format.go gives. No key is kept here, and nothing is
// sealed or opened: a file holds the bytes evs was given (I-1).
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"strings"
	"sync"
	"time"
)

var (
	// A directory sync failed, so what the store shows may not outlive a power cut. Every call fails until the store is
	// opened again.
	ErrStorageFailed = errors.New("storage: the store failed and must be opened again")
	// A call on a closed store.
	ErrStorageClosed = errors.New("storage: the store is closed")
	// A request whose deadline passed before the store took it, or before it landed: it took no effect.
	errStorageDeadline = errors.New("storage: a request past its deadline")
)

// A local store's clusters, the names place/ and the engines know them by. They freeze with store format 1.
const (
	StorageMetadataClusterId = "local"
	StorageSegmentClusterId  = "local-segments"
)

// How a store's backend runs.
type StorageBackendSettings struct {
	// The format's limits.
	Format *StorageFormatSettings
	// §19.6's store request deadline, 10 s, as both hosted clusters have it: what a request may take to be served, its
	// wait for its key included.
	RequestTimeout time.Duration
	// How long past its last byte a streamed PUT may take to land: 40 s, the hosted store's.
	StreamTimeout time.Duration
	// What one stream holds of its body at a time, 64 KiB, well under §11.15's working set. Must be positive, as each
	// of these must.
	CopyByteCount int
	// The most names a LIST holds of one directory at a time, 256. A LIST holds one such set for each level it is in,
	// so a page over the deepest tree stays under a quarter of §11.15's 4 MiB.
	ListChunkCount int
	// How many names one read of a directory asks for, 256.
	ListReadCount int
	// How many files a count of the store's bytes looks at while it holds writes back, 256.
	CountPageCount int
	// The longest control file, 1 MiB: a migration's record of every repo it moves.
	ControlMaxByteCount int
	// How many directories are remembered as durable, 4,096, about 400 KiB. One forgotten costs a sync.
	DurableDirectoryCount int
	// How many parent directories recovery can keep open. Beyond that depth it closes each parent before descending
	// and resumes by name. Zero uses that method at every level.
	RecoveryOpenDirectoryCount int
	// One slot of the notes of writes in progress, 4 KiB: more than any path, whose bytes are three times its key's at
	// most.
	IntentSlotByteCount int
	// How a request waits for its key, given the wait to make. Nil makes it as it is. A wait for a key passes no
	// barrier, so a test whose schedule runs one actor at a time hands its turn on here for as long as it takes.
	Blocking func(wait func())
	// The optional writer of this store's field-free support events.
	SupportLog SupportLogWriter
}

// A store's values on any device, a fresh value each call.
func DefaultStorageBackendSettings() *StorageBackendSettings {
	return &StorageBackendSettings{
		Format:                     DefaultStorageFormatSettings(),
		RequestTimeout:             10 * time.Second,
		StreamTimeout:              40 * time.Second,
		CopyByteCount:              64 * 1024,
		ListChunkCount:             256,
		ListReadCount:              256,
		CountPageCount:             256,
		ControlMaxByteCount:        1024 * 1024,
		DurableDirectoryCount:      4096,
		RecoveryOpenDirectoryCount: 64,
		IntentSlotByteCount:        4 * 1024,
	}
}

// Whether a store can run by the settings and a note's slot is long enough for any path.
func (self *StorageBackendSettings) validate() error {
	if self.Format == nil {
		return errors.New("storage: settings with no format")
	}
	if self.Format.MetadataMaxByteCount < 0 || math.MaxUint16 < self.Format.MetadataMaxByteCount {
		return fmt.Errorf("storage: a setting MetadataMaxByteCount of %d", self.Format.MetadataMaxByteCount)
	}
	if self.RecoveryOpenDirectoryCount < 0 {
		return fmt.Errorf("storage: a setting RecoveryOpenDirectoryCount of %d", self.RecoveryOpenDirectoryCount)
	}
	for name, value := range map[string]int64{
		"RequestTimeout":        int64(self.RequestTimeout),
		"StreamTimeout":         int64(self.StreamTimeout),
		"CopyByteCount":         int64(self.CopyByteCount),
		"ListChunkCount":        int64(self.ListChunkCount),
		"ListReadCount":         int64(self.ListReadCount),
		"CountPageCount":        int64(self.CountPageCount),
		"ControlMaxByteCount":   int64(self.ControlMaxByteCount),
		"DurableDirectoryCount": int64(self.DurableDirectoryCount),
		"KeyMaxByteCount":       int64(self.Format.KeyMaxByteCount),
		"NameMaxByteCount":      int64(self.Format.NameMaxByteCount),
	} {
		if value <= 0 {
			return fmt.Errorf("storage: a setting %s of %d", name, value)
		}
	}
	// The encoding can expand each key byte to three path bytes. The journal uses a uint16 path length.
	if math.MaxUint16/3 < self.Format.KeyMaxByteCount {
		return fmt.Errorf("storage: a setting KeyMaxByteCount of %d", self.Format.KeyMaxByteCount)
	}
	pathMaxByteCount := 3 * self.Format.KeyMaxByteCount
	if self.IntentSlotByteCount < storageIntentHeaderByteCount+pathMaxByteCount {
		return fmt.Errorf("storage: a setting IntentSlotByteCount of %d", self.IntentSlotByteCount)
	}
	return nil
}

var (
	_ BlobStore              = (*storageBlobStore)(nil)
	_ BlobCluster            = (*storageCluster)(nil)
	_ StorageSequenceCeiling = (*StorageBackend)(nil)
)

// One open store: see the file header.
type StorageBackend struct {
	root        StorageRoot
	held        io.Closer
	clock       Clock
	settings    *StorageBackendSettings
	supportLog  SupportLogWriter
	locks       *storageLocks
	directories *storageDirectories
	intents     *storageIntents
	// closes as Close begins, so a request waiting for its key gives up
	closing chan struct{}

	stateLock sync.Mutex
	isClosed  bool
	// the directory sync that failed, nil while none has
	failure error
	// requests at work on the store's files, and what Close waits on while there are some
	callCount int
	callsDone chan struct{}
	// the bytes of every object's file, as far as they are counted
	byteCount int64
	// whether byteCount is of the whole store
	isCounted bool
	// a count under way, nil otherwise
	counting *storageCounting
}

// A count of the store's bytes under way: the files up to cursor, and what writes changed of them since.
type storageCounting struct {
	cursor    string
	byteCount int64
}

// Opens the store in directory of storageFs, made when it is missing. clock and settings may be nil for real time and the
// defaults. ErrStorageHeld while another process, or another open store of this one, has it; ErrStorageFormat for a
// directory that is no store, or one a later release wrote. Nothing in the store is served until everything the last
// process left under way is durable.
func OpenStorageBackend(storageFs StorageFs, directory string, clock Clock, settings *StorageBackendSettings) (_ *StorageBackend, err error) {
	if settings == nil {
		settings = DefaultStorageBackendSettings()
	}
	supportLog := SupportLogOrNone(settings.SupportLog)
	defer func() {
		if err != nil {
			supportLog.Event(SupportLogCodeStorageOpenFailed)
		}
	}()
	if err := settings.validate(); err != nil {
		return nil, err
	}
	root, err := storageFs.OpenStorageRoot(directory)
	if err != nil {
		return nil, err
	}
	// the lock first: a store another process has is not touched
	held, err := root.Lock(storageLockName)
	if err != nil {
		root.Close()
		return nil, err
	}
	self := &StorageBackend{
		root:       root,
		held:       held,
		clock:      clockOrReal(clock),
		settings:   settings,
		supportLog: supportLog,
		locks:      newStorageLocks(),
		intents:    newStorageIntents(root, settings.IntentSlotByteCount),
		closing:    make(chan struct{}),
	}
	self.directories = newStorageDirectories(root, settings.DurableDirectoryCount, self.fail)
	if err := self.open(); err != nil {
		held.Close()
		root.Close()
		return nil, err
	}
	return self, nil
}

// Checks or writes the format file, makes durable what the last process was in the middle of, and sweeps its temp files.
func (self *StorageBackend) open() error {
	isNew, err := self.checkFormat()
	if err != nil {
		return err
	}
	if err := self.root.MakeDirectory(storageTempName); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if isNew {
		if err := self.writeFormat(); err != nil {
			return err
		}
	}
	layout := self.intents.layout()
	previous, err := self.readFile(storageIntentLayoutName, len(layout))
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, ErrStorageDamaged) {
		return err
	}
	notesCoverStore := bytes.Equal(layout, previous)
	if notesCoverStore {
		// The store root may hold a pending format or control file change.
		if err := self.root.SyncDirectory("."); err != nil {
			return err
		}
		if err := self.intents.recover(func(path string) error {
			return self.syncStanding(storagePathDirectory(path))
		}); err != nil {
			return err
		}
	} else if !isNew {
		self.supportLog.Event(SupportLogCodeStorageFullRecoveryScan)
		if err := self.syncDirectoryTree(".", 0); err != nil {
			return err
		}
	}
	if err := self.sweepTemp(); err != nil {
		return err
	}
	if !notesCoverStore {
		return self.intents.recordLayout(layout)
	}
	return nil
}

// Syncs a directory, or the nearest that stands above it.
func (self *StorageBackend) syncStanding(directory string) error {
	for {
		err := self.root.SyncDirectory(directory)
		if directory == "." || !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		directory = storagePathDirectory(directory)
	}
}

// Whether the directory holds nothing yet, so a store may be made of it. Any other must name this release's format.
func (self *StorageBackend) checkFormat() (isNew bool, err error) {
	content, err := self.readFile(storageFormatName, len(storageFormatContent(storageFormatVersion))+16)
	if errors.Is(err, fs.ErrNotExist) {
		isNew, err := self.holdsNothing()
		if err != nil {
			return false, err
		}
		if !isNew {
			return false, fmt.Errorf("%w: files and no format", ErrStorageFormat)
		}
		return true, nil
	}
	if errors.Is(err, ErrStorageDamaged) {
		return false, fmt.Errorf("%w: a format file of another form", ErrStorageFormat)
	}
	if err != nil {
		return false, err
	}
	version, err := parseStorageFormat(content)
	if err != nil {
		return false, err
	}
	if version != storageFormatVersion {
		return false, fmt.Errorf("%w: store format %d", ErrStorageFormat, version)
	}
	return false, nil
}

// Writes the format file, the first of a new store.
func (self *StorageBackend) writeFormat() error {
	temp, err := self.newTemp(storageFormatName)
	if err != nil {
		return err
	}
	defer temp.discard()
	if err := temp.write([]byte(storageFormatContent(storageFormatVersion))); err != nil {
		return err
	}
	if err := temp.finish(); err != nil {
		return err
	}
	if err := self.root.Rename(temp.name, storageFormatName); err != nil {
		return err
	}
	temp.name = ""
	return self.root.SyncDirectory(".")
}

// Whether the directory holds no file of a store's: the lock, .tmp/ and names no store writes aside.
func (self *StorageBackend) holdsNothing() (bool, error) {
	holdsNothing := true
	err := self.readNames(context.Background(), ".", self.settings.ListReadCount, false, func(entry StorageDirectoryEntry) error {
		if _, ok := parseStoragePartName(entry.Name); ok && entry.Name != storageLockName {
			holdsNothing = false
		}
		return nil
	})
	return holdsNothing, err
}

// Removes the previous journal and sweeps the last process's temporary files. The journal name must be available
// before any new write can record its intent.
func (self *StorageBackend) sweepTemp() error {
	if err := self.intents.remove(storageIntentsName); err != nil {
		return err
	}
	return self.readNames(context.Background(), storageTempName, self.settings.ListReadCount, false, func(entry StorageDirectoryEntry) error {
		name := storageTempName + "/" + entry.Name
		if name != storageIntentLayoutName {
			self.root.Remove(name)
		}
		return nil
	})
}

// Visits the entries in a directory. A missing directory can be treated as empty only before its iteration begins.
func (self *StorageBackend) readNames(ctx context.Context, directory string, readCount int, allowMissing bool, visit func(entry StorageDirectoryEntry) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	opened, err := self.root.OpenDirectory(directory)
	if allowMissing && errors.Is(err, fs.ErrNotExist) {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	defer opened.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := opened.Next(readCount)
		if cancelErr := ctx.Err(); cancelErr != nil {
			return cancelErr
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := visit(entry); err != nil {
				return err
			}
		}
	}
}

// A small file whole, ErrStorageDamaged past maxByteCount.
func (self *StorageBackend) readFile(name string, maxByteCount int) ([]byte, error) {
	file, err := self.root.OpenFile(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Info()
	if err != nil {
		return nil, err
	}
	if info.Kind != StorageFileRegular || int64(maxByteCount) < info.ByteCount {
		return nil, fmt.Errorf("%w: not a file this short", ErrStorageDamaged)
	}
	content := make([]byte, info.ByteCount)
	if _, err := file.ReadAt(content, 0); err != nil && err != io.EOF {
		return nil, err
	}
	return content, nil
}

// Ends the store's use: waits for the requests at work, refuses the rest, and gives up the lock.
func (self *StorageBackend) Close() error {
	callsDone := make(chan struct{})
	wasClosed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.isClosed {
			return true
		}
		self.isClosed = true
		close(self.closing)
		if self.callCount == 0 {
			close(callsDone)
		} else {
			self.callsDone = callsDone
		}
		return false
	}()
	if wasClosed {
		return nil
	}
	<-callsDone
	self.intents.close(self.Failure() == nil)
	return errors.Join(self.held.Close(), self.root.Close())
}

// Why the store failed, nil while it has not.
func (self *StorageBackend) Failure() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.failure
}

// Fails the store for good, by a directory sync that failed.
func (self *StorageBackend) fail(err error) {
	self.stateLock.Lock()
	if self.failure != nil {
		self.stateLock.Unlock()
		return
	}
	self.failure = err
	self.stateLock.Unlock()
	self.supportLog.Event(SupportLogCodeStorageDirectorySyncFailed)
}

// Whether the store may still be used.
func (self *StorageBackend) usableWithLock() error {
	if self.failure != nil {
		return fmt.Errorf("%w: %w", ErrStorageFailed, self.failure)
	}
	if self.isClosed {
		return ErrStorageClosed
	}
	return nil
}

// Takes a place among the requests at work, until end.
func (self *StorageBackend) begin() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.usableWithLock(); err != nil {
		return err
	}
	self.callCount += 1
	return nil
}

// Whether a request at work may still touch the store: it may have failed since the request began.
func (self *StorageBackend) usable() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failure != nil {
		return fmt.Errorf("%w: %w", ErrStorageFailed, self.failure)
	}
	return nil
}

// Gives the place back.
func (self *StorageBackend) end() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.callCount -= 1
	if self.callCount == 0 && self.callsDone != nil {
		close(self.callsDone)
		self.callsDone = nil
	}
}

// Whether a deadline has passed by the store's clock. The zero time is none.
func (self *StorageBackend) isPast(deadline time.Time) bool {
	return !deadline.IsZero() && !self.clock.Now().Before(deadline)
}

// Takes a lock, waiting for what came before it: until ctx ends, the store closes, or deadline passes, when the key is
// held by a request that has not settled (ErrBlobHeld). The zero deadline is none.
func (self *StorageBackend) lock(ctx context.Context, mode storageLockMode, key string, deadline time.Time) (release func(), err error) {
	request, isHeld := self.locks.request(mode, key)
	if !isHeld {
		timedOut := make(chan struct{})
		if !deadline.IsZero() {
			stop := ClockAfterFuncAtAsync(self.clock, deadline, func() { close(timedOut) })
			defer stop()
		}
		self.blocking(func() {
			select {
			case <-request.held:
			case <-ctx.Done():
				err = ctx.Err()
			case <-self.closing:
				err = ErrStorageClosed
			case <-timedOut:
				err = ErrBlobHeld
			}
		})
	}
	if err == nil {
		err = self.usable()
	}
	if err != nil {
		self.locks.release(request)
		return nil, err
	}
	return func() { self.locks.release(request) }, nil
}

// Makes a wait as the settings say.
func (self *StorageBackend) blocking(wait func()) {
	if self.settings.Blocking != nil {
		self.settings.Blocking(wait)
		return
	}
	wait()
}

// The store's clusters, for a ServiceHost.Blobs.
func (self *StorageBackend) BlobStore() BlobStore {
	return &storageBlobStore{backend: self}
}

// One store's two clusters.
type storageBlobStore struct {
	backend *StorageBackend
}

// One of the two clusters.
func (self *storageBlobStore) Cluster(clusterId string) (BlobCluster, error) {
	switch clusterId {
	case StorageMetadataClusterId, StorageSegmentClusterId:
		return &storageCluster{backend: self.backend, clusterId: clusterId}, nil
	}
	return nil, ErrBlobClusterUnknown
}

// The one metadata cluster.
func (self *storageBlobStore) FirstCluster() (BlobCluster, error) {
	return self.Cluster(StorageMetadataClusterId)
}

// The segment cluster.
func (self *storageBlobStore) SegmentCluster() (BlobCluster, error) {
	return self.Cluster(StorageSegmentClusterId)
}

// The one metadata cluster's id.
func (self *storageBlobStore) MetadataClusterIds() []string {
	return []string{StorageMetadataClusterId}
}

// The one metadata cluster's id: a store has nowhere else to place a repo.
func (self *storageBlobStore) NewRepoClusterId() string {
	return StorageMetadataClusterId
}

// The disk the store is on.
func (self *StorageBackend) DiskSpace() (*StorageDiskSpace, error) {
	if err := self.begin(); err != nil {
		return nil, err
	}
	defer self.end()
	return self.root.DiskSpace()
}

// The bytes of every object's file, headers included, and whether they are all counted: from its open until CountBytes
// first ends, the store knows only what was written since.
func (self *StorageBackend) ByteCount() (byteCount int64, isCounted bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.byteCount, self.isCounted
}

// A file of key grew, or shrank, by byteCount.
func (self *StorageBackend) noteBytes(key string, byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.byteCount += byteCount
	// past the cursor the count will see the file itself
	if self.counting != nil && key <= self.counting.cursor {
		self.counting.byteCount += byteCount
	}
}

// A control file whole, ErrBlobNotFound for none: "sequence", or migrate/ and a record's name.
func (self *StorageBackend) ReadControl(ctx context.Context, name string) ([]byte, error) {
	path, err := storageControlPath(name, self.settings.Format)
	if err != nil {
		return nil, err
	}
	if err := self.begin(); err != nil {
		return nil, err
	}
	defer self.end()
	release, err := self.lock(ctx, storageLockShared, name, time.Time{})
	if err != nil {
		return nil, err
	}
	defer release()
	content, err := self.readFile(path, self.settings.Format.headerMaxByteCount()+self.settings.ControlMaxByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrBlobNotFound
	}
	if err != nil {
		return nil, err
	}
	header, headerByteCount, err := parseStorageHeader(name, content, int64(len(content)), self.settings.Format)
	if err != nil {
		return nil, err
	}
	body := content[headerByteCount:]
	if sha256.Sum256(body) != header.bodySha256 {
		return nil, fmt.Errorf("%w: a control file's bytes", ErrStorageDamaged)
	}
	return body, nil
}

// Puts a control file in place of any before it, whole and durable once this returns nil. One that fails may hold
// either.
func (self *StorageBackend) WriteControl(ctx context.Context, name string, body []byte) error {
	path, err := storageControlPath(name, self.settings.Format)
	if err != nil {
		return err
	}
	if self.settings.ControlMaxByteCount < len(body) {
		return fmt.Errorf("%w: a control file of %d bytes", ErrStorageKey, len(body))
	}
	if err := self.begin(); err != nil {
		return err
	}
	defer self.end()
	release, err := self.lock(ctx, storageLockExclusive, name, time.Time{})
	if err != nil {
		return err
	}
	defer release()
	temp, err := self.newTemp(name)
	if err != nil {
		return err
	}
	defer temp.discard()
	if _, err := self.writeObject(temp, name, body, sha256.Sum256(body), nil); err != nil {
		return err
	}
	return self.land(temp, name, path, time.Time{})
}

// Removes a control file, durably once this returns nil. None there is nil too.
func (self *StorageBackend) DeleteControl(ctx context.Context, name string) error {
	path, err := storageControlPath(name, self.settings.Format)
	if err != nil {
		return err
	}
	if err := self.begin(); err != nil {
		return err
	}
	defer self.end()
	release, err := self.lock(ctx, storageLockExclusive, name, time.Time{})
	if err != nil {
		return err
	}
	defer release()
	_, err = self.removeFile(name, path, time.Time{})
	return err
}

// Migration control names after the full control name after, in key order, and whether more follow. A page holds
// at most limit and at most ListChunkCount names. The caller can resume a migration after it receives the page.
func (self *StorageBackend) MigrateControls(ctx context.Context, after string, limit int) ([]string, bool, error) {
	if limit <= 0 {
		return nil, false, fmt.Errorf("a migration list limit of %d", limit)
	}
	if err := self.begin(); err != nil {
		return nil, false, err
	}
	defer self.end()
	release, err := self.lock(ctx, storageLockList, storageMigratePrefix, time.Time{})
	if err != nil {
		return nil, false, err
	}
	defer release()
	pageCount := min(limit, self.settings.ListChunkCount)
	names := []string{}
	more := false
	err = self.readNames(ctx, storageMigrateName, self.settings.ListReadCount, true, func(entry StorageDirectoryEntry) error {
		part, ok := parseStoragePartName(entry.Name)
		if !ok || entry.Kind != StorageFileRegular {
			return nil
		}
		name := storageMigratePrefix + part
		if name <= after {
			return nil
		}
		var dropped bool
		names, dropped = storageInsertInPage(names, name, pageCount, strings.Compare)
		more = more || dropped
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return names, more, nil
}

// The push sequence's ceiling as last written, 0 for a store that has none yet (StorageSequenceCeiling, §11.10).
func (self *StorageBackend) ReadSequenceCeiling() (uint64, error) {
	body, err := self.ReadControl(context.Background(), storageSequenceName)
	if errors.Is(err, ErrBlobNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if len(body) != 8 {
		return 0, fmt.Errorf("%w: a sequence of %d bytes", ErrStorageDamaged, len(body))
	}
	return binary.BigEndian.Uint64(body), nil
}

// Replaces the push sequence's ceiling, answering once a restart would read it back (StorageSequenceCeiling, §11.10).
func (self *StorageBackend) WriteSequenceCeiling(ceiling uint64) error {
	return self.WriteControl(context.Background(), storageSequenceName, binary.BigEndian.AppendUint64(nil, ceiling))
}

// A file being written in .tmp/.
type storageTemp struct {
	backend *StorageBackend
	// empty once it was renamed away or removed
	name string
	// nil once it was closed
	file StorageFile
	// where the next write goes
	offset int64
}

// A new file in .tmp/, its name led by key's family, so a schedule can tell a head's from a segment's.
func (self *StorageBackend) newTemp(key string) (*storageTemp, error) {
	family, _, _ := strings.Cut(key, "/")
	family = storagePartName(family)
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	// a family as long as a name may be leaves no room for the rest
	name := hex.EncodeToString(random)
	if len(family)+1+len(name) <= self.settings.Format.NameMaxByteCount {
		name = family + "-" + name
	}
	name = storageTempName + "/" + name
	file, err := self.root.CreateFile(name)
	if err != nil {
		return nil, err
	}
	return &storageTemp{backend: self, name: name, file: file}, nil
}

// Appends body.
func (self *storageTemp) write(body []byte) error {
	count, err := self.file.WriteAt(body, self.offset)
	self.offset += int64(count)
	return err
}

// Syncs the file and closes it.
func (self *storageTemp) finish() error {
	if err := self.file.Sync(); err != nil {
		return err
	}
	file := self.file
	self.file = nil
	return file.Close()
}

// Closes the file and removes it, unless it took its key's name. One that will not go is swept at the next open.
func (self *storageTemp) discard() {
	if self.file != nil {
		self.file.Close()
		self.file = nil
	}
	if self.name != "" {
		self.backend.root.Remove(self.name)
		self.name = ""
	}
}
