//go:build !sidecar_http && !ios_extension

// What a full copy has and the network's storage doesn't (storage_copy_ahead.go) comes back into the storage in use by the page
// "Bring files back", as an export does (storage_bring_back.go). The copy is picked there in place of a folder, on its own
// device, and is an export then: this device signs its list, and everything after that is what happens to any other export.
//
//	folder   the export as a folder that is only read, out of the copy's own objects. Nothing is written a second time: each
//	         object stands in the folder as soon as the copy has it, and the list and the signed manifest are in memory
//	fork     an export whose log isn't a part of the storage's is refused as damaged. This one isn't: the entries that the
//	         storage lacks may be what was lost with its last holder, and this device replayed the copy's log itself. It is
//	         only read, by the keys this device has, so it changes nothing about who may do what
//	another  a copy of another storage of the network opens with the 12 words, as an export of one does
//	keeper   the copy is this file's alone while it is read: no pass, no taking over and no deleting of its directory meanwhile
//
// The copy itself stays as it was, whatever came in. Its person deletes it (storage_copy_delete.go).

package sidecar

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether this device keeps a copy that has what the network's storage doesn't.
func (self *Sidecar) keepsStorageCopyAhead() bool {
	record, err := self.storageCopiesRecord()
	if err != nil || record.Own == nil || record.Take != nil && record.Take.Stage != storageTakeRefused {
		return false
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	return copies.own != nil && copies.own.State == StorageCopyAhead
}

// A copy's objects as of when the copy was last whole.
type storageCopyFrozen struct {
	StorageExportFrozen
	time time.Time
}

// The moment at which the copy was frozen.
func (self *storageCopyFrozen) Time() time.Time {
	return self.time
}

// The export of a copy: see the file header.
type storageCopyFolder struct {
	ctx    context.Context
	source StorageExportObjects

	stateLock sync.Mutex
	// the export's directory and the files of its own in it, by name
	directory string
	files     map[string][]byte
	// the keys of what the copy's disk didn't give: the export doesn't have them (storage_unreadable.go)
	leftOut map[string]bool
}

// A file of the export's own, in memory until it is whole.
type storageCopyFolderWriter struct {
	bytes.Buffer
	folder *storageCopyFolder
	name   string
}

// Keeps the written file in the folder's memory, under the export's directory that its name begins with.
func (self *storageCopyFolderWriter) Commit() error {
	directory, _, _ := strings.Cut(self.name, "/")
	self.folder.stateLock.Lock()
	defer self.folder.stateLock.Unlock()
	self.folder.directory, self.folder.files[self.name] = directory, self.Bytes()
	return nil
}

// Does nothing: an unfinished file is never kept.
func (self *storageCopyFolderWriter) Abort() {}

// Only for the list and the manifest: every object is there already.
func (self *storageCopyFolder) CreateFile(name string) (StorageFolderWriter, error) {
	directory, file, _ := strings.Cut(name, "/")
	if _, _, ok := ParseStorageExportDirectoryName(directory); !ok || file != StorageExportListName && file != StorageExportManifestName {
		return nil, ErrStorageExportReadOnly
	}
	return &storageCopyFolderWriter{folder: self, name: name}, nil
}

// Opens a file of the export from what was written in memory, or else from the copy's objects.
func (self *storageCopyFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	self.stateLock.Lock()
	content, held := self.files[name]
	self.stateLock.Unlock()
	if held {
		return io.NopCloser(bytes.NewReader(content)), int64(len(content)), nil
	}
	directory, _, _ := strings.Cut(name, "/")
	if _, _, ok := ParseStorageExportDirectoryName(directory); !ok {
		return nil, 0, fs.ErrNotExist
	}
	key, ok := storageExportObjectKey(directory, name)
	if !ok || !EvsStoreObjectExportable(key) || self.isLeftOut(key) {
		return nil, 0, fs.ErrNotExist
	}
	object, err := self.source.Stat(self.ctx, key)
	if err != nil {
		return nil, 0, err
	}
	if object == nil {
		return nil, 0, fs.ErrNotExist
	}
	body, err := self.source.Open(self.ctx, object)
	if err != nil {
		return nil, 0, err
	}
	return body, object.ByteCount, nil
}

// Whether the export was made without the object at key.
func (self *storageCopyFolder) isLeftOut(key string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leftOut[key]
}

// Visits the export's files under a prefix, from memory and from the copy.
func (self *storageCopyFolder) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	self.stateLock.Lock()
	directory, own := self.directory, map[string]int64{}
	for name, content := range self.files {
		own[name] = int64(len(content))
	}
	self.stateLock.Unlock()
	below := func(name string) bool { return prefix == "" || strings.HasPrefix(name, prefix+"/") }
	for name, byteCount := range own {
		if below(name) {
			if err := visit(name, byteCount); err != nil {
				return err
			}
		}
	}
	if directory == "" {
		return nil
	}
	objects := newStorageObjectPager(self.ctx, func(ctx context.Context, after string) ([]*StorageObject, string, bool, error) {
		return storageListWithUnreadable(ctx, self.source, "", after, DefaultStorageCopySettings().PageCount)
	})
	for {
		object, err := objects.next()
		if err != nil || object == nil {
			return err
		}
		if object.Damaged || !EvsStoreObjectExportable(object.Key) || self.isLeftOut(object.Key) {
			continue
		}
		name, err := storageExportObjectName(directory, object.Key)
		if err != nil {
			return err
		}
		if below(name) {
			if err := visit(name, object.ByteCount); err != nil {
				return err
			}
		}
	}
}

// This device's copy as an export. close lets go of the copy, once nothing reads the folder any more.
func (self *Sidecar) openStorageCopyFolder(ctx context.Context) (_ *storageCopyFolder, _ func(), openErr error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, nil, ErrSidecarNoIdentity
	}
	copies := self.storageCopies()
	copies.stateLock.Lock()
	stop := copies.stop
	copies.stateLock.Unlock()
	if stop != nil {
		// a check of the copy that runs can wait
		stop()
	}
	copies.directoryLock.Lock()
	closes := []func(){copies.directoryLock.Unlock}
	letGo := func() {
		for i := range closes {
			closes[len(closes)-1-i]()
		}
	}
	defer func() {
		if openErr != nil {
			letGo()
		}
	}()
	record, err := self.storageCopiesRecord()
	if err != nil {
		return nil, nil, err
	}
	if record.Own == nil || !self.keepsStorageCopyAhead() {
		return nil, nil, errStorageCopyNone
	}
	copied, err := self.openOwnStorageCopy(ctx, record.Own)
	if err != nil {
		return nil, nil, err
	}
	closes = append(closes, func() {
		if err := copied.Close(); err != nil {
			self.log.Warningf("[storage]the full copy that was read closed with an error: %s", err)
		}
	})
	// also without what a refused taking over left in its log
	state, err := copied.release(ctx)
	if err != nil {
		return nil, nil, err
	}
	hold, err := copied.backend.HoldExport(ctx)
	if err != nil {
		return nil, nil, err
	}
	snapshot, err := NewStorageExportSnapshot(ctx, identity.NetworkId, &storageCopyFrozen{StorageExportFrozen: hold, time: time.UnixMilli(state.TakenMs)}, nil)
	if err != nil {
		hold.Release()
		return nil, nil, err
	}
	closes = append(closes, snapshot.Release)
	folder := &storageCopyFolder{ctx: ctx, source: snapshot, files: map[string][]byte{}}
	exported, err := ExportStorage(ctx, &StorageExportArgs{
		Source: snapshot, Folder: folder,
		Sign: func(body []byte) (*bridge.Signed, error) {
			return self.Sign(StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body, nil)
		},
	})
	if err != nil {
		return nil, nil, err
	}
	folder.stateLock.Lock()
	defer folder.stateLock.Unlock()
	folder.leftOut = map[string]bool{}
	for _, key := range exported.LeftOutKeys {
		folder.leftOut[key] = true
	}
	return folder, letGo, nil
}

// Checks this device's copy as a picked export (StorageBringBackActCheckCopy).
func (self *Sidecar) checkStorageBackCopy(ctx context.Context) error {
	var folder *storageCopyFolder
	var close func()
	if err := self.storageBackItem(ctx, func() (err error) {
		folder, close, err = self.openStorageCopyFolder(ctx)
		return err
	}); err != nil {
		return err
	}
	return self.checkStorageBack(ctx, folder, sync.OnceFunc(close))
}

// Whether picked is this device's own copy, whose log may have entries that the storage's lost.
func storageBackIsCopy(picked StorageFolder) bool {
	_, isCopy := picked.(*storageCopyFolder)
	return isCopy
}
