//go:build !sidecar_http && !ios_extension

// A local store's objects (§11.13.1's backend row, D-EVS-72): what each BlobCluster request does to one key.
//
// A write has its key's lock and takes these steps in order. §22.8's barriers stand before and after each one, keyed by
// the object's key (StorageBarrierKey).
//
//	write     The header, stamped with the time now, and the body go to a new file in .tmp/.
//	sync      The file's bytes are made durable.
//	rename    The deadline is checked one last time, and the file takes its key's name.
//	dirsync   The name is made durable. Only then does the write answer.
//
// If a step before the rename fails, the key is as it was. If the directory sync fails, the store has failed
// (storage_backend.go). A delete is one step, delete, and then the same dirsync.
//
// A streamed body is written before the key's lock is taken, since its sender may be slow. Its header is written last, so
// LastModified is when the object landed.
//
// A read opens its file under a lock that reads share, and then streams it with no lock. A later write gives the name to
// another file, so the reader still gets all of the object it opened. Reading a whole object checks its bytes against the
// header's hash. If the disk gave back other bytes, the read ends in ErrStorageDamaged and never in EOF.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// One cluster of a store: the same directory under either id.
type storageCluster struct {
	backend   *StorageBackend
	clusterId string
}

// The id place/ and the engines know it by.
func (self *storageCluster) ClusterId() string {
	return self.clusterId
}

// §19.6's store request deadline.
func (self *storageCluster) RequestTimeout() time.Duration {
	return self.backend.settings.RequestTimeout
}

// Always: one process holds the store and its key locks, so the settle rule holds by construction (§11.13.1).
func (self *storageCluster) SettlePassed() bool {
	return true
}

// Creates key, refused while a file has its name.
func (self *storageCluster) PutIfNoneMatch(ctx context.Context, key string, body []byte, options *BlobPutOptions) (string, error) {
	backend := self.backend
	if err := backend.validateOptions(options); err != nil {
		return "", err
	}
	newEtag := ""
	err := backend.serve(ctx, key, storageLockExclusive, func(path string, deadline time.Time) error {
		if err := backend.checkAbsent(path); err != nil {
			return err
		}
		var err error
		newEtag, err = backend.store(key, path, body, options, deadline, 0)
		return err
	})
	if err != nil {
		return "", err
	}
	return newEtag, nil
}

// Replaces key while its stored ETag is etag.
func (self *storageCluster) PutIfMatch(ctx context.Context, key string, etag string, body []byte, options *BlobPutOptions) (string, error) {
	backend := self.backend
	if etag == "" {
		return "", fmt.Errorf("%w: an If-Match with no etag", ErrBlobPutOptions)
	}
	if err := backend.validateOptions(options); err != nil {
		return "", err
	}
	newEtag := ""
	err := backend.serve(ctx, key, storageLockExclusive, func(path string, deadline time.Time) error {
		object, err := backend.openObject(key, path)
		if errors.Is(err, ErrBlobNotFound) {
			return ErrBlobPrecondition
		}
		if err != nil {
			return err
		}
		if err := object.file.Close(); err != nil {
			return err
		}
		if object.header.etag() != etag {
			return ErrBlobPrecondition
		}
		newEtag, err = backend.store(key, path, body, options, deadline, object.fileByteCount)
		return err
	})
	if err != nil {
		return "", err
	}
	return newEtag, nil
}

// Creates key from a stream: see the file header.
func (self *storageCluster) PutStream(ctx context.Context, key string, body io.Reader, byteCount int64, checksumSha256 []byte) (string, error) {
	newEtag, err := self.backend.putStream(ctx, key, body, byteCount, checksumSha256)
	return newEtag, storageOutcome(err, true)
}

// Opens the whole object.
func (self *storageCluster) Get(ctx context.Context, key string) (*BlobObject, error) {
	return self.backend.get(ctx, key, func(header *storageObjectHeader) (offset int64, byteCount int64, isWhole bool, err error) {
		return 0, header.bodyByteCount, true, nil
	})
}

// Opens byteCount bytes from offset, fewer where the object ends.
func (self *storageCluster) GetRange(ctx context.Context, key string, offset int64, byteCount int64) (*BlobObject, error) {
	return self.backend.get(ctx, key, func(header *storageObjectHeader) (int64, int64, bool, error) {
		if offset < 0 || byteCount <= 0 || header.bodyByteCount <= offset {
			return 0, 0, false, ErrBlobRange
		}
		return offset, min(byteCount, header.bodyByteCount-offset), false, nil
	})
}

// Describes the object, as its header says.
func (self *storageCluster) Head(ctx context.Context, key string) (*BlobInfo, error) {
	backend := self.backend
	var info BlobInfo
	err := backend.serve(ctx, key, storageLockShared, func(path string, deadline time.Time) error {
		object, err := backend.openObject(key, path)
		if err != nil {
			return err
		}
		info = object.header.info(key)
		return object.file.Close()
	})
	if err != nil {
		return nil, err
	}
	return &info, nil
}

// Deletes the object, or only the one ctx names by its LastModified (WithBlobUnmodified). One already gone is nil.
func (self *storageCluster) Delete(ctx context.Context, key string) error {
	backend := self.backend
	named, isNamed := BlobUnmodified(ctx)
	return backend.serve(ctx, key, storageLockExclusive, func(path string, deadline time.Time) error {
		info, err := backend.root.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Kind != StorageFileRegular {
			// the directory of longer keys: no object has this one
			return nil
		}
		if isNamed {
			object, err := backend.openObject(key, path)
			if err != nil {
				return err
			}
			if err := object.file.Close(); err != nil {
				return err
			}
			if BlobUnmodifiedRefuses(named, object.header.lastModified) {
				return ErrBlobPrecondition
			}
		}
		byteCount, err := backend.removeFile(key, path, deadline)
		if err != nil {
			return err
		}
		backend.noteBytes(key, -byteCount)
		return nil
	})
}

// Every implementation's checks on what rides a PUT, under the format's limits.
func (self *StorageBackend) validateOptions(options *BlobPutOptions) error {
	return options.ValidateWithSettings(&operator.BlobPutSettings{MetadataMaxByteCount: self.settings.Format.MetadataMaxByteCount})
}

// One request on one key: its lock taken by mode, within the request's own deadline, and its outcome as the interface
// names outcomes.
func (self *StorageBackend) serve(ctx context.Context, key string, mode storageLockMode, serve func(path string, deadline time.Time) error) error {
	isWrite := mode == storageLockExclusive
	path, err := storageKeyPath(key, self.settings.Format)
	if err != nil {
		if isWrite {
			return fmt.Errorf("%w: %w", ErrBlobPutOptions, err)
		}
		// no store holds such a key
		return fmt.Errorf("%w: %w", ErrBlobNotFound, err)
	}
	deadline := BlobRequestDeadline(ctx, self.clock.Now(), self.settings.RequestTimeout)
	return storageOutcome(self.serveUntil(ctx, key, path, mode, deadline, serve), isWrite)
}

// As serve, to a deadline the caller chose.
func (self *StorageBackend) serveUntil(ctx context.Context, key string, path string, mode storageLockMode, deadline time.Time, serve func(path string, deadline time.Time) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.isPast(deadline) {
		return errStorageDeadline
	}
	if err := self.begin(); err != nil {
		return err
	}
	defer self.end()
	release, err := self.lock(ctx, mode, key, deadline)
	if err != nil {
		return err
	}
	defer release()
	// the rule's own check, as the store takes the key (§19.6)
	if self.isPast(deadline) {
		return errStorageDeadline
	}
	return serve(path, deadline)
}

// How a result leaves the store: what the interface calls definite stays what it is, and anything else of a write is
// an outcome its caller must read back.
func storageOutcome(err error, isWrite bool) error {
	switch {
	case err == nil,
		errors.Is(err, ErrBlobPrecondition),
		errors.Is(err, ErrBlobHeld),
		errors.Is(err, ErrBlobChecksum),
		errors.Is(err, ErrBlobPutOptions):
		return err
	}
	var unknown *BlobUnknownError
	if isWrite && !errors.As(err, &unknown) {
		return &BlobUnknownError{Err: err}
	}
	return err
}

// Nothing has path's name, else ErrBlobPrecondition. A directory there is the keys row broken: no file can take it.
func (self *StorageBackend) checkAbsent(path string) error {
	info, err := self.root.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case info.Kind == StorageFileDirectory:
		return fmt.Errorf("%w: %w: a path prefix of another key", ErrBlobPutOptions, ErrStorageKey)
	}
	return ErrBlobPrecondition
}

// Whether a body is what options say it is.
func storageChecksumOk(bodySha256 [sha256.Size]byte, options *BlobPutOptions) bool {
	return options == nil || len(options.Sha256) == 0 || bytes.Equal(bodySha256[:], options.Sha256)
}

// Puts body at key, whose condition holds, under its lock: the steps of the file header. heldByteCount is the size of
// the file it replaces, 0 for none.
func (self *StorageBackend) store(key string, path string, body []byte, options *BlobPutOptions, deadline time.Time, heldByteCount int64) (string, error) {
	bodySha256 := sha256.Sum256(body)
	if !storageChecksumOk(bodySha256, options) {
		return "", ErrBlobChecksum
	}
	var metadata map[string]string
	if options != nil {
		metadata = options.Metadata
	}
	temp, err := self.newTemp(key)
	if err != nil {
		return "", err
	}
	defer temp.discard()
	header, err := self.writeObject(temp, key, body, bodySha256, metadata)
	if err != nil {
		return "", err
	}
	// an export's hold keeps the object this replaces (StorageBackend.HoldExport)
	self.holdBefore(key, path, header.lastModified, false)
	if err := self.land(temp, key, path, deadline); err != nil {
		return "", err
	}
	self.noteBytes(key, temp.offset-heldByteCount)
	return header.etag(), nil
}

// Writes an object's header, stamped now, and its body to temp, and syncs it.
func (self *StorageBackend) writeObject(temp *storageTemp, key string, body []byte, bodySha256 [sha256.Size]byte, metadata map[string]string) (*storageObjectHeader, error) {
	header := &storageObjectHeader{
		lastModified:  self.clock.Now(),
		bodyByteCount: int64(len(body)),
		bodySha256:    bodySha256,
		metadata:      metadata,
	}
	headerBytes, err := header.encode(key, self.settings.Format)
	if err != nil {
		return nil, err
	}
	barrierKey := StorageBarrierKey(key, self.settings.Format)
	testHookBarrier("storage.backend.write.before", barrierKey)
	if err := temp.write(headerBytes); err != nil {
		return nil, err
	}
	if err := temp.write(body); err != nil {
		return nil, err
	}
	testHookBarrier("storage.backend.write.after", barrierKey)
	return header, self.syncTemp(temp, barrierKey)
}

// Syncs temp, between its barriers.
func (self *StorageBackend) syncTemp(temp *storageTemp, barrierKey string) error {
	testHookBarrier("storage.backend.sync.before", barrierKey)
	if err := temp.finish(); err != nil {
		return err
	}
	testHookBarrier("storage.backend.sync.after", barrierKey)
	return nil
}

// Gives temp, synced, its key's name and makes the name durable, under the key's lock. One that fails leaves no
// directory it made.
func (self *StorageBackend) land(temp *storageTemp, key string, path string, deadline time.Time) error {
	err := func() error {
		release, err := self.directories.hold(path)
		defer release()
		if err != nil {
			return err
		}
		slot, err := self.intents.begin(path)
		if err != nil {
			return err
		}
		barrierKey := StorageBarrierKey(key, self.settings.Format)
		testHookBarrier("storage.backend.rename.before", barrierKey)
		if err := self.landable(deadline); err != nil {
			self.intents.end(slot)
			return err
		}
		renameErr := self.root.Rename(temp.name, path)
		if renameErr == nil {
			testHookBarrier("storage.backend.rename.after", barrierKey)
		}
		// a rename whose answer was lost may have landed, so its directory is synced whatever it said
		if err := self.syncLanded(path, barrierKey); err != nil {
			return err
		}
		self.intents.end(slot)
		if renameErr != nil && !self.isGone(temp.name) {
			return renameErr
		}
		temp.name = ""
		return nil
	}()
	if err != nil && self.usable() == nil {
		self.directories.prune(path)
	}
	return err
}

// Whether a name is certainly not there.
func (self *StorageBackend) isGone(name string) bool {
	_, err := self.root.Lstat(name)
	return errors.Is(err, fs.ErrNotExist)
}

// Whether a write or a delete may still begin its one step: within its deadline, on a store that has not failed.
func (self *StorageBackend) landable(deadline time.Time) error {
	if err := self.usable(); err != nil {
		return err
	}
	if self.isPast(deadline) {
		return errStorageDeadline
	}
	return nil
}

// Makes a landed name durable. One that cannot be fails the store.
func (self *StorageBackend) syncLanded(path string, barrierKey string) error {
	testHookBarrier("storage.backend.dirsync.before", barrierKey)
	if err := self.root.SyncDirectory(storagePathDirectory(path)); err != nil {
		self.fail(err)
		return fmt.Errorf("%w: %w", ErrStorageFailed, err)
	}
	testHookBarrier("storage.backend.dirsync.after", barrierKey)
	return nil
}

// Removes key's file, durably, and the directories it leaves empty, under the key's lock: how many bytes it held, 0 for
// none there.
func (self *StorageBackend) removeFile(key string, path string, deadline time.Time) (int64, error) {
	info, err := self.root.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	err = func() error {
		release := self.directories.keep(path)
		defer release()
		// A full disk can still reclaim space. Make the next open sync the tree before removing without a note.
		slot, err := self.intents.begin(path)
		isNoted := err == nil
		if !isNoted {
			if !errors.Is(err, ErrStorageDiskFull) {
				return err
			}
			if discardErr := self.intents.remove(storageIntentLayoutName); discardErr != nil {
				return errors.Join(err, discardErr)
			}
		}
		barrierKey := StorageBarrierKey(key, self.settings.Format)
		testHookBarrier("storage.backend.delete.before", barrierKey)
		if isNoted {
			defer func() {
				// a note of a delete that is not durable stays for the next open
				if self.usable() == nil {
					self.intents.end(slot)
				}
			}()
		}
		if err := self.landable(deadline); err != nil {
			return err
		}
		// an export's hold keeps a standing object aside in place of removing it (StorageBackend.HoldExport)
		var removeErr error
		if !self.holdBefore(key, path, time.Time{}, true) {
			removeErr = self.root.Remove(path)
		}
		if removeErr == nil {
			testHookBarrier("storage.backend.delete.after", barrierKey)
		}
		// as a rename's, a remove's answer may be lost
		if err := self.syncLanded(path, barrierKey); err != nil {
			return err
		}
		if removeErr != nil && !self.isGone(path) {
			return removeErr
		}
		return nil
	}()
	if err != nil {
		return 0, err
	}
	self.directories.prune(path)
	return info.ByteCount, nil
}

// PutStream, its outcome not yet named.
func (self *StorageBackend) putStream(ctx context.Context, key string, body io.Reader, byteCount int64, checksumSha256 []byte) (string, error) {
	if len(checksumSha256) != sha256.Size {
		return "", fmt.Errorf("%w: a stream names its 32 byte checksum", ErrBlobPutOptions)
	}
	if byteCount < 0 {
		return "", fmt.Errorf("%w: a body of %d bytes", ErrBlobPutOptions, byteCount)
	}
	path, err := storageKeyPath(key, self.settings.Format)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBlobPutOptions, err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// an object that stands needs no second copy on the disk: its upload is read through and refused
	deadline := self.clock.Now().Add(self.settings.RequestTimeout)
	err = self.serveUntil(ctx, key, path, storageLockShared, deadline, func(path string, deadline time.Time) error {
		return self.checkAbsent(path)
	})
	if err != nil && !errors.Is(err, ErrBlobPrecondition) {
		return "", err
	}
	if err != nil {
		if copyErr := self.copyStream(ctx, body, byteCount, func(chunk []byte) error { return nil }); copyErr != nil {
			return "", copyErr
		}
		return "", err
	}

	temp, err := self.newStreamTemp(key)
	if err != nil {
		return "", err
	}
	defer temp.discard()
	header := &storageObjectHeader{bodyByteCount: byteCount, bodySha256: [sha256.Size]byte(checksumSha256)}
	barrierKey := StorageBarrierKey(key, self.settings.Format)
	testHookBarrier("storage.backend.write.before", barrierKey)
	temp.offset = int64(storageHeaderByteCount(nil))
	bodyHash := sha256.New()
	err = self.copyStream(ctx, body, byteCount, func(chunk []byte) error {
		bodyHash.Write(chunk)
		return temp.write(chunk)
	})
	if err != nil {
		return "", err
	}
	testHookBarrier("storage.backend.write.after", barrierKey)
	if !bytes.Equal(bodyHash.Sum(nil), checksumSha256) {
		return "", ErrBlobChecksum
	}
	// the store's bound runs from the last byte, which is here
	deadline = self.clock.Now().Add(self.settings.StreamTimeout)
	err = self.serveUntil(ctx, key, path, storageLockExclusive, deadline, func(path string, deadline time.Time) error {
		if err := self.checkAbsent(path); err != nil {
			return err
		}
		header.lastModified = self.clock.Now()
		headerBytes, err := header.encode(key, self.settings.Format)
		if err != nil {
			return err
		}
		if _, err := temp.file.WriteAt(headerBytes, 0); err != nil {
			return err
		}
		if err := self.syncTemp(temp, barrierKey); err != nil {
			return err
		}
		// an export's hold tells this write from its snapshot (StorageBackend.HoldExport)
		self.holdBefore(key, path, header.lastModified, false)
		if err := self.land(temp, key, path, deadline); err != nil {
			return err
		}
		self.noteBytes(key, temp.offset)
		return nil
	})
	if err != nil {
		return "", err
	}
	return header.etag(), nil
}

// A new temp file for a stream, whose body is read while no request of the store's is at work, so a slow uploader
// holds up no Close.
func (self *StorageBackend) newStreamTemp(key string) (*storageTemp, error) {
	if err := self.begin(); err != nil {
		return nil, err
	}
	defer self.end()
	return self.newTemp(key)
}

// Reads body, which must be byteCount bytes to the byte, a chunk at a time.
func (self *StorageBackend) copyStream(ctx context.Context, body io.Reader, byteCount int64, take func(chunk []byte) error) error {
	chunk := make([]byte, max(1, self.settings.CopyByteCount))
	for remaining := byteCount; 0 < remaining; {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case <-self.closing:
			return ErrStorageClosed
		default:
		}
		count, err := io.ReadFull(body, chunk[:min(int64(len(chunk)), remaining)])
		if err != nil {
			return fmt.Errorf("storage: a body short of %d bytes: %w", byteCount, err)
		}
		if err := take(chunk[:count]); err != nil {
			return err
		}
		remaining -= int64(count)
	}
	count, err := io.ReadFull(body, chunk[:1])
	if count != 0 {
		return fmt.Errorf("storage: a body past %d bytes", byteCount)
	}
	if err != io.EOF {
		return err
	}
	return nil
}

// One object's open file and what its header says.
type storageObject struct {
	file            StorageFile
	header          *storageObjectHeader
	headerByteCount int64
	fileByteCount   int64
}

// Opens key's object and reads its header, under its lock: ErrBlobNotFound for none.
func (self *StorageBackend) openObject(key string, path string) (*storageObject, error) {
	file, err := self.root.OpenFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrBlobNotFound
	}
	if err != nil {
		return nil, err
	}
	object, err := func() (*storageObject, error) {
		info, err := file.Info()
		if err != nil {
			return nil, err
		}
		switch info.Kind {
		case StorageFileRegular:
		case StorageFileDirectory:
			// the directory of longer keys: no object has this one
			return nil, ErrBlobNotFound
		default:
			return nil, fmt.Errorf("%w: not a file", ErrStorageDamaged)
		}
		start := make([]byte, min(info.ByteCount, int64(self.settings.Format.headerMaxByteCount())))
		if _, err := file.ReadAt(start, 0); err != nil && err != io.EOF {
			return nil, fmt.Errorf("%w: an object's header: %w", ErrStorageDamaged, err)
		}
		header, headerByteCount, err := parseStorageHeader(key, start, info.ByteCount, self.settings.Format)
		if err != nil {
			return nil, err
		}
		return &storageObject{
			file:            file,
			header:          header,
			headerByteCount: int64(headerByteCount),
			fileByteCount:   info.ByteCount,
		}, nil
	}()
	if err != nil {
		file.Close()
		return nil, err
	}
	return object, nil
}

// Opens the part of key's object that span asks for.
func (self *StorageBackend) get(ctx context.Context, key string, span func(header *storageObjectHeader) (offset int64, byteCount int64, isWhole bool, err error)) (*BlobObject, error) {
	var blobObject *BlobObject
	err := self.serve(ctx, key, storageLockShared, func(path string, deadline time.Time) error {
		object, err := self.openObject(key, path)
		if err != nil {
			return err
		}
		offset, byteCount, isWhole, err := span(object.header)
		if err != nil {
			object.file.Close()
			return err
		}
		body := &storageBody{
			ctx:       ctx,
			file:      object.file,
			offset:    object.headerByteCount + offset,
			remaining: byteCount,
		}
		if isWhole {
			body.bodyHash = sha256.New()
			body.bodySha256 = object.header.bodySha256
		}
		blobObject = &BlobObject{BlobInfo: object.header.info(key), Body: body}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return blobObject, nil
}

// An open object's bytes. Its reader's alone.
type storageBody struct {
	ctx       context.Context
	file      StorageFile
	offset    int64
	remaining int64
	// the hash of a whole object's bytes so far, nil for a part of one
	bodyHash   hash.Hash
	bodySha256 [sha256.Size]byte
}

// Reads on, a whole object's end only once its bytes are the ones stored.
func (self *storageBody) Read(p []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	if self.remaining == 0 {
		if self.bodyHash != nil && !bytes.Equal(self.bodyHash.Sum(nil), self.bodySha256[:]) {
			return 0, fmt.Errorf("%w: an object's bytes", ErrStorageDamaged)
		}
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	count, err := self.file.ReadAt(p[:min(int64(len(p)), self.remaining)], self.offset)
	if ctxErr := self.ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	if self.bodyHash != nil {
		self.bodyHash.Write(p[:count])
	}
	self.offset += int64(count)
	self.remaining -= int64(count)
	switch {
	case 0 < count:
		// an error after some bytes comes back at the next read
		return count, nil
	case err == io.EOF || err == nil:
		return 0, fmt.Errorf("%w: an object cut short", ErrStorageDamaged)
	}
	return 0, fmt.Errorf("%w: an object's bytes: %w", ErrStorageDamaged, err)
}

// Closes the object's file.
func (self *storageBody) Close() error {
	return self.file.Close()
}
