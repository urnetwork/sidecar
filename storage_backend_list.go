//go:build !sidecar_http && !ios_extension

// A local store's lists (§11.13.1's backend row). A list walks directories in key order, and it is whole or it fails.
//
// A list waits for the writes in its directories to finish and holds new ones back, so nothing changes while it walks.
//
// Keys compare byte by byte, and a directory's name has a '/' after it: "a-b/x" comes before "a/x". So the walk sorts a
// directory's name with its '/'.
//
// A directory may hold a million names, so the walk never holds one whole (§11.15's working set). Each pass over it keeps
// only the next ListChunkCount names in order, and another pass gets the ones after those.
//
// The walk skips a name the store never writes (storage_format.go). A file that has one of the store's names but is not
// that key's object fails the list, which then names it (storage_unreadable.go). Leaving it out would make the list look whole
// when it is not.
//
// ListObjects lists every object, for a migration and an export (§11.13.1). CountBytes adds up their files, for the
// store's cap.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Keys under keyPrefix after startAfter, at most limit of them.
func (self *storageCluster) List(ctx context.Context, keyPrefix string, startAfter string, limit int) ([]*BlobInfo, bool, error) {
	if limit <= 0 {
		return nil, false, fmt.Errorf("a list limit of %d", limit)
	}
	backend := self.backend
	objects := []*BlobInfo{}
	deadline := BlobRequestDeadline(ctx, backend.clock.Now(), backend.settings.RequestTimeout)
	more, err := backend.list(ctx, keyPrefix, startAfter, limit, deadline, nil, func(object *storageObject, key string) {
		info := object.header.info(key)
		// a listing carries no metadata (host_blobs.go)
		info.Metadata = nil
		objects = append(objects, &info)
	})
	if err != nil {
		return nil, false, err
	}
	return objects, more, nil
}

// One object of a store, as a migration and an export list it.
type StorageObject struct {
	Key string
	// The object's own bytes, its header not among them.
	ByteCount int64
	// The SHA-256 of those bytes.
	Sha256 []byte
	// An index entry's state while its head lists path-epoch sources (EvsEntryStateMetadataKey), "" for none: the only
	// metadata a list names, since a store restored without it would read a removed path again from a source epoch.
	EntryState string
	// Its header doesn't read, so nothing but its key is known. Only who asks for these gets one (storage_unreadable.go).
	Damaged bool
}

// The object at key as its header describes it.
func (self *storageObject) listed(key string) *StorageObject {
	return &StorageObject{
		Key:        key,
		ByteCount:  self.header.bodyByteCount,
		Sha256:     slices.Clone(self.header.bodySha256[:]),
		EntryState: self.header.metadata[EvsEntryStateMetadataKey],
	}
}

// Every object of the store after the key after, in key order, at most limit of them, and whether more follow. Control
// files are not objects. At an object whose header doesn't read it ends with those before it, that more follow, and an error that
// names it (storage_unreadable.go).
func (self *StorageBackend) ListObjects(ctx context.Context, after string, limit int) ([]*StorageObject, bool, error) {
	if limit <= 0 {
		return nil, false, fmt.Errorf("a list limit of %d", limit)
	}
	objects := []*StorageObject{}
	deadline := self.clock.Now().Add(self.settings.RequestTimeout)
	more, err := self.list(ctx, "", after, limit, deadline, nil, func(object *storageObject, key string) {
		objects = append(objects, object.listed(key))
	})
	var unreadable *storageUnreadableError
	if errors.As(err, &unreadable) {
		return objects, true, err
	}
	if err != nil {
		return nil, false, err
	}
	return objects, more, nil
}

// Counts the bytes of every object's file anew, writes going on between its pages, and answers the sum, which is the
// store's from then on. One count runs at a time.
func (self *StorageBackend) CountBytes(ctx context.Context) (int64, error) {
	counting := &storageCounting{}
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.counting != nil {
			return errors.New("storage: a count is under way")
		}
		self.counting = counting
		return nil
	}()
	if err != nil {
		return 0, err
	}
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.counting = nil
	}()
	for {
		byteCount, more, err := self.countPage(ctx, counting)
		if err != nil || !more {
			return byteCount, err
		}
	}
}

// Counts the next page of files, and ends the count at the last.
func (self *StorageBackend) countPage(ctx context.Context, counting *storageCounting) (byteCount int64, more bool, err error) {
	if err := self.begin(); err != nil {
		return 0, false, err
	}
	defer self.end()
	release, err := self.lock(ctx, storageLockList, "", time.Time{})
	if err != nil {
		return 0, false, err
	}
	// no write lands from here to the release, so the page and the cursor agree
	defer release()
	cursor := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return counting.cursor
	}()
	pageByteCount := int64(0)
	fileCount := 0
	lastKey := cursor
	_, err = self.walk(ctx, "", "", cursor, nil, func(key string, path string) (bool, error) {
		if fileCount == self.settings.CountPageCount {
			more = true
			return false, nil
		}
		info, err := self.root.Lstat(path)
		if err != nil {
			return false, err
		}
		pageByteCount += info.ByteCount
		fileCount += 1
		lastKey = key
		return true, nil
	})
	if err != nil {
		return 0, false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counting.byteCount += pageByteCount
	counting.cursor = lastKey
	if !more {
		self.byteCount = counting.byteCount
		self.isCounted = true
	}
	return counting.byteCount, more, nil
}

// The objects under keyPrefix after startAfter, at most limit of them, each opened for its header and closed, and
// whether more follow. includeKey may skip a key or an entire directory, given its key prefix ending in '/'.
func (self *StorageBackend) list(ctx context.Context, keyPrefix string, startAfter string, limit int, deadline time.Time, includeKey func(string) bool, visit func(object *storageObject, key string)) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if self.isPast(deadline) {
		return false, errStorageDeadline
	}
	if err := self.begin(); err != nil {
		return false, err
	}
	defer self.end()
	directoryKey, namePrefix := storageListScope(keyPrefix)
	if _, ok := storageScopePath(directoryKey, self.settings.Format); !ok {
		// no key begins so
		return false, nil
	}
	release, err := self.lock(ctx, storageLockList, directoryKey, deadline)
	if err != nil {
		return false, err
	}
	defer release()
	if self.isPast(deadline) {
		return false, errStorageDeadline
	}
	count := 0
	more := false
	_, err = self.walk(ctx, directoryKey, namePrefix, startAfter, includeKey, func(key string, path string) (bool, error) {
		if count == limit {
			more = true
			return false, nil
		}
		object, err := self.openObject(key, path)
		if errors.Is(err, ErrBlobNotFound) {
			return false, &storageUnreadableError{key: key, err: fmt.Errorf("%w: a name whose file is gone", ErrStorageDamaged)}
		}
		if errors.Is(err, ErrStorageDamaged) {
			return false, &storageUnreadableError{key: key, err: err}
		}
		if err != nil {
			return false, err
		}
		if err := object.file.Close(); err != nil {
			return false, err
		}
		visit(object, key)
		count += 1
		return true, nil
	})
	if err != nil {
		return false, err
	}
	return more, nil
}

// A prefix's directory, empty or ending in '/', and what its names begin with.
func storageListScope(keyPrefix string) (directoryKey string, namePrefix string) {
	slash := strings.LastIndexByte(keyPrefix, '/')
	return keyPrefix[:slash+1], keyPrefix[slash+1:]
}

// The path of a directory of keys, "." for the store's own, false for one no key is under.
func storageScopePath(directoryKey string, settings *StorageFormatSettings) (string, bool) {
	if directoryKey == "" {
		return ".", true
	}
	parts := strings.Split(strings.TrimSuffix(directoryKey, "/"), "/")
	if slices.Contains(storageOwnNames, parts[0]) {
		return "", false
	}
	return storagePartsPath(parts, settings)
}

// One name of a directory, as the walk orders it.
type storageWalkName struct {
	// the key's part, a directory's ending in '/'
	order string
	kind  StorageFileKind
}

// Visits every object's key under directoryKey whose name there begins with namePrefix, after the key after, in key
// order, with its path, until visit answers false or an error. Answers false once visit did. The caller holds the
// list's lock.
func (self *StorageBackend) walk(ctx context.Context, directoryKey string, namePrefix string, after string, includeKey func(string) bool, visit func(key string, path string) (bool, error)) (bool, error) {
	if includeKey != nil && !includeKey(directoryKey) {
		return true, nil
	}
	last := ""
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		names, isLastSet, err := self.walkSet(ctx, directoryKey, namePrefix, after, last)
		if err != nil {
			return false, err
		}
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			last = name.order
			key := directoryKey + name.order
			var goOn bool
			switch name.kind {
			case StorageFileDirectory:
				goOn, err = self.walk(ctx, key, "", after, includeKey, visit)
			case StorageFileRegular:
				if !strings.Contains(key, "/") || (includeKey != nil && !includeKey(key)) {
					// a file in the store's own directory, which holds no object
					continue
				}
				path, ok := storageScopePath(key, self.settings.Format)
				if !ok {
					return false, fmt.Errorf("%w: a file no key names", ErrStorageDamaged)
				}
				goOn, err = visit(key, path)
			default:
				err = fmt.Errorf("%w: not a file", ErrStorageDamaged)
			}
			if err != nil {
				return false, err
			}
			if !goOn {
				return false, ctx.Err()
			}
		}
		if isLastSet {
			return true, ctx.Err()
		}
	}
}

// The next names of a directory past last, in order, at most ListChunkCount of them, and whether none follow: each one
// that begins with namePrefix and is, or may hold, a key past after. A directory that is gone holds none.
func (self *StorageBackend) walkSet(ctx context.Context, directoryKey string, namePrefix string, after string, last string) (names []*storageWalkName, isLastSet bool, err error) {
	path, ok := storageScopePath(directoryKey, self.settings.Format)
	if !ok {
		return nil, true, nil
	}
	isLastSet = true
	err = self.readNames(ctx, path, self.settings.ListReadCount, true, func(entry StorageDirectoryEntry) error {
		part, ok := parseStoragePartName(entry.Name)
		if !ok || !strings.HasPrefix(part, namePrefix) {
			return nil
		}
		if directoryKey == "" && slices.Contains(storageOwnNames, part) {
			return nil
		}
		name := &storageWalkName{order: part, kind: entry.Kind}
		if entry.Kind == StorageFileDirectory {
			name.order += "/"
		}
		key := directoryKey + name.order
		// a directory before after may still hold keys past it, where after is under it
		if name.order <= last || key <= after && !(entry.Kind == StorageFileDirectory && strings.HasPrefix(after, key)) {
			return nil
		}
		var dropped bool
		names, dropped = storageInsertInPage(names, name, self.settings.ListChunkCount, func(a *storageWalkName, b *storageWalkName) int {
			return strings.Compare(a.order, b.order)
		})
		isLastSet = isLastSet && !dropped
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return names, isLastSet, nil
}

// Keeps the earliest names in order, and whether one was left for the next page.
func storageInsertInPage[T any](names []T, name T, limit int, compare func(T, T) int) ([]T, bool) {
	index, _ := slices.BinarySearchFunc(names, name, compare)
	if len(names) < limit {
		return slices.Insert(names, index, name), false
	}
	if index < limit {
		copy(names[index+1:], names[index:])
		names[index] = name
	}
	return names, true
}
