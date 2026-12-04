//go:build !sidecar_http && !sidecar_page && !ios_extension

// The directories above a store's files. A file is only as durable as the directories above it. So before a write renames
// its file into place, each directory on its path is made if it is missing, and that directory's parent is synced.
//
// A directory that is already there may have been made by a process that died before it synced. So each process syncs the
// parent of each directory once, and remembers that it did. It remembers a limited number; one it forgets is only synced
// again.
//
// A delete removes its directory if that is now empty, and then each directory above that is empty too. Without this, pb/
// would gain an empty directory every minute, forever. A directory that another write or delete is using is never removed.
// The removals are not synced: an empty directory that a power cut brings back brings no object back.
//
// Safe for concurrent use.

package sidecar

import (
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"sync"
)

// Sixteen bytes of a path's SHA-256, so what is remembered costs the same for a deep path.
type storageDirectoryId [16]byte

// A path's id.
func newStorageDirectoryId(path string) storageDirectoryId {
	sum := sha256.Sum256([]byte(path))
	return storageDirectoryId(sum[:16])
}

// A store's directories: see the file header.
type storageDirectories struct {
	root StorageRoot
	// how many durable directories are remembered
	durableMaxCount int
	// called with the error of a directory sync that failed, which no later sync makes good
	failed func(err error)

	stateLock sync.Mutex
	// the remembered durable directories, the last used at the front
	durables   map[storageDirectoryId]*list.Element
	durableIds *list.List
	// how many writes and deletes have each directory, or one under it, in hand
	pathUseCounts map[string]int
	// the directories being made or removed, each in one request's hand, the channel closing when it gives it back
	pathBusies map[string]chan struct{}
}

// Syncs the object and control directories on open when notes cannot establish what the previous process left pending.
func (self *StorageBackend) syncDirectoryTree(directory string, parentCount int) error {
	if err := self.root.SyncDirectory(directory); err != nil {
		return err
	}
	syncChild := func(name string) error {
		if directory != "." {
			name = directory + "/" + name
		}
		return self.syncDirectoryTree(name, parentCount+1)
	}
	isStoreDirectory := func(entry StorageDirectoryEntry) bool {
		if entry.Kind != StorageFileDirectory {
			return false
		}
		_, valid := parseStoragePartName(entry.Name)
		return valid
	}
	if parentCount < self.settings.RecoveryOpenDirectoryCount {
		return self.readNames(context.Background(), directory, 1, false, func(entry StorageDirectoryEntry) error {
			if isStoreDirectory(entry) {
				return syncChild(entry.Name)
			}
			return nil
		})
	}
	// At this depth, close the parent before descending. With the store still locked and unopened, names do not change
	// between passes.
	for after := ""; ; {
		next := ""
		err := self.readNames(context.Background(), directory, self.settings.ListReadCount, false, func(entry StorageDirectoryEntry) error {
			if after < entry.Name && (next == "" || entry.Name < next) && isStoreDirectory(entry) {
				next = entry.Name
			}
			return nil
		})
		if err != nil || next == "" {
			return err
		}
		if err := syncChild(next); err != nil {
			return err
		}
		after = next
	}
}

// The directories of root, none of them known to be durable yet.
func newStorageDirectories(root StorageRoot, durableMaxCount int, failed func(err error)) *storageDirectories {
	return &storageDirectories{
		root:            root,
		durableMaxCount: durableMaxCount,
		failed:          failed,
		durables:        map[storageDirectoryId]*list.Element{},
		durableIds:      list.New(),
		pathUseCounts:   map[string]int{},
		pathBusies:      map[string]chan struct{}{},
	}
}

// The directories of a path's file, the top one first, none for a file in the store's own.
func storagePathDirectories(path string) []string {
	directories := []string{}
	for i := 0; i < len(path); i += 1 {
		if path[i] == '/' {
			directories = append(directories, path[:i])
		}
	}
	return directories
}

// Keeps the directories above path's file from being removed until release, but for one a removal has in hand already.
func (self *storageDirectories) use(path string) (release func()) {
	directories := storagePathDirectories(path)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, directory := range directories {
		self.pathUseCounts[directory] += 1
	}
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, directory := range directories {
			self.pathUseCounts[directory] -= 1
			if self.pathUseCounts[directory] == 0 {
				delete(self.pathUseCounts, directory)
			}
		}
	}
}

// As use, for a file that stands: a removal in hand already has failed, the file being there, by the time this returns,
// so the directory stays though the caller then removes the file.
func (self *storageDirectories) keep(path string) (release func()) {
	release = self.use(path)
	for _, directory := range storagePathDirectories(path) {
		busy := func() chan struct{} {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.pathBusies[directory]
		}()
		if busy != nil {
			<-busy
		}
	}
	return release
}

// As use, with every one of those directories made and durable. The caller releases them whatever err says.
func (self *storageDirectories) hold(path string) (release func(), err error) {
	release = self.use(path)
	for _, directory := range storagePathDirectories(path) {
		if err := self.makeDurable(directory); err != nil {
			return release, err
		}
	}
	return release, nil
}

// Makes one directory, whose parent is durable, durable too.
func (self *storageDirectories) makeDurable(directory string) error {
	for {
		isDurable, done, wait := self.takeUnlessDurable(directory)
		switch {
		case wait != nil:
			<-wait
			continue
		case isDurable:
			return nil
		}
		isMade := false
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if isMade {
				self.rememberWithLock(directory)
			}
			self.giveBackWithLock(directory, done)
		}()
		if err := self.makeOne(directory); err != nil {
			return err
		}
		isMade = true
		return nil
	}
}

// Takes the directory in hand to make it, unless it is durable, or another has it in hand, when wait closes once it is
// given back.
func (self *storageDirectories) takeUnlessDurable(directory string) (isDurable bool, done chan struct{}, wait chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// before what is remembered: one being removed is remembered until it is gone
	if busy, ok := self.pathBusies[directory]; ok {
		return false, nil, busy
	}
	if element, ok := self.durables[newStorageDirectoryId(directory)]; ok {
		self.durableIds.MoveToFront(element)
		return true, nil, nil
	}
	done = make(chan struct{})
	self.pathBusies[directory] = done
	return false, done, nil
}

// Gives the directory back to whoever waits for it.
func (self *storageDirectories) giveBackWithLock(directory string, done chan struct{}) {
	delete(self.pathBusies, directory)
	close(done)
}

// Makes the directory if it is missing, and syncs its parent.
func (self *storageDirectories) makeOne(directory string) error {
	if err := self.root.MakeDirectory(directory); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		info, err := self.root.Lstat(directory)
		if err != nil {
			return err
		}
		if info.Kind != StorageFileDirectory {
			return fmt.Errorf("%w: %w: another key is a path prefix of it", ErrBlobPutOptions, ErrStorageKey)
		}
	}
	if err := self.root.SyncDirectory(storagePathDirectory(directory)); err != nil {
		self.failed(err)
		return err
	}
	return nil
}

// Remembers a durable directory, forgetting the one unused longest past the bound.
func (self *storageDirectories) rememberWithLock(directory string) {
	id := newStorageDirectoryId(directory)
	if _, ok := self.durables[id]; ok {
		return
	}
	self.durables[id] = self.durableIds.PushFront(id)
	for self.durableMaxCount < self.durableIds.Len() {
		oldest := self.durableIds.Back()
		self.durableIds.Remove(oldest)
		delete(self.durables, oldest.Value.(storageDirectoryId))
	}
}

// Removes the directories of a removed file that now hold nothing, the deepest first, stopping at the first that holds
// something or that another request has in hand.
func (self *storageDirectories) prune(path string) {
	directories := storagePathDirectories(path)
	for i := len(directories) - 1; 0 <= i; i -= 1 {
		if !self.pruneOne(directories[i]) {
			return
		}
	}
}

// Removes one directory if it holds nothing and nobody has it in hand: whether it did.
func (self *storageDirectories) pruneOne(directory string) bool {
	done := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, busy := self.pathBusies[directory]; busy || 0 < self.pathUseCounts[directory] {
			return nil
		}
		done := make(chan struct{})
		self.pathBusies[directory] = done
		return done
	}()
	if done == nil {
		return false
	}
	isRemoved := false
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if isRemoved {
			// one made again under this name is one no sync covered
			self.forgetWithLock(directory)
		}
		self.giveBackWithLock(directory, done)
	}()
	isRemoved = self.root.RemoveDirectory(directory) == nil
	return isRemoved
}

// Forgets a directory that is gone.
func (self *storageDirectories) forgetWithLock(directory string) {
	id := newStorageDirectoryId(directory)
	if element, ok := self.durables[id]; ok {
		self.durableIds.Remove(element)
		delete(self.durables, id)
	}
}
