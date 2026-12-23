// The SidecarStore implementation: a directory of one network's sealed files. A store holds no key and
// no file: it names a place, and each call finds the network's keychain, so it answers
// ErrSidecarStoreLocked while the instance is locked and works again once it opens. keys_keychain.go
// does the sealing.
//
// Each store has a scratch twin (scratchStoreOf): the same directory and class under the network's
// scratch directory (state_dir.go's networkScratchName), for files no restart reads, a blob's chunks
// (blob.go) and other temporary files of a component's, a push's parts in flight or a DROP's lists
// among them. Its files are sealed and authenticated as any, under a path no store's other files take,
// so none passes for another; but its commits and removals make nothing durable, no fsync of a file or
// of a directory, since an instance's start empties the scratch directory (RemoveTemp), so whatever a
// crash or a power cut left there goes before anything reads it. A key rotation re-seals its files as it
// does every other file of the network.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// What SidecarInstance.Store answers, and what Directory narrows.
type sealedStore struct {
	instance *SidecarInstance
	// Nil until a Sidecar enrolls: nothing is stored here without a network.
	networkId *Id
	// Empty on the store a host hands over, whose file calls refuse: every file has a class.
	class string
	// Inside net/<network_id>, with no trailing /. Empty is the network's own directory.
	directory string
	// Whether the files are scratch ones, under the network's scratch directory (scratchStoreOf).
	scratch bool
}

// store's scratch twin where it has one, a sealed store's: the same directory and class under the
// network's scratch directory, its writes made durable nowhere (see the file header). Any other store,
// the forwarding role's among them, is its own, its files as durable as ever.
func scratchStoreOf(store SidecarStore) SidecarStore {
	sealed, ok := store.(*sealedStore)
	if !ok || sealed.scratch {
		return store
	}
	scratch := *sealed
	scratch.scratch = true
	return &scratch
}

// Whether every segment of name is a clean one, as SidecarStore's comment states. A segment's last byte
// is held too, because Windows drops a trailing dot or space, which would make one name another.
func isStoreName(name string) bool {
	if name == "" {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "" || segment[0] == '.' {
			return false
		}
		if last := segment[len(segment)-1]; last == '.' || last == ' ' {
			return false
		}
		for i := 0; i < len(segment); i += 1 {
			if c := segment[i]; c < 0x20 || c == 0x7f || c == '\\' || c == ':' {
				return false
			}
		}
	}
	return true
}

// path inside the network's directory, with the names only the keychain may use refused: a component
// may not replace keychain.ur or keychain.wrap, whatever class it names, nor name a file in the network's
// log, nor reach them by a name in another case, which is the same file on APFS and NTFS.
func (self *sealedStore) networkPath(name string) (string, error) {
	if !isStoreName(name) {
		return "", ErrSidecarStoreName
	}
	path := name
	if self.directory != "" {
		path = self.directory + "/" + name
	}
	if self.scratch {
		return networkScratchPath(path), nil
	}
	if strings.EqualFold(path, keychainWrapName) || strings.EqualFold(path, keychainRecordsName) || takesNetworkLogName(path) {
		return "", ErrSidecarStoreName
	}
	return path, nil
}

// This network's keychain, or why there is none to use.
func (self *sealedStore) openKeychain() (*keychain, error) {
	if self.networkId == nil {
		return nil, ErrSidecarStoreLocked
	}
	return self.instance.keychainFor(*self.networkId)
}

// Why the store's files cannot be read now, without reading one: ErrSidecarStoreLocked while the keychain is locked.
func (self *sealedStore) requireOpen() error {
	keychain, err := self.openKeychain()
	if err != nil {
		return err
	}
	return keychain.requireOpen()
}

// The keychain and path a file call works on.
func (self *sealedStore) resolve(name string) (*keychain, string, error) {
	if self.class == "" {
		return nil, "", ErrSidecarStoreNoClass
	}
	path, err := self.networkPath(name)
	if err != nil {
		return nil, "", err
	}
	keychain, err := self.openKeychain()
	if err != nil {
		return nil, "", err
	}
	return keychain, path, nil
}

// Streams a sealed file. See SidecarStore.
func (self *sealedStore) Open(name string) (io.ReadCloser, error) {
	keychain, path, err := self.resolve(name)
	if err != nil {
		return nil, err
	}
	return keychain.openSealed(self.class, path)
}

// Starts replacing a sealed file, a scratch store's to be committed with no fsync. See SidecarStore.
func (self *sealedStore) Create(name string) (SidecarStoreWriter, error) {
	keychain, path, err := self.resolve(name)
	if err != nil {
		return nil, err
	}
	var writer *sealedFileWriter
	if self.scratch {
		writer, err = keychain.createScratch(self.class, path)
	} else {
		writer, err = keychain.createSealed(self.class, path)
	}
	if err != nil {
		return nil, err
	}
	return writer, nil
}

// Takes a file away, a scratch store's with no directory sync. See SidecarStore.
func (self *sealedStore) Remove(name string) error {
	keychain, path, err := self.resolve(name)
	if err != nil {
		return err
	}
	if self.scratch {
		return keychain.removeScratch(path)
	}
	return keychain.removeSealed(path)
}

// Removes a component subtree without putting its names in memory when the backend can do so.
func (self *sealedStore) removeDirectory(name string) (bool, error) {
	keychain, path, err := self.resolve(name)
	if err != nil {
		return true, err
	}
	backend, ok := keychain.instance.backend.(sidecarStoreDirectoryRemover)
	if !ok {
		return false, nil
	}
	if err := keychain.log.release(networkLogScope{path: path + "/", isPrefix: true}); err != nil {
		return true, err
	}
	keychain.commitLock.RLock()
	defer keychain.commitLock.RUnlock()
	if err := keychain.requireOpen(); err != nil {
		return true, err
	}
	return true, backend.RemoveDirectory(networkFilePath(keychain.networkId, path))
}

// Lists this directory by prefix. See SidecarStore.
func (self *sealedStore) List(prefix string) ([]SidecarStoreEntry, error) {
	if self.class == "" {
		return nil, ErrSidecarStoreNoClass
	}
	// a prefix may end mid-segment, so what it holds is held to the rule by finishing that segment
	if prefix != "" && !isStoreName(prefix+"x") {
		return nil, ErrSidecarStoreName
	}
	keychain, err := self.openKeychain()
	if err != nil {
		return nil, err
	}
	base := ""
	if self.directory != "" {
		base = self.directory + "/"
	}
	if self.scratch {
		base = networkScratchPath(base)
	}
	return keychain.listSealed(base, prefix)
}

// Walks immediate sealed file names where the backend can do so without materializing a full listing.
func (self *sealedStore) WalkDirectFiles(directory string, visit func(string) error) error {
	keychain, path, err := self.resolve(directory)
	if err != nil {
		return err
	}
	if err := keychain.requireOpen(); err != nil {
		return err
	}
	walker, ok := self.instance.backend.(SidecarStoreDirectFileWalker)
	if !ok {
		return fmt.Errorf("%w: no bounded directory walk: %w", ErrSidecarStoreFailed, errors.ErrUnsupported)
	}
	self.instance.touch()
	if err := keychain.log.settle(networkLogScope{path: path + "/", isPrefix: true}); err != nil {
		return err
	}
	return walker.WalkDirectFiles(networkFilePath(*self.networkId, path), visit)
}

// Counts files without materializing an unbounded directory. The normal store resolution and lock checks
// still apply. A backend without a bounded count cannot establish that a migration has accounted for every ref.
func (self *sealedStore) CountFlatFiles(ctx context.Context, directory string, pageCount int) (int, error) {
	keychain, path, err := self.resolve(directory)
	if err != nil {
		return 0, err
	}
	keychain.instance.touch()
	if err := keychain.requireOpen(); err != nil {
		return 0, err
	}
	backend, ok := keychain.instance.backend.(sidecarFlatFileCounter)
	if !ok || pageCount <= 0 {
		return 0, ErrSidecarStoreFailed
	}
	if err := keychain.log.settle(networkLogScope{path: path + "/", isPrefix: true}); err != nil {
		return 0, err
	}
	return backend.CountFlatFiles(ctx, networkFilePath(keychain.networkId, path), pageCount)
}

// Narrows this store. See SidecarStore.
func (self *sealedStore) Directory(name string, class string) (SidecarStore, error) {
	narrowed := *self
	if name != "" {
		if !isStoreName(name) {
			return nil, ErrSidecarStoreName
		}
		if narrowed.directory == "" {
			narrowed.directory = name
		} else {
			narrowed.directory += "/" + name
		}
	}
	if class != "" {
		if !isSealClass(class) || class == keychainRecordsClass || class == networkLogClass {
			return nil, ErrSidecarStoreName
		}
		narrowed.class = class
	}
	return &narrowed, nil
}
