//go:build !js && !ios_extension

// The native backend isolates a lost network by renaming its directory within the state store.
// It syncs both directory entries before the public state can stop reporting the old identity as lost.

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
)

// Retains the network tree or finishes syncing a move the previous attempt already made.
func (self *osStoreBackend) retainStartOverNetwork(livePath string, retainedPath string) error {
	// the clones that read their history from here would look for it where it no longer is
	_ = returnLentGitStores(filepath.Join(self.directory, filepath.FromSlash(livePath)))
	osStoreDirectoryNamespace.stateLock.Lock()
	defer osStoreDirectoryNamespace.stateLock.Unlock()
	root, err := os.OpenRoot(self.directory)
	if err != nil {
		return storeFault(err)
	}
	defer root.Close()
	liveParent := path.Dir(livePath)
	if _, err := startOverDirectory(root, liveParent); err != nil {
		return err
	}
	live, err := startOverDirectory(root, livePath)
	if err != nil {
		return err
	}

	retainedParent := path.Dir(retainedPath)
	for _, parent := range []string{startOverTreeName, retainedParent} {
		exists, err := startOverDirectory(root, parent)
		if err != nil {
			return err
		}
		if !exists {
			if !live {
				return nil
			}
			if err := root.Mkdir(filepath.FromSlash(parent), osBackendDirectoryMode); err != nil {
				return storeFault(err)
			}
		}
		if err := self.SyncDirectory(parent); err != nil {
			return err
		}
	}
	retained, err := startOverDirectory(root, retainedPath)
	if err != nil {
		return err
	}
	switch {
	case live && retained:
		return ErrSidecarStoreFailed
	case live:
		if err := root.Rename(filepath.FromSlash(livePath), filepath.FromSlash(retainedPath)); err != nil {
			return storeFault(err)
		}
		osStoreDirectoryNamespace.generation++
	case !retained:
		return nil
	}
	if err := self.SyncDirectory(retainedPath); err != nil {
		return err
	}
	return self.SyncDirectory(livePath)
}

// Puts the retained tree in the live one's place, or finishes syncing a move the previous attempt already made. The
// live directory goes only while the retained one is there to follow it.
func (self *osStoreBackend) returnStartOverNetwork(retainedPath string, livePath string) error {
	osStoreDirectoryNamespace.stateLock.Lock()
	defer osStoreDirectoryNamespace.stateLock.Unlock()
	root, err := os.OpenRoot(self.directory)
	if err != nil {
		return storeFault(err)
	}
	defer root.Close()
	retained := true
	for _, directory := range []string{startOverTreeName, path.Dir(retainedPath), retainedPath} {
		if retained, err = startOverDirectory(root, directory); err != nil {
			return err
		}
		if !retained {
			break
		}
	}
	if retained {
		liveParent := path.Dir(livePath)
		exists, err := startOverDirectory(root, liveParent)
		if err != nil {
			return err
		}
		if !exists {
			if err := root.Mkdir(filepath.FromSlash(liveParent), osBackendDirectoryMode); err != nil {
				return storeFault(err)
			}
			if err := self.SyncDirectory(liveParent); err != nil {
				return err
			}
		}
		if _, err := startOverDirectory(root, livePath); err != nil {
			return err
		}
		_ = returnLentGitStores(filepath.Join(self.directory, filepath.FromSlash(livePath)))
		if err := root.RemoveAll(filepath.FromSlash(livePath)); err != nil {
			return storeFault(err)
		}
		if err := root.Rename(filepath.FromSlash(retainedPath), filepath.FromSlash(livePath)); err != nil {
			return storeFault(err)
		}
		osStoreDirectoryNamespace.generation++
	}
	if err := self.SyncDirectory(livePath); err != nil {
		return err
	}
	return self.SyncDirectory(retainedPath)
}

// Removes an already committed retention directory and syncs its parent, including on retry.
func (self *osStoreBackend) removeStartOverNetwork(retainedPath string) error {
	osStoreDirectoryNamespace.stateLock.Lock()
	defer osStoreDirectoryNamespace.stateLock.Unlock()
	root, err := os.OpenRoot(self.directory)
	if err != nil {
		return storeFault(err)
	}
	defer root.Close()
	for _, directory := range []string{startOverTreeName, path.Dir(retainedPath), retainedPath} {
		exists, err := startOverDirectory(root, directory)
		if err != nil {
			return err
		}
		if !exists && directory != retainedPath {
			return nil
		}
	}
	if err := root.RemoveAll(filepath.FromSlash(retainedPath)); err != nil {
		return storeFault(err)
	}
	osStoreDirectoryNamespace.generation++
	return self.SyncDirectory(retainedPath)
}

// A retention path must be a real directory, including its parents.
func startOverDirectory(root *os.Root, directory string) (bool, error) {
	info, err := root.Lstat(filepath.FromSlash(directory))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, storeFault(err)
	}
	if !info.IsDir() {
		return false, ErrSidecarStoreFailed
	}
	return true, nil
}
