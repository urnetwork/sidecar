//go:build !js && !ios_extension

package sidecar

import (
	"errors"
	"io/fs"
	"os"
)

// Removes a network's native directory after Logout has closed its keychain. A file listing
// omits empty directories, so use the exact directory name and sync its parent even on retry.
func (self *osStoreBackend) removeLogoutNetworkDirectory(networkId Id) error {
	if networkId == (Id{}) {
		return ErrSidecarStoreName
	}
	osStoreDirectoryNamespace.stateLock.Lock()
	defer osStoreDirectoryNamespace.stateLock.Unlock()

	root, err := os.OpenRoot(self.directory)
	if err != nil {
		return storeFault(err)
	}
	defer root.Close()
	parentInfo, err := root.Lstat(networkTreeName)
	if errors.Is(err, fs.ErrNotExist) {
		return self.SyncDirectory(networkTreeName)
	}
	if err != nil {
		return storeFault(err)
	}
	if !parentInfo.IsDir() {
		return ErrSidecarStoreFailed
	}
	parent, err := root.OpenRoot(networkTreeName)
	if err != nil {
		return storeFault(err)
	}
	defer parent.Close()
	openedInfo, err := parent.Stat(".")
	if err != nil {
		return storeFault(err)
	}
	if !os.SameFile(parentInfo, openedInfo) {
		return ErrSidecarStoreFailed
	}

	err = parent.RemoveAll(networkId.String())
	// Even a failed recursive removal may have removed a directory with a cached sync proof.
	osStoreDirectoryNamespace.generation++
	if err != nil {
		return storeFault(err)
	}
	return self.SyncDirectory(networkDirectoryPath(networkId))
}
