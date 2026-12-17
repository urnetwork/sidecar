//go:build !js && !ios_extension

// The native backend's half of Logout's wipe (§5.6, §5.9): net/<network_id>/ goes whole, empty subdirectories
// included, through handles pinned to the state directory and net/, so a renamed or linked parent is refused rather
// than followed.

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
)

// Removes a network's native directory after Logout has closed its keychain. A file listing
// omits empty directories, so use the exact directory name and sync its parent even on retry.
func (self *osStoreBackend) removeLogoutNetworkDirectory(networkId Id) error {
	return self.removeLogoutNetworkDirectoryWithSync(networkId, syncLogoutDirectory)
}

// Pins the state directory and net/ by handle, removes net/<network_id>/ through them, then syncs the pinned parent with
// sync, refusing if either name came to point at another directory meanwhile. Tests inject sync to observe the handle.
func (self *osStoreBackend) removeLogoutNetworkDirectoryWithSync(networkId Id, sync func(*os.File) error) error {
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
	rootInfo, err := root.Stat(".")
	if err != nil {
		return storeFault(err)
	}
	networkParentInfo, err := root.Lstat(networkTreeName)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return storeFault(err)
	}

	parent := root
	parentInfo := rootInfo
	if networkParentInfo != nil {
		if !networkParentInfo.IsDir() {
			return ErrSidecarStoreFailed
		}
		parent, err = root.OpenRoot(networkTreeName)
		if err != nil {
			return storeFault(err)
		}
		defer parent.Close()
		parentInfo = networkParentInfo
	}
	directory, err := parent.Open(".")
	if err != nil {
		return storeFault(err)
	}
	defer directory.Close()
	openedInfo, err := directory.Stat()
	if err != nil {
		return storeFault(err)
	}
	if !os.SameFile(parentInfo, openedInfo) {
		return ErrSidecarStoreFailed
	}
	if err := checkLogoutDirectoryNames(root, rootInfo, networkParentInfo); err != nil {
		return err
	}

	if networkParentInfo != nil {
		err := parent.RemoveAll(networkId.String())
		// Even a failed recursive removal may have removed a directory with a cached sync proof.
		osStoreDirectoryNamespace.generation++
		if err != nil {
			return storeFault(err)
		}
	}
	if err := sync(directory); err != nil {
		return storeFault(err)
	}
	return checkLogoutDirectoryNames(root, rootInfo, networkParentInfo)
}

// The names must still identify the pinned directories. If net was absent, it must stay absent.
func checkLogoutDirectoryNames(root *os.Root, rootInfo fs.FileInfo, networkParentInfo fs.FileInfo) error {
	currentRoot, err := os.Stat(root.Name())
	if err != nil {
		return storeFault(err)
	}
	if !os.SameFile(rootInfo, currentRoot) {
		return ErrSidecarStoreFailed
	}
	currentParent, err := root.Lstat(networkTreeName)
	if networkParentInfo == nil && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return storeFault(err)
	}
	if networkParentInfo == nil || !currentParent.IsDir() || !os.SameFile(networkParentInfo, currentParent) {
		return ErrSidecarStoreFailed
	}
	return nil
}

// Match the OS backend's Windows semantics. Elsewhere, sync the handle without reopening its pathname.
func syncLogoutDirectory(directory *os.File) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return directory.Sync()
}
