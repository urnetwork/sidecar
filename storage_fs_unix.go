//go:build (darwin || linux) && !sidecar_http && !sidecar_page && !ios_extension

// The parts of a local store's disk that work the same on darwin and Linux, and so on iOS and Android: syncing a
// directory, removing a name, and reading a full disk's error and the disk's free space.

package sidecar

import (
	"errors"
	"math"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Syncs the directory at path.
func syncStorageOsDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return storageFsError(err)
	}
	defer directory.Close()
	return syncStorageOsDirectoryFile(directory)
}

// The directory's read handle is also the handle fsync uses.
func probeStorageOsDirectoryFile(_ *os.File) error {
	return nil
}

// Syncs an open directory: its names, and on darwin the drive's cache too.
func syncStorageOsDirectoryFile(directory *os.File) error {
	return storageFsError(directory.Sync())
}

// Removes a file, and never a directory.
func removeStorageOsFile(root *os.Root, name string) error {
	return unlinkStorageOsName(root, name, 0)
}

// Removes an empty directory, and never a file.
func removeStorageOsDirectory(root *os.Root, name string) error {
	return unlinkStorageOsName(root, name, unix.AT_REMOVEDIR)
}

// Removes a name by unlinkat, which refuses the kind its flags do not ask for, again while a signal cuts it off.
func unlinkStorageOsName(root *os.Root, name string, flags int) error {
	parent, err := root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer parent.Close()
	for {
		err := unix.Unlinkat(int(parent.Fd()), filepath.Base(name), flags)
		if err != unix.EINTR {
			return err
		}
	}
}

// Whether err says the disk, or this user's quota on it, has no room.
func storageOsDiskFull(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)
}

// The disk directory is on: its blocks, and those this user may still write.
func storageOsDiskSpace(directory *os.File) (*StorageDiskSpace, error) {
	stat := unix.Statfs_t{}
	if err := unix.Fstatfs(int(directory.Fd()), &stat); err != nil {
		return nil, storageFsError(err)
	}
	blockByteCount := storageOsBlockByteCount(&stat)
	return &StorageDiskSpace{
		ByteCount:     storageOsByteCount(stat.Blocks, blockByteCount),
		FreeByteCount: storageOsByteCount(stat.Bavail, blockByteCount),
	}, nil
}

// blockCount blocks' bytes, the most an int64 holds where a disk says more.
func storageOsByteCount(blockCount uint64, blockByteCount uint64) int64 {
	if blockByteCount != 0 && math.MaxInt64/blockByteCount < blockCount {
		return math.MaxInt64
	}
	return int64(blockCount * blockByteCount)
}
