//go:build windows && !sidecar_http && !sidecar_page && !ios_extension

// The parts of a local store's disk that Windows does its own way: syncing a directory, removing a name, and reading a
// full disk's error and the disk's free space.
//
// On NTFS a rename is not durable when it returns, since NTFS writes its log later. So a directory is flushed as a file
// is. FlushFileBuffers needs a handle that may write, and a directory's handle needs backup semantics. If a disk refuses
// the flush, it cannot keep a store's promises: the error stands, and the store does not open.

package sidecar

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Flushes the directory at path.
func syncStorageOsDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return storageFsError(err)
	}
	defer directory.Close()
	return syncStorageOsDirectoryFile(directory)
}

// Checks for a flush-capable handle without issuing a flush.
func probeStorageOsDirectoryFile(directory *os.File) error {
	handle, err := openStorageOsDirectoryFlushHandle(directory)
	if err != nil {
		return err
	}
	windows.CloseHandle(handle)
	return nil
}

// Flushes an open directory. The handle Go opens it with may only read, so the directory is opened again to write.
func syncStorageOsDirectoryFile(directory *os.File) error {
	handle, err := openStorageOsDirectoryFlushHandle(directory)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	return storageFsError(windows.FlushFileBuffers(handle))
}

// Opens the write handle a directory's native flush requires.
func openStorageOsDirectoryFlushHandle(directory *os.File) (windows.Handle, error) {
	path, err := storageOsFinalPath(directory)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(
		&path[0],
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	return handle, storageFsError(err)
}

// The full path the system gives an open file, which has no limit on its length.
func storageOsFinalPath(file *os.File) ([]uint16, error) {
	path := make([]uint16, windows.MAX_PATH)
	for {
		count, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &path[0], uint32(len(path)), 0)
		if err != nil {
			return nil, storageFsError(err)
		}
		if int(count) < len(path) {
			return path, nil
		}
		// too short: count says how long the path is
		path = make([]uint16, count+1)
	}
}

// Removes a file, and never a directory. os.Root's Remove frees the name at once though a reader has the file open,
// and the store's locks let no directory take a file's name between the look and the removal.
func removeStorageOsFile(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return errors.New("storage: a directory is no file")
	}
	return root.Remove(name)
}

// Removes an empty directory, and never a file.
func removeStorageOsDirectory(root *os.Root, name string) error {
	parent, err := root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer parent.Close()
	parentPath, err := storageOsFinalPath(parent)
	if err != nil {
		return err
	}
	path, err := windows.UTF16FromString(windows.UTF16ToString(parentPath) + `\` + filepath.Base(name))
	if err != nil {
		return err
	}
	return windows.RemoveDirectory(&path[0])
}

// Whether err says the disk, or this user's quota on it, has no room.
func storageOsDiskFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) ||
		errors.Is(err, windows.ERROR_DISK_QUOTA_EXCEEDED)
}

// The disk directory is on: its size and what this user may still write, which a quota lowers.
func storageOsDiskSpace(directory *os.File) (*StorageDiskSpace, error) {
	path, err := storageOsFinalPath(directory)
	if err != nil {
		return nil, err
	}
	freeByteCount := uint64(0)
	byteCount := uint64(0)
	if err := windows.GetDiskFreeSpaceEx(&path[0], &freeByteCount, &byteCount, nil); err != nil {
		return nil, storageFsError(err)
	}
	return &StorageDiskSpace{ByteCount: int64(byteCount), FreeByteCount: int64(freeByteCount)}, nil
}
