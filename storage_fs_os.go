//go:build (darwin || linux || windows) && !sidecar_http && !sidecar_page && !ios_extension

// A local store on this system's own disk: StorageFs over os.Root. os.Root opens a name one part at a time beneath the
// store's directory, so a deep key meets no limit on a whole path, and no link leads out of the store. Directories and
// files are the user's alone, 0700 and 0600.
//
// Each system has its own way to sync a directory, remove a name, take the lock and read the disk's free space:
// storage_fs_unix.go, storage_fs_windows.go, storage_backend_lock_unix.go and storage_backend_lock_windows.go.

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// What a store's directories and files are made with.
const (
	storageOsDirectoryMode fs.FileMode = 0o700
	storageOsFileMode      fs.FileMode = 0o600
)

// Stores as directories under one directory of this system's disk.
type storageOsFs struct {
	directory     string
	directorySync func(string) error
}

// The stores under directory, §5.9's <state>/store, made when the first of them opens. directory must be absolute.
func NewStorageOsFs(directory string) (StorageFs, error) {
	if !filepath.IsAbs(directory) {
		return nil, errors.New("storage: a store directory must be absolute")
	}
	return &storageOsFs{directory: filepath.Clean(directory), directorySync: syncStorageOsDirectory}, nil
}

// Opens one store's directory. A directory made by a process that died before it synced may stand and not be durable,
// so the names above the store are synced at every open and not only when one is made.
func (self *storageOsFs) OpenStorageRoot(directory string) (StorageRoot, error) {
	if !filepath.IsLocal(directory) || filepath.Base(directory) != directory || directory == "." {
		return nil, fmt.Errorf("storage: %q names no store directory", directory)
	}
	storePath := filepath.Join(self.directory, directory)
	if err := self.makeDirectory(storePath); err != nil {
		return nil, err
	}
	for _, parent := range []string{self.directory, filepath.Dir(self.directory)} {
		if err := self.directorySync(parent); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(storePath)
	if err != nil {
		return nil, storageFsError(err)
	}
	return &storageOsRoot{root: root}, nil
}

// See StorageFsStores.
func (self *storageOsFs) StorageRoots() ([]string, error) {
	entries, err := os.ReadDir(self.directory)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, storageFsError(err)
	}
	names := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}

// See StorageFsStores.
func (self *storageOsFs) RemoveStorageRoot(directory string) error {
	if !filepath.IsLocal(directory) || filepath.Base(directory) != directory || directory == "." {
		return fmt.Errorf("storage: %q names no store directory", directory)
	}
	stores, err := os.OpenRoot(self.directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return storageFsError(err)
	}
	defer stores.Close()
	if err := stores.RemoveAll(directory); err != nil {
		return storageFsError(err)
	}
	return self.directorySync(self.directory)
}

// Checks that the platform can open the directory with the access its sync operation needs.
func probeStorageOsDirectory(directory string) error {
	file, err := os.Open(directory)
	if err != nil {
		return storageFsError(err)
	}
	defer file.Close()
	return probeStorageOsDirectoryFile(file)
}

// The first visible ancestor may be one a previous open made and could not make durable.
func (self *storageOsFs) syncBootstrapAncestor(directory string) error {
	parent := filepath.Dir(directory)
	if parent == directory {
		return nil
	}
	if err := probeStorageOsDirectory(parent); err != nil {
		// A directory under an inaccessible parent is provisioned by the host. This backend
		// checks that it can open the parent before creating any directory of its own.
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		return err
	}
	return self.directorySync(parent)
}

// Makes the missing ancestors in order and syncs each new directory's entry in its parent.
func (self *storageOsFs) makeDirectory(path string) error {
	missing := []string{}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Stat(current)
		if err == nil {
			if !info.IsDir() {
				return storageFsError(syscall.ENOTDIR)
			}
			if len(missing) != 0 {
				if err := self.syncBootstrapAncestor(current); err != nil {
					return err
				}
			}
			break
		}
		if !errors.Is(err, fs.ErrNotExist) || filepath.Dir(current) == current {
			return storageFsError(err)
		}
		missing = append(missing, current)
	}
	for _, current := range slices.Backward(missing) {
		parent := filepath.Dir(current)
		if err := probeStorageOsDirectory(parent); err != nil {
			return err
		}
		if err := os.Mkdir(current, storageOsDirectoryMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return storageFsError(err)
		}
		if err := self.directorySync(parent); err != nil {
			return err
		}
	}
	return nil
}

// One store's directory.
type storageOsRoot struct {
	root *os.Root
}

// A name in this system's separators, which os.Root takes.
func storageOsName(name string) string {
	return filepath.FromSlash(name)
}

// The kind of a file mode.
func storageOsKind(mode fs.FileMode) StorageFileKind {
	switch {
	case mode.IsRegular():
		return StorageFileRegular
	case mode.IsDir():
		return StorageFileDirectory
	}
	return StorageFileOther
}

// What name stands for, a link never followed.
func (self *storageOsRoot) Lstat(name string) (StorageFileInfo, error) {
	info, err := self.root.Lstat(storageOsName(name))
	if err != nil {
		return StorageFileInfo{}, storageNameError(err)
	}
	return StorageFileInfo{Kind: storageOsKind(info.Mode()), ByteCount: info.Size()}, nil
}

// A file, or a directory, open to read.
func (self *storageOsRoot) OpenFile(name string) (StorageFile, error) {
	file, err := self.root.Open(storageOsName(name))
	if err != nil {
		return nil, storageNameError(err)
	}
	return &storageOsFile{file: file}, nil
}

// A new file, refused when the name is taken.
func (self *storageOsRoot) CreateFile(name string) (StorageFile, error) {
	file, err := self.root.OpenFile(storageOsName(name), os.O_RDWR|os.O_CREATE|os.O_EXCL, storageOsFileMode)
	if errors.Is(err, syscall.EISDIR) {
		// what Windows says of a directory of that name
		return nil, fmt.Errorf("storage: %w", fs.ErrExist)
	}
	if err != nil {
		return nil, storageFsError(err)
	}
	return &storageOsFile{file: file}, nil
}

// Renames a file beneath the root.
func (self *storageOsRoot) Rename(oldName string, newName string) error {
	return storageFsError(self.root.Rename(storageOsName(oldName), storageOsName(newName)))
}

// Removes a file beneath the root. os.Root's own Remove would take an empty directory too.
func (self *storageOsRoot) Remove(name string) error {
	return storageNameError(removeStorageOsFile(self.root, storageOsName(name)))
}

// Removes an empty directory beneath the root. os.Root's own Remove would take a file too.
func (self *storageOsRoot) RemoveDirectory(name string) error {
	return storageNameError(removeStorageOsDirectory(self.root, storageOsName(name)))
}

// Makes one directory beneath the root.
func (self *storageOsRoot) MakeDirectory(name string) error {
	return storageFsError(self.root.Mkdir(storageOsName(name), storageOsDirectoryMode))
}

// Syncs a directory beneath the root.
func (self *storageOsRoot) SyncDirectory(name string) error {
	directory, err := self.root.Open(storageOsName(name))
	if err != nil {
		return storageNameError(err)
	}
	defer directory.Close()
	return syncStorageOsDirectoryFile(directory)
}

// A directory beneath the root, open to read its names.
func (self *storageOsRoot) OpenDirectory(name string) (StorageDirectory, error) {
	directory, err := self.root.Open(storageOsName(name))
	if err != nil {
		return nil, storageNameError(err)
	}
	info, err := directory.Stat()
	if err != nil {
		directory.Close()
		return nil, storageFsError(err)
	}
	if !info.IsDir() {
		directory.Close()
		return nil, fmt.Errorf("storage: %w", fs.ErrNotExist)
	}
	return &storageOsDirectory{file: directory}, nil
}

// Takes the store's lock on the file name, made when it is missing.
func (self *storageOsRoot) Lock(name string) (io.Closer, error) {
	file, err := self.root.OpenFile(storageOsName(name), os.O_RDWR|os.O_CREATE, storageOsFileMode)
	if err != nil {
		return nil, storageFsError(err)
	}
	if err := lockStorageOsFile(file); err != nil {
		file.Close()
		return nil, err
	}
	return &storageOsLock{file: file}, nil
}

// The store's lock, which its open file holds.
type storageOsLock struct {
	file *os.File
}

// Gives the lock up, then closes its file. The close alone wouldn't do: a program that this process starts has a copy
// of every open file until its own image runs, and the lock stands as long as any copy does.
func (self *storageOsLock) Close() error {
	return errors.Join(unlockStorageOsFile(self.file), storageFsError(self.file.Close()))
}

// The disk the store's directory is on.
func (self *storageOsRoot) DiskSpace() (*StorageDiskSpace, error) {
	directory, err := self.root.Open(".")
	if err != nil {
		return nil, storageFsError(err)
	}
	defer directory.Close()
	return storageOsDiskSpace(directory)
}

// Releases the directory.
func (self *storageOsRoot) Close() error {
	return storageFsError(self.root.Close())
}

// One open file.
type storageOsFile struct {
	file *os.File
}

// Reads at offset, an end of file passed through as it is.
func (self *storageOsFile) ReadAt(p []byte, offset int64) (int, error) {
	n, err := self.file.ReadAt(p, offset)
	if err != nil && err != io.EOF {
		return n, storageFsError(err)
	}
	return n, err
}

// Writes at offset.
func (self *storageOsFile) WriteAt(p []byte, offset int64) (int, error) {
	n, err := self.file.WriteAt(p, offset)
	return n, storageFsError(err)
}

// The open file's own kind and size.
func (self *storageOsFile) Info() (StorageFileInfo, error) {
	info, err := self.file.Stat()
	if err != nil {
		return StorageFileInfo{}, storageFsError(err)
	}
	return StorageFileInfo{Kind: storageOsKind(info.Mode()), ByteCount: info.Size()}, nil
}

// Syncs the file, which on darwin flushes the drive's cache too (F_FULLFSYNC).
func (self *storageOsFile) Sync() error {
	return storageFsError(self.file.Sync())
}

// Closes the file.
func (self *storageOsFile) Close() error {
	return storageFsError(self.file.Close())
}

// One open directory.
type storageOsDirectory struct {
	file interface {
		io.Closer
		ReadDir(count int) ([]os.DirEntry, error)
	}
}

// Up to count further names.
func (self *storageOsDirectory) Next(count int) ([]StorageDirectoryEntry, error) {
	if count <= 0 {
		return nil, errors.New("storage: a read of no names")
	}
	osEntries, err := self.file.ReadDir(count)
	if err != nil && err != io.EOF {
		return nil, storageFsError(err)
	}
	if len(osEntries) == 0 {
		return nil, io.EOF
	}
	entries := make([]StorageDirectoryEntry, 0, len(osEntries))
	for _, osEntry := range osEntries {
		entries = append(entries, StorageDirectoryEntry{Name: osEntry.Name(), Kind: storageOsKind(osEntry.Type())})
	}
	return entries, nil
}

// Closes the directory.
func (self *storageOsDirectory) Close() error {
	return storageFsError(self.file.Close())
}

// A system error without the path it names, a full disk as ErrStorageDiskFull.
func storageFsError(err error) error {
	if err == nil {
		return nil
	}
	operation := "storage"
	var pathError *fs.PathError
	var linkError *os.LinkError
	switch {
	case errors.As(err, &pathError):
		operation, err = pathError.Op, pathError.Err
	case errors.As(err, &linkError):
		operation, err = linkError.Op, linkError.Err
	}
	if storageOsDiskFull(err) {
		return fmt.Errorf("%w: %s: %w", ErrStorageDiskFull, operation, err)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

// As storageFsError, where a name under a file rather than a directory is a name that is not there.
func storageNameError(err error) error {
	if errors.Is(err, syscall.ENOTDIR) {
		return fmt.Errorf("storage: %w", fs.ErrNotExist)
	}
	return storageFsError(err)
}
