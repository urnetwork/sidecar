//go:build !sidecar_http && !ios_extension

// The file system a local store is kept on (§11.13.1's backend row, D-EVS-72; owner decision 816): this device's own
// disk (NewStorageOsFs), a browser's origin private file system under ur.io's page Worker (sdk's cmd/sidecarwasm, §18.8's
// Islands row; D-SDK-36), or sidecartest's FakeFs, which can lose its power (§22.4). The backend (storage_backend.go)
// reaches its files only through this, so one code path runs on all, and sidecartest's storagefssuite holds each to it.
//
// A store is one directory, and every name is relative to it, with '/' between its parts. "." is the store's own
// directory. Names are relative so that a deep key never meets a system's limit on a whole path: the deepest idx/ key is
// 956 bytes, and darwin's PATH_MAX is 1,024 (§11.6). No name, and no link inside the store, leads out of it.
//
// What a disk promises, and no more:
//
//   - A file's bytes are durable once Sync on that file has returned nil after they were written.
//   - The names in a directory are durable once SyncDirectory on it has returned nil after they changed. A directory's
//     own name is one of its parent's.
//   - After a power cut, what no sync covered may be there, be missing or be half there.
//   - A rename moves a name from the old file to the new one at once, for every process.
//   - A browser has no sync of a directory: its names are as durable as it makes its own record of them.
//
// Errors never name a path outside the store. A missing name is fs.ErrNotExist, a name already taken is fs.ErrExist, and
// a full disk is ErrStorageDiskFull. Implementations are safe for concurrent use. A StorageFile or a StorageDirectory is
// for the one caller that opened it.

package sidecar

import (
	"errors"
	"io"
)

var (
	// Another process, or another open store of this one, holds the store's lock.
	ErrStorageHeld = errors.New("storage: another process holds this store")
	// This system has no local store: one no file calls are built for, or a browser with no private file system for it.
	ErrStorageUnsupported = errors.New("storage: no local store on this system")
	// The disk has no room for the write, or this user's quota on it is spent.
	ErrStorageDiskFull = errors.New("storage: the disk is full")
)

// What a name in a store stands for.
type StorageFileKind int

const (
	StorageFileRegular StorageFileKind = iota + 1
	StorageFileDirectory
	// a link, a device or a socket: nothing the store writes
	StorageFileOther
)

// A name's kind and, for a file, its size.
type StorageFileInfo struct {
	Kind      StorageFileKind
	ByteCount int64
}

// One name a directory holds.
type StorageDirectoryEntry struct {
	Name string
	Kind StorageFileKind
}

// The disk under a store.
type StorageDiskSpace struct {
	// The disk's whole size.
	ByteCount int64
	// What this user may still write.
	FreeByteCount int64
}

// Where a device's stores live, one directory each: the OS file system under <state>/store, or a fake.
type StorageFs interface {
	// Opens directory, one name, as a store's root, made durably when it is missing.
	OpenStorageRoot(directory string) (StorageRoot, error)
}

// One store's directory, open. See the file header for names, durability and errors.
type StorageRoot interface {
	// What name stands for, a link never followed.
	Lstat(name string) (StorageFileInfo, error)
	// A file open to read. A directory may open too: its Info says so.
	OpenFile(name string) (StorageFile, error)
	// A new file open to read and write, fs.ErrExist when the name is taken.
	CreateFile(name string) (StorageFile, error)
	// Gives a file a new name, in this directory or another, in place of any file there.
	Rename(oldName string, newName string) error
	// Removes a file, and never a directory.
	Remove(name string) error
	// Removes a directory that holds nothing, and never a file.
	RemoveDirectory(name string) error
	// Makes one directory, whose parent stands; fs.ErrExist when the name is taken.
	MakeDirectory(name string) error
	// Makes durable every change to the directory's names so far.
	SyncDirectory(name string) error
	// A directory open to read its names.
	OpenDirectory(name string) (StorageDirectory, error)
	// Takes the store's lock, held by the file name until it is closed or its process dies: ErrStorageHeld while
	// another open holds it, in this process or another.
	Lock(name string) (io.Closer, error)
	// The disk the store is on, as it stands now.
	DiskSpace() (*StorageDiskSpace, error)
	// Releases the directory. Files still open stay readable.
	Close() error
}

// One open file of a store.
type StorageFile interface {
	io.ReaderAt
	io.WriterAt
	io.Closer
	// The open file's own kind and size, whatever its name stands for since.
	Info() (StorageFileInfo, error)
	// Makes the file's bytes durable before it returns.
	Sync() error
}

// One open directory.
type StorageDirectory interface {
	io.Closer
	// Up to count further names, in no order, and io.EOF with none once all have been read. Every name that stood
	// throughout the read, and no change touched, is answered once.
	Next(count int) ([]StorageDirectoryEntry, error)
}
