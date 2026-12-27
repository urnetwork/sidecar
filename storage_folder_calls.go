//go:build !ios_extension

package sidecar

import "io"

// A file being written to a folder.
type StorageFolderWriter interface {
	io.Writer
	// Puts the file under its name whole, in place of any before it, as durable as the folder can make it.
	Commit() error
	// Discards the file. After Commit it does nothing.
	Abort()
}

// A folder: see storage_folder.go. Safe for concurrent use.
type StorageFolder interface {
	// A new file at name, its directories made as needed.
	CreateFile(name string) (StorageFolderWriter, error)
	// The file at name and its size; fs.ErrNotExist for none.
	OpenFile(name string) (io.ReadCloser, int64, error)
	// Every file under the directory prefix, "" for the whole folder, in no order, with its size. visit's error ends
	// the walk and is answered. A prefix that is not there holds none.
	ListFiles(prefix string, visit func(name string, byteCount int64) error) error
}

// A folder that removes files too.
type StorageFolderRemover interface {
	// Removes the file at name, and each directory it leaves empty; none there is nil.
	RemoveFile(name string) error
}
