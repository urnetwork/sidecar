//go:build !sidecar_http && !ios_extension

// Temporary files a job keeps on its store's own disk (§11.13.1). A browser's Worker has no temporary directory, and its
// memory is no place for an index that grows with a repo's paths, so its island's jobs spool here
// (evsservice/spool_file.go; D-SDK-36). The file is one of .tmp/'s: it is no object, no list, export or count shows it,
// and one a killed process left goes at the next open.

package sidecar

import (
	"fmt"
	"io"
)

// A temporary file of one job, for one goroutine at a time. Close removes it.
type BlobScratchFile interface {
	// Reads at an offset, io.EOF where the file ends first.
	io.ReaderAt
	// Writes at an offset, past the end too: what lies between reads as zeros. ErrStorageDiskFull when the disk is full.
	io.WriterAt
	io.Closer
}

// A BlobStore whose jobs may keep temporary files on its disk. A device's own store is one; a cluster is none.
type BlobScratchStore interface {
	OpenScratchFile() (BlobScratchFile, error)
}

var _ BlobScratchStore = (*storageBlobStore)(nil)

// The family a scratch file's name is led by.
const storageScratchFamily = "scratch"

// A temporary file of the device's store, lent to a job as its scratch file.
type storageScratchFile struct {
	temp *storageTemp
}

// A new, empty file in .tmp/.
func (self *storageBlobStore) OpenScratchFile() (BlobScratchFile, error) {
	if err := self.backend.begin(); err != nil {
		return nil, err
	}
	defer self.backend.end()
	temp, err := self.backend.newTemp(storageScratchFamily)
	if err != nil {
		return nil, fmt.Errorf("storage: scratch file: %w", err)
	}
	return &storageScratchFile{temp: temp}, nil
}

// See io.ReaderAt.
func (self *storageScratchFile) ReadAt(p []byte, offset int64) (int, error) {
	if self.temp.file == nil {
		return 0, ErrStorageClosed
	}
	return self.temp.file.ReadAt(p, offset)
}

// See io.WriterAt.
func (self *storageScratchFile) WriteAt(p []byte, offset int64) (int, error) {
	if self.temp.file == nil {
		return 0, ErrStorageClosed
	}
	return self.temp.file.WriteAt(p, offset)
}

// Closes the file and removes it. One that will not go is swept at the store's next open.
func (self *storageScratchFile) Close() error {
	if self.temp.file == nil {
		return ErrStorageClosed
	}
	self.temp.discard()
	return nil
}
