// The temporary file a run spools bytes in, read back by offset (evacuate_spool.go). A process with a disk has it in the
// host's TemporaryDirectory, else in the system's (spool_file_os.go). A browser's Worker, whose
// island runs these jobs too (DESIGN §11.13.1, §18.8), has no temporary directory: its spool is a scratch file on the
// island's own disk, the origin private file system (spool_file_js.go), so the Worker's memory stays the same however
// many paths a repo has. A store that keeps no scratch files, a test's, spools in memory. An evacuation run stops
// taking minutes past defaultSpoolByteCount; an epoch copy's index grows with the repo's paths, on disk everywhere.

package evsservice

import (
	"errors"
	"io"
	"os"

	"github.com/urnetwork/sidecar"
)

// Where a run's spools go.
type spoolPlace struct {
	// A process with a disk: this directory, the system's temporary one when empty, but on Android, which has none for an
	// app (ErrSpoolDirectory).
	directory string
	// The store the run works on, whose disk a browser's Worker spools on.
	blobs sidecar.BlobStore
}

// Where a job of host's spools.
func hostSpoolPlace(host *sidecar.ServiceHost) spoolPlace {
	return spoolPlace{directory: host.TemporaryDirectory, blobs: host.Blobs}
}

// What the spools use of a file. Close removes it.
type spoolFile interface {
	io.ReaderAt
	io.WriterAt
	Truncate(size int64) error
	Close() error
}

// A spool on the store's own disk where it keeps scratch files, in memory where it keeps none.
func openStoreSpoolFile(blobs sidecar.BlobStore) (spoolFile, error) {
	store, ok := blobs.(sidecar.BlobScratchStore)
	if !ok {
		return &memorySpoolFile{}, nil
	}
	file, err := store.OpenScratchFile()
	if err != nil {
		return nil, err
	}
	return &storeSpoolFile{BlobScratchFile: file}, nil
}

// A scratch file with a size to set. For one goroutine at a time.
type storeSpoolFile struct {
	sidecar.BlobScratchFile
	size int64
}

var _ spoolFile = (*storeSpoolFile)(nil)

// See io.WriterAt.
func (self *storeSpoolFile) WriteAt(bytes []byte, offset int64) (int, error) {
	count, err := self.BlobScratchFile.WriteAt(bytes, offset)
	self.size = max(self.size, offset+int64(count))
	return count, err
}

// Grows the file, bytes past the old size reading as zeros. No spool shrinks, and a scratch file has no call for it.
func (self *storeSpoolFile) Truncate(size int64) error {
	if size < self.size {
		return errors.New("spool: a scratch file does not shrink")
	}
	if size == self.size {
		return nil
	}
	_, err := self.WriteAt([]byte{0}, size-1)
	return err
}

// Bytes one page of a memory spool holds.
const memorySpoolPageByteCount = 64 * 1024

// A spool file in memory: pages made as they are written, an unwritten one reading as zeros, as a file's hole does. For
// one goroutine at a time.
type memorySpoolFile struct {
	pages  [][]byte
	size   int64
	closed bool
}

var _ spoolFile = (*memorySpoolFile)(nil)

// See io.ReaderAt.
func (self *memorySpoolFile) ReadAt(bytes []byte, offset int64) (int, error) {
	if self.closed {
		return 0, os.ErrClosed
	}
	if offset < 0 {
		return 0, errors.New("spool: a negative offset")
	}
	count := 0
	for count < len(bytes) {
		at := offset + int64(count)
		if self.size <= at {
			return count, io.EOF
		}
		start := at % memorySpoolPageByteCount
		length := int(min(int64(len(bytes)-count), memorySpoolPageByteCount-start, self.size-at))
		target := bytes[count : count+length]
		if page := self.page(at); page != nil {
			copy(target, page[start:])
		} else {
			clear(target)
		}
		count += length
	}
	return count, nil
}

// See io.WriterAt.
func (self *memorySpoolFile) WriteAt(bytes []byte, offset int64) (int, error) {
	if self.closed {
		return 0, os.ErrClosed
	}
	if offset < 0 {
		return 0, errors.New("spool: a negative offset")
	}
	if len(bytes) == 0 {
		return 0, nil
	}
	if end := offset + int64(len(bytes)); self.size < end {
		self.resize(end)
	}
	count := 0
	for count < len(bytes) {
		at := offset + int64(count)
		if self.page(at) == nil {
			self.pages[at/memorySpoolPageByteCount] = make([]byte, memorySpoolPageByteCount)
		}
		count += copy(self.page(at)[at%memorySpoolPageByteCount:], bytes[count:])
	}
	return count, nil
}

// Sets the size, bytes past the old one reading as zeros.
func (self *memorySpoolFile) Truncate(size int64) error {
	if self.closed {
		return os.ErrClosed
	}
	if size < 0 {
		return errors.New("spool: a negative size")
	}
	if size < self.size {
		if page := self.page(size); page != nil {
			clear(page[size%memorySpoolPageByteCount:])
		}
	}
	self.resize(size)
	return nil
}

// Lets go of every page.
func (self *memorySpoolFile) Close() error {
	if self.closed {
		return os.ErrClosed
	}
	self.pages, self.closed = nil, true
	return nil
}

// The page that holds the byte at offset, nil for one nothing was written in.
func (self *memorySpoolFile) page(offset int64) []byte {
	if index := offset / memorySpoolPageByteCount; index < int64(len(self.pages)) {
		return self.pages[index]
	}
	return nil
}

// Keeps the pages a file of size has.
func (self *memorySpoolFile) resize(size int64) {
	count := int((size + memorySpoolPageByteCount - 1) / memorySpoolPageByteCount)
	if count < len(self.pages) {
		clear(self.pages[count:])
		self.pages = self.pages[:count]
	} else {
		self.pages = append(self.pages, make([][]byte, count-len(self.pages))...)
	}
	self.size = size
}
