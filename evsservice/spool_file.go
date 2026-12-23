// The temporary file a run spools bytes in, read back by offset (evacuate_resolve.go, path_map_read_scratch.go,
// epoch_copy_index.go). A process with a disk has one of the system's (spool_file_os.go). A browser's Worker, whose
// island runs these jobs too (DESIGN §11.13.1, §18.8), has no temporary directory: its spool is memory
// (spool_file_js.go). An evacuation run stops taking minutes past defaultSpoolByteCount; an epoch copy's index has no
// bound of its own and grows with the repo's paths.

package evsservice

import (
	"errors"
	"io"
	"os"
)

// What the spools use of a file. Close removes it.
type spoolFile interface {
	io.ReaderAt
	io.WriterAt
	Truncate(size int64) error
	Close() error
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
