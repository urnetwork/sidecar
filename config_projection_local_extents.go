package sidecar

import (
	"encoding/binary"
	"io"
)

const configProjectionSpanByteCount = 16
const configProjectionExtentByteCount = 24

// The newest prefix length and a pointer to its extent. A numeric update can
// retain older bytes after the visible prefix via the extent's suffix.
type configProjectionSpan struct {
	head int64
	size int64
}

// Appends a fixed-width reference to a value.
func (self configProjectionSpan) write(out io.Writer) error {
	var record [configProjectionSpanByteCount]byte
	binary.BigEndian.PutUint64(record[:8], uint64(self.head))
	binary.BigEndian.PutUint64(record[8:], uint64(self.size))
	_, err := out.Write(record[:])
	return err
}

// Reads a slot, treating a missing prior slot as empty.
func readConfigProjectionSpan(in io.ReaderAt, offset int64) (configProjectionSpan, error) {
	var record [configProjectionSpanByteCount]byte
	n, err := in.ReadAt(record[:], offset)
	if n == 0 && err == io.EOF {
		return configProjectionSpan{}, nil
	}
	if err != nil {
		return configProjectionSpan{}, err
	}
	if n != len(record) {
		return configProjectionSpan{}, io.ErrUnexpectedEOF
	}
	return configProjectionSpan{
		head: int64(binary.BigEndian.Uint64(record[:8])),
		size: int64(binary.BigEndian.Uint64(record[8:])),
	}, nil
}

// An extent stores a value's bytes from logical position zero through end.
// The suffix, if any, is an older extent whose end is strictly greater.
type configProjectionExtent struct {
	offset, end, suffix int64
}

// Checks an extent and the direction of its link to an older prefix.
func (self *configProjectionAppendBlob) extent(head int64) (configProjectionExtent, error) {
	var record [configProjectionExtentByteCount]byte
	if err := recordReadFull(self, record[:], head-1); err != nil {
		return configProjectionExtent{}, err
	}
	extent := configProjectionExtent{
		offset: int64(binary.BigEndian.Uint64(record[:8])),
		end:    int64(binary.BigEndian.Uint64(record[8:16])),
		suffix: int64(binary.BigEndian.Uint64(record[16:])),
	}
	if extent.offset < 0 || extent.end <= 0 || extent.suffix < 0 || head <= extent.suffix {
		return configProjectionExtent{}, io.ErrUnexpectedEOF
	}
	return extent, nil
}

// A replacement refers to the first old extent reaching beyond the new
// prefix. The older suffix is never copied. An empty array resets the slice.
func (self *configProjectionAppendBlob) replacePrefix(old configProjectionSpan, offset, size int64) (configProjectionSpan, error) {
	if size == 0 {
		return configProjectionSpan{}, nil
	}
	suffix := old.head
	for suffix != 0 {
		extent, err := self.extent(suffix)
		if err != nil {
			return configProjectionSpan{}, err
		}
		if size < extent.end {
			break
		}
		suffix = extent.suffix
	}
	var record [configProjectionExtentByteCount]byte
	binary.BigEndian.PutUint64(record[:8], uint64(offset))
	binary.BigEndian.PutUint64(record[8:16], uint64(size))
	binary.BigEndian.PutUint64(record[16:], uint64(suffix))
	head := self.Size() + 1
	if _, err := self.writer.Write(record[:]); err != nil {
		return configProjectionSpan{}, err
	}
	return configProjectionSpan{head: head, size: size}, nil
}

// A cursor over a value and the suffixes it inherited.
type configProjectionExtentReader struct {
	content *configProjectionAppendBlob
	index   *configProjectionAppendBlob
	head    int64
	next    int64
	current configProjectionExtent
	at      int64
}

// Starts at the newest visible prefix of a value.
func newConfigProjectionExtentReader(content, index *configProjectionAppendBlob, span configProjectionSpan) *configProjectionExtentReader {
	return &configProjectionExtentReader{content: content, index: index, head: span.head, next: span.head}
}

// Local array values and slots read prior bytes in increasing order. A reader
// advancing across an inherited suffix opens each touched extent only once.
func (self *configProjectionExtentReader) ReadAt(p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, errBlobOffset
	}
	if offset < self.at {
		self.next, self.current = self.head, configProjectionExtent{}
	}
	var read int
	for read < len(p) {
		at := offset + int64(read)
		for self.current.end <= at {
			if self.next == 0 {
				self.at = at
				return read, io.EOF
			}
			extent, err := self.index.extent(self.next)
			if err != nil {
				return read, err
			}
			if extent.end <= self.current.end {
				return read, io.ErrUnexpectedEOF
			}
			self.current, self.next = extent, extent.suffix
		}
		size := int(min(int64(len(p)-read), self.current.end-at))
		if err := recordReadFull(self.content, p[read:read+size], self.current.offset+at); err != nil {
			return read, err
		}
		read += size
	}
	self.at = offset + int64(read)
	return read, nil
}

// A private append-only stream using the BlobWriter's sealed chunks. Its
// reader can reopen earlier chunks while the parser appends to the last one.
type configProjectionAppendBlob struct {
	writer  *BlobWriter
	sealed  Blob
	cache   blobChunkCache
	readErr error
}

// Creates an append stream that can reopen its completed chunks.
func newConfigProjectionAppendBlob(store SidecarStore, budget *BlobBudget) *configProjectionAppendBlob {
	return &configProjectionAppendBlob{
		writer: NewBlobWriter(store, budget),
		cache:  blobChunkCache{index: -1},
	}
}

// The bytes written so far, including the partial chunk.
func (self *configProjectionAppendBlob) Size() int64 {
	return self.writer.size
}

// Reads from completed chunks and the writer's current buffer.
func (self *configProjectionAppendBlob) ReadAt(p []byte, offset int64) (int, error) {
	if offset < 0 {
		return 0, errBlobOffset
	}
	if len(p) == 0 {
		return 0, nil
	}
	if self.Size() <= offset {
		return 0, io.EOF
	}
	complete := int64(self.writer.chunkCount) * blobChunkByteCount
	var read int
	if offset < complete {
		self.sealed.store, self.sealed.name, self.sealed.stored = self.writer.store, self.writer.name, true
		self.sealed.size = complete
		n := int(min(int64(len(p)), complete-offset))
		copied, err := self.sealed.readAt(p[:n], offset, &self.cache)
		if err != nil {
			self.readErr = err
			return copied, err
		}
		if copied != n {
			self.readErr = io.ErrUnexpectedEOF
			return copied, io.ErrUnexpectedEOF
		}
		read += n
		offset += int64(n)
	}
	if read < len(p) && offset < self.Size() {
		start := offset - complete
		read += copy(p[read:], self.writer.partial[start:self.writer.partialByteCount])
	}
	if read != len(p) {
		return read, io.EOF
	}
	return read, nil
}

// Releases both the cached read and the entire append stream.
func (self *configProjectionAppendBlob) close() {
	self.cache.release()
	self.writer.Abort()
}
