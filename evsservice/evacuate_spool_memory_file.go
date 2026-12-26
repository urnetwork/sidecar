package evsservice

import (
	"io"
	"io/fs"
)

// How much a spool in memory grows by.
const spoolMemoryChunkByteCount = 64 * 1024

// A spool in memory, read and written as an open file is: a write past its end leaves zeros before it, and a read that
// meets the end answers io.EOF. It is in chunks, so what it holds is never copied to grow it.
type spoolMemoryFile struct {
	// nil for one that nobody wrote to, all zeros
	chunks    []*[spoolMemoryChunkByteCount]byte
	byteCount int64
	closed    bool
}

func (self *spoolMemoryFile) ReadAt(p []byte, offset int64) (int, error) {
	if self.closed {
		return 0, fs.ErrClosed
	}
	if offset < 0 {
		return 0, fs.ErrInvalid
	}
	read := 0
	for read < len(p) && offset < self.byteCount {
		count := int(min(int64(len(p)-read), self.byteCount-offset, spoolMemoryChunkByteCount-offset%spoolMemoryChunkByteCount))
		target := p[read : read+count]
		if chunk := self.chunks[offset/spoolMemoryChunkByteCount]; chunk != nil {
			copy(target, chunk[offset%spoolMemoryChunkByteCount:])
		} else {
			clear(target)
		}
		read += count
		offset += int64(count)
	}
	if read < len(p) {
		return read, io.EOF
	}
	return read, nil
}

func (self *spoolMemoryFile) WriteAt(p []byte, offset int64) (int, error) {
	if self.closed {
		return 0, fs.ErrClosed
	}
	if offset < 0 {
		return 0, fs.ErrInvalid
	}
	if end := offset + int64(len(p)); 0 < len(p) && self.byteCount < end {
		if err := self.Truncate(end); err != nil {
			return 0, err
		}
	}
	written := 0
	for written < len(p) {
		chunk := &self.chunks[offset/spoolMemoryChunkByteCount]
		if *chunk == nil {
			*chunk = new([spoolMemoryChunkByteCount]byte)
		}
		count := copy((*chunk)[offset%spoolMemoryChunkByteCount:], p[written:])
		written += count
		offset += int64(count)
	}
	return written, nil
}

func (self *spoolMemoryFile) Truncate(byteCount int64) error {
	if self.closed {
		return fs.ErrClosed
	}
	if byteCount < 0 {
		return fs.ErrInvalid
	}
	count := int((byteCount + spoolMemoryChunkByteCount - 1) / spoolMemoryChunkByteCount)
	if count < len(self.chunks) {
		clear(self.chunks[count:])
		self.chunks = self.chunks[:count]
	}
	// what is cut off reads as zeros if the spool grows again
	if used := byteCount % spoolMemoryChunkByteCount; used != 0 && byteCount < self.byteCount && self.chunks[count-1] != nil {
		clear(self.chunks[count-1][used:])
	}
	for len(self.chunks) < count {
		self.chunks = append(self.chunks, nil)
	}
	self.byteCount = byteCount
	return nil
}

func (self *spoolMemoryFile) Close() error {
	if self.closed {
		return fs.ErrClosed
	}
	*self = spoolMemoryFile{closed: true}
	return nil
}
