package evsservice

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/urnetwork/sidecar"
)

const pathMapScratchChunkSize = 64 * 1024

// A part spooled in authenticated chunks under a key kept only in this run. The same bounded buffer
// fills chunks and later reads them by offset. The signed envelope and all moves are parsed from these
// exact bytes, including when a known mapper's signature must also be checked.
type pathMapReadScratch struct {
	spool    *evacuateSpool
	cipher   cipher.AEAD
	buffer   [pathMapScratchChunkSize + chacha20poly1305.Overhead]byte
	size     int64
	chunk    int64
	buffered int
	finished bool
}

var _ sidecar.BlobSource = (*pathMapReadScratch)(nil)

func spoolPathMapPart(directory string, object *sidecar.BlobObject, hasher *sidecar.EvsPathMapHasher) (*pathMapReadScratch, [sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	if object.ByteCount <= 0 || int64(sidecar.DefaultEvsFormatSettings().PathMapMaxByteCount) < object.ByteCount {
		return nil, digest, fmt.Errorf("%w: a path map of %d bytes", sidecar.ErrEvsPushInvalid, object.ByteCount)
	}
	part, err := newPathMapReadScratch(directory)
	if err != nil {
		return nil, digest, err
	}
	keep := false
	defer func() {
		if !keep {
			part.close()
		}
	}()
	hash := sha256.New()
	source := io.LimitReader(object.Body, object.ByteCount+1)
	if err := hasher.AddFrom(io.TeeReader(source, io.MultiWriter(part, hash))); err != nil {
		return nil, digest, err
	}
	if part.size != object.ByteCount {
		return nil, digest, fmt.Errorf("%w: a path map's length differs from its object header", sidecar.ErrEvsPushInvalid)
	}
	if err := part.finish(); err != nil {
		return nil, digest, err
	}
	hash.Sum(digest[:0])
	keep = true
	return part, digest, nil
}

func newPathMapReadScratch(directory string) (*pathMapReadScratch, error) {
	var key [chacha20poly1305.KeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(key[:])
	clear(key[:])
	if err != nil {
		return nil, err
	}
	spool, err := newEvacuateSpool(directory)
	if err != nil {
		return nil, err
	}
	return &pathMapReadScratch{spool: spool, cipher: aead}, nil
}

func (self *pathMapReadScratch) finish() error {
	if self.cipher == nil {
		return sidecar.ErrBlobClosed
	}
	if self.finished {
		return nil
	}
	if self.buffered != 0 {
		if err := self.sealChunk(); err != nil {
			return err
		}
	}
	self.chunk = -1
	self.finished = true
	return nil
}

func (self *pathMapReadScratch) close() {
	clear(self.buffer[:])
	self.cipher = nil
	self.spool.close()
}

func (self *pathMapReadScratch) Size() int64 {
	return self.size
}

func pathMapScratchNonce(chunk int64) [chacha20poly1305.NonceSizeX]byte {
	var nonce [chacha20poly1305.NonceSizeX]byte
	binary.BigEndian.PutUint64(nonce[:], uint64(chunk))
	return nonce
}

func (self *pathMapReadScratch) Write(p []byte) (int, error) {
	if self.finished || self.cipher == nil {
		return 0, sidecar.ErrBlobClosed
	}
	written := 0
	for len(p) != 0 {
		count := copy(self.buffer[self.buffered:pathMapScratchChunkSize], p)
		self.buffered += count
		self.size += int64(count)
		written += count
		p = p[count:]
		if self.buffered == pathMapScratchChunkSize {
			if err := self.sealChunk(); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func (self *pathMapReadScratch) sealChunk() error {
	nonce := pathMapScratchNonce(self.chunk)
	sealed := self.cipher.Seal(self.buffer[:0], nonce[:], self.buffer[:self.buffered], nil)
	if _, err := self.spool.append(sealed); err != nil {
		return err
	}
	self.chunk++
	self.buffered = 0
	return nil
}

func (self *pathMapReadScratch) ReadAt(p []byte, offset int64) (int, error) {
	if !self.finished || self.cipher == nil {
		return 0, sidecar.ErrBlobClosed
	}
	if offset < 0 {
		return 0, fmt.Errorf("evs path map: negative read offset %d", offset)
	}
	read := 0
	for len(p) != 0 {
		if self.size <= offset {
			return read, io.EOF
		}
		chunk := offset / pathMapScratchChunkSize
		if chunk != self.chunk {
			if err := self.readChunk(chunk); err != nil {
				return read, err
			}
		}
		count := copy(p, self.buffer[offset%pathMapScratchChunkSize:self.buffered])
		p = p[count:]
		read += count
		offset += int64(count)
	}
	return read, nil
}

func (self *pathMapReadScratch) readChunk(chunk int64) error {
	size := int(min(pathMapScratchChunkSize, self.size-chunk*pathMapScratchChunkSize)) + chacha20poly1305.Overhead
	// A failed read never leaves a buffer representing the preceding chunk.
	self.chunk, self.buffered = -1, 0
	if _, err := self.spool.file.ReadAt(self.buffer[:size], chunk*int64(len(self.buffer))); err != nil {
		return err
	}
	nonce := pathMapScratchNonce(chunk)
	opened, err := self.cipher.Open(self.buffer[:0], nonce[:], self.buffer[:size], nil)
	if err != nil {
		return err
	}
	self.chunk, self.buffered = chunk, len(opened)
	return nil
}
