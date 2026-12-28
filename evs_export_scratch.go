//go:build !ios_extension && !sidecar_http

// An export's repository in a sealed scratch store of this device, for one that leaves the device as a file of its own
// (evs_export_bundle.go) and for a host that has no directory to give: no plaintext of it reaches the disk.
//
//	spool    the objects one after another as they come, cut into chunks of 64 KiB, each a file of the store sealed
//	         whole. The chunk being filled is in memory. An object that is dropped, or that stands already, is cut off
//	         the end again
//	places   a row in memory for each object, some 100 bytes: its oid, where it is, its kind and its size
//	reads    from the spool while it is written, a chunk at a time, each reader with a chunk of its own
//
// One object is written at a time. Not safe for concurrent use.

package sidecar

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// An object written while another is, which the one spool can't take.
var errEvsGitScratchBusy = errors.New("evs: an object of this export is being written already")

// Where an object of the spool is. Its kind and size are told by who wrote it.
type evsGitScratchPlace struct {
	offset    int64
	byteCount int64
	size      int64
	packType  byte
}

// See the file header.
type evsGitScratchFiles struct {
	store  SidecarStore
	places map[EvsGitOid]evsGitScratchPlace
	refs   map[string]EvsGitOid

	// the bytes of the spool, the whole chunks in the store, and the chunk being filled
	byteCount  int64
	chunkCount int64
	partial    *[blobChunkByteCount]byte
	writing    bool
}

// An empty one in a directory of its own under store's scratch twin.
func newEvsGitScratchFiles(store SidecarStore) (*evsGitScratchFiles, error) {
	directory, err := scratchStoreOf(store).Directory("export-"+hex.EncodeToString(NewEvsSlotId().Bytes()), "")
	if err != nil {
		return nil, err
	}
	return &evsGitScratchFiles{
		store: directory, places: map[EvsGitOid]evsGitScratchPlace{}, refs: map[string]EvsGitOid{}, partial: blobTakeChunk(),
	}, nil
}

// The name of one numbered chunk of the spooled objects.
func evsGitScratchChunkName(index int64) string {
	return fmt.Sprintf("objects-%08d", index)
}

// See evsGitObjectFiles.
func (self *evsGitScratchFiles) create() (evsGitObjectFile, error) {
	if self.partial == nil {
		return nil, ErrBlobClosed
	}
	if self.writing {
		return nil, errEvsGitScratchBusy
	}
	self.writing = true
	return &evsGitScratchFile{files: self, offset: self.byteCount}, nil
}

// See evsGitObjectFiles.
func (self *evsGitScratchFiles) open(oid EvsGitOid) (io.ReadCloser, error) {
	place, ok := self.places[oid]
	if !ok {
		return nil, ErrEvsGitObjectMissing
	}
	return &evsGitScratchReader{files: self, offset: place.offset, left: place.byteCount, index: -1}, nil
}

// See evsGitObjectFiles.
func (self *evsGitScratchFiles) has(oid EvsGitOid) bool {
	_, ok := self.places[oid]
	return ok
}

// See evsGitObjectFiles.
func (self *evsGitScratchFiles) setRef(gitRef string, oid EvsGitOid) error {
	self.refs[gitRef] = oid
	return nil
}

// See evsGitObjectFiles.
func (self *evsGitScratchFiles) finish() error {
	return nil
}

// See evsGitObjectFiles.
func (self *evsGitScratchFiles) discard() {
	self.close()
}

// See evsGitObjectFiles.
func (self *evsGitScratchFiles) beside() (evsGitObjectFiles, func() error, error) {
	files, err := newEvsGitScratchFiles(self.store)
	if err != nil {
		return nil, nil, err
	}
	return files, files.close, nil
}

// Takes the spool away, the first removal that failed its answer. Safe to call again.
func (self *evsGitScratchFiles) close() error {
	if self.partial == nil {
		return nil
	}
	blobGiveChunk(self.partial)
	self.partial = nil
	clear(self.places)
	var failed error
	for index := int64(0); index < self.chunkCount; index += 1 {
		if err := self.store.Remove(evsGitScratchChunkName(index)); err != nil && failed == nil {
			failed = err
		}
	}
	self.chunkCount, self.byteCount = 0, 0
	return failed
}

// Appends p to the spool.
func (self *evsGitScratchFiles) append(p []byte) error {
	for 0 < len(p) {
		count := copy(self.partial[self.byteCount-self.chunkCount*blobChunkByteCount:], p)
		p = p[count:]
		self.byteCount += int64(count)
		if self.byteCount == (self.chunkCount+1)*blobChunkByteCount {
			if err := self.writeChunk(self.chunkCount, self.partial[:]); err != nil {
				return err
			}
			self.chunkCount += 1
		}
	}
	return nil
}

// Writes one sealed chunk to the scratch store.
func (self *evsGitScratchFiles) writeChunk(index int64, chunk []byte) error {
	writer, err := self.store.Create(evsGitScratchChunkName(index))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(chunk); err != nil {
		return err
	}
	return writer.Commit()
}

// Reads a whole chunk of the store.
func (self *evsGitScratchFiles) readChunk(index int64, chunk *[blobChunkByteCount]byte) error {
	reader, err := self.store.Open(evsGitScratchChunkName(index))
	if err != nil {
		return err
	}
	defer reader.Close()
	if _, err := io.ReadFull(reader, chunk[:]); err != nil {
		return err
	}
	// only at the end does the store say that the file is whole
	if count, err := reader.Read(make([]byte, 1)); count != 0 || err != io.EOF {
		return fmt.Errorf("%w: a chunk of an export's spool", ErrSidecarStoreFailed)
	}
	return nil
}

// Cuts the spool back to byteCount: the chunk it then ends in is the one being filled again.
func (self *evsGitScratchFiles) truncate(byteCount int64) error {
	kept := byteCount / blobChunkByteCount
	if kept < self.chunkCount {
		if err := self.readChunk(kept, self.partial); err != nil {
			return err
		}
		for index := kept; index < self.chunkCount; index += 1 {
			if err := self.store.Remove(evsGitScratchChunkName(index)); err != nil {
				return err
			}
		}
		self.chunkCount = kept
	}
	self.byteCount = byteCount
	return nil
}

// An object at the spool's end.
type evsGitScratchFile struct {
	files  *evsGitScratchFiles
	offset int64
	err    error
	done   bool
}

// See evsGitObjectFile.
func (self *evsGitScratchFile) Write(p []byte) (int, error) {
	if self.err == nil {
		self.err = self.files.append(p)
	}
	if self.err != nil {
		return 0, self.err
	}
	return len(p), nil
}

// See evsGitObjectFile.
func (self *evsGitScratchFile) commit(oid EvsGitOid, packType byte, size int64) error {
	if self.err != nil {
		return self.err
	}
	if self.files.has(oid) {
		return nil
	}
	self.done, self.files.writing = true, false
	self.files.places[oid] = evsGitScratchPlace{
		offset: self.offset, byteCount: self.files.byteCount - self.offset, size: size, packType: packType,
	}
	return nil
}

// See evsGitObjectFile. After a store that failed, the spool takes nothing more: writing stays set.
func (self *evsGitScratchFile) abort() {
	if self.done || self.files.partial == nil {
		return
	}
	self.done = true
	if self.err == nil && self.files.truncate(self.offset) == nil {
		self.files.writing = false
	}
}

// Reads one object's bytes from the spool.
type evsGitScratchReader struct {
	files  *evsGitScratchFiles
	offset int64
	left   int64
	// the chunk it holds, -1 for none
	index int64
	chunk *[blobChunkByteCount]byte
}

// Reads the object back from its chunks, including the last one, which may still be in memory.
func (self *evsGitScratchReader) Read(p []byte) (int, error) {
	if self.left == 0 {
		return 0, io.EOF
	}
	if self.files.partial == nil {
		return 0, ErrBlobClosed
	}
	index, at := self.offset/blobChunkByteCount, self.offset%blobChunkByteCount
	chunk := self.files.partial
	if index < self.files.chunkCount {
		if self.chunk == nil {
			self.chunk = blobTakeChunk()
		}
		if self.index != index {
			self.index = -1
			if err := self.files.readChunk(index, self.chunk); err != nil {
				return 0, err
			}
			self.index = index
		}
		chunk = self.chunk
	}
	count := copy(p[:min(int64(len(p)), self.left)], chunk[at:])
	self.offset += int64(count)
	self.left -= int64(count)
	return count, nil
}

// Gives the chunk's buffer back and ends the read.
func (self *evsGitScratchReader) Close() error {
	if self.chunk != nil {
		blobGiveChunk(self.chunk)
		self.chunk, self.index = nil, -1
	}
	self.left = 0
	return nil
}
