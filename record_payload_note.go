//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/hex"
	"sync/atomic"
)

// One independently removable stored body. Retain the original store,
// including its enrollment gate, and the binary slot behind the chunk
// names. The sealed files and their individual boundaries never move.
type recordInlineNote struct {
	store  SidecarStore
	slot   Id
	size   int64
	closed atomic.Bool
}

// Called during exclusive capture, after the common header was accepted.
// Only a direct, complete inline body can surrender its original handle.
// A transformed view, empty in-memory body or different layout keeps it.
func (self *recordPayloadRef) compactBody() {
	blob := self.committed
	if !self.inline || self.wrapped || self.bodySize <= 0 || blob == nil || self.inner != blob ||
		self.entry.Kind() != RecordKindNote || self.entry.BodyApart || self.entry.BodyGeneric || self.entry.BodyInvalid || self.entry.State.KeyGone() ||
		!blob.stored || blob.store == nil || blob.own || blob.held != 0 || len(blob.memory) != 0 ||
		blob.size != int64(self.bodySize) || blob.chunkCount != 1+(self.bodySize-1)/blobChunkByteCount ||
		len(blob.name) != len(blobDirectory)+2*len(Id{}) {
		return
	}
	note := &recordInlineNote{store: blob.store, size: blob.size}
	if _, err := hex.Decode(note.slot[:], []byte(blob.name[len(blobDirectory):])); err != nil || note.name() != blob.name {
		return
	}
	// A stored Blob holds no budget bytes or pooled buffers. Transfer
	// its one removal obligation without removing any of the files.
	if !blob.closed.CompareAndSwap(false, true) {
		return
	}
	self.note, self.inner, self.committed = note, note, nil
}

// The note's file name in the blob directory, its slot in hex.
func (self *recordInlineNote) name() string {
	var name [len(blobDirectory) + 2*len(Id{})]byte
	copy(name[:], blobDirectory)
	hex.Encode(name[len(blobDirectory):], self.slot[:])
	return string(name[:])
}

// ReadAt owns a call-local chunk cache. Never close a temporary read
// handle, since Blob.Close is the destructive removal operation.
func (self *recordInlineNote) handle() *Blob {
	return &Blob{
		stored: true, store: self.store, name: self.name(),
		size: self.size, chunkCount: 1 + int((self.size-1)/blobChunkByteCount),
	}
}

// The note's length in bytes.
func (self *recordInlineNote) Size() int64 { return self.size }

// Reads the note at off; ErrBlobClosed once it is closed.
func (self *recordInlineNote) ReadAt(p []byte, off int64) (int, error) {
	if self.closed.Load() {
		return 0, ErrBlobClosed
	}
	return self.handle().ReadAt(p, off)
}

// Keep cleanup independent of any read-only view of the inner bytes.
func (self *recordPayloadRef) hasCommitted() bool {
	return self.committed != nil || self.note != nil
}

// Include the signed envelope and the entire commitment. The compact
// note has no agent wrapper and no body-apart listing.
func (self *recordPayloadRef) storedBytes() int64 {
	if self.note != nil && !self.entry.State.KeyGone() {
		return int64(self.size) + self.note.size
	}
	return sessionStoredByteCount(self.entry, self.size, self.committed)
}

// Exclusive seal, withdrawal or final release. A failed removal remains
// visible to the existing owner and its subtree cleanup.
func (self *recordPayloadRef) closeBody() error {
	if note := self.note; note != nil {
		self.note = nil
		if note.closed.CompareAndSwap(false, true) {
			return note.handle().Close()
		}
	} else if blob := self.committed; blob != nil {
		self.committed = nil
		return blob.Close()
	}
	return nil
}
