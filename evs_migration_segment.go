//go:build !ios_extension

package sidecar

import (
	"context"
	"errors"
	"io"

	"github.com/urnetwork/sidecar/protocol"
)

var errEvsMigrationSegmentMissing = errors.New("evs: the source did not return the requested segment range")

// A segment stream backed by one bounded range from the source at a time.
type evsMigrationSegmentReader struct {
	ctx     context.Context
	mirror  *EvsMirror
	head    *EvsVerifiedHead
	id      []byte
	size    uint32
	next    uint32
	reader  *BlobReader
	objects *evsReadObjects
}

// Fetches a range only when the caller needs its bytes. The mirror's sealed writer checks the full SHA-256 before
// committing and discards the temporary object if a later range is absent or unreadable.
func (self *evsMigrationSegmentReader) Read(p []byte) (int, error) {
	for {
		if self.reader != nil {
			n, err := self.reader.Read(p)
			if !errors.Is(err, io.EOF) {
				return n, err
			}
			self.closeRange()
			if n != 0 {
				return n, nil
			}
		}
		if self.next == self.size {
			return 0, io.EOF
		}
		if err := self.openRange(); err != nil {
			return 0, err
		}
	}
}

// Fetches the next bounded range and keeps its scratch alive while the caller reads it.
func (self *evsMigrationSegmentReader) openRange() error {
	offset := self.next
	bound := self.mirror.settings.ReadRangeByteCount
	if bound <= 0 {
		return errInvalidSettings
	}
	length := uint32(min(int64(self.size-offset), bound))
	request := &protocol.EvsReadRequest{
		RefId: self.head.RefId.Bytes(), PinVersion: self.head.Version,
		Ranges: []*protocol.EvsReadRange{{SegmentId: self.id, Offset: offset, Length: length}},
	}
	_, objects, err := self.mirror.client.postReadWithin(self.ctx, self.mirror.repoId, request, NewBlobBudget(0))
	if err != nil {
		return err
	}
	reader, ok := objects.segmentRange(self.id, offset, length)
	if !ok {
		objects.close()
		return errEvsMigrationSegmentMissing
	}
	self.reader = reader
	self.objects = objects
	self.next += length
	return nil
}

// Closes the current range and releases its response scratch.
func (self *evsMigrationSegmentReader) closeRange() {
	if self.reader != nil {
		self.reader.Close()
		self.reader = nil
	}
	if self.objects != nil {
		self.objects.close()
		self.objects = nil
	}
}
