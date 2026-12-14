//go:build !ios_extension && !sidecar_http

// A vault's merge copies the chosen entries into one scratch Blob in discovery order. Each record is a sealed
// fixed-width frame followed by the original entry with its slot fields removed. The order passes carry only
// locators. A failed or interrupted run never reads this file again. Its slot material has a second seal with a
// fresh key held only for this run, even in a store whose scratch files might survive a failed removal.

package sidecar

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
)

// Private framing. The offset is both a locator and a unique nonce under this run's key.
type recordMergeFrame struct {
	Row   mergeOrderRow
	Size  int64
	Keyed byte
	Slot  [RecordSlotRowByteCount]byte
}

// Everything captured so far. Only the writer lives during discovery, only the Blob during replay.
type recordMergeTranscript struct {
	key    [chacha20poly1305.KeySize]byte
	writer *BlobWriter
	blob   *Blob
	size   int64
	count  int
}

// One use per merge. Keep scratch randomness independent of the push, deposit and slot id stream.
func newRecordMergeTranscript(store SidecarStore, budget *BlobBudget) (*recordMergeTranscript, error) {
	data := &recordMergeTranscript{}
	if _, err := cryptorand.Read(data.key[:]); err != nil {
		return nil, err
	}
	data.writer = NewBlobWriter(store, budget)
	return data, nil
}

// Drop the frame key even if removing a chunk fails.
func (self *recordMergeTranscript) close() error {
	clear(self.key[:])
	self.writer.Abort()
	if self.blob != nil {
		return self.blob.Close()
	}
	return nil
}

// An offset never repeats. On any error the caller drops the entire transcript.
func recordMergeNonce(offset int64) [chacha20poly1305.NonceSizeX]byte {
	var nonce [chacha20poly1305.NonceSizeX]byte
	binary.BigEndian.PutUint64(nonce[:], uint64(offset))
	return nonce
}

// Takes ownership of one entry Blob. Copies the borrowed slot material before its owner returns.
func (self *recordMergeTranscript) add(ctx context.Context, header *StoredRecordHeader, blob *Blob, key []byte, salt []byte) (err error) {
	defer func() { err = recordMergeCloseError(err, blob.Close()) }()
	if err := ctx.Err(); err != nil {
		return err
	}
	frame := recordMergeFrame{
		Row: mergeOrderRow{
			Writer:  recordIdOf(header.Header.GetWriterSidecarId()),
			Seq:     header.Header.GetSeq(),
			Leaf:    header.LeafHash(),
			Time:    header.Header.GetTimeMillis(),
			Ordinal: uint64(self.size),
		},
		Size: blob.Size(),
	}
	if key != nil || salt != nil {
		if len(key) != RecordKeyByteCount || len(salt) != RecordSaltByteCount {
			return fmt.Errorf("record: invalid vault merge slot")
		}
		frame.Keyed = 1
		copy(frame.Slot[:], key)
		copy(frame.Slot[RecordKeyByteCount:], salt)
		defer clear(frame.Slot[:])
	}
	aead, err := chacha20poly1305.NewX(self.key[:])
	if err != nil {
		return err
	}
	width := binary.Size(&frame)
	wire := make([]byte, width+aead.Overhead())
	defer clear(wire)
	if _, err := binary.Encode(wire, binary.BigEndian, &frame); err != nil {
		return err
	}
	if frame.Size <= 0 || math.MaxInt64-self.size < int64(len(wire)) || math.MaxInt64-self.size-int64(len(wire)) < frame.Size {
		return ErrBlobTooLarge
	}
	nonce := recordMergeNonce(self.size)
	sealed := aead.Seal(wire[:0], nonce[:], wire[:width], nil)
	if _, err := self.writer.Write(sealed); err != nil {
		return err
	}
	reader := blob.Reader()
	defer reader.Close()
	n, err := self.writer.ReadFrom(reader)
	if err != nil {
		return err
	}
	if n != frame.Size {
		return io.ErrUnexpectedEOF
	}
	self.size += int64(len(wire)) + n
	self.count += 1
	return ctx.Err()
}

// Seal after every source read succeeds, before any destination checks.
func (self *recordMergeTranscript) finish() error {
	blob, err := self.writer.Blob()
	if err != nil {
		return err
	}
	self.blob = blob
	if blob.Size() != self.size {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// A borrowed view into the finished transcript. The caller wipes the slot before releasing this entry.
func (self *recordMergeTranscript) read(offset int64) (mergeOrderRow, *recordMergeSourceEntry, error) {
	var frame recordMergeFrame
	defer clear(frame.Slot[:])
	aead, err := chacha20poly1305.NewX(self.key[:])
	if err != nil {
		return mergeOrderRow{}, nil, err
	}
	width := int64(binary.Size(&frame) + aead.Overhead())
	if offset < 0 || offset > self.size-width {
		return mergeOrderRow{}, nil, io.ErrUnexpectedEOF
	}
	wire := make([]byte, width)
	defer clear(wire)
	if err := recordReadFull(self.blob, wire, offset); err != nil {
		return mergeOrderRow{}, nil, err
	}
	nonce := recordMergeNonce(offset)
	plain, err := aead.Open(wire[:0], nonce[:], wire, nil)
	if err != nil {
		return mergeOrderRow{}, nil, fmt.Errorf("record: vault merge frame: %w", err)
	}
	if _, err := binary.Decode(plain, binary.BigEndian, &frame); err != nil {
		return mergeOrderRow{}, nil, err
	}
	start := offset + width
	if frame.Row.Ordinal != uint64(offset) || frame.Size <= 0 || self.size-start < frame.Size || frame.Keyed > 1 {
		return mergeOrderRow{}, nil, fmt.Errorf("record: invalid vault merge frame")
	}
	entry := &recordMergeSourceEntry{entry: BlobSection(self.blob, start, frame.Size)}
	if frame.Keyed != 0 {
		entry.key = append([]byte(nil), frame.Slot[:RecordKeyByteCount]...)
		entry.salt = append([]byte(nil), frame.Slot[RecordKeyByteCount:]...)
	}
	return frame.Row, entry, nil
}

// Verify the captured entries in discovery order. The first sort consumes this entire pass before exposing rows.
func (self *recordVaultMerge) checkDestination(ctx context.Context, destinationAuth RecordAuthView, emit mergeOrderVisit) error {
	position := destinationAuth.Pin().GetVersion()
	offset := int64(0)
	for range self.data.count {
		if err := ctx.Err(); err != nil {
			return err
		}
		row, entry, err := self.data.read(offset)
		if err != nil {
			return err
		}
		entry.clear()
		signed, err := recordEntrySignedOf(entry.entry)
		if err != nil {
			return err
		}
		verified, _, err := verifyRecordMergedEntry(destinationAuth, self.args.DestinationLogId, signed, &self.args.SourceLogId, position)
		if err != nil {
			return self.refuse("an entry of writer %s the destination's state does not verify: %v", row.Writer, err)
		}
		header := verified.Header
		if header.LeafHash() != row.Leaf || recordIdOf(header.Header.GetWriterSidecarId()) != row.Writer ||
			header.Header.GetTimeMillis() != row.Time || header.Header.GetSeq() != row.Seq {
			return fmt.Errorf("record: a vault merge locator differs from its signed entry")
		}
		if err := emit(row); err != nil {
			return err
		}
		offset += int64(binary.Size(recordMergeFrame{})+chacha20poly1305.Overhead) + entry.entry.Size()
	}
	if offset != self.data.size {
		return io.ErrUnexpectedEOF
	}
	return ctx.Err()
}
