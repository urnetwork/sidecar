//go:build !ios_extension && !sidecar_http

// Exact first-seen membership for a vault's merge. Keep one small sorted buffer and one sealed Blob at
// each doubling of its size. Judging a deposit before looking up its leaf preserves the source's error order.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"slices"
)

// One chunk bounds the initial run even if the requested setting is larger.
func (self *recordVaultMerge) orderRuns() *mergeOrderRuns {
	rows := self.limits.OrderRunEntryCount
	if rows <= 0 {
		rows = DefaultRecordMergeSettings().OrderRunEntryCount
	}
	return &mergeOrderRuns{store: self.scratch, budget: self.budget, rows: min(rows, blobChunkByteCount/binary.Size(mergeOrderRow{}))}
}

// At most one run per bit of a count, and no retained readers between lookups.
type recordMergeLeafSet struct {
	store  SidecarStore
	budget *BlobBudget
	pages  [64]*Blob
	buffer [][sha256.Size]byte
	count  int
}

// An empty set under the same budget as the payload and order.
func (self *recordVaultMerge) newLeafSet() *recordMergeLeafSet {
	return &recordMergeLeafSet{
		store:  self.scratch,
		budget: self.budget,
		buffer: make([][sha256.Size]byte, 0, self.orderRuns().rows),
	}
}

// Close every remaining level, even if an earlier removal failed.
func (self *recordMergeLeafSet) close() error {
	var first error
	for i, page := range self.pages {
		if page != nil {
			if err := page.Close(); err != nil && first == nil {
				first = err
			}
			self.pages[i] = nil
		}
	}
	return first
}

// Search one sorted run by the full leaf, retaining only the current chunk.
func recordMergeHasLeaf(ctx context.Context, page BlobSource, leaf [sha256.Size]byte) (bool, error) {
	reader := NewBlobReader(page)
	defer reader.Close()
	var probe [sha256.Size]byte
	low, high := int64(0), page.Size()/sha256.Size
	for low < high {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		mid := low + (high-low)/2
		if err := recordReadFull(reader, probe[:], mid*sha256.Size); err != nil {
			return false, err
		}
		switch bytes.Compare(probe[:], leaf[:]) {
		case -1:
			low = mid + 1
		case 0:
			return true, nil
		default:
			high = mid
		}
	}
	return false, nil
}

// Look up the full leaf in the small buffer and the sealed runs.
func (self *recordMergeLeafSet) has(ctx context.Context, leaf [sha256.Size]byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	_, found := slices.BinarySearchFunc(self.buffer, leaf, func(a [sha256.Size]byte, b [sha256.Size]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	if found {
		return true, nil
	}
	for _, page := range self.pages {
		if page != nil {
			if found, err := recordMergeHasLeaf(ctx, page, leaf); err != nil || found {
				return found, err
			}
		}
	}
	return false, nil
}

// Add a leaf if this is its first occurrence. A failed lookup cannot turn into a miss.
func (self *recordMergeLeafSet) add(ctx context.Context, leaf [sha256.Size]byte) (bool, error) {
	if found, err := self.has(ctx, leaf); err != nil || found {
		return false, err
	}
	index, _ := slices.BinarySearchFunc(self.buffer, leaf, func(a [sha256.Size]byte, b [sha256.Size]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	self.count += 1
	self.buffer = slices.Insert(self.buffer, index, leaf)
	if len(self.buffer) == cap(self.buffer) {
		if err := self.flush(ctx); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Merge occupied levels as in a binary carry. Only the inputs and their replacement overlap.
func (self *recordMergeLeafSet) flush(ctx context.Context) error {
	run, err := writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
		return binary.Write(writer, binary.BigEndian, self.buffer)
	})
	if err != nil {
		return err
	}
	self.buffer = self.buffer[:0]
	for level, page := range self.pages {
		if page == nil {
			self.pages[level] = run
			return nil
		}
		next, err := writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
			return recordMergeLeafRuns(ctx, writer, run, page)
		})
		self.pages[level] = nil
		if err = errors.Join(err, run.Close(), page.Close()); err != nil {
			if next != nil {
				err = recordMergeCloseError(err, next.Close())
			}
			return err
		}
		run = next
	}
	return errors.Join(ErrBlobTooLarge, run.Close())
}

// The two disjoint runs consist of whole leaves. A truncated run is a scratch failure.
func recordMergeLeafRuns(ctx context.Context, writer *BlobWriter, a *Blob, b *Blob) error {
	readers := [2]*BlobReader{a.Reader(), b.Reader()}
	defer readers[0].Close()
	defer readers[1].Close()
	left := [2]int64{a.Size(), b.Size()}
	var heads [2][sha256.Size]byte
	load := func(i int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if left[i] == 0 {
			return nil
		}
		_, err := io.ReadFull(readers[i], heads[i][:])
		return err
	}
	for i := range readers {
		if err := load(i); err != nil {
			return err
		}
	}
	for left[0] > 0 || left[1] > 0 {
		i := 0
		if left[0] == 0 || (left[1] > 0 && bytes.Compare(heads[1][:], heads[0][:]) < 0) {
			i = 1
		}
		if _, err := writer.Write(heads[i][:]); err != nil {
			return err
		}
		left[i] -= sha256.Size
		if err := load(i); err != nil {
			return err
		}
	}
	return nil
}
