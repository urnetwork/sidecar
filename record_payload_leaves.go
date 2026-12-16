//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"math/bits"
)

// The active suffix is already in capture order. Scan at most one
// chunk's worth of new keys there. Older rows have one immutable
// sorted run per occupied bit of the completed batch count.
const recordPayloadLeafWidth = sha256.Size + 8

// A generation's sorted runs of leaves, one for each set bit of batch, the count of completed batches.
type recordPayloadLeaves struct {
	batch int
	runs  []*Blob
}

// Only Sync touches runs, under the log's sync lock and an exclusive
// generation reference. The immutable leaf and entry identity survive
// erasure. The ordinal is the same in rows and log.ordered.
func (self *recordPayloadGeneration) lookupLeaf(ctx context.Context, leaf [sha256.Size]byte) (*RecordReadEntry, error) {
	batch := self.leaves.batch
	if batch <= 0 {
		return nil, ErrSidecarStoreFailed
	}
	end := len(self.rows) - len(self.rows)%batch
	for i := end; i < len(self.rows); i++ {
		if entry := self.rows[i].entry; entry.Leaf == leaf {
			return entry, nil
		}
	}
	for level, run := range self.leaves.runs {
		if run == nil {
			continue
		}
		if batch > end>>level {
			return nil, ErrSidecarStoreFailed
		}
		count := batch << level
		if int64(count) > math.MaxInt64/recordPayloadLeafWidth || run.Size() != int64(count)*recordPayloadLeafWidth {
			return nil, io.ErrUnexpectedEOF
		}
		entry, err := self.lookupLeafRun(ctx, run, end-count, end, leaf)
		if err != nil || entry != nil {
			return entry, err
		}
		end -= count
	}
	if end != 0 {
		return nil, io.ErrUnexpectedEOF
	}
	return nil, nil
}

// Authenticate through the original store. Validate every probed
// ordinal and its entire leaf before using even a negative comparison.
func (self *recordPayloadGeneration) lookupLeafRun(ctx context.Context, run *Blob, start, end int, leaf [sha256.Size]byte) (*RecordReadEntry, error) {
	in := run.Reader()
	defer in.Close()
	var row [recordPayloadLeafWidth]byte
	low, high := 0, end-start
	for low < high {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		mid := low + (high-low)/2
		if err := recordReadFull(in, row[:], int64(mid)*recordPayloadLeafWidth); err != nil {
			return nil, err
		}
		ordinal := binary.BigEndian.Uint64(row[sha256.Size:])
		if ordinal < uint64(start) || ordinal >= uint64(end) {
			return nil, ErrSidecarStoreFailed
		}
		entry := self.rows[ordinal].entry
		if entry == nil || !bytes.Equal(entry.Leaf[:], row[:sha256.Size]) {
			return nil, ErrSidecarStoreFailed
		}
		switch bytes.Compare(entry.Leaf[:], leaf[:]) {
		case -1:
			low = mid + 1
		case 0:
			return entry, nil
		default:
			high = mid
		}
	}
	return nil, nil
}

// A carry consumes exactly the contiguous suffix comprising its new
// batch and all occupied smaller levels. Feed those original verified
// leaves to the bounded external sorter, keeping installed runs intact
// until the whole replacement has been sealed and checked.
func (self *recordPayloadGeneration) indexLeaf(ctx context.Context) error {
	index, end := &self.leaves, len(self.rows)
	if index.batch <= 0 || end == 0 {
		return ErrSidecarStoreFailed
	}
	if end%index.batch != 0 {
		return nil
	}
	level := bits.TrailingZeros(uint(end / index.batch))
	if index.batch > end>>level || level > len(index.runs) || level < len(index.runs) && index.runs[level] != nil {
		return ErrSidecarStoreFailed
	}
	count := index.batch << level
	// The sort transcript is wider than the final compact run.
	if int64(count) > math.MaxInt64/int64(binary.Size(mergeOrderRow{})) {
		return ErrBlobTooLarge
	}
	sorter := mergeOrderRuns{store: self.store, budget: NewBlobBudget(0), rows: index.batch}
	source := func(emit mergeOrderVisit) error {
		for i := end - count; i < end; i++ {
			if err := emit(mergeOrderRow{Leaf: self.rows[i].entry.Leaf, Ordinal: uint64(i)}); err != nil {
				return err
			}
		}
		return nil
	}
	writer := NewBlobWriter(self.store, sorter.budget)
	defer writer.Abort()
	var row [recordPayloadLeafWidth]byte
	written := 0
	if err := sorter.each(ctx, source, mergeOrderWriter, func(next mergeOrderRow) error {
		if next.Ordinal < uint64(end-count) || next.Ordinal >= uint64(end) ||
			self.rows[next.Ordinal].entry.Leaf != next.Leaf ||
			written != 0 && bytes.Compare(row[:sha256.Size], next.Leaf[:]) >= 0 {
			return ErrSidecarStoreFailed
		}
		copy(row[:], next.Leaf[:])
		binary.BigEndian.PutUint64(row[sha256.Size:], next.Ordinal)
		written++
		_, err := writer.Write(row[:])
		return err
	}); err != nil {
		return err
	}
	if written != count {
		return io.ErrUnexpectedEOF
	}
	run, err := writer.Blob()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return recordMergeCloseError(err, run.Close())
	}
	if level == len(index.runs) {
		index.runs = append(index.runs, run)
	} else {
		index.runs[level] = run
	}
	return index.drop(level)
}

// A failed removal cannot leave an active lower level. The owner
// retires on any such error and sweeps its private scratch directory.
func (self *recordPayloadLeaves) drop(levels int) error {
	var first error
	for i, run := range self.runs[:levels] {
		if run != nil {
			if err := run.Close(); first == nil {
				first = err
			}
			self.runs[i] = nil
		}
	}
	return first
}
