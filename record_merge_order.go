//go:build !ios_extension && !sidecar_http

// Fixed-width ordering passes for a vault's merge. Only the sealed scratch transcript knows the entry bytes.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"slices"
)

// One locator. Ordinal is the byte offset of the entry in the source transcript. The signed time never changes.
type mergeOrderRow struct {
	Writer  Id
	Seq     uint64
	Leaf    [sha256.Size]byte
	Time    int64
	Ordinal uint64
	High    int64
}

// The order within each writer's chain, including any forks.
func mergeOrderWriter(a mergeOrderRow, b mergeOrderRow) int {
	if order := a.Writer.Cmp(b.Writer); order != 0 {
		return order
	}
	if order := cmp.Compare(a.Seq, b.Seq); order != 0 {
		return order
	}
	if order := bytes.Compare(a.Leaf[:], b.Leaf[:]); order != 0 {
		return order
	}
	return cmp.Compare(a.Ordinal, b.Ordinal)
}

// The exposed writer heads in time order, ties broken by writer id.
func mergeOrderTime(a mergeOrderRow, b mergeOrderRow) int {
	if order := cmp.Compare(a.High, b.High); order != 0 {
		return order
	}
	return mergeOrderWriter(a, b)
}

// Consume the writer order, carrying the high time across every page.
// Until a strictly higher time, the winning writer keeps winning against
// the same other heads, including all the ties it already won.
type mergeOrderClock struct {
	started bool
	writer  Id
	high    int64
}

// Carry the running maximum across all runs of the same writer.
func (self *mergeOrderClock) next(row mergeOrderRow) mergeOrderRow {
	if !self.started || self.writer != row.Writer {
		self.started, self.writer, self.high = true, row.Writer, row.Time
	} else {
		self.high = max(self.high, row.Time)
	}
	row.High = self.high
	return row
}

// One row borrowed from a pass.
type mergeOrderVisit func(mergeOrderRow) error

// Supplies every row before a pass can expose any of them.
type mergeOrderSource func(mergeOrderVisit) error

// The order of one pass.
type mergeOrderCompare func(mergeOrderRow, mergeOrderRow) int

// Each pass packs all sorted runs in one Blob. Their offsets follow
// from their fixed width, including a shorter final run.
type mergeOrderRuns struct {
	store  SidecarStore
	budget *BlobBudget
	rows   int
}

// Two readers, one row from each. A short read is an error even at a
// record boundary. Each section is borrowed until this call returns.
func mergeOrderPair(ctx context.Context, left BlobSource, right BlobSource, compare mergeOrderCompare, visit mergeOrderVisit) error {
	readers := [2]*BlobReader{NewBlobReader(left), NewBlobReader(right)}
	defer readers[0].Close()
	defer readers[1].Close()
	var heads [2]mergeOrderRow
	width := int64(binary.Size(mergeOrderRow{}))
	remaining := [2]int64{left.Size(), right.Size()}
	advance := func(i int) error {
		// Both the first heads and the row after a visit pass here.
		// Check even an exhausted side if the final visit canceled.
		if err := ctx.Err(); err != nil {
			return err
		}
		if remaining[i] == 0 {
			return nil
		}
		if remaining[i] < width {
			return io.ErrUnexpectedEOF
		}
		return binary.Read(readers[i], binary.BigEndian, &heads[i])
	}
	for i := range heads {
		if err := advance(i); err != nil {
			return err
		}
	}
	for remaining[0] > 0 || remaining[1] > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		i := 0
		if remaining[0] == 0 || (remaining[1] > 0 && compare(heads[1], heads[0]) < 0) {
			i = 1
		}
		if err := visit(heads[i]); err != nil {
			return err
		}
		remaining[i] -= width
		if err := advance(i); err != nil {
			return err
		}
	}
	return nil
}

// Initial runs each fit in one chunk. Double the run width after each pass.
func (self *mergeOrderRuns) each(ctx context.Context, source mergeOrderSource, compare mergeOrderCompare, visit mergeOrderVisit) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	rowsPerRun := max(1, min(self.rows, blobChunkByteCount/binary.Size(mergeOrderRow{})))
	pass, err := writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
		run := make([]mergeOrderRow, 0, rowsPerRun)
		flush := func() error {
			slices.SortFunc(run, compare)
			if err := binary.Write(writer, binary.BigEndian, run); err != nil {
				return err
			}
			run = run[:0]
			return nil
		}
		err := source(func(row mergeOrderRow) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			run = append(run, row)
			if len(run) == rowsPerRun {
				return flush()
			}
			return nil
		})
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil || len(run) == 0 {
			return err
		}
		return flush()
	})
	if err != nil {
		return err
	}
	defer func() { err = recordMergeCloseError(err, pass.Close()) }()
	size := pass.Size()
	width := int64(rowsPerRun * binary.Size(mergeOrderRow{}))
	for width < size {
		next, err := writeBlob(self.store, self.budget, func(writer *BlobWriter) error {
			emit := func(row mergeOrderRow) error {
				return binary.Write(writer, binary.BigEndian, row)
			}
			for start := int64(0); start < size; {
				middle := start + min(width, size-start)
				end := middle + min(width, size-middle)
				left := BlobSection(pass, start, middle-start)
				right := BlobSection(pass, middle, end-middle)
				if err := mergeOrderPair(ctx, left, right, compare, emit); err != nil {
					return err
				}
				start = end
			}
			return nil
		})
		if err != nil {
			return err
		}
		old := pass
		pass = next
		if err := old.Close(); err != nil {
			return err
		}
		if pass.Size() != size {
			return io.ErrUnexpectedEOF
		}
		width += min(width, size-width)
	}
	return mergeOrderPair(ctx, pass, BlobSection(pass, size, 0), compare, visit)
}

// The first pass receives only entries that passed destination verification in discovery order.
// A later read or write error during the final visit can leave deposits for the next run.
func (self *mergeOrderRuns) order(ctx context.Context, source mergeOrderSource, visit mergeOrderVisit) error {
	byWriter := func(emit mergeOrderVisit) error {
		clock := &mergeOrderClock{}
		return self.each(ctx, source, mergeOrderWriter, func(row mergeOrderRow) error {
			return emit(clock.next(row))
		})
	}
	return self.each(ctx, byWriter, mergeOrderTime, func(row mergeOrderRow) error {
		row.High = 0
		return visit(row)
	})
}
