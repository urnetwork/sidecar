//go:build !js && !ios_extension && !sidecar_http

// One sorted Blob per installed generation. A stream row holds its version
// in Seq. A writer row holds the entire head. No resident offset table or
// open file is needed, even for a generation left by a failed Streams call.
package sidecar

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// Fixed-width representation shared by both sorted sections.
type recordPinRow struct {
	Id   Id
	Seq  uint64
	Leaf [sha256.Size]byte
}

// The pages and the matching local view installed in one step.
type recordPinCandidate struct {
	index   *recordPinIndex
	summary *recordPins
}

// The existing fixed-width two-way Blob sorter supplies bounded runs.
// Time separates streams from writers, and Ordinal breaks ties by input
// position on read or by the counter when uniting pins on write.
const recordPinWriterKind = 1

// Supply every member of a decoded or already installed v1 document.
func recordMapPinSource(pins *recordPins) mergeOrderSource {
	return func(emit mergeOrderVisit) error {
		for id, version := range pins.streamVersions {
			if err := emit(mergeOrderRow{Writer: id, Seq: version}); err != nil {
				return err
			}
		}
		for id, head := range pins.writerHeads {
			if err := emit(mergeOrderRow{Time: recordPinWriterKind, Writer: id, Seq: head.Seq, Leaf: head.Leaf}); err != nil {
				return err
			}
		}
		return nil
	}
}

// Keep the last row of each id after the external ordering pass.
func (self *recordPinHost) build(ctx context.Context, local Id, source mergeOrderSource) (*recordPinCandidate, error) {
	candidate := &recordPinCandidate{index: &recordPinIndex{}, summary: &recordPins{writerHeads: map[Id]RecordChainHead{}}}
	sorter := &mergeOrderRuns{store: self.scratch, budget: NewBlobBudget(0), rows: blobChunkByteCount / binary.Size(mergeOrderRow{})}
	compare := func(a, b mergeOrderRow) int {
		if n := cmp.Compare(a.Time, b.Time); n != 0 {
			return n
		}
		if n := a.Writer.Cmp(b.Writer); n != 0 {
			return n
		}
		return cmp.Compare(a.Ordinal, b.Ordinal)
	}
	rows, err := writeBlob(self.scratch, sorter.budget, func(out *BlobWriter) error {
		var last mergeOrderRow
		have := false
		flush := func() error {
			if !have {
				return nil
			}
			if last.Time == 0 {
				candidate.index.streams++
			} else if last.Writer == local {
				candidate.summary.writerHeads[local] = RecordChainHead{Seq: last.Seq, Leaf: last.Leaf}
			}
			return binary.Write(out, binary.BigEndian, recordPinRow{Id: last.Writer, Seq: last.Seq, Leaf: last.Leaf})
		}
		err := sorter.each(ctx, source, compare, func(row mergeOrderRow) error {
			if have && (last.Time != row.Time || last.Writer != row.Writer) {
				if err := flush(); err != nil {
					return err
				}
			}
			last, have = row, true
			return nil
		})
		if err != nil {
			return err
		}
		return flush()
	})
	if err != nil {
		return nil, err
	}
	candidate.index.rows = rows
	return candidate, nil
}

// The version of a stream's row, zero where it has none.
func (self *recordPinHost) version(index *recordPinIndex, stream Id) (uint64, error) {
	row, err := self.search(index, 0, index.streams, stream)
	return row.Seq, err
}

// The head of a writer's row, zero where it has none.
func (self *recordPinHost) head(index *recordPinIndex, writer Id) (RecordChainHead, error) {
	row, err := self.search(index, index.streams, index.rows.Size()/int64(binary.Size(recordPinRow{})), writer)
	return RecordChainHead{Seq: row.Seq, Leaf: row.Leaf}, err
}

// Every row, for one view: a program's history is judged by the heads of all its vault's writers.
func (self *recordPinHost) whole(ctx context.Context, index *recordPinIndex) (*recordPins, error) {
	if err := self.enter(); err != nil {
		return nil, err
	}
	defer self.leave()
	return index.maps(ctx)
}

// Binary search one section, the rows from low up to high, through a single scoped page reader.
func (self *recordPinHost) search(index *recordPinIndex, low, high int64, id Id) (recordPinRow, error) {
	if err := self.enter(); err != nil {
		return recordPinRow{}, err
	}
	defer self.leave()
	in := index.rows.Reader()
	defer in.Close()
	width := int64(binary.Size(recordPinRow{}))
	for low < high {
		mid := low + (high-low)/2
		var row recordPinRow
		if err := binary.Read(io.NewSectionReader(in, mid*width, width), binary.BigEndian, &row); err != nil {
			return recordPinRow{}, err
		}
		switch row.Id.Cmp(id) {
		case -1:
			low = mid + 1
		case 0:
			return row, nil
		default:
			high = mid
		}
	}
	return recordPinRow{}, nil
}

// The heads the index holds for writerIds.
func (self *recordPinHost) heads(ctx context.Context, index *recordPinIndex, writerIds map[Id]bool) (map[Id]RecordChainHead, error) {
	if err := self.enter(); err != nil {
		return nil, err
	}
	defer self.leave()
	heads := map[Id]RecordChainHead{}
	return heads, index.walk(ctx, func(row recordPinRow, writer bool) error {
		if writer && writerIds[row.Id] {
			heads[row.Id] = RecordChainHead{Seq: row.Seq, Leaf: row.Leaf}
		}
		return nil
	})
}

// Visit all stream rows then writer rows in order.
func (self *recordPinIndex) walk(ctx context.Context, visit func(recordPinRow, bool) error) error {
	in := self.rows.Reader()
	defer in.Close()
	width := int64(binary.Size(recordPinRow{}))
	for off := int64(0); off < in.Size(); off += width {
		if err := ctx.Err(); err != nil {
			return err
		}
		var row recordPinRow
		if err := binary.Read(in, binary.BigEndian, &row); err != nil {
			return err
		}
		if err := visit(row, off/width >= self.streams); err != nil {
			return err
		}
	}
	return nil
}

// Both sections as the ordinary representation, which leaving the local store restores.
func (self *recordPinIndex) maps(ctx context.Context) (*recordPins, error) {
	pins := &recordPins{streamVersions: map[Id]uint64{}, writerHeads: map[Id]RecordChainHead{}}
	err := self.walk(ctx, func(row recordPinRow, writer bool) error {
		if writer {
			pins.writerHeads[row.Id] = RecordChainHead{Seq: row.Seq, Leaf: row.Leaf}
		} else {
			pins.streamVersions[row.Id] = row.Seq
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pins, nil
}

// The encoder's iterators cannot return errors. Latch a scratch failure and
// veto Commit before an apparently well-formed but truncated array can land.
func (self *recordPinIndex) write(ctx context.Context, store SidecarStore, logId Id) error {
	return writeRecordPinDocument(store, logId, func(out *bufio.Writer, id []byte) error {
		in := self.rows.Reader()
		defer in.Close()
		width := int64(binary.Size(recordPinRow{}))
		var readErr error
		next := func() (recordPinRow, bool) {
			var row recordPinRow
			if readErr == nil {
				readErr = ctx.Err()
			}
			if readErr == nil {
				readErr = binary.Read(in, binary.BigEndian, &row)
			}
			return row, readErr == nil
		}
		streams := func(yield func(Id, uint64) bool) {
			for range self.streams {
				row, ok := next()
				if !ok || !yield(row.Id, row.Seq) {
					return
				}
			}
		}
		writers := func(yield func(Id, RecordChainHead) bool) {
			for range in.Size()/width - self.streams {
				row, ok := next()
				if !ok || !yield(row.Id, RecordChainHead{Seq: row.Seq, Leaf: row.Leaf}) {
					return
				}
			}
		}
		err := encodeRecordPinRows(out, id, streams, writers)
		if readErr != nil {
			return readErr
		}
		return err
	})
}
