//go:build !sidecar_http && !ios_extension

// The rows of a repo's proof on their way to its source (storage_home_proof.go). A repo of millions of objects has as many
// rows, so they are written in their keys' order as the two lists are walked, and read back a request at a time. What passes
// SidecarStorageMigrateSettings.ProofMemoryByteCount lies sealed on disk meanwhile, beside the move's mirror (blob.go).

package sidecar

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// A row of the proof. chain is a ref's, whose count is its version.
type storageHomeRow struct {
	key   string
	count uint64
	refId Id
	chain *[32]byte
	// named beside the run (storage_home_proof.go)
	unnamed bool
}

// What a written row is.
const (
	storageHomeRowObject byte = iota
	storageHomeRowUnnamed
	storageHomeRowRef
)

// The rows as they are written. Not safe for concurrent use.
type storageHomeRowWriter struct {
	writer *BlobWriter
	last   string
	buffer []byte
}

// A writer whose rows lie in store past memoryByteCount.
func newStorageHomeRowWriter(store SidecarStore, memoryByteCount int64) *storageHomeRowWriter {
	return &storageHomeRowWriter{writer: NewBlobWriter(store, NewBlobBudget(memoryByteCount))}
}

// Writes the next row, whose key is past the last one's.
func (self *storageHomeRowWriter) add(row *storageHomeRow) error {
	if row.key <= self.last {
		return fmt.Errorf("%w: the rows are not in their order", ErrStorageMigrateMismatch)
	}
	self.last = row.key
	kind := storageHomeRowObject
	if row.unnamed {
		kind = storageHomeRowUnnamed
	} else if row.chain != nil {
		kind = storageHomeRowRef
	}
	self.buffer = append(self.buffer[:0], kind)
	self.buffer = binary.AppendUvarint(self.buffer, uint64(len(row.key)))
	self.buffer = append(self.buffer, row.key...)
	self.buffer = binary.AppendUvarint(self.buffer, row.count)
	if kind == storageHomeRowRef {
		self.buffer = append(self.buffer, row.refId.Bytes()...)
		self.buffer = append(self.buffer, row.chain[:]...)
	}
	_, err := self.writer.Write(self.buffer)
	return err
}

// Reads the rows from the first. The writer is done, and close takes the rows away.
func (self *storageHomeRowWriter) rows() (*storageHomeRowReader, error) {
	blob, err := self.writer.Blob()
	if err != nil {
		return nil, err
	}
	return &storageHomeRowReader{blob: blob, reader: bufio.NewReader(blob.Reader())}, nil
}

// Takes away what was written, where rows didn't.
func (self *storageHomeRowWriter) abort() {
	self.writer.Abort()
}

// The rows as they are read. Not safe for concurrent use.
type storageHomeRowReader struct {
	blob   *Blob
	reader *bufio.Reader
}

// The next row, nil after the last.
func (self *storageHomeRowReader) next() (*storageHomeRow, error) {
	kind, err := self.reader.ReadByte()
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	row := &storageHomeRow{unnamed: kind == storageHomeRowUnnamed}
	keyByteCount, err := binary.ReadUvarint(self.reader)
	if err != nil {
		return nil, storageHomeRowCut(err)
	}
	key := make([]byte, keyByteCount)
	if _, err := io.ReadFull(self.reader, key); err != nil {
		return nil, storageHomeRowCut(err)
	}
	row.key = string(key)
	if row.count, err = binary.ReadUvarint(self.reader); err != nil {
		return nil, storageHomeRowCut(err)
	}
	if kind == storageHomeRowRef {
		row.chain = &[32]byte{}
		if _, err := io.ReadFull(self.reader, row.refId[:]); err != nil {
			return nil, storageHomeRowCut(err)
		}
		if _, err := io.ReadFull(self.reader, row.chain[:]); err != nil {
			return nil, storageHomeRowCut(err)
		}
	}
	return row, nil
}

// The error of a row that ends before its end, which is no end of the rows.
func storageHomeRowCut(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: a proof's rows are cut short", ErrSidecarStoreFailed)
	}
	return err
}

// Takes the rows away.
func (self *storageHomeRowReader) close() error {
	return self.blob.Close()
}
