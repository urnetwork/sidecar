//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"slices"
)

// Fixed-width scratch records keep only what holder discovery consumes after checking a claim.
const (
	storageJoinListHolderOffset  = len(Id{})
	storageJoinListGenesisOffset = storageJoinListHolderOffset + len(Id{})
	storageJoinListOrderOffset   = storageJoinListGenesisOffset + sha256.Size
	storageJoinListFlagsOffset   = storageJoinListOrderOffset + 8
	storageJoinListRowBytes      = storageJoinListFlagsOffset + 1
	storageJoinListRunCount      = blobChunkByteCount / storageJoinListRowBytes
)

// The signed mode and whether a network entry can be dialed.
const (
	storageJoinListNetwork = 1 << iota
	storageJoinListIsland
	storageJoinListLive
)

// A verified registration's discovery fields and position in the service's cursor order.
type storageJoinListRow struct {
	clientId  Id
	sidecarId Id
	genesis   [sha256.Size]byte
	order     uint64
	flags     byte
}

// Preserves the first verified registration of each client without collecting all the clients in memory.
// Sorted runs merge as they are written, with at most two input chunk buffers per merge.
type storageJoinListIndex struct {
	store   SidecarStore
	pending []storageJoinListRow
	runs    [bits.UintSize]*Blob
}

// Starts an empty index for one discovery pass.
func newStorageJoinListIndex(store SidecarStore) *storageJoinListIndex {
	return &storageJoinListIndex{store: store, pending: make([]storageJoinListRow, 0, storageJoinListRunCount)}
}

// Adds a verified row in cursor order.
func (self *storageJoinListIndex) add(row storageJoinListRow) error {
	self.pending = append(self.pending, row)
	if len(self.pending) == cap(self.pending) {
		return self.flush()
	}
	return nil
}

// Writes the current small run and merges it into the preceding runs of the same level.
func (self *storageJoinListIndex) flush() error {
	if len(self.pending) == 0 {
		return nil
	}
	slices.SortFunc(self.pending, func(a, b storageJoinListRow) int {
		if order := a.clientId.Cmp(b.clientId); order != 0 {
			return order
		}
		return cmp.Compare(a.order, b.order)
	})
	run, err := writeBlob(self.store, NewBlobBudget(0), func(writer *BlobWriter) error {
		var previous Id
		for _, row := range self.pending {
			if row.clientId != previous {
				if err := writeStorageJoinListRow(writer, row); err != nil {
					return err
				}
				previous = row.clientId
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	self.pending = self.pending[:0]
	for level, previous := range self.runs {
		if previous == nil {
			self.runs[level] = run
			return nil
		}
		run, err = mergeStorageJoinListRuns(self.store, previous, run)
		self.runs[level] = nil
		if err != nil {
			return err
		}
	}
	return errors.Join(ErrBlobTooLarge, run.Close())
}

// Visits each client's first verified row once, after merging the remaining sealed runs.
func (self *storageJoinListIndex) visit(offer func(storageJoinListRow)) error {
	if err := self.flush(); err != nil {
		return err
	}
	var combined *Blob
	for i, run := range self.runs {
		if run == nil {
			continue
		}
		self.runs[i] = nil
		if combined == nil {
			combined = run
			continue
		}
		var err error
		combined, err = mergeStorageJoinListRuns(self.store, combined, run)
		if err != nil {
			return err
		}
	}
	if combined == nil {
		return nil
	}
	reader := combined.Reader()
	defer reader.Close()
	defer combined.Close()
	for {
		row, err := readStorageJoinListRow(reader)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		offer(row)
	}
}

// Discards runs still owned by this index on an early return.
func (self *storageJoinListIndex) close() {
	for _, run := range self.runs {
		if run != nil {
			run.Close()
		}
	}
}

// Merges two owned runs by client ID, choosing the earlier registration when both have that client.
func mergeStorageJoinListRuns(store SidecarStore, left, right *Blob) (*Blob, error) {
	defer left.Close()
	defer right.Close()
	a, b := left.Reader(), right.Reader()
	defer a.Close()
	defer b.Close()
	return writeBlob(store, NewBlobBudget(0), func(writer *BlobWriter) error {
		x, xErr := readStorageJoinListRow(a)
		y, yErr := readStorageJoinListRow(b)
		for xErr != io.EOF || yErr != io.EOF {
			if xErr != nil && xErr != io.EOF {
				return xErr
			}
			if yErr != nil && yErr != io.EOF {
				return yErr
			}
			var next storageJoinListRow
			switch {
			case xErr == io.EOF || (yErr == nil && y.clientId.Cmp(x.clientId) < 0):
				next = y
				y, yErr = readStorageJoinListRow(b)
			case yErr == io.EOF || x.clientId.Cmp(y.clientId) < 0:
				next = x
				x, xErr = readStorageJoinListRow(a)
			default:
				next = x
				if y.order < x.order {
					next = y
				}
				x, xErr = readStorageJoinListRow(a)
				y, yErr = readStorageJoinListRow(b)
			}
			if err := writeStorageJoinListRow(writer, next); err != nil {
				return err
			}
		}
		return nil
	})
}

// Encodes one row without retaining its original registration or claim.
func writeStorageJoinListRow(destination io.Writer, row storageJoinListRow) error {
	var data [storageJoinListRowBytes]byte
	copy(data[:storageJoinListHolderOffset], row.clientId[:])
	copy(data[storageJoinListHolderOffset:storageJoinListGenesisOffset], row.sidecarId[:])
	copy(data[storageJoinListGenesisOffset:storageJoinListOrderOffset], row.genesis[:])
	binary.BigEndian.PutUint64(data[storageJoinListOrderOffset:storageJoinListFlagsOffset], row.order)
	data[storageJoinListFlagsOffset] = row.flags
	_, err := destination.Write(data[:])
	return err
}

// Decodes a complete row from a sealed run.
func readStorageJoinListRow(input io.Reader) (storageJoinListRow, error) {
	var row storageJoinListRow
	var data [storageJoinListRowBytes]byte
	if _, err := io.ReadFull(input, data[:]); err != nil {
		return row, err
	}
	copy(row.clientId[:], data[:storageJoinListHolderOffset])
	copy(row.sidecarId[:], data[storageJoinListHolderOffset:storageJoinListGenesisOffset])
	copy(row.genesis[:], data[storageJoinListGenesisOffset:storageJoinListOrderOffset])
	row.order = binary.BigEndian.Uint64(data[storageJoinListOrderOffset:storageJoinListFlagsOffset])
	row.flags = data[storageJoinListFlagsOffset]
	return row, nil
}
