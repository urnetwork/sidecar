//go:build !ios_extension && !sidecar_http

// Once a private reader no longer needs locations, a disk-backed run keeps only two immutable
// sorted indexes. The source is queried while visiting deposits. The destination is queried
// through ingest. All data belongs to one invocation, and no file is reopened by a later run.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"
)

// The first key of each span bounds one search. The span covers a whole number of Blob chunks.
// The number of fence keys stays within the sorter's initial row bound as the input grows.
type recordMergeIndex struct {
	data   *Blob
	span   int64
	fences [][sha256.Size]byte
}

// Reuse the existing external order pass with just its leaf field set. Equal keys can arise when
// several copies share an erased id, or an explicit erasure names a key-gone entry. Write one of each.
func (self *recordVaultMerge) buildIndex(ctx context.Context, upper uint64, source mergeOrderSource) (*recordMergeIndex, error) {
	if upper > math.MaxInt64/uint64(binary.Size(mergeOrderRow{})) {
		return nil, ErrBlobTooLarge
	}
	sorter := self.orderRuns()
	chunks := (int64(upper)*sha256.Size + blobChunkByteCount - 1) / blobChunkByteCount
	limit := int64(sorter.rows)
	span := max(int64(1), (chunks+limit-1)/limit) * blobChunkByteCount
	index := &recordMergeIndex{span: span, fences: make([][sha256.Size]byte, 0, min(chunks, limit))}
	data, err := writeBlob(self.scratch, self.budget, func(out *BlobWriter) error {
		var previous [sha256.Size]byte
		var size int64
		return sorter.each(ctx, source, mergeOrderWriter, func(row mergeOrderRow) error {
			if size != 0 && previous == row.Leaf {
				return nil
			}
			if size%span == 0 {
				if len(index.fences) == cap(index.fences) {
					return ErrBlobTooLarge
				}
				index.fences = append(index.fences, row.Leaf)
			}
			previous = row.Leaf
			size += sha256.Size
			_, err := out.Write(row.Leaf[:])
			return err
		})
	})
	if err != nil {
		return nil, err
	}
	index.data = data
	return index, nil
}

// Even a fence hit probes the data. The Blob reader holds one chunk for this lookup alone.
func (self *recordMergeIndex) has(ctx context.Context, key [sha256.Size]byte) (bool, error) {
	if self.data == nil {
		return false, ErrBlobClosed
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	pos, equal := slices.BinarySearchFunc(self.fences, key, func(a, b [sha256.Size]byte) int {
		return bytes.Compare(a[:], b[:])
	})
	if !equal && pos > 0 {
		pos--
	}
	page := BlobSection(self.data, int64(pos)*self.span, self.span)
	found, err := recordMergeHasLeaf(ctx, page, key)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return found, nil
}

// Closes the index's spill file once; closing a closed index answers nil.
func (self *recordMergeIndex) close() error {
	if self.data == nil {
		return nil
	}
	data := self.data
	self.data, self.fences = nil, nil
	return data.Close()
}

// Separate tables keep all 256 bits of the leaf key. The id table uses the same fixed-width
// representation, with zero padding after its 16 bytes.
type recordMergeMembership struct {
	leaves, ids *recordMergeIndex
	retained    *recordMergeSnapshot
}

// An entry id as an index key, zero-padded to a leaf's width.
func recordMergeIndexId(id Id) [sha256.Size]byte {
	var key [sha256.Size]byte
	copy(key[:], id[:])
	return key
}

// On other backends preserve the existing map queries without creating additional spill files.
// A failure once disk was selected is an operation error and never triggers a fallback.
func (self *recordVaultMerge) membership(ctx context.Context, snapshot *recordMergeSnapshot) (*recordMergeMembership, error) {
	if !recordMergeDiskStore(self.scratch) {
		snapshot.releasePlaces()
		return &recordMergeMembership{retained: snapshot}, nil
	}
	return self.diskMembership(ctx, snapshot)
}

// Consume the private snapshot in all cases. Do not build a second map of erased ids.
func (self *recordVaultMerge) diskMembership(ctx context.Context, snapshot *recordMergeSnapshot) (*recordMergeMembership, error) {
	defer func() { *snapshot = recordMergeSnapshot{} }()
	snapshot.streamPushes = nil
	for leaf := range snapshot.leafEntries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		snapshot.leafEntries[leaf] = nil
	}
	upper := uint64(len(snapshot.ordered)) + uint64(len(snapshot.erasedEntryIds))
	ids, err := self.buildIndex(ctx, upper, func(emit mergeOrderVisit) error {
		for _, entry := range snapshot.ordered {
			if err := ctx.Err(); err != nil {
				return err
			}
			if entry.State.KeyGone() {
				if err := emit(mergeOrderRow{Leaf: recordMergeIndexId(entry.EntryId)}); err != nil {
					return err
				}
			}
		}
		for id, erased := range snapshot.erasedEntryIds {
			if err := ctx.Err(); err != nil {
				return err
			}
			if erased {
				if err := emit(mergeOrderRow{Leaf: recordMergeIndexId(id)}); err != nil {
					return err
				}
			}
		}
		snapshot.ordered, snapshot.erasedEntryIds = nil, nil
		return nil
	})
	if err != nil {
		return nil, err
	}
	leaves, err := self.buildIndex(ctx, uint64(len(snapshot.leafEntries)), func(emit mergeOrderVisit) error {
		for leaf := range snapshot.leafEntries {
			if err := emit(mergeOrderRow{Leaf: leaf}); err != nil {
				return err
			}
		}
		snapshot.leafEntries = nil
		return nil
	})
	if err != nil {
		return nil, recordMergeCloseError(err, ids.close())
	}
	return &recordMergeMembership{leaves: leaves, ids: ids}, nil
}

// Whether leaf is a member, from the retained map or the spilled index; ErrBlobClosed after close.
func (self *recordMergeMembership) holds(ctx context.Context, leaf [sha256.Size]byte) (bool, error) {
	if self.retained != nil {
		return self.retained.holds(leaf), nil
	}
	if self.leaves == nil {
		return false, ErrBlobClosed
	}
	return self.leaves.has(ctx, leaf)
}

// Whether the entry id was erased, from the retained map or the spilled index; ErrBlobClosed after close.
func (self *recordMergeMembership) erased(ctx context.Context, id Id) (bool, error) {
	if self.retained != nil {
		return self.retained.erased(id), nil
	}
	if self.ids == nil {
		return false, ErrBlobClosed
	}
	return self.ids.has(ctx, recordMergeIndexId(id))
}

// Drops the retained maps and closes both spilled indexes, joining their errors.
func (self *recordMergeMembership) close() error {
	self.retained = nil
	if self.leaves == nil {
		return nil
	}
	return recordMergeCloseError(self.leaves.close(), self.ids.close())
}
