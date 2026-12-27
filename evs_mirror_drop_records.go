//go:build !ios_extension

// What an executed DROP takes of a full mirror's own records (§11.7's rule row, §11.13's contents row; owner decision
// 1612; EVS2-M10-13). A small file's content lies in its entry version, inside the push's record, so there is no object
// to take away: the mirror writes the record again with each listed version's entry as zeros of the same length, the form
// in which evs serves and keeps it (evsservice/read_elide.go) and in which a mirror first made after the drop holds it
// (evs_mirror_elided.go). Everything else of the record stays byte for byte, so its other entry versions, its statement
// and its staged segments read as before, and a re-seed sends the zeros with the DROP (evs_reseed_dropped.go).
//
// The caller proved the drop over every version the mirror holds (evsMirrorRun.applyDrop). A run stopped part way leaves
// each record whole, in one form or the other, and the drop pending, so the next sync goes on.
//
// On every leg but ios_extension. Not safe for concurrent use: a sync's own.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
)

// A held version's entry that keeps content inside its push's record.
type evsMirrorInlineEntry struct {
	statement *EvsStatement
	// its place among the push's writes, all parts together
	index       int
	epoch       uint64
	tokenPath   EvsTokenPath
	pathVersion uint64
}

// Writes the records again without the content of the entries lists names, in history order as given.
func (self *evsMirrorRun) zeroDropped(ctx context.Context, lists *EvsDropLists, entries []*evsMirrorInlineEntry) error {
	for start := 0; start < len(entries); {
		statement := entries[start].statement
		zeroed := map[int]bool{}
		end := start
		for ; end < len(entries) && entries[end].statement == statement; end += 1 {
			entry := entries[end]
			if _, listed := lists.Lists(entry.epoch, entry.tokenPath, entry.pathVersion, false); listed {
				zeroed[entry.index] = true
			}
		}
		start = end
		if len(zeroed) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := self.zeroEntriesOf(statement, zeroed); err != nil {
			return err
		}
	}
	return nil
}

// Writes the push's records again with the entry versions at the places zeroed names as zeros.
func (self *evsMirrorRun) zeroEntriesOf(statement *EvsStatement, zeroed map[int]bool) error {
	pushId, err := IdFromBytes(statement.Push.GetPushId())
	if err != nil {
		return fmt.Errorf("%w: a held statement's push id", ErrEvsMirrorRecordInvalid)
	}
	part, lastPart := uint32(0), statement.Push.GetPartCount()
	if lastPart != 0 {
		// part 0 is the seal's record, which holds no entry version
		part = 1
	}
	writes := 0
	for ; part <= lastPart; part += 1 {
		key := EvsMirrorRecordKey(pushId, part)
		recordBytes, err := self.heldBytes(key)
		if err != nil {
			return err
		}
		if recordBytes == nil {
			return fmt.Errorf("%w: part %d of a push whose drop applies is not held", ErrEvsDropUnproved, part)
		}
		sum := sha256.Sum256(recordBytes)
		zeros, count, err := evsRecordWithZeros(recordBytes, lastPart != 0, writes, zeroed)
		if err != nil {
			return err
		}
		writes += count
		if zeros == nil {
			continue
		}
		if err := self.mirror.store.replaceRecord(key, sum, zeros); err != nil {
			return err
		}
	}
	return nil
}

// A record with the entry versions zeroed names as zeros, nil where it holds none of them, and how many entry versions
// it holds; writes is the count of the push's in the records before it.
func evsRecordWithZeros(recordBytes []byte, part bool, writes int, zeroed map[int]bool) ([]byte, int, error) {
	record, _, err := ParseEvsBatchRecordFormat2(recordBytes)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrEvsMirrorRecordInvalid, err)
	}
	zeros := bytes.Clone(recordBytes)
	if len(zeros) < EvsBatchRecordHeaderByteCount+len(record.Body) {
		return nil, 0, fmt.Errorf("%w: a record shorter than its body", ErrEvsMirrorRecordInvalid)
	}
	items, err := EvsPayloadItems(zeros[EvsBatchRecordHeaderByteCount:][:len(record.Body)])
	if err != nil || len(items) < 2 {
		return nil, 0, fmt.Errorf("%w: a record without its statement or payload", ErrEvsMirrorRecordInvalid)
	}
	entries, err := EvsEntryVersionItems(items[1], part)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrEvsMirrorRecordInvalid, err)
	}
	changed := false
	for index, entry := range entries {
		if zeroed[writes+index] {
			clear(entry)
			changed = true
		}
	}
	if !changed {
		return nil, len(entries), nil
	}
	return zeros, len(entries), nil
}

// Keeps recordBytes in the place of the held record whose SHA-256 is was: the one way a record held is written again.
// One that is no longer that record is left, ErrEvsMirrorConflict.
func (self *EvsMirrorStore) replaceRecord(key EvsMirrorKey, was [sha256.Size]byte, recordBytes []byte) error {
	if key.Family != EvsMirrorRecords || len(recordBytes) == 0 || EvsBatchMaxRecordByteCount < len(recordBytes) {
		return fmt.Errorf("%w: a record to keep", ErrEvsMirrorObjectInvalid)
	}
	name, err := key.Name()
	if err != nil {
		return err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	held, err := self.heldSha256(name)
	if err != nil {
		return err
	}
	if !bytes.Equal(held, was[:]) {
		return fmt.Errorf("%w: %s", ErrEvsMirrorConflict, key.Family)
	}
	writer, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(recordBytes); err != nil {
		return err
	}
	return writer.Commit()
}
