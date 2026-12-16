//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
)

// A visible or hidden slice slot. Only the first 32 byte positions can
// ever appear in a valid final head. Length saturates one beyond that.
type recordPinSlot struct {
	Present bool
	Id      Id
	Seq     uint64
	Leaf    [sha256.Size]byte
	Length  byte
}

// A repeated nonempty array rewrites a prefix. Older, longer arrays keep
// the positions hidden by shrinkage until a later assignment reaches them.
// The lengths down each list strictly increase. With at least three input
// bytes per row including separators, the two lists together can retain
// fewer than 6,700 descriptors even at the 32 MiB v1 limit.
type recordPinLayer struct {
	rows *Blob
	next *recordPinLayer
}

// The first layer supplies exactly the visible array, even after shrinkage.
type recordPinSlots struct {
	first *recordPinLayer
}

// Retire every layer even if an earlier removal failed.
func (self *recordPinSlots) close() error {
	var first error
	for self.first != nil {
		if err := self.first.rows.Close(); err != nil && first == nil {
			first = err
		}
		self.first = self.first.next
	}
	return first
}

// Replace exactly the assigned prefix. Consume and retire older layers
// once covered. A zero-length array or null discards all hidden slots.
func (self *recordPinSlots) update(parse *recordPinJSON, store SidecarStore, budget *BlobBudget, writer bool) error {
	if parse.null() {
		if parse.err != nil {
			return parse.err
		}
		return self.close()
	}
	if !parse.take('[') {
		parse.reject()
		return parse.err
	}
	if parse.take(']') {
		return self.close()
	}
	out := NewBlobWriter(store, budget)
	defer out.Abort()
	var in *BlobReader
	defer func() {
		if in != nil {
			in.Close()
		}
	}()
	width := int64(binary.Size(recordPinSlot{}))
	for offset := int64(0); ; offset += width {
		if err := parse.ctx.Err(); err != nil {
			return err
		}
		var slot recordPinSlot
		if self.first != nil {
			rows := self.first.rows
			if in == nil {
				in = NewBlobReader(BlobSection(rows, offset, rows.Size()-offset))
			}
			if err := binary.Read(in, binary.BigEndian, &slot); err != nil {
				return err
			}
			if offset+width == rows.Size() {
				in.Close()
				in = nil
				self.first = self.first.next
				if err := rows.Close(); err != nil {
					return err
				}
			}
		}
		parse.row(&slot, writer)
		if parse.err != nil {
			return parse.err
		}
		if err := binary.Write(out, binary.BigEndian, slot); err != nil {
			return err
		}
		if parse.take(']') {
			break
		}
		if !parse.take(',') {
			parse.reject()
			return parse.err
		}
	}
	rows, err := out.Blob()
	if err != nil {
		return err
	}
	self.first = &recordPinLayer{rows: rows, next: self.first}
	return nil
}

// Validate every surviving slot before duplicate-id collapse. A surviving
// null pointer is malformed. The original map loop would dereference it.
func (self *recordPinSlots) emit(parse *recordPinJSON, writer bool, emit mergeOrderVisit) error {
	if self.first == nil {
		return nil
	}
	in := self.first.rows.Reader()
	defer in.Close()
	width := int64(binary.Size(recordPinSlot{}))
	var zero mergeOrderRow
	for ordinal := uint64(1); ordinal <= uint64(in.Size()/width); ordinal++ {
		if err := parse.ctx.Err(); err != nil {
			return err
		}
		var slot recordPinSlot
		if err := binary.Read(in, binary.BigEndian, &slot); err != nil {
			return err
		}
		if !slot.Present || writer && slot.Length != sha256.Size {
			return parse.invalid
		}
		row := mergeOrderRow{Writer: slot.Id, Seq: slot.Seq, Leaf: slot.Leaf, Ordinal: ordinal}
		if writer {
			row.Time = recordPinWriterKind
		}
		// Millions of empty stream objects can share this one id.
		if slot.Id == (Id{}) {
			zero = row
			continue
		}
		if err := emit(row); err != nil {
			return err
		}
	}
	if zero.Ordinal != 0 {
		return emit(zero)
	}
	return nil
}
