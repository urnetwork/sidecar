//go:build !js && !ios_extension && !sidecar_http

// A cold reader recognizes just the bytes the v1 writer emits. The map path
// reconstructs a prefix and the indexed path replays sealed scratch. A mismatch
// anywhere, even in the last byte, uses the existing complete document decoder.

package sidecar

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

// Select the read before opening the file. A failed read never retries.
func readRecordPinsOrdinary(chain *RecordChainStore, logId Id) (*recordPins, error) {
	if !recordPinsOnDisk(chain.store) {
		return readRecordPins(chain, logId)
	}
	return readRecordPinRows(chain.store, logId)
}

// Peek may report a terminal error alongside partial data and then forget the
// error. Remember it through the final drain, even when a full row was available.
type recordPinInput struct {
	file io.LimitedReader
	err  error
}

// Do not touch the source again after a terminal read.
func (self *recordPinInput) Read(p []byte) (int, error) {
	if self.err != nil {
		return 0, self.err
	}
	n, err := self.file.Read(p)
	self.err = err
	return n, err
}

// The same absence, error, length and close rules as RecordChainStore.readFile.
// A source error or oversize returns empty pins alongside the error, whereas a
// malformed document returns nil pins. Never expose any provisional value.
func readRecordPinRows(store SidecarStore, logId Id) (*recordPins, error) {
	empty := &recordPins{streamVersions: map[Id]uint64{}, writerHeads: map[Id]RecordChainHead{}}
	name := recordPinName(logId)
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	scan := &recordPinPrefix{streams: map[Id]uint64{}, writers: map[Id]RecordChainHead{}}
	// The native Id codec always produces a quoted dashed id without error.
	id, _ := json.Marshal(logId)
	complete, consumed, tail, err := scan.read(reader, name, id)
	if err != nil {
		return empty, err
	}
	if complete {
		scan.restore(nil)
		return &recordPins{streamVersions: scan.streams, writerHeads: scan.writers}, nil
	}
	if consumed != 0 {
		tail, err = scan.replay(id, consumed, tail)
		if err != nil {
			return nil, err
		}
	}
	return decodeRecordPins(empty, logId, tail)
}

// Always finish the bounded source and close before replay or returning any result.
// A matching last brace is provisional until the file actually ends.
func (self *recordPinPrefix) read(reader io.ReadCloser, name string, id []byte) (bool, int, []byte, error) {
	defer reader.Close()
	input := &recordPinInput{file: io.LimitedReader{R: reader, N: recordChainMaxByteCount + 1}}
	in := bufio.NewReader(input)
	header := fmt.Sprintf(`{"version":%d,"log_id":%s,"streams":`, recordPinVersion, id)
	complete := takeRecordPinText(in, header) && self.rows(in, false) &&
		takeRecordPinText(in, `,"writers":`) && self.rows(in, true) && takeRecordPinText(in, "}")
	tail, err := io.ReadAll(in)
	if err != nil {
		return false, 0, nil, err
	}
	if input.file.N == 0 {
		return false, 0, nil, fmt.Errorf("%w: %s is past its bound", ErrRecordChainCorrupt, name)
	}
	consumed := recordChainMaxByteCount + 1 - int(input.file.N) - len(tail)
	return complete && len(tail) == 0, consumed, tail, nil
}

// Consume a whole matched unit or leave every byte for the complete decoder.
func takeRecordPinText(in *bufio.Reader, expected string) bool {
	raw, _ := in.Peek(len(expected))
	if string(raw) != expected {
		return false
	}
	in.Discard(len(raw))
	return true
}

// Page the order metadata so extending it never copies an existing page.
const recordPinPageRows = 1024

// Only the 32 upper bits of a provisional version or seq hold its value. The
// lower bits hold its row index across both arrays. Save the displaced halves
// in pages, four bytes a row instead of keeping a second copy of every id.
// Even one-byte rows within the file bound would have indexes below 2^32.
type recordPinPrefix struct {
	streams map[Id]uint64
	writers map[Id]RecordChainHead
	pages   []*[recordPinPageRows]uint32
	// A sealed replay source lets the host sort complete rows externally.
	emit func(bool, Id, uint64, [sha256.Size]byte) error
	err  error
}

// Called once per complete, unique row, immediately before inserting it.
func (self *recordPinPrefix) remember(value uint64) uint64 {
	index := len(self.streams) + len(self.writers)
	if index%recordPinPageRows == 0 {
		self.pages = append(self.pages, new([recordPinPageRows]uint32))
	}
	self.pages[index/recordPinPageRows][index%recordPinPageRows] = uint32(value)
	return value&^uint64(math.MaxUint32) | uint64(index)
}

// Reverse the substitution once, optionally recovering encounter order. Writing
// an existing map value while ranging changes neither membership nor other rows.
func (self *recordPinPrefix) restore(ids []Id) {
	restore := func(id Id, value uint64) uint64 {
		index := uint32(value)
		if ids != nil {
			ids[index] = id
		}
		low := self.pages[index/recordPinPageRows][index%recordPinPageRows]
		return value&^uint64(math.MaxUint32) | uint64(low)
	}
	for id, value := range self.streams {
		self.streams[id] = restore(id, value)
	}
	for id, head := range self.writers {
		head.Seq = restore(id, head.Seq)
		self.writers[id] = head
	}
	self.pages = nil
}

// A maximal writer row has a 36-character id, 20 decimal digits and a
// 44-character base64 leaf, 134 bytes with its framing. Neither string can
// contain a closing brace. Longer or differently spelled rows go to v1 decode.
func (self *recordPinPrefix) rows(in *bufio.Reader, writers bool) bool {
	if takeRecordPinText(in, "null") {
		return true
	}
	delimiter := byte('[')
	for {
		raw, _ := in.Peek(1 + 134)
		end := bytes.IndexByte(raw, '}')
		if end < 1 || raw[0] != delimiter {
			return false
		}
		row := raw[1 : end+1]
		if writers {
			writer := &recordPinWriterHead{}
			if !matchRecordPinRow(row, writer) || len(writer.Leaf) != sha256.Size {
				return false
			}
			if self.emit != nil {
				self.err = self.emit(true, writer.SidecarId, writer.Seq, [sha256.Size]byte(writer.Leaf))
			} else {
				if _, duplicate := self.writers[writer.SidecarId]; duplicate {
					return false
				}
				seq := self.remember(writer.Seq)
				self.writers[writer.SidecarId] = RecordChainHead{Seq: seq, Leaf: [sha256.Size]byte(writer.Leaf)}
			}
		} else {
			stream := &recordPinStream{}
			if !matchRecordPinRow(row, stream) {
				return false
			}
			if self.emit != nil {
				self.err = self.emit(false, stream.SidecarId, stream.Version, [sha256.Size]byte{})
			} else {
				if _, duplicate := self.streams[stream.SidecarId]; duplicate {
					return false
				}
				version := self.remember(stream.Version)
				self.streams[stream.SidecarId] = version
			}
		}
		if self.err != nil {
			return false
		}
		// Never consume '[' or ',' without the following complete row.
		in.Discard(end + 1)
		if takeRecordPinText(in, "]") {
			return true
		}
		delimiter = ','
	}
}

// Typed decoding alone would accept alternative spelling that cannot be replayed.
func matchRecordPinRow(raw []byte, row any) bool {
	if err := json.Unmarshal(raw, row); err != nil {
		return false
	}
	encoded, err := json.Marshal(row)
	return err == nil && bytes.Equal(encoded, raw)
}

// Only on fallback, regenerate the rows in the order in which each appeared.
// The writer completes both arrays and the object. Keep only the bytes consumed
// so far, then every remaining byte verbatim, including any partial delimiter.
func (self *recordPinPrefix) replay(id []byte, consumed int, tail []byte) ([]byte, error) {
	ids := make([]Id, len(self.streams)+len(self.writers))
	self.restore(ids)
	streams := func(yield func(Id, uint64) bool) {
		for _, key := range ids[:len(self.streams)] {
			if !yield(key, self.streams[key]) {
				return
			}
		}
	}
	writers := func(yield func(Id, RecordChainHead) bool) {
		for _, key := range ids[len(self.streams):] {
			if !yield(key, self.writers[key]) {
				return
			}
		}
	}
	var content bytes.Buffer
	// Space for a completion through null arrays and the closing brace.
	content.Grow(consumed + len(tail) + len(`null,"writers":null}`))
	if err := encodeRecordPinRows(bufio.NewWriter(&content), id, streams, writers); err != nil {
		return nil, err
	}
	content.Truncate(consumed)
	content.Write(tail)
	return content.Bytes(), nil
}
