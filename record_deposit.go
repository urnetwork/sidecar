// RECORD.md section 5.4's deposits, on every leg: the writer's deposit path, for a sidecar whose author's vault takes
// its entries by deposit rather than from a stream of its own (the author's other untagged sidecars and its sponsored
// tagged ones, §8.5, §16.8), and the batch format an ingester reads back (record_ingest.go).
//
// A deposit file holds one RecordDepositBatch of at most 64 entries and DepositByteCount bytes, an entry past the bytes
// alone in a batch of its own; each RecordDeposit is {entry, key, salt}, the entry's RecordEntry with its key_slot_id
// empty and key_index 0, and the body's key and salt the ingester re-slots. The binding seals the batch under the
// deposit's one object key, which a slot holds HPKE-wrapped to the repo's drop key (§11.12), so the per-entry keys ride
// inside the sealed deposit, and an ERASE of an unconsumed deposit's slot opens neither the batch nor its entries.
//
// A deposit goes as the writer's push loop sends every plan (record_batch.go): journaled first, the same push id and
// deposit id on a retry, a new pair after a refusal that spends them, such as a deposit re-wrapped to a newer drop key
// after 412 GATE_CLOSED, and its entries' signed bytes never re-signed. A depositor keeps what it deposited until an
// ingester consumes it (D-MCP-10), which is RECORD-M3-10's: until that lands, a committed deposit is acknowledged in
// the journal and kept nowhere else.
//
// A depositor builds its batch as a view, never whole (recordDepositBatchOf; owner decision 815): the bytes
// proto.Marshal writes for the batch deterministically, each entry's framing, key and salt in memory around its sealed
// body, which a body journaled in its own file adds as a blob read back from that file, so a batch past 1 MiB goes,
// and is kept, as it is read. A batch within DepositByteCount (1 MiB, record.proto's bound) is read whole and parsed.
// One past it, which only an entry alone may be, is parsed from its framing (recordDepositParseAlone): protobuf's
// tags, varints and lengths walked as proto.Unmarshal and recordEntryFields.parse read them, so only its key, salt
// and header's Signed are read, and its entry and sealed body stay where they are, views of the batch, so such an
// entry is never read whole here (owner decision 815).
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A deposit batch's entry bound (RecordDepositBatch's comment), a format value.
const recordDepositEntryCount = 64

// RecordDepositBatch's and RecordDeposit's field numbers (record.proto), which a batch past its bound is parsed by.
const (
	recordDepositBatchEntriesField = 1
	recordDepositEntryField        = 1
	recordDepositKeyField          = 2
	recordDepositSaltField         = 3
)

// The bytes of a batch a framing parse reads at once, for tags, varints and lengths.
const recordWireWindowByteCount = 4 * 1024

// A deposit batch that breaks section 5.4's shape: not a RecordDepositBatch, past 64 entries, past its byte bound with
// more than one entry, or an entry whose key, salt or slot fields are not a deposit's. An ingester consumes it
// unrecorded, with an alarm.
var ErrRecordDepositInvalid = errors.New("record deposit invalid")

// What one deposit of entry adds to a batch's bytes.
func recordDepositByteCount(deposit *protocol.RecordDeposit) int {
	return protowire.SizeTag(1) + protowire.SizeBytes(proto.Size(deposit))
}

// recordDepositByteCount of a sealed entry's deposit, counted from its sizes, so a sealed body in its journal-body file
// is never read for it: the entry with its body inline, then its key and salt.
func recordDepositEntryByteCount(entry *RecordSealedEntry) int {
	entryByteCount := len(entry.entryBytesWith(nil, 0, false, nil)) - protowire.SizeBytes(0) + protowire.SizeBytes(int(entry.sealedBodyByteCount()))
	depositByteCount := protowire.SizeTag(recordDepositEntryField) + protowire.SizeBytes(entryByteCount) +
		protowire.SizeTag(recordDepositKeyField) + protowire.SizeBytes(len(entry.Key)) +
		protowire.SizeTag(recordDepositSaltField) + protowire.SizeBytes(len(entry.Salt))
	return protowire.SizeTag(recordDepositBatchEntriesField) + protowire.SizeBytes(depositByteCount)
}

// The waiting entries the next deposit takes, from the lowest seq: at most 64, and within byteCount unless the first
// alone passes it, which then goes alone.
func recordDepositTake(queue *recordLogQueue, seqs []uint64, byteCount int) []*RecordSealedEntry {
	taken := []*RecordSealedEntry{}
	takenByteCount := 0
	for _, seq := range seqs {
		if recordDepositEntryCount <= len(taken) {
			break
		}
		entry := queue.waitingSeqEntries[seq]
		header, err := entry.Header()
		if err != nil || recordProgramKind(header.Kind()) {
			// Wait for direct write authority and keep subsequent entries in sequence.
			break
		}
		// sized from its parts, so no copy of the key or of the sealed body is made
		entryByteCount := recordDepositEntryByteCount(entry)
		if 0 < len(taken) && byteCount < takenByteCount+entryByteCount {
			break
		}
		taken = append(taken, entry)
		takenByteCount += entryByteCount
		if byteCount < takenByteCount {
			break
		}
	}
	return taken
}

// The deposit a plan sends, its entries' RecordDeposits in seq order (recordDepositBatchOf), the same bytes on every
// attempt, and what releases what it holds once the deposit has gone: a sealed body in its journal-body file goes as
// a blob read back from that file under the deposit's one BlobBudget, past which it spills to the sealed scratch
// store, so nothing here holds one whole (owner decision 815).
func (self *recordWriter) depositOf(plan *recordPushPlan) (*RecordStreamDeposit, func(), error) {
	entries := func() map[uint64]*RecordSealedEntry {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.queueWithLock(plan.LogId).planSeqEntries
	}()
	sealedEntries := []*RecordSealedEntry{}
	for _, seq := range plan.ownSeqs() {
		sealed := entries[seq]
		if sealed == nil {
			return nil, nil, fmt.Errorf("%w: deposit plan of log %s names seq %d, which it does not hold", ErrRecordChainCorrupt, plan.LogId, seq)
		}
		sealedEntries = append(sealedEntries, sealed)
	}
	batch, release, err := recordDepositBatchOf(self.store, NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount), sealedEntries)
	if err != nil {
		return nil, nil, err
	}
	return &RecordStreamDeposit{
		PushId:             plan.PushId,
		DepositorSidecarId: self.sidecarId,
		DepositId:          plan.DepositId,
		Batch:              batch,
		AuthPin:            plan.authPin(),
	}, release, nil
}

// A RecordDepositBatch of entries' RecordDeposits, in order, the bytes proto.Marshal writes for it deterministically,
// as a view (owner decision 815): each entry's framing, key and salt in memory, and its sealed body between them, as
// it is held or, journaled in its own file, a blob read back from that file under budget, checked against the size
// and SHA-256 it was written with, past which it spills to the sealed scratch store. So a batch of any size is never
// whole, and a body past 1 MiB is never in memory. The release wipes the keys and salts the framing holds and closes
// the blobs; the caller calls it once the batch is read for the last time.
func recordDepositBatchOf(store SidecarStore, budget *BlobBudget, entries []*RecordSealedEntry) (BlobSource, func(), error) {
	framings := [][]byte{}
	read := []*Blob{}
	release := func() {
		for _, framing := range framings {
			clear(framing)
		}
		for _, blob := range read {
			blob.Close()
		}
	}
	parts := []BlobSource{}
	for _, sealed := range entries {
		var sealedBody BlobSource
		if sealed.bodyFile != nil {
			blob, err := recordReadFileBlob(store, budget, sealed.bodyFile)
			if err != nil {
				release()
				return nil, nil, err
			}
			read = append(read, blob)
			sealedBody = blob
		} else {
			sealedBody = BlobOf(sealed.SealedBody)
		}
		before, after := sealed.depositFraming(sealedBody.Size())
		framings = append(framings, before, after)
		parts = append(parts, BlobOf(before), sealedBody, BlobOf(after))
	}
	return BlobConcat(parts...), release, nil
}

// One deposit's entries as an ingester reads them: each entry's stored bytes and its sealed body, read only while
// the batch is (a lent batch's visit), its header's Signed bytes, and the key and salt to re-slot. An entry alone
// past the batch's bound comes as views of the batch, nothing of it read.
type RecordDepositedEntry struct {
	Entry      BlobSource
	Signed     []byte
	SealedBody BlobSource
	Key        []byte
	Salt       []byte
}

// Parses a deposit batch as section 5.4 shapes it, keeping each entry's stored bytes: at most 64 entries, within
// byteCount unless one entry alone, each a RecordEntry with no slot fields and a 32-byte key and salt. Any failure is
// ErrRecordDepositInvalid, the whole deposit consumed unrecorded (section 5.4's parse step). testHookSecret sees each
// key and salt: the batch is the ingester's unwrap of them. A batch within byteCount is read whole to be parsed, as
// the seam's consumers read what they parse (record_seam.go's file header); one past it, from its framing (the file
// header). A read that fails is no parse failure, but the store's.
func RecordDepositBatchParse(source BlobSource, byteCount int) ([]*RecordDepositedEntry, error) {
	if int64(byteCount) < source.Size() {
		entry, err := recordDepositParseAlone(source)
		if err != nil {
			return nil, err
		}
		return []*RecordDepositedEntry{entry}, nil
	}
	batchBytes, err := RecordStreamBytes(source)
	if err != nil {
		return nil, err
	}
	defer clear(batchBytes)
	batch := &protocol.RecordDepositBatch{}
	if err := proto.Unmarshal(batchBytes, batch); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRecordDepositInvalid, err)
	}
	if len(batch.GetEntries()) == 0 || recordDepositEntryCount < len(batch.GetEntries()) {
		return nil, fmt.Errorf("%w: %d entries", ErrRecordDepositInvalid, len(batch.GetEntries()))
	}
	if 1 < len(batch.GetEntries()) && byteCount < len(batchBytes) {
		return nil, fmt.Errorf("%w: %d entries in %d bytes", ErrRecordDepositInvalid, len(batch.GetEntries()), len(batchBytes))
	}
	deposited := make([]*RecordDepositedEntry, 0, len(batch.GetEntries()))
	for _, deposit := range batch.GetEntries() {
		if len(deposit.GetKey()) != RecordKeyByteCount || len(deposit.GetSalt()) != RecordSaltByteCount {
			return nil, fmt.Errorf("%w: a key of %d bytes and a salt of %d", ErrRecordDepositInvalid, len(deposit.GetKey()), len(deposit.GetSalt()))
		}
		testHookSecret("record_entry_key", deposit.GetKey())
		testHookSecret("record_entry_salt", deposit.GetSalt())
		fields := &recordEntryFields{}
		if err := fields.parse(deposit.GetEntry()); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRecordDepositInvalid, err)
		}
		if len(fields.keySlotId) != 0 || fields.keyIndex != 0 {
			return nil, fmt.Errorf("%w: a deposited entry names a slot", ErrRecordDepositInvalid)
		}
		deposited = append(deposited, &RecordDepositedEntry{
			Entry:      BlobOf(bytes.Clone(deposit.GetEntry())),
			Signed:     fields.signed,
			SealedBody: BlobOf(fields.sealedBody),
			Key:        bytes.Clone(deposit.GetKey()),
			Salt:       bytes.Clone(deposit.GetSalt()),
		})
	}
	return deposited, nil
}

// The framing parse of a batch past its bound, which only one entry alone may be (the file header): the batch's and
// the deposit's fields walked as proto.Unmarshal reads a RecordDepositBatch, refusing what it refuses and skipping
// what it skips, the last of a field repeated kept; and the entry's as recordEntryFields.parse reads one. The key, the
// salt and the header's Signed are read; the entry and its sealed body are views of source.
func recordDepositParseAlone(source BlobSource) (*RecordDepositedEntry, error) {
	reader := NewBlobReader(source)
	defer reader.Close()
	wire := &recordWireReader{source: reader, window: make([]byte, recordWireWindowByteCount)}
	size := source.Size()
	var deposit *recordWireField
	count := 0
	err := wire.walk(0, size, true, func(field *recordWireField) error {
		if field.number == recordDepositBatchEntriesField && field.wireType == protowire.BytesType {
			deposit = field
			count += 1
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if count != 1 {
		return nil, fmt.Errorf("%w: %d entries in %d bytes", ErrRecordDepositInvalid, count, size)
	}
	var entry, key, salt *recordWireField
	err = wire.walk(deposit.value, deposit.end, true, func(field *recordWireField) error {
		if field.wireType != protowire.BytesType {
			return nil
		}
		switch field.number {
		case recordDepositEntryField:
			entry = field
		case recordDepositKeyField:
			key = field
		case recordDepositSaltField:
			salt = field
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if key.byteCount() != RecordKeyByteCount || salt.byteCount() != RecordSaltByteCount {
		return nil, fmt.Errorf("%w: a key of %d bytes and a salt of %d", ErrRecordDepositInvalid, key.byteCount(), salt.byteCount())
	}
	keyBytes := make([]byte, RecordKeyByteCount)
	saltBytes := make([]byte, RecordSaltByteCount)
	if err := recordReadFull(reader, keyBytes, key.value); err != nil {
		return nil, err
	}
	if err := recordReadFull(reader, saltBytes, salt.value); err != nil {
		return nil, err
	}
	testHookSecret("record_entry_key", keyBytes)
	testHookSecret("record_entry_salt", saltBytes)
	entryStart, entryEnd := int64(0), int64(0)
	if entry != nil {
		entryStart, entryEnd = entry.value, entry.end
	}
	places, err := recordEntryPlacesOf(wire, entryStart, entryEnd)
	if err != nil {
		return nil, err
	}
	if places.keySlotId.byteCount() != 0 || places.keyIndex != 0 {
		return nil, fmt.Errorf("%w: a deposited entry names a slot", ErrRecordDepositInvalid)
	}
	sealedBody := BlobSection(source, 0, 0)
	if places.sealedBody != nil {
		sealedBody = BlobSection(source, places.sealedBody.value, places.sealedBody.byteCount())
	}
	return &RecordDepositedEntry{
		Entry:      BlobSection(source, entryStart, entryEnd-entryStart),
		Signed:     places.signed,
		SealedBody: sealedBody,
		Key:        keyBytes,
		Salt:       saltBytes,
	}, nil
}

// Where an entry's fields lie in a framing walk's source, as recordEntryFields.parse reads them: its header's Signed,
// read, and the sealed body and key_slot_id, framed only.
type recordEntryPlaces struct {
	signed     []byte
	sealedBody *recordWireField
	keySlotId  *recordWireField
	keyIndex   uint32
	version    uint32
	bodyApart  bool
}

// recordEntryFields.parse of the entry in [start, end) of wire's source, refusing all it refuses, as
// ErrRecordDepositInvalid; only the header's Signed is read, as an ingester must verify it whole.
func recordEntryPlacesOf(wire *recordWireReader, start int64, end int64) (*recordEntryPlaces, error) {
	places := &recordEntryPlaces{}
	seen := map[protowire.Number]bool{}
	err := wire.walk(start, end, false, func(field *recordWireField) error {
		switch field.number {
		case recordEntryHeaderField, recordEntrySealedBodyField, recordEntryKeySlotIdField:
			if field.wireType != protowire.BytesType || seen[field.number] {
				return fmt.Errorf("%w: a record entry's field %d twice or not bytes", ErrRecordDepositInvalid, field.number)
			}
			switch field.number {
			case recordEntryHeaderField:
				signed := make([]byte, field.byteCount())
				if err := recordReadFull(wire.source, signed, field.value); err != nil {
					return err
				}
				places.signed = signed
			case recordEntrySealedBodyField:
				places.sealedBody = field
			default:
				places.keySlotId = field
			}
		case recordEntryVersionField, recordEntryKeyIndexField:
			if field.wireType != protowire.VarintType || seen[field.number] {
				return fmt.Errorf("%w: a record entry's field %d twice or not a varint", ErrRecordDepositInvalid, field.number)
			}
			if field.varint > uint64(^uint32(0)) {
				return fmt.Errorf("%w: a record entry's field %d past 32 bits", ErrRecordDepositInvalid, field.number)
			}
			if field.number == recordEntryKeyIndexField {
				places.keyIndex = uint32(field.varint)
			} else {
				places.version = uint32(field.varint)
			}
		case recordEntryBodyApartField:
			if field.wireType != protowire.VarintType || seen[field.number] {
				return fmt.Errorf("%w: a record entry's body_apart twice or not a varint", ErrRecordDepositInvalid)
			}
			places.bodyApart = field.varint != 0
		default:
			// Only the six recognized fields reject duplicates. Unknown fields need no space in seen.
			return nil
		}
		seen[field.number] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if places.signed == nil {
		return nil, fmt.Errorf("%w: a record entry with no header", ErrRecordDepositInvalid)
	}
	if places.bodyApart && places.sealedBody.byteCount() != 0 {
		return nil, fmt.Errorf("%w: a record entry whose body is apart and inline", ErrRecordDepositInvalid)
	}
	return places, nil
}

// A protobuf field a framing walk found: its number and wire type, the whole field in [start, end) of the source, and
// its value in [value, end), a length-delimited field's bytes alone, a varint's read.
type recordWireField struct {
	number   protowire.Number
	wireType protowire.Type
	start    int64
	value    int64
	end      int64
	varint   uint64
}

// A length-delimited field's byte count; 0 for none.
func (self *recordWireField) byteCount() int64 {
	if self == nil {
		return 0
	}
	return self.end - self.value
}

// A walker of protobuf's framing in a source: a field's tag, varint or length read from a window of the source, so a
// walk over many fields reads each byte once, and a length-delimited value never read at all.
type recordWireReader struct {
	source      io.ReaderAt
	window      []byte
	windowStart int64
	windowEnd   int64
}

// The fields in [start, end) in order, each given to visit; ErrRecordDepositInvalid for framing protowire refuses, and,
// strict, for a field number past protowire.MaxValidNumber, which proto.Unmarshal refuses in a message's own fields.
func (self *recordWireReader) walk(start int64, end int64, strict bool, visit func(field *recordWireField) error) error {
	for offset := start; offset < end; {
		field, err := self.field(offset, end, protowire.DefaultRecursionLimit)
		if err != nil {
			return err
		}
		if strict && protowire.MaxValidNumber < field.number {
			return fmt.Errorf("%w: field number %d", ErrRecordDepositInvalid, field.number)
		}
		if err := visit(field); err != nil {
			return err
		}
		offset = field.end
	}
	return nil
}

// The field at offset, before end, framed as protowire.ConsumeTag and ConsumeFieldValue frame one: a group walked to
// its end at depth as theirs, an end group alone or a reserved wire type refused.
func (self *recordWireReader) field(offset int64, end int64, depth int) (*recordWireField, error) {
	head, err := self.head(offset, end)
	if err != nil {
		return nil, err
	}
	number, wireType, tagLength := protowire.ConsumeTag(head)
	if tagLength < 0 {
		return nil, fmt.Errorf("%w: a tag at %d", ErrRecordDepositInvalid, offset)
	}
	field := &recordWireField{number: number, wireType: wireType, start: offset, value: offset + int64(tagLength)}
	switch wireType {
	case protowire.VarintType:
		head, err := self.head(field.value, end)
		if err != nil {
			return nil, err
		}
		varint, length := protowire.ConsumeVarint(head)
		if length < 0 {
			return nil, fmt.Errorf("%w: field %d's varint", ErrRecordDepositInvalid, number)
		}
		field.varint = varint
		field.end = field.value + int64(length)
	case protowire.Fixed32Type:
		field.end = field.value + 4
	case protowire.Fixed64Type:
		field.end = field.value + 8
	case protowire.BytesType:
		head, err := self.head(field.value, end)
		if err != nil {
			return nil, err
		}
		byteCount, length := protowire.ConsumeVarint(head)
		if length < 0 || uint64(end-field.value-int64(length)) < byteCount {
			return nil, fmt.Errorf("%w: field %d's length", ErrRecordDepositInvalid, number)
		}
		field.value += int64(length)
		field.end = field.value + int64(byteCount)
	case protowire.StartGroupType:
		if depth < 0 {
			return nil, fmt.Errorf("%w: groups past protobuf's depth", ErrRecordDepositInvalid)
		}
	group:
		for at := field.value; ; {
			head, err := self.head(at, end)
			if err != nil {
				return nil, err
			}
			innerNumber, innerType, innerLength := protowire.ConsumeTag(head)
			if innerLength < 0 {
				return nil, fmt.Errorf("%w: a tag at %d", ErrRecordDepositInvalid, at)
			}
			if innerType == protowire.EndGroupType {
				if innerNumber != number {
					return nil, fmt.Errorf("%w: group %d ended as %d", ErrRecordDepositInvalid, number, innerNumber)
				}
				field.end = at + int64(innerLength)
				break group
			}
			inner, err := self.field(at, end, depth-1)
			if err != nil {
				return nil, err
			}
			at = inner.end
		}
	default:
		return nil, fmt.Errorf("%w: field %d of wire type %d", ErrRecordDepositInvalid, number, wireType)
	}
	if end < field.end {
		return nil, fmt.Errorf("%w: field %d cut short", ErrRecordDepositInvalid, number)
	}
	return field, nil
}

// Up to a varint's bytes at offset, fewer only at end: what protowire reads a tag, a varint or a length from. A slice
// of the window, good until the next call.
func (self *recordWireReader) head(offset int64, end int64) ([]byte, error) {
	byteCount := min(int64(binary.MaxVarintLen64), end-offset)
	if byteCount <= 0 {
		return nil, nil
	}
	if offset < self.windowStart || self.windowEnd < offset+byteCount {
		windowEnd := offset + min(int64(len(self.window)), end-offset)
		self.windowStart, self.windowEnd = 0, 0
		if err := recordReadFull(self.source, self.window[:windowEnd-offset], offset); err != nil {
			return nil, err
		}
		self.windowStart, self.windowEnd = offset, windowEnd
	}
	return self.window[offset-self.windowStart : offset-self.windowStart+byteCount], nil
}

// Reads p whole at offset of reader: a short read is the reader's failure, never a parse's.
func recordReadFull(reader io.ReaderAt, p []byte, offset int64) error {
	n, err := reader.ReadAt(p, offset)
	if n == len(p) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// The SHA-256 of source, read a chunk at a time, so a source of any size is never whole here (owner decision 815).
func recordSourceSha256(source BlobSource) ([]byte, error) {
	digest := sha256.New()
	reader := NewBlobReader(source)
	defer reader.Close()
	chunk := make([]byte, blobChunkByteCount)
	defer clear(chunk)
	size := source.Size()
	for at := int64(0); at < size; {
		part := chunk[:min(int64(len(chunk)), size-at)]
		if err := recordReadFull(reader, part, at); err != nil {
			return nil, err
		}
		digest.Write(part)
		at += int64(len(part))
	}
	return digest.Sum(nil), nil
}
