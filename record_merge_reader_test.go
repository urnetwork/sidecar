//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An entry just after its placement and verification. Its body is owned by the reader.
func mergeReaderEntry(logId Id, writerId Id, n byte, kind RecordKind, body []byte) *RecordReadEntry {
	return &RecordReadEntry{
		LogId:   logId,
		EntryId: Id{n},
		Leaf:    [sha256.Size]byte{n},
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			LogId: logId[:], WriterSidecarId: writerId[:], Seq: uint64(n), Kind: uint32(kind),
		}},
		Body:   body,
		Sealed: []byte{7, 8},
		Salt:   []byte{9},
		State:  RecordEntryLive,
		Copies: []*RecordEntryCopy{{StreamSidecarId: writerId, Version: 1, Path: "e/1", AuthPin: &bridge.AuthPin{}}},
	}
}

// A log one sidecar administers, at every pin.
type mergeReaderAuth struct {
	RecordAuthUnavailable
	adminId Id
}

// The one admin, of every log.
func (self mergeReaderAuth) Admins(logId Id, sidecarId Id) bool {
	return sidecarId == self.adminId
}

// Nobody was removed as compromised, whose erasure entries would only hide.
func (self mergeReaderAuth) CompromisedSince(sidecarId Id) (uint64, bool) {
	return 0, false
}

// The same rights at every pin.
func (self mergeReaderAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	return self, nil
}

// The controls must affect both earlier and later entries, even after their opened bytes have gone.
func TestRecordMergeReaderEffectsBeforeRelease(t *testing.T) {
	logId, writerId := Id{10}, Id{11}
	reader := &RecordReader{forVaultMerge: true, logs: map[Id]*recordReadLog{},
		auth: func() RecordAuthView { return mergeReaderAuth{adminId: writerId} }}
	log := reader.readLog(logId)
	add := func(entry *RecordReadEntry) {
		t.Helper()
		log.ordered = append(log.ordered, entry)
		log.leafEntries[entry.Leaf] = entry
		body, sealed, salt := entry.Body, entry.Sealed, entry.Salt
		reader.applyReadEntry(log, writerId, entry)
		if entry.Body != nil || entry.Sealed != nil || entry.Salt != nil {
			t.Fatal("opened bytes retained until the next entry")
		}
		for _, data := range [][]byte{body, sealed, salt} {
			if !bytes.Equal(data, make([]byte, len(data))) {
				t.Fatal("opened bytes released without clearing")
			}
		}
	}
	plain := mergeReaderEntry(logId, writerId, 1, RecordKindNote, []byte("first"))
	add(plain)
	waiting := mergeReaderEntry(logId, writerId, 2, RecordKindNote, nil)
	waiting.BodyApart, waiting.State = true, RecordEntryWithheld
	add(waiting)
	coverage, err := proto.Marshal(&protocol.Coverage{BodiesDropped: []*protocol.SeqRange{{First: 2, Last: 5}}})
	if err != nil {
		t.Fatal(err)
	}
	add(mergeReaderEntry(logId, writerId, 3, RecordKindCoverage, coverage))
	if waiting.State != RecordEntryDropped || !recordSeqInRanges(log.writerDroppedRanges[writerId], 5) {
		t.Fatal("lost a coverage range")
	}
	absent := Id{12}
	erase, err := proto.Marshal(&protocol.ErasureBody{
		EntryIds: [][]byte{plain.EntryId[:], absent[:]}, Reason: recordErasureReasonExpiry,
	})
	if err != nil {
		t.Fatal(err)
	}
	add(mergeReaderEntry(logId, writerId, 4, RecordKindErasure, erase))
	if plain.State != RecordEntryExpired || !reader.Erased(logId, absent) {
		t.Fatal("lost an expiry or an explicit erasure")
	}
	log.complete = true
	log.streamPushes[writerId] = []*RecordReadPush{{Version: 1, Leaves: []RecordReadPushLeaf{{Leaf: plain.Leaf}}}}
	view, err := reader.takeMergeSnapshot(logId)
	if err != nil {
		t.Fatal(err)
	}
	if !view.complete || len(view.ordered) != 4 || view.leafEntries[plain.Leaf] != plain ||
		view.streamPushes[writerId][0].Leaves[0].Leaf != plain.Leaf || plain.Copies[0].Version != 1 || !waiting.BodyApart {
		t.Fatal("a verified place or its state changed before carry")
	}
	view.releasePlaces()
	if !view.erased(plain.EntryId) || !view.erased(absent) || view.erased(waiting.EntryId) || !view.holds(waiting.Leaf) {
		t.Fatal("membership changed after release")
	}
}

// A lost leaf, several entries sharing one id and an erasure with no matching entry exercise both queries.
func TestRecordMergeReaderMembership(t *testing.T) {
	logId, writerId := Id{31}, Id{32}
	reader := &RecordReader{forVaultMerge: true, logs: map[Id]*recordReadLog{}}
	log := reader.readLog(logId)
	for index, state := range []RecordEntryState{
		RecordEntryLive, RecordEntryErased, RecordEntryExpired, RecordEntryArchived, RecordEntryForked,
		RecordEntryLost, RecordEntryDeferred, RecordEntryWithheld, RecordEntryDropped,
	} {
		entry := mergeReaderEntry(logId, writerId, byte(index+1), RecordKindNote, nil)
		entry.State = state
		if state == RecordEntryErased {
			entry.EntryId = log.ordered[0].EntryId
		}
		if state == RecordEntryLost {
			entry.Header = nil
		}
		log.ordered = append(log.ordered, entry)
		log.leafEntries[entry.Leaf] = entry
	}
	log.erasedEntryIds[Id{20}] = true
	type expected struct{ held, erased bool }
	want := map[byte]expected{}
	for n := range byte(22) {
		want[n] = expected{held: reader.Holds(logId, [sha256.Size]byte{n}), erased: reader.Erased(logId, Id{n})}
	}
	view, err := reader.takeMergeSnapshot(logId)
	if err != nil {
		t.Fatal(err)
	}
	view.releasePlaces()
	if view.complete || view.ordered != nil || view.streamPushes != nil || reader.logs[logId] != nil {
		t.Fatal("an incomplete snapshot retained places or changed completeness")
	}
	for n, expected := range want {
		leaf := [sha256.Size]byte{n}
		if view.holds(leaf) != expected.held || view.erased(Id{n}) != expected.erased || view.leafEntries[leaf] != nil {
			t.Fatalf("query or retained place differs for %d", n)
		}
	}
}

// Removal failure cannot skip another close. A spilled body remains readable until the final sweep.
func TestRecordMergeReaderLateClose(t *testing.T) {
	logId, writerId := Id{21}, Id{22}
	reader := &RecordReader{forVaultMerge: true, logs: map[Id]*recordReadLog{}}
	log := reader.readLog(logId)
	store := &mergeTranscriptScratch{SidecarStore: scratchStoreOf(newEvsTestStore(t)), keep: true}
	spill, err := CopyToBlob(store, NewBlobBudget(0), bytes.NewReader([]byte{1, 2}), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer spill.Close()
	last := BlobOf([]byte{3})
	defer last.Close()
	var one [1]byte
	for index, blob := range []*Blob{spill, last} {
		entry := mergeReaderEntry(logId, writerId, byte(index+1), RecordKindNote, nil)
		entry.CommittedBlob, entry.BodyBlob = blob, BlobSection(blob, 0, 1)
		log.ordered = append(log.ordered, entry)
		reader.applyReadEntry(log, writerId, entry)
		if _, err := entry.BodyBlob.ReadAt(one[:], 0); err != nil {
			t.Fatalf("premature close %v", err)
		}
	}
	view, err := reader.takeMergeSnapshot(logId)
	if view != nil || !errors.Is(err, errMergeOrderStop) {
		t.Fatalf("unexpected cleanup result %v", err)
	}
	for _, blob := range []*Blob{spill, last} {
		if _, err := blob.ReadAt(one[:], 0); !errors.Is(err, ErrBlobClosed) {
			t.Fatalf("a later blob stayed open %v", err)
		}
	}
}

// The public reader and a copy made from it must retain their independent bytes.
func TestRecordMergeReaderPublicCopies(t *testing.T) {
	logId, writerId := Id{41}, Id{42}
	reader := &RecordReader{logs: map[Id]*recordReadLog{}}
	log := reader.readLog(logId)
	entry := mergeReaderEntry(logId, writerId, 1, RecordKindNote, []byte("retained"))
	entry.SignedBytes = []byte("signed")
	log.ordered = []*RecordReadEntry{entry}
	reader.applyReadEntry(log, writerId, entry)
	if view, err := reader.takeMergeSnapshot(logId); view != nil || err == nil {
		t.Fatal("a public reader surrendered its state")
	}
	clone := reader.Entries(logId)[0]
	if string(clone.Body) != "retained" || string(clone.SignedBytes) != "signed" || len(clone.Salt) != 1 || len(clone.Sealed) != 2 {
		t.Fatal("a public entry lost bytes")
	}
	clear(clone.Body)
	clear(clone.Salt)
	clear(clone.Sealed)
	clear(clone.SignedBytes)
	if string(entry.Body) != "retained" || string(entry.SignedBytes) != "signed" || entry.Salt[0] != 9 || entry.Sealed[0] != 7 {
		t.Fatal("copy aliases reader bytes")
	}
}

// Synthetic fields exercise the same framing rules without a signer or a stream binding.
func mergeReaderBytes(number protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), value)
}

func mergeReaderNumber(number protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, number, protowire.VarintType), value)
}

// Compare the private reader with the original parser, including what readVersion does with a slot
// of the wrong length. Unknown fields may repeat. A known field may occur just once.
func TestRecordMergeReaderFrameParity(t *testing.T) {
	header := mergeReaderBytes(recordEntryHeaderField, []byte("header"))
	sealed := mergeReaderBytes(recordEntrySealedBodyField, []byte("sealed"))
	slot := mergeReaderBytes(recordEntryKeySlotIdField, bytes.Repeat([]byte{7}, len(Id{})))
	index := mergeReaderNumber(recordEntryKeyIndexField, 0xffffffff)
	version := mergeReaderNumber(recordEntryVersionField, recordEntryVersionAgentHash)
	apart := mergeReaderNumber(recordEntryBodyApartField, 2)
	unknown := mergeReaderBytes(78, []byte("extra"))
	group := protowire.AppendTag(nil, 79, protowire.StartGroupType)
	group = append(group, header...)
	group = protowire.AppendTag(group, 79, protowire.EndGroupType)
	wire := bytes.Join([][]byte{unknown, sealed, version, slot, group, index, unknown, header}, nil)
	check := func(data []byte) {
		t.Helper()
		original, framed := &recordEntryFields{}, &recordEntryFields{}
		parseErr := original.parse(data)
		body, malformed, err := framed.readMergeEntry(bytes.NewReader(data))
		if parseErr != nil {
			if !malformed || !errors.Is(err, ErrRecordDepositInvalid) || body != nil {
				t.Fatalf("invalid framing %x gave %v", data, err)
			}
			return
		}
		if err != nil || malformed {
			t.Fatalf("valid framing %x gave %v", data, err)
		}
		if len(original.keySlotId) != len(Id{}) {
			original.keySlotId = nil
		}
		content, err := RecordStreamBytes(body)
		if err != nil || !bytes.Equal(content, original.sealedBody) || !bytes.Equal(framed.signed, original.signed) ||
			!bytes.Equal(framed.keySlotId, original.keySlotId) || framed.keyIndex != original.keyIndex ||
			framed.version != original.version || framed.bodyApart != original.bodyApart || framed.kept != nil || framed.sealedBody != nil {
			t.Fatalf("reader fields differ for %x, read error %v", data, err)
		}
	}
	for i := range len(wire) + 1 {
		check(wire[:i])
	}
	for _, field := range [][]byte{header, sealed, slot, version, index, apart} {
		check(bytes.Join([][]byte{wire, field}, nil))
	}
	for _, field := range [][]byte{
		apart, mergeReaderBytes(recordEntryKeySlotIdField, []byte("short")),
		mergeReaderNumber(recordEntryVersionField, 0xffffffff),
		mergeReaderNumber(recordEntryVersionField, 1<<32), mergeReaderNumber(recordEntryKeyIndexField, 1<<32),
		mergeReaderNumber(recordEntrySealedBodyField, 1), mergeReaderBytes(recordEntryVersionField, []byte{3}),
		bytes.Join([][]byte{apart, apart}, nil), bytes.Join([][]byte{apart, mergeReaderBytes(recordEntrySealedBodyField, nil)}, nil),
	} {
		check(bytes.Join([][]byte{header, field}, nil))
	}
	check(mergeReaderBytes(recordEntryHeaderField, nil))
	// A framing walk inside a deposit uses absolute offsets, including a prefix and fields in another order.
	prefix := []byte("prefix")
	data := bytes.Join([][]byte{prefix, wire, header}, nil)
	input := &recordWireReader{source: bytes.NewReader(data), window: make([]byte, recordWireWindowByteCount)}
	places, err := recordEntryPlacesOf(input, int64(len(prefix)), int64(len(prefix)+len(wire)))
	if err != nil || places.sealedBody == nil || places.keySlotId == nil || places.keyIndex != 0xffffffff ||
		places.version != recordEntryVersionAgentHash || string(places.signed) != "header" ||
		string(data[places.sealedBody.value:places.sealedBody.end]) != "sealed" ||
		!bytes.Equal(data[places.keySlotId.start:places.keySlotId.end], slot) {
		t.Fatalf("embedded offsets or values changed, error %v", err)
	}
}

// A store read can fail inside a field that the framing walk skips completely.
type mergeReaderWindow struct {
	BlobSource
	largest int
	failAt  int64
	// Start failing on a particular encounter with failAt, including framing and the body open.
	after   int
	failure error
}

func (self *mergeReaderWindow) ReadAt(p []byte, off int64) (int, error) {
	self.largest = max(self.largest, len(p))
	if off <= self.failAt && self.failAt < off+int64(len(p)) {
		if self.after == 0 {
			return 0, self.failure
		}
		self.after--
	}
	return self.BlobSource.ReadAt(p, off)
}

func TestRecordMergeReaderFrameWindow(t *testing.T) {
	prefix := mergeReaderBytes(recordEntryHeaderField, []byte("header"))
	body := bytes.Repeat([]byte("abcd"), recordWireWindowByteCount)
	data := append(prefix, mergeReaderBytes(recordEntrySealedBodyField, body)...)
	source := &mergeReaderWindow{BlobSource: bytes.NewReader(data), failAt: -1, failure: ErrSidecarStoreFailed}
	fields := &recordEntryFields{}
	view, malformed, err := fields.readMergeEntry(source)
	if err != nil || malformed || view.Size() != int64(len(body)) || source.largest > recordWireWindowByteCount || fields.kept != nil || fields.sealedBody != nil {
		t.Fatalf("window %d, error %v", source.largest, err)
	}
	// A late read fault precedes even an early parse error.
	source.failAt = 2 * recordWireWindowByteCount
	for _, first := range []byte{data[0], 0} {
		altered := bytes.Clone(data)
		altered[0] = first
		source.BlobSource = bytes.NewReader(altered)
		if _, malformed, err := (&recordEntryFields{}).readMergeEntry(source); malformed || !errors.Is(err, ErrSidecarStoreFailed) {
			t.Fatalf("hidden store error %v", err)
		}
	}
}

// The private view keeps no copy. It reads across a scratch chunk and ends at the owner's close.
func TestRecordMergeReaderFrameLifetime(t *testing.T) {
	body := bytes.Repeat([]byte("abcdefg"), blobChunkByteCount/7+5)
	data := bytes.Join([][]byte{
		mergeReaderBytes(recordEntryHeaderField, []byte("header")),
		mergeReaderBytes(recordEntrySealedBodyField, body),
		mergeReaderNumber(recordEntryVersionField, 3),
	}, nil)
	store := scratchStoreOf(newEvsTestStore(t))
	source, err := CopyToBlob(store, NewBlobBudget(0), bytes.NewReader(data), -1)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	fields := &recordEntryFields{}
	view, malformed, err := fields.readMergeEntry(source)
	if err != nil || malformed || fields.version != 3 || view.Size() != int64(len(body)) {
		t.Fatalf("the trailing version or body changed, error %v", err)
	}
	var tail [64]byte
	offset := len(body) - len(tail)
	if err := recordReadFull(view, tail[:], int64(offset)); err != nil || !bytes.Equal(tail[:], body[offset:]) {
		t.Fatalf("a cross-chunk read differed, error %v", err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := view.ReadAt(tail[:], 0); !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("body outlived its stream blob, error %v", err)
	}
}

// A later erasure applies to the source log even after the header payloads are gone.
func TestRecordMergeReaderHeaderRelease(t *testing.T) {
	logId, other, writer := Id{1}, Id{2}, Id{3}
	private := &RecordReader{forVaultMerge: true, logs: map[Id]*recordReadLog{}, auth: func() RecordAuthView { return nil }}
	log := private.readLog(logId)
	local := mergeReaderEntry(logId, writer, 1, RecordKindNote, nil)
	foreign := mergeReaderEntry(logId, writer, 2, RecordKindNote, nil)
	foreign.EntryId = local.EntryId
	foreign.Header.Header.LogId = other[:]
	fill := func(entry *RecordReadEntry) {
		entry.Header.Header.Content = []*protocol.ContentRef{{ObjectId: []byte("object")}}
		entry.Header.Header.ProtoReflect().SetUnknown(mergeReaderBytes(91, []byte("unknown")))
		entry.Header.Bytes = []byte("raw")
	}
	fill(foreign)
	leaf := foreign.Leaf
	log.ordered = []*RecordReadEntry{local, foreign}
	private.applyReadEntry(log, writer, local)
	private.applyReadEntry(log, writer, foreign)
	id, merged := foreign.SourceLogId()
	h := foreign.Header.Header
	if id != other || !merged || foreign.Leaf != leaf || recordIdOf(h.GetWriterSidecarId()) != writer ||
		h.GetSeq() != 2 || foreign.Kind() != RecordKindNote || foreign.Header.Bytes != nil ||
		len(h.GetContent()) != 0 || len(h.ProtoReflect().GetUnknown()) != 0 {
		t.Fatal("private metadata changed or retained header payloads")
	}
	erase, err := proto.Marshal(&protocol.ErasureBody{EntryIds: [][]byte{local.EntryId[:]}})
	if err != nil {
		t.Fatal(err)
	}
	control := mergeReaderEntry(logId, writer, 3, RecordKindErasure, erase)
	control.Header.Header.LogId = other[:]
	private.applyReadEntry(log, writer, control)
	if foreign.State != RecordEntryErased || local.State != RecordEntryLive {
		t.Fatal("late erasure no longer isolates the source log")
	}
	public := &RecordReader{logs: map[Id]*recordReadLog{}}
	kept := mergeReaderEntry(logId, writer, 4, RecordKindNote, nil)
	fill(kept)
	public.applyReadEntry(public.readLog(logId), writer, kept)
	if string(kept.Header.Bytes) != "raw" || len(kept.Header.Header.GetContent()) != 1 ||
		len(kept.Header.Header.ProtoReflect().GetUnknown()) == 0 {
		t.Fatal("public reader discarded the stored header")
	}
}

// Failure during the first scan, framing window, signed-header read or slot read must always stop
// the push. The same malformed-entry sentinel from the parser itself is covered by FrameParity.
func TestRecordMergeReaderFrameReadFailure(t *testing.T) {
	header := mergeReaderBytes(recordEntryHeaderField, []byte("header"))
	slot := mergeReaderBytes(recordEntryKeySlotIdField, bytes.Repeat([]byte{9}, len(Id{})))
	data := bytes.Join([][]byte{header, slot}, nil)
	wrapped := fmt.Errorf("local read: %w", ErrRecordDepositInvalid)
	for _, at := range []int64{2, int64(len(data) - 1)} {
		for after := range 3 {
			input := &mergeReaderWindow{BlobSource: bytes.NewReader(data), failAt: at, after: after, failure: wrapped}
			view, malformed, err := (&recordEntryFields{}).readMergeEntry(input)
			if view != nil || malformed || err != wrapped {
				t.Fatalf("offset %d after %d, malformed %t, error %v", at, after, malformed, err)
			}
		}
	}
	// A canceled sync still observes a failure of the local blob, as the public reader does.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	closed := BlobOf(data)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	push := &RecordStreamVersion{Entries: []*RecordStreamEntry{{Entry: closed}}}
	for _, private := range []bool{false, true} {
		reader := &RecordReader{forVaultMerge: private}
		if _, err := reader.readVersion(ctx, nil, nil, &recordReadLog{}, Id{}, push, false); !errors.Is(err, ErrBlobClosed) {
			t.Fatalf("private %t returned %v", private, err)
		}
	}
}

// The immutable source may become unreadable between a successful scan and a body open. This is
// a failed read even when the store error wraps the same sentinel as a body refusal.
func TestRecordMergeReaderBodyReadFailure(t *testing.T) {
	logId, writer := Id{5}, Id{6}
	wire := bytes.Join([][]byte{
		mergeReaderBytes(recordEntryHeaderField, []byte("header")),
		mergeReaderBytes(recordEntrySealedBodyField, make([]byte, recordSealedBodyMinByteCount)),
	}, nil)
	input := &mergeReaderWindow{BlobSource: bytes.NewReader(wire), failAt: -1}
	fields := &recordEntryFields{}
	view, malformed, err := fields.readMergeEntry(input)
	if err != nil || malformed {
		t.Fatal("frame scan failed", err)
	}
	reader := &RecordReader{forVaultMerge: true, settings: defaultSidecarRecordSettings()}
	rows := map[uint32][]byte{0: make([]byte, RecordSlotRowByteCount)}
	input.failAt = int64(len(wire) - recordSealedBodyMinByteCount)
	for _, failure := range []error{ErrSidecarStoreFailed, fmt.Errorf("local read: %w", ErrRecordBodyInvalid)} {
		input.failure = failure
		entry := mergeReaderEntry(logId, writer, 1, RecordKindNote, nil)
		err := reader.openBody(logId, writer, entry, fields, view, rows, true)
		if err != failure || entry.BodyInvalid || entry.CommittedBlob != nil {
			t.Fatalf("a read failure became a body result, error %v", err)
		}
	}
}
